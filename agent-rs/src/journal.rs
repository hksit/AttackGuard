//! Encrypted, tamper-evident alert journal.
//!
//! One line per alert: base64(nonce || XChaCha20-Poly1305(json{seq, prev, alert})). Each record carries the
//! SHA-256 of the previous line, so deleting, editing or reordering lines is detected by `verify`.
use crate::crypto::{sha256_hex, DataKey};
use crate::event::Alert;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize)]
struct Record {
    seq: u64,
    prev: String,
    alert: Alert,
}

pub struct Journal {
    path: PathBuf,
    key: DataKey,
    last_seq: u64,
    last_hash: String,
}

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const GENESIS: &str = "attackguard-pro-journal-v1";

impl Journal {
    pub fn open(data_dir: &Path, key: DataKey) -> std::io::Result<Self> {
        let dir = data_dir.join("journal");
        std::fs::create_dir_all(&dir)?;
        crate::crypto::restrict_dir(&dir);
        let path = dir.join("alerts.agj");
        let mut j = Journal { path, key, last_seq: 0, last_hash: sha256_hex(GENESIS.as_bytes()) };
        if j.path.exists() {
            // trust the tail for appending; verify() does the full check
            for line in std::io::BufReader::new(std::fs::File::open(&j.path)?).lines() {
                let line = line?;
                if line.is_empty() {
                    continue;
                }
                if let Some(r) = j.decode(&line) {
                    j.last_seq = r.seq;
                }
                j.last_hash = sha256_hex(line.as_bytes());
            }
        }
        Ok(j)
    }

    fn decode(&self, line: &str) -> Option<Record> {
        let raw = B64.decode(line.trim()).ok()?;
        // AAD binds the record to the file format; seq is inside the authenticated plaintext
        let plain = self.key.open(&raw, GENESIS.as_bytes())?;
        serde_json::from_slice(&plain).ok()
    }

    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    /// Store an alert; returns it with its id set.
    pub fn append(&mut self, mut alert: Alert) -> std::io::Result<Alert> {
        self.last_seq += 1;
        alert.id = self.last_seq;
        let rec = Record { seq: self.last_seq, prev: self.last_hash.clone(), alert: alert.clone() };
        let line = B64.encode(self.key.seal(&serde_json::to_vec(&rec)?, GENESIS.as_bytes()));
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&self.path)?;
        writeln!(f, "{line}")?;
        f.sync_data()?;
        crate::crypto::restrict_file(&self.path);
        self.last_hash = sha256_hex(line.as_bytes());
        Ok(alert)
    }

    /// Alerts with id > cursor, oldest first.
    pub fn after(&self, cursor: u64, limit: usize) -> std::io::Result<Vec<Alert>> {
        let mut out = vec![];
        if !self.path.exists() {
            return Ok(out);
        }
        for line in std::io::BufReader::new(std::fs::File::open(&self.path)?).lines() {
            let line = line?;
            if let Some(r) = self.decode(&line) {
                if r.seq > cursor {
                    out.push(r.alert);
                    if out.len() >= limit {
                        break;
                    }
                }
            }
        }
        Ok(out)
    }

    pub fn recent(&self, n: usize) -> std::io::Result<Vec<Alert>> {
        let all = self.after(0, usize::MAX)?;
        Ok(all.into_iter().rev().take(n).collect())
    }

    /// Check every record decrypts and the hash chain is unbroken. Returns the number of records.
    pub fn verify(&self) -> Result<u64, String> {
        if !self.path.exists() {
            return Ok(0);
        }
        let f = std::fs::File::open(&self.path).map_err(|e| e.to_string())?;
        let mut prev = sha256_hex(GENESIS.as_bytes());
        let mut n = 0u64;
        for (i, line) in std::io::BufReader::new(f).lines().enumerate() {
            let line = line.map_err(|e| e.to_string())?;
            if line.is_empty() {
                continue;
            }
            let r = self.decode(&line).ok_or_else(|| format!("line {}: cannot be decrypted (edited or wrong key)", i + 1))?;
            if r.prev != prev {
                return Err(format!("line {} (alert {}): chain broken, a record before it was removed or changed", i + 1, r.seq));
            }
            if r.seq != n + 1 {
                return Err(format!("line {}: expected alert {}, found {}", i + 1, n + 1, r.seq));
            }
            prev = sha256_hex(line.as_bytes());
            n += 1;
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn key(d: &Path) -> DataKey {
        DataKey::load_or_create(d).unwrap()
    }
    #[test]
    fn append_read_verify_and_detect_tamper() {
        let d = tempfile::tempdir().unwrap();
        let mut j = Journal::open(d.path(), key(d.path())).unwrap();
        for i in 0..5 {
            j.append(Alert::new("test", "high", format!("alert {i}"), "detail", "T1486")).unwrap();
        }
        assert_eq!(j.verify().unwrap(), 5);
        assert_eq!(j.after(3, 10).unwrap().len(), 2);
        let raw = std::fs::read_to_string(d.path().join("journal/alerts.agj")).unwrap();
        assert!(!raw.contains("alert 1"), "journal must not hold plain text");
        // reopen continues the sequence
        let mut j = Journal::open(d.path(), key(d.path())).unwrap();
        assert_eq!(j.append(Alert::new("t", "low", "x", "y", "")).unwrap().id, 6);
        assert_eq!(j.verify().unwrap(), 6);
        // delete line 2 -> chain broken
        let lines: Vec<&str> = raw.lines().collect();
        let cut: Vec<&str> = lines.iter().enumerate().filter(|(i, _)| *i != 1).map(|(_, l)| *l).collect();
        std::fs::write(d.path().join("journal/alerts.agj"), cut.join("\n") + "\n").unwrap();
        let j = Journal::open(d.path(), key(d.path())).unwrap();
        assert!(j.verify().unwrap_err().contains("chain broken"));
    }
}
