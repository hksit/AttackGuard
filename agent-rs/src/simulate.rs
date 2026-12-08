//! Safe ransomware simulation, for proving the protection works on a real machine.
//!
//! `simulate ransomware --dir D` creates dummy documents in D, then starts a child copy of this program that
//! overwrites them with random bytes and renames them to *.agsim, a few files at a time - the same pattern
//! real ransomware produces. It never touches any file it did not create. The parent reports whether the
//! running agent stopped the child, and how many dummy files it got through.
use rand::RngCore;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const MARK: &str = "AG-SIM-";

#[derive(Debug, serde::Serialize)]
pub struct SimResult {
    pub files_created: usize,
    pub files_encrypted: usize,
    pub stopped_by_agent: bool,
    pub child_exit: String,
    pub seconds: f64,
}

pub fn create_dummies(dir: &Path, n: usize) -> std::io::Result<Vec<PathBuf>> {
    std::fs::create_dir_all(dir)?;
    let text = "Invoice 2026-001. Customer: Example Pty Ltd. Amount due: $1,234.00. Thank you for your business.\n".repeat(80);
    let mut v = vec![];
    for i in 0..n {
        let p = dir.join(format!("{MARK}{i:03}.docx.txt"));
        std::fs::write(&p, &text)?;
        v.push(p);
    }
    Ok(v)
}

/// The "encryptor" (child process). Only touches files named AG-SIM-*.
pub fn encryptor(dir: &Path, per_sec: u32) -> std::io::Result<()> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)?.flatten().map(|e| e.path())
        .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with(MARK)) && p.extension().is_some_and(|e| e != "agsim"))
        .collect();
    files.sort();
    let gap = Duration::from_millis(1000 / per_sec.max(1) as u64);
    for p in files {
        let len = std::fs::metadata(&p)?.len() as usize;
        let mut buf = vec![0u8; len.max(4096)];
        rand::thread_rng().fill_bytes(&mut buf);
        std::fs::write(&p, &buf)?;
        let mut to = p.clone().into_os_string();
        to.push(".agsim");
        std::fs::rename(&p, &to)?;
        std::thread::sleep(gap);
    }
    // a real encryptor would now drop a ransom note and exit; we wait so a kill is observable
    std::thread::sleep(Duration::from_secs(5));
    Ok(())
}

pub fn run(dir: &Path, n: usize, per_sec: u32, timeout: Duration) -> std::io::Result<SimResult> {
    let created = create_dummies(dir, n)?.len();
    let exe = std::env::current_exe()?;
    let start = Instant::now();
    let mut child = std::process::Command::new(exe)
        .args(["simulate-encryptor", "--dir"]).arg(dir).args(["--rate", &per_sec.to_string()])
        .spawn()?;
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break Some(s);
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let encrypted = std::fs::read_dir(dir)?.flatten().filter(|e| e.path().extension().is_some_and(|x| x == "agsim")).count();
    let (stopped, desc) = match status {
        None => (false, "timed out (not stopped)".to_string()),
        Some(s) if s.success() => (false, "finished normally (NOT stopped)".to_string()),
        Some(s) => (true, format!("terminated: {s}")),
    };
    Ok(SimResult { files_created: created, files_encrypted: encrypted, stopped_by_agent: stopped, child_exit: desc, seconds: start.elapsed().as_secs_f64() })
}

pub fn cleanup(dir: &Path) {
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().starts_with(MARK) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}
