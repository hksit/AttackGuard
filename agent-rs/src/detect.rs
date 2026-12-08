//! Behaviour detection: ransomware (mass encryption / decoy files / extension renames), destruction of
//! backups and shadow copies, and tampering with the agent's own files.
use crate::config::Config;
use crate::entropy;
use crate::event::{Event, EventKind};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    Ransomware { pid: u32, exe: String, reason: String, files: Vec<PathBuf>, guessed: bool },
    BackupDestruction { pid: u32, exe: String, cmdline: String, what: &'static str },
    Tamper { pid: u32, exe: String, path: PathBuf, guessed: bool },
}

#[derive(Default)]
struct Proc {
    exe: String,
    #[allow(dead_code)]
    cmdline: String,
    touched: VecDeque<(Instant, PathBuf)>,
    judged: VecDeque<(Instant, bool)>, // (when, looked encrypted)
    ext_renames: VecDeque<(Instant, String)>,
    flagged: bool,
    quiet_until: Option<Instant>,
}

pub struct Detector {
    cfg: Config,
    procs: HashMap<u32, Proc>,
    pub canaries: HashSet<PathBuf>,
    self_pid: u32,
    guarded: Vec<PathBuf>,
}

/// Command lines that destroy backups before encryption (MITRE T1490). (needles, description)
const BACKUP_KILLERS: &[(&[&str], &str)] = &[
    (&["vssadmin", "delete", "shadows"], "deletes Volume Shadow Copies"),
    (&["vssadmin", "resize", "shadowstorage"], "shrinks shadow storage to wipe snapshots"),
    (&["wmic", "shadowcopy", "delete"], "deletes Volume Shadow Copies"),
    (&["win32_shadowcopy", "delete"], "deletes Volume Shadow Copies (PowerShell/WMI)"),
    (&["bcdedit", "recoveryenabled", "no"], "turns off Windows recovery"),
    (&["bcdedit", "bootstatuspolicy", "ignoreallfailures"], "turns off Windows recovery"),
    (&["wbadmin", "delete", "catalog"], "deletes the Windows backup catalog"),
    (&["wbadmin", "delete", "systemstatebackup"], "deletes system-state backups"),
    (&["tmutil", "disable"], "turns off Time Machine"),
    (&["tmutil", "delete"], "deletes Time Machine backups"),
];

impl Detector {
    pub fn new(cfg: &Config) -> Self {
        Detector {
            cfg: cfg.clone(),
            procs: HashMap::new(),
            canaries: HashSet::new(),
            self_pid: std::process::id(),
            guarded: vec![cfg.install_dir.clone(), cfg.data_dir.join("license.json"), cfg.data_dir.join("config.json"), cfg.data_dir.join("keys")],
        }
    }

    fn allowed(&self, exe: &str) -> bool {
        let name = Path::new(exe).file_name().and_then(|n| n.to_str()).unwrap_or("");
        self.cfg.ransomware.allow_exes.iter().any(|a| a.eq_ignore_ascii_case(exe) || a.eq_ignore_ascii_case(name))
    }

    fn proc_mut(&mut self, pid: u32) -> &mut Proc {
        self.procs.entry(pid).or_insert_with(|| {
            let (exe, cmdline) = crate::respond::describe(pid);
            Proc { exe, cmdline, ..Default::default() }
        })
    }

    pub fn exe_of(&mut self, pid: u32) -> String {
        self.proc_mut(pid).exe.clone()
    }

    pub fn on_event(&mut self, ev: &Event) -> Vec<Verdict> {
        if ev.pid == self.self_pid {
            return vec![];
        }
        let mut out = vec![];
        let window = Duration::from_secs(self.cfg.ransomware.window_secs);
        match &ev.kind {
            EventKind::ProcessStart { exe, cmdline, .. } => {
                // a start also resets state if the pid was reused
                self.procs.insert(ev.pid, Proc { exe: exe.clone(), cmdline: cmdline.clone(), ..Default::default() });
                if self.cfg.block_backup_destruction {
                    let lc = cmdline.to_lowercase();
                    for (needles, what) in BACKUP_KILLERS {
                        if needles.iter().all(|n| lc.contains(n)) {
                            out.push(Verdict::BackupDestruction { pid: ev.pid, exe: exe.clone(), cmdline: cmdline.clone(), what });
                            break;
                        }
                    }
                }
            }
            EventKind::ProcessExit => {
                self.procs.remove(&ev.pid);
            }
            EventKind::FileWrite { path, .. } | EventKind::FileDelete { path } | EventKind::FileRename { to: path, .. } => {
                let from = if let EventKind::FileRename { from, .. } = &ev.kind { Some(from.clone()) } else { None };
                // tampering with the agent itself
                if self.guarded.iter().any(|g| path.starts_with(g) || from.as_ref().is_some_and(|f| f.starts_with(g))) {
                    let exe = self.exe_of(ev.pid);
                    out.push(Verdict::Tamper { pid: ev.pid, exe, path: path.clone(), guessed: ev.guessed });
                    return out;
                }
                if !self.cfg.ransomware.enabled {
                    return out;
                }
                let canary = self.canaries.contains(path) || from.as_ref().is_some_and(|f| self.canaries.contains(f));
                if !canary && !self.cfg.is_protected(path) && !from.as_ref().is_some_and(|f| self.cfg.is_protected(f)) {
                    return out;
                }
                let cfg = self.cfg.ransomware.clone();
                let exe = self.exe_of(ev.pid);
                if self.allowed(&exe) {
                    return out;
                }
                let now = ev.at;
                let p = self.proc_mut(ev.pid);
                // a decoy change always alerts (unless this process was already stopped): the quiet period
                // only damps repeated mass-write alerts from an unknown writer
                if p.flagged || (!canary && p.quiet_until.is_some_and(|q| now < q)) {
                    return out;
                }
                if canary {
                    if ev.guessed {
                        p.quiet_until = Some(now + window);
                    }
                    p.flagged = !ev.guessed;
                    let reason = format!("changed a decoy file that no person or normal program touches ({})", from.as_ref().unwrap_or(path).display());
                    out.push(Verdict::Ransomware { pid: ev.pid, exe, reason, files: vec![path.clone()], guessed: ev.guessed });
                    return out;
                }
                p.touched.push_back((now, path.clone()));
                match &ev.kind {
                    EventKind::FileWrite { entropy: e, .. } if !entropy::naturally_compressed(path) => {
                        let e = e.or_else(|| entropy::of_file(path));
                        if let Some(e) = e {
                            // with an unknown writer (polling) only encrypted-looking files count, so normal
                            // edits by other programs in the same window do not dilute the signal
                            if !ev.guessed || e >= cfg.entropy_threshold {
                                p.judged.push_back((now, e >= cfg.entropy_threshold));
                            }
                        }
                    }
                    EventKind::FileRename { from, to } => {
                        let fe = from.extension().map(|e| e.to_string_lossy().to_lowercase());
                        let te = to.extension().map(|e| e.to_string_lossy().to_lowercase());
                        if te.is_some() && fe != te {
                            p.ext_renames.push_back((now, te.unwrap_or_default()));
                        }
                    }
                    _ => {}
                }
                while p.touched.front().is_some_and(|(t, _)| now.duration_since(*t) > window) {
                    p.touched.pop_front();
                }
                while p.judged.front().is_some_and(|(t, _)| now.duration_since(*t) > window) {
                    p.judged.pop_front();
                }
                while p.ext_renames.front().is_some_and(|(t, _)| now.duration_since(*t) > window) {
                    p.ext_renames.pop_front();
                }
                let distinct: HashSet<&PathBuf> = p.touched.iter().map(|(_, f)| f).collect();
                if distinct.len() < cfg.min_files {
                    return out;
                }
                let judged = p.judged.len();
                let enc = p.judged.iter().filter(|(_, e)| *e).count();
                let mut reason = None;
                if judged >= cfg.min_files / 2 && enc as f64 >= cfg.encrypted_ratio * judged as f64 {
                    reason = Some(format!(
                        "wrote {} files in {}s and {} of {} sampled look encrypted (entropy >= {:.1} bits/byte)",
                        distinct.len(), cfg.window_secs, enc, judged, cfg.entropy_threshold
                    ));
                } else if p.ext_renames.len() >= cfg.min_files {
                    let mut exts: HashMap<&str, usize> = HashMap::new();
                    for (_, e) in &p.ext_renames {
                        *exts.entry(e.as_str()).or_default() += 1;
                    }
                    let (top, n) = exts.into_iter().max_by_key(|(_, n)| *n).unwrap();
                    if n * 2 >= p.ext_renames.len() {
                        reason = Some(format!("renamed {n} files to a new extension '.{top}' in {}s", cfg.window_secs));
                    }
                }
                if let Some(reason) = reason {
                    let files = p.touched.iter().rev().take(10).map(|(_, f)| f.clone()).collect();
                    if ev.guessed {
                        // unknown writer: alert again only if it is still going after this window
                        p.quiet_until = Some(now + window);
                        p.touched.clear();
                        p.judged.clear();
                        p.ext_renames.clear();
                    } else {
                        p.flagged = true;
                    }
                    out.push(Verdict::Ransomware { pid: ev.pid, exe, reason, files, guessed: ev.guessed });
                }
            }
            EventKind::NetConnect { .. } => {}
        }
        out
    }

    /// Drop state for processes that have been quiet for a while (bounded memory).
    pub fn gc(&mut self) {
        let horizon = Duration::from_secs(self.cfg.ransomware.window_secs * 3);
        let now = Instant::now();
        let big = self.procs.len() > 20_000;
        self.procs.retain(|_, p| p.flagged || p.touched.back().is_some_and(|(t, _)| now.duration_since(*t) < horizon) || (p.touched.is_empty() && !big));
    }
}

/// Plant decoy files in each protected folder (top level and each user's Documents/Desktop).
/// Their names sort first and last so encryptors that walk folders in order hit them early.
pub fn plant_canaries(cfg: &Config) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = vec![];
    for root in &cfg.protected_paths {
        if !root.is_dir() {
            continue;
        }
        dirs.push(root.clone());
        if let Ok(rd) = std::fs::read_dir(root) {
            for e in rd.flatten().take(500) {
                let p = e.path();
                for sub in ["Documents", "Desktop"] {
                    if p.join(sub).is_dir() {
                        dirs.push(p.join(sub));
                    }
                }
            }
        }
    }
    let body = "AttackGuard decoy file. Do not edit, move or delete: any change to this file is treated as ransomware.\n".repeat(40);
    let mut out = vec![];
    for d in dirs {
        for name in ["!AttackGuard-decoy.docx.txt", "~~AttackGuard-decoy.xlsx.txt"] {
            let p = d.join(name);
            if !p.exists() && std::fs::write(&p, &body).is_err() {
                continue;
            }
            #[cfg(windows)]
            {
                let _ = std::process::Command::new("attrib").args(["+h"]).arg(&p).output();
            }
            out.push(p);
        }
    }
    out
}

pub fn remove_canaries(cfg: &Config) {
    for c in plant_canaries_paths(cfg) {
        let _ = std::fs::remove_file(c);
    }
}

fn plant_canaries_paths(cfg: &Config) -> Vec<PathBuf> {
    let mut v = vec![];
    for root in &cfg.protected_paths {
        let mut dirs = vec![root.clone()];
        if let Ok(rd) = std::fs::read_dir(root) {
            for e in rd.flatten() {
                for sub in ["Documents", "Desktop"] {
                    dirs.push(e.path().join(sub));
                }
            }
        }
        for d in dirs {
            for name in ["!AttackGuard-decoy.docx.txt", "~~AttackGuard-decoy.xlsx.txt"] {
                if d.join(name).exists() {
                    v.push(d.join(name));
                }
            }
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngCore;

    fn cfg(root: &Path) -> Config {
        let mut c = Config::default();
        c.protected_paths = vec![root.to_path_buf()];
        c.install_dir = root.join("install-not-here");
        c.data_dir = root.join("data-not-here");
        c
    }

    fn write(ev: &mut Vec<Event>, pid: u32, p: PathBuf, random: bool) {
        let mut buf = vec![0u8; 8192];
        if random {
            rand::thread_rng().fill_bytes(&mut buf);
        } else {
            buf = b"quarterly report line\n".repeat(400);
        }
        std::fs::write(&p, &buf).unwrap();
        ev.push(Event::new(pid, EventKind::FileWrite { path: p, entropy: None }));
    }

    #[test]
    fn mass_encryption_is_flagged() {
        let d = tempfile::tempdir().unwrap();
        let mut det = Detector::new(&cfg(d.path()));
        let mut evs = vec![];
        for i in 0..20 {
            write(&mut evs, 4242, d.path().join(format!("doc{i}.txt.locked")), true);
        }
        let v: Vec<Verdict> = evs.iter().flat_map(|e| det.on_event(e)).collect();
        assert_eq!(v.len(), 1, "exactly one verdict per process");
        assert!(matches!(&v[0], Verdict::Ransomware { pid: 4242, reason, .. } if reason.contains("look encrypted")));
    }

    #[test]
    fn normal_editing_is_not_flagged() {
        let d = tempfile::tempdir().unwrap();
        let mut det = Detector::new(&cfg(d.path()));
        let mut evs = vec![];
        for i in 0..40 {
            write(&mut evs, 77, d.path().join(format!("notes{i}.txt")), false);
        }
        // compressed archives are high-entropy by nature
        for i in 0..40 {
            write(&mut evs, 78, d.path().join(format!("photo{i}.jpg")), true);
        }
        assert!(evs.iter().flat_map(|e| det.on_event(e)).next().is_none());
    }

    #[test]
    fn allowlisted_backup_tool_is_not_flagged() {
        let d = tempfile::tempdir().unwrap();
        let mut c = cfg(d.path());
        c.ransomware.allow_exes = vec!["backup-agent".into()];
        let mut det = Detector::new(&c);
        det.on_event(&Event::new(9, EventKind::ProcessStart { exe: "/usr/bin/backup-agent".into(), cmdline: "backup-agent".into(), ppid: 1 }));
        let mut evs = vec![];
        for i in 0..30 {
            write(&mut evs, 9, d.path().join(format!("b{i}.bin")), true);
        }
        assert!(evs.iter().flat_map(|e| det.on_event(e)).next().is_none());
    }

    #[test]
    fn decoy_alerts_even_while_unknown_writer_is_quiet() {
        let d = tempfile::tempdir().unwrap();
        let mut det = Detector::new(&cfg(d.path()));
        let decoy = d.path().join("!AttackGuard-decoy.docx.txt");
        det.canaries.insert(decoy.clone());
        let mut first = Event::new(0, EventKind::FileRename { from: d.path().join("a.doc"), to: decoy.clone() });
        first.guessed = true;
        assert!(!det.on_event(&first).is_empty());
        // pid 0 is now in its quiet period; a second decoy change must still alert
        let mut again = Event::new(0, EventKind::FileWrite { path: decoy.clone(), entropy: None });
        again.guessed = true;
        assert!(matches!(&det.on_event(&again)[..], [Verdict::Ransomware { reason, guessed: true, .. }] if reason.contains("decoy")));
    }

    #[test]
    fn decoy_and_rename_and_backup_killers() {
        let d = tempfile::tempdir().unwrap();
        let mut det = Detector::new(&cfg(d.path()));
        let decoy = d.path().join("!AttackGuard-decoy.docx.txt");
        det.canaries.insert(decoy.clone());
        let v = det.on_event(&Event::new(5, EventKind::FileRename { from: decoy.clone(), to: d.path().join("x.enc") }));
        assert!(matches!(&v[0], Verdict::Ransomware { reason, .. } if reason.contains("decoy")));

        let mut evs = vec![];
        for i in 0..15 {
            evs.push(Event::new(6, EventKind::FileRename { from: d.path().join(format!("f{i}.pdf")), to: d.path().join(format!("f{i}.pdf.crypt")) }));
        }
        let v: Vec<Verdict> = evs.iter().flat_map(|e| det.on_event(e)).collect();
        assert!(matches!(&v[..], [Verdict::Ransomware { reason, .. }] if reason.contains(".crypt")));

        let v = det.on_event(&Event::new(7, EventKind::ProcessStart {
            exe: r"C:\Windows\System32\vssadmin.exe".into(), cmdline: "vssadmin.exe Delete Shadows /All /Quiet".into(), ppid: 1 }));
        assert!(matches!(&v[..], [Verdict::BackupDestruction { .. }]));
        let v = det.on_event(&Event::new(8, EventKind::ProcessStart { exe: "vssadmin".into(), cmdline: "vssadmin list shadows".into(), ppid: 1 }));
        assert!(v.is_empty());
    }

    #[test]
    fn tamper_with_agent_files() {
        let d = tempfile::tempdir().unwrap();
        let c = cfg(d.path());
        let mut det = Detector::new(&c);
        let v = det.on_event(&Event::new(11, EventKind::FileDelete { path: c.install_dir.join("attackguard-pro") }));
        assert!(matches!(&v[..], [Verdict::Tamper { pid: 11, .. }]));
    }
}
