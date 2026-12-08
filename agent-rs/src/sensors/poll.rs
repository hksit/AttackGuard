//! Portable fallback sensor: polls the process list and scans protected folders for changed files.
//! Changed files are attributed to the process that wrote the most bytes to disk in the same interval,
//! which is right for a mass-encryption burst but can be wrong for light activity.
use crate::config::Config;
use crate::event::{Event, EventKind};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::time::{Duration, SystemTime};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

const SKIP: &[&str] = &["node_modules", ".git", "Library", "AppData", ".cache", "$Recycle.Bin", "proc", "sys", ".npm", ".cargo", ".rustup", "target"];
const MAX_FILES: usize = 300_000;

/// Optional exact attribution: given a changed file, the process that wrote it (macOS: fs_usage).
pub type Attributor = std::sync::Arc<dyn Fn(&Path) -> Option<u32> + Send + Sync>;

pub fn start(cfg: &Config, tx: Sender<Event>, procs: bool, files: bool, _net: bool, attr: Option<Attributor>) -> Vec<String> {
    if !procs && !files {
        return vec![];
    }
    let cfg = cfg.clone();
    let mut out = vec![];
    if procs {
        out.push("processes: polling every 1s (fallback)".into());
    }
    if files {
        out.push(format!("files: polling {} every 2s, attributed {} (fallback)",
            if attr.is_some() { "by fs_usage (exact)" } else { "by disk writes (a guess: alert only, no kill)" },
            cfg.protected_paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", ")));
    }
    std::thread::Builder::new().name("poll".into()).spawn(move || run(cfg, tx, procs, files, attr)).ok();
    out
}

fn scan(root: &Path, since: SystemTime, out: &mut Vec<PathBuf>, count: &mut usize, depth: usize) {
    if depth > 8 || *count > MAX_FILES {
        return;
    }
    let Ok(rd) = std::fs::read_dir(root) else { return };
    for e in rd.flatten() {
        *count += 1;
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            if !SKIP.contains(&e.file_name().to_string_lossy().as_ref()) {
                scan(&e.path(), since, out, count, depth + 1);
            }
        } else if let Ok(m) = e.metadata() {
            if m.modified().map(|t| t > since).unwrap_or(false) {
                out.push(e.path());
            }
        }
    }
}

fn run(cfg: Config, tx: Sender<Event>, procs: bool, files: bool, attr: Option<Attributor>) {
    let mut sys = System::new();
    let kind = ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet).with_cmd(UpdateKind::OnlyIfNotSet).with_disk_usage();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    let mut known: HashSet<u32> = sys.processes().keys().map(|p| p.as_u32()).collect();
    let mut last_scan = SystemTime::now();
    let mut tick = 0u64;
    let me = std::process::id();
    loop {
        std::thread::sleep(Duration::from_millis(1000));
        tick += 1;
        sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
        let now: HashSet<u32> = sys.processes().keys().map(|p| p.as_u32()).collect();
        if procs {
            for pid in now.difference(&known) {
                if let Some(p) = sys.process(sysinfo::Pid::from_u32(*pid)) {
                    let exe = p.exe().map(|e| e.display().to_string()).unwrap_or_else(|| p.name().to_string_lossy().into_owned());
                    let cmdline = p.cmd().iter().map(|c| c.to_string_lossy()).collect::<Vec<_>>().join(" ");
                    let ppid = p.parent().map(|x| x.as_u32()).unwrap_or(0);
                    let _ = tx.send(Event::new(*pid, EventKind::ProcessStart { exe, cmdline, ppid }));
                }
            }
            for pid in known.difference(&now) {
                let _ = tx.send(Event::new(*pid, EventKind::ProcessExit));
            }
        }
        known = now;
        if files && tick % 2 == 0 {
            let started = SystemTime::now();
            let mut changed = vec![];
            let mut count = 0;
            for r in cfg.protected_paths.iter().chain([&cfg.install_dir, &cfg.data_dir]) {
                scan(r, last_scan, &mut changed, &mut count, 0);
            }
            // our own bookkeeping files in the data folder
            changed.retain(|p| !(p.starts_with(&cfg.data_dir) && !p.ends_with("config.json") && !p.ends_with("license.json") && !p.starts_with(cfg.data_dir.join("keys"))));
            last_scan = started - Duration::from_millis(50);
            if changed.is_empty() {
                continue;
            }
            // attribute to the biggest writer in this interval
            let writer = sys.processes().iter()
                .filter(|(p, _)| p.as_u32() != me)
                .max_by_key(|(_, p)| p.disk_usage().written_bytes)
                .map(|(p, _)| p.as_u32()).unwrap_or(0);
            for path in changed {
                let exact = attr.as_ref().and_then(|a| a(&path));
                let mut ev = Event::new(exact.unwrap_or(writer), EventKind::FileWrite { path, entropy: None });
                ev.guessed = exact.is_none();
                let _ = tx.send(ev);
            }
        }
    }
}
