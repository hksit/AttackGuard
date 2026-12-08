//! macOS sensor: Apple Endpoint Security (NOTIFY exec/exit/close/rename/unlink).
//! Works only in a build signed with Apple's com.apple.developer.endpoint-security.client entitlement,
//! running as root, with Full Disk Access granted. Without it, the polling sensor is used instead.
use crate::config::Config;
use crate::event::{Event, EventKind};
use endpoint_sec::sys::es_event_type_t;
use endpoint_sec::{Client, Event as EsEvent};
use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::sync::Mutex;

pub fn start(cfg: &Config, tx: Sender<Event>) -> Vec<String> {
    let (maj, min, patch) = os_version();
    endpoint_sec::version::set_runtime_version(maj, min, patch);
    let tx = Mutex::new(tx);
    let cfg2 = cfg.clone();
    let me = std::process::id() as i32;
    let handler = move |_c: &mut Client<'_>, m: endpoint_sec::Message| {
        let pid = m.process().audit_token().pid();
        if pid == me {
            return;
        }
        let rel = |p: &PathBuf| cfg2.is_protected(p) || p.starts_with(&cfg2.install_dir) || p.starts_with(&cfg2.data_dir);
        let ev = match m.event() {
            Some(EsEvent::NotifyExec(e)) => {
                let t = e.target();
                let exe = PathBuf::from(t.executable().path()).display().to_string();
                let cmdline = e.args().map(|a| a.to_string_lossy().into_owned()).collect::<Vec<_>>().join(" ");
                Some(Event::new(t.audit_token().pid() as u32, EventKind::ProcessStart { exe, cmdline, ppid: t.ppid() as u32 }))
            }
            Some(EsEvent::NotifyExit(_)) => Some(Event::new(pid as u32, EventKind::ProcessExit)),
            Some(EsEvent::NotifyClose(e)) if e.modified() => {
                let path = PathBuf::from(e.target().path());
                rel(&path).then(|| Event::new(pid as u32, EventKind::FileWrite { path, entropy: None }))
            }
            Some(EsEvent::NotifyRename(e)) => {
                let from = PathBuf::from(e.source().path());
                let to = match e.destination() {
                    Some(endpoint_sec::EventRenameDestinationFile::ExistingFile(f)) => PathBuf::from(f.path()),
                    Some(endpoint_sec::EventRenameDestinationFile::NewPath { directory, filename }) => {
                        PathBuf::from(directory.path()).join(filename)
                    }
                    None => from.clone(),
                };
                (rel(&from) || rel(&to)).then(|| Event::new(pid as u32, EventKind::FileRename { from, to }))
            }
            Some(EsEvent::NotifyUnlink(e)) => {
                let path = PathBuf::from(e.target().path());
                rel(&path).then(|| Event::new(pid as u32, EventKind::FileDelete { path }))
            }
            _ => None,
        };
        if let Some(ev) = ev {
            let _ = tx.lock().unwrap().send(ev);
        }
    };
    let mut client = match Client::new(handler) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[attackguard-pro] Endpoint Security unavailable ({e:?}). This needs the Apple entitlement \
                       com.apple.developer.endpoint-security.client, root, and Full Disk Access. Using polling.");
            return vec![];
        }
    };
    let events = [
        es_event_type_t::ES_EVENT_TYPE_NOTIFY_EXEC,
        es_event_type_t::ES_EVENT_TYPE_NOTIFY_EXIT,
        es_event_type_t::ES_EVENT_TYPE_NOTIFY_CLOSE,
        es_event_type_t::ES_EVENT_TYPE_NOTIFY_RENAME,
        es_event_type_t::ES_EVENT_TYPE_NOTIFY_UNLINK,
    ];
    if let Err(e) = client.subscribe(&events) {
        eprintln!("[attackguard-pro] Endpoint Security subscribe failed: {e:?}");
        return vec![];
    }
    std::mem::forget(client); // lives for the whole process
    vec![
        "processes: Apple Endpoint Security (exec/exit)".into(),
        "files: Apple Endpoint Security (close-modified/rename/unlink)".into(),
    ]
}

fn os_version() -> (u64, u64, u64) {
    let v = sysinfo::System::os_version().unwrap_or_default();
    let mut it = v.split('.').map(|x| x.parse::<u64>().unwrap_or(0));
    (it.next().unwrap_or(13), it.next().unwrap_or(0), it.next().unwrap_or(0))
}

/// Fallback attribution without Endpoint Security: `fs_usage` (ships with macOS, needs root) reports file
/// system calls with the process name and id. We remember which process last wrote, renamed or deleted each
/// file (and in each folder) in protected places, so the polling sensor can name the exact process.
pub fn fs_usage_attributor(cfg: &Config) -> Option<(super::poll::Attributor, String)> {
    use std::collections::HashMap;
    use std::io::BufRead;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    let mut child = std::process::Command::new("/usr/bin/fs_usage")
        .args(["-w", "-f", "filesys"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .ok()?;
    let out = child.stdout.take()?;
    type Seen = HashMap<PathBuf, (u32, String, Instant)>;
    let files: Arc<Mutex<Seen>> = Default::default();
    let dirs: Arc<Mutex<Seen>> = Default::default();
    let (f2, d2) = (files.clone(), dirs.clone());
    let roots: Vec<PathBuf> = cfg.protected_paths.iter().chain([&cfg.install_dir, &cfg.data_dir]).cloned().collect();
    let me = std::process::id();
    std::thread::Builder::new().name("fs_usage".into()).spawn(move || {
        let _child = child; // keep it alive
        let mut printed = 0;
        let mut raw = 0;
        for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
            if raw < 5 && std::env::var_os("ATTACKGUARD_PRO_DEBUG").is_some() {
                eprintln!("[fs_usage raw] {line}");
                raw += 1;
            }
            let toks: Vec<&str> = line.split_whitespace().collect();
            if toks.len() < 4 {
                continue;
            }
            let op = toks[1];
            let writeish = match op {
                "open" => toks.iter().any(|t| t.starts_with('(') && t.get(1..3).is_some_and(|f| f.contains('W'))),
                _ => op.starts_with("rename") || op.starts_with("unlink") || op.starts_with("WrData") || op.contains("truncate")
                    || op.starts_with("write") || op.starts_with("pwrite") || op.starts_with("exchangedata") || op.starts_with("clonefile"),
            };
            if !writeish {
                continue;
            }
            // last token is "name.pid" (wide mode: "name.threadid" on some versions -> fall back to pid lookup)
            let Some((pname, pid)) = toks.last().and_then(|t| t.rsplit_once('.')).and_then(|(n, p)| p.parse::<u32>().ok().map(|p| (n.to_string(), p))) else { continue };
            if pid == me {
                continue;
            }
            let now = Instant::now();
            for t in toks.iter().filter(|t| t.starts_with('/')) {
                let mut p = PathBuf::from(t);
                if p.starts_with("/private/") && !roots.iter().any(|r| p.starts_with(r)) {
                    p = PathBuf::from(t.trim_start_matches("/private"));
                }
                if roots.iter().any(|r| p.starts_with(r)) {
                    if printed < 5 && std::env::var_os("ATTACKGUARD_PRO_DEBUG").is_some() {
                        eprintln!("[fs_usage] {line}");
                        printed += 1;
                    }
                    if let Some(d) = p.parent() {
                        d2.lock().unwrap().insert(d.to_path_buf(), (pid, pname.clone(), now));
                    }
                    f2.lock().unwrap().insert(p, (pid, pname.clone(), now));
                }
            }
            let mut f = f2.lock().unwrap();
            if f.len() > 50_000 {
                f.retain(|_, (_, _, t)| now.duration_since(*t) < Duration::from_secs(30));
            }
        }
    }).ok()?;
    let attr: super::poll::Attributor = Arc::new(move |p: &std::path::Path| {
        let fresh = |e: &(u32, String, Instant)| Instant::now().duration_since(e.2) < Duration::from_secs(30);
        let hit = files.lock().unwrap().get(p).filter(|e| fresh(e)).cloned()
            .or_else(|| p.parent().and_then(|d| dirs.lock().unwrap().get(d).filter(|e| fresh(e)).cloned()))?;
        resolve_pid(hit.0, &hit.1)
    });
    Some((attr, "files: fs_usage write tracing for exact process attribution (no Endpoint Security entitlement)".into()))
}

/// fs_usage prints "name.id"; depending on the macOS version the id is the pid or a thread id. Accept it as a
/// pid only if that process has that name; otherwise use the only running process with that name.
fn resolve_pid(id: u32, name: &str) -> Option<u32> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
    let mut s = System::new();
    s.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());
    let short: String = name.chars().take(15).collect();
    let matches = |n: &str| !short.is_empty() && n.starts_with(&short);
    if let Some(p) = s.process(sysinfo::Pid::from_u32(id)) {
        if matches(&p.name().to_string_lossy()) {
            return Some(id);
        }
    }
    let found: Vec<u32> = s.processes().iter().filter(|(_, p)| matches(&p.name().to_string_lossy())).map(|(k, _)| k.as_u32()).collect();
    if found.len() == 1 { Some(found[0]) } else { None }
}
