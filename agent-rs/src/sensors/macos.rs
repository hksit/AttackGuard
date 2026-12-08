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
        let rel = |p: &PathBuf| {
            cfg2.is_protected(p)
                || p.starts_with(&cfg2.install_dir)
                || p.starts_with(&cfg2.data_dir)
        };
        let ev = match m.event() {
            Some(EsEvent::NotifyExec(e)) => {
                let t = e.target();
                let exe = PathBuf::from(t.executable().path()).display().to_string();
                let cmdline = e
                    .args()
                    .map(|a| a.to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join(" ");
                Some(Event::new(
                    t.audit_token().pid() as u32,
                    EventKind::ProcessStart {
                        exe,
                        cmdline,
                        ppid: t.ppid() as u32,
                    },
                ))
            }
            Some(EsEvent::NotifyExit(_)) => Some(Event::new(pid as u32, EventKind::ProcessExit)),
            Some(EsEvent::NotifyClose(e)) if e.modified() => {
                let path = PathBuf::from(e.target().path());
                rel(&path).then(|| {
                    Event::new(
                        pid as u32,
                        EventKind::FileWrite {
                            path,
                            entropy: None,
                        },
                    )
                })
            }
            Some(EsEvent::NotifyRename(e)) => {
                let from = PathBuf::from(e.source().path());
                let to = match e.destination() {
                    Some(endpoint_sec::EventRenameDestinationFile::ExistingFile(f)) => {
                        PathBuf::from(f.path())
                    }
                    Some(endpoint_sec::EventRenameDestinationFile::NewPath {
                        directory,
                        filename,
                    }) => PathBuf::from(directory.path()).join(filename),
                    None => from.clone(),
                };
                (rel(&from) || rel(&to))
                    .then(|| Event::new(pid as u32, EventKind::FileRename { from, to }))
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
    (
        it.next().unwrap_or(13),
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
    )
}

/// Fallback attribution without Endpoint Security: `fs_usage` (ships with macOS, needs root) reports file
/// system calls with the process name and id. We remember which process last wrote, renamed or deleted each
/// file (and in each folder) in protected places, so the polling sensor can name the exact process.
pub fn fs_usage_attributor(cfg: &Config) -> Option<(super::poll::Attributor, String)> {
    use std::collections::HashMap;
    use std::io::BufRead;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    if !std::path::Path::new("/usr/bin/fs_usage").exists() {
        return None;
    }
    type Seen = HashMap<PathBuf, (u32, String, Instant)>;
    let files: Arc<Mutex<Seen>> = Default::default();
    let dirs: Arc<Mutex<Seen>> = Default::default();
    let (f2, d2) = (files.clone(), dirs.clone());
    let roots: Vec<PathBuf> = cfg
        .protected_paths
        .iter()
        .chain([&cfg.install_dir, &cfg.data_dir])
        .cloned()
        .collect();
    let me = std::process::id();
    std::thread::Builder::new()
        .name("fs_usage".into())
        .spawn(move || loop {
            // (re)start the tracer; only one kernel trace may run at a time, so if another one is still active
            // (for example a previous agent that was killed), keep retrying
            let spawned = std::process::Command::new("/usr/bin/fs_usage")
                .args(["-w", "-f", "filesys"])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::inherit())
                .spawn();
            let Ok(mut child) = spawned else {
                std::thread::sleep(Duration::from_secs(2));
                continue;
            };
            FS_USAGE_PID.store(child.id(), std::sync::atomic::Ordering::SeqCst);
            let out = child.stdout.take().unwrap();
            let mut printed = 0;
            let mut raw = 0;
            {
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
                        "open" => toks.iter().any(|t| {
                            t.starts_with('(') && t.get(1..3).is_some_and(|f| f.contains('W'))
                        }),
                        _ => {
                            op.starts_with("rename")
                                || op.starts_with("unlink")
                                || op.starts_with("WrData")
                                || op.contains("truncate")
                                || op.starts_with("write")
                                || op.starts_with("pwrite")
                                || op.starts_with("exchangedata")
                                || op.starts_with("clonefile")
                        }
                    };
                    if !writeish {
                        continue;
                    }
                    // last token is "name.pid" (wide mode: "name.threadid" on some versions -> fall back to pid lookup)
                    let Some((pname, pid)) = toks
                        .last()
                        .and_then(|t| t.rsplit_once('.'))
                        .and_then(|(n, p)| p.parse::<u32>().ok().map(|p| (n.to_string(), p)))
                    else {
                        continue;
                    };
                    // the number is a thread id, so our own writes (status, journal) are found by thread; they
                    // must never be used to attribute someone else's change in the same folder
                    if pid == me || (pname.starts_with("attackguard-pro") && owns_thread(me, pid as u64)) {
                        continue;
                    }
                    let now = Instant::now();
                    // fs_usage prints most paths without the leading slash ("private/tmp/x")
                    for t in toks
                        .iter()
                        .skip(2)
                        .filter(|t| t.contains('/') && !t.starts_with('(') && !t.contains('='))
                    {
                        let full = if t.starts_with('/') {
                            t.to_string()
                        } else {
                            format!("/{t}")
                        };
                        let t = &full.as_str();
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
                                d2.lock()
                                    .unwrap()
                                    .insert(d.to_path_buf(), (pid, pname.clone(), now));
                            }
                            f2.lock().unwrap().insert(p, (pid, pname.clone(), now));
                        }
                    }
                    let mut f = f2.lock().unwrap();
                    if f.len() > 50_000 {
                        f.retain(|_, (_, _, t)| now.duration_since(*t) < Duration::from_secs(30));
                    }
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            if STOPPING.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            eprintln!("[attackguard-pro] fs_usage ended; restarting it");
            std::thread::sleep(Duration::from_secs(1));
        })
        .ok()?;
    let attr: super::poll::Attributor = Arc::new(move |p: &std::path::Path| {
        let fresh = |e: &(u32, String, Instant)| {
            Instant::now().duration_since(e.2) < Duration::from_secs(30)
        };
        let hit = files
            .lock()
            .unwrap()
            .get(p)
            .filter(|e| fresh(e))
            .cloned()
            .or_else(|| {
                p.parent()
                    .and_then(|d| dirs.lock().unwrap().get(d).filter(|e| fresh(e)).cloned())
            })?;
        resolve_pid(hit.0, &hit.1).filter(|pid| *pid != me)
    });
    Some((attr, "files: fs_usage write tracing for exact process attribution (no Endpoint Security entitlement)".into()))
}

/// fs_usage prints "name.threadid". Find the process with that name that owns the thread.
fn resolve_pid(tid: u32, name: &str) -> Option<u32> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
    let mut s = System::new();
    s.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());
    let short: String = name.chars().take(15).collect();
    if short.is_empty() {
        return None;
    }
    let cands: Vec<u32> = s
        .processes()
        .iter()
        .filter(|(_, p)| p.name().to_string_lossy().starts_with(&short))
        .map(|(k, _)| k.as_u32())
        .collect();
    for pid in &cands {
        if *pid == tid || owns_thread(*pid, tid as u64) {
            return Some(*pid);
        }
    }
    None
}

fn owns_thread(pid: u32, tid: u64) -> bool {
    const PROC_PIDLISTTHREADIDS: i32 = 28;
    let mut buf = vec![0u64; 4096];
    let n = unsafe {
        libc::proc_pidinfo(
            pid as i32,
            PROC_PIDLISTTHREADIDS,
            0,
            buf.as_mut_ptr() as *mut libc::c_void,
            (buf.len() * 8) as i32,
        )
    };
    n > 0 && buf[..(n as usize / 8).min(buf.len())].contains(&tid)
}

static FS_USAGE_PID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static STOPPING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Stop the fs_usage tracer (only one kernel trace may run at a time, so a leftover one would block the
/// next agent start).
pub fn stop() {
    let pid = FS_USAGE_PID.swap(0, std::sync::atomic::Ordering::SeqCst);
    STOPPING.store(true, std::sync::atomic::Ordering::SeqCst);
    if pid != 0 {
        unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    }
}
