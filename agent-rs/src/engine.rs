//! The agent's main loop: sensors -> detector -> response (kill / isolate) -> encrypted journal -> console.
use crate::config::Config;
use crate::console::Link;
use crate::detect::{Detector, Verdict};
use crate::event::{Alert, EventKind};
use crate::journal::Journal;
use crate::license::{self, Entitlements};
use crate::{isolate, respond};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

#[derive(Serialize, Default, Clone)]
pub struct Status {
    pub version: String,
    pub pid: u32,
    pub started: String,
    pub updated: String,
    pub tier: String,
    pub licence: String,
    pub features: Vec<String>,
    pub sensors: Vec<String>,
    pub events: BTreeMap<String, u64>,
    pub alerts: u64,
    pub last_alert: Option<String>,
    pub console: String,
    pub isolation: String,
    pub canaries: usize,
    pub self_check: String,
}

pub struct Options {
    pub stop: Arc<AtomicBool>,
    pub run_for: Option<Duration>,
    pub verbose: bool,
}

fn kind_name(k: &EventKind) -> &'static str {
    match k {
        EventKind::ProcessStart { .. } => "process_start",
        EventKind::ProcessExit => "process_exit",
        EventKind::FileWrite { .. } => "file_write",
        EventKind::FileRename { .. } => "file_rename",
        EventKind::FileDelete { .. } => "file_delete",
        EventKind::NetConnect { .. } => "net_connect",
    }
}

pub struct Shared {
    pub cfg: Config,
    pub ent: Entitlements,
    pub journal: Mutex<Journal>,
    pub threat_ips: RwLock<HashSet<String>>,
    pub status: Mutex<Status>,
}

impl Shared {
    pub fn alert(&self, a: Alert) {
        eprintln!("[attackguard-pro] ALERT {} {}: {}", a.severity.to_uppercase(), a.title, a.detail);
        match self.journal.lock().unwrap().append(a) {
            Ok(a) => {
                let mut st = self.status.lock().unwrap();
                st.alerts += 1;
                st.last_alert = Some(format!("{} {}", a.ts, a.title));
            }
            Err(e) => eprintln!("[attackguard-pro] could not store alert: {e}"),
        }
    }
}

/// Run the agent until `opts.stop` is set (or `run_for` passes).
pub fn run(mut cfg: Config, opts: Options) -> Result<(), String> {
    cfg.normalize();
    std::fs::create_dir_all(&cfg.data_dir).map_err(|e| format!("{}: {e}", cfg.data_dir.display()))?;
    let _lock = single_instance(&cfg.data_dir)?;
    let ent = license::load(&cfg.data_dir);
    let key = crate::crypto::DataKey::load_or_create(&cfg.data_dir).map_err(|e| format!("data key: {e}"))?;
    let journal = Journal::open(&cfg.data_dir, key).map_err(|e| format!("journal: {e}"))?;
    let self_check = match crate::tamper::verify_self() {
        crate::tamper::SelfCheck::Ok(s) => s,
        crate::tamper::SelfCheck::Unsigned => "unsigned build (no release manifest)".into(),
        crate::tamper::SelfCheck::Modified(s) => format!("MODIFIED: {s}"),
    };
    let shared = Arc::new(Shared {
        cfg: cfg.clone(),
        ent: ent.clone(),
        journal: Mutex::new(journal),
        threat_ips: RwLock::new(HashSet::new()),
        status: Mutex::new(Status {
            version: crate::console::VERSION.into(),
            pid: std::process::id(),
            started: crate::event::now_iso(),
            tier: ent.tier.clone(),
            licence: ent.status.clone() + if ent.dev_key { " [DEVELOPMENT KEY BUILD]" } else { "" },
            features: ent.features.iter().cloned().collect(),
            self_check: self_check.clone(),
            ..Default::default()
        }),
    });
    eprintln!("[attackguard-pro] {} starting. Tier: {} ({})", crate::console::VERSION, ent.tier, ent.status);
    if self_check.starts_with("MODIFIED") {
        shared.alert(Alert::new("pro_self_modified", "critical", "AttackGuard Pro binary was modified",
            format!("The running agent does not match the signed release: {self_check}"), "T1562.001"));
    }

    // re-apply isolation that was on before a restart/reboot
    let iso = isolate::load(&cfg.data_dir);
    if iso.isolated {
        if ent.allows(license::F_ISOLATE) {
            let s = isolate::isolate(&cfg.data_dir, &iso.console_ips, iso.port, &iso.reason);
            eprintln!("[attackguard-pro] isolation re-applied: {}", s.status());
        } else {
            isolate::release(&cfg.data_dir);
        }
    }

    let (tx, rx) = mpsc::channel();
    let sensors = crate::sensors::start(&cfg, tx);
    for s in &sensors {
        eprintln!("[attackguard-pro] sensor {s}");
    }
    let mut det = Detector::new(&cfg);
    if cfg.ransomware.enabled && cfg.ransomware.canaries {
        for c in crate::detect::plant_canaries(&cfg) {
            det.canaries.insert(c);
        }
    }
    {
        let mut st = shared.status.lock().unwrap();
        st.sensors = sensors.clone();
        st.canaries = det.canaries.len();
    }

    // console link on its own thread
    if Link::load(&cfg.data_dir).is_some() {
        if ent.allows(license::F_CONSOLE) {
            let sh = shared.clone();
            let stop = opts.stop.clone();
            std::thread::Builder::new().name("console".into()).spawn(move || console_loop(sh, stop)).ok();
        } else {
            shared.status.lock().unwrap().console = "enrolled, but the console link needs an AttackGuard Pro licence".into();
        }
    } else {
        shared.status.lock().unwrap().console = "not enrolled".into();
    }

    let started = Instant::now();
    let mut last_status = Instant::now() - Duration::from_secs(60);
    let mut last_gc = Instant::now();
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    loop {
        if opts.stop.load(Ordering::SeqCst) || opts.run_for.is_some_and(|d| started.elapsed() >= d) {
            break;
        }
        if last_status.elapsed() >= Duration::from_secs(5) {
            write_status(&shared, &counts);
            last_status = Instant::now();
        }
        if last_gc.elapsed() >= Duration::from_secs(30) {
            det.gc();
            last_gc = Instant::now();
        }
        let ev = match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(e) => e,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                std::thread::sleep(Duration::from_millis(500));
                continue;
            }
        };
        *counts.entry(kind_name(&ev.kind).into()).or_default() += 1;
        if opts.verbose {
            eprintln!("[event] pid={} {:?}", ev.pid, ev.kind);
        }
        if let EventKind::NetConnect { addr, port } = &ev.kind {
            if shared.threat_ips.read().unwrap().contains(addr) {
                let (exe, cmd) = respond::describe(ev.pid);
                let mut a = Alert::new("pro_threat_connection", "high", format!("{exe} connected to a known-bad address"),
                    format!("Process {exe} (pid {}) opened a connection to {addr}:{port}, which is on the console's threat-intelligence list. Command line: {cmd}", ev.pid), "T1071");
                a.ip = Some(addr.clone());
                shared.alert(a);
            }
        }
        for v in det.on_event(&ev) {
            respond_to(&shared, v);
        }
    }
    write_status(&shared, &counts);
    #[cfg(windows)]
    crate::sensors::windows::stop();
    #[cfg(target_os = "macos")]
    crate::sensors::macos::stop();
    Ok(())
}

fn write_status(sh: &Shared, counts: &BTreeMap<String, u64>) {
    let mut st = sh.status.lock().unwrap();
    st.updated = crate::event::now_iso();
    st.events = counts.clone();
    st.isolation = isolate::load(&sh.cfg.data_dir).status();
    let _ = std::fs::write(sh.cfg.data_dir.join("status.json"), serde_json::to_vec_pretty(&*st).unwrap());
}

fn respond_to(sh: &Arc<Shared>, v: Verdict) {
    let can_kill = sh.ent.allows(license::F_KILL);
    let upsell = "detected only, automatic process kill needs an AttackGuard Pro licence";
    match v {
        Verdict::Ransomware { pid, exe, reason, files, guessed } => {
            let action = if guessed {
                "not killed: the polling sensor cannot tell which program did this; find and stop it now".to_string()
            } else if !sh.cfg.ransomware.kill {
                "process kill is turned off in config.json (ransomware.kill)".to_string()
            } else if can_kill {
                respond::kill_tree(pid).summary()
            } else {
                upsell.to_string()
            };
            let mut detail = format!("{exe} (pid {pid}) {reason}. Response: {action}.");
            if sh.cfg.ransomware.auto_isolate && sh.ent.allows(license::F_ISOLATE) {
                let link = Link::load(&sh.cfg.data_dir);
                let (ips, port) = link.map(|l| (l.state.console_ips, l.state.console_port)).unwrap_or_default();
                let s = isolate::isolate(&sh.cfg.data_dir, &ips, port, "automatic: ransomware");
                detail += &format!(" Machine isolation: {}.", s.status());
            }
            let mut a = Alert::new("pro_ransomware", "critical", format!("Ransomware behaviour stopped: {}",
                std::path::Path::new(&exe).file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or(exe.clone())), detail, "T1486");
            a.evidence = files.iter().map(|f| f.display().to_string()).collect::<Vec<_>>().join("\n");
            if guessed || !can_kill || !sh.cfg.ransomware.kill {
                a.title = a.title.replace("stopped", "detected");
            }
            sh.alert(a);
        }
        Verdict::BackupDestruction { pid, exe, cmdline, what } => {
            let action = if can_kill { respond::kill_tree(pid).summary() } else { upsell.to_string() };
            let mut a = Alert::new("pro_backup_destruction", "critical", format!("Attempt to destroy backups: {what}"),
                format!("{exe} (pid {pid}) ran a command that {what}, a common first step of ransomware. Response: {action}."), "T1490");
            a.evidence = cmdline;
            sh.alert(a);
        }
        Verdict::Tamper { pid, exe, path, guessed } => {
            if crate::tamper::in_maintenance(&sh.cfg.data_dir) {
                return;
            }
            let action = if guessed {
                "alert only: the polling sensor cannot tell which program did this".to_string()
            } else if sh.ent.allows(license::F_TAMPER) {
                respond::kill_tree(pid).summary()
            } else {
                "alert only (no licence)".into()
            };
            let a = Alert::new("pro_tamper", "critical", "Attempt to tamper with AttackGuard Pro",
                format!("{exe} (pid {pid}) changed {} which belongs to the security agent. Response: {action}.", path.display()), "T1562.001");
            sh.alert(a);
        }
    }
}

fn console_loop(sh: Arc<Shared>, stop: Arc<AtomicBool>) {
    let mut delay = 0u64;
    let mut last_err: Option<String> = None;
    while !stop.load(Ordering::SeqCst) {
        let Some(mut link) = Link::load(&sh.cfg.data_dir) else {
            sh.status.lock().unwrap().console = "left the console".into();
            return;
        };
        let iso = isolate::load(&sh.cfg.data_dir);
        let alerts = link.alerts_to_send(&sh.journal.lock().unwrap());
        let wait = match link.checkin(alerts, &iso.status(), &sh.ent, iso.isolated) {
            Ok(r) => {
                if last_err.take().is_some() {
                    eprintln!("[attackguard-pro] console connection restored");
                }
                delay = 0;
                if let Some(t) = r.threat_ips {
                    *sh.threat_ips.write().unwrap() = t.into_iter().map(|s| s.split('/').next().unwrap_or("").to_string()).collect();
                }
                if r.isolate == Some(false) && !iso.isolated {
                    isolate::sweep(&sh.cfg.data_dir);
                }
                if let Some(want) = r.isolate {
                    if want != iso.isolated {
                        if want && !sh.ent.allows(license::F_ISOLATE) {
                            let mut s = iso.clone();
                            s.error = Some("isolation needs an AttackGuard Pro licence".into());
                            let _ = std::fs::write(sh.cfg.data_dir.join("isolation.json"), serde_json::to_vec_pretty(&s).unwrap());
                        } else if want {
                            let s = isolate::isolate(&sh.cfg.data_dir, &link.state.console_ips, link.state.console_port, "console request");
                            eprintln!("[attackguard-pro] console asked to isolate this machine: {}", s.status());
                        } else {
                            let s = isolate::release(&sh.cfg.data_dir);
                            eprintln!("[attackguard-pro] console released isolation: {}", s.status());
                        }
                    }
                }
                sh.status.lock().unwrap().console = format!("connected to {} (last check-in {})", link.state.url,
                    link.state.last_checkin.clone().unwrap_or_default());
                if r.more { 0 } else { link.state.checkin_seconds }
            }
            Err(e) => {
                if last_err.as_deref() != Some(&e) {
                    eprintln!("[attackguard-pro] console check-in failed (alerts are kept and sent later): {e}");
                }
                sh.status.lock().unwrap().console = format!("cannot reach {}: {e}", link.state.url);
                last_err = Some(e);
                delay = (delay * 2).clamp(15, 600);
                delay
            }
        };
        let jitter = 0.9 + rand::random::<f64>() * 0.2;
        let until = Instant::now() + Duration::from_secs_f64(wait as f64 * jitter);
        while Instant::now() < until && !stop.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

/// Only one agent may run per data folder (two writers would fork the journal's hash chain).
fn single_instance(data_dir: &std::path::Path) -> Result<std::fs::File, String> {
    let p = data_dir.join("agent.lock");
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("another AttackGuard Pro agent is already running with this data folder".into());
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        drop(f);
        let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).share_mode(0).open(&p)
            .map_err(|_| "another AttackGuard Pro agent is already running with this data folder".to_string())?;
        return Ok(f);
    }
    #[allow(unreachable_code)]
    Ok(f)
}
