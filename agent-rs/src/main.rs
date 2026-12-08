//! attackguard-pro: the AttackGuard advanced (paid tier) endpoint agent.
use attackguard_pro::config::Config;
use attackguard_pro::{console, engine, isolate, journal, license, service, simulate, tamper};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "attackguard-pro", version = console::VERSION, about = "AttackGuard Pro: ransomware protection, deep OS telemetry, machine isolation")]
struct Cli {
    /// Data folder (default: the standard folder for this OS)
    #[arg(long, global = true, env = "ATTACKGUARD_PRO_DATA")]
    data: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the agent in the foreground (the service runs this)
    Run {
        /// Stop after this many seconds (for tests)
        #[arg(long)]
        seconds: Option<u64>,
        /// Print every telemetry event
        #[arg(long)]
        verbose: bool,
        /// Use the portable polling sensor instead of the native one
        #[arg(long)]
        poll: bool,
        /// Override the protected folders (repeatable)
        #[arg(long = "protect")]
        protect: Vec<PathBuf>,
    },
    /// (Windows) entry point for the Service Control Manager
    #[command(hide = true)]
    Service,
    /// Show what the running agent is doing
    Status,
    /// Show recent alerts from the encrypted journal
    Alerts {
        #[arg(short, default_value_t = 20)]
        n: usize,
        #[arg(long)]
        json: bool,
    },
    /// Check the alert journal has not been edited or truncated
    VerifyJournal,
    /// Show or install the licence
    License {
        #[command(subcommand)]
        action: LicenseCmd,
    },
    /// Join an AttackGuard Console with a token from its "Add machines" page
    Enroll {
        token: String,
        /// Name to show in the console (default: computer name)
        #[arg(long)]
        name: Option<String>,
    },
    /// Check in with the console once now
    Sync,
    /// Disconnect from the console
    Leave,
    /// Isolate this machine from the network (only the console stays reachable), or release it
    Isolate {
        #[command(subcommand)]
        action: IsolateCmd,
    },
    /// Tamper protection: uninstall password, lock/unlock the agent's files
    Protect {
        #[command(subcommand)]
        action: ProtectCmd,
    },
    /// Install as a service (copies this binary into place)
    Install,
    /// Remove the service and program files
    Uninstall {
        #[arg(long)]
        password: Option<String>,
        /// Also delete alerts, keys, licence and settings
        #[arg(long)]
        purge: bool,
    },
    /// Safe ransomware simulation: proves the running agent stops an encryptor
    Simulate {
        /// Folder for the dummy files (must be inside a protected folder)
        #[arg(long)]
        dir: PathBuf,
        #[arg(long, default_value_t = 60)]
        files: usize,
        #[arg(long, default_value_t = 20)]
        rate: u32,
        #[arg(long)]
        keep: bool,
    },
    #[command(hide = true)]
    SimulateEncryptor {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long, default_value_t = 20)]
        rate: u32,
    },
    /// Check this binary against its signed release manifest
    VerifySelf,
}

#[derive(Subcommand)]
enum LicenseCmd {
    Show,
    Install { file: PathBuf },
}

#[derive(Subcommand)]
enum IsolateCmd {
    /// Isolate now. Without --console-ip, the enrolled console's address is kept reachable.
    On {
        #[arg(long = "console-ip")]
        console_ip: Vec<std::net::IpAddr>,
        #[arg(long, default_value_t = 8443)]
        port: u16,
    },
    Off {
        #[arg(long)]
        password: Option<String>,
    },
    Status,
}

#[derive(Subcommand)]
enum ProtectCmd {
    /// Set the password needed to uninstall, unlock or release isolation locally
    SetPassword { password: String },
    /// Lock the agent's files against change
    Lock,
    /// Unlock the files and pause tamper response for N minutes (for upgrades)
    Unlock {
        #[arg(long)]
        password: Option<String>,
        #[arg(long, default_value_t = 30)]
        minutes: i64,
    },
}

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1)
}

fn main() {
    // behave like other command-line tools when output is piped into `head` and the pipe closes early:
    // stop quietly instead of panicking with "failed printing to stdout"
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let cli = Cli::parse();
    let mut cfg = Config::load(cli.data.as_deref()).unwrap_or_else(|e| fail(e));
    let data = cfg.data_dir.clone();
    match cli.cmd {
        Cmd::Run { seconds, verbose, poll, protect } => {
            if poll {
                cfg.sensor = "poll".into();
            }
            if !protect.is_empty() {
                cfg.protected_paths = protect;
            }
            let stop = Arc::new(AtomicBool::new(false));
            let s2 = stop.clone();
            let _ = ctrlc_hook(s2);
            if let Err(e) = engine::run(cfg, engine::Options { stop, run_for: seconds.map(Duration::from_secs), verbose }) {
                fail(e);
            }
        }
        Cmd::Service => {
            #[cfg(windows)]
            if let Err(e) = service::win::dispatch() {
                fail(format!("not started by the Service Control Manager: {e}"));
            }
            #[cfg(not(windows))]
            fail("'service' is only used on Windows; use 'run'");
        }
        Cmd::Status => match std::fs::read_to_string(data.join("status.json")) {
            Ok(s) => println!("{s}"),
            Err(_) => fail(format!("the agent has not run yet ({} has no status.json)", data.display())),
        },
        Cmd::Alerts { n, json } => {
            let j = open_journal(&data);
            let a = j.recent(n).unwrap_or_else(|e| fail(e));
            if json {
                println!("{}", serde_json::to_string_pretty(&a).unwrap());
            } else if a.is_empty() {
                println!("No alerts.");
            } else {
                for x in a {
                    println!("#{:<4} {}  {:<8} {}\n       {}\n", x.id, x.ts, x.severity.to_uppercase(), x.title, x.detail);
                }
            }
        }
        Cmd::VerifyJournal => match open_journal(&data).verify() {
            Ok(n) => println!("Journal OK: {n} alert(s), every record decrypts and the hash chain is unbroken."),
            Err(e) => fail(format!("JOURNAL TAMPERED: {e}")),
        },
        Cmd::License { action: LicenseCmd::Show } => print_licence(&license::load(&data)),
        Cmd::License { action: LicenseCmd::Install { file } } => match license::install(&data, &file) {
            Ok(e) => {
                println!("Licence installed. Restart the service to apply it.");
                print_licence(&e);
            }
            Err(e) => fail(e),
        },
        Cmd::Enroll { token, name } => {
            let last = open_journal(&data).last_seq();
            match console::Link::enroll(&data, &token, name.as_deref(), last) {
                Ok(l) => println!("Enrolled as {} with {}. The service checks in every {}s.", l.state.agent_id, l.state.url, l.state.checkin_seconds),
                Err(e) => fail(e),
            }
            if !license::load(&data).allows(license::F_CONSOLE) {
                println!("Note: reporting to the console needs an AttackGuard Pro licence ('license install <file>').");
            }
        }
        Cmd::Sync => {
            let ent = license::load(&data);
            let mut link = console::Link::load(&data).unwrap_or_else(|| fail("not enrolled"));
            let j = open_journal(&data);
            let iso = isolate::load(&data);
            match link.checkin(link.alerts_to_send(&j), &iso.status(), &ent, iso.isolated) {
                Ok(r) => println!("Checked in: sent {} alert(s). Console wants isolation: {:?}.", r.sent, r.isolate),
                Err(e) => fail(e),
            }
        }
        Cmd::Leave => {
            console::Link::leave(&data);
            println!("Left the console. Revoke the machine in the console too.");
        }
        Cmd::Isolate { action } => isolate_cmd(&data, action),
        Cmd::Protect { action } => match action {
            ProtectCmd::SetPassword { password } => {
                if tamper::has_password(&data) {
                    fail("a password is already set; uninstall with it, or replace keys/protect.hash as root");
                }
                tamper::set_password(&data, &password).unwrap_or_else(|e| fail(e));
                println!("Uninstall password set. It is needed to uninstall, unlock files or release isolation locally.");
            }
            ProtectCmd::Lock => {
                need_licence(&data, license::F_TAMPER);
                tamper::end_maintenance(&data);
                for (f, r) in tamper::set_locked(&tamper::protected_files(&cfg.install_dir, &data), true) {
                    println!("{} {}", if r.is_ok() { "locked  " } else { "FAILED  " }, f.display());
                    if let Err(e) = r { println!("         {e}"); }
                }
            }
            ProtectCmd::Unlock { password, minutes } => {
                tamper::check_password(&data, password.as_deref()).unwrap_or_else(|e| fail(e));
                tamper::start_maintenance(&data, minutes).unwrap_or_else(|e| fail(e));
                for (f, r) in tamper::set_locked(&tamper::protected_files(&cfg.install_dir, &data), false) {
                    println!("{} {}", if r.is_ok() { "unlocked" } else { "FAILED  " }, f.display());
                    if let Err(e) = r { println!("         {e}"); }
                }
                println!("Tamper response paused for {minutes} minute(s). Run 'protect lock' when done.");
            }
        },
        Cmd::Install => match service::install(&cfg) {
            Ok(log) => log.iter().for_each(|l| println!("{l}")),
            Err(e) => fail(e),
        },
        Cmd::Uninstall { password, purge } => {
            tamper::check_password(&data, password.as_deref()).unwrap_or_else(|e| fail(e));
            match service::uninstall(&cfg, purge) {
                Ok(log) => log.iter().for_each(|l| println!("{l}")),
                Err(e) => fail(e),
            }
        }
        Cmd::Simulate { dir, files, rate, keep } => {
            println!("Creating {files} dummy documents in {} and starting a fake encryptor ({rate} files/s)...", dir.display());
            let r = simulate::run(&dir, files, rate, Duration::from_secs(60)).unwrap_or_else(|e| fail(e));
            println!("{}", serde_json::to_string_pretty(&r).unwrap());
            if r.stopped_by_agent {
                println!("PASS: the agent stopped the encryptor after {} of {} files.", r.files_encrypted, r.files_created);
            } else {
                println!("NOT STOPPED: the encryptor ran to the end. Is the agent running with a Pro licence, and is {} protected?", dir.display());
            }
            if !keep {
                simulate::cleanup(&dir);
            }
            if !r.stopped_by_agent {
                std::process::exit(2);
            }
        }
        Cmd::SimulateEncryptor { dir, rate } => simulate::encryptor(&dir, rate).unwrap_or_else(|e| fail(e)),
        Cmd::VerifySelf => match tamper::verify_self() {
            tamper::SelfCheck::Ok(s) => println!("OK: {s}"),
            tamper::SelfCheck::Unsigned => println!("Unsigned build: no attackguard-pro.manifest.json next to the binary."),
            tamper::SelfCheck::Modified(s) => fail(format!("MODIFIED: {s}")),
        },
    }
}

fn open_journal(data: &std::path::Path) -> journal::Journal {
    let key = attackguard_pro::crypto::DataKey::load_or_create(data).unwrap_or_else(|e| fail(format!("data key: {e} (run as administrator/root)")));
    journal::Journal::open(data, key).unwrap_or_else(|e| fail(e))
}

fn need_licence(data: &std::path::Path, f: &str) {
    let e = license::load(data);
    if !e.allows(f) {
        fail(format!("this needs an AttackGuard Pro licence with '{f}' ({})", e.status));
    }
}

fn print_licence(e: &license::Entitlements) {
    println!("Tier:      {}", e.tier);
    println!("Status:    {}", e.status);
    if let Some(l) = &e.licence {
        println!("Customer:  {}\nLicence:   {}\nMachines:  {}\nIssued:    {}", l.customer, l.licence_id, l.max_machines, l.issued);
    }
    println!("Features:  {}", if e.features.is_empty() { "detection and alerts only".into() } else { e.features.iter().cloned().collect::<Vec<_>>().join(", ") });
    if e.dev_key {
        println!("WARNING:   this build trusts the DEVELOPMENT licence key. Do not ship it to customers.");
    }
}

fn isolate_cmd(data: &std::path::Path, action: IsolateCmd) {
    match action {
        IsolateCmd::On { console_ip, port } => {
            need_licence(data, license::F_ISOLATE);
            let (ips, port) = if console_ip.is_empty() {
                match console::Link::load(data) {
                    Some(l) => (l.state.console_ips, l.state.console_port),
                    None => {
                        println!("Not enrolled and no --console-ip given: the machine will have NO network access except loopback.");
                        (vec![], port)
                    }
                }
            } else {
                (console_ip, port)
            };
            let s = isolate::isolate(data, &ips, port, "local command");
            println!("{} (backend: {}, allowed: {:?} tcp/{})", s.status(), s.backend, s.console_ips, s.port);
            if s.error.is_some() {
                std::process::exit(1);
            }
        }
        IsolateCmd::Off { password } => {
            tamper::check_password(data, password.as_deref()).unwrap_or_else(|e| fail(e));
            let s = isolate::release(data);
            println!("{}", s.status());
            if s.error.is_some() {
                std::process::exit(1);
            }
        }
        IsolateCmd::Status => {
            let s = isolate::load(data);
            println!("{}\n{}", s.status(), serde_json::to_string_pretty(&s).unwrap());
        }
    }
}

fn ctrlc_hook(stop: Arc<AtomicBool>) -> Result<(), ()> {
    #[cfg(unix)]
    unsafe {
        static mut STOP: Option<Arc<AtomicBool>> = None;
        extern "C" fn h(_: libc::c_int) {
            unsafe {
                #[allow(static_mut_refs)]
                if let Some(s) = &STOP {
                    s.store(true, std::sync::atomic::Ordering::SeqCst);
                }
            }
        }
        STOP = Some(stop);
        libc::signal(libc::SIGINT, h as *const () as usize);
        libc::signal(libc::SIGTERM, h as *const () as usize);
    }
    #[cfg(not(unix))]
    let _ = stop;
    Ok(())
}
