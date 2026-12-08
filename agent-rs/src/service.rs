//! Install / uninstall as an OS service (systemd, launchd, Windows Service Control Manager).
use crate::config::Config;
use std::path::Path;
#[cfg(not(windows))]
use std::path::PathBuf;
use std::process::Command;

pub const SERVICE: &str = if cfg!(windows) { "AttackGuardPro" } else if cfg!(target_os = "macos") { "com.attackguard.pro" } else { "attackguard-pro" };

fn sh(cmd: &str, args: &[&str]) -> Result<String, String> {
    let o = Command::new(cmd).args(args).output().map_err(|e| format!("{cmd}: {e}"))?;
    let out = String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr);
    if o.status.success() { Ok(out) } else { Err(format!("{cmd} {}: {}", args.join(" "), out.trim())) }
}

pub fn exe_name() -> &'static str {
    if cfg!(windows) { "attackguard-pro.exe" } else { "attackguard-pro" }
}

/// Copy this binary into place, write a default config, register and start the service.
pub fn install(cfg: &Config) -> Result<Vec<String>, String> {
    let mut log = vec![];
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&cfg.install_dir).map_err(|e| format!("{}: {e}", cfg.install_dir.display()))?;
    let dest = cfg.install_dir.join(exe_name());
    // unlock a previous version first (upgrade)
    crate::tamper::set_locked(&crate::tamper::protected_files(&cfg.install_dir, &cfg.data_dir), false);
    if me != dest {
        let _ = stop_service();
        std::fs::copy(&me, &dest).map_err(|e| format!("copy to {}: {e}", dest.display()))?;
        let man = crate::tamper::manifest_path(&me);
        if man.exists() {
            let _ = std::fs::copy(&man, crate::tamper::manifest_path(&dest));
        }
    }
    log.push(format!("installed {}", dest.display()));
    std::fs::create_dir_all(&cfg.data_dir).map_err(|e| e.to_string())?;
    crate::crypto::restrict_dir(&cfg.data_dir);
    if !Config::path(&cfg.data_dir).exists() {
        cfg.save().map_err(|e| e.to_string())?;
        log.push(format!("wrote {}", Config::path(&cfg.data_dir).display()));
    }
    log.push(register(&dest)?);
    Ok(log)
}

pub fn uninstall(cfg: &Config, purge: bool) -> Result<Vec<String>, String> {
    let mut log = vec![];
    crate::tamper::start_maintenance(&cfg.data_dir, 15).ok();
    let iso = crate::isolate::load(&cfg.data_dir);
    if iso.isolated {
        log.push(format!("isolation: {}", crate::isolate::release(&cfg.data_dir).status()));
    }
    let files = crate::tamper::protected_files(&cfg.install_dir, &cfg.data_dir);
    crate::tamper::set_locked(&files, false);
    log.push(unregister().unwrap_or_else(|e| format!("service: {e}")));
    crate::detect::remove_canaries(cfg);
    log.push("removed decoy files".into());
    if cfg.install_dir.exists() {
        // on Windows the running exe cannot delete itself; schedule removal
        if let Err(e) = std::fs::remove_dir_all(&cfg.install_dir) {
            log.push(format!("could not remove {} now ({e}); delete it after reboot", cfg.install_dir.display()));
        } else {
            log.push(format!("removed {}", cfg.install_dir.display()));
        }
    }
    if purge {
        crate::console::Link::leave(&cfg.data_dir);
        std::fs::remove_dir_all(&cfg.data_dir).map_err(|e| e.to_string())?;
        log.push(format!("removed {} (alerts, keys, licence)", cfg.data_dir.display()));
    } else {
        crate::tamper::end_maintenance(&cfg.data_dir);
        log.push(format!("kept {} (use --purge to remove alerts, keys and licence)", cfg.data_dir.display()));
    }
    Ok(log)
}

// ------------------------------------------------------------------------------------------ Linux
#[cfg(target_os = "linux")]
fn unit_path() -> PathBuf {
    PathBuf::from("/etc/systemd/system/attackguard-pro.service")
}

#[cfg(target_os = "linux")]
fn register(exe: &Path) -> Result<String, String> {
    let unit = format!("[Unit]\nDescription=AttackGuard Pro agent (ransomware protection, telemetry)\n\
        After=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart={} run\n\
        Restart=always\nRestartSec=2\n# the agent must outlive a 'systemctl kill' of its children\nKillMode=process\n\
        OOMScoreAdjust=-900\nNice=-5\n\n[Install]\nWantedBy=multi-user.target\n", exe.display());
    std::fs::write(unit_path(), unit).map_err(|e| e.to_string())?;
    sh("systemctl", &["daemon-reload"])?;
    sh("systemctl", &["enable", "--now", SERVICE])?;
    Ok("systemd service attackguard-pro enabled and started (Restart=always)".into())
}

#[cfg(target_os = "linux")]
fn stop_service() -> Result<String, String> {
    sh("systemctl", &["stop", SERVICE])
}

#[cfg(target_os = "linux")]
fn unregister() -> Result<String, String> {
    let _ = sh("systemctl", &["disable", "--now", SERVICE]);
    let _ = std::fs::remove_file(unit_path());
    let _ = sh("systemctl", &["daemon-reload"]);
    Ok("systemd service removed".into())
}

// ------------------------------------------------------------------------------------------ macOS
#[cfg(target_os = "macos")]
fn plist_path() -> PathBuf {
    PathBuf::from("/Library/LaunchDaemons/com.attackguard.pro.plist")
}

#[cfg(target_os = "macos")]
fn register(exe: &Path) -> Result<String, String> {
    let plist = format!(r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.attackguard.pro</string>
  <key>ProgramArguments</key><array><string>{}</string><string>run</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/Library/Logs/attackguard-pro.log</string>
</dict></plist>
"#, exe.display());
    std::fs::write(plist_path(), plist).map_err(|e| e.to_string())?;
    let _ = sh("launchctl", &["bootout", "system/com.attackguard.pro"]);
    sh("launchctl", &["bootstrap", "system", &plist_path().display().to_string()])?;
    Ok("launchd daemon com.attackguard.pro loaded (KeepAlive)".into())
}

#[cfg(target_os = "macos")]
fn stop_service() -> Result<String, String> {
    sh("launchctl", &["bootout", "system/com.attackguard.pro"])
}

#[cfg(target_os = "macos")]
fn unregister() -> Result<String, String> {
    let _ = sh("launchctl", &["bootout", "system/com.attackguard.pro"]);
    let _ = std::fs::remove_file(plist_path());
    Ok("launchd daemon removed".into())
}

// ---------------------------------------------------------------------------------------- Windows
#[cfg(windows)]
fn register(exe: &Path) -> Result<String, String> {
    use std::ffi::OsString;
    use windows_service::service::{ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceType};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
        .map_err(|e| format!("service manager (run as Administrator): {e}"))?;
    if let Ok(s) = m.open_service(SERVICE, ServiceAccess::QUERY_STATUS) {
        drop(s);
        let _ = unregister();
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    let info = ServiceInfo {
        name: OsString::from(SERVICE),
        display_name: OsString::from("AttackGuard Pro"),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.to_path_buf(),
        launch_arguments: vec![OsString::from("service")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let s = m.create_service(&info, ServiceAccess::START | ServiceAccess::CHANGE_CONFIG).map_err(|e| e.to_string())?;
    let _ = s.set_description("Ransomware protection, deep telemetry and isolation (AttackGuard paid tier)");
    drop(s);
    // restart on failure, and only SYSTEM may stop or delete the service (admins keep read/start/WRITE_DAC
    // so the signed uninstaller can restore the default before removing it)
    let _ = sh("sc.exe", &["failure", SERVICE, "reset=", "86400", "actions=", "restart/2000/restart/2000/restart/5000"]);
    let _ = sh("sc.exe", &["sdset", SERVICE, "D:(A;;CCLCSWRPWPDTLOCRRCSDWDWO;;;SY)(A;;CCLCSWRPLORCWD;;;BA)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)"]);
    sh("sc.exe", &["start", SERVICE])?;
    Ok("Windows service AttackGuardPro created (LocalSystem, auto start, restart on failure, stop restricted to SYSTEM)".into())
}

#[cfg(windows)]
fn stop_service() -> Result<String, String> {
    let _ = sh("sc.exe", &["sdset", SERVICE, "D:(A;;CCLCSWRPWPDTLOCRRCSDWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"]);
    sh("sc.exe", &["stop", SERVICE])
}

#[cfg(windows)]
fn unregister() -> Result<String, String> {
    let _ = stop_service();
    std::thread::sleep(std::time::Duration::from_secs(2));
    sh("sc.exe", &["delete", SERVICE])?;
    Ok("Windows service removed".into())
}

#[cfg(windows)]
pub mod win {
    //! Entry point when started by the Service Control Manager (`attackguard-pro service`).
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use windows_service::service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType};
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    define_windows_service!(ffi_main, service_main);

    pub fn dispatch() -> Result<(), String> {
        service_dispatcher::start(super::SERVICE, ffi_main).map_err(|e| e.to_string())
    }

    fn service_main(_args: Vec<std::ffi::OsString>) {
        let stop = Arc::new(AtomicBool::new(false));
        let s2 = stop.clone();
        let handler = move |c| match c {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                s2.store(true, Ordering::SeqCst);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let Ok(h) = service_control_handler::register(super::SERVICE, handler) else { return };
        let st = |state, accept| ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(5),
            process_id: None,
        };
        let _ = h.set_service_status(st(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN));
        if let Ok(cfg) = crate::config::Config::load(None) {
            let _ = crate::engine::run(cfg, crate::engine::Options { stop, run_for: None, verbose: false });
        }
        let _ = h.set_service_status(st(ServiceState::Stopped, ServiceControlAccept::empty()));
    }
}
