//! OS telemetry sensors. Each sends `Event`s down a channel.
//!
//! * Linux: fanotify (file writes, renames, deletes, with the process id) + the kernel process connector
//!   (exec/exit), and /proc/net for outbound connections. No kernel module needed.
//! * Windows: ETW kernel providers (Kernel-Process, Kernel-File, Kernel-Network). No driver needed.
//! * macOS: Apple Endpoint Security (needs Apple's endpoint-security entitlement on the signed build).
//! * Fallback everywhere: polling (process list, changed files in protected folders, attributed to the
//!   process with the most disk writes). Used when the native sensor is not available.
use crate::config::Config;
use crate::event::Event;
use std::sync::mpsc::Sender;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod poll;
#[cfg(windows)]
pub mod windows;

/// Start the best sensors for this OS. Returns a description of what is running, one line per sensor.
pub fn start(cfg: &Config, tx: Sender<Event>) -> Vec<String> {
    let mut active = vec![];
    if cfg.sensor != "poll" {
        #[cfg(target_os = "linux")]
        active.extend(linux::start(cfg, tx.clone()));
        #[cfg(windows)]
        active.extend(windows::start(cfg, tx.clone()));
        #[cfg(target_os = "macos")]
        active.extend(macos::start(cfg, tx.clone()));
    }
    let have_files = active.iter().any(|a| a.starts_with("files:"));
    let have_procs = active.iter().any(|a| a.starts_with("processes:"));
    let have_net = active.iter().any(|a| a.starts_with("network:"));
    #[allow(unused_mut)]
    let mut attr: Option<poll::Attributor> = None;
    #[cfg(target_os = "macos")]
    if !have_files {
        if let Some((a, desc)) = macos::fs_usage_attributor(cfg) {
            attr = Some(a);
            active.push(desc);
        }
    }
    active.extend(poll::start(cfg, tx, !have_procs, !have_files, !have_net, attr));
    active
}
