//! Windows sensor: ETW real-time session with the kernel process, file and network providers.
//! Needs the service to run as SYSTEM or an administrator. No kernel driver is installed.
use crate::config::Config;
use crate::event::{Event, EventKind};
use ferrisetw::parser::{Parser, Pointer};
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{stop_trace_by_name, UserTrace};
use ferrisetw::EventRecord;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

const SESSION: &str = "AttackGuardPro";
const KERNEL_PROCESS: &str = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716";
const KERNEL_FILE: &str = "edd08927-9cc4-4e65-b970-c2560fb5c289";
const KERNEL_NETWORK: &str = "7dd42a49-5329-4832-8dfd-43d979153a88";

/// \Device\HarddiskVolume3\Users\x -> C:\Users\x
fn dos_devices() -> Vec<(String, String)> {
    let mut out = vec![];
    for l in b'A'..=b'Z' {
        let drive = format!("{}:", l as char);
        let mut buf = vec![0u16; 1024];
        let wide: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
        let n = unsafe { QueryDosDeviceW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if n > 0 {
            let end = buf.iter().position(|&c| c == 0).unwrap_or(0);
            out.push((String::from_utf16_lossy(&buf[..end]), drive));
        }
    }
    out
}

#[link(name = "kernel32")]
extern "system" {
    fn QueryDosDeviceW(lpdevicename: *const u16, lptargetpath: *mut u16, ucchmax: u32) -> u32;
}

fn to_dos(p: &str, map: &[(String, String)]) -> PathBuf {
    for (dev, drive) in map {
        if let Some(rest) = p.strip_prefix(dev.as_str()) {
            return PathBuf::from(format!("{drive}{rest}"));
        }
    }
    PathBuf::from(p)
}

pub fn start(cfg: &Config, tx: Sender<Event>) -> Vec<String> {
    let _ = stop_trace_by_name(SESSION); // a session left over from a crash
    let devmap = Arc::new(dos_devices());
    let mut out = vec![];

    let txp = tx.clone();
    let proc_cb = move |r: &EventRecord, sl: &SchemaLocator| {
        let Ok(schema) = sl.event_schema(r) else { return };
        let p = Parser::create(r, &schema);
        match r.event_id() {
            1 => {
                let pid: u32 = p.try_parse("ProcessID").unwrap_or(0);
                let ppid: u32 = p.try_parse("ParentProcessID").unwrap_or(0);
                let image: String = p.try_parse("ImageName").unwrap_or_default();
                // the command line is not in the event; read it now (the process is suspended at this point
                // only for a moment, so very short-lived processes may already be gone)
                let (exe, cmdline) = crate::respond::describe(pid);
                let exe = if exe.starts_with("pid ") { image } else { exe };
                let _ = txp.send(Event::new(pid, EventKind::ProcessStart { exe, cmdline, ppid }));
            }
            2 => {
                let pid: u32 = p.try_parse("ProcessID").unwrap_or(0);
                let _ = txp.send(Event::new(pid, EventKind::ProcessExit));
            }
            _ => {}
        }
    };
    let procs = Provider::by_guid(KERNEL_PROCESS).any(0x10).add_callback(proc_cb).build();

    // Kernel-File: 12 Create (name<->FileObject), 16 Write, 13 Cleanup, 14 Close, 26 DeletePath, 27 RenamePath
    let names: Arc<Mutex<HashMap<usize, String>>> = Default::default();
    let written: Arc<Mutex<HashMap<usize, u32>>> = Default::default();
    let txf = tx.clone();
    let cfgf = cfg.clone();
    let dm = devmap.clone();
    let debug = std::env::var_os("ATTACKGUARD_PRO_DEBUG").is_some();
    let file_cb = move |r: &EventRecord, sl: &SchemaLocator| {
        let Ok(schema) = sl.event_schema(r) else { return };
        let p = Parser::create(r, &schema);
        let pid = r.process_id();
        let me = std::process::id();
        if pid == me {
            return;
        }
        match r.event_id() {
            12 | 30 => {
                if let (Ok(fo), Ok(name)) = (p.try_parse::<Pointer>("FileObject"), p.try_parse::<String>("FileName")) {
                    let path = to_dos(&name, &dm);
                    if cfgf.is_protected(&path) || path.starts_with(&cfgf.install_dir) || path.starts_with(&cfgf.data_dir) {
                        let mut n = names.lock().unwrap();
                        if n.len() > 200_000 { n.clear(); }
                        n.insert(*fo, path.display().to_string());
                        drop(n);
                        // CreateOptions high byte = disposition. Supersede/create/overwrite(-if) replace the
                        // content even if the (cached) write is later issued by the system on our behalf.
                        let opts = p.try_parse::<u32>("CreateOptions");
                        let disp = opts.as_ref().map(|o| o >> 24).unwrap_or(1);
                        let overwrite = r.event_id() == 30 || matches!(disp, 0 | 2 | 4 | 5);
                        if overwrite {
                            written.lock().unwrap().insert(*fo, pid);
                        }
                        let guarded = path.starts_with(&cfgf.install_dir) || path.ends_with("config.json") && path.starts_with(&cfgf.data_dir)
                            || path.ends_with("license.json") && path.starts_with(&cfgf.data_dir) || path.starts_with(cfgf.data_dir.join("keys"));
                        if debug && guarded {
                            eprintln!("[etw] id={} pid={pid} {} CreateOptions={opts:?}", r.event_id(), path.display());
                        }
                        // replacing the agent's own files is reported at once, not at close
                        if guarded && overwrite {
                            let _ = txf.send(Event::new(pid, EventKind::FileWrite { path: path.clone(), entropy: None }));
                        }
                    }
                }
            }
            16 => {
                if let Ok(fo) = p.try_parse::<Pointer>("FileObject") {
                    let name = names.lock().unwrap().get(&*fo).cloned();
                    if let Some(name) = name {
                        if debug && (name.ends_with("config.json") || name.ends_with("license.json")) {
                            eprintln!("[etw] write pid={pid} {name}");
                        }
                        // the first user-mode writer owns the change; later writes by the system cache manager
                        // (pid 4) or scanners must not take the blame
                        if pid > 4 {
                            written.lock().unwrap().entry(*fo).or_insert(pid);
                        }
                    }
                }
            }
            13 => {
                // Cleanup = the writer closed its handle. Report now: the Close (14) of a cached file can come
                // much later, when the cache manager lets go of it.
                if let Ok(fo) = p.try_parse::<Pointer>("FileObject") {
                    let name = names.lock().unwrap().get(&*fo).cloned();
                    if let Some(name) = name {
                        if let Some(wpid) = written.lock().unwrap().remove(&*fo) {
                            let _ = txf.send(Event::new(wpid, EventKind::FileWrite { path: PathBuf::from(name), entropy: None }));
                        }
                    }
                }
            }
            14 => {
                if let Ok(fo) = p.try_parse::<Pointer>("FileObject") {
                    let name = names.lock().unwrap().remove(&*fo);
                    if let (Some(name), Some(wpid)) = (name, written.lock().unwrap().remove(&*fo)) {
                        let _ = txf.send(Event::new(wpid, EventKind::FileWrite { path: PathBuf::from(name), entropy: None }));
                    }
                }
            }
            26 => {
                if let Ok(fp) = p.try_parse::<String>("FilePath") {
                    let path = to_dos(&fp, &dm);
                    if cfgf.is_protected(&path) || path.starts_with(&cfgf.install_dir) || path.starts_with(&cfgf.data_dir) {
                        let _ = txf.send(Event::new(pid, EventKind::FileDelete { path }));
                    }
                }
            }
            27 => {
                // RenamePath carries the OLD path; the new name is reported by a following Create. We record
                // the old path with a placeholder target so extension changes are still visible via the Create.
                if let (Ok(fo), Ok(fp)) = (p.try_parse::<Pointer>("FileObject"), p.try_parse::<String>("FilePath")) {
                    let from = to_dos(&fp, &dm);
                    if cfgf.is_protected(&from) || from.starts_with(&cfgf.install_dir) || from.starts_with(&cfgf.data_dir) {
                        let to = names.lock().unwrap().get(&*fo).map(PathBuf::from).unwrap_or_else(|| from.clone());
                        let _ = txf.send(Event::new(pid, EventKind::FileRename { from, to }));
                    }
                }
            }
            _ => {}
        }
    };
    // keywords: FILENAME 0x10 | FILEIO 0x20 | CREATE 0x80 | WRITE 0x200 | DELETE_PATH 0x400 | RENAME_PATH 0x800 | CREATE_NEW 0x1000
    let files = Provider::by_guid(KERNEL_FILE).any(0x10 | 0x20 | 0x80 | 0x200 | 0x400 | 0x800 | 0x1000).add_callback(file_cb).build();

    let txn = tx.clone();
    let net_cb = move |r: &EventRecord, sl: &SchemaLocator| {
        let id = r.event_id();
        if id != 12 && id != 28 {
            return; // TCP connect v4 / v6
        }
        let Ok(schema) = sl.event_schema(r) else { return };
        let p = Parser::create(r, &schema);
        let pid: u32 = p.try_parse("PID").unwrap_or(r.process_id());
        let Ok(daddr) = p.try_parse::<std::net::IpAddr>("daddr") else { return };
        let dport: u16 = p.try_parse::<u16>("dport").map(u16::from_be).unwrap_or(0);
        if daddr.is_loopback() {
            return;
        }
        let _ = txn.send(Event::new(pid, EventKind::NetConnect { addr: daddr.to_string(), port: dport }));
    };
    let net = Provider::by_guid(KERNEL_NETWORK).any(0x10).add_callback(net_cb).build();

    match UserTrace::new().named(SESSION.to_string()).enable(procs).enable(files).enable(net).start_and_process() {
        Ok(trace) => {
            // keep the session for the life of the process
            std::mem::forget(trace);
            out.push("processes: ETW Microsoft-Windows-Kernel-Process".into());
            out.push("files: ETW Microsoft-Windows-Kernel-File (write/rename/delete)".into());
            out.push("network: ETW Microsoft-Windows-Kernel-Network (TCP connect)".into());
        }
        Err(e) => eprintln!("[attackguard-pro] ETW session could not start (run as administrator/SYSTEM): {e:?}"),
    }
    out
}

pub fn stop() {
    let _ = stop_trace_by_name(SESSION);
}
