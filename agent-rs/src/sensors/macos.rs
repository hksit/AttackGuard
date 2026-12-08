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
