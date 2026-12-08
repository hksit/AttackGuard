//! Telemetry events produced by the OS sensors and the alerts produced from them.
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq)]
pub enum EventKind {
    /// A new process started.
    ProcessStart { exe: String, cmdline: String, ppid: u32 },
    ProcessExit,
    /// A file was written and closed. `entropy` is the Shannon entropy (bits/byte) of its first block,
    /// when the sensor could sample it.
    FileWrite { path: PathBuf, entropy: Option<f64> },
    FileRename { from: PathBuf, to: PathBuf },
    FileDelete { path: PathBuf },
    /// An outbound connection was made.
    NetConnect { addr: String, port: u16 },
}

#[derive(Debug, Clone)]
pub struct Event {
    pub pid: u32,
    /// The process id is a best guess (polling sensor), not reported by the OS. Never kill on a guess.
    pub guessed: bool,
    pub kind: EventKind,
    pub at: std::time::Instant,
}

impl Event {
    pub fn new(pid: u32, kind: EventKind) -> Self {
        Event { pid, kind, at: std::time::Instant::now(), guessed: false }
    }
}

/// An alert, in the same shape the AttackGuard Console accepts from the Python agent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Alert {
    #[serde(default)]
    pub id: u64,
    pub ts: String,
    pub rule: String,
    pub severity: String,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    pub title: String,
    pub detail: String,
    #[serde(default)]
    pub mitre: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub evidence: String,
}

impl Alert {
    pub fn new(rule: &str, severity: &str, title: impl Into<String>, detail: impl Into<String>, mitre: &str) -> Self {
        Alert {
            id: 0,
            ts: now_iso(),
            rule: rule.into(),
            severity: severity.into(),
            ip: None,
            user: None,
            title: title.into(),
            detail: detail.into(),
            mitre: mitre.into(),
            source: "attackguard-pro".into(),
            evidence: String::new(),
        }
    }
}

pub fn now_iso() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S+00:00").to_string()
}
