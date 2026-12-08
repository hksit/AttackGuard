//! Settings file (JSON) and the standard folders for each OS.
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub fn default_data_dir() -> PathBuf {
    if let Ok(d) = std::env::var("ATTACKGUARD_PRO_DATA") {
        return PathBuf::from(d);
    }
    if cfg!(windows) {
        let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
        PathBuf::from(base).join("AttackGuardPro")
    } else if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support/AttackGuardPro")
    } else {
        PathBuf::from("/var/lib/attackguard-pro")
    }
}

pub fn default_install_dir() -> PathBuf {
    if cfg!(windows) {
        let base = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        PathBuf::from(base).join("AttackGuardPro")
    } else if cfg!(target_os = "macos") {
        PathBuf::from("/Library/AttackGuardPro")
    } else {
        PathBuf::from("/opt/attackguard-pro")
    }
}

fn default_protected() -> Vec<PathBuf> {
    if cfg!(windows) {
        vec![PathBuf::from(r"C:\Users")]
    } else if cfg!(target_os = "macos") {
        vec![PathBuf::from("/Users")]
    } else {
        vec![PathBuf::from("/home"), PathBuf::from("/root"), PathBuf::from("/srv")]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Ransomware {
    pub enabled: bool,
    /// Seconds of activity looked at for each process.
    pub window_secs: u64,
    /// Files a single process must write/rename in the window before it is judged.
    pub min_files: usize,
    /// Entropy (bits/byte) above which a written file looks encrypted.
    pub entropy_threshold: f64,
    /// Share of judged files that must look encrypted.
    pub encrypted_ratio: f64,
    /// Kill the process (paid tier).
    pub kill: bool,
    /// Isolate the machine from the network after a ransomware kill (paid tier). Off by default.
    pub auto_isolate: bool,
    /// Programs that may write many high-entropy files (backup tools, compressors). Full paths or file names.
    pub allow_exes: Vec<String>,
    /// Plant decoy files in protected folders; any change to one is treated as ransomware.
    pub canaries: bool,
}

impl Default for Ransomware {
    fn default() -> Self {
        Ransomware {
            enabled: true,
            window_secs: 20,
            min_files: 12,
            entropy_threshold: 7.2,
            encrypted_ratio: 0.6,
            kill: true,
            auto_isolate: false,
            allow_exes: vec![],
            canaries: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub data_dir: PathBuf,
    pub install_dir: PathBuf,
    pub protected_paths: Vec<PathBuf>,
    pub ransomware: Ransomware,
    /// Alert on commands that destroy backups/shadow copies, and kill them (paid tier).
    pub block_backup_destruction: bool,
    /// Sensor to use: "auto" (best available), or "poll" (portable fallback).
    pub sensor: String,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            data_dir: default_data_dir(),
            install_dir: default_install_dir(),
            protected_paths: default_protected(),
            ransomware: Ransomware::default(),
            block_backup_destruction: true,
            sensor: "auto".into(),
        }
    }
}

impl Config {
    pub fn path(data_dir: &Path) -> PathBuf {
        data_dir.join("config.json")
    }

    /// Load `<data>/config.json`, or defaults if missing.
    pub fn load(data_dir: Option<&Path>) -> std::io::Result<Config> {
        let dd = data_dir.map(Path::to_path_buf).unwrap_or_else(default_data_dir);
        let p = Self::path(&dd);
        let mut c: Config = if p.exists() {
            serde_json::from_slice(&std::fs::read(&p).map_err(|e| std::io::Error::new(e.kind(), format!("{}: {e}", p.display())))?).map_err(|e| std::io::Error::other(format!("{}: {e}", p.display())))?
        } else {
            Config::default()
        };
        c.data_dir = dd;
        Ok(c)
    }

    pub fn save(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.data_dir)?;
        crate::crypto::restrict_dir(&self.data_dir);
        std::fs::write(Self::path(&self.data_dir), serde_json::to_vec_pretty(self)?)
    }

    /// Resolve symlinks in folder settings (macOS /tmp -> /private/tmp, /Users on a firmlink) so paths
    /// reported by the OS match.
    pub fn normalize(&mut self) {
        let canon = |p: &PathBuf| std::fs::canonicalize(p).map(|c| strip_verbatim(&c)).unwrap_or_else(|_| p.clone());
        self.protected_paths = self.protected_paths.iter().map(canon).collect();
        self.install_dir = canon(&self.install_dir);
        self.data_dir = canon(&self.data_dir);
    }

    pub fn is_protected(&self, p: &Path) -> bool {
        self.protected_paths.iter().any(|root| p.starts_with(root))
    }
}

/// Windows canonicalize() returns \\?\C:\..., which never matches paths from ETW; drop the prefix.
fn strip_verbatim(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC") => PathBuf::from(rest),
        _ => p.to_path_buf(),
    }
}
