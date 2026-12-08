//! Tamper protection: an uninstall/maintenance password, locking the agent's files, checking that the
//! running binary is the one the vendor signed, and a maintenance window for upgrades.
//!
//! Limits (stated plainly in the manual): an administrator/root can always defeat local protections given
//! enough effort, because the agent does not ship a kernel driver. These measures stop casual and scripted
//! tampering, make every attempt raise a critical alert, and the console flags a machine that goes silent.
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

fn hash_path(data_dir: &Path) -> PathBuf {
    data_dir.join("keys").join("protect.hash")
}
fn maint_path(data_dir: &Path) -> PathBuf {
    data_dir.join("maintenance-until")
}

pub fn set_password(data_dir: &Path, pw: &str) -> Result<(), String> {
    if pw.len() < 10 {
        return Err("use at least 10 characters".into());
    }
    let salt = SaltString::generate(&mut rand::rngs::OsRng);
    let h = Argon2::default().hash_password(pw.as_bytes(), &salt).map_err(|e| e.to_string())?.to_string();
    std::fs::create_dir_all(data_dir.join("keys")).map_err(|e| e.to_string())?;
    crate::crypto::write_private(&hash_path(data_dir), h.as_bytes()).map_err(|e| e.to_string())
}

pub fn has_password(data_dir: &Path) -> bool {
    hash_path(data_dir).exists()
}

pub fn check_password(data_dir: &Path, pw: Option<&str>) -> Result<(), String> {
    let Ok(h) = std::fs::read_to_string(hash_path(data_dir)) else { return Ok(()) };
    let pw = pw.ok_or("this machine is protected: give the uninstall password with --password")?;
    let parsed = PasswordHash::new(&h).map_err(|_| "protect.hash is damaged")?;
    Argon2::default().verify_password(pw.as_bytes(), &parsed).map_err(|_| "wrong password".to_string())
}

/// Maintenance window: tamper alerts/kills are paused while an admin upgrades or uninstalls.
pub fn start_maintenance(data_dir: &Path, minutes: i64) -> std::io::Result<()> {
    let until = chrono::Utc::now() + chrono::Duration::minutes(minutes);
    std::fs::write(maint_path(data_dir), until.to_rfc3339())
}
pub fn end_maintenance(data_dir: &Path) {
    let _ = std::fs::remove_file(maint_path(data_dir));
}
pub fn in_maintenance(data_dir: &Path) -> bool {
    std::fs::read_to_string(maint_path(data_dir))
        .ok()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s.trim()).ok())
        .is_some_and(|t| t > chrono::Utc::now())
}

/// Files that are locked against change.
pub fn protected_files(install_dir: &Path, data_dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(install_dir).map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect()).unwrap_or_default();
    for f in ["config.json", "license.json"] {
        if data_dir.join(f).exists() {
            v.push(data_dir.join(f));
        }
    }
    v
}

/// Lock (true) or unlock (false) files. Returns (path, result) per file.
pub fn set_locked(files: &[PathBuf], lock: bool) -> Vec<(PathBuf, Result<(), String>)> {
    files.iter().map(|f| (f.clone(), lock_one(f, lock))).collect()
}

#[cfg(target_os = "linux")]
fn lock_one(p: &Path, lock: bool) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;
    const FS_IOC_GETFLAGS: libc::c_ulong = 0x8008_6601;
    const FS_IOC_SETFLAGS: libc::c_ulong = 0x4008_6602;
    const FS_IMMUTABLE_FL: libc::c_long = 0x10;
    let f = std::fs::File::open(p).map_err(|e| e.to_string())?;
    let mut flags: libc::c_long = 0;
    if unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_GETFLAGS as _, &mut flags) } != 0 {
        return Err(format!("filesystem does not support the immutable flag: {}", std::io::Error::last_os_error()));
    }
    flags = if lock { flags | FS_IMMUTABLE_FL } else { flags & !FS_IMMUTABLE_FL };
    if unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_SETFLAGS as _, &flags) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn lock_one(p: &Path, lock: bool) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::stat(c.as_ptr(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    const SF_IMMUTABLE: u32 = 0x0002_0000;
    let flags = if lock { st.st_flags | SF_IMMUTABLE } else { st.st_flags & !SF_IMMUTABLE };
    if unsafe { libc::chflags(c.as_ptr(), flags as _) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(())
}

#[cfg(windows)]
fn lock_one(p: &Path, lock: bool) -> Result<(), String> {
    // Locked: owned by SYSTEM, read-only for Administrators and Users, full control only for SYSTEM (the
    // service). An administrator must first take ownership back, which 'protect unlock' does after the password.
    let steps: Vec<Vec<&str>> = if lock {
        vec![vec!["/setowner", "*S-1-5-18"],
             vec!["/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:RX", "*S-1-5-32-545:RX"]]
    } else {
        vec![vec!["/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F"]]
    };
    if !lock {
        // administrators may always take ownership back (SeTakeOwnershipPrivilege)
        let o = std::process::Command::new("takeown").arg("/F").arg(p).arg("/A").output().map_err(|e| e.to_string())?;
        if !o.status.success() {
            return Err(format!("takeown: {}", String::from_utf8_lossy(&o.stdout).trim()));
        }
    }
    for a in steps {
        let o = std::process::Command::new("icacls").arg(p).args(&a).output().map_err(|e| e.to_string())?;
        if !o.status.success() {
            return Err(format!("icacls {}: {}{}", a.join(" "), String::from_utf8_lossy(&o.stdout).trim(), String::from_utf8_lossy(&o.stderr).trim()));
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ signed release manifest
#[derive(Serialize, Deserialize)]
pub struct Manifest {
    pub file: String,
    pub sha256: String,
    pub version: String,
    pub signature: String,
}

pub fn manifest_path(exe: &Path) -> PathBuf {
    exe.with_file_name("attackguard-pro.manifest.json")
}

pub fn sign_release(sk: &ed25519_dalek::SigningKey, binary: &Path) -> Result<Manifest, String> {
    use ed25519_dalek::Signer;
    let sha = crate::crypto::sha256_file(binary).map_err(|e| e.to_string())?;
    let msg = format!("attackguard-pro|{}|{sha}", env!("CARGO_PKG_VERSION"));
    let sig = sk.sign(msg.as_bytes());
    Ok(Manifest {
        file: binary.file_name().unwrap().to_string_lossy().into(),
        sha256: sha,
        version: env!("CARGO_PKG_VERSION").into(),
        signature: base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()),
    })
}

#[derive(Debug, PartialEq)]
pub enum SelfCheck {
    Ok(String),
    Unsigned,
    Modified(String),
}

pub fn verify_self_with(exe: &Path, key: &ed25519_dalek::VerifyingKey) -> SelfCheck {
    use ed25519_dalek::Verifier;
    let Ok(raw) = std::fs::read(manifest_path(exe)) else { return SelfCheck::Unsigned };
    let Ok(m) = serde_json::from_slice::<Manifest>(&raw) else { return SelfCheck::Modified("manifest is damaged".into()) };
    let Ok(sha) = crate::crypto::sha256_file(exe) else { return SelfCheck::Modified("cannot read own binary".into()) };
    if sha != m.sha256 {
        return SelfCheck::Modified(format!("binary hash {} does not match the signed release {}", &sha[..16], &m.sha256[..16]));
    }
    let msg = format!("attackguard-pro|{}|{}", m.version, m.sha256);
    let ok = base64::engine::general_purpose::STANDARD.decode(&m.signature).ok()
        .and_then(|s| ed25519_dalek::Signature::from_slice(&s).ok())
        .is_some_and(|s| key.verify(msg.as_bytes(), &s).is_ok());
    if ok { SelfCheck::Ok(format!("signed release {} ({}…)", m.version, &sha[..16])) } else { SelfCheck::Modified("release signature is not valid".into()) }
}

pub fn verify_self() -> SelfCheck {
    let key = crate::license::vendor_key_pub();
    match std::env::current_exe() {
        Ok(exe) => verify_self_with(&exe, &key),
        Err(e) => SelfCheck::Modified(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn password_and_manifest() {
        let d = tempfile::tempdir().unwrap();
        assert!(check_password(d.path(), None).is_ok(), "no password set = open");
        assert!(set_password(d.path(), "short").is_err());
        set_password(d.path(), "correct horse battery").unwrap();
        assert!(check_password(d.path(), None).is_err());
        assert!(check_password(d.path(), Some("wrong password!")).is_err());
        assert!(check_password(d.path(), Some("correct horse battery")).is_ok());

        let sk = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
        let bin = d.path().join("attackguard-pro");
        std::fs::write(&bin, b"binary v1").unwrap();
        assert_eq!(verify_self_with(&bin, &sk.verifying_key()), SelfCheck::Unsigned);
        let m = sign_release(&sk, &bin).unwrap();
        std::fs::write(manifest_path(&bin), serde_json::to_vec(&m).unwrap()).unwrap();
        assert!(matches!(verify_self_with(&bin, &sk.verifying_key()), SelfCheck::Ok(_)));
        std::fs::write(&bin, b"binary v1 patched").unwrap();
        assert!(matches!(verify_self_with(&bin, &sk.verifying_key()), SelfCheck::Modified(_)));
    }
    #[test]
    fn maintenance_window() {
        let d = tempfile::tempdir().unwrap();
        assert!(!in_maintenance(d.path()));
        start_maintenance(d.path(), 5).unwrap();
        assert!(in_maintenance(d.path()));
        end_maintenance(d.path());
        assert!(!in_maintenance(d.path()));
    }
}
