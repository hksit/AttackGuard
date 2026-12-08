//! Encryption of local data at rest (XChaCha20-Poly1305) and the machine key that protects it.
//!
//! The 256-bit data key is created on first use. On Windows it is stored wrapped with DPAPI (machine scope);
//! on Linux/macOS it is stored in a file only root can read. Either way the folder is locked to
//! administrators/root. This protects copies of the data folder, backups and other users; it does not
//! protect against someone who already has admin/root on the running machine.
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use std::path::Path;

pub struct DataKey(XChaCha20Poly1305);

impl DataKey {
    pub fn from_bytes(k: &[u8; 32]) -> Self {
        DataKey(XChaCha20Poly1305::new(k.into()))
    }

    /// Load the machine data key from `<data>/keys/local.key`, creating it if needed.
    pub fn load_or_create(data_dir: &Path) -> std::io::Result<Self> {
        let dir = data_dir.join("keys");
        std::fs::create_dir_all(&dir)?;
        restrict_dir(data_dir);
        restrict_dir(&dir);
        let p = dir.join("local.key");
        if p.exists() {
            let raw = unwrap_key(&std::fs::read(&p)?)?;
            if raw.len() != 32 {
                return Err(std::io::Error::other("local.key is damaged"));
            }
            let mut k = [0u8; 32];
            k.copy_from_slice(&raw);
            return Ok(Self::from_bytes(&k));
        }
        let mut k = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut k);
        write_private(&p, &wrap_key(&k)?)?;
        Ok(Self::from_bytes(&k))
    }

    /// nonce(24) || ciphertext+tag
    pub fn seal(&self, plain: &[u8], aad: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut nonce);
        let ct = self.0.encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad }).expect("encrypt");
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ct);
        out
    }

    pub fn open(&self, sealed: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        if sealed.len() < 24 + 16 {
            return None;
        }
        self.0.decrypt(XNonce::from_slice(&sealed[..24]), Payload { msg: &sealed[24..], aad }).ok()
    }
}

/// Write a secret file that only the owner (root / SYSTEM / Administrators) can read.
pub fn write_private(p: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = p.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp, data)?;
    }
    std::fs::rename(&tmp, p)?;
    restrict_file(p);
    Ok(())
}

/// Folder readable only by root/admins (best effort).
pub fn restrict_dir(p: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("icacls")
            .arg(p)
            .args(["/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/Q"])
            .output();
    }
}

pub fn restrict_file(p: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("icacls")
            .arg(p)
            .args(["/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F", "/Q"])
            .output();
    }
}

#[cfg(not(windows))]
fn wrap_key(k: &[u8]) -> std::io::Result<Vec<u8>> {
    Ok(k.to_vec())
}
#[cfg(not(windows))]
fn unwrap_key(k: &[u8]) -> std::io::Result<Vec<u8>> {
    Ok(k.to_vec())
}

#[cfg(windows)]
fn wrap_key(k: &[u8]) -> std::io::Result<Vec<u8>> {
    dpapi(k, true)
}
#[cfg(windows)]
fn unwrap_key(k: &[u8]) -> std::io::Result<Vec<u8>> {
    dpapi(k, false)
}

#[cfg(windows)]
fn dpapi(data: &[u8], protect: bool) -> std::io::Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    let flags = CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE;
    let ok = unsafe {
        if protect {
            CryptProtectData(&input, std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null(), flags, &mut out)
        } else {
            CryptUnprotectData(&input, std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null(), flags, &mut out)
        }
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let v = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec() };
    unsafe { LocalFree(out.pbData as _) };
    Ok(v)
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(data))
}

pub fn sha256_file(p: &Path) -> std::io::Result<String> {
    use sha2::Digest;
    use std::io::Read;
    let mut f = std::fs::File::open(p)?;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn seal_open_roundtrip_and_tamper() {
        let d = tempfile::tempdir().unwrap();
        let k = DataKey::load_or_create(d.path()).unwrap();
        let s = k.seal(b"secret alert", b"aad1");
        assert_eq!(k.open(&s, b"aad1").unwrap(), b"secret alert");
        assert!(k.open(&s, b"aad2").is_none(), "wrong AAD must fail");
        let mut t = s.clone();
        let last = t.len() - 1;
        t[last] ^= 1;
        assert!(k.open(&t, b"aad1").is_none(), "tampered ciphertext must fail");
        // same key comes back from disk
        let k2 = DataKey::load_or_create(d.path()).unwrap();
        assert_eq!(k2.open(&s, b"aad1").unwrap(), b"secret alert");
    }
}
