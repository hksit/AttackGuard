//! Licence file and tier check. Advanced (paid) features unlock only with a licence signed by the vendor key.
//!
//! File format (license.json):
//!   {"format":"AGL1","payload":"<base64 json>","signature":"<base64 ed25519 over payload bytes>"}
//! Payload: {licence_id, customer, tier, features[], max_machines, issued, expires}
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
/// Days a paid licence keeps working after it expires, so a late renewal never leaves machines unprotected.
pub const GRACE_DAYS: i64 = 14;

pub const F_KILL: &str = "ransomware_kill";
pub const F_ISOLATE: &str = "isolation";
pub const F_TAMPER: &str = "tamper_protection";
pub const F_CONSOLE: &str = "console_link";
pub const F_DEEP: &str = "deep_telemetry";
pub const ALL_PRO: &[&str] = &[F_KILL, F_ISOLATE, F_TAMPER, F_CONSOLE, F_DEEP];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Payload {
    pub licence_id: String,
    pub customer: String,
    pub tier: String,
    pub features: Vec<String>,
    pub max_machines: u32,
    pub issued: String,
    pub expires: String,
}

#[derive(Serialize, Deserialize)]
struct File {
    format: String,
    payload: String,
    signature: String,
}

#[derive(Debug, Clone)]
pub struct Entitlements {
    pub tier: String,
    pub features: BTreeSet<String>,
    pub licence: Option<Payload>,
    /// Human-readable state, e.g. "valid until 2027-12-31" or "no licence: detection only".
    pub status: String,
    pub dev_key: bool,
}

impl Entitlements {
    pub fn free(status: impl Into<String>) -> Self {
        Entitlements { tier: "free".into(), features: BTreeSet::new(), licence: None, status: status.into(), dev_key: dev_key() }
    }
    pub fn allows(&self, f: &str) -> bool {
        self.features.contains(f)
    }
    pub fn is_paid(&self) -> bool {
        self.tier != "free"
    }
}

pub fn dev_key() -> bool {
    env!("AG_LICENSE_DEV") == "1"
}

pub fn vendor_key_pub() -> VerifyingKey {
    vendor_key()
}

fn vendor_key() -> VerifyingKey {
    let hex_key = obfstr::obfstr!(env!("AG_LICENSE_PUBKEY_HEX")).to_string();
    let b = hex::decode(hex_key).expect("embedded key");
    VerifyingKey::from_bytes(b.as_slice().try_into().expect("32 bytes")).expect("valid ed25519 key")
}

/// Verify licence text against a public key; returns the payload.
pub fn verify_with(text: &str, key: &VerifyingKey) -> Result<Payload, String> {
    let f: File = serde_json::from_str(text).map_err(|_| obfstr::obfstr!("not a licence file").to_string())?;
    if f.format != "AGL1" {
        return Err(format!("unsupported licence format {}", f.format));
    }
    let payload = B64.decode(&f.payload).map_err(|_| "damaged licence".to_string())?;
    let sig = B64.decode(&f.signature).map_err(|_| "damaged licence".to_string())?;
    let sig = Signature::from_slice(&sig).map_err(|_| "damaged licence".to_string())?;
    key.verify(&payload, &sig).map_err(|_| obfstr::obfstr!("licence signature is not valid for this product").to_string())?;
    serde_json::from_slice(&payload).map_err(|e| format!("damaged licence: {e}"))
}

/// Work out what this machine may use, from a licence file (or none) and today's date.
pub fn entitlements_from(text: Option<&str>, key: &VerifyingKey, today: chrono::NaiveDate) -> Entitlements {
    let Some(text) = text else {
        return Entitlements::free("no licence installed: detection and alerts only (free tier)");
    };
    let p = match verify_with(text, key) {
        Ok(p) => p,
        Err(e) => return Entitlements::free(format!("licence rejected ({e}): detection and alerts only")),
    };
    let Ok(exp) = chrono::NaiveDate::parse_from_str(&p.expires, "%Y-%m-%d") else {
        return Entitlements::free("licence has no valid expiry date: detection and alerts only");
    };
    let days_left = (exp - today).num_days();
    if days_left < -GRACE_DAYS {
        return Entitlements::free(format!("licence {} expired on {}: detection and alerts only. Renew to restore protection.", p.licence_id, p.expires));
    }
    let status = if days_left < 0 {
        format!("EXPIRED on {} - grace period ends in {} day(s). Renew now.", p.expires, GRACE_DAYS + days_left)
    } else if days_left <= 30 {
        format!("valid until {} ({} day(s) left - renew soon)", p.expires, days_left)
    } else {
        format!("valid until {}", p.expires)
    };
    let features: BTreeSet<String> = p.features.iter().filter(|f| ALL_PRO.contains(&f.as_str())).cloned().collect();
    Entitlements { tier: p.tier.clone(), features, licence: Some(p), status, dev_key: dev_key() }
}

pub fn licence_path(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join("license.json")
}

/// Entitlements for this machine.
pub fn load(data_dir: &Path) -> Entitlements {
    let text = std::fs::read_to_string(licence_path(data_dir)).ok();
    entitlements_from(text.as_deref(), &vendor_key(), chrono::Utc::now().date_naive())
}

/// Check a licence file and copy it into place.
pub fn install(data_dir: &Path, src: &Path) -> Result<Entitlements, String> {
    let text = std::fs::read_to_string(src).map_err(|e| format!("{}: {e}", src.display()))?;
    verify_with(&text, &vendor_key())?;
    std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    std::fs::write(licence_path(data_dir), &text).map_err(|e| e.to_string())?;
    Ok(load(data_dir))
}

// ------------------------------------------------------------------ vendor side (ag-license)
pub fn keygen() -> (String, String) {
    let sk = SigningKey::generate(&mut rand::rngs::OsRng);
    (hex::encode(sk.to_bytes()), hex::encode(sk.verifying_key().to_bytes()))
}

pub fn signing_key_from_hex(h: &str) -> Result<SigningKey, String> {
    let b = hex::decode(h.trim()).map_err(|_| "key file is not hex".to_string())?;
    let arr: [u8; 32] = b.as_slice().try_into().map_err(|_| "key must be 32 bytes".to_string())?;
    Ok(SigningKey::from_bytes(&arr))
}

pub fn issue(sk: &SigningKey, p: &Payload) -> String {
    let payload = serde_json::to_vec(p).unwrap();
    let sig = sk.sign(&payload);
    serde_json::to_string_pretty(&File { format: "AGL1".into(), payload: B64.encode(&payload), signature: B64.encode(sig.to_bytes()) }).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn payload(exp: &str) -> Payload {
        Payload {
            licence_id: "L-1".into(),
            customer: "Acme Pty Ltd".into(),
            tier: "pro".into(),
            features: ALL_PRO.iter().map(|s| s.to_string()).collect(),
            max_machines: 25,
            issued: "2026-12-01".into(),
            expires: exp.into(),
        }
    }
    fn d(s: &str) -> chrono::NaiveDate {
        chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
    }
    #[test]
    fn valid_expired_grace_and_forged() {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let pk = sk.verifying_key();
        let lic = issue(&sk, &payload("2027-12-31"));
        let e = entitlements_from(Some(&lic), &pk, d("2026-12-08"));
        assert!(e.allows(F_KILL) && e.allows(F_ISOLATE) && e.is_paid());
        // in grace period: still paid, warns
        let e = entitlements_from(Some(&lic), &pk, d("2028-01-05"));
        assert!(e.allows(F_KILL) && e.status.contains("grace"));
        // after grace: free
        let e = entitlements_from(Some(&lic), &pk, d("2028-02-01"));
        assert!(!e.allows(F_KILL) && !e.is_paid());
        // no licence: free
        assert!(!entitlements_from(None, &pk, d("2026-12-08")).is_paid());
        // tampered payload (edit customer / expiry) fails signature
        let mut f: serde_json::Value = serde_json::from_str(&lic).unwrap();
        let mut p = payload("2099-12-31");
        p.customer = "Pirate".into();
        f["payload"] = serde_json::Value::String(B64.encode(serde_json::to_vec(&p).unwrap()));
        let e = entitlements_from(Some(&f.to_string()), &pk, d("2026-12-08"));
        assert!(!e.is_paid() && e.status.contains("not valid"));
        // signed by another key fails
        let other = SigningKey::generate(&mut rand::rngs::OsRng);
        assert!(!entitlements_from(Some(&issue(&other, &payload("2027-12-31"))), &pk, d("2026-12-08")).is_paid());
    }
    #[test]
    fn embedded_key_verifies_dev_licences() {
        // the committed dev key pair must match what build.rs embedded (when no release key is set)
        if dev_key() {
            let sk = signing_key_from_hex(&std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/keys/dev-license.key")).unwrap()).unwrap();
            assert!(verify_with(&issue(&sk, &payload("2030-01-01")), &vendor_key()).is_ok());
        }
    }
}
