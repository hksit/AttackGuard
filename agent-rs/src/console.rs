//! Link to the AttackGuard Console (the same protocol the Python agent uses).
//!
//! Enrolment: the AG1 token carries the console URL, a one-time secret and the SHA-256 fingerprint of the
//! console CA. The CA is fetched once and accepted only if it matches. A P-256 key is created here and never
//! leaves the machine; the console signs a client certificate from our CSR. After that every request is
//! mutual TLS, trusting only that CA.
use crate::crypto::{restrict_dir, write_private};
use crate::event::Alert;
use base64::Engine;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const VERSION: &str = concat!("pro-", env!("CARGO_PKG_VERSION"));
const BATCH: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LinkState {
    pub url: String,
    pub agent_id: String,
    pub enrolled_at: String,
    pub checkin_seconds: u64,
    pub alert_cursor: u64,
    pub console_ips: Vec<IpAddr>,
    pub console_port: u16,
    pub blocks_rev: Option<i64>,
    pub threat_version: Option<String>,
    pub last_checkin: Option<String>,
    pub hostname: Option<String>,
}

pub struct Link {
    pub dir: PathBuf,
    pub state: LinkState,
}

/// What the console asked for in a check-in.
#[derive(Debug, Default)]
pub struct CheckinResult {
    pub sent: usize,
    pub more: bool,
    pub isolate: Option<bool>,
    pub threat_ips: Option<Vec<String>>,
}

pub fn unpack_token(token: &str) -> Result<(String, String, String), String> {
    let t = token.trim();
    let b = t.strip_prefix("AG1.").ok_or("not an AttackGuard enrolment token")?;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(b.trim_end_matches('='))
        .map_err(|_| "malformed enrolment token")?;
    let raw = String::from_utf8(raw).map_err(|_| "malformed enrolment token")?;
    let parts: Vec<&str> = raw.split('|').collect();
    if parts.len() != 3 || !parts[0].starts_with("https://") || parts[2].len() != 64 {
        return Err("malformed enrolment token".into());
    }
    Ok((parts[0].trim_end_matches('/').to_string(), parts[1].to_string(), parts[2].to_lowercase()))
}

fn host_port(url: &str) -> Result<(String, u16), String> {
    let rest = url.strip_prefix("https://").ok_or("console URL must be https://")?;
    let hp = rest.split('/').next().unwrap_or("");
    if let Some(v6) = hp.strip_prefix('[') {
        let (h, p) = v6.split_once(']').ok_or("bad URL")?;
        let port = p.strip_prefix(':').map(|p| p.parse().map_err(|_| "bad port")).transpose()?.unwrap_or(443);
        return Ok((h.to_string(), port));
    }
    match hp.rsplit_once(':') {
        Some((h, p)) => Ok((h.to_string(), p.parse().map_err(|_| "bad port")?)),
        None => Ok((hp.to_string(), 443)),
    }
}

pub fn host_info() -> Value {
    let os = if cfg!(windows) { "windows" } else if cfg!(target_os = "macos") { "macos" } else { "linux" };
    let detail = format!("{} {}", sysinfo::System::long_os_version().unwrap_or_default(), std::env::consts::ARCH);
    json!({"os": os, "os_detail": detail.trim(), "version": VERSION, "edition": "pro", "standard_agent_id": standard_agent_id()})
}

/// Folder of the standard (free) AttackGuard edition on this machine.
pub fn standard_data_dir() -> std::path::PathBuf {
    if cfg!(windows) {
        std::path::PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into())).join("AttackGuard")
    } else if cfg!(target_os = "macos") {
        std::path::PathBuf::from("/Library/Application Support/AttackGuard")
    } else {
        std::path::PathBuf::from("/var/lib/attackguard")
    }
}

/// The console id of the standard edition on this machine, if it is enrolled. Sent so the console can show
/// both editions as one machine (the upgrade path: Standard first, Pro added with a licence).
pub fn standard_agent_id() -> Option<String> {
    let raw = std::fs::read(standard_data_dir().join("console").join("agent.json")).ok()?;
    let v: Value = serde_json::from_slice(&raw).ok()?;
    v.get("agent_id")?.as_str().map(str::to_string)
}

pub fn hostname() -> String {
    sysinfo::System::host_name().unwrap_or_else(|| "unknown".into())
}

// ---------------------------------------------------------------------------------------- TLS + HTTP
#[allow(deprecated)] // ring: no post-quantum key exchange yet; avoids the aws-lc C/cmake toolchain on every OS
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

#[derive(Debug)]
struct AcceptAnyOnce;
impl rustls::client::danger::ServerCertVerifier for AcceptAnyOnce {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8],
        _: rustls::pki_types::UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &rustls::DigitallySignedStruct)
        -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &provider().signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &rustls::DigitallySignedStruct)
        -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &provider().signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        provider().signature_verification_algorithms.supported_schemes()
    }
}

fn builder() -> rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier> {
    rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("tls versions")
}

fn pinned_config(dir: &Path, client_cert: bool) -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(dir.join("ca.crt")).map_err(|e| format!("ca.crt: {e}"))? {
        roots.add(c.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    }
    let b = builder().with_root_certificates(roots);
    let cfg = if client_cert {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(dir.join("agent.crt"))
            .map_err(|e| format!("agent.crt: {e}"))?
            .collect::<Result<_, _>>()
            .map_err(|e| e.to_string())?;
        let key = PrivateKeyDer::from_pem_file(dir.join("agent.key")).map_err(|e| format!("agent.key: {e}"))?;
        b.with_client_auth_cert(certs, key).map_err(|e| e.to_string())?
    } else {
        b.with_no_client_auth()
    };
    Ok(Arc::new(cfg))
}

/// One HTTP/1.1 request over TLS. Connects to `ips` (if given) instead of resolving `host`, so the link keeps
/// working while the machine is isolated and DNS is blocked; SNI and certificate checks still use `host`.
fn request(cfg: Arc<rustls::ClientConfig>, host: &str, port: u16, ips: &[IpAddr], method: &str, path: &str,
           body: Option<&Value>) -> Result<(u16, Vec<u8>, Option<IpAddr>), String> {
    let addrs: Vec<std::net::SocketAddr> = if !ips.is_empty() {
        ips.iter().map(|i| (*i, port).into()).collect()
    } else {
        (host, port).to_socket_addrs().map_err(|e| format!("cannot resolve {host}: {e}"))?.collect()
    };
    let mut last = String::from("no address");
    let mut sock = None;
    for a in addrs {
        match TcpStream::connect_timeout(&a, Duration::from_secs(15)) {
            Ok(s) => {
                sock = Some(s);
                break;
            }
            Err(e) => last = format!("{a}: {e}"),
        }
    }
    let sock = sock.ok_or(format!("cannot connect to the console ({last})"))?;
    let peer = sock.peer_addr().ok().map(|a| a.ip());
    sock.set_read_timeout(Some(Duration::from_secs(60))).ok();
    sock.set_write_timeout(Some(Duration::from_secs(60))).ok();
    let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let conn = rustls::ClientConnection::new(cfg, name).map_err(|e| e.to_string())?;
    let mut tls = rustls::StreamOwned::new(conn, sock);
    let mut data = body.map(|b| serde_json::to_vec(b).unwrap()).unwrap_or_default();
    let mut extra = String::new();
    if data.len() > 2048 {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(5));
        gz.write_all(&data).unwrap();
        data = gz.finish().unwrap();
        extra = "Content-Encoding: gzip\r\n".into();
    }
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: AttackGuard/{VERSION}\r\nAccept-Encoding: gzip\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n", data.len());
    tls.write_all(head.as_bytes()).map_err(|e| tls_err(e))?;
    tls.write_all(&data).map_err(|e| tls_err(e))?;
    tls.flush().ok();
    let mut raw = vec![];
    match tls.read_to_end(&mut raw) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => {}
        Err(e) => return Err(tls_err(e)),
    }
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("bad HTTP response")?;
    let headers = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut body = raw[split + 4..].to_vec();
    let status: u16 = headers.split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or("bad HTTP status")?;
    let hl = headers.to_ascii_lowercase();
    if hl.contains("transfer-encoding: chunked") {
        body = dechunk(&body);
    }
    if hl.contains("content-encoding: gzip") {
        let mut out = vec![];
        flate2::read::GzDecoder::new(&body[..]).read_to_end(&mut out).map_err(|e| e.to_string())?;
        body = out;
    }
    Ok((status, body, peer))
}

fn tls_err(e: std::io::Error) -> String {
    let s = e.to_string();
    if s.contains("UnknownIssuer") || s.contains("invalid peer certificate") {
        format!("the console's certificate is not from the CA we enrolled with ({s}): possible interception")
    } else {
        s
    }
}

fn dechunk(b: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    let mut i = 0;
    while let Some(nl) = b[i..].windows(2).position(|w| w == b"\r\n") {
        let n = usize::from_str_radix(String::from_utf8_lossy(&b[i..i + nl]).trim(), 16).unwrap_or(0);
        i += nl + 2;
        if n == 0 || i + n > b.len() {
            break;
        }
        out.extend_from_slice(&b[i..i + n]);
        i += n + 2;
    }
    out
}

fn json_ok(status: u16, body: &[u8]) -> Result<Value, String> {
    let v: Value = serde_json::from_slice(if body.is_empty() { b"{}" } else { body }).unwrap_or(json!({}));
    if status != 200 {
        return Err(format!("console said {status}: {}", v.get("error").and_then(|e| e.as_str()).unwrap_or("")));
    }
    Ok(v)
}

fn sha256_der_of_pem(pem: &[u8]) -> Result<String, String> {
    let c = CertificateDer::from_pem_slice(pem).map_err(|_| "not a certificate")?;
    Ok(crate::crypto::sha256_hex(c.as_ref()))
}

fn new_csr(cn: &str) -> Result<(String, String), String> {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).map_err(|e| e.to_string())?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(rcgen::DnType::CommonName, cn.chars().take(64).collect::<String>());
    let csr = params.serialize_request(&kp).map_err(|e| e.to_string())?;
    Ok((csr.pem().map_err(|e| e.to_string())?, kp.serialize_pem()))
}

// --------------------------------------------------------------------------------------------- Link
impl Link {
    pub fn dir(data_dir: &Path) -> PathBuf {
        data_dir.join("console")
    }

    pub fn load(data_dir: &Path) -> Option<Link> {
        let dir = Self::dir(data_dir);
        let st: LinkState = serde_json::from_slice(&std::fs::read(dir.join("agent.json")).ok()?).ok()?;
        if st.agent_id.is_empty() {
            return None;
        }
        Some(Link { dir, state: st })
    }

    fn save(&self) -> std::io::Result<()> {
        let tmp = self.dir.join(format!("agent.json.{}.tmp", std::process::id()));
        std::fs::write(&tmp, serde_json::to_vec_pretty(&self.state)?)?;
        std::fs::rename(tmp, self.dir.join("agent.json"))
    }

    pub fn enroll(data_dir: &Path, token: &str, display_name: Option<&str>, journal_last: u64) -> Result<Link, String> {
        let (url, secret, ca_fp) = unpack_token(token)?;
        let (host, port) = host_port(&url)?;
        // 1. fetch the CA without trusting anything, accept it only if it matches the token
        let any = Arc::new(builder().dangerous().with_custom_certificate_verifier(Arc::new(AcceptAnyOnce)).with_no_client_auth());
        let (st, ca_pem, peer) = request(any, &host, port, &[], "GET", "/api/v1/ca", None)?;
        if st != 200 {
            return Err(format!("{url} did not return an AttackGuard Console certificate (HTTP {st})"));
        }
        let got = sha256_der_of_pem(&ca_pem).map_err(|_| format!("{url} did not return an AttackGuard Console certificate"))?;
        if got != ca_fp {
            return Err("the console's certificate does not match the token: possible interception. Not enrolled.".into());
        }
        let dir = Self::dir(data_dir);
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        restrict_dir(&dir);
        std::fs::write(dir.join("ca.crt"), &ca_pem).map_err(|e| e.to_string())?;
        // 2. enrol with a CSR; the console now has to present a certificate from that CA
        let host_name = display_name.map(str::to_string).unwrap_or_else(hostname);
        let (csr, key_pem) = new_csr(&host_name)?;
        let mut body = json!({"token": secret, "csr": csr, "hostname": host_name});
        for (k, v) in host_info().as_object().unwrap() {
            body[k] = v.clone();
        }
        let (st, resp, _) = request(pinned_config(&dir, false)?, &host, port, &[], "POST", "/api/v1/enroll", Some(&body))?;
        let resp = json_ok(st, &resp)?;
        write_private(&dir.join("agent.key"), key_pem.as_bytes()).map_err(|e| e.to_string())?;
        std::fs::write(dir.join("agent.crt"), resp["cert"].as_str().ok_or("console sent no certificate")?).map_err(|e| e.to_string())?;
        let mut ips: Vec<IpAddr> = (host.as_str(), port).to_socket_addrs().map(|a| a.map(|s| s.ip()).collect()).unwrap_or_default();
        if let Some(p) = peer {
            if !ips.contains(&p) {
                ips.insert(0, p);
            }
        }
        let link = Link {
            dir,
            state: LinkState {
                url,
                agent_id: resp["agent_id"].as_str().unwrap_or_default().to_string(),
                enrolled_at: crate::event::now_iso(),
                checkin_seconds: resp["checkin_seconds"].as_u64().unwrap_or(60),
                alert_cursor: journal_last.saturating_sub(200),
                console_ips: ips,
                console_port: port,
                hostname: display_name.map(str::to_string),
                ..Default::default()
            },
        };
        link.save().map_err(|e| e.to_string())?;
        Ok(link)
    }

    fn call(&mut self, path: &str, body: &Value, use_cached_ips: bool) -> Result<Value, String> {
        let (host, port) = host_port(&self.state.url)?;
        let ips = if use_cached_ips { self.state.console_ips.clone() } else { vec![] };
        let cfg = pinned_config(&self.dir, true)?;
        let r = request(cfg.clone(), &host, port, &ips, "POST", path, Some(body));
        let (st, resp, peer) = match r {
            Err(_) if !use_cached_ips && !self.state.console_ips.is_empty() => {
                request(cfg, &host, port, &self.state.console_ips, "POST", path, Some(body))?
            }
            other => other?,
        };
        if let Some(p) = peer {
            if !self.state.console_ips.contains(&p) {
                self.state.console_ips.insert(0, p);
                self.state.console_ips.truncate(4);
            }
        }
        json_ok(st, &resp)
    }

    /// One check-in: send new alerts and status, get commands back.
    pub fn checkin(&mut self, alerts: Vec<Alert>, isolation_status: &str, ent: &crate::license::Entitlements,
                   isolated: bool) -> Result<CheckinResult, String> {
        let n = alerts.len();
        let last = alerts.iter().map(|a| a.id).max();
        let mut body = json!({
            "hostname": self.state.hostname.clone().unwrap_or_else(hostname),
            "alerts": alerts,
            "blocks_rev": self.state.blocks_rev,
            "threat_version": self.state.threat_version,
            "block_status": {},
            "isolation": isolation_status,
            "agent_kind": "pro", "tier": ent.tier, "features": ent.features, "licence": ent.status,
        });
        for (k, v) in host_info().as_object().unwrap() {
            body[k] = v.clone();
        }
        let resp = self.call("/api/v1/checkin", &body, isolated)?;
        if let Some(l) = last {
            self.state.alert_cursor = l;
        }
        if let Some(r) = resp.get("blocks_rev").and_then(Value::as_i64) {
            // IP blocking is done by the AttackGuard service on this machine; the Pro agent only acknowledges
            self.state.blocks_rev = Some(r);
        }
        let mut out = CheckinResult { sent: n, more: n == BATCH, ..Default::default() };
        if let Some(t) = resp.get("threat_ips").and_then(Value::as_array) {
            out.threat_ips = Some(t.iter().filter_map(|v| v.as_str().map(str::to_string)).collect());
            self.state.threat_version = resp.get("threat_version").and_then(|v| v.as_str()).map(str::to_string);
        }
        if let Some(p) = resp.get("console_port").and_then(Value::as_u64) {
            self.state.console_port = p as u16;
        }
        out.isolate = resp.get("isolate").and_then(Value::as_bool);
        self.state.checkin_seconds = resp.get("checkin_seconds").and_then(Value::as_u64).unwrap_or(60).max(5);
        self.state.last_checkin = Some(crate::event::now_iso());
        self.save().map_err(|e| e.to_string())?;
        if resp.get("renew").and_then(Value::as_bool) == Some(true) {
            if let Err(e) = self.renew(isolated) {
                eprintln!("[attackguard-pro] certificate renewal failed, will retry: {e}");
            }
        }
        Ok(out)
    }

    fn renew(&mut self, isolated: bool) -> Result<(), String> {
        let (csr, key_pem) = new_csr(&hostname())?;
        let resp = self.call("/api/v1/renew", &json!({"csr": csr}), isolated)?;
        let cert = resp["cert"].as_str().ok_or("no certificate")?;
        write_private(&self.dir.join("agent.key.new"), key_pem.as_bytes()).map_err(|e| e.to_string())?;
        std::fs::write(self.dir.join("agent.crt.new"), cert).map_err(|e| e.to_string())?;
        std::fs::rename(self.dir.join("agent.key.new"), self.dir.join("agent.key")).map_err(|e| e.to_string())?;
        std::fs::rename(self.dir.join("agent.crt.new"), self.dir.join("agent.crt")).map_err(|e| e.to_string())
    }

    pub fn alerts_to_send(&self, j: &crate::journal::Journal) -> Vec<Alert> {
        j.after(self.state.alert_cursor, BATCH).unwrap_or_default()
    }

    pub fn leave(data_dir: &Path) {
        let _ = std::fs::remove_dir_all(Self::dir(data_dir));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn token_and_url_parsing() {
        let raw = format!("https://console.example:8443|s3cret|{}", "ab".repeat(32));
        let tok = format!("AG1.{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw));
        let (u, s, f) = unpack_token(&tok).unwrap();
        assert_eq!((u.as_str(), s.as_str(), f.len()), ("https://console.example:8443", "s3cret", 64));
        assert!(unpack_token("nope").is_err());
        assert_eq!(host_port("https://10.0.0.5:8443").unwrap(), ("10.0.0.5".into(), 8443));
        assert_eq!(host_port("https://[fe80::1]:9443/x").unwrap(), ("fe80::1".into(), 9443));
        assert_eq!(host_port("https://c.example").unwrap(), ("c.example".into(), 443));
        assert_eq!(dechunk(b"5\r\nhello\r\n0\r\n\r\n"), b"hello");
    }
}
