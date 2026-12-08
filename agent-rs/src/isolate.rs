//! Machine isolation: cut the machine off the network except loopback and TCP to the console.
//!
//! Linux: an nftables table at priority -300 (iptables fallback). Windows: Windows Defender Firewall block
//! rules that cover every address except the console. macOS: a pf anchor under com.apple/ (loaded by the
//! stock /etc/pf.conf), enabled with a reference token so the user's own pf setup is not changed.
//! The state is saved, so isolation survives a reboot or service restart until it is released.
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct State {
    pub isolated: bool,
    pub since: Option<String>,
    pub released: Option<String>,
    pub console_ips: Vec<IpAddr>,
    pub port: u16,
    pub backend: String,
    pub error: Option<String>,
    #[serde(default)]
    pub pf_token: Option<String>,
    #[serde(default)]
    pub reason: String,
}

impl State {
    /// Status text for the console ("isolation" field of the check-in).
    pub fn status(&self) -> String {
        if let Some(e) = &self.error {
            return format!("failed: {e}").chars().take(300).collect();
        }
        if self.isolated {
            format!("isolated since {}", self.since.clone().unwrap_or_default())
        } else if let Some(r) = &self.released {
            format!("released {r}")
        } else {
            "none".into()
        }
    }
}

fn state_path(data_dir: &Path) -> PathBuf {
    data_dir.join("isolation.json")
}

pub fn load(data_dir: &Path) -> State {
    std::fs::read(state_path(data_dir)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save(data_dir: &Path, s: &State) -> std::io::Result<()> {
    std::fs::create_dir_all(data_dir)?;
    std::fs::write(state_path(data_dir), serde_json::to_vec_pretty(s)?)
}

fn run(cmd: &str, args: &[&str], stdin: Option<&str>) -> Result<String, String> {
    use std::io::Write;
    let mut c = Command::new(cmd);
    c.args(args).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    if stdin.is_some() {
        c.stdin(std::process::Stdio::piped());
    }
    let mut ch = c.spawn().map_err(|e| format!("{cmd}: {e}"))?;
    if let Some(s) = stdin {
        ch.stdin.take().unwrap().write_all(s.as_bytes()).map_err(|e| e.to_string())?;
    }
    let o = ch.wait_with_output().map_err(|e| e.to_string())?;
    let out = String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr);
    if o.status.success() { Ok(out) } else { Err(format!("{cmd} {}: {}", args.join(" "), out.trim())) }
}

/// Isolate (or re-apply isolation). `console_ips` must be literal addresses: DNS is blocked while isolated.
pub fn isolate(data_dir: &Path, console_ips: &[IpAddr], port: u16, reason: &str) -> State {
    let mut s = load(data_dir);
    let res = apply(console_ips, port, &mut s);
    s.console_ips = console_ips.to_vec();
    s.port = port;
    match res {
        Ok(b) => {
            if !s.isolated {
                s.since = Some(crate::event::now_iso());
            }
            s.isolated = true;
            s.backend = b;
            s.error = None;
            s.reason = reason.into();
        }
        Err(e) => {
            let _ = remove(&mut s); // never leave a half-applied rule set behind
            s.isolated = false;
            s.error = Some(e);
        }
    }
    let _ = save(data_dir, &s);
    s
}

/// When not isolated, make sure none of our rules are left behind. The Standard edition restores an exported
/// Windows Firewall policy when it releases its own isolation; if that export was taken while our rules were
/// in place, it would bring them back. Called on every console check-in. Never touches the Standard edition's
/// own rules (Linux chain AG_ISOLATE, pf anchor "attackguard", its exported policy).
pub fn sweep(data_dir: &Path) {
    let mut s = load(data_dir);
    if !s.isolated {
        let _ = remove(&mut s);
    }
}

pub fn release(data_dir: &Path) -> State {
    let mut s = load(data_dir);
    match remove(&mut s) {
        Ok(()) => {
            s.isolated = false;
            s.error = None;
            s.released = Some(crate::event::now_iso());
        }
        Err(e) => s.error = Some(format!("release: {e}")),
    }
    let _ = save(data_dir, &s);
    s
}

// ------------------------------------------------------------------------------------------- Linux
#[cfg(target_os = "linux")]
const NFT_TABLE: &str = "attackguard_isolate";

#[cfg(target_os = "linux")]
pub fn nft_rules(ips: &[IpAddr], port: u16) -> String {
    let v4: Vec<String> = ips.iter().filter(|i| i.is_ipv4()).map(|i| i.to_string()).collect();
    let v6: Vec<String> = ips.iter().filter(|i| i.is_ipv6()).map(|i| i.to_string()).collect();
    let mut inp = String::from("    iif \"lo\" accept\n");
    let mut out = String::from("    oif \"lo\" accept\n");
    if !v4.is_empty() {
        inp += &format!("    ip saddr {{ {} }} tcp sport {port} accept\n", v4.join(", "));
        out += &format!("    ip daddr {{ {} }} tcp dport {port} accept\n", v4.join(", "));
    }
    if !v6.is_empty() {
        inp += &format!("    ip6 saddr {{ {} }} tcp sport {port} accept\n", v6.join(", "));
        out += &format!("    ip6 daddr {{ {} }} tcp dport {port} accept\n", v6.join(", "));
    }
    format!(
        "table inet {NFT_TABLE} {{\n  chain input {{\n    type filter hook input priority -300; policy drop;\n{inp}  }}\n  \
         chain forward {{\n    type filter hook forward priority -300; policy drop;\n  }}\n  \
         chain output {{\n    type filter hook output priority -300; policy drop;\n{out}  }}\n}}\n"
    )
}

#[cfg(target_os = "linux")]
fn apply(ips: &[IpAddr], port: u16, _s: &mut State) -> Result<String, String> {
    if run("nft", &["--version"], None).is_ok() {
        let _ = run("nft", &["delete", "table", "inet", NFT_TABLE], None);
        run("nft", &["-f", "-"], Some(&nft_rules(ips, port)))?;
        return Ok("nftables".into());
    }
    for (bin, v6) in [("iptables", false), ("ip6tables", true)] {
        let _ = iptables_remove(bin);
        let mine: Vec<String> = ips.iter().filter(|i| i.is_ipv6() == v6).map(|i| i.to_string()).collect();
        run(bin, &["-N", "AG_ISOLATE_IN"], None)?;
        run(bin, &["-N", "AG_ISOLATE_OUT"], None)?;
        run(bin, &["-A", "AG_ISOLATE_IN", "-i", "lo", "-j", "RETURN"], None)?;
        run(bin, &["-A", "AG_ISOLATE_OUT", "-o", "lo", "-j", "RETURN"], None)?;
        for ip in &mine {
            let p = port.to_string();
            run(bin, &["-A", "AG_ISOLATE_IN", "-s", ip, "-p", "tcp", "--sport", &p, "-j", "RETURN"], None)?;
            run(bin, &["-A", "AG_ISOLATE_OUT", "-d", ip, "-p", "tcp", "--dport", &p, "-j", "RETURN"], None)?;
        }
        run(bin, &["-A", "AG_ISOLATE_IN", "-j", "DROP"], None)?;
        run(bin, &["-A", "AG_ISOLATE_OUT", "-j", "DROP"], None)?;
        run(bin, &["-I", "INPUT", "1", "-j", "AG_ISOLATE_IN"], None)?;
        run(bin, &["-I", "OUTPUT", "1", "-j", "AG_ISOLATE_OUT"], None)?;
        run(bin, &["-I", "FORWARD", "1", "-j", "DROP"], None)?;
    }
    Ok("iptables".into())
}

#[cfg(target_os = "linux")]
fn iptables_remove(bin: &str) -> Result<(), String> {
    let _ = run(bin, &["-D", "INPUT", "-j", "AG_ISOLATE_IN"], None);
    let _ = run(bin, &["-D", "OUTPUT", "-j", "AG_ISOLATE_OUT"], None);
    let _ = run(bin, &["-D", "FORWARD", "-j", "DROP"], None);
    for c in ["AG_ISOLATE_IN", "AG_ISOLATE_OUT"] {
        let _ = run(bin, &["-F", c], None);
        let _ = run(bin, &["-X", c], None);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn remove(s: &mut State) -> Result<(), String> {
    if s.backend == "iptables" {
        iptables_remove("iptables")?;
        iptables_remove("ip6tables")
    } else {
        match run("nft", &["delete", "table", "inet", NFT_TABLE], None) {
            Ok(_) => Ok(()),
            Err(e) if e.contains("No such file") || e.contains("does not exist") => Ok(()),
            Err(e) => Err(e),
        }
    }
}

// ----------------------------------------------------------------------------------------- Windows
#[cfg(windows)]
const RULE: &str = "AttackGuard Pro isolation";

/// Address ranges covering everything except `keep` (for Windows Firewall "remoteip=").
pub fn complement_ranges(keep: &[IpAddr], v6: bool) -> Vec<String> {
    let max: u128 = if v6 { u128::MAX } else { u32::MAX as u128 };
    let mut ks: Vec<u128> = keep.iter().filter(|i| i.is_ipv6() == v6).map(|i| match i {
        IpAddr::V4(a) => u32::from(*a) as u128,
        IpAddr::V6(a) => u128::from(*a),
    }).collect();
    ks.sort();
    ks.dedup();
    let fmt = |x: u128| -> String {
        if v6 { std::net::Ipv6Addr::from(x).to_string() } else { std::net::Ipv4Addr::from(x as u32).to_string() }
    };
    let mut out = vec![];
    let mut start: u128 = 0;
    for k in ks {
        if k > start {
            out.push(format!("{}-{}", fmt(start), fmt(k - 1)));
        }
        if k == max {
            return out;
        }
        start = k + 1;
    }
    out.push(format!("{}-{}", fmt(start), fmt(max)));
    out
}

#[cfg(windows)]
fn apply(ips: &[IpAddr], port: u16, _s: &mut State) -> Result<String, String> {
    let _ = remove(_s);
    run("netsh", &["advfirewall", "set", "allprofiles", "state", "on"], None)?;
    let mut ranges = complement_ranges(ips, false);
    ranges.extend(complement_ranges(ips, true));
    let name = format!("name={RULE}");
    for dir in ["in", "out"] {
        // everything except the console
        run("netsh", &["advfirewall", "firewall", "add", "rule", &name, &format!("dir={dir}"), "action=block",
            "profile=any", "enable=yes", &format!("remoteip={}", ranges.join(","))], None)?;
        if !ips.is_empty() {
            let console = ips.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(",");
            // the console, except its agent port
            let mut ports = vec![];
            if port > 1 { ports.push(format!("1-{}", port - 1)); }
            if port < 65535 { ports.push(format!("{}-65535", port + 1)); }
            let rp = if dir == "out" { "remoteport" } else { "remoteport" };
            run("netsh", &["advfirewall", "firewall", "add", "rule", &name, &format!("dir={dir}"), "action=block",
                "profile=any", "enable=yes", "protocol=TCP", &format!("remoteip={console}"), &format!("{rp}={}", ports.join(","))], None)?;
            run("netsh", &["advfirewall", "firewall", "add", "rule", &name, &format!("dir={dir}"), "action=block",
                "profile=any", "enable=yes", "protocol=UDP", &format!("remoteip={console}")], None)?;
        }
    }
    Ok("windows-firewall".into())
}

#[cfg(windows)]
fn remove(_s: &mut State) -> Result<(), String> {
    match run("netsh", &["advfirewall", "firewall", "delete", "rule", &format!("name={RULE}")], None) {
        Ok(_) => Ok(()),
        Err(e) if e.contains("No rules match") => Ok(()),
        Err(e) => Err(e),
    }
}

// ------------------------------------------------------------------------------------------- macOS
#[cfg(target_os = "macos")]
const ANCHOR: &str = "com.apple/250.AttackGuardIsolation";

#[cfg(target_os = "macos")]
pub fn pf_rules(ips: &[IpAddr], port: u16) -> String {
    let list = ips.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", ");
    let mut r = String::from("pass quick on lo0 all\n");
    if !ips.is_empty() {
        r += &format!("pass out quick proto tcp from any to {{ {list} }} port {port} keep state\n");
    }
    r += "block drop quick all\n";
    r
}

#[cfg(target_os = "macos")]
fn apply(ips: &[IpAddr], port: u16, s: &mut State) -> Result<String, String> {
    run("pfctl", &["-a", ANCHOR, "-f", "-"], Some(&pf_rules(ips, port)))?;
    if s.pf_token.is_none() {
        let out = run("pfctl", &["-E"], None)?;
        s.pf_token = out.lines().find_map(|l| l.strip_prefix("Token : ").map(|t| t.trim().to_string()));
    }
    Ok("pf".into())
}

#[cfg(target_os = "macos")]
fn remove(s: &mut State) -> Result<(), String> {
    run("pfctl", &["-a", ANCHOR, "-F", "all"], None)?;
    if let Some(t) = s.pf_token.take() {
        let _ = run("pfctl", &["-X", &t], None);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn complement_excludes_console_only() {
        let c: IpAddr = "192.168.1.10".parse().unwrap();
        let r = complement_ranges(&[c], false);
        assert_eq!(r, vec!["0.0.0.0-192.168.1.9", "192.168.1.11-255.255.255.255"]);
        assert_eq!(complement_ranges(&[], false), vec!["0.0.0.0-255.255.255.255"]);
        assert_eq!(complement_ranges(&[c], true), vec!["::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"]);
    }
    #[test]
    fn status_text() {
        let mut s = State::default();
        assert_eq!(s.status(), "none");
        s.isolated = true;
        s.since = Some("2026-12-08T12:00:00+00:00".into());
        assert_eq!(s.status(), "isolated since 2026-12-08T12:00:00+00:00");
        s.error = Some("nft missing".into());
        assert_eq!(s.status(), "failed: nft missing");
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn nft_ruleset_allows_only_console() {
        let r = nft_rules(&["10.0.0.5".parse().unwrap()], 8443);
        assert!(r.contains("policy drop") && r.contains("ip daddr { 10.0.0.5 } tcp dport 8443 accept") && r.contains("oif \"lo\" accept"));
    }
}
