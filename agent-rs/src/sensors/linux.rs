//! Linux sensors: fanotify for files, the netlink process connector for exec/exit, /proc/net for connections.
use crate::config::Config;
use crate::event::{Event, EventKind};
use std::collections::HashMap;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;

const FAN_CLOEXEC: u32 = 0x1;
const FAN_CLASS_NOTIF: u32 = 0x0;
const FAN_REPORT_FID: u32 = 0x200;
const FAN_REPORT_DIR_FID: u32 = 0x400;
const FAN_REPORT_NAME: u32 = 0x800;
const FAN_MARK_ADD: u32 = 0x1;
const FAN_MARK_MOUNT: u32 = 0x10;
const FAN_MARK_FILESYSTEM: u32 = 0x100;
const FAN_CLOSE_WRITE: u64 = 0x8;
const FAN_MOVED_FROM: u64 = 0x40;
const FAN_MOVED_TO: u64 = 0x80;
const FAN_DELETE: u64 = 0x200;
const FAN_RENAME: u64 = 0x1000_0000;
const INFO_DFID_NAME: u8 = 2;
const INFO_OLD_DFID_NAME: u8 = 10;
const INFO_NEW_DFID_NAME: u8 = 12;

pub fn start(cfg: &Config, tx: Sender<Event>) -> Vec<String> {
    let mut out = vec![];
    let mut roots: Vec<PathBuf> = cfg.protected_paths.iter().filter(|p| p.exists()).cloned().collect();
    for p in [&cfg.install_dir, &cfg.data_dir] {
        if p.exists() {
            roots.push(p.clone());
        }
    }
    match fanotify_writes(&roots, cfg.clone(), tx.clone()) {
        Ok(d) => out.push(format!("files: fanotify writes ({d})")),
        Err(e) => eprintln!("[attackguard-pro] fanotify (writes) unavailable: {e}"),
    }
    match fanotify_names(&roots, cfg.clone(), tx.clone()) {
        Ok(d) => out.push(format!("files+: fanotify renames/deletes ({d})")),
        Err(e) => eprintln!("[attackguard-pro] fanotify (renames/deletes) unavailable: {e}"),
    }
    match proc_connector(tx.clone()) {
        Ok(()) => out.push("processes: kernel process connector (netlink)".into()),
        Err(e) => eprintln!("[attackguard-pro] process connector unavailable, falling back to polling: {e}"),
    }
    net_poll(tx);
    out.push("network: /proc/net/tcp{,6} every 2s with owning process".into());
    out
}

fn last_err(what: &str) -> String {
    format!("{what}: {}", std::io::Error::last_os_error())
}

fn mark_roots(fd: i32, roots: &[PathBuf], mask: u64) -> Result<String, String> {
    let mut how = vec![];
    for r in roots {
        let c = CString::new(r.as_os_str().as_bytes()).unwrap();
        let mut ok = unsafe { libc::fanotify_mark(fd, FAN_MARK_ADD | FAN_MARK_FILESYSTEM, mask, libc::AT_FDCWD, c.as_ptr()) } == 0;
        let mut kind = "filesystem";
        if !ok {
            ok = unsafe { libc::fanotify_mark(fd, FAN_MARK_ADD | FAN_MARK_MOUNT, mask, libc::AT_FDCWD, c.as_ptr()) } == 0;
            kind = "mount";
        }
        if ok {
            how.push(format!("{} [{kind}]", r.display()));
        } else {
            eprintln!("[attackguard-pro] cannot watch {}: {}", r.display(), std::io::Error::last_os_error());
        }
    }
    if how.is_empty() {
        return Err("no folder could be watched".into());
    }
    Ok(how.join(", "))
}

#[repr(C)]
struct Meta {
    event_len: u32,
    vers: u8,
    reserved: u8,
    metadata_len: u16,
    mask: u64,
    fd: i32,
    pid: i32,
}

/// Classic fanotify: one event per closed-after-write file, with an open fd we can sample from.
fn fanotify_writes(roots: &[PathBuf], cfg: Config, tx: Sender<Event>) -> Result<String, String> {
    let fd = unsafe { libc::fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC, (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as u32) };
    if fd < 0 {
        return Err(last_err("fanotify_init"));
    }
    let desc = mark_roots(fd, roots, FAN_CLOSE_WRITE)?;
    std::thread::Builder::new().name("fanotify-w".into()).spawn(move || {
        let mut buf = vec![0u8; 64 * 1024];
        let mut sample = vec![0u8; crate::entropy::SAMPLE];
        let me = std::process::id() as i32;
        loop {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut _, buf.len()) };
            if n <= 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                eprintln!("{}", last_err("fanotify read"));
                return;
            }
            let mut off = 0usize;
            while off + std::mem::size_of::<Meta>() <= n as usize {
                let m: Meta = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off) as *const Meta) };
                if m.event_len == 0 {
                    break;
                }
                if m.fd >= 0 {
                    if m.pid != me {
                        if let Ok(path) = std::fs::read_link(format!("/proc/self/fd/{}", m.fd)) {
                            if cfg.is_protected(&path) || path.starts_with(&cfg.install_dir) || path.starts_with(&cfg.data_dir) {
                                let mut entropy = None;
                                if !crate::entropy::naturally_compressed(&path) {
                                    let k = unsafe { libc::pread(m.fd, sample.as_mut_ptr() as *mut _, sample.len(), 0) };
                                    if k >= 512 {
                                        entropy = Some(crate::entropy::shannon(&sample[..k as usize]));
                                    }
                                }
                                let _ = tx.send(Event::new(m.pid as u32, EventKind::FileWrite { path, entropy }));
                            }
                        }
                    }
                    unsafe { libc::close(m.fd) };
                }
                off += m.event_len as usize;
            }
        }
    }).map_err(|e| e.to_string())?;
    Ok(desc)
}

/// fanotify in directory-handle + name mode: renames and deletes, with the process id.
fn fanotify_names(roots: &[PathBuf], cfg: Config, tx: Sender<Event>) -> Result<String, String> {
    let fd = unsafe { libc::fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_REPORT_FID | FAN_REPORT_DIR_FID | FAN_REPORT_NAME,
        (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as u32) };
    if fd < 0 {
        return Err(last_err("fanotify_init(FID)"));
    }
    // FAN_RENAME (5.17+) gives old and new name in one event; older kernels give MOVED_FROM/MOVED_TO pairs.
    let mut mask = FAN_RENAME | FAN_DELETE;
    let mut desc = mark_roots(fd, &roots[..1.min(roots.len())], mask);
    if desc.is_err() {
        mask = FAN_MOVED_FROM | FAN_MOVED_TO | FAN_DELETE;
    }
    desc = mark_roots(fd, roots, mask);
    let desc = desc?;
    // a directory fd per filesystem, to turn file handles back into paths
    let mut mounts: Vec<([i32; 2], i32)> = vec![];
    for r in roots {
        let c = CString::new(r.as_os_str().as_bytes()).unwrap();
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(c.as_ptr(), &mut st) } == 0 {
            let fsid: [i32; 2] = unsafe { std::mem::transmute(st.f_fsid) };
            if !mounts.iter().any(|(f, _)| *f == fsid) {
                let mfd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
                if mfd >= 0 {
                    mounts.push((fsid, mfd));
                }
            }
        }
    }
    std::thread::Builder::new().name("fanotify-n".into()).spawn(move || {
        let mut buf = vec![0u8; 64 * 1024];
        let me = std::process::id() as i32;
        let mut moved_from: HashMap<i32, PathBuf> = HashMap::new();
        loop {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut _, buf.len()) };
            if n <= 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                eprintln!("{}", last_err("fanotify read"));
                return;
            }
            let mut off = 0usize;
            while off + std::mem::size_of::<Meta>() <= n as usize {
                let m: Meta = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off) as *const Meta) };
                if m.event_len == 0 {
                    break;
                }
                let end = off + m.event_len as usize;
                let mut i = off + m.metadata_len as usize;
                let (mut old, mut new, mut plain) = (None, None, None);
                while i + 4 <= end {
                    let typ = buf[i];
                    let len = u16::from_ne_bytes([buf[i + 2], buf[i + 3]]) as usize;
                    if len == 0 || i + len > end {
                        break;
                    }
                    if let Some(p) = resolve(&buf[i..i + len], &mounts) {
                        match typ {
                            INFO_OLD_DFID_NAME => old = Some(p),
                            INFO_NEW_DFID_NAME => new = Some(p),
                            INFO_DFID_NAME => plain = Some(p),
                            _ => {}
                        }
                    }
                    i += len;
                }
                if m.pid != me {
                    let pid = m.pid as u32;
                    let rel = |p: &Path| cfg.is_protected(p) || p.starts_with(&cfg.install_dir) || p.starts_with(&cfg.data_dir);
                    if m.mask & FAN_RENAME != 0 {
                        if let (Some(o), Some(nw)) = (old, new) {
                            if rel(&o) || rel(&nw) {
                                let _ = tx.send(Event::new(pid, EventKind::FileRename { from: o, to: nw }));
                            }
                        }
                    } else if m.mask & FAN_MOVED_FROM != 0 {
                        if let Some(p) = plain {
                            moved_from.insert(m.pid, p);
                        }
                    } else if m.mask & FAN_MOVED_TO != 0 {
                        if let (Some(o), Some(nw)) = (moved_from.remove(&m.pid), plain) {
                            if rel(&o) || rel(&nw) {
                                let _ = tx.send(Event::new(pid, EventKind::FileRename { from: o, to: nw }));
                            }
                        }
                    } else if m.mask & FAN_DELETE != 0 {
                        if let Some(p) = plain {
                            if rel(&p) {
                                let _ = tx.send(Event::new(pid, EventKind::FileDelete { path: p }));
                            }
                        }
                    }
                }
                if moved_from.len() > 1000 {
                    moved_from.clear();
                }
                off = end;
            }
        }
    }).map_err(|e| e.to_string())?;
    Ok(desc)
}

/// Info record (hdr 4 bytes, fsid 8, file_handle{bytes u32, type i32, handle[bytes]}, name\0) -> full path.
fn resolve(rec: &[u8], mounts: &[([i32; 2], i32)]) -> Option<PathBuf> {
    if rec.len() < 4 + 8 + 8 {
        return None;
    }
    let fsid = [i32::from_ne_bytes(rec[4..8].try_into().ok()?), i32::from_ne_bytes(rec[8..12].try_into().ok()?)];
    let hb = u32::from_ne_bytes(rec[12..16].try_into().ok()?) as usize;
    let fh_end = 12 + 8 + hb;
    if fh_end > rec.len() {
        return None;
    }
    let mfd = mounts.iter().find(|(f, _)| *f == fsid).map(|(_, m)| *m).or_else(|| mounts.first().map(|(_, m)| *m))?;
    // the kernel's struct file_handle is exactly the bytes at rec[12..fh_end]
    let mut fh = rec[12..fh_end].to_vec();
    let dfd = unsafe { libc::syscall(libc::SYS_open_by_handle_at, mfd, fh.as_mut_ptr(), libc::O_PATH | libc::O_CLOEXEC) } as i32;
    if dfd < 0 {
        return None;
    }
    let dir = std::fs::read_link(format!("/proc/self/fd/{dfd}")).ok();
    unsafe { libc::close(dfd) };
    let name_bytes = &rec[fh_end..];
    let name_end = name_bytes.iter().position(|&b| b == 0).unwrap_or(name_bytes.len());
    let name = std::ffi::OsStr::from_bytes(&name_bytes[..name_end]);
    let dir = dir?;
    Some(if name.is_empty() || name == "." { dir } else { dir.join(name) })
}

// --------------------------------------------------------------------------- process connector
const NETLINK_CONNECTOR: i32 = 11;
const CN_IDX_PROC: u32 = 1;
const CN_VAL_PROC: u32 = 1;
const PROC_CN_MCAST_LISTEN: u32 = 1;
const PROC_EVENT_EXEC: u32 = 0x2;
const PROC_EVENT_EXIT: u32 = 0x8000_0000;

fn proc_connector(tx: Sender<Event>) -> Result<(), String> {
    let s = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, NETLINK_CONNECTOR) };
    if s < 0 {
        return Err(last_err("socket"));
    }
    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as u16;
    sa.nl_groups = CN_IDX_PROC;
    sa.nl_pid = 0;
    if unsafe { libc::bind(s, &sa as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_nl>() as u32) } < 0 {
        unsafe { libc::close(s) };
        return Err(last_err("bind"));
    }
    // nlmsghdr(16) + cn_msg(20) + op(4)
    let mut msg = vec![0u8; 40];
    msg[0..4].copy_from_slice(&40u32.to_ne_bytes());
    msg[4..6].copy_from_slice(&(libc::NLMSG_DONE as u16).to_ne_bytes());
    msg[12..16].copy_from_slice(&std::process::id().to_ne_bytes());
    msg[16..20].copy_from_slice(&CN_IDX_PROC.to_ne_bytes());
    msg[20..24].copy_from_slice(&CN_VAL_PROC.to_ne_bytes());
    msg[32..34].copy_from_slice(&4u16.to_ne_bytes());
    msg[36..40].copy_from_slice(&PROC_CN_MCAST_LISTEN.to_ne_bytes());
    if unsafe { libc::send(s, msg.as_ptr() as *const _, msg.len(), 0) } < 0 {
        unsafe { libc::close(s) };
        return Err(last_err("send"));
    }
    // make sure events actually arrive (containers can bind but receive nothing)
    let tv = libc::timeval { tv_sec: 2, tv_usec: 0 };
    unsafe { libc::setsockopt(s, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &tv as *const _ as *const _, std::mem::size_of::<libc::timeval>() as u32) };
    let _ = std::process::Command::new("true").status();
    let mut buf = vec![0u8; 8192];
    let n = unsafe { libc::recv(s, buf.as_mut_ptr() as *mut _, buf.len(), 0) };
    if n <= 0 {
        unsafe { libc::close(s) };
        return Err("no events received (not in the host network namespace?)".into());
    }
    let tv = libc::timeval { tv_sec: 0, tv_usec: 0 };
    unsafe { libc::setsockopt(s, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &tv as *const _ as *const _, std::mem::size_of::<libc::timeval>() as u32) };
    std::thread::Builder::new().name("proc-cn".into()).spawn(move || loop {
        let n = unsafe { libc::recv(s, buf.as_mut_ptr() as *mut _, buf.len(), 0) };
        if n <= 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            // ENOBUFS: we fell behind; keep going
            continue;
        }
        let b = &buf[..n as usize];
        if b.len() < 36 + 16 + 8 {
            continue;
        }
        let ev = &b[36..];
        let what = u32::from_ne_bytes(ev[0..4].try_into().unwrap());
        let data = &ev[16..];
        let pid = i32::from_ne_bytes(data[0..4].try_into().unwrap());
        let tgid = i32::from_ne_bytes(data[4..8].try_into().unwrap());
        if pid != tgid {
            continue; // thread, not a process
        }
        let pid = tgid as u32;
        match what {
            PROC_EVENT_EXEC => {
                let exe = std::fs::read_link(format!("/proc/{pid}/exe")).map(|p| p.display().to_string()).unwrap_or_default();
                let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
                let cmdline = String::from_utf8_lossy(&cmd).replace('\0', " ").trim().to_string();
                let ppid = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()
                    .and_then(|s| s.rsplit_once(')').and_then(|(_, r)| r.split_whitespace().nth(1).and_then(|x| x.parse().ok())))
                    .unwrap_or(0);
                let _ = tx.send(Event::new(pid, EventKind::ProcessStart { exe, cmdline, ppid }));
            }
            PROC_EVENT_EXIT => {
                let _ = tx.send(Event::new(pid, EventKind::ProcessExit));
            }
            _ => {}
        }
    }).map_err(|e| e.to_string())?;
    Ok(())
}

// --------------------------------------------------------------------------- connections
fn parse_proc_net(text: &str, v6: bool) -> Vec<(u64, String, u16)> {
    let mut out = vec![];
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 || f[3] != "01" {
            continue; // ESTABLISHED only
        }
        let Some((addr, port)) = f[2].split_once(':') else { continue };
        let port = u16::from_str_radix(port, 16).unwrap_or(0);
        let ip = if v6 {
            let b = hex::decode(addr).unwrap_or_default();
            if b.len() != 16 { continue; }
            let mut o = [0u8; 16];
            for w in 0..4 {
                let word = u32::from_ne_bytes(b[w * 4..w * 4 + 4].try_into().unwrap());
                o[w * 4..w * 4 + 4].copy_from_slice(&word.to_be_bytes());
            }
            let a = std::net::Ipv6Addr::from(o);
            match a.to_ipv4_mapped() { Some(v4) => std::net::IpAddr::V4(v4), None => std::net::IpAddr::V6(a) }
        } else {
            let v = u32::from_str_radix(addr, 16).unwrap_or(0);
            std::net::IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(v)))
        };
        if ip.is_loopback() || ip.is_unspecified() {
            continue;
        }
        let inode: u64 = f[9].parse().unwrap_or(0);
        out.push((inode, ip.to_string(), port));
    }
    out
}

fn inode_owners(want: &std::collections::HashSet<u64>) -> HashMap<u64, u32> {
    let mut m = HashMap::new();
    let Ok(rd) = std::fs::read_dir("/proc") else { return m };
    for e in rd.flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else { continue };
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
        for fd in fds.flatten() {
            if let Ok(l) = std::fs::read_link(fd.path()) {
                let l = l.to_string_lossy();
                if let Some(i) = l.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']')).and_then(|i| i.parse().ok()) {
                    if want.contains(&i) {
                        m.insert(i, pid);
                    }
                }
            }
        }
        if m.len() == want.len() {
            break;
        }
    }
    m
}

fn net_poll(tx: Sender<Event>) {
    std::thread::Builder::new().name("net-poll".into()).spawn(move || {
        let mut seen: std::collections::HashSet<u64> = Default::default();
        loop {
            let mut now = vec![];
            for (f, v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
                if let Ok(t) = std::fs::read_to_string(f) {
                    now.extend(parse_proc_net(&t, v6));
                }
            }
            let fresh: std::collections::HashSet<u64> = now.iter().map(|(i, _, _)| *i).filter(|i| *i != 0 && !seen.contains(i)).collect();
            if !fresh.is_empty() {
                let owners = inode_owners(&fresh);
                for (i, ip, port) in &now {
                    if fresh.contains(i) {
                        let pid = owners.get(i).copied().unwrap_or(0);
                        let _ = tx.send(Event::new(pid, EventKind::NetConnect { addr: ip.clone(), port: *port }));
                    }
                }
            }
            seen = now.iter().map(|(i, _, _)| *i).collect();
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
    }).ok();
}

#[cfg(test)]
mod tests {
    #[test]
    fn proc_net_parse() {
        let t = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 111 1\n   1: 0A00020F:C350 08080808:01BB 01 00000000:00000000 00:00000000 00000000     0        0 222 1\n";
        let r = super::parse_proc_net(t, false);
        assert_eq!(r, vec![(222, "8.8.8.8".to_string(), 443)]);
    }
}
