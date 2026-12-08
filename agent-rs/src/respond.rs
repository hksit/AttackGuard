//! Process response: look up and kill a process (and the processes it started).
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

/// (exe path, command line) of a running process, best effort.
pub fn describe(pid: u32) -> (String, String) {
    let mut s = System::new();
    let p = Pid::from_u32(pid);
    s.refresh_processes_specifics(ProcessesToUpdate::Some(&[p]), true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::Always).with_cmd(UpdateKind::Always));
    match s.process(p) {
        Some(pr) => (
            pr.exe().map(|e| e.display().to_string()).unwrap_or_else(|| pr.name().to_string_lossy().into_owned()),
            pr.cmd().iter().map(|c| c.to_string_lossy()).collect::<Vec<_>>().join(" "),
        ),
        None => (format!("pid {pid}"), String::new()),
    }
}

/// Processes that must never be killed: killing them crashes or hangs the OS.
fn critical(pid: u32, name: &str) -> bool {
    if pid <= 4 || pid == std::process::id() {
        return true;
    }
    let n = name.to_ascii_lowercase();
    const WIN: &[&str] = &["csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "smss.exe", "system", "registry", "memory compression"];
    const UNIX: &[&str] = &["init", "systemd", "launchd", "kernel_task", "kthreadd", "loginwindow", "windowserver"];
    WIN.contains(&n.as_str()) || UNIX.contains(&n.as_str())
}

#[derive(Debug, Clone)]
pub struct KillReport {
    pub killed: Vec<(u32, String)>,
    pub failed: Vec<(u32, String, String)>,
    pub refused: Option<String>,
}

impl KillReport {
    pub fn summary(&self) -> String {
        if let Some(r) = &self.refused {
            return format!("not killed: {r}");
        }
        let mut s = format!("killed {} process(es): {}", self.killed.len(),
            self.killed.iter().map(|(p, n)| format!("{n} ({p})")).collect::<Vec<_>>().join(", "));
        if !self.failed.is_empty() {
            s += &format!("; could not kill: {}", self.failed.iter().map(|(p, n, e)| format!("{n} ({p}): {e}")).collect::<Vec<_>>().join(", "));
        }
        s
    }
}

/// Kill a process and every process it started. Children are found first and the whole tree is
/// suspended-then-killed so a parent cannot restart a child while we work.
pub fn kill_tree(pid: u32) -> KillReport {
    let mut s = System::new();
    s.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());
    let root = Pid::from_u32(pid);
    let name = s.process(root).map(|p| p.name().to_string_lossy().into_owned()).unwrap_or_default();
    let sys_path = describe(pid).0;
    if critical(pid, &name) || sys_path.starts_with("/System/") || sys_path.starts_with("/usr/libexec/") || sys_path.starts_with("/sbin/") {
        return KillReport { killed: vec![], failed: vec![], refused: Some(format!("{name} ({pid}) is a critical system process")) };
    }
    let mut tree = vec![pid];
    let mut i = 0;
    while i < tree.len() {
        let parent = Pid::from_u32(tree[i]);
        for (cp, pr) in s.processes() {
            if pr.parent() == Some(parent) && !tree.contains(&cp.as_u32()) && !critical(cp.as_u32(), &pr.name().to_string_lossy()) {
                tree.push(cp.as_u32());
            }
        }
        i += 1;
    }
    for &p in &tree {
        suspend(p);
    }
    let mut rep = KillReport { killed: vec![], failed: vec![], refused: None };
    for &p in tree.iter().rev() {
        let n = s.process(Pid::from_u32(p)).map(|x| x.name().to_string_lossy().into_owned()).filter(|n| !n.is_empty())
            .unwrap_or_else(|| std::path::Path::new(&describe(p).0).file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default());
        match kill_one(p) {
            Ok(()) => rep.killed.push((p, n)),
            Err(e) => rep.failed.push((p, n, e)),
        }
    }
    rep
}

#[cfg(unix)]
fn suspend(pid: u32) {
    unsafe { libc::kill(pid as i32, libc::SIGSTOP) };
}

#[cfg(unix)]
fn kill_one(pid: u32) -> Result<(), String> {
    let r = unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    if r == 0 {
        Ok(())
    } else {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ESRCH) { Ok(()) } else { Err(e.to_string()) }
    }
}

#[cfg(windows)]
fn suspend(_pid: u32) {
    // TerminateProcess is immediate on Windows; no separate suspend step needed.
}

#[cfg(windows)]
fn kill_one(pid: u32) -> Result<(), String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h.is_null() {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let ok = TerminateProcess(h, 0xC0DE_DEAD);
        CloseHandle(h);
        if ok == 0 { Err(std::io::Error::last_os_error().to_string()) } else { Ok(()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_critical_and_kills_tree() {
        assert!(kill_tree(std::process::id()).refused.is_some());
        assert!(kill_tree(1).refused.is_some());
        #[cfg(unix)]
        {
            // a shell that starts a child; killing the shell must take the child too
            let mut c = std::process::Command::new("sh").args(["-c", "sleep 300 & sleep 300"]).spawn().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(300));
            let rep = kill_tree(c.id());
            assert!(rep.killed.len() >= 2, "{}", rep.summary());
            let st = c.wait().unwrap();
            assert!(!st.success());
        }
    }
}
