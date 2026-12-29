use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use crate::config::{InstanceConfig, ManagerPaths};
use crate::{text, CoreError, HostBinaries, Result};

#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    pub program: String,
    pub rss_bytes: u64,
    pub is_session_host: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RuntimeStatus {
    pub running: bool,
    pub session_pid: Option<u32>,
    pub viewer_attached: bool,
    pub process_count: usize,
    pub total_rss_bytes: u64,
    pub processes: Vec<ProcessInfo>,
}

/// Check if an abstract Unix socket `@<name>` is currently listening (passive read of `/proc/net/unix`).
pub fn is_abstract_socket_listening(name: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = fs::read_to_string("/proc/net/unix") {
            let needle = format!("@{name}");
            for line in text.lines() {
                if let Some(last) = line.split_whitespace().last() {
                    if last == needle {
                        return true;
                    }
                }
            }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = name;
        false
    }
}

/// Check whether a process PID exists on the host.
pub fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Scan `/proc` for all live `anynt` / `pocketnt` / `pntview` processes belonging to this instance.
pub fn inspect_runtime(cfg: &InstanceConfig, paths: &ManagerPaths) -> RuntimeStatus {
    let mut st = RuntimeStatus::default();
    #[cfg(target_os = "linux")]
    let (root_str, canon_str) = {
        let canonical_root = fs::canonicalize(&cfg.rootfs_path)
            .unwrap_or_else(|_| cfg.rootfs_path.clone());
        (
            cfg.rootfs_path.to_string_lossy().to_string(),
            canonical_root.to_string_lossy().to_string(),
        )
    };

    if let Ok(raw_pid) = fs::read_to_string(paths.pid_file(&cfg.id)) {
        if let Ok(pid) = raw_pid.trim().parse::<u32>() {
            if pid_alive(pid) {
                st.session_pid = Some(pid);
                st.running = true;
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let fname = entry.file_name();
                let Ok(pid) = fname.to_string_lossy().parse::<u32>() else {
                    continue;
                };
                let Ok(cmd_bytes) = fs::read(entry.path().join("cmdline")) else {
                    continue;
                };
                if cmd_bytes.is_empty() {
                    continue;
                }
                let args: Vec<String> = cmd_bytes
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect();
                if args.is_empty() {
                    continue;
                }

                let argv0_base = Path::new(&args[0])
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();

                if argv0_base == "pntview" {
                    let matches_session = args
                        .windows(2)
                        .any(|w| (w[0] == "--session" || w[0] == "-s") && w[1] == cfg.session_name);
                    // A preview capture has no window, so nobody is looking through it.
                    let is_capture = args.iter().any(|a| a == "--headless-dump");
                    if matches_session && !is_capture {
                        st.viewer_attached = true;
                    }
                    continue;
                }

                let is_anynt_proc = argv0_base == "anynt" || argv0_base == "pocketnt";
                if !is_anynt_proc {
                    continue;
                }

                let has_matching_session = args
                    .windows(2)
                    .any(|w| w[0] == "--session" && w[1] == cfg.session_name);
                let has_matching_root = args
                    .windows(2)
                    .any(|w| w[0] == "--root" && (w[1] == root_str || w[1] == canon_str));

                if !has_matching_session && !has_matching_root {
                    continue;
                }

                let rss_bytes = read_proc_rss_bytes(&entry.path().join("statm"));
                let is_session_host = has_matching_session;
                if is_session_host && st.session_pid.is_none() {
                    st.session_pid = Some(pid);
                }

                let program = extract_windows_prog_label(&args, is_session_host);
                st.total_rss_bytes = st.total_rss_bytes.saturating_add(rss_bytes);
                st.processes.push(ProcessInfo {
                    pid,
                    program,
                    rss_bytes,
                    is_session_host,
                });
            }
        }
    }

    if is_abstract_socket_listening(&cfg.session_name) || !st.processes.is_empty() {
        st.running = true;
    }
    st.processes.sort_by(|a, b| {
        b.is_session_host
            .cmp(&a.is_session_host)
            .then_with(|| b.rss_bytes.cmp(&a.rss_bytes))
    });
    st.process_count = st.processes.len();
    st
}

#[cfg(target_os = "linux")]
fn read_proc_rss_bytes(statm_path: &Path) -> u64 {
    let Ok(text) = fs::read_to_string(statm_path) else {
        return 0;
    };
    let mut parts = text.split_whitespace();
    let _size = parts.next();
    let rss_pages: u64 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let ps = if page_size > 0 { page_size as u64 } else { 4096 };
    rss_pages.saturating_mul(ps)
}

#[cfg(target_os = "linux")]
fn extract_windows_prog_label(args: &[String], is_session_host: bool) -> String {
    if is_session_host {
        return text!("anynt (会话守护)", "anynt (session host)").to_string();
    }
    // Find last non-flag argument that looks like a Windows program or --child.
    if args.iter().any(|a| a == "--child") {
        // Sometimes child processes overwrite argv or stay as `--child`.
        if let Some(last) = args.last() {
            if !last.starts_with('-') && last != "pocketnt" && last != "anynt" {
                return short_win_name(last);
            }
        }
        return text!("Windows 子进程", "Windows child process").to_string();
    }
    for a in args.iter().skip(1).rev() {
        if a.ends_with(".exe") || a.ends_with(".EXE") || a.contains('\\') {
            return short_win_name(a);
        }
    }
    args.first().cloned().unwrap_or_else(|| "anynt".into())
}

#[cfg(target_os = "linux")]
fn short_win_name(s: &str) -> String {
    s.rsplit(['\\', '/']).next().unwrap_or(s).to_string()
}

/// Apply instance environment variables (GPU, DPI, screen size, WOW64, Box64, custom env) to a Command.
pub fn apply_instance_env(cmd: &mut Command, cfg: &InstanceConfig) {
    cmd.env("POCKETNT_GPU", if cfg.gpu_enabled { "1" } else { "0" });
    cmd.env("POCKETNT_X86", if cfg.wow64_enabled { "1" } else { "0" });
    cmd.env("POCKETNT_SCREEN_SIZE", format!("{}x{}", cfg.width, cfg.height));
    cmd.env("POCKETNT_DPI", cfg.dpi.clamp(96, 480).to_string());
    cmd.env("BOX64_DYNAREC", if cfg.box64_dynarec { "1" } else { "0" });
    cmd.env("BOX64_DYNAREC_STRONGMEM", cfg.box64_strongmem.to_string());
    for (k, v) in &cfg.extra_env {
        if !k.trim().is_empty() {
            cmd.env(k, v);
        }
    }
}

/// Start the instance's detached background `anynt --session` daemon (survives closing manager/pntview).
pub fn start_session_background(
    cfg: &InstanceConfig,
    paths: &ManagerPaths,
    bins: &HostBinaries,
) -> Result<u32> {
    let anynt = bins
        .anynt
        .as_ref()
        .ok_or_else(|| CoreError::MissingBinary("anynt".into()))?;

    let status = inspect_runtime(cfg, paths);
    if status.running {
        if let Some(pid) = status.session_pid {
            return Ok(pid);
        }
    }

    if !cfg.rootfs_path.exists() {
        return Err(CoreError::Other(text!(
            "实例目录不存在: {}",
            "Instance folder not found: {}",
            cfg.rootfs_path.display()
        )));
    }

    let inst_dir = paths.instance_dir(&cfg.id);
    fs::create_dir_all(&inst_dir)?;
    let log_path = paths.log_file(&cfg.id);
    let log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;
    let log_err = log_file.try_clone()?;

    let mut cmd = Command::new(anynt);
    cmd.arg("--root")
        .arg(&cfg.rootfs_path)
        .arg("--session")
        .arg(&cfg.session_name)
        .arg("--log")
        .arg(&log_path);

    if cfg.acp > 0 {
        cmd.arg("--acp").arg(cfg.acp.to_string());
    }
    match cfg.log_level {
        1 => {
            cmd.arg("-v");
        }
        2.. => {
            cmd.arg("-vv");
        }
        _ => {}
    }
    for d in &cfg.drives {
        if d.host_path.exists() {
            let spec = if d.label.trim().is_empty() {
                format!("{}={}", d.letter.to_ascii_uppercase(), d.host_path.display())
            } else {
                format!(
                    "{}={}={}",
                    d.letter.to_ascii_uppercase(),
                    d.host_path.display(),
                    d.label.trim()
                )
            };
            cmd.arg("--drive").arg(spec);
        }
    }
    if let Some(iso) = &cfg.iso_path {
        if iso.exists() {
            cmd.arg("--iso").arg(iso);
        }
    }

    apply_instance_env(&mut cmd, cfg);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Start in its own session (`setsid`) so closing anynt-manager never kills Windows!
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }

    let child = cmd
        .spawn()
        .map_err(|e| CoreError::Other(text!("启动 anynt 会话失败: {e}", "Could not start the anynt session: {e}")))?;
    let pid = child.id();
    let _ = fs::write(paths.pid_file(&cfg.id), format!("{pid}\n"));

    // Wait briefly (up to 3s) for abstract socket readiness so pntview can attach cleanly.
    for _ in 0..30 {
        if is_abstract_socket_listening(&cfg.session_name) {
            break;
        }
        if !pid_alive(pid) {
            return Err(CoreError::Other(text!(
                "anynt 会话启动后立即退出，请查看日志排查",
                "The anynt session ended right after its start. The log may tell why."
            )));
        }
        thread::sleep(Duration::from_millis(100));
    }

    Ok(pid)
}

/// Stop all processes belonging to this instance (graceful SIGTERM, optional SIGKILL).
pub fn stop_session(cfg: &InstanceConfig, paths: &ManagerPaths, force: bool) -> Result<()> {
    let st = inspect_runtime(cfg, paths);
    let mut pids: Vec<u32> = st.processes.iter().map(|p| p.pid).collect();
    if let Some(spid) = st.session_pid {
        if !pids.contains(&spid) {
            pids.push(spid);
        }
    }

    #[cfg(unix)]
    {
        let sig = if force { libc::SIGKILL } else { libc::SIGTERM };
        for &pid in &pids {
            unsafe {
                libc::kill(pid as libc::pid_t, sig);
            }
        }
        if !force && !pids.is_empty() {
            for _ in 0..25 {
                if pids.iter().all(|&p| !pid_alive(p)) {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
            for &pid in &pids {
                if pid_alive(pid) {
                    unsafe {
                        libc::kill(pid as libc::pid_t, libc::SIGKILL);
                    }
                }
            }
        }
    }

    let _ = fs::remove_file(paths.pid_file(&cfg.id));
    Ok(())
}

/// Kill a single Windows process inside the instance by host PID.
pub fn kill_single_process(pid: u32) -> Result<()> {
    #[cfg(unix)]
    {
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        if rc != 0 {
            return Err(CoreError::Other(text!("无法结束进程 PID {pid}", "Could not end the process with PID {pid}")));
        }
    }
    Ok(())
}

/// Attach a native SDL2 `pntview` desktop window to the instance (auto-starts session if stopped).
/// If `run_program` is `None`, opens/reconnects to the full Windows desktop (`pntshell.exe`).
pub fn launch_desktop_viewer(
    cfg: &InstanceConfig,
    paths: &ManagerPaths,
    bins: &HostBinaries,
    run_program: Option<&str>,
) -> Result<()> {
    let pntview = bins
        .pntview
        .as_ref()
        .ok_or_else(|| CoreError::MissingBinary("pntview".into()))?;

    let status = inspect_runtime(cfg, paths);
    if !status.running {
        start_session_background(cfg, paths, bins)?;
    }
    // A session started in the background runs without the desktop shell until somebody wants to see it.
    let has_shell = status
        .processes
        .iter()
        .any(|p| p.program.eq_ignore_ascii_case("pntshell.exe"));

    let mut cmd = Command::new(pntview);
    cmd.arg("--session")
        .arg(&cfg.session_name)
        .arg("--width")
        .arg(cfg.width.to_string())
        .arg("--height")
        .arg(cfg.height.to_string())
        .arg("--title")
        .arg(format!("AnyNT — {}", cfg.name));

    if let Some(prog) = run_program {
        cmd.arg("--run").arg(prog);
    } else if !has_shell {
        cmd.arg("--run").arg(r"C:\Windows\System32\pntshell.exe");
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }

    cmd.spawn()
        .map_err(|e| CoreError::Other(text!("启动 pntview 失败: {e}", "Could not start pntview: {e}")))?;
    Ok(())
}

/// Run a standalone Windows command synchronously (used by `anyntctl exec`).
pub fn exec_in_instance(
    cfg: &InstanceConfig,
    bins: &HostBinaries,
    program: &str,
    args: &[String],
) -> Result<i32> {
    let anynt = bins
        .anynt
        .as_ref()
        .ok_or_else(|| CoreError::MissingBinary("anynt".into()))?;

    let mut cmd = Command::new(anynt);
    cmd.arg("--root").arg(&cfg.rootfs_path);
    for d in &cfg.drives {
        if d.host_path.exists() {
            cmd.arg("--drive")
                .arg(format!("{}={}", d.letter.to_ascii_uppercase(), d.host_path.display()));
        }
    }
    if let Some(iso) = &cfg.iso_path {
        if iso.exists() {
            cmd.arg("--iso").arg(iso);
        }
    }
    apply_instance_env(&mut cmd, cfg);
    cmd.arg(program).args(args);
    let st = cmd.status()?;
    Ok(st.code().unwrap_or(1))
}

/// Open `program` in a terminal window of the host. Console programs started through the session have no window
/// of their own: what they print goes to the session's log.
pub fn open_terminal_window(cfg: &InstanceConfig, bins: &HostBinaries, program: &str) -> Result<()> {
    let anynt = bins
        .anynt
        .as_ref()
        .ok_or_else(|| CoreError::MissingBinary("anynt".into()))?;

    // Each terminal with the option that takes the command to run.
    let terminals = [
        ("x-terminal-emulator", "-e"),
        ("gnome-terminal", "--"),
        ("konsole", "-e"),
        ("xfce4-terminal", "-x"),
        ("xterm", "-e"),
    ];
    for (terminal, option) in terminals {
        let started = Command::new(terminal)
            .arg(option)
            .arg(anynt)
            .arg("--root")
            .arg(&cfg.rootfs_path)
            .arg(program)
            .spawn();
        if started.is_ok() {
            return Ok(());
        }
    }
    Err(CoreError::Other(text!(
        "未找到可用终端模拟器 (x-terminal-emulator / gnome-terminal / konsole / xterm)",
        "No terminal program found (x-terminal-emulator / gnome-terminal / konsole / xterm)"
    )))
}

/// Whether a program on drive C: is a console program, from the subsystem in its PE header.
pub fn is_console_program(rootfs: &Path, win_path: &str) -> bool {
    let Some(rest) = win_path
        .strip_prefix(r"C:\")
        .or_else(|| win_path.strip_prefix(r"c:\"))
    else {
        return false;
    };
    let mut head = Vec::new();
    match fs::File::open(rootfs.join(rest.replace('\\', "/"))) {
        Ok(file) => file.take(4096).read_to_end(&mut head).is_ok() && pe_subsystem(&head) == Some(3),
        Err(_) => false,
    }
}

/// The `Subsystem` field of a PE file: 2 = windows, 3 = console. It is at the same place for 32 and 64 bit.
fn pe_subsystem(head: &[u8]) -> Option<u16> {
    let pe = u32::from_le_bytes(head.get(0x3c..0x40)?.try_into().ok()?) as usize;
    if head.get(..2)? != b"MZ" || head.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    Some(u16::from_le_bytes(head.get(pe + 92..pe + 94)?.try_into().ok()?))
}

/// Capture a desktop thumbnail BMP via `pntview --headless-dump` ONLY when the instance is running
/// and no interactive viewer is currently attached (so we never disrupt an active user window).
pub fn capture_preview_if_detached(
    cfg: &InstanceConfig,
    paths: &ManagerPaths,
    bins: &HostBinaries,
) -> Result<Option<PathBuf>> {
    let st = inspect_runtime(cfg, paths);
    if !st.running || st.viewer_attached {
        return Ok(None);
    }
    let Some(pntview) = bins.pntview.as_ref() else {
        return Ok(None);
    };
    let out_bmp = paths.preview_bmp(&cfg.id);
    let status = Command::new(pntview)
        .arg("--session")
        .arg(&cfg.session_name)
        .arg("--width")
        .arg(cfg.width.to_string())
        .arg("--height")
        .arg(cfg.height.to_string())
        .arg("--headless-dump")
        .arg(&out_bmp)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if let Ok(s) = status {
        if s.success() && out_bmp.is_file() {
            return Ok(Some(out_bmp));
        }
    }
    Ok(None)
}

/// Read the last `max_bytes` of the instance's log file cleanly as UTF-8.
pub fn read_log_tail(paths: &ManagerPaths, id: &str, max_bytes: usize) -> String {
    let p = paths.log_file(id);
    let Ok(mut f) = fs::File::open(&p) else {
        return String::new();
    };
    let Ok(meta) = f.metadata() else {
        return String::new();
    };
    let len = meta.len() as usize;
    let start = len.saturating_sub(max_bytes);
    if start > 0 {
        let _ = f.seek(SeekFrom::Start(start as u64));
    }
    let mut buf = Vec::with_capacity(len - start);
    if f.read_to_end(&mut buf).is_err() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    if start > 0 {
        // Trim partial first line
        if let Some(pos) = text.find('\n') {
            return text[pos + 1..].to_string();
        }
    }
    text
}

/// Open a host path in the user's file manager (`xdg-open` on Linux, `open` on macOS).
pub fn open_in_file_manager(path: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    let opener = "open";
    #[cfg(not(target_os = "macos"))]
    let opener = "xdg-open";

    Command::new(opener)
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            CoreError::Other(text!(
                "无法打开文件管理器 ({opener}): {e}",
                "Could not open the file manager ({opener}): {e}"
            ))
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pe(subsystem: u16) -> Vec<u8> {
        let mut d = vec![0u8; 512];
        d[..2].copy_from_slice(b"MZ");
        d[0x3c] = 0x80;
        d[0x80..0x84].copy_from_slice(b"PE\0\0");
        d[0x80 + 92..0x80 + 94].copy_from_slice(&subsystem.to_le_bytes());
        d
    }

    #[test]
    fn subsystem_comes_from_the_pe_header() {
        assert_eq!(pe_subsystem(&pe(3)), Some(3));
        assert_eq!(pe_subsystem(&pe(2)), Some(2));
        assert_eq!(pe_subsystem(b"MZ"), None);
        assert_eq!(pe_subsystem(&pe(3)[..200]), None);
        assert_eq!(pe_subsystem(&[0; 512]), None);
    }
}
