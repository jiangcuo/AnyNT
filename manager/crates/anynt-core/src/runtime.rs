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

/// Map a session name to its macOS filesystem Unix socket path, matching `pn::unix_socket_path` in `os_compat.hpp`.
#[cfg(target_os = "macos")]
pub fn macos_socket_path(name: &str) -> PathBuf {
    if name.starts_with('/') || name.starts_with('.') {
        return PathBuf::from(name);
    }
    let safe: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let uid = unsafe { libc::getuid() };
    let prefix = format!("/tmp/anynt-{uid}-");
    let path = format!("{prefix}{safe}.sock");
    if path.len() >= 104 {
        let mut h: u64 = 0xCBF29CE484222325;
        for b in name.bytes() {
            h = (h ^ u64::from(b)).wrapping_mul(0x100000001B3);
        }
        PathBuf::from(format!("{prefix}{h:016x}.sock"))
    } else {
        PathBuf::from(path)
    }
}

/// Check if an abstract Unix socket `@<name>` (Linux) or filesystem session socket (macOS) is currently listening.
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
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let path = macos_socket_path(name);
        if !path.exists() {
            return false;
        }
        let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        let bytes = cpath.as_bytes_with_nul();
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        if fd < 0 {
            return false;
        }
        let ok = unsafe {
            let fl = libc::fcntl(fd, libc::F_GETFL, 0);
            if fl >= 0 {
                libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
            }
            let mut addr: libc::sockaddr_un = std::mem::zeroed();
            addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
            if bytes.len() > addr.sun_path.len() {
                libc::close(fd);
                return false;
            }
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr() as *const libc::c_char,
                addr.sun_path.as_mut_ptr(),
                bytes.len(),
            );
            let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len();
            addr.sun_len = len as u8;
            let rc = libc::connect(
                fd,
                (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                len as libc::socklen_t,
            );
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            libc::close(fd);
            rc == 0 || err == libc::EINPROGRESS
        };
        ok
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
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

/// Scan host processes for all live `anynt` / `pocketnt` / `pntview` processes belonging to this instance.
pub fn inspect_runtime(cfg: &InstanceConfig, paths: &ManagerPaths) -> RuntimeStatus {
    let mut st = RuntimeStatus::default();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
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

    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = Command::new("ps")
            .args(["-axo", "pid=,rss=,ucomm=,command="])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            if output.status.success() {
                let listing = String::from_utf8_lossy(&output.stdout);
                for line in listing.lines() {
                    let Some((pid, rss_kb, ucomm, cmdline)) = parse_macos_ps_line(line) else {
                        continue;
                    };
                    let args: Vec<String> = cmdline.split_whitespace().map(|s| s.to_string()).collect();
                    if args.is_empty() {
                        continue;
                    }

                    // Use kernel `ucomm` first so executable paths containing spaces
                    // (e.g. `/Applications/AnyNT Manager.app/Contents/libexec/anynt/anynt`)
                    // are never misparsed when `cmdline` is split on whitespace.
                    let argv0_base = Path::new(&args[0])
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();

                    if ucomm == "pntview" || argv0_base == "pntview" {
                        let matches_session = args
                            .windows(2)
                            .any(|w| (w[0] == "--session" || w[0] == "-s") && w[1] == cfg.session_name);
                        let is_capture = args.iter().any(|a| a == "--headless-dump");
                        if matches_session && !is_capture {
                            st.viewer_attached = true;
                        }
                        continue;
                    }

                    let is_anynt_proc = matches!(ucomm, "anynt" | "pocketnt")
                        || matches!(argv0_base.as_str(), "anynt" | "pocketnt");
                    if !is_anynt_proc {
                        continue;
                    }

                    let has_matching_session = args
                        .windows(2)
                        .any(|w| w[0] == "--session" && w[1] == cfg.session_name);
                    let has_matching_root = args
                        .windows(2)
                        .any(|w| w[0] == "--root" && (w[1] == root_str || w[1] == canon_str))
                        || cmdline.contains(&format!("--root {root_str}"))
                        || cmdline.contains(&format!("--root {canon_str}"));

                    if !has_matching_session && !has_matching_root {
                        continue;
                    }

                    let rss_bytes = rss_kb.saturating_mul(1024);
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

#[cfg(target_os = "macos")]
fn parse_macos_ps_line(line: &str) -> Option<(u32, u64, &str, &str)> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    let pid_end = trimmed.find(char::is_whitespace)?;
    let pid: u32 = trimmed[..pid_end].parse().ok()?;
    let rest1 = trimmed[pid_end..].trim_start();
    let rss_end = rest1.find(char::is_whitespace)?;
    let rss_kb: u64 = rest1[..rss_end].parse().ok()?;
    let rest2 = rest1[rss_end..].trim_start();
    let ucomm_end = rest2.find(char::is_whitespace)?;
    let ucomm = &rest2[..ucomm_end];
    let cmdline = rest2[ucomm_end..].trim_start();
    if cmdline.is_empty() {
        return None;
    }
    Some((pid, rss_kb, ucomm, cmdline))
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn short_win_name(s: &str) -> String {
    s.rsplit(['\\', '/']).next().unwrap_or(s).to_string()
}

/// Locate Homebrew / bundled MoltenVK Vulkan ICD manifest on macOS if installed.
#[cfg(target_os = "macos")]
fn find_macos_moltenvk_icd_in(candidates: &[PathBuf]) -> Option<PathBuf> {
    candidates.iter().find(|p| p.is_file()).cloned()
}

#[cfg(target_os = "macos")]
fn default_macos_moltenvk_icd() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(prefix) = exe.parent().and_then(|d| d.parent()) {
            candidates.push(prefix.join("Resources/vulkan/icd.d/MoltenVK_icd.json"));
            candidates.push(prefix.join("etc/vulkan/icd.d/MoltenVK_icd.json"));
            candidates.push(prefix.join("share/vulkan/icd.d/MoltenVK_icd.json"));
        }
    }
    for p in [
        "/opt/homebrew/etc/vulkan/icd.d/MoltenVK_icd.json",
        "/opt/homebrew/share/vulkan/icd.d/MoltenVK_icd.json",
        "/opt/homebrew/opt/molten-vk/etc/vulkan/icd.d/MoltenVK_icd.json",
        "/opt/homebrew/opt/molten-vk/share/vulkan/icd.d/MoltenVK_icd.json",
        "/usr/local/etc/vulkan/icd.d/MoltenVK_icd.json",
        "/usr/local/share/vulkan/icd.d/MoltenVK_icd.json",
        "/usr/local/opt/molten-vk/etc/vulkan/icd.d/MoltenVK_icd.json",
        "/usr/local/opt/molten-vk/share/vulkan/icd.d/MoltenVK_icd.json",
    ] {
        candidates.push(PathBuf::from(p));
    }
    find_macos_moltenvk_icd_in(&candidates)
}

/// Collect instance environment variables (GPU, Vulkan ICD on macOS, DPI, screen size, WOW64, Box64, custom env).
fn collect_instance_env(
    cfg: &InstanceConfig,
    #[cfg(target_os = "macos")] default_icd: Option<PathBuf>,
) -> Vec<(String, String)> {
    let mut env = vec![
        ("POCKETNT_GPU".to_string(), if cfg.gpu_enabled { "1" } else { "0" }.to_string()),
        ("POCKETNT_X86".to_string(), if cfg.wow64_enabled { "1" } else { "0" }.to_string()),
        ("POCKETNT_SCREEN_SIZE".to_string(), format!("{}x{}", cfg.width, cfg.height)),
        ("POCKETNT_DPI".to_string(), cfg.dpi.clamp(96, 480).to_string()),
        ("BOX64_DYNAREC".to_string(), if cfg.box64_dynarec { "1" } else { "0" }.to_string()),
        ("BOX64_DYNAREC_STRONGMEM".to_string(), cfg.box64_strongmem.to_string()),
    ];

    #[cfg(target_os = "macos")]
    if cfg.gpu_enabled {
        let extra_has_vk = cfg
            .extra_env
            .get("VK_ICD_FILENAMES")
            .is_some_and(|v| !v.trim().is_empty())
            || cfg
                .extra_env
                .get("VK_DRIVER_FILES")
                .is_some_and(|v| !v.trim().is_empty());
        let proc_icd = std::env::var("VK_ICD_FILENAMES")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let proc_driver = std::env::var("VK_DRIVER_FILES")
            .ok()
            .filter(|v| !v.trim().is_empty());

        if !extra_has_vk {
            if let Some(v) = proc_icd.as_ref() {
                env.push(("VK_ICD_FILENAMES".to_string(), v.clone()));
            }
            if let Some(v) = proc_driver.as_ref() {
                env.push(("VK_DRIVER_FILES".to_string(), v.clone()));
            }
            if proc_icd.is_none() && proc_driver.is_none() {
                if let Some(icd) = default_icd {
                    let s = icd.to_string_lossy().into_owned();
                    env.push(("VK_ICD_FILENAMES".to_string(), s.clone()));
                    env.push(("VK_DRIVER_FILES".to_string(), s));
                }
            }
        }
    }

    for (k, v) in &cfg.extra_env {
        if !k.trim().is_empty() {
            if let Some(slot) = env.iter_mut().find(|(ek, _)| ek == k) {
                slot.1 = v.clone();
            } else {
                env.push((k.clone(), v.clone()));
            }
        }
    }
    env
}

/// Apply instance environment variables (GPU, DPI, screen size, WOW64, Box64, custom env) to a Command.
pub fn apply_instance_env(cmd: &mut Command, cfg: &InstanceConfig) {
    #[cfg(target_os = "macos")]
    let vars = collect_instance_env(cfg, default_macos_moltenvk_icd());
    #[cfg(not(target_os = "macos"))]
    let vars = collect_instance_env(cfg);

    for (k, v) in vars {
        cmd.env(k, v);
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

#[cfg(target_os = "macos")]
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(target_os = "macos")]
fn build_macos_terminal_command(
    anynt: &Path,
    cfg: &InstanceConfig,
    program: &str,
    default_icd: Option<PathBuf>,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    let env_vars = collect_instance_env(cfg, default_icd);
    if !env_vars.is_empty() {
        parts.push("env".to_string());
        for (k, v) in env_vars {
            parts.push(shell_quote(&format!("{k}={v}")));
        }
    }
    parts.push(shell_quote(&anynt.to_string_lossy()));
    parts.push("--root".to_string());
    parts.push(shell_quote(&cfg.rootfs_path.to_string_lossy()));
    if cfg.acp > 0 {
        parts.push("--acp".to_string());
        parts.push(cfg.acp.to_string());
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
            parts.push("--drive".to_string());
            parts.push(shell_quote(&spec));
        }
    }
    if let Some(iso) = &cfg.iso_path {
        if iso.exists() {
            parts.push("--iso".to_string());
            parts.push(shell_quote(&iso.to_string_lossy()));
        }
    }
    parts.push(shell_quote(program));
    parts.join(" ")
}

/// Open `program` in a terminal window of the host. Console programs started through the session have no window
/// of their own: what they print goes to the session's log.
pub fn open_terminal_window(cfg: &InstanceConfig, bins: &HostBinaries, program: &str) -> Result<()> {
    let anynt = bins
        .anynt
        .as_ref()
        .ok_or_else(|| CoreError::MissingBinary("anynt".into()))?;

    #[cfg(target_os = "macos")]
    {
        let shell_cmd = build_macos_terminal_command(anynt, cfg, program, default_macos_moltenvk_icd());
        let escaped = shell_cmd.replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!(
            "tell application \"Terminal\"\n  activate\n  do script \"{escaped}\"\nend tell"
        );
        Command::new("osascript")
            .args(["-e", &script])
            .spawn()
            .map_err(|e| CoreError::Other(text!("无法打开终端: {e}", "Could not open Terminal: {e}")))?;
        return Ok(());
    }

    #[cfg(not(target_os = "macos"))]
    {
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

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_socket_path_matches_os_compat() {
        let p = macos_socket_path("anynt_win11");
        let s = p.to_string_lossy();
        assert!(s.starts_with("/tmp/anynt-"));
        assert!(s.ends_with("-anynt_win11.sock"));
        assert_eq!(macos_socket_path("/tmp/custom.sock"), PathBuf::from("/tmp/custom.sock"));
        assert!(!is_abstract_socket_listening("anynt_definitely_nonexistent_test_99999"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_moltenvk_icd_and_terminal_command_env() {
        use crate::config::StorageKind;

        let dir = std::env::temp_dir().join(format!("anynt-vk-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let etc_icd = dir.join("etc/vulkan/icd.d/MoltenVK_icd.json");
        let share_icd = dir.join("share/vulkan/icd.d/MoltenVK_icd.json");
        fs::create_dir_all(etc_icd.parent().unwrap()).unwrap();
        fs::create_dir_all(share_icd.parent().unwrap()).unwrap();
        fs::write(&etc_icd, b"{}").unwrap();
        fs::write(&share_icd, b"{}").unwrap();

        let found = find_macos_moltenvk_icd_in(&[etc_icd.clone(), share_icd.clone()]);
        assert_eq!(found.as_deref(), Some(etc_icd.as_path()));

        let mut cfg = InstanceConfig::new(
            "win11".into(),
            "Win11".into(),
            StorageKind::Directory,
            dir.join("my root"),
        );
        cfg.gpu_enabled = true;
        cfg.acp = 936;
        cfg.extra_env.insert("CUSTOM_FOO".into(), "bar baz".into());

        // When gpu_enabled = true and extra_env does not override VK_*, default ICD is applied (unless host env set).
        let env_gpu = collect_instance_env(&cfg, Some(etc_icd.clone()));
        assert!(env_gpu.iter().any(|(k, v)| k == "POCKETNT_GPU" && v == "1"));
        assert!(env_gpu.iter().any(|(k, v)| k == "CUSTOM_FOO" && v == "bar baz"));
        if std::env::var("VK_ICD_FILENAMES").unwrap_or_default().trim().is_empty()
            && std::env::var("VK_DRIVER_FILES").unwrap_or_default().trim().is_empty()
        {
            let expected = etc_icd.to_string_lossy().to_string();
            assert!(env_gpu.iter().any(|(k, v)| k == "VK_ICD_FILENAMES" && v == &expected));
            assert!(env_gpu.iter().any(|(k, v)| k == "VK_DRIVER_FILES" && v == &expected));
        }

        // Explicit extra_env override takes precedence.
        cfg.extra_env.insert("VK_DRIVER_FILES".into(), "/custom/icd.json".into());
        let env_override = collect_instance_env(&cfg, Some(etc_icd.clone()));
        assert!(env_override.iter().any(|(k, v)| k == "VK_DRIVER_FILES" && v == "/custom/icd.json"));
        assert!(!env_override.iter().any(|(k, v)| k == "VK_ICD_FILENAMES" && v == &etc_icd.to_string_lossy()));

        // Disabled GPU must not inject default MoltenVK ICD.
        cfg.extra_env.remove("VK_DRIVER_FILES");
        cfg.gpu_enabled = false;
        let env_cpu = collect_instance_env(&cfg, Some(etc_icd.clone()));
        assert!(env_cpu.iter().any(|(k, v)| k == "POCKETNT_GPU" && v == "0"));
        assert!(!env_cpu.iter().any(|(k, _)| k == "VK_ICD_FILENAMES"));

        // Terminal command passes env, --root, --acp, and program cleanly quoted.
        let cmd = build_macos_terminal_command(
            Path::new("/Applications/AnyNT Manager.app/Contents/libexec/anynt/anynt"),
            &cfg,
            r"C:\Windows\System32\cmd.exe",
            Some(etc_icd),
        );
        assert!(cmd.starts_with("env "));
        assert!(cmd.contains("'POCKETNT_GPU=0'"));
        assert!(cmd.contains("'CUSTOM_FOO=bar baz'"));
        assert!(cmd.contains("'/Applications/AnyNT Manager.app/Contents/libexec/anynt/anynt'"));
        assert!(cmd.contains("--root "));
        assert!(cmd.contains("--acp 936"));
        assert!(cmd.ends_with(r"'C:\Windows\System32\cmd.exe'"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_ps_parsing_handles_spaces_in_app_bundle_path() {
        let line_anynt = " 21936  30720 anynt            /Applications/AnyNT Manager.app/Contents/libexec/anynt/anynt --root /Users/demo/win11 --session anynt_win11";
        let (pid, rss_kb, ucomm, cmdline) = parse_macos_ps_line(line_anynt).unwrap();
        assert_eq!(pid, 21936);
        assert_eq!(rss_kb, 30720);
        assert_eq!(ucomm, "anynt");
        assert!(cmdline.contains("--session anynt_win11"));

        let line_view = " 21940  22176 pntview          /Applications/AnyNT Manager.app/Contents/libexec/anynt/pntview --session anynt_win11 --width 1280";
        let (vpid, vrss, vucomm, vcmd) = parse_macos_ps_line(line_view).unwrap();
        assert_eq!(vpid, 21940);
        assert_eq!(vrss, 22176);
        assert_eq!(vucomm, "pntview");
        assert!(vcmd.contains("--session anynt_win11"));
    }
}
