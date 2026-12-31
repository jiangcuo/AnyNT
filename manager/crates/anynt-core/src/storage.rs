#[cfg(target_os = "linux")]
use std::fs::File;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::config::{SnapshotKind, SnapshotMeta, StorageKind};
use crate::{text, CoreError, Result};
use chrono::Utc;

#[cfg(target_os = "macos")]
extern "C" {
    fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: libc::c_uint) -> libc::c_int;
}

#[cfg(target_os = "macos")]
fn macos_clonefile(src: &Path, dst: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_src) = CString::new(src.as_os_str().as_bytes()) else {
        return false;
    };
    let Ok(c_dst) = CString::new(dst.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) == 0 }
}

/// Probe whether `dir`'s filesystem supports instant zero-copy reflink (`FICLONE` on Linux, APFS `clonefile` on macOS).
pub fn supports_reflink(dir: &Path) -> bool {
    if fs::create_dir_all(dir).is_err() {
        return false;
    }
    let src = dir.join(".anynt_reflink_probe_src");
    let dst = dir.join(".anynt_reflink_probe_dst");
    let _ = fs::remove_file(&src);
    let _ = fs::remove_file(&dst);

    let ok = (|| -> bool {
        if fs::write(&src, b"anynt-cow-probe").is_err() {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            const FICLONE: libc::c_ulong = 0x4004_9409;
            let Ok(sf) = File::open(&src) else {
                return false;
            };
            let Ok(df) = File::create(&dst) else {
                return false;
            };
            use std::os::fd::AsRawFd;
            let rc = unsafe { libc::ioctl(df.as_raw_fd(), FICLONE as _, sf.as_raw_fd()) };
            rc == 0
        }
        #[cfg(target_os = "macos")]
        {
            macos_clonefile(&src, &dst)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            false
        }
    })();

    let _ = fs::remove_file(&src);
    let _ = fs::remove_file(&dst);
    ok
}

/// Detect the preferred managed storage backend for `base_dir`.
pub fn detect_storage_kind(base_dir: &Path) -> StorageKind {
    if supports_reflink(base_dir) {
        StorageKind::ReflinkCow
    } else {
        StorageKind::Directory
    }
}

/// Return a short human-readable filesystem type label (e.g. "btrfs", "xfs", "ext4", "apfs").
pub fn filesystem_label(path: &Path) -> String {
    let target = if path.exists() {
        path
    } else {
        path.parent().unwrap_or_else(|| Path::new("/"))
    };
    #[cfg(target_os = "macos")]
    {
        use std::ffi::{CStr, CString};
        use std::os::unix::ffi::OsStrExt;
        if let Ok(c_path) = CString::new(target.as_os_str().as_bytes()) {
            let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
            if unsafe { libc::statfs(c_path.as_ptr(), &mut sfs) } == 0 {
                let name = unsafe { CStr::from_ptr(sfs.f_fstypename.as_ptr()) }
                    .to_string_lossy()
                    .trim()
                    .to_string();
                if !name.is_empty() {
                    return name;
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(canon) = fs::canonicalize(target) {
            if let Ok(mounts) = fs::read_to_string("/proc/mounts") {
                let mut best_len = 0usize;
                let mut best_fs: Option<String> = None;
                for line in mounts.lines() {
                    let mut cols = line.split_whitespace();
                    let _dev = cols.next();
                    let Some(mp) = cols.next() else { continue };
                    let Some(fstype) = cols.next() else { continue };
                    if canon.starts_with(mp) && mp.len() >= best_len {
                        best_len = mp.len();
                        best_fs = Some(fstype.to_string());
                    }
                }
                if let Some(fs_name) = best_fs {
                    return fs_name;
                }
            }
        }
    }
    if let Ok(out) = Command::new("stat").args(["-f", "-c", "%T"]).arg(target).output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    "posix".to_string()
}

/// Copy a directory tree using `cp -a --reflink=auto` on Linux (fast COW when supported),
/// falling back to a recursive Rust copy on non-Linux or if `cp` is unavailable.
pub fn copy_tree_cow(src: &Path, dst: &Path) -> Result<()> {
    if !src.exists() {
        return Err(CoreError::Other(text!(
            "源目录不存在: {}",
            "Source folder not found: {}",
            src.display()
        )));
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }

    #[cfg(target_os = "linux")]
    {
        // Ensure dst does not exist so `cp -a --reflink=auto src dst` creates dst directly.
        if dst.exists() {
            fs::remove_dir_all(dst)?;
        }
        let status = Command::new("cp")
            .args(["-a", "--reflink=auto"])
            .arg(src)
            .arg(dst)
            .status();
        if let Ok(st) = status {
            if st.success() {
                return Ok(());
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if dst.exists() {
            fs::remove_dir_all(dst)?;
        }
        if macos_clonefile(src, dst) {
            return Ok(());
        }
        let status = Command::new("cp")
            .args(["-cR"])
            .arg(src)
            .arg(dst)
            .status();
        if let Ok(st) = status {
            if st.success() {
                return Ok(());
            }
        }
    }

    copy_dir_recursive(src, dst)
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if ty.is_symlink() {
            let target = fs::read_link(&from)?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(target, &to)?;
        } else if ty.is_file() {
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

/// Compute total apparent bytes inside `path` (best-effort; ignores unreadable entries).
pub fn dir_size_bytes(path: &Path) -> u64 {
    if !path.exists() {
        return 0;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if m.is_file() {
                total = total.saturating_add(m.len());
            } else if m.is_dir() {
                stack.push(p);
            }
        }
    }
    total
}

/// Format byte sizes cleanly for UI/CLI display.
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.1} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}

/// Create a snapshot of `rootfs` into `snap_dir`.
///
/// - `SnapshotKind::ReflinkFull` / `FullCopy`: snapshots the entire rootfs tree.
/// - `SnapshotKind::FastState`: snapshots Windows registry hives/journal (`Windows/System32/config`),
///   `Users/` profile (including VS/AppHive `.pntj` files), and `ProgramData/`.
pub fn create_snapshot_files(
    rootfs: &Path,
    snap_dir: &Path,
    name: String,
    note: String,
    requested_kind: Option<SnapshotKind>,
) -> Result<SnapshotMeta> {
    if !rootfs.exists() {
        return Err(CoreError::Other(text!(
            "RootFS 不存在: {}",
            "Root file system not found: {}",
            rootfs.display()
        )));
    }
    let snap_parent = snap_dir.parent().unwrap_or(snap_dir);
    fs::create_dir_all(snap_parent)?;

    let kind = requested_kind.unwrap_or_else(|| {
        if supports_reflink(snap_parent) {
            SnapshotKind::ReflinkFull
        } else {
            SnapshotKind::FastState
        }
    });

    if snap_dir.exists() {
        fs::remove_dir_all(snap_dir)?;
    }
    fs::create_dir_all(snap_dir)?;

    match kind {
        SnapshotKind::ReflinkFull | SnapshotKind::FullCopy => {
            copy_tree_cow(rootfs, &snap_dir.join("rootfs"))?;
        }
        SnapshotKind::FastState => {
            let state_root = snap_dir.join("state");
            fs::create_dir_all(&state_root)?;
            for rel in [
                "Windows/System32/config",
                "Users",
                "ProgramData",
            ] {
                let src = rootfs.join(rel);
                if src.exists() {
                    let dst = state_root.join(rel);
                    copy_tree_cow(&src, &dst)?;
                }
            }
        }
    }

    let size_bytes = dir_size_bytes(snap_dir);
    let id = snap_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| format!("snap-{}", Utc::now().timestamp()));

    Ok(SnapshotMeta {
        id,
        name,
        note,
        kind,
        created_at: Utc::now(),
        size_bytes,
    })
}

/// Restore a snapshot back onto `rootfs`. Caller must ensure the instance is stopped first.
pub fn restore_snapshot_files(rootfs: &Path, snap_dir: &Path, kind: SnapshotKind) -> Result<()> {
    match kind {
        SnapshotKind::ReflinkFull | SnapshotKind::FullCopy => {
            let src = snap_dir.join("rootfs");
            if !src.exists() {
                return Err(CoreError::Other(text!(
                    "快照数据损坏: 缺少 rootfs 目录",
                    "The snapshot is damaged: its rootfs folder is missing"
                )));
            }
            let backup = rootfs.with_extension("restore_old");
            if backup.exists() {
                let _ = fs::remove_dir_all(&backup);
            }
            let had_old = rootfs.exists();
            if had_old {
                fs::rename(rootfs, &backup)?;
            }
            if let Err(e) = copy_tree_cow(&src, rootfs) {
                if had_old && backup.exists() {
                    let _ = fs::remove_dir_all(rootfs);
                    let _ = fs::rename(&backup, rootfs);
                }
                return Err(e);
            }
            if backup.exists() {
                let _ = fs::remove_dir_all(&backup);
            }
        }
        SnapshotKind::FastState => {
            let state_root = snap_dir.join("state");
            if !state_root.exists() {
                return Err(CoreError::Other(text!(
                    "快照数据损坏: 缺少 state 目录",
                    "The snapshot is damaged: its state folder is missing"
                )));
            }
            for rel in ["Windows/System32/config", "Users", "ProgramData"] {
                let src = state_root.join(rel);
                if src.exists() {
                    let dst = rootfs.join(rel);
                    if dst.exists() {
                        fs::remove_dir_all(&dst)?;
                    }
                    copy_tree_cow(&src, &dst)?;
                }
            }
        }
    }
    Ok(())
}

/// Estimate or delete safe Windows/browser temporary caches inside `rootfs`
/// (inspired by PocketNT Android's `Cleanup.java`).
pub fn cleanup_caches(rootfs: &Path, delete: bool) -> u64 {
    let mut candidates: Vec<PathBuf> = vec![
        rootfs.join("Windows/Temp"),
        rootfs.join("Users/user/AppData/Local/Temp"),
        rootfs.join("Users/user/AppData/Local/CrashDumps"),
    ];

    let browser_bases = [
        "Users/user/AppData/Local/Microsoft/Edge/User Data",
        "Users/user/AppData/Local/Google/Chrome/User Data",
        "Users/user/AppData/Local/Mozilla/Firefox/Profiles",
    ];
    let cache_names = [
        "Cache",
        "Code Cache",
        "GPUCache",
        "DawnGraphiteCache",
        "DawnWebGPUCache",
        "cache2",
        "startupCache",
    ];

    for b in browser_bases {
        let base = rootfs.join(b);
        if let Ok(rd) = fs::read_dir(&base) {
            for prof in rd.flatten() {
                let pp = prof.path();
                if pp.is_dir() {
                    for cn in cache_names {
                        candidates.push(pp.join(cn));
                    }
                }
            }
        }
    }

    let mut total = 0u64;
    for dir in candidates {
        if !dir.exists() {
            continue;
        }
        if delete {
            total = total.saturating_add(clear_dir_contents(&dir).unwrap_or(0));
        } else {
            total = total.saturating_add(dir_size_bytes(&dir));
        }
    }
    total
}

fn clear_dir_contents(dir: &Path) -> io::Result<u64> {
    let mut freed = 0u64;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        let sz = dir_size_bytes(&p);
        let res = if p.is_dir() {
            fs::remove_dir_all(&p)
        } else {
            fs::remove_file(&p)
        };
        if res.is_ok() {
            freed = freed.saturating_add(sz);
        }
    }
    Ok(freed)
}

/// Detect basic Windows rootfs validity and installed features (e.g. WOW64 / ARM64 Prism).
pub fn inspect_rootfs(rootfs: &Path) -> RootfsSummary {
    let valid = rootfs.join("Windows/System32/ntdll.dll").is_file();
    let has_wow64 = rootfs.join("Windows/SysWOW64/ntdll.dll").is_file()
        && (rootfs.join("Windows/System32/wow64cpu.dll").is_file()
            || rootfs.join("Windows/System32/xtajit.dll").is_file());
    let has_journal = rootfs
        .join("Windows/System32/config/POCKETNT.JOURNAL")
        .is_file();
    RootfsSummary {
        valid,
        has_wow64,
        has_journal,
    }
}

#[derive(Debug, Clone, Default)]
pub struct RootfsSummary {
    pub valid: bool,
    pub has_wow64: bool,
    pub has_journal: bool,
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn macos_apfs_reflink_and_fs_label() {
        let tmp = std::env::temp_dir().join(format!("anynt_apfs_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let label = filesystem_label(&tmp);
        assert!(!label.is_empty());
        let src = tmp.join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("sub/hello.txt"), b"hello-apfs-cow").unwrap();
        let dst = tmp.join("dst");
        copy_tree_cow(&src, &dst).unwrap();
        assert_eq!(fs::read(dst.join("sub/hello.txt")).unwrap(), b"hello-apfs-cow");
        if label == "apfs" {
            assert!(supports_reflink(&tmp));
            assert_eq!(detect_storage_kind(&tmp), StorageKind::ReflinkCow);
        }
        let _ = fs::remove_dir_all(&tmp);
    }
}
