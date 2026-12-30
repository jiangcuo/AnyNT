pub mod apps;
pub mod config;
pub mod lang;
pub mod runtime;
pub mod setup;
pub mod storage;

use chrono::Utc;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

use crate::config::{sanitize_slug, InstanceConfig, ManagerPaths, SnapshotKind, SnapshotMeta, StorageKind};
use crate::lang::Text;
use crate::runtime::RuntimeStatus;

#[derive(Debug, Error)]
pub enum CoreError {
    Io(#[from] std::io::Error),
    Serde(#[from] serde_json::Error),
    InstanceNotFound(String),
    InstanceExists(String),
    MissingBinary(String),
    MissingShell,
    InstanceRunning,
    Other(Text),
}

impl CoreError {
    pub fn text(&self) -> Text {
        match self {
            Self::Io(e) => text!("IO 错误: {e}", "File error: {e}"),
            Self::Serde(e) => text!("配置序列化错误: {e}", "Error in the configuration: {e}"),
            Self::InstanceNotFound(id) => text!("找不到实例: {id}", "Instance not found: {id}"),
            Self::InstanceExists(id) => text!("实例已存在: {id}", "The instance already exists: {id}"),
            Self::MissingBinary(name) => text!(
                "找不到 AnyNT 程序 `{name}`，请设置 ANYNT_BIN_DIR 或将 build 目录加入 PATH",
                "AnyNT program `{name}` not found. Set ANYNT_BIN_DIR or add the build folder to PATH."
            ),
            Self::MissingShell => text!(
                "缺少 AnyNT 的桌面组件 pntshell.exe，打不开 Windows 桌面。请把它放到 build/guest64，或用 ANYNT_GUEST_DIR 指定所在的文件夹",
                "AnyNT's desktop component pntshell.exe is missing, so the Windows desktop can't open. Put it into build/guest64, or set ANYNT_GUEST_DIR to its folder."
            ),
            Self::InstanceRunning => text!(
                "实例正在运行，请先停止后再执行此操作",
                "The instance is running. Stop it first, then try again."
            ),
            Self::Other(text) => text.clone(),
        }
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.text().fmt(f)
    }
}

impl From<CoreError> for Text {
    fn from(error: CoreError) -> Self {
        error.text()
    }
}

pub type Result<T> = std::result::Result<T, CoreError>;

/// AnyNT's own desktop inside Windows: wallpaper, taskbar and Start. Without it a session shows an empty screen.
const SHELL: &str = "pntshell.exe";

/// Discovered host paths to AnyNT C++ binaries and self-built Windows guest PE overlays.
#[derive(Debug, Clone, Default)]
pub struct HostBinaries {
    pub anynt: Option<PathBuf>,
    pub pntsetup: Option<PathBuf>,
    pub pntview: Option<PathBuf>,
    pub pntgpu: Option<PathBuf>,
    pub pntsound: Option<PathBuf>,
    /// The Windows desktop itself, `pntshell.exe`. The build puts it in another folder than the drivers.
    pub guest_shell: Option<PathBuf>,
    /// Directory containing 64-bit AnyNT guest PE files (pntd3d/audio/vk/sxs/wincredui.dll, often pntshell.exe too).
    pub guest_system32: Option<PathBuf>,
    /// Directory containing 32-bit WOW64 AnyNT guest DLLs.
    pub guest_syswow64: Option<PathBuf>,
}

impl HostBinaries {
    pub fn discover() -> Self {
        let mut search_dirs: Vec<PathBuf> = Vec::new();
        if let Ok(dir) = std::env::var("ANYNT_BIN_DIR") {
            if !dir.trim().is_empty() {
                search_dirs.push(PathBuf::from(dir));
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                search_dirs.push(dir.to_path_buf());
                // Packaged FHS layout: <prefix>/bin/anynt-manager -> <prefix>/libexec/anynt
                if let Some(prefix) = dir.parent() {
                    let libexec = prefix.join("libexec/anynt");
                    if libexec.is_dir() {
                        search_dirs.push(libexec);
                    }
                }
                // Common dev layout: AnyNT/manager/target/release/anynt-manager -> AnyNT/build
                for ancestor in dir.ancestors().take(5) {
                    let b = ancestor.join("build");
                    if b.is_dir() {
                        search_dirs.push(b);
                    }
                }
            }
        }
        search_dirs.push(PathBuf::from("/usr/libexec/anynt"));
        search_dirs.push(PathBuf::from("/usr/local/libexec/anynt"));
        if let Ok(cwd) = std::env::current_dir() {
            for ancestor in cwd.ancestors().take(4) {
                let b = ancestor.join("build");
                if b.is_dir() {
                    search_dirs.push(b);
                }
            }
        }
        search_dirs.push(PathBuf::from("/root/AnyNT/build"));
        search_dirs.push(PathBuf::from("/usr/local/bin"));
        search_dirs.push(PathBuf::from("/usr/bin"));
        if let Ok(path_env) = std::env::var("PATH") {
            for p in std::env::split_paths(&path_env) {
                search_dirs.push(p);
            }
        }

        let find = |name: &str| -> Option<PathBuf> {
            for d in &search_dirs {
                let p = d.join(name);
                if p.is_file() {
                    return Some(p);
                }
            }
            None
        };

        let mut guest_roots: Vec<PathBuf> = Vec::new();
        if let Ok(dir) = std::env::var("ANYNT_GUEST_DIR") {
            if !dir.trim().is_empty() {
                guest_roots.push(PathBuf::from(dir));
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                if let Some(prefix) = dir.parent() {
                    guest_roots.push(prefix.join("share/anynt/guest"));
                }
                for ancestor in dir.ancestors().take(5) {
                    guest_roots.push(ancestor.join("build"));
                }
            }
        }
        guest_roots.push(PathBuf::from("/usr/share/anynt/guest"));
        guest_roots.push(PathBuf::from("/usr/local/share/anynt/guest"));
        guest_roots.push(PathBuf::from("/root/AnyNT/build"));

        // A folder counts only with the file in it: `build/guest64` without the shell must not hide `build/guest`.
        let find_with = |subs: &[&str], file: &str| -> Option<PathBuf> {
            guest_roots
                .iter()
                .flat_map(|root| subs.iter().map(move |sub| root.join(sub)))
                .find(|dir| dir.join(file).is_file())
        };
        const SYSTEM32: &[&str] = &["System32", "guest64", "guest", ""];

        Self {
            anynt: find("anynt").or_else(|| find("pocketnt")),
            pntsetup: find("pntsetup"),
            pntview: find("pntview"),
            pntgpu: find("pntgpu"),
            pntsound: find("pntsound"),
            guest_shell: find_with(SYSTEM32, SHELL).map(|dir| dir.join(SHELL)),
            guest_system32: find_with(SYSTEM32, "pntd3d.dll"),
            guest_syswow64: find_with(&["SysWOW64", "guest32"], "pntd3d.dll"),
        }
    }
}

/// Host architecture & engine description shown in the manager UI.
pub fn host_engine_label() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        "x86_64 SUD"
    }
    #[cfg(target_arch = "loongarch64")]
    {
        "LoongArch64 Box64 + LBT"
    }
    #[cfg(target_arch = "aarch64")]
    {
        "ARM64"
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "loongarch64", target_arch = "aarch64")))]
    {
        std::env::consts::ARCH
    }
}

/// High-level facade shared by both `anyntctl` CLI and `anynt-manager` Slint UI.
#[derive(Debug, Clone)]
pub struct Manager {
    pub paths: ManagerPaths,
    pub bins: HostBinaries,
}

impl Manager {
    pub fn open() -> Result<Self> {
        let paths = ManagerPaths::discover();
        paths.ensure_layout()?;
        let bins = HostBinaries::discover();
        Ok(Self { paths, bins })
    }

    pub fn list_instances(&self) -> Result<Vec<InstanceConfig>> {
        self.paths.list_configs()
    }

    pub fn get_instance(&self, id: &str) -> Result<InstanceConfig> {
        self.paths.load_config(id)
    }

    pub fn save_instance(&self, cfg: &InstanceConfig) -> Result<()> {
        self.paths.save_config(cfg)
    }

    pub fn runtime_status(&self, cfg: &InstanceConfig) -> RuntimeStatus {
        runtime::inspect_runtime(cfg, &self.paths)
    }

    /// Generate a unique instance slug from a display name.
    pub fn unique_id(&self, name: &str) -> String {
        let base = sanitize_slug(name);
        if !self.paths.config_file(&base).exists() {
            return base;
        }
        for i in 2..1000 {
            let cand = format!("{base}-{i}");
            if !self.paths.config_file(&cand).exists() {
                return cand;
            }
        }
        format!("{base}-{}", Utc::now().timestamp() % 100000)
    }

    /// Import an existing Windows rootfs directory (either linked in-place or copied into managed storage).
    pub fn import_directory(
        &self,
        name: &str,
        source_dir: &Path,
        copy_into_managed: bool,
    ) -> Result<InstanceConfig> {
        if !source_dir.is_dir() {
            return Err(CoreError::Other(text!(
                "目录不存在: {}",
                "Folder not found: {}",
                source_dir.display()
            )));
        }
        let id = self.unique_id(name);
        let (storage, rootfs_path) = if copy_into_managed {
            let dst = self.paths.managed_rootfs(&id);
            let kind = storage::detect_storage_kind(&self.paths.instances_dir());
            self.copy_for_new(&id, source_dir, &dst)?;
            (kind, dst)
        } else {
            let abs = fs::canonicalize(source_dir).unwrap_or_else(|_| source_dir.to_path_buf());
            (StorageKind::ExternalLink, abs)
        };

        let mut cfg = InstanceConfig::new(id, name.trim().to_string(), storage, rootfs_path);
        let summary = storage::inspect_rootfs(&cfg.rootfs_path);
        cfg.wow64_enabled = summary.has_wow64;
        if summary.has_wow64 {
            cfg.os_label = InstanceConfig::default_os_label(true);
        }
        self.paths.save_config(&cfg)?;
        Ok(cfg)
    }

    /// Extract a brand-new instance from a Windows `.iso`, `.esd`, or `.wim` via `pntsetup`.
    pub fn create_from_image<F>(
        &self,
        name: &str,
        image_path: &Path,
        edition_selector: &str,
        os_label: Option<String>,
        include_edge: bool,
        on_progress: F,
    ) -> Result<InstanceConfig>
    where
        F: FnMut(u64, u64, &str),
    {
        let pntsetup = self
            .bins
            .pntsetup
            .as_ref()
            .ok_or_else(|| CoreError::MissingBinary("pntsetup".into()))?;
        let id = self.unique_id(name);
        let rootfs = self.paths.managed_rootfs(&id);
        let storage = storage::detect_storage_kind(&self.paths.instances_dir());

        if let Err(e) = setup::extract_rootfs(
            pntsetup,
            image_path,
            edition_selector,
            &rootfs,
            include_edge,
            on_progress,
        ) {
            let _ = fs::remove_dir_all(self.paths.instance_dir(&id));
            return Err(e);
        }

        let mut cfg = InstanceConfig::new(id, name.trim().to_string(), storage, rootfs);
        if let Some(lbl) = os_label {
            if !lbl.trim().is_empty() {
                cfg.os_label = lbl;
            }
        }
        let summary = storage::inspect_rootfs(&cfg.rootfs_path);
        cfg.wow64_enabled = summary.has_wow64;
        self.paths.save_config(&cfg)?;
        let _ = self.sync_guest_drivers(&cfg.id);
        Ok(cfg)
    }

    /// Import a `.tar` / `.tar.gz` / `.tar.zst` rootfs archive as a new managed instance.
    pub fn create_from_archive(&self, name: &str, archive_path: &Path) -> Result<InstanceConfig> {
        let id = self.unique_id(name);
        let rootfs = self.paths.managed_rootfs(&id);
        let storage = storage::detect_storage_kind(&self.paths.instances_dir());
        if let Err(e) = setup::extract_tar_rootfs(archive_path, &rootfs) {
            let _ = fs::remove_dir_all(self.paths.instance_dir(&id));
            return Err(e);
        }
        let mut cfg = InstanceConfig::new(id, name.trim().to_string(), storage, rootfs);
        let summary = storage::inspect_rootfs(&cfg.rootfs_path);
        cfg.wow64_enabled = summary.has_wow64;
        self.paths.save_config(&cfg)?;
        let _ = self.sync_guest_drivers(&cfg.id);
        Ok(cfg)
    }

    /// Copies the files of an instance that is not in the list yet. What a failed copy leaves behind would take up
    /// gigabytes that nobody can see, so it is removed.
    fn copy_for_new(&self, new_id: &str, src: &Path, dst: &Path) -> Result<()> {
        storage::copy_tree_cow(src, dst).inspect_err(|_| {
            let _ = fs::remove_dir_all(self.paths.instance_dir(new_id));
        })
    }

    /// Clone an existing instance into a new managed instance (uses reflink COW when available).
    pub fn clone_instance(&self, src_id: &str, new_name: &str) -> Result<InstanceConfig> {
        let src = self.get_instance(src_id)?;
        let new_id = self.unique_id(new_name);
        let dst_rootfs = self.paths.managed_rootfs(&new_id);
        let storage = storage::detect_storage_kind(&self.paths.instances_dir());

        self.copy_for_new(&new_id, &src.rootfs_path, &dst_rootfs)?;

        let mut cfg = src.clone();
        cfg.id = new_id.clone();
        cfg.name = new_name.trim().to_string();
        cfg.storage = storage;
        cfg.rootfs_path = dst_rootfs;
        cfg.session_name = format!("anynt_{}", sanitize_slug(&new_id));
        cfg.created_at = Utc::now();
        cfg.snapshots.clear();
        self.paths.save_config(&cfg)?;
        Ok(cfg)
    }

    /// Delete an instance. If `storage == ExternalLink`, ONLY removes manager metadata and
    /// NEVER deletes the user's external rootfs directory!
    pub fn delete_instance(&self, id: &str) -> Result<()> {
        let cfg = self.get_instance(id)?;
        if self.runtime_status(&cfg).running {
            return Err(CoreError::InstanceRunning);
        }
        let inst_dir = self.paths.instance_dir(id);
        if inst_dir.exists() {
            fs::remove_dir_all(&inst_dir)?;
        }
        Ok(())
    }

    /// Create a snapshot of an instance.
    pub fn create_snapshot(
        &self,
        id: &str,
        snap_name: &str,
        note: &str,
        kind: Option<SnapshotKind>,
    ) -> Result<SnapshotMeta> {
        let mut cfg = self.get_instance(id)?;
        let snap_id = format!(
            "{}-{}",
            Utc::now().format("%Y%m%d-%H%M%S"),
            sanitize_slug(snap_name)
        );
        let snap_dir = self.paths.snapshot_dir(id, &snap_id);
        let meta = storage::create_snapshot_files(
            &cfg.rootfs_path,
            &snap_dir,
            snap_name.trim().to_string(),
            note.trim().to_string(),
            kind,
        )?;
        cfg.snapshots.insert(0, meta.clone());
        self.paths.save_config(&cfg)?;
        Ok(meta)
    }

    /// Restore an instance to a saved snapshot (auto-stops if running).
    pub fn restore_snapshot(&self, id: &str, snap_id: &str) -> Result<()> {
        let cfg = self.get_instance(id)?;
        let meta = cfg
            .snapshots
            .iter()
            .find(|s| s.id == snap_id)
            .cloned()
            .ok_or_else(|| CoreError::Other(text!("找不到快照: {snap_id}", "Snapshot not found: {snap_id}")))?;
        if self.runtime_status(&cfg).running {
            runtime::stop_session(&cfg, &self.paths, false)?;
        }
        let snap_dir = self.paths.snapshot_dir(id, snap_id);
        storage::restore_snapshot_files(&cfg.rootfs_path, &snap_dir, meta.kind)?;
        Ok(())
    }

    /// Delete a saved snapshot.
    pub fn delete_snapshot(&self, id: &str, snap_id: &str) -> Result<()> {
        let mut cfg = self.get_instance(id)?;
        let snap_dir = self.paths.snapshot_dir(id, snap_id);
        if snap_dir.exists() {
            fs::remove_dir_all(&snap_dir)?;
        }
        cfg.snapshots.retain(|s| s.id != snap_id);
        self.paths.save_config(&cfg)?;
        Ok(())
    }

    /// Clone a full snapshot directly into a brand-new instance.
    pub fn clone_from_snapshot(
        &self,
        id: &str,
        snap_id: &str,
        new_name: &str,
    ) -> Result<InstanceConfig> {
        let src = self.get_instance(id)?;
        let meta = src
            .snapshots
            .iter()
            .find(|s| s.id == snap_id)
            .cloned()
            .ok_or_else(|| CoreError::Other(text!("找不到快照: {snap_id}", "Snapshot not found: {snap_id}")))?;
        let snap_dir = self.paths.snapshot_dir(id, snap_id);

        let new_id = self.unique_id(new_name);
        let dst_rootfs = self.paths.managed_rootfs(&new_id);
        let storage = storage::detect_storage_kind(&self.paths.instances_dir());

        match meta.kind {
            SnapshotKind::ReflinkFull | SnapshotKind::FullCopy => {
                self.copy_for_new(&new_id, &snap_dir.join("rootfs"), &dst_rootfs)?;
            }
            SnapshotKind::FastState => {
                // Clone base rootfs first, then overlay the fast state snapshot onto the clone.
                self.copy_for_new(&new_id, &src.rootfs_path, &dst_rootfs)?;
                storage::restore_snapshot_files(&dst_rootfs, &snap_dir, SnapshotKind::FastState)?;
            }
        }

        let mut cfg = src.clone();
        cfg.id = new_id.clone();
        cfg.name = new_name.trim().to_string();
        cfg.storage = storage;
        cfg.rootfs_path = dst_rootfs;
        cfg.session_name = format!("anynt_{}", sanitize_slug(&new_id));
        cfg.created_at = Utc::now();
        cfg.snapshots.clear();
        self.paths.save_config(&cfg)?;
        Ok(cfg)
    }

    /// Clean Windows/browser temporary caches inside an instance (returns freed bytes).
    pub fn clean_instance_caches(&self, id: &str) -> Result<u64> {
        let cfg = self.get_instance(id)?;
        Ok(storage::cleanup_caches(&cfg.rootfs_path, true))
    }

    /// Overlay AnyNT's self-built Windows Guest PE files (`pntshell.exe`, `pntd3d.dll`, `pntaudio.dll`,
    /// `pntvk.dll`, `pntsxs.dll`, `pntwincredui.dll`) into the instance's `System32` & `SysWOW64`.
    pub fn sync_guest_drivers(&self, id: &str) -> Result<usize> {
        let cfg = self.get_instance(id)?;
        let mut copied = 0usize;
        let copy_pe_dir = |src_dir: &Path, dst_sub: &str, count: &mut usize| -> Result<()> {
            let dst_dir = cfg.rootfs_path.join("Windows").join(dst_sub);
            fs::create_dir_all(&dst_dir)?;
            for entry in fs::read_dir(src_dir)? {
                let entry = entry?;
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let ext = p
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.to_ascii_lowercase());
                if matches!(ext.as_deref(), Some("dll") | Some("exe")) {
                    fs::copy(&p, dst_dir.join(entry.file_name()))?;
                    *count += 1;
                }
            }
            Ok(())
        };

        if let Some(ref s32) = self.bins.guest_system32 {
            copy_pe_dir(s32, "System32", &mut copied)?;
        }
        if let Some(ref shell) = self.bins.guest_shell {
            let target = cfg.rootfs_path.join("Windows/System32").join(SHELL);
            if self.bins.guest_system32.as_deref() != shell.parent() {
                fs::copy(shell, target)?;
                copied += 1;
            }
        }
        if let Some(ref wow) = self.bins.guest_syswow64 {
            if cfg.rootfs_path.join("Windows/SysWOW64").is_dir() {
                copy_pe_dir(wow, "SysWOW64", &mut copied)?;
            }
        }
        Ok(copied)
    }

    pub fn start_background(&self, id: &str) -> Result<u32> {
        let cfg = self.get_instance(id)?;
        runtime::start_session_background(&cfg, &self.paths, &self.bins)
    }

    pub fn stop(&self, id: &str, force: bool) -> Result<()> {
        let cfg = self.get_instance(id)?;
        runtime::stop_session(&cfg, &self.paths, force)
    }

    /// Puts AnyNT's desktop into an instance that has none, such as a folder that was never used with AnyNT.
    fn ensure_shell(&self, cfg: &InstanceConfig) -> Result<()> {
        let shell = cfg.rootfs_path.join("Windows/System32").join(SHELL);
        if !shell.is_file() {
            self.sync_guest_drivers(&cfg.id)?;
        }
        if shell.is_file() {
            Ok(())
        } else {
            Err(CoreError::MissingShell)
        }
    }

    pub fn open_desktop(&self, id: &str, run_program: Option<&str>) -> Result<()> {
        let cfg = self.get_instance(id)?;
        if run_program.is_none() {
            self.ensure_shell(&cfg)?;
        }
        runtime::launch_desktop_viewer(&cfg, &self.paths, &self.bins, run_program)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A manager with one instance whose Windows has no desktop yet, in a folder that is removed at the end.
    struct Fixture {
        dir: PathBuf,
        mgr: Manager,
        id: String,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("anynt-core-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let system32 = dir.join("windows/Windows/System32");
            fs::create_dir_all(&system32).unwrap();
            fs::write(system32.join("ntdll.dll"), b"x").unwrap();
            let paths = ManagerPaths { home: dir.join("home") };
            paths.ensure_layout().unwrap();
            let mgr = Manager { paths, bins: HostBinaries::default() };
            let id = mgr.import_directory("Test", &dir.join("windows"), false).unwrap().id;
            Self { dir, mgr, id }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn opening_the_desktop_brings_the_shell_or_says_what_is_missing() {
        let mut f = Fixture::new("shell");
        assert!(matches!(f.mgr.open_desktop(&f.id, None), Err(CoreError::MissingShell)));

        let shell = f.dir.join(SHELL);
        fs::write(&shell, b"desktop").unwrap();
        f.mgr.bins.guest_shell = Some(shell);
        // The viewer is missing here, so it still fails, but the shell is in its place by then.
        assert!(matches!(f.mgr.open_desktop(&f.id, None), Err(CoreError::MissingBinary(_))));
        assert_eq!(fs::read(f.dir.join("windows/Windows/System32").join(SHELL)).unwrap(), b"desktop");
    }

    #[test]
    fn a_failed_copy_leaves_nothing_behind() {
        let f = Fixture::new("copy");
        fs::remove_dir_all(f.dir.join("windows")).unwrap();
        assert!(f.mgr.clone_instance(&f.id, "Copy").is_err());
        let left: Vec<_> = fs::read_dir(f.mgr.paths.instances_dir()).unwrap().collect();
        assert_eq!(left.len(), 1);
    }
}
