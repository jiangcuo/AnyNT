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
                "缺少 AnyNT 的桌面组件 pntshell.exe，打不开 Windows 桌面。请把它放到 build/guest 或 build/guest64，或用 ANYNT_GUEST_DIR 指定所在的文件夹",
                "AnyNT's desktop component pntshell.exe is missing, so the Windows desktop can't open. Put it into build/guest or build/guest64, or set ANYNT_GUEST_DIR to its folder."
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
    pub pntvk: Option<PathBuf>,
    pub pntsound: Option<PathBuf>,
    /// The Windows desktop itself, `pntshell.exe`. The build puts it in another folder than the drivers.
    pub guest_shell: Option<PathBuf>,
    /// Directory containing 64-bit / native AnyNT guest PE files (pntd3d/audio/vk/sxs/wincredui.dll, often pntshell.exe too).
    pub guest_system32: Option<PathBuf>,
    /// Directory containing 32-bit WOW64 AnyNT guest DLLs (or flat `build/guest` with `*32.dll` on ARM64).
    pub guest_syswow64: Option<PathBuf>,
}

fn push_unique_path(list: &mut Vec<PathBuf>, path: PathBuf) {
    if !list.contains(&path) {
        list.push(path);
    }
}

/// If `file_name` is a flat-build 32-bit WOW64 guest DLL produced by `scripts/build_driver.sh`
/// (e.g. `pntd3d32.dll`), return its installed `SysWOW64` filename without the `32` suffix
/// (e.g. `pntd3d.dll`).
fn flat_wow32_target_name(file_name: &str) -> Option<String> {
    let lower = file_name.to_ascii_lowercase();
    if ((lower.starts_with("pnt") && file_name.len() > "pnt32.dll".len())
        || lower == "hevcdecoder32.dll")
        && lower.ends_with("32.dll")
    {
        let stem = &file_name[..file_name.len() - "32.dll".len()];
        Some(format!("{stem}.dll"))
    } else {
        None
    }
}

fn dir_has_flat_wow32_dlls(dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_file() {
            if let Some(name) = entry.file_name().to_str() {
                if flat_wow32_target_name(name).is_some() {
                    return true;
                }
            }
        }
    }
    false
}

fn is_guest_overlay_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    if path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("pntvk.json"))
    {
        return true;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());
    matches!(ext.as_deref(), Some("dll") | Some("exe"))
}

impl HostBinaries {
    /// Collect candidate host binary directories and guest PE root directories relative to an executable path.
    fn add_exe_relative_roots(exe: &Path, search_dirs: &mut Vec<PathBuf>, guest_roots: &mut Vec<PathBuf>) {
        let Some(dir) = exe.parent() else {
            return;
        };
        push_unique_path(search_dirs, dir.to_path_buf());
        if let Some(prefix) = dir.parent() {
            // Packaged FHS layout (`<prefix>/bin/<exe>` -> `<prefix>/libexec/anynt`, `<prefix>/share/anynt/guest`)
            // and macOS `.app` bundle layout (`<App>.app/Contents/MacOS/<exe>` -> `Contents/libexec/anynt`,
            // `Contents/Resources/guest`, `Contents/Resources/libexec/anynt`, `Contents/share/anynt/guest`).
            for rel in ["libexec/anynt", "Resources/libexec/anynt", "Resources/bin", "MacOS"] {
                let cand = prefix.join(rel);
                if cand.is_dir() {
                    push_unique_path(search_dirs, cand);
                }
            }
            for rel in ["Resources/guest", "Resources/share/anynt/guest", "share/anynt/guest"] {
                let cand = prefix.join(rel);
                if cand.is_dir() {
                    push_unique_path(guest_roots, cand);
                }
            }
            // If launched from `<bundle>/AnyNT Manager.app/Contents/MacOS/<exe>`, also probe `<bundle>/{libexec,share}`.
            if dir.file_name().and_then(|n| n.to_str()) == Some("MacOS")
                && prefix.file_name().and_then(|n| n.to_str()) == Some("Contents")
            {
                if let Some(bundle_parent) = prefix.parent().and_then(|app| app.parent()) {
                    let libexec = bundle_parent.join("libexec/anynt");
                    if libexec.is_dir() {
                        push_unique_path(search_dirs, libexec);
                    }
                    let guest = bundle_parent.join("share/anynt/guest");
                    if guest.is_dir() {
                        push_unique_path(guest_roots, guest);
                    }
                }
            }
        }
        // Common dev layout: AnyNT/manager/target/release/anynt-manager -> AnyNT/build
        for ancestor in dir.ancestors().take(5) {
            let b = ancestor.join("build");
            if b.is_dir() {
                push_unique_path(search_dirs, b.clone());
                push_unique_path(guest_roots, b);
            }
        }
    }

    pub fn discover() -> Self {
        let mut search_dirs: Vec<PathBuf> = Vec::new();
        let mut guest_roots: Vec<PathBuf> = Vec::new();

        if let Ok(dir) = std::env::var("ANYNT_BIN_DIR") {
            if !dir.trim().is_empty() {
                push_unique_path(&mut search_dirs, PathBuf::from(dir));
            }
        }
        if let Ok(dir) = std::env::var("ANYNT_GUEST_DIR") {
            if !dir.trim().is_empty() {
                push_unique_path(&mut guest_roots, PathBuf::from(dir));
            }
        }

        if let Ok(exe) = std::env::current_exe() {
            Self::add_exe_relative_roots(&exe, &mut search_dirs, &mut guest_roots);
            if let Ok(canon) = fs::canonicalize(&exe) {
                if canon != exe {
                    Self::add_exe_relative_roots(&canon, &mut search_dirs, &mut guest_roots);
                }
            }
        }

        if let Ok(cwd) = std::env::current_dir() {
            for ancestor in cwd.ancestors().take(4) {
                let b = ancestor.join("build");
                if b.is_dir() {
                    push_unique_path(&mut search_dirs, b.clone());
                    push_unique_path(&mut guest_roots, b);
                }
            }
        }

        #[cfg(target_os = "macos")]
        {
            push_unique_path(&mut search_dirs, PathBuf::from("/opt/homebrew/libexec/anynt"));
            push_unique_path(&mut guest_roots, PathBuf::from("/opt/homebrew/share/anynt/guest"));
        }
        push_unique_path(&mut search_dirs, PathBuf::from("/usr/libexec/anynt"));
        push_unique_path(&mut search_dirs, PathBuf::from("/usr/local/libexec/anynt"));
        push_unique_path(&mut search_dirs, PathBuf::from("/root/AnyNT/build"));
        #[cfg(target_os = "macos")]
        push_unique_path(&mut search_dirs, PathBuf::from("/opt/homebrew/bin"));
        push_unique_path(&mut search_dirs, PathBuf::from("/usr/local/bin"));
        push_unique_path(&mut search_dirs, PathBuf::from("/usr/bin"));
        if let Ok(path_env) = std::env::var("PATH") {
            for p in std::env::split_paths(&path_env) {
                push_unique_path(&mut search_dirs, p);
            }
        }

        push_unique_path(&mut guest_roots, PathBuf::from("/usr/share/anynt/guest"));
        push_unique_path(&mut guest_roots, PathBuf::from("/usr/local/share/anynt/guest"));
        push_unique_path(&mut guest_roots, PathBuf::from("/root/AnyNT/build"));

        Self::discover_from(&search_dirs, &guest_roots)
    }

    pub(crate) fn discover_from(search_dirs: &[PathBuf], guest_roots: &[PathBuf]) -> Self {
        let find = |name: &str| -> Option<PathBuf> {
            for d in search_dirs {
                let p = d.join(name);
                if p.is_file() {
                    return Some(p);
                }
            }
            None
        };

        // A folder counts only with the file in it: `build/guest64` without the shell must not hide `build/guest`.
        let find_with = |subs: &[&str], file: &str| -> Option<PathBuf> {
            guest_roots
                .iter()
                .flat_map(|root| subs.iter().map(move |sub| root.join(sub)))
                .find(|dir| dir.join(file).is_file())
        };
        const SYSTEM32: &[&str] = &["System32", "guest64", "guest", ""];

        // Resolve SysWOW64 per root in priority order so a flat `build/guest` with `*32.dll`
        // stays paired with its own root instead of falling through to a lower-priority global path.
        let guest_syswow64 = guest_roots.iter().find_map(|root| {
            for sub in ["SysWOW64", "guest32"] {
                let dir = root.join(sub);
                if dir.join("pntd3d.dll").is_file() {
                    return Some(dir);
                }
            }
            for sub in ["guest", ""] {
                let dir = root.join(sub);
                if dir.join("pntd3d32.dll").is_file() {
                    return Some(dir);
                }
            }
            None
        });

        Self {
            anynt: find("anynt").or_else(|| find("pocketnt")),
            pntsetup: find("pntsetup"),
            pntview: find("pntview"),
            pntgpu: find("pntgpu"),
            pntvk: find("pntvk"),
            pntsound: find("pntsound"),
            guest_shell: find_with(SYSTEM32, SHELL).map(|dir| dir.join(SHELL)),
            guest_system32: find_with(SYSTEM32, "pntd3d.dll"),
            guest_syswow64,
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
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "macOS Apple Silicon ARM64 JIT"
    }
    #[cfg(all(not(target_os = "macos"), target_arch = "aarch64"))]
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
    /// `pntvk.dll`, `pntsxs.dll`, `pntwincredui.dll`, plus `*64.dll` / `*32.dll` on ARM64) into the
    /// instance's `Windows/System32` & `Windows/SysWOW64`.
    ///
    /// Supports both layouts seamlessly:
    /// - Staged layout (`share/anynt/guest/{System32,SysWOW64}` or MinGW `build/{guest64,guest32}`).
    /// - Flat ARM64 layout (`build/guest/` built by `scripts/build_driver.sh` + `scripts/build_shell.sh`),
    ///   where ARM64 PEs + x64 `*64.dll` go to `System32/` and x86 `*32.dll` go to `SysWOW64/` without
    ///   the `32` suffix (and are NEVER copied into `System32/`).
    pub fn sync_guest_drivers(&self, id: &str) -> Result<usize> {
        let cfg = self.get_instance(id)?;
        let mut copied = 0usize;

        if let Some(ref s32) = self.bins.guest_system32 {
            let dst_dir = cfg.rootfs_path.join("Windows/System32");
            fs::create_dir_all(&dst_dir)?;
            for entry in fs::read_dir(s32)? {
                let entry = entry?;
                let p = entry.path();
                if !is_guest_overlay_file(&p) {
                    continue;
                }
                let fname = entry.file_name();
                if fname.to_str().is_some_and(|s| {
                    flat_wow32_target_name(s).is_some() || s.eq_ignore_ascii_case("pntshell64.exe")
                }) {
                    // Flat ARM64 `pnt*32.dll` files belong exclusively in SysWOW64 (renamed without `32`);
                    // `pntshell64.exe` is for standalone x64 Windows roots, not ARM64 System32.
                    continue;
                }
                fs::copy(&p, dst_dir.join(fname))?;
                copied += 1;
            }
        }
        if let Some(ref shell) = self.bins.guest_shell {
            if self.bins.guest_system32.as_deref() != shell.parent() {
                let dst_dir = cfg.rootfs_path.join("Windows/System32");
                fs::create_dir_all(&dst_dir)?;
                fs::copy(shell, dst_dir.join(SHELL))?;
                copied += 1;
            }
        }
        let wow_dst = cfg.rootfs_path.join("Windows/SysWOW64");
        if wow_dst.is_dir() {
            let wow_src = self.bins.guest_syswow64.as_deref().or_else(|| {
                self.bins
                    .guest_system32
                    .as_deref()
                    .filter(|d| dir_has_flat_wow32_dlls(d))
            });
            if let Some(wow) = wow_src {
                let is_flat = self.bins.guest_system32.as_deref() == Some(wow)
                    || dir_has_flat_wow32_dlls(wow);
                for entry in fs::read_dir(wow)? {
                    let entry = entry?;
                    let p = entry.path();
                    if !is_guest_overlay_file(&p) {
                        continue;
                    }
                    let fname = entry.file_name();
                    if is_flat {
                        if let Some(target_name) =
                            fname.to_str().and_then(flat_wow32_target_name)
                        {
                            fs::copy(&p, wow_dst.join(target_name))?;
                            copied += 1;
                        } else if fname
                            .to_str()
                            .is_some_and(|s| s.eq_ignore_ascii_case("pntvk.json"))
                        {
                            fs::copy(&p, wow_dst.join(fname))?;
                            copied += 1;
                        }
                    } else {
                        fs::copy(&p, wow_dst.join(fname))?;
                        copied += 1;
                    }
                }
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

    #[test]
    fn sync_guest_drivers_handles_flat_arm64_build_guest_layout() {
        let mut f = Fixture::new("flat_guest");
        let rootfs = f.dir.join("windows");
        let sys32 = rootfs.join("Windows/System32");
        let wow64 = rootfs.join("Windows/SysWOW64");
        fs::create_dir_all(&wow64).unwrap();

        let guest = f.dir.join("build/guest");
        fs::create_dir_all(&guest).unwrap();
        let bases = ["pntd3d", "pntaudio", "pntvk", "pntgl", "pntsxs", "pntui", "pntwincredui", "hevcdecoder"];
        fs::write(guest.join("pntshell.exe"), b"arm64-shell").unwrap();
        fs::write(guest.join("pntshell64.exe"), b"x64-shell").unwrap();
        fs::write(guest.join("pntvk.json"), b"{\"ICD\":{}}").unwrap();
        for base in bases {
            fs::write(guest.join(format!("{base}.dll")), format!("arm64-{base}")).unwrap();
            fs::write(guest.join(format!("{base}64.dll")), format!("x64-{base}")).unwrap();
            fs::write(guest.join(format!("{base}32.dll")), format!("x86-{base}")).unwrap();
        }

        f.mgr.bins = HostBinaries::discover_from(&[], &[f.dir.join("build")]);
        assert_eq!(f.mgr.bins.guest_shell.as_deref(), Some(guest.join("pntshell.exe").as_path()));
        assert_eq!(f.mgr.bins.guest_system32.as_deref(), Some(guest.as_path()));
        assert_eq!(f.mgr.bins.guest_syswow64.as_deref(), Some(guest.as_path()));

        let count = f.mgr.sync_guest_drivers(&f.id).unwrap();
        // System32: pntshell.exe + 8*2 DLLs + pntvk.json (18); SysWOW64: 8 DLLs + pntvk.json (9) = 27.
        assert_eq!(count, 27);

        // System32 gets ARM64 + x64 PEs + pntvk.json and NEVER any `*32.dll` or `pntshell64.exe`.
        assert_eq!(fs::read(sys32.join("pntshell.exe")).unwrap(), b"arm64-shell");
        assert!(!sys32.join("pntshell64.exe").exists());
        assert_eq!(fs::read(sys32.join("pntvk.json")).unwrap(), b"{\"ICD\":{}}");
        for base in bases {
            assert_eq!(fs::read(sys32.join(format!("{base}.dll"))).unwrap(), format!("arm64-{base}").as_bytes());
            assert_eq!(fs::read(sys32.join(format!("{base}64.dll"))).unwrap(), format!("x64-{base}").as_bytes());
            assert!(!sys32.join(format!("{base}32.dll")).exists(), "{base}32.dll must not enter System32");
        }

        // SysWOW64 gets the 8 x86 DLLs renamed without the `32` suffix + pntvk.json and nothing else.
        assert!(!wow64.join("pntshell.exe").exists());
        assert_eq!(fs::read(wow64.join("pntvk.json")).unwrap(), b"{\"ICD\":{}}");
        for base in bases {
            assert_eq!(fs::read(wow64.join(format!("{base}.dll"))).unwrap(), format!("x86-{base}").as_bytes());
            assert!(!wow64.join(format!("{base}32.dll")).exists());
            assert!(!wow64.join(format!("{base}64.dll")).exists());
        }
    }

    #[test]
    fn sync_guest_drivers_handles_staged_system32_syswow64_layout() {
        let mut f = Fixture::new("staged_guest");
        let rootfs = f.dir.join("windows");
        let sys32 = rootfs.join("Windows/System32");
        let wow64 = rootfs.join("Windows/SysWOW64");
        fs::create_dir_all(&wow64).unwrap();

        let staged = f.dir.join("share/anynt/guest");
        fs::create_dir_all(staged.join("System32")).unwrap();
        fs::create_dir_all(staged.join("SysWOW64")).unwrap();
        let bases = ["pntd3d", "pntaudio", "pntvk", "pntsxs", "pntwincredui"];
        fs::write(staged.join("System32/pntshell.exe"), b"staged-shell").unwrap();
        for base in bases {
            fs::write(staged.join(format!("System32/{base}.dll")), format!("s32-{base}")).unwrap();
            fs::write(staged.join(format!("System32/{base}64.dll")), format!("s64-{base}")).unwrap();
            fs::write(staged.join(format!("SysWOW64/{base}.dll")), format!("wow-{base}")).unwrap();
        }

        f.mgr.bins = HostBinaries::discover_from(&[], &[staged.clone()]);
        assert_eq!(f.mgr.bins.guest_system32.as_deref(), Some(staged.join("System32").as_path()));
        assert_eq!(f.mgr.bins.guest_syswow64.as_deref(), Some(staged.join("SysWOW64").as_path()));

        let count = f.mgr.sync_guest_drivers(&f.id).unwrap();
        assert_eq!(count, 16);

        assert_eq!(fs::read(sys32.join("pntshell.exe")).unwrap(), b"staged-shell");
        for base in bases {
            assert_eq!(fs::read(sys32.join(format!("{base}.dll"))).unwrap(), format!("s32-{base}").as_bytes());
            assert_eq!(fs::read(sys32.join(format!("{base}64.dll"))).unwrap(), format!("s64-{base}").as_bytes());
            assert_eq!(fs::read(wow64.join(format!("{base}.dll"))).unwrap(), format!("wow-{base}").as_bytes());
        }
    }

    #[test]
    fn discover_finds_pntvk_and_macos_app_bundle_layout() {
        let dir = std::env::temp_dir().join(format!("anynt-app-bundle-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let contents = dir.join("AnyNT Manager.app/Contents");
        let macos = contents.join("MacOS");
        let libexec = contents.join("libexec/anynt");
        let guest = contents.join("Resources/guest");
        fs::create_dir_all(&macos).unwrap();
        fs::create_dir_all(&libexec).unwrap();
        fs::create_dir_all(guest.join("System32")).unwrap();
        fs::create_dir_all(guest.join("SysWOW64")).unwrap();

        let exe = macos.join("anynt-manager");
        fs::write(&exe, b"bin").unwrap();
        for b in ["anynt", "pntsetup", "pntview", "pntgpu", "pntvk", "pntsound"] {
            fs::write(libexec.join(b), b"bin").unwrap();
        }
        fs::write(guest.join("System32/pntshell.exe"), b"pe").unwrap();
        fs::write(guest.join("System32/pntd3d.dll"), b"pe").unwrap();
        fs::write(guest.join("SysWOW64/pntd3d.dll"), b"pe").unwrap();

        let mut search_dirs = Vec::new();
        let mut guest_roots = Vec::new();
        HostBinaries::add_exe_relative_roots(&exe, &mut search_dirs, &mut guest_roots);
        let bins = HostBinaries::discover_from(&search_dirs, &guest_roots);

        assert_eq!(bins.anynt.as_deref(), Some(libexec.join("anynt").as_path()));
        assert_eq!(bins.pntsetup.as_deref(), Some(libexec.join("pntsetup").as_path()));
        assert_eq!(bins.pntview.as_deref(), Some(libexec.join("pntview").as_path()));
        assert_eq!(bins.pntgpu.as_deref(), Some(libexec.join("pntgpu").as_path()));
        assert_eq!(bins.pntvk.as_deref(), Some(libexec.join("pntvk").as_path()));
        assert_eq!(bins.pntsound.as_deref(), Some(libexec.join("pntsound").as_path()));
        assert_eq!(bins.guest_shell.as_deref(), Some(guest.join("System32/pntshell.exe").as_path()));
        assert_eq!(bins.guest_system32.as_deref(), Some(guest.join("System32").as_path()));
        assert_eq!(bins.guest_syswow64.as_deref(), Some(guest.join("SysWOW64").as_path()));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn create_from_image_passes_edge_and_syncs_all_16_guest_pes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("anynt-create-img-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let args_log = dir.join("pntsetup_args.txt");
        let mock_pntsetup = dir.join("mock_pntsetup.sh");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\nOUT=\"$4\"\nmkdir -p \"$OUT/Windows/System32\" \"$OUT/Windows/SysWOW64\"\nprintf 'x' > \"$OUT/Windows/System32/ntdll.dll\"\nprintf 'x' > \"$OUT/Windows/SysWOW64/ntdll.dll\"\nprintf 'x' > \"$OUT/Windows/System32/xtajit.dll\"\necho 'total 100'\necho 'done 100'\necho 'ok'\n",
            args_log.display()
        );
        fs::write(&mock_pntsetup, script).unwrap();
        fs::set_permissions(&mock_pntsetup, fs::Permissions::from_mode(0o755)).unwrap();

        let guest = dir.join("build/guest");
        fs::create_dir_all(&guest).unwrap();
        let bases = ["pntd3d", "pntaudio", "pntvk", "pntsxs", "pntwincredui"];
        fs::write(guest.join("pntshell.exe"), b"shell").unwrap();
        for base in bases {
            fs::write(guest.join(format!("{base}.dll")), b"arm64").unwrap();
            fs::write(guest.join(format!("{base}64.dll")), b"x64").unwrap();
            fs::write(guest.join(format!("{base}32.dll")), b"x86").unwrap();
        }

        let paths = ManagerPaths { home: dir.join("home") };
        paths.ensure_layout().unwrap();
        let mut bins = HostBinaries::discover_from(&[], &[dir.join("build")]);
        bins.pntsetup = Some(mock_pntsetup);
        let mgr = Manager { paths, bins };

        let fake_iso = dir.join("win11.iso");
        fs::write(&fake_iso, b"iso").unwrap();

        let mut progress_hits = 0usize;
        let cfg = mgr
            .create_from_image("Win11 Edge", &fake_iso, "1", None, true, |_, _, _| {
                progress_hits += 1;
            })
            .unwrap();

        assert!(progress_hits >= 3);
        assert!(cfg.wow64_enabled);
        let recorded = fs::read_to_string(&args_log).unwrap();
        let lines: Vec<&str> = recorded.lines().collect();
        assert_eq!(lines[0], "install");
        assert_eq!(lines[2], "1");
        assert!(lines.contains(&"--edge"), "expected --edge in pntsetup args: {lines:?}");

        // Verify all 16 guest PEs were synced automatically into System32 (11) & SysWOW64 (5).
        assert!(cfg.rootfs_path.join("Windows/System32/pntshell.exe").is_file());
        for base in bases {
            assert_eq!(fs::read(cfg.rootfs_path.join(format!("Windows/System32/{base}.dll"))).unwrap(), b"arm64");
            assert_eq!(fs::read(cfg.rootfs_path.join(format!("Windows/System32/{base}64.dll"))).unwrap(), b"x64");
            assert!(!cfg.rootfs_path.join(format!("Windows/System32/{base}32.dll")).exists());
            assert_eq!(fs::read(cfg.rootfs_path.join(format!("Windows/SysWOW64/{base}.dll"))).unwrap(), b"x86");
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
