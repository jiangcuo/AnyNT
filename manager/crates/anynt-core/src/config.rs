use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::{CoreError, Result};

/// How an instance's rootfs is backed on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageKind {
    /// Managed directory copied via Btrfs/XFS reflink (zero-copy COW, no root/mount).
    ReflinkCow,
    /// Standard managed directory (works on ext4 and any POSIX filesystem).
    Directory,
    /// In-place reference to an existing external rootfs directory (unlinking never deletes files).
    ExternalLink,
}

impl StorageKind {
    /// For `anyntctl`, whose own output is only in Chinese.
    pub fn label(self) -> &'static str {
        match self {
            StorageKind::ReflinkCow => "Reflink COW",
            StorageKind::Directory => "标准目录",
            StorageKind::ExternalLink => "外部目录纳管",
        }
    }
}

/// Snapshot capture strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotKind {
    /// Instant zero-copy full rootfs snapshot using Btrfs/XFS reflink.
    ReflinkFull,
    /// Fast state snapshot: registry journal (POCKETNT.JOURNAL + *.pntj), hives & Users profile.
    FastState,
    /// Full rootfs directory snapshot (standard copy).
    FullCopy,
}

impl SnapshotKind {
    /// For `anyntctl`, whose own output is only in Chinese.
    pub fn label(self) -> &'static str {
        match self {
            SnapshotKind::ReflinkFull => "COW 完整",
            SnapshotKind::FastState => "轻量状态",
            SnapshotKind::FullCopy => "完整备份",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveMount {
    /// Single ASCII drive letter, e.g. 'D', 'F', 'W'.
    pub letter: char,
    /// Host directory path exposed as that Windows drive.
    pub host_path: PathBuf,
    /// Optional volume label shown inside Windows.
    #[serde(default)]
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub note: String,
    pub kind: SnapshotKind,
    pub created_at: DateTime<Utc>,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstanceConfig {
    /// Stable slug identifier (directory name under instances/).
    pub id: String,
    /// Human-readable display name shown in UI.
    pub name: String,
    /// Short description or notes.
    #[serde(default)]
    pub notes: String,
    /// Windows build label if known (e.g. "Windows 11 Pro (Build 28000)").
    #[serde(default)]
    pub os_label: String,
    /// Storage backend used for this instance.
    pub storage: StorageKind,
    /// Root filesystem directory (Drive C:). If external, points outside managed dir.
    pub rootfs_path: PathBuf,
    /// Abstract Unix socket name used with `anynt --session <session_name>`.
    pub session_name: String,

    // ---- Display & Graphics ----
    /// Enable Vulkan GPU acceleration (true -> POCKETNT_GPU=1, false -> POCKETNT_GPU=0 WARP).
    #[serde(default = "default_true")]
    pub gpu_enabled: bool,
    /// Enable audio daemon (`pntsound`).
    #[serde(default = "default_true")]
    pub audio_enabled: bool,
    /// Default desktop width in pixels.
    #[serde(default = "default_width")]
    pub width: u32,
    /// Default desktop height in pixels.
    #[serde(default = "default_height")]
    pub height: u32,
    /// Display DPI (96..480).
    #[serde(default = "default_dpi")]
    pub dpi: u32,

    // ---- Compatibility & Arch ----
    /// Enable 32-bit WOW64 support (POCKETNT_X86=1/0).
    #[serde(default = "default_true")]
    pub wow64_enabled: bool,
    /// Optional ANSI code page (--acp N, e.g. 936 or 1252; 0 = auto).
    #[serde(default)]
    pub acp: u32,
    /// Log verbosity (0 = default, 1 = -v, 2 = -vv).
    #[serde(default)]
    pub log_level: u8,
    /// LoongArch64 Box64 DynaRec toggle (ignored on x86_64).
    #[serde(default = "default_true")]
    pub box64_dynarec: bool,
    /// LoongArch64 Box64 strong memory model level (0..3).
    #[serde(default = "default_one")]
    pub box64_strongmem: u8,

    // ---- Drives, ISO & Environment ----
    /// Mounted host folders (--drive D=/path=Label).
    #[serde(default)]
    pub drives: Vec<DriveMount>,
    /// Optional virtual CD-ROM ISO image (--iso FILE -> Drive E:).
    #[serde(default)]
    pub iso_path: Option<PathBuf>,
    /// Extra environment variables passed to `anynt`.
    #[serde(default)]
    pub extra_env: BTreeMap<String, String>,

    // ---- Metadata & Snapshots ----
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub snapshots: Vec<SnapshotMeta>,
}

fn default_true() -> bool {
    true
}
fn default_width() -> u32 {
    1440
}
fn default_height() -> u32 {
    900
}
fn default_dpi() -> u32 {
    96
}
fn default_one() -> u8 {
    1
}

impl InstanceConfig {
    pub fn default_os_label(has_wow64: bool) -> String {
        #[cfg(target_arch = "aarch64")]
        {
            if has_wow64 {
                "Windows 11 ARM64 + Prism".to_string()
            } else {
                "Windows 11 ARM64".to_string()
            }
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            if has_wow64 {
                "Windows 11 x64 + WOW64".to_string()
            } else {
                "Windows 11 x64".to_string()
            }
        }
    }

    pub fn new(id: String, name: String, storage: StorageKind, rootfs_path: PathBuf) -> Self {
        let session_name = format!("anynt_{}", sanitize_slug(&id));
        Self {
            id,
            name,
            notes: String::new(),
            os_label: Self::default_os_label(false),
            storage,
            rootfs_path,
            session_name,
            gpu_enabled: true,
            audio_enabled: true,
            width: 1440,
            height: 900,
            dpi: 96,
            wow64_enabled: true,
            acp: 0,
            log_level: 0,
            box64_dynarec: true,
            box64_strongmem: 1,
            drives: Vec::new(),
            iso_path: None,
            extra_env: BTreeMap::new(),
            created_at: Utc::now(),
            snapshots: Vec::new(),
        }
    }

    /// Primary shared folder mounted as D: (convenience for UTM-style inline selector).
    pub fn primary_shared_dir(&self) -> Option<&Path> {
        self.drives
            .iter()
            .find(|d| d.letter.eq_ignore_ascii_case(&'D'))
            .or_else(|| self.drives.first())
            .map(|d| d.host_path.as_path())
    }

    /// Set or clear the primary D: shared folder.
    pub fn set_primary_shared_dir(&mut self, path: Option<PathBuf>) {
        self.drives.retain(|d| !d.letter.eq_ignore_ascii_case(&'D'));
        if let Some(p) = path {
            if !p.as_os_str().is_empty() {
                let label = p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "Shared".to_string());
                self.drives.insert(
                    0,
                    DriveMount {
                        letter: 'D',
                        host_path: p,
                        label,
                    },
                );
            }
        }
    }
}

/// Manages the `~/.local/share/anynt` (or `$ANYNT_HOME`) directory layout.
#[derive(Debug, Clone)]
pub struct ManagerPaths {
    pub home: PathBuf,
}

impl ManagerPaths {
    pub fn discover() -> Self {
        if let Ok(custom) = std::env::var("ANYNT_HOME") {
            if !custom.trim().is_empty() {
                return Self {
                    home: PathBuf::from(custom),
                };
            }
        }
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            if !xdg.trim().is_empty() {
                return Self {
                    home: PathBuf::from(xdg).join("anynt"),
                };
            }
        }
        let home = std::env::var("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/tmp"));
        Self {
            home: home.join(".local/share/anynt"),
        }
    }

    pub fn instances_dir(&self) -> PathBuf {
        self.home.join("instances")
    }

    pub fn instance_dir(&self, id: &str) -> PathBuf {
        self.instances_dir().join(id)
    }

    pub fn config_file(&self, id: &str) -> PathBuf {
        self.instance_dir(id).join("config.json")
    }

    pub fn managed_rootfs(&self, id: &str) -> PathBuf {
        self.instance_dir(id).join("rootfs")
    }

    pub fn snapshots_dir(&self, id: &str) -> PathBuf {
        self.instance_dir(id).join("snapshots")
    }

    pub fn snapshot_dir(&self, id: &str, snap_id: &str) -> PathBuf {
        self.snapshots_dir(id).join(snap_id)
    }

    pub fn log_file(&self, id: &str) -> PathBuf {
        self.instance_dir(id).join("anynt.log")
    }

    pub fn pid_file(&self, id: &str) -> PathBuf {
        self.instance_dir(id).join("session.pid")
    }

    pub fn preview_bmp(&self, id: &str) -> PathBuf {
        self.instance_dir(id).join("preview.bmp")
    }

    pub fn ensure_layout(&self) -> Result<()> {
        fs::create_dir_all(self.instances_dir())?;
        Ok(())
    }

    pub fn save_config(&self, cfg: &InstanceConfig) -> Result<()> {
        let dir = self.instance_dir(&cfg.id);
        fs::create_dir_all(&dir)?;
        let tmp = dir.join("config.json.tmp");
        let data = serde_json::to_string_pretty(cfg)?;
        fs::write(&tmp, data)?;
        fs::rename(&tmp, self.config_file(&cfg.id))?;
        Ok(())
    }

    pub fn load_config(&self, id: &str) -> Result<InstanceConfig> {
        let path = self.config_file(id);
        if !path.exists() {
            return Err(CoreError::InstanceNotFound(id.to_string()));
        }
        let raw = fs::read_to_string(&path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn list_configs(&self) -> Result<Vec<InstanceConfig>> {
        self.ensure_layout()?;
        let mut out = Vec::new();
        for entry in fs::read_dir(self.instances_dir())? {
            let entry = entry?;
            let cfg_path = entry.path().join("config.json");
            if cfg_path.is_file() {
                if let Ok(raw) = fs::read_to_string(&cfg_path) {
                    if let Ok(cfg) = serde_json::from_str::<InstanceConfig>(&raw) {
                        out.push(cfg);
                    }
                }
            }
        }
        out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        Ok(out)
    }
}

/// Convert an arbitrary user-facing instance name into a safe filesystem/session slug.
pub fn sanitize_slug(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut last_dash = false;
    for ch in input.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || lower == '_' {
            out.push(lower);
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        format!("win11-{}", Utc::now().timestamp() % 100000)
    } else {
        trimmed
    }
}
