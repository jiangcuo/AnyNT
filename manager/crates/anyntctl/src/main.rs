use anynt_core::config::{DriveMount, SnapshotKind};
use anynt_core::lang::{self, Language};
use anynt_core::storage::format_bytes;
use anynt_core::{host_engine_label, runtime, setup, storage, Manager};
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "anyntctl",
    version,
    about = "AnyNT headless instance, snapshot, image & session manager"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum SnapKindArg {
    Auto,
    Fast,
    Full,
}

#[derive(Subcommand)]
enum Commands {
    /// List all managed Windows instances and their live status
    List {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Show detailed information for one instance
    Info { id: String },
    /// List Windows editions inside an ISO, ESD, or WIM image
    Editions { image: PathBuf },
    /// Create a new instance by extracting a Windows ISO / ESD / WIM via pntsetup
    Extract {
        /// Instance display name
        name: String,
        /// Path to Windows 11 .iso / .esd / .wim
        image: PathBuf,
        /// Edition index or id (default: 1)
        #[arg(short, long, default_value = "1")]
        edition: String,
        /// Also extract Microsoft Edge
        #[arg(long)]
        edge: bool,
    },
    /// Import an existing Windows rootfs directory (linked in-place by default)
    Import {
        /// Instance display name
        name: String,
        /// Existing rootfs directory (contains Windows/System32)
        path: PathBuf,
        /// Copy directory into managed storage instead of linking in-place
        #[arg(long)]
        copy: bool,
    },
    /// Clone an existing instance (uses reflink COW when supported)
    Clone { source_id: String, new_name: String },
    /// Delete an instance (external linked directories are only unlinked, never removed)
    Delete { id: String },
    /// Start an instance session in the background (survives terminal/UI close)
    Start { id: String },
    /// Stop a running instance session
    Stop {
        id: String,
        /// Force SIGKILL immediately
        #[arg(short, long)]
        force: bool,
    },
    /// Open or reconnect the native pntview desktop window
    Desktop {
        id: String,
        /// Optional single Windows program to launch instead of full desktop
        #[arg(long)]
        run: Option<String>,
    },
    /// Run a Windows executable synchronously inside an instance
    Exec {
        id: String,
        program: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Manage snapshots (list, create, restore, clone, delete)
    Snapshot {
        #[command(subcommand)]
        action: SnapshotCmd,
    },
    /// Show live Windows processes and memory RSS for an instance
    Ps { id: String },
    /// Print recent kernel/session logs for an instance
    Logs {
        id: String,
        #[arg(short = 'n', long, default_value_t = 32768)]
        bytes: usize,
    },
    /// Clean Windows & browser temporary caches inside an instance
    Clean { id: String },
    /// Sync AnyNT guest drivers (pnt*.dll & pntshell.exe) into an instance's System32/SysWOW64
    SyncDrivers { id: String },
    /// Update common instance configuration options
    Config {
        id: String,
        /// Enable or disable Vulkan GPU acceleration (false = WARP software)
        #[arg(long)]
        gpu: Option<bool>,
        /// Enable or disable 32-bit WOW64 support
        #[arg(long)]
        wow64: Option<bool>,
        /// Set desktop size as WIDTHxHEIGHT (e.g. 1440x900)
        #[arg(long)]
        size: Option<String>,
        /// Set DPI (96..480)
        #[arg(long)]
        dpi: Option<u32>,
        /// Mount or clear virtual CD-ROM ISO on E: (empty string clears)
        #[arg(long)]
        iso: Option<String>,
        /// Mount or clear primary shared folder on D: (empty string clears)
        #[arg(long)]
        share: Option<String>,
        /// Add an extra drive mount as LETTER=PATH[=LABEL]
        #[arg(long)]
        add_drive: Option<String>,
    },
}

#[derive(Subcommand)]
enum SnapshotCmd {
    List { id: String },
    Create {
        id: String,
        name: String,
        #[arg(short, long, default_value = "")]
        note: String,
        #[arg(short, long, value_enum, default_value_t = SnapKindArg::Auto)]
        kind: SnapKindArg,
    },
    Restore { id: String, snapshot_id: String },
    Clone {
        id: String,
        snapshot_id: String,
        new_name: String,
    },
    Delete { id: String, snapshot_id: String },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    // Only for the messages of the core. What this file prints has one language.
    lang::set_current(Language::of_system());
    match run(cli) {
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> anynt_core::Result<i32> {
    let mgr = Manager::open()?;
    match cli.command {
        Commands::List { json } => {
            let list = mgr.list_instances()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else if list.is_empty() {
                println!("暂无实例。使用 `anyntctl import` 或 `anyntctl extract` 创建。");
            } else {
                println!(
                    "{:<22} {:<12} {:<10} {:<14} {}",
                    "ID", "状态", "内存", "存储", "名称 / 路径"
                );
                for cfg in list {
                    let rt = mgr.runtime_status(&cfg);
                    let status = if rt.running { "后台运行中" } else { "已停止" };
                    let mem = if rt.running {
                        format_bytes(rt.total_rss_bytes)
                    } else {
                        "-".into()
                    };
                    println!(
                        "{:<22} {:<12} {:<10} {:<14} {} ({})",
                        cfg.id,
                        status,
                        mem,
                        cfg.storage.label(),
                        cfg.name,
                        cfg.rootfs_path.display()
                    );
                }
            }
        }
        Commands::Info { id } => {
            let cfg = mgr.get_instance(&id)?;
            let rt = mgr.runtime_status(&cfg);
            let fs_type = storage::filesystem_label(&cfg.rootfs_path);
            println!("名称:       {}", cfg.name);
            println!("ID:         {}", cfg.id);
            println!(
                "状态:       {}",
                if rt.running {
                    format!(
                        "后台运行中 ({} 进程, {})",
                        rt.process_count,
                        format_bytes(rt.total_rss_bytes)
                    )
                } else {
                    "已停止".into()
                }
            );
            println!("宿主机引擎: {}", host_engine_label());
            println!(
                "图形显示:   {} ({}x{} @ {} DPI)",
                if cfg.gpu_enabled { "Vulkan GPU" } else { "CPU WARP" },
                cfg.width,
                cfg.height,
                cfg.dpi
            );
            println!(
                "存储:       {} ({fs_type}) — {}",
                cfg.storage.label(),
                cfg.rootfs_path.display()
            );
            println!(
                "虚拟光驱 E: {}",
                cfg.iso_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "(未挂载)".into())
            );
            println!(
                "共享目录 D: {}",
                cfg.primary_shared_dir()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "(未设置)".into())
            );
            println!("快照数量:   {}", cfg.snapshots.len());
            #[cfg(target_os = "macos")]
            println!(
                "会话 Socket: {}",
                runtime::macos_socket_path(&cfg.session_name).display()
            );
            #[cfg(not(target_os = "macos"))]
            println!("会话 Socket: @{}", cfg.session_name);
        }
        Commands::Editions { image } => {
            let pntsetup = mgr
                .bins
                .pntsetup
                .as_ref()
                .ok_or_else(|| anynt_core::CoreError::MissingBinary("pntsetup".into()))?;
            let eds = setup::list_editions(pntsetup, &image)?;
            for e in eds {
                println!("{}", e.display_label());
            }
        }
        Commands::Extract {
            name,
            image,
            edition,
            edge,
        } => {
            let mut last_pct: u64 = 101;
            let cfg = mgr.create_from_image(&name, &image, &edition, None, edge, |done, total, msg| {
                if total > 0 {
                    let pct = done.saturating_mul(100) / total;
                    if pct != last_pct {
                        last_pct = pct;
                        eprint!(
                            "\r{msg} {:3}% ({} / {})   ",
                            pct,
                            format_bytes(done),
                            format_bytes(total)
                        );
                    }
                } else {
                    eprintln!("{msg}");
                }
            })?;
            eprintln!();
            println!("已创建实例 `{}` ({})", cfg.id, cfg.rootfs_path.display());
        }
        Commands::Import { name, path, copy } => {
            let cfg = mgr.import_directory(&name, &path, copy)?;
            println!(
                "已纳管实例 `{}` [{}] -> {}",
                cfg.id,
                cfg.storage.label(),
                cfg.rootfs_path.display()
            );
        }
        Commands::Clone {
            source_id,
            new_name,
        } => {
            let cfg = mgr.clone_instance(&source_id, &new_name)?;
            println!(
                "已克隆 `{source_id}` -> `{}` [{}]",
                cfg.id,
                cfg.storage.label()
            );
        }
        Commands::Delete { id } => {
            mgr.delete_instance(&id)?;
            println!("已删除实例 `{id}`");
        }
        Commands::Start { id } => {
            let pid = mgr.start_background(&id)?;
            println!("实例 `{id}` 已在后台启动 (PID {pid})");
        }
        Commands::Stop { id, force } => {
            mgr.stop(&id, force)?;
            println!("实例 `{id}` 已停止");
        }
        Commands::Desktop { id, run } => {
            mgr.open_desktop(&id, run.as_deref())?;
            println!("已启动桌面窗口 (instance `{id}`)");
        }
        Commands::Exec { id, program, args } => {
            let cfg = mgr.get_instance(&id)?;
            return runtime::exec_in_instance(&cfg, &mgr.bins, &program, &args);
        }
        Commands::Snapshot { action } => match action {
            SnapshotCmd::List { id } => {
                let cfg = mgr.get_instance(&id)?;
                if cfg.snapshots.is_empty() {
                    println!("实例 `{id}` 暂无快照。");
                } else {
                    for s in cfg.snapshots {
                        println!(
                            "{:<28} [{:<8}] {:>9}  {}  {} {}",
                            s.id,
                            s.kind.label(),
                            format_bytes(s.size_bytes),
                            s.created_at.format("%Y-%m-%d %H:%M"),
                            s.name,
                            if s.note.is_empty() {
                                String::new()
                            } else {
                                format!("— {}", s.note)
                            }
                        );
                    }
                }
            }
            SnapshotCmd::Create {
                id,
                name,
                note,
                kind,
            } => {
                let k = match kind {
                    SnapKindArg::Auto => None,
                    SnapKindArg::Fast => Some(SnapshotKind::FastState),
                    SnapKindArg::Full => Some(SnapshotKind::FullCopy),
                };
                let meta = mgr.create_snapshot(&id, &name, &note, k)?;
                println!(
                    "已创建快照 `{}` [{}] ({})",
                    meta.id,
                    meta.kind.label(),
                    format_bytes(meta.size_bytes)
                );
            }
            SnapshotCmd::Restore { id, snapshot_id } => {
                mgr.restore_snapshot(&id, &snapshot_id)?;
                println!("实例 `{id}` 已回滚到快照 `{snapshot_id}`");
            }
            SnapshotCmd::Clone {
                id,
                snapshot_id,
                new_name,
            } => {
                let cfg = mgr.clone_from_snapshot(&id, &snapshot_id, &new_name)?;
                println!("已从快照 `{snapshot_id}` 派生新实例 `{}`", cfg.id);
            }
            SnapshotCmd::Delete { id, snapshot_id } => {
                mgr.delete_snapshot(&id, &snapshot_id)?;
                println!("已删除快照 `{snapshot_id}`");
            }
        },
        Commands::Ps { id } => {
            let cfg = mgr.get_instance(&id)?;
            let rt = mgr.runtime_status(&cfg);
            if rt.processes.is_empty() {
                println!("实例 `{id}` 当前未运行。");
            } else {
                println!("{:<10} {:>10}  {}", "PID", "RSS", "程序");
                for p in rt.processes {
                    println!("{:<10} {:>10}  {}", p.pid, format_bytes(p.rss_bytes), p.program);
                }
            }
        }
        Commands::Logs { id, bytes } => {
            let text = runtime::read_log_tail(&mgr.paths, &id, bytes);
            if text.is_empty() {
                println!("(暂无日志)");
            } else {
                print!("{text}");
            }
        }
        Commands::Clean { id } => {
            let freed = mgr.clean_instance_caches(&id)?;
            println!("已清理缓存: {}", format_bytes(freed));
        }
        Commands::SyncDrivers { id } => {
            let n = mgr.sync_guest_drivers(&id)?;
            if n == 0 {
                let build_hint = if cfg!(target_arch = "aarch64") {
                    "scripts/build_driver.sh && scripts/build_shell.sh"
                } else {
                    "scripts/build_driver_mingw.sh"
                };
                println!("未在宿主机找到 Guest 驱动目录 (请先运行 {build_hint} 或设置 ANYNT_GUEST_DIR)");
            } else {
                println!("已同步 {n} 个 AnyNT Guest PE 驱动/外壳文件到 `{id}`");
            }
        }
        Commands::Config {
            id,
            gpu,
            wow64,
            size,
            dpi,
            iso,
            share,
            add_drive,
        } => {
            let mut cfg = mgr.get_instance(&id)?;
            if let Some(g) = gpu {
                cfg.gpu_enabled = g;
            }
            if let Some(w) = wow64 {
                cfg.wow64_enabled = w;
            }
            if let Some(sz) = size {
                let parts: Vec<&str> = sz.split(['x', 'X']).collect();
                if parts.len() == 2 {
                    if let (Ok(w), Ok(h)) = (parts[0].parse(), parts[1].parse()) {
                        cfg.width = w;
                        cfg.height = h;
                    }
                }
            }
            if let Some(d) = dpi {
                cfg.dpi = d.clamp(96, 480);
            }
            if let Some(iso_str) = iso {
                cfg.iso_path = if iso_str.trim().is_empty() {
                    None
                } else {
                    Some(PathBuf::from(iso_str))
                };
            }
            if let Some(sh_str) = share {
                cfg.set_primary_shared_dir(if sh_str.trim().is_empty() {
                    None
                } else {
                    Some(PathBuf::from(sh_str))
                });
            }
            if let Some(spec) = add_drive {
                let mut parts = spec.splitn(3, '=');
                if let (Some(letter_s), Some(path_s)) = (parts.next(), parts.next()) {
                    if let Some(ch) = letter_s.chars().next() {
                        let label = parts.next().unwrap_or("").to_string();
                        cfg.drives.retain(|d| !d.letter.eq_ignore_ascii_case(&ch));
                        cfg.drives.push(DriveMount {
                            letter: ch.to_ascii_uppercase(),
                            host_path: PathBuf::from(path_s),
                            label,
                        });
                    }
                }
            }
            mgr.save_instance(&cfg)?;
            println!("已更新实例 `{id}` 配置");
        }
    }
    Ok(0)
}
