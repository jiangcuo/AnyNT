use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use anynt_core::config::{InstanceConfig, SnapshotKind};
use anynt_core::setup::ImageEdition;
use anynt_core::storage::format_bytes;
use anynt_core::{apps, host_engine_label, runtime, setup, storage, Manager};
use slint::{ComponentHandle, Image, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString, Timer, TimerMode, VecModel, Weak};

slint::include_modules!();

struct AppState {
    mgr: Manager,
    instances: Vec<InstanceConfig>,
    selected_id: Option<String>,
    editions: Vec<ImageEdition>,
}

impl AppState {
    fn selected(&self) -> Option<&InstanceConfig> {
        let id = self.selected_id.as_deref()?;
        self.instances.iter().find(|c| c.id == id)
    }
}

fn show_toast(ui: &MainWindow, msg: impl Into<String>, is_error: bool) {
    ui.set_toast_text(SharedString::from(msg.into()));
    ui.set_toast_is_error(is_error);
}

fn refresh_ui(ui: &MainWindow, state: &mut AppState) {
    if let Ok(list) = state.mgr.list_instances() {
        state.instances = list;
    }

    // Preserve selection by ID if possible, otherwise pick first instance.
    let mut sel_idx: i32 = -1;
    if let Some(ref sid) = state.selected_id {
        if let Some(pos) = state.instances.iter().position(|c| &c.id == sid) {
            sel_idx = pos as i32;
        }
    }
    if sel_idx < 0 && !state.instances.is_empty() {
        sel_idx = 0;
        state.selected_id = Some(state.instances[0].id.clone());
    } else if state.instances.is_empty() {
        state.selected_id = None;
    }

    let mut sidebar_items = Vec::with_capacity(state.instances.len());
    let mut selected_rt = None;
    for (idx, cfg) in state.instances.iter().enumerate() {
        let rt = state.mgr.runtime_status(cfg);
        let rss_label = if rt.running {
            format_bytes(rt.total_rss_bytes)
        } else {
            String::new()
        };
        let status_short = if rt.running {
            "后台运行中".to_string()
        } else {
            format!("已停止 · {}", cfg.storage.label())
        };
        sidebar_items.push(InstanceItem {
            id: cfg.id.clone().into(),
            name: cfg.name.clone().into(),
            os_label: cfg.os_label.clone().into(),
            running: rt.running,
            status_short: status_short.into(),
            storage_label: cfg.storage.label().into(),
            rss_label: rss_label.into(),
        });
        if idx as i32 == sel_idx {
            selected_rt = Some(rt);
        }
    }

    ui.set_instances(ModelRc::new(VecModel::from(sidebar_items)));
    ui.set_selected_index(sel_idx);

    if sel_idx >= 0 {
        let cfg = &state.instances[sel_idx as usize];
        let rt = selected_rt.unwrap_or_else(|| state.mgr.runtime_status(cfg));
        let fs_type = storage::filesystem_label(&cfg.rootfs_path);

        ui.set_has_selection(true);
        ui.set_sel_id(cfg.id.clone().into());
        ui.set_sel_name(cfg.name.clone().into());
        ui.set_sel_running(rt.running);
        ui.set_sel_viewer_attached(rt.viewer_attached);
        ui.set_sel_os_label(cfg.os_label.clone().into());

        let status_detail = if rt.running {
            format!(
                "后台运行中 · {} 个进程 · 内存 {} (Socket @{})",
                rt.process_count,
                format_bytes(rt.total_rss_bytes),
                cfg.session_name
            )
        } else {
            "已停止 (点击上方启动按钮可在后台或桌面运行)".to_string()
        };
        ui.set_sel_status_detail(status_detail.into());

        let gpu_label = if cfg.gpu_enabled {
            "Vulkan GPU"
        } else {
            "CPU WARP 软渲"
        };
        let wow_label = if cfg.wow64_enabled {
            "32位 WOW64 已开"
        } else {
            "仅 64位"
        };
        ui.set_sel_engine_detail(
            format!(
                "{} · {} ({}×{} @ {} DPI) · {}",
                host_engine_label(),
                gpu_label,
                cfg.width,
                cfg.height,
                cfg.dpi,
                wow_label
            )
            .into(),
        );

        ui.set_sel_storage_detail(
            format!(
                "{} ({}) · {} 个快照",
                cfg.storage.label(),
                fs_type,
                cfg.snapshots.len()
            )
            .into(),
        );
        ui.set_sel_rootfs_path(cfg.rootfs_path.display().to_string().into());
        ui.set_sel_snapshot_count(cfg.snapshots.len() as i32);

        if let Some(iso) = &cfg.iso_path {
            ui.set_sel_has_iso(true);
            let label = iso
                .file_name()
                .map(|n| format!("{} ({})", n.to_string_lossy(), iso.display()))
                .unwrap_or_else(|| iso.display().to_string());
            ui.set_sel_iso_display(label.into());
        } else {
            ui.set_sel_has_iso(false);
            ui.set_sel_iso_display("未挂载 ISO 镜像".into());
        }

        if let Some(sh) = cfg.primary_shared_dir() {
            ui.set_sel_has_share(true);
            ui.set_sel_share_display(sh.display().to_string().into());
        } else {
            ui.set_sel_has_share(false);
            ui.set_sel_share_display("未映射宿主机共享目录".into());
        }

        // Load saved desktop preview BMP if present.
        let bmp_path = state.mgr.paths.preview_bmp(&cfg.id);
        if let Some(img) = load_bmp_preview(&bmp_path) {
            ui.set_sel_preview_image(img);
            ui.set_sel_has_preview(true);
        } else {
            ui.set_sel_has_preview(false);
        }

        // If Logs modal is open, also keep processes and log text fresh.
        if ui.get_show_logs() {
            populate_logs_modal(ui, &state.mgr, cfg, &rt);
        }
    } else {
        ui.set_has_selection(false);
        ui.set_sel_has_preview(false);
    }
}

fn populate_snapshots_modal(ui: &MainWindow, cfg: &InstanceConfig) {
    let items: Vec<SnapshotItem> = cfg
        .snapshots
        .iter()
        .map(|s| SnapshotItem {
            id: s.id.clone().into(),
            name: s.name.clone().into(),
            note: s.note.clone().into(),
            kind_label: s.kind.label().into(),
            created_at: s.created_at.format("%Y-%m-%d %H:%M").to_string().into(),
            size_label: format_bytes(s.size_bytes).into(),
        })
        .collect();
    ui.set_snap_items(ModelRc::new(VecModel::from(items)));
}

fn populate_logs_modal(
    ui: &MainWindow,
    mgr: &Manager,
    cfg: &InstanceConfig,
    rt: &runtime::RuntimeStatus,
) {
    let procs: Vec<ProcessItem> = rt
        .processes
        .iter()
        .map(|p| ProcessItem {
            pid: p.pid as i32,
            program: p.program.clone().into(),
            rss_label: format_bytes(p.rss_bytes).into(),
            is_host: p.is_session_host,
        })
        .collect();
    ui.set_log_processes(ModelRc::new(VecModel::from(procs)));
    let tail = runtime::read_log_tail(&mgr.paths, &cfg.id, 24 * 1024);
    ui.set_log_text(tail.into());
}

/// Minimal pure-Rust 24/32-bit uncompressed BMP decoder for `pntview --headless-dump` thumbnails.
fn load_bmp_preview(path: &Path) -> Option<Image> {
    let data = fs::read(path).ok()?;
    if data.len() < 54 || &data[0..2] != b"BM" {
        return None;
    }
    let data_offset = u32::from_le_bytes(data[10..14].try_into().ok()?) as usize;
    let width = i32::from_le_bytes(data[18..22].try_into().ok()?);
    let height_raw = i32::from_le_bytes(data[22..26].try_into().ok()?);
    let bpp = u16::from_le_bytes(data[28..30].try_into().ok()?);
    if width <= 0 || height_raw == 0 || (bpp != 32 && bpp != 24) {
        return None;
    }
    let w = width as u32;
    let top_down = height_raw < 0;
    let h = height_raw.unsigned_abs();
    let bytes_per_px = (bpp / 8) as usize;
    let row_stride = ((w as usize * bytes_per_px) + 3) & !3;
    if data_offset + row_stride * (h as usize) > data.len() {
        return None;
    }

    // Downsample large captures to max 640px wide so Slint preview stays super snappy.
    let step = ((w / 640).max(1)) as usize;
    let out_w = (w as usize / step).max(1) as u32;
    let out_h = (h as usize / step).max(1) as u32;
    let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(out_w, out_h);
    let dst = buf.make_mut_slice();

    for oy in 0..out_h as usize {
        let sy = oy * step;
        let src_row = if top_down {
            sy
        } else {
            (h as usize - 1).saturating_sub(sy)
        };
        let row_base = data_offset + src_row * row_stride;
        for ox in 0..out_w as usize {
            let sx = ox * step;
            let px = row_base + sx * bytes_per_px;
            let b = data[px];
            let g = data[px + 1];
            let r = data[px + 2];
            dst[oy * out_w as usize + ox] = Rgba8Pixel::new(r, g, b, 255);
        }
    }
    Some(Image::from_rgba8(buf))
}

fn spawn_refresh_callback(ui_weak: Weak<MainWindow>, state: Arc<Mutex<AppState>>) {
    // Helper intentionally keeps UI-thread refresh centralized.
    if let Some(ui) = ui_weak.upgrade() {
        let mut st = state.lock().unwrap();
        refresh_ui(&ui, &mut st);
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mgr = Manager::open()?;
    let host_fs = storage::filesystem_label(&mgr.paths.instances_dir());
    let ui = MainWindow::new()?;
    ui.set_host_engine(host_engine_label().into());
    ui.set_host_fs(host_fs.into());

    let state = Arc::new(Mutex::new(AppState {
        mgr,
        instances: Vec::new(),
        selected_id: None,
        editions: Vec::new(),
    }));

    {
        let mut st = state.lock().unwrap();
        refresh_ui(&ui, &mut st);
    }

    // ---- Sidebar selection & manual refresh ----
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_select_instance(move |idx| {
            if let Some(ui) = ui_weak.upgrade() {
                let mut s = st.lock().unwrap();
                if idx >= 0 && (idx as usize) < s.instances.len() {
                    s.selected_id = Some(s.instances[idx as usize].id.clone());
                }
                refresh_ui(&ui, &mut s);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_refresh_all(move || {
            spawn_refresh_callback(ui_weak.clone(), st.clone());
        });
    }

    // ---- Lifecycle: Start Background, Stop, Open Desktop, Preview, Terminal, C: Drive, Clean ----
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_start_background(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let (mgr, id) = {
                let s = st.lock().unwrap();
                let Some(cfg) = s.selected() else { return };
                (s.mgr.clone(), cfg.id.clone())
            };
            show_toast(&ui, "正在后台启动 Windows 会话...", false);
            let ui_w = ui_weak.clone();
            let st2 = st.clone();
            thread::spawn(move || {
                let res = mgr.start_background(&id);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_w.upgrade() {
                        match res {
                            Ok(pid) => show_toast(&ui, format!("实例已在后台启动 (PID {pid})，关闭管理器不影响运行"), false),
                            Err(e) => show_toast(&ui, e.to_string(), true),
                        }
                        let mut s = st2.lock().unwrap();
                        refresh_ui(&ui, &mut s);
                    }
                });
            });
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_stop_instance(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let (mgr, id) = {
                let s = st.lock().unwrap();
                let Some(cfg) = s.selected() else { return };
                (s.mgr.clone(), cfg.id.clone())
            };
            show_toast(&ui, "正在停止会话...", false);
            let ui_w = ui_weak.clone();
            let st2 = st.clone();
            thread::spawn(move || {
                let res = mgr.stop(&id, false);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_w.upgrade() {
                        match res {
                            Ok(()) => show_toast(&ui, "会话已停止", false),
                            Err(e) => show_toast(&ui, e.to_string(), true),
                        }
                        let mut s = st2.lock().unwrap();
                        refresh_ui(&ui, &mut s);
                    }
                });
            });
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_open_desktop(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let (mgr, id) = {
                let s = st.lock().unwrap();
                let Some(cfg) = s.selected() else { return };
                (s.mgr.clone(), cfg.id.clone())
            };
            show_toast(&ui, "正在启动 / 连接桌面窗口...", false);
            let ui_w = ui_weak.clone();
            let st2 = st.clone();
            thread::spawn(move || {
                let res = mgr.open_desktop(&id, None);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_w.upgrade() {
                        match res {
                            Ok(()) => show_toast(&ui, "已打开 pntview 桌面窗口（关闭桌面后后台继续运行）", false),
                            Err(e) => show_toast(&ui, e.to_string(), true),
                        }
                        let mut s = st2.lock().unwrap();
                        refresh_ui(&ui, &mut s);
                    }
                });
            });
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_refresh_preview(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let (mgr, cfg) = {
                let s = st.lock().unwrap();
                let Some(cfg) = s.selected() else { return };
                (s.mgr.clone(), cfg.clone())
            };
            show_toast(&ui, "正在抓取桌面预览...", false);
            let ui_w = ui_weak.clone();
            let st2 = st.clone();
            thread::spawn(move || {
                let res = runtime::capture_preview_if_detached(&cfg, &mgr.paths, &mgr.bins);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_w.upgrade() {
                        match res {
                            Ok(Some(_)) => show_toast(&ui, "桌面预览已更新", false),
                            Ok(None) => show_toast(&ui, "当前已有桌面窗口连接或会话未运行，已跳过抓取", false),
                            Err(e) => show_toast(&ui, e.to_string(), true),
                        }
                        let mut s = st2.lock().unwrap();
                        refresh_ui(&ui, &mut s);
                    }
                });
            });
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_open_terminal(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let s = st.lock().unwrap();
            let Some(cfg) = s.selected() else { return };
            match runtime::open_terminal_window(cfg, &s.mgr.bins) {
                Ok(()) => show_toast(&ui, "已启动 Windows 命令行终端", false),
                Err(e) => show_toast(&ui, e.to_string(), true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_open_c_drive(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let s = st.lock().unwrap();
            let Some(cfg) = s.selected() else { return };
            match runtime::open_in_file_manager(&cfg.rootfs_path) {
                Ok(()) => {}
                Err(e) => show_toast(&ui, e.to_string(), true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_clean_caches(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let (mgr, id) = {
                let s = st.lock().unwrap();
                let Some(cfg) = s.selected() else { return };
                (s.mgr.clone(), cfg.id.clone())
            };
            show_toast(&ui, "正在清理 Windows 与浏览器缓存...", false);
            let ui_w = ui_weak.clone();
            thread::spawn(move || {
                let res = mgr.clean_instance_caches(&id);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_w.upgrade() {
                        match res {
                            Ok(bytes) => show_toast(&ui, format!("缓存清理完成，释放 {}", format_bytes(bytes)), false),
                            Err(e) => show_toast(&ui, e.to_string(), true),
                        }
                    }
                });
            });
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_clone_selected(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let s = st.lock().unwrap();
            let Some(cfg) = s.selected() else { return };
            let idx = s.instances.iter().position(|c| c.id == cfg.id).unwrap_or(0) as i32;
            ui.set_wiz_mode(3);
            ui.set_wiz_clone_src_idx(idx);
            ui.set_wiz_name(format!("{}-copy", cfg.name).into());
            ui.set_wiz_busy(false);
            ui.set_show_wizard(true);
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_delete_selected(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let mut s = st.lock().unwrap();
            let Some(cfg) = s.selected().cloned() else { return };
            match s.mgr.delete_instance(&cfg.id) {
                Ok(()) => {
                    s.selected_id = None;
                    let note = if cfg.storage == anynt_core::config::StorageKind::ExternalLink {
                        format!("已移除「{}」（外部原始目录已保留未删）", cfg.name)
                    } else {
                        format!("已删除实例「{}」", cfg.name)
                    };
                    show_toast(&ui, note, false);
                    refresh_ui(&ui, &mut s);
                }
                Err(e) => show_toast(&ui, e.to_string(), true),
            }
        });
    }

    // ---- UTM-Signature Inline ISO (E:) & Shared Folder (D:) Pickers ----
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_pick_iso(move || {
            let Some(file) = rfd::FileDialog::new()
                .set_title("选择要挂载到虚拟光驱 E: 的 ISO 镜像")
                .add_filter("ISO 镜像", &["iso", "ISO"])
                .pick_file()
            else {
                return;
            };
            if let Some(ui) = ui_weak.upgrade() {
                let mut s = st.lock().unwrap();
                let Some(mut cfg) = s.selected().cloned() else { return };
                cfg.iso_path = Some(file);
                if let Err(e) = s.mgr.save_instance(&cfg) {
                    show_toast(&ui, e.to_string(), true);
                } else {
                    show_toast(&ui, "已设置虚拟光驱 E:（若正在运行，重启会话后生效）", false);
                    refresh_ui(&ui, &mut s);
                }
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_eject_iso(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let mut s = st.lock().unwrap();
                let Some(mut cfg) = s.selected().cloned() else { return };
                cfg.iso_path = None;
                let _ = s.mgr.save_instance(&cfg);
                show_toast(&ui, "已弹出虚拟光驱 E:", false);
                refresh_ui(&ui, &mut s);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_pick_share_dir(move || {
            let Some(dir) = rfd::FileDialog::new()
                .set_title("选择映射为 Windows D: 盘的宿主机目录")
                .pick_folder()
            else {
                return;
            };
            if let Some(ui) = ui_weak.upgrade() {
                let mut s = st.lock().unwrap();
                let Some(mut cfg) = s.selected().cloned() else { return };
                cfg.set_primary_shared_dir(Some(dir));
                if let Err(e) = s.mgr.save_instance(&cfg) {
                    show_toast(&ui, e.to_string(), true);
                } else {
                    show_toast(&ui, "已设置共享目录 D:（若正在运行，重启会话后生效）", false);
                    refresh_ui(&ui, &mut s);
                }
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_clear_share_dir(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let mut s = st.lock().unwrap();
                let Some(mut cfg) = s.selected().cloned() else { return };
                cfg.set_primary_shared_dir(None);
                let _ = s.mgr.save_instance(&cfg);
                show_toast(&ui, "已清除共享目录 D:", false);
                refresh_ui(&ui, &mut s);
            }
        });
    }

    // ---- New / Import / Clone Wizard ----
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_open_wizard(move || {
            if let Some(ui) = ui_weak.upgrade() {
                st.lock().unwrap().editions.clear();
                ui.set_wiz_mode(0);
                ui.set_wiz_name("".into());
                ui.set_wiz_image_path("".into());
                ui.set_wiz_editions(ModelRc::new(VecModel::from(Vec::<EditionItem>::new())));
                ui.set_wiz_edition_idx(0);
                ui.set_wiz_import_dir("".into());
                ui.set_wiz_import_copy(false);
                ui.set_wiz_busy(false);
                ui.set_wiz_progress_text("".into());
                ui.set_wiz_progress_ratio(0.0);
                ui.set_show_wizard(true);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_wiz_browse_image(move || {
            let Some(file) = rfd::FileDialog::new()
                .set_title("选择 Windows 11 安装镜像 (.iso / .esd / .wim)")
                .add_filter("Windows 镜像", &["iso", "esd", "wim", "ISO", "ESD", "WIM"])
                .pick_file()
            else {
                return;
            };
            let Some(ui) = ui_weak.upgrade() else { return };
            ui.set_wiz_image_path(file.display().to_string().into());
            if ui.get_wiz_name().is_empty() {
                if let Some(stem) = file.file_stem() {
                    ui.set_wiz_name(stem.to_string_lossy().into_owned().into());
                }
            }
            let pntsetup = st.lock().unwrap().mgr.bins.pntsetup.clone();
            let Some(pntsetup) = pntsetup else {
                show_toast(&ui, "未找到 pntsetup，无法列出镜像版本", true);
                return;
            };
            let ui_w = ui_weak.clone();
            let st2 = st.clone();
            thread::spawn(move || {
                let res = setup::list_editions(&pntsetup, &file);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_w.upgrade() {
                        match res {
                            Ok(eds) => {
                                let items: Vec<EditionItem> = eds
                                    .iter()
                                    .map(|e| EditionItem {
                                        index: e.index as i32,
                                        label: e.display_label().into(),
                                    })
                                    .collect();
                                st2.lock().unwrap().editions = eds;
                                ui.set_wiz_editions(ModelRc::new(VecModel::from(items)));
                                ui.set_wiz_edition_idx(0);
                            }
                            Err(e) => show_toast(&ui, e.to_string(), true),
                        }
                    }
                });
            });
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_wiz_browse_import_dir(move || {
            let Some(dir) = rfd::FileDialog::new()
                .set_title("选择已有的 Windows RootFS 目录")
                .pick_folder()
            else {
                return;
            };
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_wiz_import_dir(dir.display().to_string().into());
                if ui.get_wiz_name().is_empty() {
                    if let Some(n) = dir.file_name() {
                        ui.set_wiz_name(n.to_string_lossy().into_owned().into());
                    }
                }
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_wiz_submit_extract(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let name = ui.get_wiz_name().to_string();
            let img_path = PathBuf::from(ui.get_wiz_image_path().to_string());
            let include_edge = ui.get_wiz_include_edge();
            let ed_idx = ui.get_wiz_edition_idx();
            let (mgr, edition_sel, os_label) = {
                let s = st.lock().unwrap();
                let ed = s.editions.get(ed_idx.max(0) as usize);
                let sel = ed.map(|e| e.index.to_string()).unwrap_or_else(|| "1".into());
                let lbl = ed.map(|e| format!("{} (Build {})", e.name, e.build));
                (s.mgr.clone(), sel, lbl)
            };
            ui.set_wiz_busy(true);
            ui.set_wiz_progress_ratio(0.0);
            ui.set_wiz_progress_text("正在启动 pntsetup...".into());

            let ui_w = ui_weak.clone();
            let st2 = st.clone();
            thread::spawn(move || {
                let ui_prog = ui_w.clone();
                let res = mgr.create_from_image(
                    &name,
                    &img_path,
                    &edition_sel,
                    os_label,
                    include_edge,
                    move |done, total, msg| {
                        let ratio = if total > 0 {
                            (done as f64 / total as f64) as f32
                        } else {
                            0.0
                        };
                        let text = if total > 0 {
                            format!(
                                "{msg} {}% ({} / {})",
                                (ratio * 100.0) as u32,
                                format_bytes(done),
                                format_bytes(total)
                            )
                        } else {
                            msg.to_string()
                        };
                        let uw = ui_prog.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui) = uw.upgrade() {
                                ui.set_wiz_progress_ratio(ratio);
                                ui.set_wiz_progress_text(text.into());
                            }
                        });
                    },
                );
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_w.upgrade() {
                        ui.set_wiz_busy(false);
                        match res {
                            Ok(cfg) => {
                                ui.set_show_wizard(false);
                                let mut s = st2.lock().unwrap();
                                s.selected_id = Some(cfg.id.clone());
                                show_toast(&ui, format!("镜像提取完成，已创建实例「{}」", cfg.name), false);
                                refresh_ui(&ui, &mut s);
                            }
                            Err(e) => show_toast(&ui, e.to_string(), true),
                        }
                    }
                });
            });
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_wiz_submit_import(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let name = ui.get_wiz_name().to_string();
            let dir = PathBuf::from(ui.get_wiz_import_dir().to_string());
            let copy = ui.get_wiz_import_copy();
            let mgr = st.lock().unwrap().mgr.clone();
            ui.set_wiz_busy(true);
            let ui_w = ui_weak.clone();
            let st2 = st.clone();
            thread::spawn(move || {
                let res = mgr.import_directory(&name, &dir, copy);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_w.upgrade() {
                        ui.set_wiz_busy(false);
                        match res {
                            Ok(cfg) => {
                                ui.set_show_wizard(false);
                                let mut s = st2.lock().unwrap();
                                s.selected_id = Some(cfg.id.clone());
                                show_toast(&ui, format!("已导入实例「{}」", cfg.name), false);
                                refresh_ui(&ui, &mut s);
                            }
                            Err(e) => show_toast(&ui, e.to_string(), true),
                        }
                    }
                });
            });
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_wiz_submit_clone(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let new_name = ui.get_wiz_name().to_string();
            let src_idx = ui.get_wiz_clone_src_idx();
            let (mgr, src_id) = {
                let s = st.lock().unwrap();
                let Some(src) = s.instances.get(src_idx.max(0) as usize) else { return };
                (s.mgr.clone(), src.id.clone())
            };
            ui.set_wiz_busy(true);
            ui.set_wiz_progress_text("正在克隆实例文件（支持 reflink 的文件系统将秒级完成）...".into());
            let ui_w = ui_weak.clone();
            let st2 = st.clone();
            thread::spawn(move || {
                let res = mgr.clone_instance(&src_id, &new_name);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_w.upgrade() {
                        ui.set_wiz_busy(false);
                        match res {
                            Ok(cfg) => {
                                ui.set_show_wizard(false);
                                let mut s = st2.lock().unwrap();
                                s.selected_id = Some(cfg.id.clone());
                                show_toast(&ui, format!("已克隆新实例「{}」", cfg.name), false);
                                refresh_ui(&ui, &mut s);
                            }
                            Err(e) => show_toast(&ui, e.to_string(), true),
                        }
                    }
                });
            });
        });
    }

    // ---- Snapshots Modal ----
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_open_snapshots(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let s = st.lock().unwrap();
                let Some(cfg) = s.selected() else { return };
                populate_snapshots_modal(&ui, cfg);
                ui.set_snap_new_name("".into());
                ui.set_snap_new_note("".into());
                ui.set_snap_new_kind(0);
                ui.set_snap_busy(false);
                ui.set_show_snapshots(true);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_snap_create(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let name = ui.get_snap_new_name().to_string();
            let note = ui.get_snap_new_note().to_string();
            let kind = match ui.get_snap_new_kind() {
                1 => Some(SnapshotKind::FastState),
                2 => Some(SnapshotKind::FullCopy),
                _ => None,
            };
            let (mgr, id) = {
                let s = st.lock().unwrap();
                let Some(cfg) = s.selected() else { return };
                (s.mgr.clone(), cfg.id.clone())
            };
            ui.set_snap_busy(true);
            ui.set_snap_busy_text("正在创建快照...".into());
            let ui_w = ui_weak.clone();
            let st2 = st.clone();
            thread::spawn(move || {
                let res = mgr.create_snapshot(&id, &name, &note, kind);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_w.upgrade() {
                        ui.set_snap_busy(false);
                        match res {
                            Ok(meta) => {
                                ui.set_snap_new_name("".into());
                                ui.set_snap_new_note("".into());
                                let mut s = st2.lock().unwrap();
                                refresh_ui(&ui, &mut s);
                                if let Some(cfg) = s.selected() {
                                    populate_snapshots_modal(&ui, cfg);
                                }
                                show_toast(
                                    &ui,
                                    format!("已创建快照「{}」[{} · {}]", meta.name, meta.kind.label(), format_bytes(meta.size_bytes)),
                                    false,
                                );
                            }
                            Err(e) => show_toast(&ui, e.to_string(), true),
                        }
                    }
                });
            });
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_snap_restore(move |snap_id| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let (mgr, id) = {
                let s = st.lock().unwrap();
                let Some(cfg) = s.selected() else { return };
                (s.mgr.clone(), cfg.id.clone())
            };
            let sid = snap_id.to_string();
            ui.set_snap_busy(true);
            ui.set_snap_busy_text("正在回滚快照（若运行中会自动先停止会话）...".into());
            let ui_w = ui_weak.clone();
            let st2 = st.clone();
            thread::spawn(move || {
                let res = mgr.restore_snapshot(&id, &sid);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_w.upgrade() {
                        ui.set_snap_busy(false);
                        match res {
                            Ok(()) => {
                                let mut s = st2.lock().unwrap();
                                refresh_ui(&ui, &mut s);
                                show_toast(&ui, "快照回滚完成", false);
                            }
                            Err(e) => show_toast(&ui, e.to_string(), true),
                        }
                    }
                });
            });
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_snap_clone(move |snap_id| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let (mgr, id, new_name) = {
                let s = st.lock().unwrap();
                let Some(cfg) = s.selected() else { return };
                (s.mgr.clone(), cfg.id.clone(), format!("{}-snap", cfg.name))
            };
            let sid = snap_id.to_string();
            ui.set_snap_busy(true);
            ui.set_snap_busy_text("正在从快照派生克隆新实例...".into());
            let ui_w = ui_weak.clone();
            let st2 = st.clone();
            thread::spawn(move || {
                let res = mgr.clone_from_snapshot(&id, &sid, &new_name);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_w.upgrade() {
                        ui.set_snap_busy(false);
                        match res {
                            Ok(cfg) => {
                                ui.set_show_snapshots(false);
                                let mut s = st2.lock().unwrap();
                                s.selected_id = Some(cfg.id.clone());
                                refresh_ui(&ui, &mut s);
                                show_toast(&ui, format!("已从快照派生新实例「{}」", cfg.name), false);
                            }
                            Err(e) => show_toast(&ui, e.to_string(), true),
                        }
                    }
                });
            });
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_snap_delete(move |snap_id| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let mut s = st.lock().unwrap();
            let Some(id) = s.selected().map(|c| c.id.clone()) else { return };
            match s.mgr.delete_snapshot(&id, &snap_id) {
                Ok(()) => {
                    refresh_ui(&ui, &mut s);
                    if let Some(cfg) = s.selected() {
                        populate_snapshots_modal(&ui, cfg);
                    }
                    show_toast(&ui, "已删除快照", false);
                }
                Err(e) => show_toast(&ui, e.to_string(), true),
            }
        });
    }

    // ---- Settings Modal ----
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_open_settings(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let s = st.lock().unwrap();
                let Some(cfg) = s.selected() else { return };
                ui.set_set_name(cfg.name.clone().into());
                ui.set_set_gpu(cfg.gpu_enabled);
                ui.set_set_audio(cfg.audio_enabled);
                ui.set_set_wow64(cfg.wow64_enabled);
                ui.set_set_width(cfg.width.to_string().into());
                ui.set_set_height(cfg.height.to_string().into());
                ui.set_set_dpi(cfg.dpi.to_string().into());
                ui.set_set_acp(cfg.acp.to_string().into());
                ui.set_set_log_level(cfg.log_level as i32);
                ui.set_set_box64_dynarec(cfg.box64_dynarec);
                ui.set_show_settings(true);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_settings_save(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let mut s = st.lock().unwrap();
                let Some(mut cfg) = s.selected().cloned() else { return };
                let nm = ui.get_set_name().trim().to_string();
                if !nm.is_empty() {
                    cfg.name = nm;
                }
                cfg.gpu_enabled = ui.get_set_gpu();
                cfg.audio_enabled = ui.get_set_audio();
                cfg.wow64_enabled = ui.get_set_wow64();
                if let Ok(w) = ui.get_set_width().trim().parse::<u32>() {
                    cfg.width = w.clamp(640, 7680);
                }
                if let Ok(h) = ui.get_set_height().trim().parse::<u32>() {
                    cfg.height = h.clamp(480, 4320);
                }
                if let Ok(dpi) = ui.get_set_dpi().trim().parse::<u32>() {
                    cfg.dpi = dpi.clamp(96, 480);
                }
                if let Ok(acp) = ui.get_set_acp().trim().parse::<u32>() {
                    cfg.acp = acp;
                }
                cfg.log_level = ui.get_set_log_level().clamp(0, 2) as u8;
                cfg.box64_dynarec = ui.get_set_box64_dynarec();
                match s.mgr.save_instance(&cfg) {
                    Ok(()) => {
                        ui.set_show_settings(false);
                        show_toast(&ui, "配置已保存", false);
                        refresh_ui(&ui, &mut s);
                    }
                    Err(e) => show_toast(&ui, e.to_string(), true),
                }
            }
        });
    }

    // ---- Processes & Logs Modal ----
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_open_logs(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let s = st.lock().unwrap();
                let Some(cfg) = s.selected() else { return };
                let rt = s.mgr.runtime_status(cfg);
                populate_logs_modal(&ui, &s.mgr, cfg, &rt);
                ui.set_show_logs(true);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_logs_refresh(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let mut s = st.lock().unwrap();
                refresh_ui(&ui, &mut s);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_logs_kill_pid(move |pid| {
            if let Some(ui) = ui_weak.upgrade() {
                match runtime::kill_single_process(pid as u32) {
                    Ok(()) => show_toast(&ui, format!("已结束进程 PID {pid}"), false),
                    Err(e) => show_toast(&ui, e.to_string(), true),
                }
                let mut s = st.lock().unwrap();
                refresh_ui(&ui, &mut s);
            }
        });
    }

    // ---- Quick Launch Apps Modal ----
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_open_apps(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let s = st.lock().unwrap();
                let Some(cfg) = s.selected() else { return };
                let discovered: Vec<QuickAppItem> = apps::discover_quick_apps(&cfg.rootfs_path)
                    .into_iter()
                    .map(|a| QuickAppItem {
                        name: a.name.into(),
                        win_path: a.win_path.into(),
                        category: a.category.into(),
                    })
                    .collect();
                ui.set_quick_apps(ModelRc::new(VecModel::from(discovered)));
                ui.set_custom_exe("".into());
                ui.set_show_apps(true);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        ui.on_apps_launch(move |win_path| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let (mgr, id) = {
                let s = st.lock().unwrap();
                let Some(cfg) = s.selected() else { return };
                (s.mgr.clone(), cfg.id.clone())
            };
            let prog = win_path.to_string();
            ui.set_show_apps(false);
            show_toast(&ui, format!("正在启动 {prog}..."), false);
            let ui_w = ui_weak.clone();
            let st2 = st.clone();
            thread::spawn(move || {
                let res = mgr.open_desktop(&id, Some(&prog));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_w.upgrade() {
                        match res {
                            Ok(()) => show_toast(&ui, format!("已启动 {prog}"), false),
                            Err(e) => show_toast(&ui, e.to_string(), true),
                        }
                        let mut s = st2.lock().unwrap();
                        refresh_ui(&ui, &mut s);
                    }
                });
            });
        });
    }

    // ---- 2-second passive background refresh timer ----
    let timer = Timer::default();
    {
        let ui_weak = ui.as_weak();
        let st = state.clone();
        timer.start(TimerMode::Repeated, Duration::from_secs(2), move || {
            if let Some(ui) = ui_weak.upgrade() {
                let mut s = st.lock().unwrap();
                refresh_ui(&ui, &mut s);
            }
        });
    }

    ui.run()?;
    Ok(())
}
