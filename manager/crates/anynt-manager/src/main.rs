use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anynt_core::config::{InstanceConfig, SnapshotKind};
use anynt_core::lang::Text;
use anynt_core::storage::{self, format_bytes};
use anynt_core::{runtime, setup, text, CoreError, Manager, Result};
use slint::{ComponentHandle, LogicalSize, Model, ModelRc, SharedString, Timer, TimerMode, ToSharedString, VecModel, Weak};

mod choices;
mod language;
mod preview;
mod view;

use view::{done, failed, refresh, working, State};

slint::include_modules!();

const REFRESH_EVERY: Duration = Duration::from_secs(2);
const CAPTURE_EVERY: Duration = Duration::from_secs(20);

/// The processor of the Windows that runs here, as images number them: ARM64 on ARM64, x64 on everything else.
const GUEST_ARCHITECTURE: u32 = if cfg!(target_arch = "aarch64") { 12 } else { 9 };

/// What every answer to a callback needs: the window and the state behind it.
#[derive(Clone)]
struct Ctx {
    ui: Weak<MainWindow>,
    state: Arc<Mutex<State>>,
}

impl Ctx {
    /// Runs `f` with the window and the state, on the window's thread.
    fn with<R>(&self, f: impl FnOnce(&MainWindow, &mut State) -> R) -> Option<R> {
        let ui = self.ui.upgrade()?;
        let mut state = self.state.lock().unwrap();
        Some(f(&ui, &mut state))
    }

    fn selected(&self) -> Option<(Manager, InstanceConfig)> {
        let state = self.state.lock().unwrap();
        Some((state.mgr.clone(), state.selected()?.clone()))
    }

    /// Runs `work` on a thread of its own, then `finish` back on the window's thread, then a refresh.
    fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
        finish: impl FnOnce(&MainWindow, &mut State, T) + Send + 'static,
    ) {
        let ctx = self.clone();
        thread::spawn(move || {
            let result = work();
            let _ = slint::invoke_from_event_loop(move || {
                ctx.with(|ui, st| {
                    finish(ui, st, result);
                    refresh(ui, st);
                });
            });
        });
    }

    /// Starting and stopping: the buttons for it wait until it is over.
    fn switch(
        &self,
        message: Text,
        success: Text,
        work: impl FnOnce(&Manager, &InstanceConfig) -> Result<()> + Send + 'static,
    ) {
        let (Some(ui), Some((mgr, cfg))) = (self.ui.upgrade(), self.selected()) else { return };
        ui.global::<App>().set_switching(true);
        working(&ui, message);
        self.run(
            move || {
                let result = work(&mgr, &cfg);
                (cfg.id, result)
            },
            move |ui, st, (id, result)| {
                ui.global::<App>().set_switching(false);
                // The next picture should not wait for the usual pause.
                st.capture.last.remove(&id);
                match result {
                    Ok(()) => {
                        st.restart_needed.remove(&id);
                        done(ui, success);
                    }
                    Err(e) => failed(ui, e),
                }
            },
        );
    }

    /// Stores a change of the selected instance. `live` changes do not need a restart.
    fn change(&self, live: bool, change: impl FnOnce(&mut InstanceConfig)) {
        self.with(|ui, st| {
            let Some(mut cfg) = st.selected().cloned() else { return };
            change(&mut cfg);
            if let Err(e) = st.mgr.save_instance(&cfg) {
                failed(ui, e);
            } else if !live && st.mgr.runtime_status(&cfg).running {
                st.restart_needed.insert(cfg.id.clone());
            }
            refresh(ui, st);
        });
    }
}

fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let mgr = Manager::open()?;
    let theme_file = mgr.paths.home.join("manager-theme");
    let language_file = mgr.paths.home.join("manager-language");
    let ui = MainWindow::new()?;
    let ctx = Ctx { ui: ui.as_weak(), state: Arc::new(Mutex::new(State::new(mgr))) };

    let app = ui.global::<App>();
    app.set_is_loongarch(cfg!(target_arch = "loongarch64"));
    let mode = match fs::read_to_string(&theme_file).unwrap_or_default().trim() {
        "light" => 1,
        "dark" => 2,
        _ => 0,
    };
    app.set_theme_mode(mode);
    ui.global::<Theme>().invoke_apply(mode);
    let window = ui.as_weak();
    app.on_theme_changed(move || {
        let Some(ui) = window.upgrade() else { return };
        let name = ["system", "light", "dark"][ui.global::<App>().get_theme_mode().clamp(0, 2) as usize];
        if let Err(e) = fs::write(&theme_file, name) {
            failed(&ui, text!("外观没有保存：{e}", "The appearance was not saved: {e}"));
        }
    });

    let choice = language::choice_from(&fs::read_to_string(&language_file).unwrap_or_default());
    app.set_language_choice(choice);
    language::apply(&ui, choice);
    let c = ctx.clone();
    app.on_language_changed(move || {
        c.with(|ui, st| {
            let choice = ui.global::<App>().get_language_choice();
            language::apply(ui, choice);
            view::translate(ui, st);
            if let Err(e) = fs::write(&language_file, language::stored_name(choice)) {
                failed(ui, text!("语言没有保存：{e}", "The language was not saved: {e}"));
            }
        });
    });

    connect_instances(&ui, &ctx);
    connect_settings(&ui, &ctx);
    connect_snapshots(&ui, &ctx);
    connect_wizard(&ui, &ctx);

    ctx.with(refresh);
    // Without this an empty manager opens smaller than one with instances.
    ui.window().set_size(LogicalSize::new(1040.0, 720.0));
    let timer = Timer::default();
    let tick = ctx.clone();
    timer.start(TimerMode::Repeated, REFRESH_EVERY, move || {
        tick.with(refresh);
        capture_preview(&tick);
    });

    ui.run()?;
    Ok(())
}

/// Takes a new picture of a desktop now and then, one at a time: of every running instance while the list shows them,
/// else of the selected one. With a desktop window open the last picture stays: a second viewer could change the size
/// of what the user is looking at.
fn capture_preview(ctx: &Ctx) {
    let job = ctx.with(|ui, st| {
        let app = ui.global::<App>();
        let page = app.get_page();
        if st.capture.busy || app.get_switching() || ui.window().is_minimized() {
            return None;
        }
        let selected = app.get_sel().id;
        let id = app
            .get_instances()
            .iter()
            .filter(|i| i.running && !i.window_open)
            .filter(|i| page == Page::Instances || (page == Page::Overview && i.id == selected))
            .map(|i| i.id.to_string())
            .filter(|id| st.capture.last.get(id).is_none_or(|at| at.elapsed() >= CAPTURE_EVERY))
            // Who waits longest is next; without a picture yet comes first.
            .min_by_key(|id| st.capture.last.get(id).copied())?;
        let cfg = st.instances.iter().find(|c| c.id == id)?.clone();
        st.capture.busy = true;
        st.capture.last.insert(id, Instant::now());
        Some((st.mgr.clone(), cfg))
    });
    if let Some(Some((mgr, cfg))) = job {
        ctx.run(
            move || runtime::capture_preview_if_detached(&cfg, &mgr.paths, &mgr.bins),
            // Without a picture the pages keep the one they have.
            |_, st, _| st.capture.busy = false,
        );
    }
}

fn connect_instances(ui: &MainWindow, ctx: &Ctx) {
    let app = ui.global::<App>();

    let c = ctx.clone();
    app.on_select_instance(move |index| {
        c.with(|ui, st| {
            if let Some(cfg) = st.instances.get(index.max(0) as usize) {
                st.selected = Some(cfg.id.clone());
                refresh(ui, st);
            }
        });
    });

    let c = ctx.clone();
    app.on_page_opened(move || {
        c.with(|ui, st| {
            if ui.global::<App>().get_page() == Page::Apps {
                if let Some(cfg) = st.selected() {
                    view::show_programs(ui, cfg);
                }
            }
            refresh(ui, st);
        });
    });

    let c = ctx.clone();
    app.on_open_desktop(move || {
        c.switch(
            text!("正在打开桌面…", "Opening the desktop…"),
            text!(
                "桌面已打开。关掉桌面窗口后，Windows 会继续在后台运行。",
                "The desktop is open. Windows keeps running in the background after you close its window."
            ),
            |mgr, cfg| mgr.open_desktop(&cfg.id, None),
        );
    });

    let c = ctx.clone();
    app.on_start_background(move || {
        c.switch(
            text!("正在启动…", "Starting…"),
            text!(
                "已在后台启动，关闭管理器也会继续运行。",
                "Started in the background. It keeps running after you close the manager."
            ),
            |mgr, cfg| mgr.start_background(&cfg.id).map(|_| ()),
        );
    });

    let c = ctx.clone();
    app.on_stop_instance(move || {
        c.switch(text!("正在停止…", "Stopping…"), text!("已停止。", "Stopped."), |mgr, cfg| mgr.stop(&cfg.id, false));
    });

    let c = ctx.clone();
    app.on_restart_instance(move || {
        let success = text!("已重启，新设置已生效。", "Restarted. The new settings are in effect.");
        c.switch(text!("正在重启…", "Restarting…"), success, |mgr, cfg| {
            let had_window = mgr.runtime_status(cfg).viewer_attached;
            mgr.stop(&cfg.id, false)?;
            if had_window {
                mgr.open_desktop(&cfg.id, None)
            } else {
                mgr.start_background(&cfg.id).map(|_| ())
            }
        });
    });

    let c = ctx.clone();
    app.on_delete_instance(move || {
        let (Some(ui), Some((mgr, cfg))) = (c.ui.upgrade(), c.selected()) else { return };
        ui.global::<App>().set_switching(true);
        working(&ui, text!("正在删除「{}」…", "Deleting “{}”…", cfg.name));
        c.run(
            move || {
                let result = mgr.delete_instance(&cfg.id);
                (cfg, result)
            },
            |ui, st, (cfg, result)| {
                ui.global::<App>().set_switching(false);
                match result {
                    Ok(()) => {
                        if st.selected.as_ref() == Some(&cfg.id) {
                            st.selected = None;
                            ui.global::<App>().set_page(Page::Instances);
                        }
                        done(ui, text!("「{}」已删除。", "“{}” was deleted.", cfg.name));
                    }
                    Err(e) => failed(ui, e),
                }
            },
        );
    });

    let c = ctx.clone();
    app.on_open_terminal(move || {
        c.with(|ui, st| {
            let Some(cfg) = st.selected() else { return };
            if let Err(e) = runtime::open_terminal_window(cfg, &st.mgr.bins, "cmd.exe") {
                failed(ui, e);
            }
        });
    });

    let c = ctx.clone();
    app.on_open_c_drive(move || {
        c.with(|ui, st| {
            let Some(cfg) = st.selected() else { return };
            if let Err(e) = runtime::open_in_file_manager(&cfg.rootfs_path) {
                failed(ui, e);
            }
        });
    });

    let c = ctx.clone();
    app.on_clean_caches(move || {
        let (Some(ui), Some((mgr, cfg))) = (c.ui.upgrade(), c.selected()) else { return };
        working(&ui, text!("正在清理缓存…", "Clearing caches…"));
        c.run(
            move || mgr.clean_instance_caches(&cfg.id),
            |ui, _, result| match result {
                Ok(0) => done(ui, text!("没有可以清理的缓存。", "There are no caches to clear.")),
                Ok(bytes) => {
                    done(ui, text!("清理完成，释放了 {}。", "Caches cleared, {} freed.", format_bytes(bytes)));
                }
                Err(e) => failed(ui, e),
            },
        );
    });

    let c = ctx.clone();
    app.on_run_program(move |path| {
        let (Some(ui), Some((mgr, cfg))) = (c.ui.upgrade(), c.selected()) else { return };
        let path = path.trim().to_string();
        let name = path.rsplit('\\').next().unwrap_or(&path).to_string();
        if runtime::is_console_program(&cfg.rootfs_path, &path) {
            match runtime::open_terminal_window(&cfg, &mgr.bins, &path) {
                Ok(()) => done(&ui, text!("已在终端窗口里打开 {name}。", "{name} is open in a terminal window.")),
                Err(e) => failed(&ui, e),
            }
            return;
        }
        working(&ui, text!("正在启动 {name}…", "Starting {name}…"));
        c.run(
            move || mgr.open_desktop(&cfg.id, Some(&path)),
            move |ui, _, result| match result {
                Ok(()) => done(ui, text!("已启动 {name}。", "{name} was started.")),
                Err(e) => failed(ui, e),
            },
        );
    });

    let c = ctx.clone();
    app.on_end_process(move |pid| {
        c.with(|ui, st| {
            // The list may be two seconds old, and the number may belong to another program by now.
            let Some(cfg) = st.selected() else { return };
            let ours = st.mgr.runtime_status(cfg).processes.iter().any(|p| p.pid as i32 == pid);
            if ours {
                match runtime::kill_single_process(pid as u32) {
                    Ok(()) => done(ui, text!("程序已结束。", "The app was ended.")),
                    Err(e) => failed(ui, e),
                }
            } else {
                done(ui, text!("这个程序已经退出了。", "This app has already closed."));
            }
            refresh(ui, st);
        });
    });
}

fn connect_settings(ui: &MainWindow, ctx: &Ctx) {
    let app = ui.global::<App>();

    let c = ctx.clone();
    app.on_settings_changed(move || {
        c.with(|ui, st| {
            let Some(old) = st.selected().cloned() else { return };
            match read_settings(&ui.global::<App>(), &old) {
                Ok(new) => {
                    let running = st.mgr.runtime_status(&old).running;
                    match st.mgr.save_instance(&new) {
                        Ok(()) if running && needs_restart(&old, &new) => {
                            st.restart_needed.insert(new.id.clone());
                        }
                        Ok(()) => {}
                        Err(e) => failed(ui, e),
                    }
                }
                Err(message) => failed(ui, message),
            }
            refresh(ui, st);
            if let Some(cfg) = st.selected() {
                view::show_settings(ui, cfg);
            }
        });
    });

    let c = ctx.clone();
    app.on_pick_share(move || {
        let title = text!("选择共享文件夹", "Choose the shared folder").to_string();
        if let Some(dir) = rfd::FileDialog::new().set_title(title).pick_folder() {
            c.change(false, |cfg| cfg.set_primary_shared_dir(Some(dir)));
        }
    });
    let c = ctx.clone();
    app.on_clear_share(move || c.change(false, |cfg| cfg.set_primary_shared_dir(None)));

    let c = ctx.clone();
    app.on_pick_iso(move || {
        let file = rfd::FileDialog::new()
            .set_title(text!("选择放入光驱的 ISO 文件", "Choose the ISO file for the disc drive").to_string())
            .add_filter(text!("ISO 文件", "ISO files").to_string(), &["iso", "ISO"])
            .pick_file();
        if let Some(file) = file {
            c.change(false, |cfg| cfg.iso_path = Some(file));
        }
    });
    let c = ctx.clone();
    app.on_eject_iso(move || c.change(false, |cfg| cfg.iso_path = None));
}

/// The settings in the fields, on top of what `old` has.
fn read_settings(app: &App, old: &InstanceConfig) -> std::result::Result<InstanceConfig, Text> {
    let mut cfg = old.clone();
    let name = app.get_set_name().trim().to_string();
    if name.is_empty() {
        return Err(text!("名称不能为空。", "The name must not be empty."));
    }
    cfg.name = name;
    cfg.gpu_enabled = app.get_set_gpu();
    cfg.audio_enabled = app.get_set_audio();
    cfg.wow64_enabled = app.get_set_wow64();
    cfg.box64_dynarec = app.get_set_dynarec();
    cfg.log_level = app.get_set_log_level().clamp(0, 2) as u8;

    let line = app.get_set_resolution().max(0) as usize;
    (cfg.width, cfg.height) = match choices::RESOLUTIONS.get(line) {
        Some(&size) => size,
        None => {
            let number = |text: SharedString, low: u32, high: u32| {
                text.trim().parse::<u32>().ok().filter(|n| (low..=high).contains(n))
            };
            match (number(app.get_set_width(), 640, 7680), number(app.get_set_height(), 480, 4320)) {
                (Some(w), Some(h)) => (w, h),
                _ => {
                    return Err(text!(
                        "分辨率要在 640 × 480 到 7680 × 4320 之间。",
                        "The resolution must be between 640 × 480 and 7680 × 4320."
                    ));
                }
            }
        }
    };
    if let Some(&dpi) = choices::dpis(old.dpi).get(app.get_set_scale().max(0) as usize) {
        cfg.dpi = dpi;
    }
    if let Some(&page) = choices::code_pages(old.acp).get(app.get_set_code_page().max(0) as usize) {
        cfg.acp = page;
    }
    Ok(cfg)
}

/// Everything but the name is read only when the instance starts.
fn needs_restart(old: &InstanceConfig, new: &InstanceConfig) -> bool {
    let key = |c: &InstanceConfig| {
        (
            (c.gpu_enabled, c.audio_enabled, c.wow64_enabled, c.box64_dynarec),
            (c.width, c.height, c.dpi, c.acp, c.log_level),
        )
    };
    key(old) != key(new)
}

fn connect_snapshots(ui: &MainWindow, ctx: &Ctx) {
    let app = ui.global::<App>();

    /// Runs one piece of work with the snapshot buttons off.
    fn work_on<T: Send + 'static>(
        c: &Ctx,
        message: Text,
        work: impl FnOnce(&Manager, &InstanceConfig) -> Result<T> + Send + 'static,
        finish: impl FnOnce(&MainWindow, &mut State, T) + Send + 'static,
    ) {
        let (Some(ui), Some((mgr, cfg))) = (c.ui.upgrade(), c.selected()) else { return };
        ui.global::<App>().set_snapshot_busy(true);
        working(&ui, message);
        c.run(
            move || work(&mgr, &cfg),
            move |ui, st, result| {
                ui.global::<App>().set_snapshot_busy(false);
                match result {
                    Ok(value) => finish(ui, st, value),
                    Err(e) => failed(ui, e),
                }
            },
        );
    }

    let c = ctx.clone();
    app.on_create_snapshot(move || {
        let Some(ui) = c.ui.upgrade() else { return };
        let app = ui.global::<App>();
        let (name, note) = (app.get_snapshot_name().to_string(), app.get_snapshot_note().to_string());
        let kind = match app.get_snapshot_kind() {
            1 => Some(SnapshotKind::FastState),
            2 => Some(SnapshotKind::FullCopy),
            _ => None,
        };
        work_on(
            &c,
            text!("正在创建快照…", "Creating the snapshot…"),
            move |mgr, cfg| mgr.create_snapshot(&cfg.id, &name, &note, kind),
            |ui, _, meta| {
                let app = ui.global::<App>();
                app.set_snapshot_name(SharedString::new());
                app.set_snapshot_note(SharedString::new());
                done(ui, text!("快照「{}」已创建。", "Snapshot “{}” was created.", meta.name));
            },
        );
    });

    let c = ctx.clone();
    app.on_restore_snapshot(move |id| {
        work_on(
            &c,
            text!("正在恢复快照…", "Restoring the snapshot…"),
            move |mgr, cfg| mgr.restore_snapshot(&cfg.id, &id),
            |ui, _, ()| done(ui, text!("已恢复到快照时的状态。", "The state of the snapshot was restored.")),
        );
    });

    let c = ctx.clone();
    app.on_clone_snapshot(move |id| {
        work_on(
            &c,
            text!("正在用快照新建实例…", "Creating an instance from the snapshot…"),
            move |mgr, cfg| {
                let name = match cfg.snapshots.iter().find(|s| s.id == id.as_str()) {
                    Some(snapshot) => format!("{} {}", cfg.name, snapshot.name),
                    None => copy_name(cfg),
                };
                mgr.clone_from_snapshot(&cfg.id, &id, &name)
            },
            |ui, st, cfg| {
                done(ui, text!("实例「{}」已创建。", "Instance “{}” was created.", cfg.name));
                st.selected = Some(cfg.id);
                ui.global::<App>().set_page(Page::Overview);
            },
        );
    });

    let c = ctx.clone();
    app.on_delete_snapshot(move |id| {
        work_on(
            &c,
            text!("正在删除快照…", "Deleting the snapshot…"),
            move |mgr, cfg| mgr.delete_snapshot(&cfg.id, &id),
            |ui, _, ()| done(ui, text!("快照已删除。", "The snapshot was deleted.")),
        );
    });
}

/// What a copy is called until the user gives it another name.
fn copy_name(cfg: &InstanceConfig) -> String {
    text!("{} 副本", "{} copy", cfg.name).to_string()
}

fn connect_wizard(ui: &MainWindow, ctx: &Ctx) {
    let app = ui.global::<App>();

    let c = ctx.clone();
    app.on_wizard_start(move |step| {
        c.with(|ui, st| {
            let app = ui.global::<App>();
            st.editions.clear();
            app.set_editions(ModelRc::default());
            app.set_wizard_image(SharedString::new());
            app.set_wizard_folder(SharedString::new());
            app.set_wizard_edition(0);
            app.set_wizard_edge(false);
            app.set_wizard_copy_folder(false);
            app.set_wizard_progress(-1.0);
            app.set_wizard_progress_text(SharedString::new());
            let source = st.selected().filter(|_| step == 3);
            app.set_wizard_name(source.map(copy_name).unwrap_or_default().into());
            app.set_wizard_source(app.get_selected_index().max(0));
            app.set_wizard_step(step);
            app.set_wizard_open(true);
        });
    });

    let c = ctx.clone();
    app.on_wizard_pick_image(move || {
        let file = rfd::FileDialog::new()
            .set_title(text!("选择 Windows 11 镜像", "Choose a Windows 11 image").to_string())
            .add_filter(
                text!("Windows 镜像", "Windows images").to_string(),
                &["iso", "esd", "wim", "ISO", "ESD", "WIM"],
            )
            .pick_file();
        let (Some(file), Some(ui)) = (file, c.ui.upgrade()) else { return };
        let app = ui.global::<App>();
        app.set_editions(ModelRc::default());
        app.set_wizard_image(file.display().to_string().into());
        let Some(pntsetup) = c.state.lock().unwrap().mgr.bins.pntsetup.clone() else {
            failed(&ui, text!("找不到 pntsetup，不能读取镜像。", "The image cannot be read: pntsetup was not found."));
            return;
        };
        app.set_wizard_reading_image(true);
        c.run(
            move || setup::list_editions(&pntsetup, &file),
            |ui, st, result| {
                let app = ui.global::<App>();
                app.set_wizard_reading_image(false);
                match result {
                    Ok(editions) if editions.is_empty() => {
                        failed(ui, text!("这个镜像里没有可以安装的 Windows。", "This image has no Windows to install."));
                    }
                    Ok(editions) if !editions.iter().any(|e| e.architecture == GUEST_ARCHITECTURE) => {
                        failed(
                            ui,
                            text!(
                                "这个镜像不适合这台电脑的处理器，请换一个。",
                                "This image is for another type of processor. Choose a different one."
                            ),
                        );
                    }
                    Ok(mut editions) => {
                        editions.retain(|e| e.architecture == GUEST_ARCHITECTURE);
                        let rows: Vec<EditionItem> = editions
                            .iter()
                            .map(|e| EditionItem {
                                index: e.index as i32,
                                title: e.name.clone().into(),
                                detail: text!("{}，Build {}", "{}, Build {}", e.language, e.build).to_shared_string(),
                            })
                            .collect();
                        // What most people want, and a name that says what it is, unless there is one already.
                        let usual = editions.iter().position(|e| e.id == "Professional").unwrap_or(0);
                        if app.get_wizard_name().is_empty() {
                            app.set_wizard_name(editions[usual].name.clone().into());
                        }
                        app.set_wizard_edition(usual as i32);
                        st.editions = editions;
                        app.set_editions(ModelRc::new(VecModel::from(rows)));
                    }
                    Err(e) => failed(ui, e),
                }
            },
        );
    });

    let c = ctx.clone();
    app.on_wizard_pick_folder(move || {
        let title = text!("选择已有的 Windows 文件夹", "Choose an existing Windows folder").to_string();
        let dir = rfd::FileDialog::new().set_title(title).pick_folder();
        let (Some(dir), Some(ui)) = (dir, c.ui.upgrade()) else { return };
        if !storage::inspect_rootfs(&dir).valid {
            failed(
                &ui,
                text!(
                    "这个文件夹里没有完整的 Windows，要选 Windows 文件夹的上一层。",
                    "This folder has no complete Windows. Choose the folder that contains the “Windows” folder."
                ),
            );
            return;
        }
        let app = ui.global::<App>();
        app.set_wizard_folder(dir.display().to_string().into());
        if app.get_wizard_name().is_empty() {
            app.set_wizard_name(dir.file_name().unwrap_or_default().to_string_lossy().into_owned().into());
        }
    });

    let c = ctx.clone();
    app.on_wizard_create(move || {
        let Some(ui) = c.ui.upgrade() else { return };
        let app = ui.global::<App>();
        let name = app.get_wizard_name().trim().to_string();
        if name.is_empty() {
            failed(&ui, text!("名称不能为空。", "The name must not be empty."));
            return;
        }
        let step = app.get_wizard_step();
        // Better now than after minutes of copying.
        if step == 1 && c.state.lock().unwrap().mgr.bins.guest_shell.is_none() {
            failed(&ui, CoreError::MissingShell);
            return;
        }
        let (mgr, edition, source) = {
            let st = c.state.lock().unwrap();
            let edition = st.editions.get(app.get_wizard_edition().max(0) as usize).cloned();
            let source = st.instances.get(app.get_wizard_source().max(0) as usize).map(|c| c.id.clone());
            (st.mgr.clone(), edition, source)
        };
        let image = PathBuf::from(app.get_wizard_image().as_str());
        let folder = PathBuf::from(app.get_wizard_folder().as_str());
        let (edge, copy) = (app.get_wizard_edge(), app.get_wizard_copy_folder());

        app.set_wizard_busy(true);
        app.set_wizard_progress(-1.0);
        let first = if step == 1 {
            text!("正在准备…", "Preparing…")
        } else {
            text!("正在复制文件…", "Copying files…")
        };
        app.set_wizard_progress_text(first.to_shared_string());

        let progress = c.ui.clone();
        c.run(
            move || match (step, edition, source) {
                (1, Some(edition), _) => {
                    // `view::os_label` turns the brackets into those of the language.
                    let label = format!("{}（Build {}）", edition.name, edition.build);
                    let report = move |at: u64, total: u64, message: &str| {
                        let (ratio, text) = if total > 0 {
                            let ratio = at as f32 / total as f32;
                            let percent = ratio * 100.0;
                            let (at, total) = (format_bytes(at), format_bytes(total));
                            let text = text!(
                                "已完成 {percent:.0}%，{at} / {total}",
                                "{percent:.0}% complete, {at} of {total}"
                            );
                            (ratio, text.to_string())
                        } else {
                            (-1.0, message.to_string())
                        };
                        let _ = progress.upgrade_in_event_loop(move |ui| {
                            let app = ui.global::<App>();
                            app.set_wizard_progress(ratio);
                            app.set_wizard_progress_text(text.into());
                        });
                    };
                    mgr.create_from_image(&name, &image, &edition.index.to_string(), Some(label), edge, report).map(Some)
                }
                (2, _, _) => mgr.import_directory(&name, &folder, copy).map(Some),
                (3, _, Some(source)) => mgr.clone_instance(&source, &name).map(Some),
                _ => Ok(None),
            },
            |ui, st, result| {
                let app = ui.global::<App>();
                app.set_wizard_busy(false);
                match result {
                    Ok(Some(cfg)) => {
                        app.set_wizard_open(false);
                        app.set_page(Page::Overview);
                        done(ui, text!("实例「{}」已创建。", "Instance “{}” was created.", cfg.name));
                        st.selected = Some(cfg.id);
                    }
                    Ok(None) => {}
                    Err(e) => failed(ui, e),
                }
            },
        );
    });
}
