//! From what is on the disk and in `/proc` to what the window shows.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::time::{Duration, Instant, SystemTime};

use anynt_core::config::{InstanceConfig, ManagerPaths, SnapshotKind, SnapshotMeta, StorageKind};
use anynt_core::lang::{self, Language, Text};
use anynt_core::runtime::{self, RuntimeStatus};
use anynt_core::setup::ImageEdition;
use anynt_core::storage::{self, format_bytes};
use anynt_core::{apps, text, Manager};
use slint::{ComponentHandle, Image, Model, ModelRc, SharedString, Timer, TimerMode, ToSharedString, VecModel};

use crate::{choices, preview, App, InstanceDetail, InstanceItem, MainWindow, Page, ProcessItem, ProgramItem, SnapshotItem};

const LOG_TAIL_BYTES: usize = 24 * 1024;

pub struct State {
    pub mgr: Manager,
    pub instances: Vec<InstanceConfig>,
    pub selected: Option<String>,
    pub editions: Vec<ImageEdition>,
    /// Running instances whose settings changed since they started.
    pub restart_needed: HashSet<String>,
    /// The instance whose settings are in the fields now.
    shown: Option<String>,
    pub capture: Capture,
}

/// The pictures of the desktops: whether one is being taken, and when each instance had its turn.
#[derive(Default)]
pub struct Capture {
    pub busy: bool,
    pub last: HashMap<String, Instant>,
}

impl State {
    pub fn new(mgr: Manager) -> Self {
        Self {
            mgr,
            instances: Vec::new(),
            selected: None,
            editions: Vec::new(),
            restart_needed: HashSet::new(),
            shown: None,
            capture: Capture::default(),
        }
    }

    pub fn selected(&self) -> Option<&InstanceConfig> {
        let id = self.selected.as_deref()?;
        self.instances.iter().find(|c| c.id == id)
    }
}

// ---- Messages at the bottom of the window ----

thread_local! {
    static TOAST_TIMER: Timer = Timer::default();
    /// The last message, for the case that the language changes while it is on the screen.
    static TOAST: RefCell<Option<Text>> = RefCell::default();
    /// Each instance's picture and when its file was written. Images belong to the window's thread.
    static PREVIEWS: RefCell<HashMap<String, (SystemTime, Image)>> = RefCell::default();
}

fn toast(ui: &MainWindow, text: Text, kind: i32) {
    let app = ui.global::<App>();
    app.set_toast_kind(kind);
    app.set_toast_text(text.to_shared_string());
    TOAST.set(Some(text));
    TOAST_TIMER.with(|timer| {
        timer.stop();
        // Errors and work in progress stay until something replaces them.
        if kind == 0 {
            let ui = ui.as_weak();
            timer.start(TimerMode::SingleShot, Duration::from_secs(5), move || {
                if let Some(ui) = ui.upgrade() {
                    ui.global::<App>().set_toast_text(SharedString::new());
                }
            });
        }
    });
}

pub fn done(ui: &MainWindow, text: Text) {
    toast(ui, text, 0);
}

pub fn failed(ui: &MainWindow, error: impl Into<Text>) {
    toast(ui, error.into(), 1);
}

pub fn working(ui: &MainWindow, text: Text) {
    toast(ui, text, 2);
}

// ---- Lists ----

/// Changes only the rows that differ, so that a refresh does not disturb a row under the pointer.
/// Returns a new model when the number of rows is another one.
fn updated<T: Clone + PartialEq + 'static>(current: ModelRc<T>, items: Vec<T>) -> Option<ModelRc<T>> {
    if let Some(model) = current.as_any().downcast_ref::<VecModel<T>>() {
        if model.row_count() == items.len() {
            for (i, item) in items.into_iter().enumerate() {
                if model.row_data(i).as_ref() != Some(&item) {
                    model.set_row_data(i, item);
                }
            }
            return None;
        }
    }
    Some(ModelRc::new(VecModel::from(items)))
}

pub fn texts(items: impl IntoIterator<Item = String>) -> Vec<SharedString> {
    items.into_iter().map(Into::into).collect()
}

/// The line below the name of a snapshot.
fn snapshot_detail(snapshot: &SnapshotMeta) -> Text {
    let made = snapshot.created_at.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M");
    let size = format_bytes(snapshot.size_bytes);
    match snapshot.kind {
        SnapshotKind::ReflinkFull | SnapshotKind::FullCopy => {
            text!("{made}，{size}，完整", "{made}, {size}, full")
        }
        SnapshotKind::FastState => {
            text!("{made}，{size}，设置和个人文件", "{made}, {size}, settings and personal files")
        }
    }
}

fn storage_label(cfg: &InstanceConfig) -> Text {
    let system = storage::filesystem_label(&cfg.rootfs_path);
    match cfg.storage {
        StorageKind::ReflinkCow => text!("写时复制（{system}）", "Copy-on-write ({system})"),
        StorageKind::Directory => text!("普通文件夹（{system}）", "Ordinary folder ({system})"),
        StorageKind::ExternalLink => text!("使用已有的文件夹（{system}）", "Existing folder ({system})"),
    }
}

/// The label that is stored with an instance. The wizard writes it with Chinese brackets in every language.
fn os_label(cfg: &InstanceConfig) -> SharedString {
    match lang::current() {
        Language::Chinese => (&cfg.os_label).into(),
        Language::English => cfg.os_label.replace('（', " (").replace('）', ")").into(),
    }
}

fn status_text(rt: &RuntimeStatus) -> Text {
    let memory = format_bytes(rt.total_rss_bytes);
    match (rt.running, rt.viewer_attached, rt.total_rss_bytes) {
        (false, _, _) => text!("已停止", "Stopped"),
        (true, false, 0) => text!("运行中", "Running"),
        (true, false, _) => text!("运行中，占用 {memory} 内存", "Running, {memory} of memory"),
        (true, true, 0) => text!("桌面已打开", "Desktop open"),
        (true, true, _) => text!("桌面已打开，占用 {memory} 内存", "Desktop open, {memory} of memory"),
    }
}

/// The line above the list of instances.
fn summary(count: usize, running: usize, memory: u64) -> Text {
    let all = if count == 1 { "1 instance".to_string() } else { format!("{count} instances") };
    let used = format_bytes(memory);
    match running {
        0 if count == 1 => text!("共 {count} 个，都已停止", "{all}, stopped"),
        0 => text!("共 {count} 个，都已停止", "{all}, all stopped"),
        _ if memory == 0 => text!("共 {count} 个，{running} 个正在运行", "{all}, {running} running"),
        _ => text!(
            "共 {count} 个，{running} 个正在运行，占用 {used} 内存",
            "{all}, {running} running, {used} of memory"
        ),
    }
}

// ---- The whole window ----

pub fn refresh(ui: &MainWindow, st: &mut State) {
    let app = ui.global::<App>();
    if let Ok(list) = st.mgr.list_instances() {
        st.instances = list;
    }
    if st.selected().is_none() {
        st.selected = st.instances.first().map(|c| c.id.clone());
    }

    let mut selected = None;
    let mut rows = Vec::with_capacity(st.instances.len());
    let (mut running, mut memory) = (0, 0);
    for (i, cfg) in st.instances.iter().enumerate() {
        let rt = st.mgr.runtime_status(cfg);
        let preview = preview_of(&st.mgr.paths, &cfg.id);
        rows.push(InstanceItem {
            id: cfg.id.clone().into(),
            name: cfg.name.clone().into(),
            os_label: os_label(cfg),
            running: rt.running,
            window_open: rt.viewer_attached,
            status: status_text(&rt).to_shared_string(),
            has_preview: preview.is_some(),
            preview: preview.unwrap_or_default(),
        });
        if rt.running {
            running += 1;
            memory += rt.total_rss_bytes;
        } else {
            st.restart_needed.remove(&cfg.id);
        }
        if st.selected.as_ref() == Some(&cfg.id) {
            selected = Some((i, cfg.clone(), rt));
        }
    }
    app.set_summary(summary(st.instances.len(), running, memory).to_shared_string());
    let names = texts(st.instances.iter().map(|c| c.name.clone()));
    if let Some(model) = updated(app.get_instance_names(), names) {
        app.set_instance_names(model);
    }
    if let Some(model) = updated(app.get_instances(), rows) {
        app.set_instances(model);
    }

    let Some((index, cfg, rt)) = selected else {
        app.set_selected_index(-1);
        app.set_sel(InstanceDetail::default());
        app.set_has_preview(false);
        app.set_page(Page::Instances);
        st.shown = None;
        return;
    };
    app.set_selected_index(index as i32);
    app.set_sel(detail(&cfg, &rt, st.restart_needed.contains(&cfg.id)));

    let snapshots = cfg
        .snapshots
        .iter()
        .map(|s| SnapshotItem {
            id: s.id.clone().into(),
            name: s.name.clone().into(),
            note: s.note.clone().into(),
            detail: snapshot_detail(s).to_shared_string(),
        })
        .collect();
    if let Some(model) = updated(app.get_snapshots(), snapshots) {
        app.set_snapshots(model);
    }

    if st.shown.as_ref() != Some(&cfg.id) {
        st.shown = Some(cfg.id.clone());
        show_settings(ui, &cfg);
        show_programs(ui, &cfg);
        app.set_custom_program(SharedString::new());
        app.set_snapshot_name(SharedString::new());
        app.set_snapshot_note(SharedString::new());
    }
    let preview = preview_of(&st.mgr.paths, &cfg.id);
    app.set_has_preview(preview.is_some());
    app.set_preview(preview.unwrap_or_default());
    if app.get_page() == Page::Logs {
        show_log(ui, st, &cfg, &rt);
    }
}

fn detail(cfg: &InstanceConfig, rt: &RuntimeStatus, restart_needed: bool) -> InstanceDetail {
    InstanceDetail {
        id: cfg.id.clone().into(),
        name: cfg.name.clone().into(),
        os_label: os_label(cfg),
        running: rt.running,
        window_open: rt.viewer_attached,
        external: cfg.storage == StorageKind::ExternalLink,
        status: status_text(rt).to_shared_string(),
        resolution: choices::resolution_label((cfg.width, cfg.height)).into(),
        engine: anynt_core::host_engine_label().into(),
        storage: storage_label(cfg).to_shared_string(),
        rootfs_path: cfg.rootfs_path.display().to_string().into(),
        session_name: cfg.session_name.clone().into(),
        iso: cfg.iso_path.as_ref().map(|p| p.display().to_string()).unwrap_or_default().into(),
        share: cfg.primary_shared_dir().map(|p| p.display().to_string()).unwrap_or_default().into(),
        restart_needed,
    }
}

/// Puts the stored settings into the fields. Not part of `refresh`, which would undo what is being typed.
pub fn show_settings(ui: &MainWindow, cfg: &InstanceConfig) {
    let app = ui.global::<App>();
    app.set_set_name(cfg.name.clone().into());
    app.set_set_gpu(cfg.gpu_enabled);
    app.set_set_audio(cfg.audio_enabled);
    app.set_set_wow64(cfg.wow64_enabled);
    app.set_set_dynarec(cfg.box64_dynarec);
    app.set_set_log_level(cfg.log_level.min(2) as i32);

    app.set_set_width(cfg.width.to_string().into());
    app.set_set_height(cfg.height.to_string().into());
    app.set_set_resolution(choices::resolution_index((cfg.width, cfg.height)) as i32);
    let dpis = choices::dpis(cfg.dpi);
    app.set_set_scale(dpis.iter().position(|&d| d == cfg.dpi).unwrap_or(0) as i32);
    let pages = choices::code_pages(cfg.acp);
    app.set_set_code_page(pages.iter().position(|&p| p == cfg.acp).unwrap_or(0) as i32);
    show_choices(ui, cfg);
}

/// Fills the lists of the drop-down boxes.
fn show_choices(ui: &MainWindow, cfg: &InstanceConfig) {
    let app = ui.global::<App>();
    if let Some(model) = updated(app.get_resolutions(), texts(choices::resolution_labels())) {
        app.set_resolutions(model);
    }
    let scales = choices::dpis(cfg.dpi).into_iter().map(choices::dpi_label);
    if let Some(model) = updated(app.get_scales(), texts(scales)) {
        app.set_scales(model);
    }
    let pages = choices::code_pages(cfg.acp).into_iter().map(|p| choices::code_page_label(p).to_string());
    if let Some(model) = updated(app.get_code_pages(), texts(pages)) {
        app.set_code_pages(model);
    }
}

/// Shows every text that comes from here again, after a change of the language. What the user is typing stays.
pub fn translate(ui: &MainWindow, st: &mut State) {
    let app = ui.global::<App>();
    TOAST.with_borrow(|text| {
        if let Some(text) = text.as_ref().filter(|_| !app.get_toast_text().is_empty()) {
            app.set_toast_text(text.to_shared_string());
        }
    });
    if let Some(cfg) = st.selected() {
        // A box takes the new text of its chosen line only from a new list, not from a changed line.
        app.set_resolutions(ModelRc::default());
        app.set_scales(ModelRc::default());
        app.set_code_pages(ModelRc::default());
        show_choices(ui, cfg);
        show_programs(ui, cfg);
    }
    refresh(ui, st);
}

pub fn show_programs(ui: &MainWindow, cfg: &InstanceConfig) {
    let app = ui.global::<App>();
    let programs = apps::discover_quick_apps(&cfg.rootfs_path)
        .into_iter()
        .map(|p| ProgramItem {
            name: p.name.into(),
            exe: p.win_path.rsplit('\\').next().unwrap_or_default().to_lowercase().into(),
            path: p.win_path.into(),
        })
        .collect();
    if let Some(model) = updated(app.get_programs(), programs) {
        app.set_programs(model);
    }
}

fn show_log(ui: &MainWindow, st: &State, cfg: &InstanceConfig, rt: &RuntimeStatus) {
    let app = ui.global::<App>();
    let processes = rt
        .processes
        .iter()
        .map(|p| ProcessItem {
            pid: p.pid as i32,
            program: p.program.clone().into(),
            memory: format_bytes(p.rss_bytes).into(),
            is_host: p.is_session_host,
        })
        .collect();
    if let Some(model) = updated(app.get_processes(), processes) {
        app.set_processes(model);
    }
    let text: SharedString = runtime::read_log_tail(&st.mgr.paths, &cfg.id, LOG_TAIL_BYTES).into();
    if app.get_log_text() != text {
        app.set_log_text(text);
    }
}

/// The last picture of an instance's desktop. Files that did not change are not read again.
fn preview_of(paths: &ManagerPaths, id: &str) -> Option<Image> {
    let path = paths.preview_bmp(id);
    let written = fs::metadata(&path).and_then(|m| m.modified()).ok();
    PREVIEWS.with_borrow_mut(|known| {
        let Some(written) = written else {
            known.remove(id);
            return None;
        };
        if known.get(id).map(|p| p.0) != Some(written) {
            // A picture that is only half written fails to load. The old one stays, and the next refresh tries again.
            if let Some(image) = preview::load(&path) {
                known.insert(id.to_string(), (written, image));
            }
        }
        known.get(id).map(|p| p.1.clone())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_summary_counts_only_what_runs() {
        let chinese = |count, running, memory| summary(count, running, memory).in_language(Language::Chinese).to_string();
        assert_eq!(chinese(2, 0, 0), "共 2 个，都已停止");
        assert_eq!(chinese(3, 1, 0), "共 3 个，1 个正在运行");
        assert_eq!(chinese(3, 2, 1 << 30), "共 3 个，2 个正在运行，占用 1.0 GB 内存");

        let english = |count, running, memory| summary(count, running, memory).in_language(Language::English).to_string();
        assert_eq!(english(1, 0, 0), "1 instance, stopped");
        assert_eq!(english(2, 0, 0), "2 instances, all stopped");
        assert_eq!(english(1, 1, 0), "1 instance, 1 running");
        assert_eq!(english(3, 2, 1 << 30), "3 instances, 2 running, 1.0 GB of memory");
    }
}
