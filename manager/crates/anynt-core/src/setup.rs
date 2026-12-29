use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};

use crate::{text, CoreError, Result};

/// One Windows edition entry reported by `pntsetup list IMAGE`.
#[derive(Debug, Clone)]
pub struct ImageEdition {
    pub index: u32,
    pub id: String,
    pub name: String,
    pub language: String,
    pub architecture: u32,
    pub build: u32,
    pub kind: String,
}

impl ImageEdition {
    pub fn arch_label(&self) -> &'static str {
        match self.architecture {
            9 => "x64 (AMD64)",
            12 => "ARM64",
            0 => "x86",
            _ => "Unknown",
        }
    }

    pub fn display_label(&self) -> String {
        format!(
            "[{}] {} ({}, {}, Build {})",
            self.index,
            self.name,
            self.language,
            self.arch_label(),
            self.build
        )
    }
}

/// List Windows editions inside an `.iso`, `.esd`, or `.wim` image via `pntsetup`.
pub fn list_editions(pntsetup: &Path, image_path: &Path) -> Result<Vec<ImageEdition>> {
    let out = Command::new(pntsetup)
        .arg("list")
        .arg(image_path)
        .output()
        .map_err(|e| {
            CoreError::Other(text!(
                "启动 pntsetup 失败 ({}): {e}",
                "Could not start pntsetup ({}): {e}",
                pntsetup.display()
            ))
        })?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut editions = Vec::new();
    for line in stdout.lines() {
        let line = line.trim();
        if let Some(err) = line.strip_prefix("error ") {
            return Err(CoreError::Other(text!("镜像解析失败: {err}", "Could not read the image: {err}")));
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() >= 7 {
            if let Ok(index) = cols[0].parse::<u32>() {
                editions.push(ImageEdition {
                    index,
                    id: cols[1].to_string(),
                    name: cols[2].to_string(),
                    language: cols[3].to_string(),
                    architecture: cols[4].parse().unwrap_or(0),
                    build: cols[5].parse().unwrap_or(0),
                    kind: cols[6].to_string(),
                });
            }
        }
    }

    if !out.status.success() && editions.is_empty() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let reason = if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() };
        return Err(CoreError::Other(text!(
            "pntsetup list 失败 (code {:?}): {reason}",
            "pntsetup list failed (code {:?}): {reason}",
            out.status.code()
        )));
    }
    Ok(editions)
}

/// Extract a Windows rootfs from an `.iso`, `.esd`, or `.wim` image using `pntsetup install`,
/// streaming `(done_bytes, total_bytes, status_message)` progress to `on_progress`.
pub fn extract_rootfs<F>(
    pntsetup: &Path,
    image_path: &Path,
    edition_selector: &str,
    out_dir: &Path,
    include_edge: bool,
    mut on_progress: F,
) -> Result<()>
where
    F: FnMut(u64, u64, &str),
{
    std::fs::create_dir_all(out_dir)?;
    let mut cmd = Command::new(pntsetup);
    cmd.arg("install")
        .arg(image_path)
        .arg(edition_selector)
        .arg(out_dir);
    if include_edge {
        cmd.arg("--edge");
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    on_progress(
        0,
        0,
        &text!("正在解析镜像并计算文件列表...", "Reading the image and listing its files...").to_string(),
    );
    let mut child = cmd
        .spawn()
        .map_err(|e| CoreError::Other(text!("启动 pntsetup 失败: {e}", "Could not start pntsetup: {e}")))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| CoreError::Other(text!("无法读取 pntsetup 输出", "Could not read the output of pntsetup")))?;
    let reader = BufReader::new(stdout);

    let mut total: u64 = 0;
    let mut done: u64 = 0;
    let mut last_err: Option<String> = None;
    let extracting = text!("正在提取 Windows 系统文件...", "Extracting the Windows system files...").to_string();

    for line in reader.lines().map_while(|l| l.ok()) {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("total ") {
            total = rest.parse().unwrap_or(0);
            on_progress(done, total, &extracting);
        } else if let Some(rest) = t.strip_prefix("done ") {
            done = rest.parse().unwrap_or(done);
            on_progress(done, total, &extracting);
        } else if let Some(err) = t.strip_prefix("error ") {
            last_err = Some(err.to_string());
        } else if t == "ok" {
            on_progress(total, total, &text!("提取完成", "Extraction finished").to_string());
        }
    }

    let status = child.wait()?;
    if let Some(err) = last_err {
        return Err(CoreError::Other(text!("镜像提取失败: {err}", "Could not extract the image: {err}")));
    }
    if !status.success() {
        return Err(CoreError::Other(text!(
            "pntsetup 异常退出 (code {:?})",
            "pntsetup ended unexpectedly (code {:?})",
            status.code()
        )));
    }
    Ok(())
}

/// Import a `rootfs.tar` / `.tar.gz` / `.tar.zst` archive into `out_dir`.
pub fn extract_tar_rootfs(archive_path: &Path, out_dir: &Path) -> Result<()> {
    std::fs::create_dir_all(out_dir)?;
    let out = Command::new("tar")
        .arg("-xf")
        .arg(archive_path)
        .arg("-C")
        .arg(out_dir)
        .output()
        .map_err(|e| CoreError::Other(text!("启动 tar 失败: {e}", "Could not start tar: {e}")))?;
    if !out.status.success() {
        return Err(CoreError::Other(text!(
            "解压归档失败: {}",
            "Could not unpack the archive: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}
