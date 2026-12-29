use std::path::Path;

use crate::text;

/// A launchable Windows application discovered inside an instance's rootfs.
#[derive(Debug, Clone)]
pub struct QuickApp {
    pub name: String,
    pub win_path: String,
    pub category: &'static str,
}

/// Discover well-known Windows utilities and installed developer tools inside `rootfs`.
pub fn discover_quick_apps(rootfs: &Path) -> Vec<QuickApp> {
    // The name in Chinese and in English, the file on the host, its path in Windows and the category.
    let candidates: &[(&str, &str, &str, &str, &'static str)] = &[
        ("文件资源管理器", "File Explorer", "Windows/explorer.exe", r"C:\Windows\explorer.exe", "系统"),
        ("记事本", "Notepad", "Windows/System32/notepad.exe", r"C:\Windows\System32\notepad.exe", "系统"),
        ("命令提示符", "Command Prompt", "Windows/System32/cmd.exe", r"C:\Windows\System32\cmd.exe", "系统"),
        ("任务管理器", "Task Manager", "Windows/System32/Taskmgr.exe", r"C:\Windows\System32\Taskmgr.exe", "系统"),
        ("注册表编辑器", "Registry Editor", "Windows/regedit.exe", r"C:\Windows\regedit.exe", "系统"),
        ("远程桌面 (mstsc)", "Remote Desktop (mstsc)", "Windows/System32/mstsc.exe", r"C:\Windows\System32\mstsc.exe", "系统"),
        ("MSYS2 UCRT64", "MSYS2 UCRT64", "msys64/ucrt64.exe", r"C:\msys64\ucrt64.exe", "开发"),
        (
            "Visual Studio 2022", "Visual Studio 2022",
            "Program Files/Microsoft Visual Studio/2022/Community/Common7/IDE/devenv.exe",
            r"C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\devenv.exe",
            "开发",
        ),
        (
            "Visual Studio 2022 (dev)", "Visual Studio 2022 (dev)",
            "dev_scenarios/vs_gui/VS2022/Common7/IDE/devenv.exe",
            r"C:\dev_scenarios\vs_gui\VS2022\Common7\IDE\devenv.exe",
            "开发",
        ),
        (
            "Microsoft Edge", "Microsoft Edge",
            "Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            "应用",
        ),
        (
            "PowerShell 7", "PowerShell 7",
            "Program Files/PowerShell/7/pwsh.exe",
            r"C:\Program Files\PowerShell\7\pwsh.exe",
            "开发",
        ),
    ];

    let mut out = Vec::new();
    for &(chinese, english, rel, win_path, category) in candidates {
        if rootfs.join(rel).is_file() {
            out.push(QuickApp {
                name: text!("{chinese}", "{english}").to_string(),
                win_path: win_path.to_string(),
                category,
            });
        }
    }
    out
}
