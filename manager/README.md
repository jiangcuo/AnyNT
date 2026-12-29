# AnyNT Manager (Rust + Slint)

Native desktop manager in the style of the Windows 11 settings app, and companion CLI for AnyNT (`x86_64` Linux & `LoongArch64` Linux).
It reuses the existing C++ AnyNT binaries (`anynt`, `pntsetup`, `pntview`, `pntgpu`, `pntsound`) without modifying the kernel build.

## Workspace Layout

- `crates/anynt-core`: Shared management library (instance configs under `~/.local/share/anynt`, auto-detected Btrfs/XFS reflink COW & ext4 fast/full snapshots, `pntsetup` live extraction, detached `setsid` background sessions, passive `/proc` process & RSS monitor, cache cleanup).
- `crates/anyntctl`: Headless CLI sharing `anynt-core` (for terminal workflows and SSH automation).
- `crates/anynt-manager`: Native Slint GUI (`backend-winit` + `renderer-femtovg` + `renderer-software` — zero Skia/WebView dependency, builds cleanly on both `x86_64` and `LoongArch64`).
  - `ui/theme.slint`: colours for light and dark, and the icons. `ui/controls.slint`: buttons, rows, cards and dialogs that every page shares.
  - `ui/app.slint`: the `App` global, the only connection between the pages and Rust. `ui/pages/`: one file for each page.
  - `src/main.rs`: answers to the callbacks. `src/view.rs`: from the state on the disk and in `/proc` to what is shown.
  - `lang/`: the English texts of the window. The `.slint` files are written in Chinese, each text in `@tr("…")`; a test fails when one has no translation. A text in Rust, here and in `anynt-core`, has both wordings side by side in `text!`.

## Build

```bash
cd manager
cargo build --release
```

Binaries are written to `manager/target/release/anynt-manager` and `manager/target/release/anyntctl`.

## Environment Variables

- `ANYNT_HOME`: Override instance metadata/storage directory (default: `~/.local/share/anynt`).
- `ANYNT_BIN_DIR`: Directory containing `anynt`, `pntsetup`, and `pntview` (auto-discovered from `../build`, `/root/AnyNT/build`, `/usr/local/bin`, and `PATH`).
- `LC_ALL`, `LC_MESSAGES`, `LANG`: The first one that is not empty gives the language: Chinese if it starts with `zh`, else English. The manager uses it until another language is chosen under Advanced.
- `SLINT_BACKEND=winit-software`: Optional pure software rendering fallback on headless/VNC hosts without OpenGL.
