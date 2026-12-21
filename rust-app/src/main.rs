// release 构建设为 Windows GUI 子系统: 双击运行不弹控制台窗口。
// 调试构建保留控制台, 便于 cargo run 时看输出。
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! 加密保险箱 (CryptoVault) — Rust 版入口。
//!
//! `--cred-inject <port> <token>` 为提权注入助手模式(UAC 拉起的自身副本):
//! 完成凭据注入后即退出, 不开 GUI。

mod crypto;
mod gui;
mod rdp;
mod vault;
mod win;

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--cred-inject") {
        if args.len() < 4 {
            std::process::exit(2);
        }
        let Ok(port) = args[2].parse::<u16>() else {
            std::process::exit(2);
        };
        std::process::exit(rdp::run_cred_inject(port, &args[3]));
    }

    // 双击启动即锁定态: 直接按"密码框小窗"形态建窗(与旧版一致),
    // 解锁后由 gui.rs 切换成完整主窗口, 避免先闪一个大窗再缩小。
    let has_gate = vault::vault_dir().join(".gatekey").is_file();
    let (title, size) = if has_gate {
        ("输入主密码解锁加密保险箱", gui::LOCK_WIN)
    } else if vault::list_vault_files().is_empty() {
        ("设置主密码", gui::LOCK_SETUP_WIN)
    } else {
        ("设置主密码", gui::LOCK_SETUP_FILES_WIN)
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size(size)
            .with_min_inner_size(size)
            .with_resizable(false)
            .with_decorations(false) // 锁定小窗不带标题栏
            .with_title(title),
        ..Default::default()
    };
    eframe::run_native(
        "加密保险箱",
        options,
        Box::new(|cc| Ok(Box::new(gui::VaultApp::new(cc)))),
    )
}
