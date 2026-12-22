// release 构建设为 Windows GUI 子系统: 双击运行不弹控制台窗口。
// 调试构建保留控制台, 便于 cargo run 时看输出。
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! 加密保险箱 (CryptoVault) — Rust 版入口。
//!
//! `--cred-inject <port> <token>` 为提权注入助手模式(UAC 拉起的自身副本):
//! 完成凭据注入后即退出, 不开 GUI。

mod crypto;
mod enhanced;
mod gui;
mod hardware;
mod rdp;
mod session_lock;
mod vault;
mod win;

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 2 && args[1] == "--native-licenses" {
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        for text in [
            "KeePassXC 2.7.9 components: GPL-2.0 or GPL-3.0\nQt Core 5.15.19: Copyright The Qt Company Ltd. and contributors, GPL-3.0 option\n",
            include_str!("../native/keepassxc-2.7.9/COPYING"),
            include_str!("../native/keepassxc-2.7.9/LICENSE.GPL-3"),
            include_str!("../native/licenses/QT-NOTICES.txt"),
            include_str!("../native/licenses/BOTAN-LICENSE.txt"),
            include_str!("../SODIUM-LICENSES.txt"),
        ] {
            if writeln!(out, "{text}").is_err() { break; }
        }
        return Ok(());
    }
    // 允许从单文件发布包核对实际链接版本和许可，无需启动界面或访问保险箱。
    if args.len() == 2 && args[1] == "--sodium-info" {
        use std::io::Write;
        if libsodium_rs::ensure_init().is_err()
            || !crypto::passwords_match("self-test", "self-test")
            || crypto::passwords_match("self-test", "self-tesT")
            || !enhanced::check_composite_backend()
            || enhanced::check_stream_backend().is_err()
            || crypto::check_standard_backend().is_err()
        {
            std::process::exit(1);
        }
        let _ = writeln!(
            std::io::stdout().lock(),
            "ENC3 backend: libsodium {0} (SecretBox, read compatibility)\nENC5 v1: libsodium SecretStream XChaCha20-Poly1305 (self-test: OK)\nENC4 backend: libsodium {0} (XChaCha20-Poly1305, v2/v3/v4 Argon2id)\nENC4 v4: libsodium SecretStream XChaCha20-Poly1305 (self-test: OK)\nENC4 v3/v4: KeePassXC 2.7.9 CompositeKey (C++, Qt 5.15.19, Botan 3.14.1)\nCompositeKey self-test: OK\nENC4 v1 KDF: RustCrypto Argon2id (compatibility)\nCredential comparison: sodium_memcmp (self-test: OK)\nNative notices: --native-licenses\n\n{1}",
            libsodium_rs::version::version_string(),
            include_str!("../SODIUM-LICENSES.txt")
        );
        return Ok(());
    }
    if args.iter().any(|a| a == "--cred-inject") {
        if args.len() < 4 {
            std::process::exit(2);
        }
        let Ok(port) = args[2].parse::<u16>() else {
            std::process::exit(2);
        };
        std::process::exit(rdp::run_cred_inject(port, &args[3]));
    }

    // 首次设置密码时，确认输入先于第一次密钥派生使用 sodium_memcmp。
    if libsodium_rs::ensure_init().is_err() {
        rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Error)
            .set_title("CryptoVault")
            .set_description("无法初始化加密库，保险箱未打开。")
            .show();
        std::process::exit(1);
    }
    // 启动时只显示锁定小窗；与应用共享同一次目录检查结果。
    let mode = gui::GateMode::detect();
    let (title, size) = mode.window();
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size(size)
        .with_min_inner_size(size)
        .with_resizable(false)
        .with_decorations(false)
        .with_title(title);
    // gen_icon.py 生成的 ICO 按从小到大排列 PNG 图像，复用最后一张作窗口图标。
    let ico = include_bytes!("../../icon.ico");
    if let Some(start) = ico.windows(8).rposition(|s| s == b"\x89PNG\r\n\x1a\n") {
        if let Ok(icon) = eframe::icon_data::from_png_bytes(&ico[start..]) {
            viewport = viewport.with_icon(icon);
        }
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "加密保险箱",
        options,
        Box::new(move |cc| Ok(Box::new(gui::VaultApp::new(&cc.egui_ctx, mode)))),
    )
}
