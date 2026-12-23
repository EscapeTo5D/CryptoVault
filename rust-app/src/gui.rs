//! egui 图形界面: 主窗口、开锁门、各功能对话框、自动上锁与拖拽加密。

mod dialogs;
mod files;
mod floating;
mod gate;
mod guard_form;
mod original;
mod security;
mod theme;
mod workspace;

use crate::vault::{self, attempts, RdpProfile};
use crate::{
    crypto,
    enhanced::{self, Kind, Profile},
    rdp,
    session_lock::SessionLock,
    win,
};
use gate::Gate;
pub use gate::GateMode;
use original::Original;
use rfd::{FileDialog, MessageButtons, MessageDialog, MessageDialogResult};
use security::SecurityForm;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};
use workspace::FileList;
use zeroize::{Zeroize, Zeroizing};

const CLIP_AUTO_CLEAR: Duration = Duration::from_secs(60);

fn dbg_log(msg: &str) {
    if !win::dbg_enabled() {
        return;
    }
    let p = std::env::temp_dir().join("cvault_rust_debug.log");
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&p)
    {
        use std::io::Write;
        let _ = writeln!(f, "{}", msg);
    }
}

fn yes_no(title: &str, text: &str) -> bool {
    matches!(
        MessageDialog::new()
            .set_title(title)
            .set_description(text)
            .set_buttons(MessageButtons::YesNo)
            .show(),
        MessageDialogResult::Yes
    )
}

fn info_box(title: &str, text: &str) {
    MessageDialog::new()
        .set_title(title)
        .set_description(text)
        .set_buttons(MessageButtons::Ok)
        .show();
}

fn error_box(title: &str, text: &str) {
    MessageDialog::new()
        .set_title(title)
        .set_description(text)
        .set_level(rfd::MessageLevel::Error)
        .show();
}

const REMOTE_WARNING: &str = "立即关闭本机所有远程桌面窗口，包括手动打开的连接。服务端会话保留。";

fn confirm_password_length(pw: &str) -> bool {
    pw.chars().count() >= 8
        || yes_no(
            "弱密码警告",
            "密码少于 8 位，建议使用更长的密码。\n确定继续使用吗？",
        )
}

type ActiveKey = Arc<enhanced::Key>;
type Credentials = (Zeroizing<String>, Option<ActiveKey>);

enum Msg {
    Status(String),
    Info(String),
    Error(String),
    FilesChanged,
    Preview(Preview),
    ConfirmDeleteOriginal(Vec<Original>),
    WrongPw(OpenRequest),
    SessionPw(Zeroizing<String>),
    DecryptedRestore(Box<crypto::OpenedFile>, PathBuf),
    GateResult(Result<Credentials, String>),
    Upgraded(Zeroizing<String>, ActiveKey, vault::upgrade::Report),
    OtherKey(OpenRequest, Profile),
    RestoreStream(ActiveKey, PathBuf, String),
}

struct Preview {
    protected: bool,
    title: String,
    content: Zeroizing<String>,
}

enum OpenRequest {
    View(PathBuf),
    DecryptB64(Vec<u8>),
    Restore(PathBuf),
}

#[derive(Clone, Copy, PartialEq)]
enum TextInKind {
    EncryptText,
    EncryptB64,
    DecryptB64,
}

enum Modal {
    Guard(guard_form::GuardForm),
    Security(SecurityForm),
    AskPw {
        purpose: Option<OpenRequest>,
        profile: Option<Profile>,
        keyfile: Option<PathBuf>,
        pw: Zeroizing<String>,
        err: String,
        focus: bool,
    },
    TextIn {
        kind: TextInKind,
        name: String,
        buf: Zeroizing<String>,
        err: String,
        focus: bool,
    },
    Rdp {
        ip: String,
        user: String,
        pw: Zeroizing<String>,
        remember: bool,
        profiles: Vec<RdpProfile>,
        sel: Option<usize>,
        profiles_ok: bool,
        profiles_changed: bool,
        err: String,
        focus: bool,
    },

    ChangePw {
        new: Zeroizing<String>,
        new2: Zeroizing<String>,
        err: String,
        focus: bool,
    },
    Rename {
        target: PathBuf,
        name: String,
        err: String,
        focus: bool,
    },
}

const MAIN_WIN: [f32; 2] = [940., 612.];
const MAIN_MIN: [f32; 2] = [760., 480.];

/// 会承载敏感内容的 TextEdit id。egui 0.31 的 TextEdit 自带撤销历史,
/// 每次输入都往 Context 内存里存整段文本快照(每控件最多 100 条),
/// password(true) 不豁免——自己清 Zeroizing 字段清不到这些快照,
/// 密码离开输入框(提交/清空/上锁)时必须连控件状态一起擦除。
const SECRET_EDIT_IDS: &[&str] = &[
    "guard_pw",
    "unlock_pw",
    "setup_pw",
    "setup_pw2",
    "askpw_pw",
    "file_search",
    "rdp_pw",
    "rdp_ip",
    "rdp_user",
    "rename_name",
    "cpw_new",
    "cpw_new2",
    "textin_buf",
    "textin_filename",
    "enhanced_pw",
    "enhanced_confirm",
];

/// 清空敏感输入框的 egui 控件状态(含撤销历史)。
fn wipe_secret_edit_states(ctx: &egui::Context) {
    ctx.data_mut(|d| {
        for id in SECRET_EDIT_IDS {
            d.remove::<egui::widgets::text_edit::TextEditState>(egui::Id::new(*id));
        }
    });
}

pub struct VaultApp {
    gate: Option<Gate>,
    guard: attempts::View,
    session_pw: Option<Zeroizing<String>>,
    key: Option<ActiveKey>,
    session_lock: SessionLock,
    floating: floating::Floating,
    detect_after_job: bool,
    files: FileList,
    preview: Option<Preview>,
    status: String,
    modal: Option<Modal>,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    ctx: egui::Context,
    rdp_busy: Arc<AtomicBool>,
    pw_busy: Arc<AtomicBool>,
    file_busy: Arc<AtomicBool>,
    was_focused: bool,
    last_mode: Option<GateMode>,
    startup_centered: bool,
    last_activity: Instant,
    lock_seconds: u64,
    clip_secret: Option<Zeroizing<String>>,
    clip_clear_at: Option<Instant>,
    rdp_last: Option<(String, String)>,
    lock_note: Option<(String, Instant)>,
    e2e_rects: std::collections::HashMap<&'static str, egui::Rect>,
    frame_no: u64,
}

impl VaultApp {
    pub fn new(ctx: &egui::Context, mode: GateMode) -> Self {
        theme::install(ctx);
        let (tx, rx) = std::sync::mpsc::channel();
        Self {
            gate: Some(Gate::new(mode)),
            guard: attempts::View::Off,
            session_pw: None,
            key: None,
            session_lock: SessionLock::new(ctx.clone()),
            floating: floating::Floating::new(),
            detect_after_job: false,
            files: FileList::default(),
            preview: None,
            status: String::new(),
            modal: None,
            tx,
            rx,
            ctx: ctx.clone(),
            rdp_busy: Arc::default(),
            pw_busy: Arc::default(),
            file_busy: Arc::default(),
            was_focused: true,
            last_mode: Some(mode),
            startup_centered: false,
            last_activity: Instant::now(),
            lock_seconds: vault::env_int("CRYPTOVAULT_LOCK_SECONDS", 600).max(1) as u64,
            clip_secret: None,
            clip_clear_at: None,
            rdp_last: None,
            lock_note: None,
            e2e_rects: Default::default(),
            frame_no: 0,
        }
    }

    fn set_status(&mut self, s: impl Into<String>) {
        self.status = s.into();
    }

    fn refresh_files(&mut self) {
        self.files.refresh(self.key.as_deref());
    }

    fn copy_preview(&mut self) {
        let Some(preview) = &self.preview else { return };
        // CF_UNICODETEXT 在首个空字符结束，截断后无法与清理时的原文比对。
        if preview.content.contains('\0') {
            self.set_status("内容包含空字符，未复制。请使用「还原文件」");
            return;
        }
        if win::clipboard_set_secret(&preview.content) {
            self.clip_secret = Some(preview.content.clone());
            self.clip_clear_at = Some(
                Instant::now()
                    + if preview.protected {
                        Duration::from_secs(15)
                    } else {
                        CLIP_AUTO_CLEAR
                    },
            );
            self.set_status("已复制到剪贴板");
        } else {
            self.set_status("剪贴板被占用，请稍后点击「复制」重试");
        }
    }

    fn clip_clear_if_secret(&mut self) {
        if let Some(secret) = self.clip_secret.take() {
            if win::clipboard_get_text().map(Zeroizing::new).as_ref() == Some(&secret) {
                win::clipboard_clear();
            }
        }
        self.clip_clear_at = None;
    }

    fn lock_now(&mut self) {
        // 每次上锁更换消息通道，旧会话的迟到结果即使在下次解锁后也不会显示。
        (self.tx, self.rx) = std::sync::mpsc::channel();
        let mode = self
            .key
            .take()
            .map_or(GateMode::Unlock, |k| GateMode::Enhanced(k.profile));
        // 后台可能已提交新凭据，而回执仍在被丢弃的旧通道里。
        self.detect_after_job = true;
        self.session_pw = None;
        self.preview = None;
        self.files = FileList::default();
        self.modal = None;
        self.status.clear();
        self.rdp_last = None;
        self.lock_note = None;
        self.clip_clear_if_secret();
        wipe_secret_edit_states(&self.ctx);
        self.ctx.memory_mut(|m| m.close_popup());
        self.gate = Some(Gate::new(mode));
        self.ctx.request_repaint();
    }

    fn spawn_op<F>(&self, f: F)
    where
        F: FnOnce(Sender<Msg>, egui::Context) + Send + 'static,
    {
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        std::thread::spawn(move || {
            f(tx, ctx.clone());
            ctx.request_repaint();
        });
    }

    fn file_job<F>(&self, f: F)
    where
        F: FnOnce(Sender<Msg>, egui::Context) + Send + 'static,
    {
        let busy = self.file_busy.clone();
        busy.store(true, Ordering::SeqCst);
        self.spawn_op(move |tx, ctx| {
            f(tx, ctx);
            busy.store(false, Ordering::SeqCst);
        });
    }

    fn processing(&self) -> bool {
        self.file_busy.load(Ordering::SeqCst) || self.pw_busy.load(Ordering::SeqCst)
    }

    fn probe(&self, ctx: &egui::Context) {
        if self.frame_no == 1 || self.frame_no == 30 {
            dbg_log(&format!(
                "frame {} ppp={} screen={:?}",
                self.frame_no,
                ctx.pixels_per_point(),
                ctx.screen_rect()
            ));
        }
        match win::peek_e2e_probe() {
            Some(win::E2eProbe::Layer(x, y)) => {
                let mask = egui::LayerId::new(egui::Order::Foreground, egui::Id::new("modal_mask"));
                let hit = ctx.layer_id_at(egui::pos2(x, y)) == Some(mask);
                dbg_log(&format!("e2e probe ({}, {}) hit_mask={}", x, y, hit));
            }
            Some(win::E2eProbe::Exists(name)) => {
                let ok = vault::enc_path(&name).exists();
                dbg_log(&format!("e2e exists {}={}", name, ok));
            }
            Some(win::E2eProbe::Rect(name)) => match self.e2e_rects.get(name.as_str()) {
                Some(r) => dbg_log(&format!(
                    "e2e rect {}={:.0},{:.0},{:.0},{:.0}",
                    name,
                    r.min.x,
                    r.min.y,
                    r.width(),
                    r.height()
                )),
                None => dbg_log(&format!("e2e rect {}=none", name)),
            },
            Some(win::E2eProbe::Modal(name)) => {
                // surface 内弹窗不是 OS 窗口, EnumWindows 找不到,
                // 状态只能由程序自己报告
                let on = match name.as_str() {
                    "cpw" => matches!(self.modal, Some(Modal::ChangePw { .. })),
                    _ => false,
                };
                dbg_log(&format!("e2e modal {}={}", name, on));
            }
            None => {}
        }
    }

    fn update_window(&mut self, ctx: &egui::Context) {
        use egui::ViewportCommand as Cmd;
        let locked = self.gate.is_some();
        let (title, size) = self
            .gate
            .as_ref()
            .map_or(("加密保险箱", MAIN_WIN), |g| g.mode.window());
        let mode = self.gate.as_ref().map(|g| g.mode);
        let switched = self.last_mode != mode;
        if switched {
            let from_locked = self.last_mode.is_some();
            self.last_mode = mode;
            ctx.send_viewport_cmd(Cmd::Title(title.into()));
            ctx.send_viewport_cmd(Cmd::Maximized(false));
            // Windows 移除边框后会把标题栏也划入客户区，先切换边框再指定客户区尺寸。
            ctx.send_viewport_cmd(Cmd::Decorations(!locked));
            if !locked || from_locked {
                ctx.send_viewport_cmd(Cmd::Resizable(true));
            }
            ctx.send_viewport_cmd(Cmd::MinInnerSize(
                if locked { size } else { MAIN_MIN }.into(),
            ));
            ctx.send_viewport_cmd(Cmd::InnerSize(size.into()));
            if locked {
                ctx.send_viewport_cmd(Cmd::Resizable(false));
            }
        }
        if switched || (!self.startup_centered && self.frame_no > 1) {
            let hwnd = win::windows_of_pid(std::process::id())
                .into_iter()
                .find(|&h| !self.floating.is_window(h) && !win::title_of(h).is_empty());
            if let Some((l, t, r, b)) = hwnd.and_then(win::monitor_of_window) {
                let ppp = ctx.pixels_per_point();
                let monitor = egui::Rect::from_min_max(
                    egui::pos2(l as f32, t as f32) / ppp,
                    egui::pos2(r as f32, b as f32) / ppp,
                );
                let center = ctx
                    .input(|i| i.viewport().outer_rect.map(|r| r.center()))
                    .filter(|_| self.startup_centered)
                    .unwrap_or_else(|| monitor.center());
                let size = egui::Vec2::from(size);
                let pos = (center - size / 2.)
                    .min(monitor.max - size - egui::vec2(12., 48.))
                    .max(monitor.min);
                ctx.send_viewport_cmd(Cmd::OuterPosition(pos));
                self.startup_centered = true;
            }
        }
    }
}

fn ctrl_pressed(ctx: &egui::Context, key: egui::Key) -> bool {
    ctx.input_mut(|i| {
        let pressed = i.events.iter().any(|event| {
            matches!(event,
                egui::Event::Key { key: k, pressed: true, modifiers, .. }
                    if *k == key && modifiers.matches_exact(egui::Modifiers::CTRL)
            )
        });
        pressed && i.consume_key(egui::Modifiers::CTRL, key)
    })
}

impl eframe::App for VaultApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.processing() && ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.set_status("操作尚未完成，请稍后再关闭窗口");
        }
        if win::dbg_enabled() {
            self.probe(ctx);
        }
        self.frame_no = self.frame_no.wrapping_add(1);
        let mut lock_requested = self.session_lock.take_locked();
        for event in self.floating.sync(ctx) {
            match event {
                floating::Event::Show => {
                    if let Some(gate) = &mut self.gate {
                        gate.focus_unlock();
                    }
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                floating::Event::Lock => lock_requested = true,
                floating::Event::Closed(n) => self.report_closed(n),
                _ => {}
            }
        }
        if lock_requested {
            // 使正在计算的开锁结果失效，不能在系统恢复时自动放行。
            if let Some(gate) = &self.gate {
                let mode = gate.mode;
                self.lock_now();
                self.gate = Some(Gate::new(mode));
            } else {
                self.lock_now();
            }
        }
        if self.detect_after_job && !self.pw_busy.load(Ordering::SeqCst) {
            self.gate = Some(Gate::new(GateMode::detect()));
            self.detect_after_job = false;
        }
        if self.gate.is_none()
            && (self.last_activity.elapsed().as_secs() >= self.lock_seconds
                || ctrl_pressed(ctx, egui::Key::L))
        {
            self.lock_now();
        }
        self.drain_messages();
        let focused = ctx.input(|i| i.viewport().focused).unwrap_or(true);
        if self.gate.is_none() && focused && !self.was_focused {
            self.refresh_files();
        }
        self.was_focused = focused;
        let active = ctx.input(|i| {
            i.events.iter().any(|e| {
                matches!(
                    e,
                    egui::Event::Key { .. }
                        | egui::Event::PointerButton { .. }
                        | egui::Event::MouseWheel { .. }
                        | egui::Event::Text(_)
                )
            })
        });
        if active || ctx.input(|i| !i.raw.dropped_files.is_empty()) {
            self.last_activity = Instant::now();
        }

        if self
            .lock_note
            .as_ref()
            .is_some_and(|(_, at)| at.elapsed().as_secs() >= 4)
        {
            self.lock_note = None;
        }
        if self.clip_clear_at.is_some_and(|at| Instant::now() >= at) {
            self.clip_clear_if_secret();
            if self.status == "已复制到剪贴板" {
                self.set_status("剪贴板计时结束");
            }
        }
        ctx.request_repaint_after(Duration::from_millis(500));
        self.update_window(ctx);
        if self.gate.is_some() {
            self.show_lock_window(ctx);
        } else {
            self.handle_drops();
            self.workspace(ctx);
            self.show_modal(ctx);
        }
    }

    /// 关窗/退出收尾(对应 Python 版 on_close): 清剪贴板里的明文、清显示区
    /// 与会话密码。60 秒定时与自动上锁之外, 这是最后一道清理。
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        dbg_log("on_exit: 清理剪贴板/显示区/会话密码");
        self.clip_clear_if_secret();
        wipe_secret_edit_states(&self.ctx);
        self.preview = None;
        self.session_pw = None;
        self.key = None;
    }
}

impl VaultApp {
    fn drain_messages(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                Msg::GateResult(result) => match result {
                    Ok((pw, key)) => {
                        self.gate = None;
                        self.key = key;
                        self.session_pw = Some(pw);
                        let dir = vault::vault_dir();
                        self.guard = attempts::inspect(&dir);
                        self.last_activity = Instant::now();
                        self.refresh_files();
                        let status = if self.guard == attempts::View::Suspended {
                            "解锁保护已暂停，请检查设置"
                        } else if self.key.is_some() {
                            "增强模式已解锁"
                        } else {
                            "保险箱已解锁"
                        };
                        self.set_status(
                            attempts::take_report_after_unlock(&dir)
                                .unwrap_or_else(|| status.into()),
                        );
                        self.ctx.request_repaint();
                    }
                    Err(reason) => {
                        if let Some(gate) = &mut self.gate {
                            gate.reject(reason);
                        }
                    }
                },
                Msg::Upgraded(pw, key, report) => {
                    self.guard = attempts::inspect(&vault::vault_dir());
                    self.session_pw = Some(pw);
                    self.key = Some(key);
                    self.preview = None;
                    self.clip_clear_if_secret();
                    self.refresh_files();
                    let mut msg=format!("增强安全模式已启用。已转换 {} 个文件。\n\n原密文备份位于 {}\n备份仍使用原保护方式。请保留原密码和原密钥，并将备份妥善离线保管。",report.changed,report.backup.display());
                    if self.guard == attempts::View::Suspended {
                        msg.push_str("\n\n凭据已更新，解锁保护已暂停。请重新设置。");
                    }
                    if !report.skipped.is_empty() {
                        msg.push_str(&format!(
                            "\n\n以下文件未迁移，仍需原凭据打开\n{}",
                            report.skipped.join("\n")
                        ));
                    }
                    if let Some(warning) = report.warning {
                        msg.push_str(&format!("\n\n{warning}"));
                    }
                    self.set_status(format!(
                        "增强模式已启用，{} 个文件未迁移",
                        report.skipped.len()
                    ));
                    info_box("升级完成", &msg);
                }
                Msg::OtherKey(request, profile) => {
                    self.modal = Some(Modal::AskPw {
                        purpose: Some(request),
                        profile: Some(profile),
                        keyfile: None,
                        pw: Default::default(),
                        err: String::new(),
                        focus: true,
                    });
                    self.set_status("此密文需要对应的增强模式凭据");
                }
                Msg::RestoreStream(key, path, name) => self.restore_stream(key, path, name),
                Msg::Status(s) => self.set_status(s),
                Msg::Info(s) => info_box("完成", &s),
                Msg::Error(s) => {
                    self.set_status("操作失败");
                    error_box("出错了", &s);
                }
                Msg::FilesChanged => self.refresh_files(),
                Msg::Preview(preview) => {
                    let protected = preview.protected;
                    self.preview = Some(preview);
                    if protected {
                        self.set_status("预览已就绪，点击「复制」写入剪贴板");
                    } else {
                        self.copy_preview();
                    }
                }
                Msg::ConfirmDeleteOriginal(srcs) => {
                    let single = srcs.len() == 1;
                    let msg = if single {
                        format!(
                            "加密完成，密文已存入「加密文件」目录。\n\n是否删除明文原件「{}」？\n（会尝试覆写后删除；SSD、快照或备份中仍可能留有副本）",
                            srcs[0].path().file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
                        )
                    } else {
                        format!(
                            "已加密 {} 个文件。\n\n是否删除这些明文原件？（会尝试覆写后删除）",
                            srcs.len()
                        )
                    };
                    if yes_no(
                        if single {
                            "删除明文原件？"
                        } else {
                            "加密完成"
                        },
                        &msg,
                    ) {
                        self.file_job(move |tx, _| {
                            let mut deleted = 0;
                            for src in &srcs {
                                if src.overwrite_delete().is_ok() {
                                    deleted += 1;
                                }
                            }
                            if deleted == srcs.len() {
                                let _ = tx.send(Msg::Status(format!("已删除 {deleted} 个原件")));
                            } else {
                                let _ = tx.send(Msg::Error(format!(
                                    "已删除原件 {deleted}/{}。文件已变化或无法安全删除，请检查原件和密文。若写入中断，原件可能已被部分覆写。",
                                    srcs.len()
                                )));
                            }
                        });
                    } else {
                        self.set_status("明文原件未删除，建议确认后手动删除");
                    }
                }

                Msg::WrongPw(purpose) => {
                    self.modal = Some(Modal::AskPw {
                        purpose: Some(purpose),
                        profile: None,
                        keyfile: None,
                        pw: Default::default(),
                        err: "主密码无法打开此密文，请检查文件或使用其他密码".into(),
                        focus: true,
                    });
                    self.set_status("无法解密");
                }
                Msg::SessionPw(pw) => {
                    self.session_pw = Some(pw);
                    self.guard = attempts::inspect(&vault::vault_dir());
                }
                Msg::DecryptedRestore(file, src) => self.save_standard(*file, src),
            }
        }
    }

    fn on_change_pw_open(&mut self) {
        if self.key.is_some() {
            self.open_security();
            return;
        }
        self.modal = Some(Modal::ChangePw {
            new: Default::default(),
            new2: Default::default(),
            err: String::new(),
            focus: true,
        });
    }

    fn run_change_pw(&mut self, old: Zeroizing<String>, new: Zeroizing<String>) {
        let files = vault::list_vault_files();
        if !yes_no(
            "确认更改密码",
            &format!(
                "将检查列表中的 {} 个密文。能用当前主密码打开的普通文件会改用新密码和 SecretStream。\n独立密码文件和未列出的文件保持原样。\n\n确定继续？",
                files.len()
            ),
        ) {
            return;
        }
        self.pw_busy.store(true, Ordering::SeqCst);
        self.set_status("正在更改密码…");
        let busy = self.pw_busy.clone();
        self.spawn_op(move |tx, ctx| {
            let result =
                vault::change::run(&vault::vault_dir(), &files, &old, &new, |index, total| {
                    let _ = tx.send(Msg::Status(format!("正在更改密码  {index} / {total}")));
                    ctx.request_repaint();
                });
            match result {
                Ok(report) => {
                    let _ = tx.send(Msg::SessionPw(new));
                    let summary = format!(
                        "主密码已更改，更新 {} 个文件，跳过 {} 个",
                        report.changed,
                        report.skipped.len()
                    );
                    let mut details = summary.clone();
                    if !report.skipped.is_empty() {
                        details.push_str("\n\n以下文件无法用原主密码打开，已保留原样\n");
                        details.push_str(&report.skipped.join("\n"));
                    }
                    if let Some(warning) = report.warning {
                        details.push_str("\n\n");
                        details.push_str(&warning);
                    }
                    let _ = tx.send(Msg::Status(summary));
                    let _ = tx.send(Msg::Info(details));
                }
                Err(reason) => {
                    let _ = tx.send(Msg::Error(reason));
                }
            }
            let _ = tx.send(Msg::FilesChanged);
            busy.store(false, Ordering::SeqCst);
        });
    }

    fn on_rdp_open(&mut self) {
        if self.rdp_busy.load(Ordering::SeqCst) {
            return;
        }
        let (profiles, profiles_ok) = match &self.session_pw {
            Some(pw) => match vault::load_profiles(pw, self.key.as_deref()) {
                Ok(loaded) => loaded,
                Err(e) => {
                    error_box("无法读取连接记录", &e);
                    return;
                }
            },
            None => (vec![], true),
        };
        self.modal = Some(Modal::Rdp {
            ip: self
                .rdp_last
                .as_ref()
                .map(|(i, _)| i.clone())
                .unwrap_or_default(),
            user: self
                .rdp_last
                .as_ref()
                .map(|(_, u)| u.clone())
                .unwrap_or_default(),
            pw: Zeroizing::new(String::new()),
            remember: true,
            profiles,
            sel: None,
            profiles_ok,
            profiles_changed: false,
            err: String::new(),
            focus: true,
        });
    }

    fn run_rdp(&mut self, ip: String, user: String, pw: String, remember: bool) {
        if let Some(s) = self.session_pw.as_ref().filter(|_| remember) {
            let (mut profiles, profiles_ok) = match vault::load_profiles(s, self.key.as_deref()) {
                Ok(loaded) => loaded,
                Err(e) => {
                    error_box("无法读取连接记录", &e);
                    return;
                }
            };
            let save = profiles_ok
                || yes_no(
                    "连接记录",
                    "已保存的连接记录用当前主密码打不开（可能在别的密码时期保存）。\n保存本次连接会覆盖并丢失那些旧记录。仍要保存吗？",
                );
            if save {
                profiles.retain(|p| !(p.ip == ip && p.username == user));
                profiles.push(RdpProfile {
                    ip: ip.clone(),
                    username: user.clone(),
                    password: pw.clone(),
                });
                if let Err(e) = vault::save_profiles(&profiles, s, self.key.as_deref()) {
                    error_box("无法保存连接记录", &e.to_string());
                }
            } else {
                self.set_status("已连接（连接记录未保存，旧记录原样保留）");
            }
        }
        self.rdp_last = Some((ip.clone(), user.clone()));
        self.rdp_busy.store(true, Ordering::SeqCst);
        self.set_status("正在启动远程桌面…");
        let pw = Zeroizing::new(pw); // 连接全程持有, 线程结束即清零
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        let busy = self.rdp_busy.clone();
        std::thread::spawn(move || {
            let (stx, srx) = std::sync::mpsc::channel::<String>();
            let ctx2 = ctx.clone();
            std::thread::spawn(move || {
                for m in srx {
                    let _ = tx.send(Msg::Status(m));
                    ctx2.request_repaint();
                }
            });
            rdp::rdp_connect(&ip, &user, &pw, stx);
            busy.store(false, Ordering::SeqCst);
            ctx.request_repaint();
        });
    }

    // ------------------------------------------------------------ 右键菜单与弹窗

    /// 一键关闭远程: 结束全部真实 System32 mstsc(路径校验, 同名假程序不碰)。
    /// 结果进状态栏; 锁定态小窗的按钮也走这里, 那里没有状态栏,
    /// 靠 lock_note 在密码框旁短暂提示。
    fn kill_remote(&mut self) {
        self.report_closed(win::kill_all_mstsc());
    }

    fn report_closed(&mut self, n: u32) {
        let msg = if n > 0 {
            format!("已关闭 {} 个远程桌面", n)
        } else {
            "未找到可关闭的远程桌面".to_string()
        };
        self.set_status(msg.clone());
        self.lock_note = Some((msg, Instant::now()));
    }
}

fn decode_text(data: &[u8]) -> String {
    if let Some(s) = encoding_utf8(data) {
        return s;
    }
    if let Some(s) = encoding_utf16(data) {
        return s;
    }
    if let Some(s) = encoding_gbk(data) {
        return s;
    }
    String::from_utf8_lossy(data).into_owned()
}

fn encoding_utf8(data: &[u8]) -> Option<String> {
    std::str::from_utf8(data).ok().map(|s| s.to_string())
}

fn encoding_utf16(data: &[u8]) -> Option<String> {
    if data.len() >= 2 && data.len().is_multiple_of(2) {
        let units: Vec<u16> = data
            .chunks(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        if let Ok(s) = String::from_utf16(&units) {
            return Some(s);
        }
    }
    None
}

fn encoding_gbk(data: &[u8]) -> Option<String> {
    // GBK 解码用系统 API(严格模式, 无效序列失败以保持与 Python 版回退链一致)
    #[link(name = "kernel32")]
    extern "system" {
        fn MultiByteToWideChar(
            cp: u32,
            flags: u32,
            src: *const u8,
            srclen: i32,
            dst: *mut u16,
            dstlen: i32,
        ) -> i32;
    }
    const CP_GBK: u32 = 936;
    const MB_ERR_INVALID_CHARS: u32 = 0x8;
    let len = i32::try_from(data.len()).ok()?;
    unsafe {
        let n = MultiByteToWideChar(
            CP_GBK,
            MB_ERR_INVALID_CHARS,
            data.as_ptr(),
            len,
            std::ptr::null_mut(),
            0,
        );
        if n <= 0 {
            return None;
        }
        let mut buf = vec![0u16; n as usize];
        let n2 = MultiByteToWideChar(
            CP_GBK,
            MB_ERR_INVALID_CHARS,
            data.as_ptr(),
            len,
            buf.as_mut_ptr(),
            n,
        );
        if n2 <= 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&buf[..n2 as usize]))
    }
}

fn explorer_path() -> String {
    format!(r"{}\explorer.exe", win::windows_dir())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 撤销历史擦除必须真的清掉 TextEditState: remove 按 (TypeId, Id) 键
    /// 删除, temp/persisted 共用同一键空间, 用 temp 插入即可验证
    /// TextEdit 实际使用的 persisted 存储。
    #[test]
    fn wipe_secret_edit_states_clears_textedit_state() {
        let ctx = egui::Context::default();
        let id = egui::Id::new("unlock_pw");
        ctx.data_mut(|d| d.insert_temp(id, egui::widgets::text_edit::TextEditState::default()));
        let before = ctx.data_mut(|d| d.get_temp::<egui::widgets::text_edit::TextEditState>(id));
        assert!(before.is_some(), "预备: 状态应已存在");
        wipe_secret_edit_states(&ctx);
        let after = ctx.data_mut(|d| d.get_temp::<egui::widgets::text_edit::TextEditState>(id));
        assert!(after.is_none(), "擦除后不应残留(撤销历史里是密码明文)");
    }

    #[test]
    fn secret_edit_ids_used_in_ui_code() {
        let sources = [
            include_str!("gui/guard_form.rs"),
            include_str!("gui/gate.rs"),
            include_str!("gui/dialogs.rs"),
            include_str!("gui/security.rs"),
            include_str!("gui/workspace.rs"),
        ];
        for id in SECRET_EDIT_IDS {
            let literal = format!("\"{id}\"");
            assert!(
                sources.iter().any(|src| src.contains(&literal)),
                "未找到对应的输入框 {id}"
            );
        }
    }

    #[test]
    fn lock_discards_old_results_even_after_reopening() {
        let ctx = egui::Context::default();
        let mut app = VaultApp::new(&ctx, GateMode::Unlock);
        app.gate = None;
        app.session_pw = Some(Zeroizing::new("temporary".to_owned()));
        app.preview = Some(Preview {
            protected: false,
            title: "test".into(),
            content: Zeroizing::new("private".into()),
        });
        let old = app.tx.clone();
        app.lock_now();
        assert!(app.session_pw.is_none() && app.preview.is_none() && app.gate.is_some());
        assert!(old
            .send(Msg::SessionPw(Zeroizing::new("old".into())))
            .is_err());
    }

    #[test]
    fn lock_shortcut_only_consumes_ctrl_l() {
        let ctx = egui::Context::default();
        use egui::Modifiers as M;
        for modifiers in [M::NONE, M::CTRL | M::ALT, M::CTRL | M::SHIFT, M::CTRL] {
            let mut input = egui::RawInput::default();
            input.events.push(egui::Event::Key {
                key: egui::Key::L,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers,
            });
            let _ = ctx.run(input, |ctx| {
                assert_eq!(ctrl_pressed(ctx, egui::Key::L), modifiers == M::CTRL);
            });
        }
    }
}
