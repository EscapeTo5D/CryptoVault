//! egui 图形界面: 主窗口、开锁门、各功能对话框、自动上锁与拖拽加密。

use crate::crypto;
use crate::rdp;
use crate::vault::{self, RdpProfile};
use crate::win;
use rfd::{FileDialog, MessageButtons, MessageDialog, MessageDialogResult};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

const CLIP_AUTO_CLEAR: Duration = Duration::from_secs(60);

fn dbg_log(msg: &str) {
    if !win::dbg_enabled() {
        return;
    }
    let p = std::env::temp_dir().join("cvault_rust_debug.log");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&p) {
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

/// 后台线程 → UI 的消息。
enum Msg {
    Status(String),
    Info(String),
    Error(String),
    FilesChanged,
    /// 显示明文 + 复制到剪贴板(带排除标记)
    ViewSecret(String, usize),
    /// 显示 Base64 密文码 + 复制
    ViewPaste(String),
    ConfirmDeleteOriginal(Vec<PathBuf>),
    /// 密码打不开 → 清缓存重问一次
    WrongPw(AskPw),
    /// 改密码完成, 更新会话缓存
    SessionPw(String),
    /// 解密完成待另存(还原文件)
    DecryptedRestore(Vec<u8>, PathBuf),
    /// 首次设置: 密码能否打开现有密文的验证结果
    SetupVerify(bool),
}

#[derive(Clone)]
enum AskPw {
    View(PathBuf),
    DecryptB64(Vec<u8>),
    EncryptFiles(Vec<PathBuf>),
    EncryptText(String),
    Restore(PathBuf),
}

impl AskPw {
    fn title(&self) -> &'static str {
        match self {
            AskPw::View(_) | AskPw::DecryptB64(_) | AskPw::Restore(_) => "输入密码",
            AskPw::EncryptFiles(_) | AskPw::EncryptText(_) => "设置加密密码",
        }
    }
    fn needs_confirm(&self) -> bool {
        matches!(self, AskPw::EncryptFiles(_) | AskPw::EncryptText(_))
    }
}

#[derive(Clone, Copy, PartialEq)]
enum TextInKind {
    EncryptText,
    EncryptB64,
    DecryptB64,
}

enum Modal {
    Unlock { pw: Zeroizing<String>, err: String, focus: bool },
    Setup { pw: Zeroizing<String>, pw2: Zeroizing<String>, err: String, has_files: bool, verifying: bool, focus: bool },
    AskPw { purpose: AskPw, pw: Zeroizing<String>, pw2: Zeroizing<String>, err: String, focus: bool },
    TextIn { kind: TextInKind, buf: String, focus: bool },
    Rdp {
        ip: String,
        user: String,
        pw: Zeroizing<String>,
        remember: bool,
        profiles: Vec<RdpProfile>,
        sel: Option<usize>,
        profiles_ok: bool,
        err: String,
        focus: bool,
    },
    ChangePw { ask_old: bool, old: Zeroizing<String>, new: Zeroizing<String>, new2: Zeroizing<String>, err: String, focus: bool },
    Rename { target: PathBuf, name: String, err: String, focus: bool },
}

/// 主窗口尺寸(工具栏两行: 加密类操作 / 改密码+远程桌面, 单行 7 按钮在
/// 760 宽(含 190 侧栏)下放不下会右裁)
pub const MAIN_WIN: [f32; 2] = [760.0, 540.0];
pub const MAIN_MIN: [f32; 2] = [640.0, 400.0];
/// 锁定态小窗(密码框 + 一键关闭远程)尺寸。旧版 Tk 解锁门是 340 宽,
/// 加「关闭远程」按钮与结果提示位后放宽到 460。
/// 高度按内容贴齐(边距8+拖动条4+输入行+拖动条4+边距8≈47): egui 自上而下
/// 排布, 多余高度全堆在底部, 窗口偏高密码框就不垂直居中。改布局时以
/// 截图实测同步核对这个值。
pub const LOCK_WIN: [f32; 2] = [460.0, 48.0];
/// 首次设置窗(无现有密文: 密码 + 确认密码两栏)
pub const LOCK_SETUP_WIN: [f32; 2] = [400.0, 111.0];
/// 首次设置窗(已有密文: 只有一栏, 少一行确认密码)
pub const LOCK_SETUP_FILES_WIN: [f32; 2] = [400.0, 89.0];

/// 会承载敏感内容的 TextEdit id。egui 0.31 的 TextEdit 自带撤销历史,
/// 每次输入都往 Context 内存里存整段文本快照(每控件最多 100 条),
/// password(true) 不豁免——自己清 Zeroizing 字段清不到这些快照,
/// 密码离开输入框(提交/清空/上锁)时必须连控件状态一起擦除。
const SECRET_EDIT_IDS: &[&str] = &[
    "unlock_pw",
    "setup_pw",
    "setup_pw2",
    "askpw_pw",
    "askpw_pw2",
    "rdp_pw",
    "cpw_old",
    "cpw_new",
    "cpw_new2",
    "textin_buf",
];

/// 清空敏感输入框的 egui 控件状态(含撤销历史)。
fn wipe_secret_edit_states(ctx: &egui::Context) {
    ctx.data_mut(|d| {
        for id in SECRET_EDIT_IDS {
            d.remove::<egui::widgets::text_edit::TextEditState>(egui::Id::new(*id));
        }
    });
}

/// 当前窗口形态: 锁定时整个窗口只是一块密码表单, 解锁后才是完整主界面。
#[derive(PartialEq, Clone, Copy)]
enum ViewMode {
    /// 已锁定: 只显示解锁密码框
    Lock,
    /// 首次运行: 显示设置主密码表单
    LockSetup,
    /// 已解锁: 完整主窗口
    Main,
}

pub struct VaultApp {
    unlocked: bool,
    session_pw: Option<Zeroizing<String>>,
    files: Vec<String>,
    selected: Option<usize>,
    view_text: String,
    status: String,
    modal: Option<Modal>,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    ctx: egui::Context,
    rdp_busy: Arc<AtomicBool>,
    pw_busy: Arc<AtomicBool>,
    was_focused: bool,
    startup_centered: bool,
    last_activity: Instant,
    lock_seconds: u64,
    clip_secret: Option<String>,
    clip_clear_at: Option<Instant>,
    ctx_menu: Option<(usize, egui::Pos2, u64)>,
    rdp_last: Option<(String, String)>,
    /// 锁定态小窗的一键关闭远程结果提示(约 4 秒自动消失; 红色密码
    /// 错误优先显示, 此时提示让位)。
    lock_note: Option<(String, Instant)>,
    /// E2E 探针(仅调试模式写入): 最近一帧的指定控件矩形(egui 逻辑坐标)。
    /// 真实点击测试用它取按钮中心——硬编码坐标会随 DPI/侧栏宽度漂移。
    e2e_rects: std::collections::HashMap<String, egui::Rect>,
    view_mode: ViewMode,
    last_drop: Option<Vec<PathBuf>>,
    frame_no: u64,
}

impl VaultApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        install_cjk_fonts(&cc.egui_ctx);
        dbg_log(&format!("app start program_dir={:?} vault={:?}",
                         vault::program_dir(), vault::vault_dir()));
        let (tx, rx) = std::sync::mpsc::channel();
        let has_gate = vault::vault_dir().join(".gatekey").is_file();
        let modal = if has_gate {
            Some(Modal::Unlock { pw: Zeroizing::new(String::new()), err: String::new(), focus: true })
        } else {
            Some(Modal::Setup {
                pw: Zeroizing::new(String::new()),
                pw2: Zeroizing::new(String::new()),
                err: String::new(),
                has_files: !vault::list_vault_files().is_empty(),
                verifying: false,
                focus: true,
            })
        };
        Self {
            unlocked: false,
            session_pw: None,
            files: vec![],
            selected: None,
            view_text: String::new(),
            status: "就绪".into(),
            modal,
            tx,
            rx,
            ctx: cc.egui_ctx.clone(),
            rdp_busy: Arc::new(AtomicBool::new(false)),
            pw_busy: Arc::new(AtomicBool::new(false)),
            was_focused: true,
            startup_centered: false,
            last_activity: Instant::now(),
            lock_seconds: vault::env_int("CRYPTOVAULT_LOCK_SECONDS", 600).max(1) as u64,
            clip_secret: None,
            clip_clear_at: None,
            ctx_menu: None,
            rdp_last: None,
            lock_note: None,
            e2e_rects: std::collections::HashMap::new(),
            view_mode: if has_gate { ViewMode::Lock } else { ViewMode::LockSetup },
            last_drop: None,
            frame_no: 0,
        }
    }

    fn set_status(&mut self, s: impl Into<String>) {
        self.status = s.into();
    }

    fn set_session_pw(&mut self, pw: Zeroizing<String>) {
        self.session_pw = Some(pw);
    }

    fn cached_pw(&self) -> Option<Zeroizing<String>> {
        self.session_pw.as_ref().map(|p| Zeroizing::new(p.to_string()))
    }

    fn refresh_files(&mut self) {
        self.files = vault::list_vault_files();
    }

    fn clip_set_secret(&mut self, text: &str) {
        if !win::clipboard_set_secret(text) {
            win::clipboard_clear();
            win::clipboard_set_secret(text);
        }
        self.clip_secret = Some(text.to_string());
        self.clip_clear_at = Some(Instant::now() + CLIP_AUTO_CLEAR);
    }

    /// 上锁/退出/到期时清掉由本工具放入剪贴板的明文; 用户复制过别的则不动。
    fn clip_clear_if_secret(&mut self) {
        if let Some(mut secret) = self.clip_secret.take() {
            if win::clipboard_get_text().as_deref() == Some(secret.as_str()) {
                win::clipboard_clear();
            }
            secret.zeroize();
        }
        self.clip_clear_at = None;
    }

    fn lock_now(&mut self) {
        self.unlocked = false;
        self.session_pw = None;
        self.view_text.clear();
        self.selected = None;
        self.ctx_menu = None;
        self.clip_clear_if_secret();
        wipe_secret_edit_states(&self.ctx); // 含密码框撤销历史里的明文快照
        self.modal = Some(Modal::Unlock {
            pw: Zeroizing::new(String::new()),
            err: String::new(),
            focus: true,
        });
        self.last_activity = Instant::now();
        self.ctx.request_repaint();
    }

    /// 后台线程执行 f, 结束后请求重绘。
    fn spawn_op<F>(&self, f: F)
    where
        F: FnOnce(Sender<Msg>, egui::Context) + Send + 'static,
    {
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        std::thread::spawn(move || f(tx, ctx));
    }
}

/// 加载系统中文字体(egui 默认字体无 CJK 字形)。
fn install_cjk_fonts(ctx: &egui::Context) {
    let candidates = [
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyh.ttf",
        r"C:\Windows\Fonts\Deng.ttf",
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\simsun.ttc",
    ];
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            let mut fonts = egui::FontDefinitions::default();
            fonts.font_data.insert("cjk".into(), egui::FontData::from_owned(bytes).into());
            for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
                fonts.families.entry(family).or_default().push("cjk".into());
            }
            ctx.set_fonts(fonts);
            return;
        }
    }
}

impl eframe::App for VaultApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.frame_no == 1 || self.frame_no == 30 {
            dbg_log(&format!("frame {} ppp={} screen={:?}",
                             self.frame_no, ctx.pixels_per_point(), ctx.screen_rect()));
        }
        // E2E 探针(仅调试模式): CRYPTOVAULT_E2E_CLICK 文件支持两种指令——
        // "x,y" 记录该坐标是否被弹窗遮罩挡住; "exists:名" 检查密文路径拼接。
        if win::dbg_enabled() {
            match win::peek_e2e_probe() {
                Some(win::E2eProbe::Layer(x, y)) => {
                    let mask = egui::LayerId::new(egui::Order::Middle, egui::Id::new("modal_mask"));
                    let hit = ctx.layer_id_at(egui::pos2(x, y)) == Some(mask);
                    dbg_log(&format!("e2e probe ({}, {}) hit_mask={}", x, y, hit));
                }
                Some(win::E2eProbe::Exists(name)) => {
                    let ok = vault::enc_path(&name).exists();
                    dbg_log(&format!("e2e exists {}={}", name, ok));
                }
                Some(win::E2eProbe::Rect(name)) => match self.e2e_rects.get(&name) {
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
        self.drain_messages();
        self.frame_no = self.frame_no.wrapping_add(1);
        self.handle_drops();

        // 窗口重新聚焦时刷新列表(资源管理器等外部增删过密文, 与 Python 版
        // FocusIn 刷新一致)
        let focused = ctx.input(|i| i.viewport().focused).unwrap_or(true);
        if self.unlocked && focused && !self.was_focused {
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
        if active {
            self.last_activity = Instant::now();
        }
        if self.unlocked && self.last_activity.elapsed().as_secs() >= self.lock_seconds {
            self.lock_now();
        }
        // 锁定态小窗的关闭远程结果提示: 到期消失(500ms 重绘保证及时)
        if let Some((_, at)) = self.lock_note {
            if at.elapsed().as_secs_f64() > 4.0 {
                self.lock_note = None;
            }
        }
        ctx.request_repaint_after(Duration::from_millis(500));

        if let Some(at) = self.clip_clear_at {
            if Instant::now() >= at {
                self.clip_clear_at = None;
                self.clip_clear_if_secret();
            }
        }

        // 窗口形态与标题随锁定状态切换(标题亦供 E2E 测试观察):
        // 锁定 = 与旧版一致的密码框小窗, 解锁 = 完整主窗口。
        let mode = if self.unlocked {
            ViewMode::Main
        } else if matches!(self.modal, Some(Modal::Setup { .. })) {
            ViewMode::LockSetup
        } else {
            ViewMode::Lock
        };
        if mode != self.view_mode {
            self.view_mode = mode;
            match mode {
                ViewMode::Main => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Title("加密保险箱".into()));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Decorations(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Resizable(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::MinInnerSize(egui::vec2(
                        MAIN_MIN[0], MAIN_MIN[1],
                    )));
                    ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(
                        MAIN_WIN[0], MAIN_WIN[1],
                    )));
                }
                ViewMode::Lock | ViewMode::LockSetup => {
                    let (title, size) = if mode == ViewMode::LockSetup {
                        let has_files =
                            matches!(self.modal, Some(Modal::Setup { has_files: true, .. }));
                        if has_files {
                            ("设置主密码", LOCK_SETUP_FILES_WIN)
                        } else {
                            ("设置主密码", LOCK_SETUP_WIN)
                        }
                    } else {
                        ("输入主密码解锁加密保险箱", LOCK_WIN)
                    };
                    ctx.send_viewport_cmd(egui::ViewportCommand::Title(title.into()));
                    // 先改尺寸再锁定 resizable: 实测非可调状态下 request_inner_size 会被忽略
                    ctx.send_viewport_cmd(egui::ViewportCommand::MinInnerSize(egui::vec2(
                        size[0], size[1],
                    )));
                    ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(
                        size[0], size[1],
                    )));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Resizable(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Decorations(false)); // 无标题栏
                }
            }
        }

        // 打开即锁定小窗: 在所在显示器居中弹出。egui 0.31 没有 Center 指令,
        // 且 ctx.screen_rect() 是窗口自身尺寸(拿不到显示器), 显示器矩形走
        // Win32 查询。只在启动头几秒做一次, 上锁缩回不再挪动。
        if !self.startup_centered && self.frame_no > 1 && self.frame_no < 300 && !self.unlocked {
            let (w, h) = match self.view_mode {
                ViewMode::LockSetup => {
                    if matches!(self.modal, Some(Modal::Setup { has_files: true, .. })) {
                        (LOCK_SETUP_FILES_WIN[0], LOCK_SETUP_FILES_WIN[1])
                    } else {
                        (LOCK_SETUP_WIN[0], LOCK_SETUP_WIN[1])
                    }
                }
                _ => (LOCK_WIN[0], LOCK_WIN[1]),
            };
            let title = match self.view_mode {
                ViewMode::LockSetup => "设置主密码",
                _ => "输入主密码解锁加密保险箱",
            };
            let hwnd = win::windows_of_pid(std::process::id())
                .into_iter()
                .find(|&hwnd| win::title_of(hwnd) == title);
            if let Some((l, t, r, b)) = hwnd.and_then(win::monitor_of_window) {
                let ppp = ctx.pixels_per_point();
                let mon = egui::Rect::from_min_max(
                    egui::pos2(l as f32 / ppp, t as f32 / ppp),
                    egui::pos2(r as f32 / ppp, b as f32 / ppp),
                );
                let pos = mon.min + (mon.size() - egui::vec2(w, h)) / 2.0;
                dbg_log(&format!(
                    "startup center: monitor={:?} pos={:?}",
                    (l, t, r, b),
                    pos
                ));
                ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(pos));
                self.startup_centered = true;
            }
        }

        if !self.unlocked {
            // 锁定态: 整个窗口就是解锁/首次设置表单, 不渲染主界面
            self.show_lock_window(ctx);
            return;
        }

        let mut open_view: Option<PathBuf> = None;
        egui::SidePanel::left("files")
            .resizable(false)
            .default_width(190.0)
            .show(ctx, |ui| {
                ui.add_space(6.0);
                ui.heading("密文列表");
                ui.small("双击查看 · 右键管理");
                ui.add_space(4.0);
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for (i, name) in self.files.iter().enumerate() {
                        let selected = self.selected == Some(i);
                        let label = strip_enc(name);
                        let r = ui.selectable_label(selected, label);
                        if r.clicked() {
                            self.selected = Some(i);
                        }
                        if r.double_clicked() {
                            open_view = Some(vault::enc_path(name));
                        }
                        if r.clicked_by(egui::PointerButton::Secondary) {
                            self.selected = Some(i);
                            if let Some(pos) = r.interact_pointer_pos() {
                                self.ctx_menu = Some((i, pos, self.frame_no));
                            }
                        }
                    }
                });
            });
        if let Some(p) = open_view {
            self.start_view(&p);
        }

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal(|ui| {
                let b = |ui: &mut egui::Ui, t: &str| ui.add_sized([92.0, 26.0], egui::Button::new(t));
                if b(ui, "加密文件…").clicked() {
                    self.on_encrypt_file();
                }
                if b(ui, "加密文本…").clicked() {
                    self.modal = Some(Modal::TextIn { kind: TextInKind::EncryptText, buf: String::new(), focus: true });
                }
                if b(ui, "加密→Base64…").clicked() {
                    self.modal = Some(Modal::TextIn { kind: TextInKind::EncryptB64, buf: String::new(), focus: true });
                }
                if b(ui, "Base64→解密…").clicked() {
                    self.modal = Some(Modal::TextIn { kind: TextInKind::DecryptB64, buf: String::new(), focus: true });
                }
                let r = b(ui, "改密码…");
                if r.clicked() {
                    self.on_change_pw_open();
                }
                if win::dbg_enabled() {
                    self.e2e_rects.insert("btn_change_pw".into(), r.rect);
                }
            });
            // 第二行: 远程桌面成对操作(连接/一键断开)。单行 7 按钮在默认
            // 760 宽(减 190 侧栏)放不下, 最右侧按钮会被窗口边缘裁掉。
            ui.horizontal(|ui| {
                let b = |ui: &mut egui::Ui, t: &str| ui.add_sized([92.0, 26.0], egui::Button::new(t));
                if b(ui, "远程桌面…").clicked() {
                    self.on_rdp_open();
                }
                // 紧急按钮: 与其他操作不同, 无确认框直接断开全部远程桌面
                if ui
                    .add_sized([92.0, 26.0], egui::Button::new("关闭远程"))
                    .on_hover_text(
                        "强制结束本机全部远程桌面(mstsc)进程, 含手动打开的; 服务端会话保留, 可重新连接",
                    )
                    .clicked()
                {
                    self.kill_remote();
                }
            });
            ui.add_space(6.0);
            egui::ScrollArea::both().show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut self.view_text)
                        .interactive(false)
                        .desired_width(f32::INFINITY)
                        .font(egui::TextStyle::Monospace),
                );
            });
            ui.add_space(4.0);
            ui.separator();
            ui.horizontal(|ui| {
                ui.label(self.status.clone());
                if self.session_pw.is_some() {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.small("🔑 主密码已缓存（关窗即忘）");
                    });
                }
            });
        });

        self.show_ctx_menu(ctx);
        self.show_modal(ctx);
    }

    /// 关窗/退出收尾(对应 Python 版 on_close): 清剪贴板里的明文、清显示区
    /// 与会话密码。60 秒定时与自动上锁之外, 这是最后一道清理。
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        dbg_log("on_exit: 清理剪贴板/显示区/会话密码");
        self.clip_clear_if_secret();
        wipe_secret_edit_states(&self.ctx);
        self.view_text.clear();
        self.session_pw = None;
    }
}

// ---------------------------------------------------------------- 动作

impl VaultApp {
    fn drain_messages(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                Msg::Status(s) => self.set_status(s),
                Msg::Info(s) => info_box("完成", &s),
                Msg::Error(s) => error_box("出错了", &s),
                Msg::FilesChanged => self.refresh_files(),
                Msg::ViewSecret(text, n) => {
                    if !self.unlocked {
                        // 解密线程跑完时已自动上锁: 明文不再进显示区/剪贴板
                        self.set_status("解密完成时已自动上锁，结果已丢弃，请解锁后重试");
                        continue;
                    }
                    self.view_text = text.clone();
                    self.clip_set_secret(&text);
                    self.set_status(format!("已解密并复制到剪贴板（{} 字节），可直接粘贴使用", n));
                }
                Msg::ViewPaste(code) => {
                    if !self.unlocked {
                        self.set_status("生成完成时已自动上锁，结果已丢弃，请解锁后重试");
                        continue;
                    }
                    self.view_text = code.clone();
                    self.clip_set_secret(&code);
                    self.set_status(format!(
                        "密文已生成并复制到剪贴板（{} 字符），可直接粘贴发送",
                        code.chars().count()
                    ));
                }
                Msg::ConfirmDeleteOriginal(srcs) => {
                    let single = srcs.len() == 1;
                    let msg = if single {
                        format!(
                            "加密完成，密文已存入「加密文件」目录。\n\n是否删除明文原件「{}」？\n（会尝试覆写后删除；SSD、快照或备份中仍可能留有副本）",
                            srcs[0].file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
                        )
                    } else {
                        format!("已加密 {} 个文件。\n\n是否删除这些明文原件？（会尝试覆写后删除）", srcs.len())
                    };
                    if yes_no(if single { "删除明文原件？" } else { "加密完成" }, &msg) {
                        let tx = self.tx.clone();
                        std::thread::spawn(move || {
                            let mut deleted = 0;
                            for src in &srcs {
                                if crypto::overwrite_delete(src).is_ok() {
                                    deleted += 1;
                                }
                            }
                            let _ = tx.send(Msg::Status(format!("已删除原件 {}/{}", deleted, srcs.len())));
                        });
                    } else {
                        self.set_status("明文原件未删除，建议确认后手动删除");
                    }
                }
                Msg::WrongPw(purpose) => {
                    self.session_pw = None;
                    self.modal = Some(Modal::AskPw {
                        purpose,
                        pw: Zeroizing::new(String::new()),
                        pw2: Zeroizing::new(String::new()),
                        err: "密码错误或文件已损坏".into(),
                        focus: true,
                    });
                    self.set_status("密码错误");
                }
                Msg::SessionPw(pw) => {
                    self.set_session_pw(Zeroizing::new(pw));
                }
                Msg::DecryptedRestore(data, src) => {
                    if !self.unlocked {
                        // 已上锁则不弹保存框: 明文落盘路径不应在锁屏背后悄悄确定
                        self.set_status("解密完成时已自动上锁，已取消保存，请解锁后重新还原");
                        continue;
                    }
                    let mut default_name = src.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                    if default_name.to_lowercase().ends_with(".enc") {
                        default_name.truncate(default_name.len() - 4);
                    }
                    let desktop = std::env::var("USERPROFILE")
                        .map(|h| PathBuf::from(h).join("Desktop"))
                        .unwrap_or_else(|_| PathBuf::from("."));
                    match FileDialog::new()
                        .set_title("保存还原的文件")
                        .set_file_name(&default_name)
                        .set_directory(&desktop)
                        .save_file()
                    {
                        Some(dst) => match std::fs::write(&dst, &data) {
                            Ok(()) => info_box(
                                "还原完成",
                                &format!("已保存到：{}\n\n注意：这是明文文件，使用完毕请删除或重新加密。", dst.display()),
                            ),
                            Err(e) => error_box("保存失败", &e.to_string()),
                        },
                        None => self.set_status("已取消"),
                    }
                }
                Msg::SetupVerify(matched) => {
                    let mut finish = false;
                    if let Some(Modal::Setup { err, has_files: true, verifying, .. }) = &mut self.modal {
                        *verifying = false;
                        if !matched {
                            *err = "这个密码打不开现有密文（可能记错了，或部分文件另有密码）".into();
                        } else {
                            finish = true;
                        }
                    }
                    if finish {
                        self.finish_setup();
                    }
                }
            }
        }
    }

    fn finish_setup(&mut self) {
        let pw = match &mut self.modal {
            Some(Modal::Setup { pw, .. }) => std::mem::take(&mut **pw),
            _ => return,
        };
        wipe_secret_edit_states(&self.ctx);
        let gate = vault::vault_dir().join(".gatekey");
        let _ = crypto::write_atomic(&gate, &vault::make_gate_blob(&pw)); // 失败不阻塞本次使用
        self.set_session_pw(Zeroizing::new(pw));
        self.unlocked = true;
        self.refresh_files();
        self.modal = None;
        self.set_status("已设置主密码");
    }

    fn handle_drops(&mut self) {
        let dropped: Vec<PathBuf> = self
            .ctx
            .input(|i| i.raw.dropped_files.iter().filter_map(|d| d.path.clone()).collect());
        if dropped == self.last_drop.as_deref().unwrap_or(&[]) {
            return;
        }
        self.last_drop = Some(dropped.clone());
        if dropped.is_empty() || !self.unlocked {
            return; // 上锁状态忽略拖入
        }
        let files: Vec<PathBuf> = dropped.iter().filter(|p| p.is_file()).cloned().collect();
        if files.is_empty() {
            self.set_status("拖入的不是文件（暂不支持文件夹），未处理");
            return;
        }
        let srcs: Vec<PathBuf> = files
            .iter()
            .filter(|p| !p.extension().map(|e| e == "enc").unwrap_or(false))
            .cloned()
            .collect();
        if srcs.is_empty() {
            self.set_status("拖入的已是密文文件，无需加密");
            return;
        }
        if let Some(pw) = self.cached_pw() {
            self.run_encrypt_files(srcs, pw);
        } else {
            self.modal = Some(Modal::AskPw {
                purpose: AskPw::EncryptFiles(srcs),
                pw: Zeroizing::new(String::new()),
                pw2: Zeroizing::new(String::new()),
                err: String::new(),
                focus: true,
            });
        }
    }

    fn on_encrypt_file(&mut self) {
        let Some(src) = FileDialog::new().set_title("选择要加密的文件").pick_file() else {
            return;
        };
        if let Some(pw) = self.cached_pw() {
            self.run_encrypt_files(vec![src], pw);
        } else {
            self.modal = Some(Modal::AskPw {
                purpose: AskPw::EncryptFiles(vec![src]),
                pw: Zeroizing::new(String::new()),
                pw2: Zeroizing::new(String::new()),
                err: String::new(),
                focus: true,
            });
        }
    }

    fn run_encrypt_files(&mut self, srcs: Vec<PathBuf>, pw: Zeroizing<String>) {
        let mut ok_list = vec![];
        for src in srcs {
            let name = src.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            let dst = vault::vault_dir().join(format!("{}.enc", name));
            if dst.exists() && !yes_no("覆盖确认", &format!("「{}.enc」已存在，覆盖吗？", name)) {
                continue;
            }
            ok_list.push(src);
        }
        if ok_list.is_empty() {
            self.set_status("未加密任何文件");
            return;
        }
        self.set_status("正在加密…");
        self.spawn_op(move |tx, ctx| {
            let mut done = vec![];
            let mut fail: Vec<String> = vec![];
            for src in &ok_list {
                let name = src.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                let dst = vault::vault_dir().join(format!("{}.enc", name));
                let r = std::fs::read(src)
                    .map_err(|e| e.to_string())
                    .and_then(|plain| {
                        let blob = crypto::encrypt_bytes(&plain, &pw);
                        crypto::write_atomic(&dst, &blob).map_err(|e| e.to_string())
                    });
                match r {
                    Ok(()) => done.push(src.clone()),
                    Err(e) => fail.push(format!("{}：{}", name, e)),
                }
                let _ = tx.send(Msg::Status(format!(
                    "正在加密…（{}/{}/{}）",
                    done.len(),
                    fail.len(),
                    ok_list.len()
                )));
                ctx.request_repaint();
            }
            let _ = tx.send(Msg::FilesChanged);
            if done.is_empty() {
                let _ = tx.send(Msg::Status(format!("加密失败：{}", fail.join("；"))));
                return;
            }
            let _ = tx.send(Msg::ConfirmDeleteOriginal(done));
        });
    }

    fn start_view(&mut self, path: &PathBuf) {
        if let Some(pw) = self.cached_pw() {
            self.set_status("正在解密…");
            let path = path.clone();
            self.spawn_op(move |tx, ctx| {
                decrypt_and_report(&tx, &ctx, AskPw::View(path), &pw, |plain| {
                    Msg::ViewSecret(decode_text(plain), plain.len())
                });
            });
        } else {
            self.modal = Some(Modal::AskPw {
                purpose: AskPw::View(path.clone()),
                pw: Zeroizing::new(String::new()),
                pw2: Zeroizing::new(String::new()),
                err: String::new(),
                focus: true,
            });
        }
    }

    fn start_decrypt_b64(&mut self, blob: Vec<u8>) {
        if let Some(pw) = self.cached_pw() {
            self.set_status("正在解密…");
            self.spawn_op(move |tx, ctx| {
                let purpose = AskPw::DecryptB64(blob);
                let data = match &purpose {
                    AskPw::DecryptB64(b) => b.clone(),
                    _ => vec![],
                };
                match crypto::decrypt_bytes(&data, &pw) {
                    Ok(plain) => {
                        let _ = tx.send(Msg::ViewSecret(decode_text(&plain), plain.len()));
                    }
                    Err(_) => {
                        let _ = tx.send(Msg::WrongPw(purpose));
                    }
                }
                ctx.request_repaint();
            });
        } else {
            self.modal = Some(Modal::AskPw {
                purpose: AskPw::DecryptB64(blob),
                pw: Zeroizing::new(String::new()),
                pw2: Zeroizing::new(String::new()),
                err: String::new(),
                focus: true,
            });
        }
    }

    fn run_encrypt_text(&mut self, content: String) {
        if let Some(pw) = self.cached_pw() {
            self.finish_encrypt_text(content, pw);
        } else {
            self.modal = Some(Modal::AskPw {
                purpose: AskPw::EncryptText(content),
                pw: Zeroizing::new(String::new()),
                pw2: Zeroizing::new(String::new()),
                err: String::new(),
                focus: true,
            });
        }
    }

    fn finish_encrypt_text(&mut self, content: String, pw: Zeroizing<String>) {
        let dst = FileDialog::new()
            .set_title("保存密文文件")
            .set_directory(vault::vault_dir())
            .set_file_name("文本密码.enc")
            .add_filter("加密文件 (*.enc)", &["enc"])
            .save_file();
        let Some(dst) = dst else {
            self.set_status("已取消");
            return;
        };
        self.set_status("正在加密…");
        self.spawn_op(move |tx, _ctx| {
            let blob = crypto::encrypt_bytes(content.as_bytes(), &pw);
            match crypto::write_atomic(&dst, &blob) {
                Ok(()) => {
                    let _ = tx.send(Msg::FilesChanged);
                    let _ = tx.send(Msg::Status(format!(
                        "已加密：{}（文本未落盘为明文）",
                        dst.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
                    )));
                    let _ = tx.send(Msg::Info(format!(
                        "密文已保存到：\n{}\n\n之后双击列表即可查看；\n文件名本身不会加密，起名时避免写敏感信息。",
                        dst.display()
                    )));
                }
                Err(e) => {
                    let _ = tx.send(Msg::Status("加密失败".into()));
                    let _ = tx.send(Msg::Error(e.to_string()));
                }
            }
        });
    }

    fn run_encrypt_b64(&mut self, content: String) {
        if let Some(pw) = self.cached_pw() {
            self.set_status("正在加密…");
            self.spawn_op(move |tx, _ctx| {
                let code = crypto::blob_to_paste(&crypto::encrypt_bytes(content.as_bytes(), &pw));
                let _ = tx.send(Msg::ViewPaste(code));
            });
        } else {
            self.modal = Some(Modal::AskPw {
                purpose: AskPw::EncryptText(content),
                pw: Zeroizing::new(String::new()),
                pw2: Zeroizing::new(String::new()),
                err: String::new(),
                focus: true,
            });
        }
    }

    fn on_change_pw_open(&mut self) {
        if self.pw_busy.load(Ordering::SeqCst) {
            return;
        }
        self.refresh_files();
        if self.files.is_empty() {
            info_box("更改密码", "「加密文件」目录下没有密文文件。");
            return;
        }
        let ask_old = self.session_pw.is_none();
        self.modal = Some(Modal::ChangePw {
            ask_old,
            old: Zeroizing::new(String::new()),
            new: Zeroizing::new(String::new()),
            new2: Zeroizing::new(String::new()),
            err: String::new(),
            focus: true,
        });
    }

    fn run_change_pw(&mut self, old: Zeroizing<String>, new: Zeroizing<String>) {
        let files = vault::list_vault_files();
        if !yes_no(
            "确认更改密码",
            &format!(
                "将把「加密文件」目录下 {} 个密文全部换用新密码。\n用当前密码打不开的文件会保持原样（单独设过密码的）。\n\n确定继续？",
                files.len()
            ),
        ) {
            return;
        }
        self.pw_busy.store(true, Ordering::SeqCst);
        self.set_status("正在更改密码…");
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        let pw_busy = self.pw_busy.clone();
        std::thread::spawn(move || {
            let st = |m: &str| {
                let _ = tx.send(Msg::Status(m.to_string()));
                ctx.request_repaint();
            };
            // 动手前整体备份: 中途崩溃(断电/强杀)可凭备份用旧密码恢复
            let backup_dir = vault::vault_dir().join(".pwchange_backup");
            let _ = std::fs::create_dir_all(&backup_dir);
            for name in &files {
                let dst = backup_dir.join(name);
                if !dst.exists() {
                    let _ = std::fs::copy(vault::vault_dir().join(name), &dst);
                }
            }
            let mut ok_list = vec![];
            let mut skip_list = vec![];
            for (i, name) in files.iter().enumerate() {
                st(&format!("正在更改密码…（{}/{}）", i + 1, files.len()));
                let path = vault::vault_dir().join(name);
                let r = std::fs::read(&path)
                    .map_err(|e| e.to_string())
                    .and_then(|blob| {
                        let plain = crypto::decrypt_bytes(&blob, &old).map_err(|e| e.0)?;
                        let nb = crypto::encrypt_bytes(&plain, &new);
                        crypto::write_atomic(&path, &nb).map_err(|e| e.to_string())
                    });
                match r {
                    Ok(()) => ok_list.push(name.clone()),
                    Err(_) => skip_list.push(name.clone()),
                }
            }
            if !ok_list.is_empty() {
                let _ = crypto::write_atomic(
                    &vault::vault_dir().join(".gatekey"),
                    &vault::make_gate_blob(&new),
                );
                let (kept, ok) = vault::load_profiles(&old);
                if ok && !kept.is_empty() {
                    let _ = vault::save_profiles(&kept, &new);
                }
            }
            let _ = std::fs::remove_dir_all(&backup_dir); // 完成(含跳过)后清掉备份
            let _ = tx.send(Msg::FilesChanged);
            let _ = tx.send(Msg::SessionPw(new.to_string()));
            let mut msg = format!("已更换 {} 个密文的密码。", ok_list.len());
            if !skip_list.is_empty() {
                msg.push_str(&format!(
                    "\n\n以下 {} 个文件用当前密码打不开（密码不同或已损坏），未改动：\n{}",
                    skip_list.len(),
                    skip_list.join("\n")
                ));
            }
            let _ = tx.send(Msg::Info(msg));
            let _ = tx.send(Msg::Status(format!(
                "密码更改完成：{} 成功 / {} 跳过（主密码缓存已更新）",
                ok_list.len(),
                skip_list.len()
            )));
            pw_busy.store(false, Ordering::SeqCst);
            ctx.request_repaint();
        });
    }

    fn on_rdp_open(&mut self) {
        if self.rdp_busy.load(Ordering::SeqCst) {
            return;
        }
        let (profiles, profiles_ok) = match &self.session_pw {
            Some(pw) => vault::load_profiles(pw),
            None => (vec![], true),
        };
        self.modal = Some(Modal::Rdp {
            ip: self.rdp_last.as_ref().map(|(i, _)| i.clone()).unwrap_or_default(),
            user: self.rdp_last.as_ref().map(|(_, u)| u.clone()).unwrap_or_default(),
            pw: Zeroizing::new(String::new()),
            remember: true,
            profiles,
            sel: None,
            profiles_ok,
            err: String::new(),
            focus: true,
        });
    }

    fn run_rdp(&mut self, ip: String, user: String, pw: String, remember: bool) {
        if remember && self.session_pw.is_some() {
            let (mut profiles, profiles_ok) = vault::load_profiles(self.session_pw.as_ref().unwrap());
            let save = profiles_ok
                || yes_no(
                    "连接记录",
                    "已保存的连接记录用当前主密码打不开（可能在别的密码时期保存）。\n保存本次连接会覆盖并丢失那些旧记录。仍要保存吗？",
                );
            if save {
                profiles.retain(|p| !(p.ip == ip && p.username == user));
                profiles.push(RdpProfile { ip: ip.clone(), username: user.clone(), password: pw.clone() });
                if let Some(s) = &self.session_pw {
                    let _ = vault::save_profiles(&profiles, s);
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
        let n = win::kill_all_mstsc();
        let msg = if n > 0 {
            format!("已关闭 {} 个远程桌面", n)
        } else {
            "当前没有正在运行的远程桌面".to_string()
        };
        self.set_status(msg.clone());
        self.lock_note = Some((msg, Instant::now()));
    }

    fn show_ctx_menu(&mut self, ctx: &egui::Context) {
        let Some((idx, pos, open_frame)) = self.ctx_menu else { return };
        let name = self.files.get(idx).cloned().unwrap_or_default();
        let path = vault::enc_path(&name);
        let mut close = false;
        let mut open = false;
        let mut action: Option<u8> = None;
        egui::Area::new(egui::Id::new("ctx_menu"))
            .order(egui::Order::Foreground)
            .fixed_pos(pos)
            .interactable(true)
            .show(ctx, |ui| {
                egui::Frame::popup(ui.style()).show(ui, |ui| {
                    if ui.button("查看 / 解密（同双击）").clicked() {
                        open = true;
                        close = true;
                    }
                    if ui.button("还原文件…").clicked() {
                        action = Some(1);
                        close = true;
                    }
                    if ui.button("复制到…").clicked() {
                        action = Some(2);
                        close = true;
                    }
                    if ui.button("重命名…").clicked() {
                        action = Some(3);
                        close = true;
                    }
                    if ui.button("打开所在文件夹").clicked() {
                        action = Some(4);
                        close = true;
                    }
                    ui.separator();
                    if ui.button("删除").clicked() {
                        action = Some(5);
                        close = true;
                    }
                });
            });
        let clicked_elsewhere =
            ctx.input(|i| i.pointer.any_click()) && self.frame_no > open_frame && !close;
        if close || clicked_elsewhere {
            self.ctx_menu = None;
        }
        match action {
            Some(1) => self.start_restore(&path),
            Some(2) => self.copy_enc_to(&path),
            Some(3) => {
                let old = name.trim_end_matches(".enc").to_string();
                self.modal = Some(Modal::Rename { target: path.clone(), name: old, err: String::new(), focus: true });
            }
            Some(4) => {
                let _ = std::process::Command::new(explorer_path())
                    .args(["/select,", &path.to_string_lossy()])
                    .spawn();
            }
            Some(5) => self.delete_enc(&path, &name),
            _ => {}
        }
        if open {
            self.start_view(&path);
        }
    }

    fn start_restore(&mut self, path: &PathBuf) {
        if let Some(pw) = self.cached_pw() {
            self.set_status("正在解密…");
            let path = path.clone();
            self.spawn_op(move |tx, _ctx| {
                let blob = match std::fs::read(&path) {
                    Ok(b) => b,
                    Err(e) => {
                        // 读取失败不是密码问题, 单独报错(见 decrypt_and_report 同类分流)
                        let _ = tx.send(Msg::Error(format!(
                            "读取「{}」失败：{}\n（文件被其他程序占用，或已被移动/删除？）",
                            path.display(),
                            e
                        )));
                        return;
                    }
                };
                match crypto::decrypt_bytes(&blob, &pw) {
                    Ok(plain) => {
                        let _ = tx.send(Msg::DecryptedRestore(plain, path.clone()));
                    }
                    Err(_) => {
                        let _ = tx.send(Msg::WrongPw(AskPw::Restore(path.clone())));
                    }
                }
            });
        } else {
            self.modal = Some(Modal::AskPw {
                purpose: AskPw::Restore(path.clone()),
                pw: Zeroizing::new(String::new()),
                pw2: Zeroizing::new(String::new()),
                err: String::new(),
                focus: true,
            });
        }
    }

    fn copy_enc_to(&mut self, path: &PathBuf) {
        let Some(dst_dir) = FileDialog::new().set_title("复制密文文件到…").pick_folder() else {
            return;
        };
        let base = path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let stem = base.trim_end_matches(".enc").to_string();
        let mut dst = dst_dir.join(&base);
        let mut i = 1;
        while dst.exists() {
            dst = dst_dir.join(format!("{} ({}).enc", stem, i));
            i += 1;
        }
        match std::fs::copy(path, &dst) {
            Ok(_) => self.set_status(format!("已复制到：{}", dst.display())),
            Err(e) => error_box("复制失败", &e.to_string()),
        }
    }

    fn delete_enc(&mut self, path: &PathBuf, name: &str) {
        let display = name.trim_end_matches(".enc");
        if !yes_no(
            "删除密文",
            &format!("确定删除「{}」？\n\n密文删除后，里面的内容将永远无法找回（即使记得密码）。", display),
        ) {
            return;
        }
        match std::fs::remove_file(path) {
            Ok(()) => {
                self.refresh_files();
                self.set_status(format!("已删除：{}", display));
            }
            Err(e) => error_box("删除失败", &e.to_string()),
        }
    }

    fn show_modal(&mut self, ctx: &egui::Context) {
        if self.modal.is_none() {
            return; // 无弹窗时不能渲染遮罩, 否则会挡住主界面的所有点击(阴性与阳性对照已验证)
        }
        // 遮罩: 弹窗期间阻止与主界面交互
        let screen = ctx.screen_rect();
        egui::Area::new(egui::Id::new("modal_mask"))
            .order(egui::Order::Middle)
            .fixed_pos(screen.min)
            .interactable(true)
            .show(ctx, |ui| {
                ui.allocate_rect(screen, egui::Sense::click());
            });

        let Some(mut modal) = self.modal.take() else { return };
        let keep = self.render_modal(ctx, &mut modal);
        if keep {
            self.modal = Some(modal);
        }
    }

    /// 锁定态窗口: 整个窗口就是一块密码表单(与旧版 Tk 解锁门一致), 不显示主界面。
    fn show_lock_window(&mut self, ctx: &egui::Context) {
        if !matches!(self.modal, Some(Modal::Unlock { .. }) | Some(Modal::Setup { .. })) {
            self.modal = Some(Modal::Unlock {
                pw: Zeroizing::new(String::new()),
                err: String::new(),
                focus: true,
            });
        }
        let Some(mut modal) = self.modal.take() else { return };
        if self.render_lock_form(ctx, &mut modal) {
            self.modal = Some(modal);
        }
    }

    /// 在整个窗口中央直接渲染解锁/首次设置表单; 返回 false 表示完成(modal 不放回)。
    fn render_lock_form(&mut self, ctx: &egui::Context, modal: &mut Modal) -> bool {
        match modal {
            Modal::Unlock { pw, err, focus } => {
                // Enter 要在 TextEdit 之前捕获: 单行框会消费它处理的按键事件
                let enter = ctx.input(|i| i.key_pressed(egui::Key::Enter));
                let esc = ctx.input(|i| i.key_pressed(egui::Key::Escape));
                let mut want_close = false;
                let mut want_drag = false;
                egui::CentralPanel::default().show(ctx, |ui| {
                    // 无标题栏: 上下对称细条作拖动把手
                    let (_, drag_top) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), 4.0),
                        egui::Sense::drag(),
                    );
                    want_drag = drag_top.dragged();
                    // 单行 = 密码框 + 提示(错误红/关闭远程结果灰) + 关闭远程 + ×
                    ui.horizontal(|ui| {
                        let err_w = if err.is_empty() { 0.0 } else { 66.0 };
                        let note_w =
                            if err.is_empty() && self.lock_note.is_some() { 130.0 } else { 0.0 };
                        let r = ui.add(
                            egui::TextEdit::singleline(&mut **pw)
                                .password(true)
                                .desired_width(ui.available_width() - 110.0 - err_w - note_w)
                                .id(egui::Id::new("unlock_pw")),
                        );
                        if *focus {
                            r.request_focus();
                            if r.has_focus() {
                                *focus = false;
                            }
                        }
                        if !err.is_empty() {
                            ui.small(egui::RichText::new(err.as_str()).color(egui::Color32::RED));
                        } else if let Some((note, _)) = &self.lock_note {
                            ui.small(egui::RichText::new(note.as_str()).color(egui::Color32::GRAY));
                        }
                        // 锁定态也能一键断开全部远程桌面(无需解锁)
                        if ui
                            .small_button("关闭远程")
                            .on_hover_text("强制结束本机全部远程桌面(mstsc)进程, 含手动打开的")
                            .clicked()
                        {
                            self.kill_remote();
                        }
                        if ui.small_button("×").clicked() {
                            want_close = true;
                        }
                    });
                    let (_, drag_bot) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), 4.0),
                        egui::Sense::drag(),
                    );
                    want_drag |= drag_bot.dragged();
                });
                if want_drag {
                    ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                }
                if want_close || esc {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                if !enter {
                    return true;
                }
                let mut pw = std::mem::take(&mut **pw);
                wipe_secret_edit_states(ctx); // 撤销历史里留着输过的密码(含输错的)
                dbg_log(&format!("unlock submit pw_len={}", pw.chars().count()));
                if pw.is_empty() {
                    *err = "请输入密码".into();
                    return true;
                }
                let gate = std::fs::read(vault::vault_dir().join(".gatekey")).unwrap_or_default();
                dbg_log(&format!("gate read {} bytes, check={}", gate.len(),
                                 vault::check_gate_blob(&gate, &pw)));
                if vault::check_gate_blob(&gate, &pw) {
                    self.set_session_pw(Zeroizing::new(pw));
                    self.unlocked = true;
                    self.refresh_files();
                    self.set_status("已解锁");
                    false
                } else {
                    pw.zeroize();
                    *err = "密码错误".into();
                    true
                }
            }
            Modal::Setup { pw, pw2, err, has_files, verifying, focus } => {
                let enter = ctx.input(|i| i.key_pressed(egui::Key::Enter));
                let esc = ctx.input(|i| i.key_pressed(egui::Key::Escape));
                let mut click_submit = false;
                let mut want_close = false;
                let mut want_drag = false;
                egui::CentralPanel::default().show(ctx, |ui| {
                    let (_, drag) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), 4.0),
                        egui::Sense::drag(),
                    );
                    want_drag = drag.dragged();
                    if *has_files {
                        ui.label("建议与你现有密文的主密码一致（会验证能否打开它们）");
                    } else {
                        ui.label("这个密码是唯一密钥，忘了无法找回");
                    }
                    ui.horizontal(|ui| {
                        let r = ui.add(
                            egui::TextEdit::singleline(&mut **pw)
                                .password(true)
                                .desired_width(ui.available_width() - 30.0)
                                .id(egui::Id::new("setup_pw")),
                        );
                        if *focus {
                            r.request_focus();
                            if r.has_focus() {
                                *focus = false;
                            }
                        }
                        if ui.small_button("×").clicked() {
                            want_close = true;
                        }
                    });
                    if !*has_files {
                        ui.add(
                            egui::TextEdit::singleline(&mut **pw2)
                                .password(true)
                                .desired_width(f32::INFINITY)
                                .hint_text("确认密码")
                                .id(egui::Id::new("setup_pw2")),
                        );
                    }
                    // Align::Min(贴顶): with_layout 的子区拿到的是全部剩余高度,
                    // Center 会把按钮悬浮到剩余空间的垂直中部(截图实测偏差约39px)
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                        if ui.button(if *has_files { "验证并设置" } else { "设置" }).clicked() {
                            click_submit = true;
                        }
                        if *verifying {
                            ui.label("正在验证能否打开现有密文…");
                        } else if !err.is_empty() {
                            ui.small(egui::RichText::new(err.as_str()).color(egui::Color32::RED));
                        }
                    });
                    let (_, drag_bot) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), 4.0),
                        egui::Sense::drag(),
                    );
                    want_drag |= drag_bot.dragged();
                });
                if want_drag {
                    ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                }
                if want_close || esc {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                if !(enter || click_submit) || *verifying {
                    return true;
                }
                if pw.is_empty() || (!*has_files && **pw != **pw2) {
                    *err = if pw.is_empty() { "密码不能为空" } else { "两次输入的密码不一致" }.into();
                    return true;
                }
                if pw.chars().count() < 8
                    && !yes_no("弱密码警告", "密码少于 8 位, 抗暴力破解能力弱。\n确定使用这个密码吗？")
                {
                    **pw = String::new();
                    **pw2 = String::new();
                    wipe_secret_edit_states(ctx);
                    return true;
                }
                if *has_files {
                    let pw_str = pw.to_string();
                    *verifying = true;
                    let tx = self.tx.clone();
                    let ctx2 = ctx.clone();
                    std::thread::spawn(move || {
                        let mut matched = false;
                        for name in vault::list_vault_files() {
                            let p = vault::vault_dir().join(name);
                            if let Ok(blob) = std::fs::read(&p) {
                                if crypto::decrypt_bytes(&blob, &pw_str).is_ok() {
                                    matched = true;
                                    break;
                                }
                            }
                        }
                        let _ = tx.send(Msg::SetupVerify(matched));
                        ctx2.request_repaint();
                    });
                    true
                } else {
                    self.finish_setup_with(std::mem::take(&mut **pw));
                    false
                }
            }
            _ => true, // 锁定态只有这两种表单
        }
    }

    /// 返回 false 表示弹窗关闭(不放回)。
    fn render_modal(&mut self, ctx: &egui::Context, modal: &mut Modal) -> bool {
        match modal {
            // 解锁/首次设置不再以弹窗呈现: 锁定态直接渲染为独立小窗(show_lock_window)
            Modal::Unlock { .. } | Modal::Setup { .. } => false,
            Modal::AskPw { purpose, pw, pw2, err, focus } => {
                let mut submit = false;
                let mut close = false;
                let title = purpose.title();
                let confirm = purpose.needs_confirm();
                egui::Window::new(title)
                    .fixed_size([360.0, 200.0])
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .collapsible(false)
                    .resizable(false)
                    .order(egui::Order::Foreground)
                    .show(ctx, |ui| {
                        let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                        let r = ui.add(
                            egui::TextEdit::singleline(&mut **pw)
                                .password(true)
                                .desired_width(320.0)
                                .id(egui::Id::new("askpw_pw")),
                        );
                        if *focus {
                            r.request_focus();
                            if r.has_focus() {
                                *focus = false;
                            }
                        }
                        if confirm {
                            ui.add(
                                egui::TextEdit::singleline(&mut **pw2)
                                    .password(true)
                                    .desired_width(320.0)
                                    .hint_text("确认密码")
                                    .id(egui::Id::new("askpw_pw2")),
                            );
                        }
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            if enter || ui.button("确定").clicked() {
                                submit = true;
                            }
                            if ui.button("取消").clicked() {
                                close = true;
                            }
                        });
                        if !err.is_empty() {
                            ui.small(egui::RichText::new(err.clone()).color(egui::Color32::RED));
                        }
                    });
                if close {
                    self.set_status("已取消");
                    return false;
                }
                if submit {
                    if pw.is_empty() || (confirm && **pw != **pw2) {
                        *err = if pw.is_empty() { "密码不能为空" } else { "两次输入的密码不一致" }.into();
                        return true;
                    }
                    if confirm
                        && pw.chars().count() < 8
                        && !yes_no("弱密码警告", "密码少于 8 位, 抗暴力破解能力弱。\n确定使用这个密码吗？")
                    {
                        **pw = String::new();
                        **pw2 = String::new();
                        return true;
                    }
                    let purpose = purpose.clone();
                    let pw = Zeroizing::new(std::mem::take(&mut **pw));
                    **pw2 = String::new();
                    wipe_secret_edit_states(ctx);
                    self.apply_ask_pw(purpose, pw);
                    false
                } else {
                    true
                }
            }
            Modal::TextIn { kind, buf, focus } => {
                let mut submit = false;
                let mut close = false;
                let title = match kind {
                    TextInKind::EncryptText => "输入要加密的文本（如一条密码 / IP 列表）",
                    TextInKind::EncryptB64 => "输入要加密的文本（生成可粘贴的密文字符串）",
                    TextInKind::DecryptB64 => "粘贴 Base64 密文字符串",
                };
                egui::Window::new(title)
                    .fixed_size([540.0, 300.0])
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .collapsible(false)
                    .resizable(false)
                    .order(egui::Order::Foreground)
                    .show(ctx, |ui| {
                        let r = ui.add(
                            egui::TextEdit::multiline(buf)
                                .desired_width(f32::INFINITY)
                                .font(egui::TextStyle::Monospace)
                                .id(egui::Id::new("textin_buf")),
                        );
                        if *focus {
                            r.request_focus();
                            if r.has_focus() {
                                *focus = false;
                            }
                        }
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            if ui.button("确定").clicked() {
                                submit = true;
                            }
                            if ui.button("取消").clicked() {
                                close = true;
                            }
                        });
                    });
                if close {
                    self.set_status("已取消");
                    return false;
                }
                if submit {
                    let content = std::mem::take(buf);
                    wipe_secret_edit_states(ctx); // 待加密明文的撤销历史
                    let kind = *kind;
                    if content.trim().is_empty() {
                        error_box("错误", "内容不能为空");
                        return true;
                    }
                    match kind {
                        TextInKind::DecryptB64 => match crypto::paste_to_blob(&content) {
                            Ok(blob) => {
                                self.start_decrypt_b64(blob);
                                false
                            }
                            Err(e) => {
                                error_box("解密失败", &e.0);
                                self.set_status("解密失败");
                                true
                            }
                        },
                        TextInKind::EncryptB64 => {
                            self.run_encrypt_b64(content);
                            false
                        }
                        TextInKind::EncryptText => {
                            self.run_encrypt_text(content);
                            false
                        }
                    }
                } else {
                    true
                }
            }
            Modal::Rdp { ip, user, pw, remember, profiles, sel, profiles_ok, err, focus } => {
                let mut submit = false;
                let mut close = false;
                egui::Window::new("远程桌面连接")
                    .fixed_size([430.0, 400.0])
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .collapsible(false)
                    .resizable(false)
                    .order(egui::Order::Foreground)
                    .show(ctx, |ui| {
                        ui.label("已保存连接（双击直接连接）");
                        egui::ScrollArea::vertical().max_height(96.0).show(ui, |ui| {
                            for i in 0..profiles.len() {
                                let label = format!("{} · {}", profiles[i].ip, profiles[i].username);
                                let r = ui.selectable_label(*sel == Some(i), label);
                                if r.clicked() {
                                    *sel = Some(i);
                                }
                                if r.double_clicked() {
                                    let p = &profiles[i];
                                    *ip = p.ip.clone();
                                    *user = p.username.clone();
                                    *pw = Zeroizing::new(p.password.clone());
                                    submit = true;
                                }
                            }
                        });
                        if ui.button("删除所选").clicked() {
                            if let Some(i) = *sel {
                                profiles.remove(i);
                                *sel = None;
                            }
                        }
                        ui.add_space(4.0);
                        egui::Grid::new("rdp_fields").num_columns(2).show(ui, |ui| {
                            ui.label("服务器地址");
                            let r = ui.add(
                                egui::TextEdit::singleline(ip)
                                    .desired_width(250.0)
                                    .id(egui::Id::new("rdp_ip")),
                            );
                            if *focus {
                                r.request_focus();
                                if r.has_focus() {
                                    *focus = false;
                                }
                            }
                            ui.end_row();
                            ui.label("用户名 (可选)");
                            ui.add(
                                egui::TextEdit::singleline(user)
                                    .desired_width(250.0)
                                    .id(egui::Id::new("rdp_user")),
                            );
                            ui.end_row();
                            ui.label("密码");
                            ui.add(
                                egui::TextEdit::singleline(&mut **pw)
                                    .password(true)
                                    .desired_width(250.0)
                                    .id(egui::Id::new("rdp_pw")),
                            );
                            ui.end_row();
                        });
                        ui.checkbox(remember, "记住这个连接（加密保存到保险箱）");
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            if ui.button("连接").clicked() {
                                submit = true;
                            }
                            if ui.button("取消").clicked() {
                                close = true;
                            }
                        });
                        if !err.is_empty() {
                            ui.small(egui::RichText::new(err.clone()).color(egui::Color32::RED));
                        }
                    });
                if close || submit {
                    // 对话框里可能删除过连接: 取消也保留删除结果(错密码时不覆盖)
                    if self.session_pw.is_some() && *profiles_ok {
                        let _ = vault::save_profiles(profiles, self.session_pw.as_ref().unwrap());
                    }
                }
                if close {
                    return false;
                }
                if submit {
                    let ip = ip.trim().to_string();
                    let user_s = user.trim().to_string();
                    let pw_s = std::mem::take(&mut **pw);
                    wipe_secret_edit_states(ctx);
                    if ip.is_empty() || pw_s.is_empty() {
                        *err = if ip.is_empty() { "请填写服务器地址" } else { "请填写密码" }.into();
                        return true;
                    }
                    if rdp::has_control_chars(&ip) || rdp::has_control_chars(&user_s) {
                        *err = "地址/用户名包含控制字符（换行等），请检查是否粘贴了多行内容".into();
                        return true;
                    }
                    let remember = *remember;
                    self.run_rdp(ip, user_s, pw_s, remember);
                    false
                } else {
                    true
                }
            }
            Modal::ChangePw { ask_old, old, new, new2, err, focus } => {
                let mut submit = false;
                let mut close = false;
                egui::Window::new("更改加密密码")
                    .fixed_size([360.0, 240.0])
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .collapsible(false)
                    .resizable(false)
                    .order(egui::Order::Foreground)
                    .show(ctx, |ui| {
                        let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if *ask_old {
                            let r = ui.add(
                                egui::TextEdit::singleline(&mut **old)
                                    .password(true)
                                    .desired_width(320.0)
                                    .hint_text("当前密码")
                                    .id(egui::Id::new("cpw_old")),
                            );
                            if *focus {
                                r.request_focus();
                                if r.has_focus() {
                                    *focus = false;
                                }
                            }
                        }
                        ui.add(
                            egui::TextEdit::singleline(&mut **new)
                                .password(true)
                                .desired_width(320.0)
                                .hint_text("新密码")
                                .id(egui::Id::new("cpw_new")),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut **new2)
                                .password(true)
                                .desired_width(320.0)
                                .hint_text("确认新密码")
                                .id(egui::Id::new("cpw_new2")),
                        );
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            if enter || ui.button("更改").clicked() {
                                submit = true;
                            }
                            let r = ui.button("取消");
                            if r.clicked() {
                                close = true;
                            }
                            if win::dbg_enabled() {
                                self.e2e_rects.insert("cpw_cancel".into(), r.rect);
                            }
                        });
                        if !err.is_empty() {
                            ui.small(egui::RichText::new(err.clone()).color(egui::Color32::RED));
                        }
                    });
                if close {
                    return false;
                }
                if submit {
                    let old_s = if *ask_old {
                        std::mem::take(&mut **old)
                    } else {
                        self.cached_pw().map(|p| p.to_string()).unwrap_or_default()
                    };
                    let new_s = std::mem::take(&mut **new);
                    let new2_s = std::mem::take(&mut **new2);
                    wipe_secret_edit_states(ctx);
                    let e = if *ask_old && old_s.is_empty() {
                        Some("请输入当前密码")
                    } else if new_s.is_empty() {
                        Some("请输入新密码")
                    } else if new_s != new2_s {
                        Some("两次输入的新密码不一致")
                    } else if !old_s.is_empty() && new_s == old_s {
                        Some("新密码与当前密码相同")
                    } else {
                        None
                    };
                    if let Some(e) = e {
                        *err = e.into();
                        return true;
                    }
                    if new_s.chars().count() < 8
                        && !yes_no("弱密码警告", "新密码少于 8 位, 抗暴力破解能力弱。\n确定使用这个密码吗？")
                    {
                        return true;
                    }
                    self.run_change_pw(Zeroizing::new(old_s), Zeroizing::new(new_s));
                    false
                } else {
                    true
                }
            }
            Modal::Rename { target, name, err, focus } => {
                let mut submit = false;
                let mut close = false;
                egui::Window::new("重命名")
                    .fixed_size([360.0, 160.0])
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .collapsible(false)
                    .resizable(false)
                    .order(egui::Order::Foreground)
                    .show(ctx, |ui| {
                        let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                        let r = ui.add(
                            egui::TextEdit::singleline(name)
                                .desired_width(320.0)
                                .id(egui::Id::new("rename_name")),
                        );
                        if *focus {
                            r.request_focus();
                            if r.has_focus() {
                                *focus = false;
                            }
                        }
                        ui.small("无需 .enc 后缀");
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            if enter || ui.button("重命名").clicked() {
                                submit = true;
                            }
                            if ui.button("取消").clicked() {
                                close = true;
                            }
                        });
                        if !err.is_empty() {
                            ui.small(egui::RichText::new(err.clone()).color(egui::Color32::RED));
                        }
                    });
                if close {
                    return false;
                }
                if submit {
                    let new = name.trim().to_string();
                    let old = target.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                    let old_stem = old.trim_end_matches(".enc");
                    if new.is_empty() || new == old_stem {
                        return false;
                    }
                    if new.starts_with('.') {
                        // 列表会隐藏点开头的条目, 改成这种名字等于把文件"藏没"
                        *err = "名称不能以“.”开头（改完会从列表里消失）".into();
                        return true;
                    }
                    if new.chars().any(|c| "\\/:*?\"<>|".contains(c)) {
                        *err = "名称不能包含：\\ / : * ? \" < > |".into();
                        return true;
                    }
                    let dst = target.parent().unwrap().join(format!("{}.enc", new));
                    if dst.exists() {
                        *err = format!("「{}」已存在", new);
                        return true;
                    }
                    match std::fs::rename(target, &dst) {
                        Ok(()) => {
                            self.refresh_files();
                            self.set_status(format!("已重命名为：{}", new));
                            false
                        }
                        Err(e) => {
                            *err = e.to_string();
                            true
                        }
                    }
                } else {
                    true
                }
            }
        }
    }

    fn finish_setup_with(&mut self, pw: String) {
        wipe_secret_edit_states(&self.ctx);
        let gate = vault::vault_dir().join(".gatekey");
        let _ = crypto::write_atomic(&gate, &vault::make_gate_blob(&pw));
        self.set_session_pw(Zeroizing::new(pw));
        self.unlocked = true;
        self.refresh_files();
        self.set_status("已设置主密码");
    }

    fn apply_ask_pw(&mut self, purpose: AskPw, pw: Zeroizing<String>) {
        self.set_session_pw(Zeroizing::new(pw.to_string()));
        match purpose {
            AskPw::View(path) => self.start_view(&path),
            AskPw::DecryptB64(blob) => self.start_decrypt_b64(blob),
            AskPw::EncryptFiles(paths) => self.run_encrypt_files(paths, pw),
            AskPw::EncryptText(content) => self.finish_encrypt_text(content, pw),
            AskPw::Restore(path) => self.start_restore(&path),
        }
    }
}

/// 解密 + 错误分流: 读文件失败 → 红色错误提示(占用/移动/权限都不是密码问题,
/// 归并成 WrongPw 会造成"输入正确密码也循环要密码"); 解密失败才重问密码。
fn decrypt_and_report(
    tx: &Sender<Msg>,
    ctx: &egui::Context,
    purpose: AskPw,
    pw: &str,
    on_ok: impl FnOnce(&[u8]) -> Msg,
) {
    let blob = match &purpose {
        AskPw::View(p) | AskPw::Restore(p) => match std::fs::read(p) {
            Ok(b) => b,
            Err(e) => {
                let _ = tx.send(Msg::Error(format!(
                    "读取「{}」失败：{}\n（文件被其他程序占用，或已被移动/删除？）",
                    p.display(),
                    e
                )));
                ctx.request_repaint();
                return;
            }
        },
        _ => purpose_blob(&purpose),
    };
    match crypto::decrypt_bytes(&blob, pw) {
        Ok(plain) => {
            let _ = tx.send(on_ok(&plain));
        }
        Err(_) => {
            let _ = tx.send(Msg::WrongPw(purpose));
        }
    }
    ctx.request_repaint();
}

fn purpose_blob(purpose: &AskPw) -> Vec<u8> {
    match purpose {
        AskPw::DecryptB64(b) => b.clone(),
        _ => vec![],
    }
}

/// 列表显示名: 去掉 .enc 后缀, 大小写不敏感(手工改出的大写 .ENC 也能剥)。
fn strip_enc(name: &str) -> &str {
    if name.len() >= 4 && name[name.len() - 4..].eq_ignore_ascii_case(".enc") {
        &name[..name.len() - 4]
    } else {
        name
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
    if data.len() >= 2 && data.len() % 2 == 0 {
        let units: Vec<u16> = data.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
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
            cp: u32, flags: u32, src: *const u8, srclen: i32, dst: *mut u16, dstlen: i32,
        ) -> i32;
    }
    const CP_GBK: u32 = 936;
    const MB_ERR_INVALID_CHARS: u32 = 0x8;
    unsafe {
        let n = MultiByteToWideChar(CP_GBK, MB_ERR_INVALID_CHARS, data.as_ptr(), data.len() as i32, std::ptr::null_mut(), 0);
        if n <= 0 {
            return None;
        }
        let mut buf = vec![0u16; n as usize];
        let n2 = MultiByteToWideChar(CP_GBK, MB_ERR_INVALID_CHARS, data.as_ptr(), data.len() as i32, buf.as_mut_ptr(), n);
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

    /// 擦除清单与界面代码保持同步: 每个 id 都必须真的被某个输入框使用,
    /// 防止改界面时清单悄悄失效(或写错字)。
    #[test]
    fn secret_edit_ids_used_in_ui_code() {
        let src = include_str!("gui.rs");
        for id in SECRET_EDIT_IDS {
            let pat = format!("egui::Id::new(\"{}\")", id);
            assert!(src.contains(&pat), "清单里的 id 未在界面代码中使用: {}", id);
        }
    }
}
