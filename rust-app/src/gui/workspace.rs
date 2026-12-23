//! 解锁后的文件列表、操作栏与预览区。
use super::*;
use egui::{
    vec2, Align, Align2, Color32, FontId, Frame, Layout, Margin, Rect, RichText, Sense, Stroke,
    StrokeKind, Ui, Vec2,
};
use theme::{
    action, icon, symbol, Icon, Tone, BG, BLUE, GOLD, INK, LINE, MUTED, NAVY, PALE, WHITE,
};

#[derive(Default)]
pub(super) struct FileList {
    names: Vec<String>,
    labels: Vec<String>,
    visible: Vec<usize>,
    selected: Option<usize>,
    search: String,
}

impl FileList {
    fn selection(&self) -> Option<&str> {
        self.selected
            .and_then(|i| self.names.get(i))
            .map(String::as_str)
    }

    pub fn refresh(&mut self, key: Option<&enhanced::Key>) {
        let names = vault::list_vault_files();
        let Some(key) = key else {
            self.replace(names);
            return;
        };
        let dir = vault::vault_dir();
        let mut entries: Vec<_> = names
            .into_iter()
            .map(|name| {
                let path = dir.join(&name);
                let label = if enhanced::is_enhanced(&path) {
                    enhanced::metadata(key, &path)
                        .unwrap_or_else(|_| format!("外部或损坏 · {}", vault::strip_enc(&name)))
                } else {
                    format!("普通模式 · {}", vault::strip_enc(&name))
                };
                (label, name)
            })
            .collect();
        entries.sort_unstable();
        let (labels, names) = entries.into_iter().unzip();
        self.labels = labels;
        self.update_names(names);
    }

    pub fn replace(&mut self, names: Vec<String>) {
        self.labels = names
            .iter()
            .map(|n| vault::strip_enc(n).to_owned())
            .collect();
        self.update_names(names);
    }

    fn selected_label(&self) -> Option<&str> {
        self.selected
            .and_then(|i| self.labels.get(i))
            .map(String::as_str)
    }

    fn update_names(&mut self, names: Vec<String>) {
        self.selected = self
            .selection()
            .and_then(|name| names.iter().position(|n| n == name));
        self.names = names;
        self.filter();
    }

    fn filter(&mut self) {
        let query = self.search.trim().to_lowercase();
        self.visible.clear();
        self.visible
            .extend(self.labels.iter().enumerate().filter_map(|(i, name)| {
                (query.is_empty() || name.to_lowercase().contains(&query)).then_some(i)
            }));
        self.selected = self
            .selected
            .filter(|i| self.visible.binary_search(i).is_ok());
    }

    pub fn select_name(&mut self, name: &str) {
        self.selected = self
            .visible
            .iter()
            .copied()
            .find(|&i| self.names[i] == name);
    }
}

#[derive(Clone, Copy)]
enum FileAction {
    View,
    Restore,
    Copy,
    Rename,
    Locate,
    Delete,
}

fn file_menu(ui: &mut Ui, secure: bool) -> Option<FileAction> {
    use FileAction::*;
    ui.set_min_width(148.);
    for (label, cmd) in [
        (
            if secure {
                "查看内容"
            } else {
                "查看并复制"
            },
            View,
        ),
        ("还原文件…", Restore),
        ("复制密文到…", Copy),
        ("重命名…", Rename),
        ("打开所在文件夹", Locate),
        ("删除密文", Delete),
    ] {
        let text = if matches!(cmd, Delete) {
            ui.separator();
            RichText::new(label).color(theme::ERROR)
        } else {
            RichText::new(label)
        };
        if ui.button(text).clicked() {
            ui.close_menu();
            return Some(cmd);
        }
    }
    None
}

fn divider(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(1., 20.), Sense::hover());
    ui.painter().rect_filled(rect, 0, color);
}

fn caption(ui: &mut Ui, size: Vec2, text: RichText) -> egui::Response {
    ui.allocate_ui_with_layout(size, Layout::left_to_right(Align::Center), |ui| {
        ui.add(egui::Label::new(text).truncate())
    })
    .inner
}

impl VaultApp {
    pub(super) fn workspace(&mut self, ctx: &egui::Context) {
        let available = self.modal.is_none() && !self.processing();
        let find = available && ctrl_pressed(ctx, egui::Key::F);
        if available && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::F5)) {
            self.refresh_files();
        }
        let mut lock = false;
        egui::TopBottomPanel::top("app_header")
            .show_separator_line(false)
            .frame(
                Frame::new()
                    .fill(NAVY)
                    .inner_margin(Margin::symmetric(20, 13)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    theme::brand(ui);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        lock = action(ui, Icon::Lock, "立即上锁", Tone::Gold, [112., 36.])
                            .on_hover_text("立即上锁  Ctrl+L")
                            .clicked();
                        ui.add_space(4.);
                        divider(ui, Color32::from_white_alpha(65));
                        ui.add_enabled_ui(available, |ui| {
                            let (caption, hint) = match self.key.as_deref() {
                                Some(key) if key.profile.needs_upgrade() => (
                                    "增强可升级",
                                    "备份并升级到 SecretStream。升级前，新文件仍沿用原格式。",
                                ),
                                Some(_) => ("增强已启用", "SecretStream · 密钥与备份设置"),
                                None => (
                                    "增强安全",
                                    "普通模式新密文使用 SecretStream。启用增强模式后还需要独立密钥文件。",
                                ),
                            };
                            if action(ui, Icon::Lock, caption, Tone::Inverse, [108., 34.])
                                .on_hover_text(hint)
                                .clicked()
                            {
                                self.open_security();
                            }
                        });
                        if self.key.is_none() {
                            ui.add_enabled_ui(available, |ui| {
                                let r =
                                    action(ui, Icon::Key, "修改密码", Tone::Inverse, [96., 34.]);
                                if win::dbg_enabled() {
                                    self.e2e_rects.insert("btn_change_pw", r.rect);
                                }
                                if r.clicked() {
                                    self.on_change_pw_open();
                                }
                            });
                        }
                        if action(ui, Icon::Disconnect, "关闭远程", Tone::Inverse, [96., 34.])
                            .on_hover_text(REMOTE_WARNING)
                            .clicked()
                        {
                            self.kill_remote();
                        }
                        ui.add_enabled_ui(
                            available && !self.rdp_busy.load(Ordering::SeqCst),
                            |ui| {
                                if action(ui, Icon::Monitor, "远程桌面", Tone::Inverse, [96., 34.])
                                    .clicked()
                                {
                                    self.on_rdp_open();
                                }
                            },
                        );
                    });
                });
            });
        if lock {
            self.lock_now();
            return;
        }
        self.status_bar(ctx);
        let width = (ctx.screen_rect().width() * 0.29).clamp(222., 320.);
        let mut command = None;
        egui::SidePanel::left("files")
            .exact_width(width)
            .resizable(false)
            .frame(
                Frame::new()
                    .fill(WHITE)
                    .inner_margin(Margin::symmetric(14, 16)),
            )
            .show(ctx, |ui| {
                ui.add_enabled_ui(available, |ui| {
                    ui.set_min_size(ui.available_size());
                    command = self.sidebar(ui, find);
                });
            });

        egui::CentralPanel::default()
            .frame(Frame::new().fill(BG).inner_margin(Margin::same(18)))
            .show(ctx, |ui| {
                ui.add_enabled_ui(available, |ui| {
                    ui.set_min_size(ui.available_size());
                    self.toolbar(ui);
                    ui.add_space(8.);
                    Frame::new()
                        .fill(WHITE)
                        .corner_radius(12)
                        .stroke(Stroke::new(1.0_f32, LINE))
                        .inner_margin(Margin::symmetric(16, 12))
                        .show(ui, |ui| {
                            ui.set_min_size(ui.available_size());
                            command = self.preview_panel(ui).or(command);
                        });
                });
            });
        if let Some(cmd) = command {
            self.file_action(cmd);
        }
        if available && ctx.input(|i| !i.raw.hovered_files.is_empty()) {
            let p = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::new("drop"),
            ));
            let rect = ctx.screen_rect();
            p.rect_filled(rect, 0, Color32::from_rgba_unmultiplied(23, 51, 101, 222));
            p.rect_stroke(
                rect.shrink(18.),
                12,
                Stroke::new(2.0_f32, GOLD),
                StrokeKind::Inside,
            );
            p.text(
                rect.center(),
                Align2::CENTER_CENTER,
                "松开鼠标，加密文件",
                theme::heading(22.),
                WHITE,
            );
        }
    }

    fn status_bar(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("status")
            .frame(
                Frame::new()
                    .fill(WHITE)
                    .inner_margin(Margin::symmetric(18, 6)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if !self.session_lock.available() {
                        ui.colored_label(theme::ERROR, "锁屏联动不可用");
                    }
                    if self.processing() {
                        ui.add(egui::Spinner::new().size(14.).color(BLUE));
                    } else {
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(10.), Sense::hover());
                        ui.painter()
                            .circle_filled(r.center(), 4., Color32::from_rgb(31, 151, 121));
                    }
                    let room = if self.clip_clear_at.is_some() {
                        573.
                    } else {
                        410.
                    };
                    let w = (ui.available_width() - room).max(100.);
                    caption(
                        ui,
                        vec2(w, 24.),
                        RichText::new(&self.status).color(MUTED).size(13.),
                    )
                    .on_hover_text(&self.status);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let secs = self.lock_seconds;
                        let duration = if secs.is_multiple_of(60) {
                            format!("{} 分钟", secs / 60)
                        } else {
                            format!("{secs} 秒")
                        };
                        ui.label(
                            RichText::new(format!("闲置 {duration} 自动上锁"))
                                .color(MUTED)
                                .size(13.),
                        );
                        symbol(ui, Icon::Clock, MUTED);
                        divider(ui, LINE);
                        floating::toggle(ui, &mut self.floating.enabled, false);
                        divider(ui, LINE);
                        let enabled = self.guard.remaining().is_some();
                        let (label, color) = match self.guard {
                            attempts::View::Off => ("解锁保护", BLUE),
                            attempts::View::Suspended => ("保护已暂停", theme::ERROR),
                            attempts::View::Armed { .. } => ("自动删除已开启", theme::ERROR),
                        };
                        if ui
                            .add_enabled(
                                !self.processing() && self.modal.is_none(),
                                egui::Button::new(RichText::new(label).size(13.).color(color))
                                    .frame(false),
                            )
                            .on_hover_text("设置连续输错主密码后的暂停和自动删除")
                            .clicked()
                        {
                            self.modal = Some(Modal::Guard(guard_form::GuardForm::new(enabled)));
                        }
                        if let Some(deadline) = self.clip_clear_at {
                            divider(ui, LINE);
                            let left =
                                deadline.saturating_duration_since(Instant::now()).as_secs() + 1;
                            ui.label(
                                RichText::new(format!("剪贴板 {left} 秒后清除"))
                                    .color(BLUE)
                                    .size(13.),
                            );
                        }
                    });
                });
            });
    }

    fn sidebar(&mut self, ui: &mut Ui, find: bool) -> Option<FileAction> {
        ui.horizontal(|ui| {
            ui.add_space(2.);
            ui.label(theme::title("加密文件", 17.));
            ui.colored_label(MUTED, self.files.names.len().to_string());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if action(ui, Icon::Refresh, "", Tone::Quiet, [28., 28.])
                    .on_hover_text("刷新列表  F5")
                    .clicked()
                {
                    self.refresh_files();
                }
                if action(ui, Icon::Folder, "", Tone::Quiet, [28., 28.])
                    .on_hover_text("打开加密文件夹")
                    .clicked()
                {
                    let _ = std::process::Command::new(explorer_path())
                        .arg(vault::vault_dir())
                        .spawn();
                }
            });
        });

        let files = &mut self.files;
        let search = ui.add(
            egui::TextEdit::singleline(&mut files.search)
                .id(egui::Id::new("file_search"))
                .desired_width(f32::INFINITY)
                .margin(Margin {
                    left: 34,
                    right: 28,
                    top: 8,
                    bottom: 8,
                })
                .hint_text("搜索文件名"),
        );
        // egui 0.31 的 TextEdit 响应矩形仅包住文字，图标放在输入框内边距中。
        icon(
            ui.painter(),
            search.rect.left_center() - vec2(17., 0.),
            Icon::Search,
            MUTED,
        );
        if find {
            search.request_focus();
        }
        let mut reset = false;
        if !files.search.is_empty() {
            let center = search.rect.right_center() + vec2(13., 0.);
            let clear = ui.interact(
                Rect::from_center_size(center, Vec2::splat(24.)),
                ui.id().with("clear_search"),
                Sense::click(),
            );
            icon(
                ui.painter(),
                center,
                Icon::Close,
                if clear.hovered() { BLUE } else { MUTED },
            );
            reset = clear.on_hover_text("清除搜索").clicked();
        }
        if reset {
            files.search.clear();
            search.request_focus();
        }
        if reset || search.changed() {
            files.filter();
        }
        let mut command = None;
        if search.lost_focus()
            && ui.input(|i| i.key_pressed(egui::Key::Enter))
            && files.visible.len() == 1
        {
            files.selected = files.visible.first().copied();
            command = Some(FileAction::View);
        }
        ui.add_space(4.);
        if files.visible.is_empty() {
            ui.add_space(18.);
            ui.vertical_centered(|ui| {
                ui.colored_label(
                    MUTED,
                    if files.names.is_empty() {
                        "暂无加密文件"
                    } else {
                        "没有匹配的文件"
                    },
                );
                if !files.names.is_empty() && ui.link("清除搜索").clicked() {
                    files.search.clear();
                    files.filter();
                }
            });
        } else {
            ui.spacing_mut().item_spacing.y = 3.;
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show_rows(ui, 42., files.visible.len(), |ui, range| {
                    for row in range {
                        let idx = files.visible[row];
                        let name = &files.names[idx];
                        let selected = files.selected == Some(idx);
                        let (rect, _) = ui.allocate_exact_size(
                            vec2(ui.available_width() - 4., 42.),
                            Sense::hover(),
                        );
                        let r = ui.interact(rect, ui.id().with(name), Sense::click());
                        let color = if selected { BLUE } else { INK };
                        let p = ui.painter();
                        if selected || r.hovered() || r.has_focus() {
                            p.rect_filled(rect, 7, if selected { PALE } else { BG });
                        }
                        if r.has_focus() {
                            p.rect_stroke(rect, 7, Stroke::new(1.0_f32, BLUE), StrokeKind::Inside);
                        }
                        icon(
                            p,
                            rect.left_center() + vec2(20., 0.),
                            Icon::Text,
                            if selected { BLUE } else { MUTED },
                        );
                        let label = files.labels[idx].as_str();
                        let galley = egui::WidgetText::from(RichText::new(label).color(color))
                            .into_galley(
                                ui,
                                Some(egui::TextWrapMode::Truncate),
                                rect.width() - 54.,
                                egui::TextStyle::Body,
                            );
                        let truncated = galley.elided;
                        p.galley(
                            rect.left_center() + vec2(40., -galley.size().y / 2.),
                            galley,
                            color,
                        );
                        if r.clicked() || r.secondary_clicked() {
                            if !selected || self.preview.as_ref().is_some_and(|p| p.title != label)
                            {
                                self.preview = None;
                            }
                            files.selected = Some(idx);
                        }
                        if r.double_clicked() {
                            command = Some(FileAction::View);
                        }
                        r.context_menu(|ui| {
                            command = file_menu(ui, self.key.is_some()).or(command);
                        });
                        if truncated {
                            r.on_hover_text(label);
                        }
                    }
                });
        }
        command
    }

    fn toolbar(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            let w = ((ui.available_width() - 33.) / 4.).min(156.);
            if action(ui, Icon::Upload, "加密文件", Tone::Primary, [w, 38.])
                .on_hover_text("选择一个或多个文件，也可以直接拖入")
                .clicked()
            {
                self.on_encrypt_file();
            }
            let mut text_button = |ui: &mut Ui, glyph, label, kind| {
                if action(ui, glyph, label, Tone::Normal, [w, 38.]).clicked() {
                    self.modal = Some(Modal::TextIn {
                        kind,
                        name: "加密文本.txt".into(),
                        buf: Default::default(),
                        err: String::new(),
                        focus: true,
                    });
                }
            };
            text_button(ui, Icon::Text, "加密文本", TextInKind::EncryptText);
            divider(ui, LINE);
            text_button(ui, Icon::Encode, "Base64 加密", TextInKind::EncryptB64);
            text_button(ui, Icon::Decode, "Base64 解密", TextInKind::DecryptB64);
        });
    }

    fn preview_panel(&mut self, ui: &mut Ui) -> Option<FileAction> {
        let mut command = None;
        let mut clear = false;
        let mut copy = false;
        ui.horizontal(|ui| {
            symbol(ui, Icon::Preview, MUTED);
            let label = self
                .preview
                .as_ref()
                .map_or("内容预览", |p| p.title.as_str());
            let width = ui.available_width() - if self.preview.is_some() { 172. } else { 0. };
            caption(ui, vec2(width, 30.), theme::title(label, 16.)).on_hover_text(label);
            if self.preview.is_some() {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    clear = action(ui, Icon::Clear, "清空", Tone::Quiet, [72., 30.])
                        .on_hover_text("清空预览和本次复制的剪贴板内容")
                        .clicked();
                    copy = action(ui, Icon::Copy, "复制", Tone::Normal, [76., 30.]).clicked();
                });
            }
        });
        ui.separator();
        if clear {
            self.preview = None;
            self.clip_clear_if_secret();
            self.set_status("已清空预览");
        }
        if copy {
            self.copy_preview();
        }
        if let Some(preview) = &self.preview {
            egui::ScrollArea::vertical()
                .id_salt("content")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(preview.content.as_str())
                                .monospace()
                                .color(INK),
                        )
                        .wrap()
                        .selectable(false),
                    );
                });
        } else {
            let selected = self.files.selected_label();
            let empty = self.files.names.is_empty();
            let center = ui.available_rect_before_wrap().center();
            let p = ui.painter();
            vault_illustration(
                p,
                center - vec2(0., if selected.is_some() { 54. } else { 30. }),
            );
            let title = selected.unwrap_or(if empty {
                "拖入文件即可加密"
            } else {
                "选择文件以查看内容"
            });
            let galley = egui::WidgetText::from(theme::title(title, 19.)).into_galley(
                ui,
                Some(egui::TextWrapMode::Truncate),
                ui.available_width() - 10.,
                egui::TextStyle::Heading,
            );
            let offset = if selected.is_some() { 12. } else { 44. };
            p.galley(center + vec2(-galley.size().x / 2., offset), galley, INK);
            let hint = if selected.is_some() {
                if self.key.is_some() {
                    "增强模式下仅预览，需手动复制"
                } else {
                    "查看时会将明文复制到剪贴板"
                }
            } else if empty {
                "也可以点击「加密文件」或「加密文本」开始"
            } else {
                if self.key.is_some() {
                    "双击左侧文件查看内容，右键管理文件"
                } else {
                    "双击左侧文件查看并复制，右键管理文件"
                }
            };
            p.text(
                center + vec2(0., offset + 46.),
                Align2::CENTER_CENTER,
                hint,
                FontId::proportional(14.),
                MUTED,
            );
            if selected.is_some() {
                let rect = Rect::from_center_size(center + vec2(0., 105.), vec2(260., 38.));
                ui.scope_builder(
                    egui::UiBuilder::new()
                        .max_rect(rect)
                        .layout(Layout::left_to_right(Align::Center)),
                    |ui| {
                        if action(
                            ui,
                            Icon::Preview,
                            if self.key.is_some() {
                                "查看内容"
                            } else {
                                "查看并复制"
                            },
                            Tone::Primary,
                            [134., 38.],
                        )
                        .clicked()
                        {
                            command = Some(FileAction::View);
                        }
                        if action(ui, Icon::Restore, "还原文件", Tone::Normal, [118., 38.])
                            .clicked()
                        {
                            command = Some(FileAction::Restore);
                        }
                    },
                );
            }
        }
        command
    }

    fn file_action(&mut self, cmd: FileAction) {
        let Some(name) = self.files.selection().map(str::to_owned) else {
            return;
        };
        let path = vault::enc_path(&name);
        let label = self.files.selected_label().unwrap_or_default().to_owned();
        match cmd {
            FileAction::View | FileAction::Restore => {
                if let Some(pw) = self.session_pw.clone() {
                    let request = if matches!(cmd, FileAction::View) {
                        OpenRequest::View(path)
                    } else {
                        OpenRequest::Restore(path)
                    };
                    self.start_open(request, pw);
                }
            }
            FileAction::Copy => self.copy_enc_to(&path),
            FileAction::Rename => {
                self.modal = Some(Modal::Rename {
                    target: path.clone(),
                    name: if enhanced::is_enhanced(&path) {
                        label
                    } else {
                        vault::strip_enc(&name).to_string()
                    },
                    err: String::new(),
                    focus: true,
                });
            }
            FileAction::Locate => {
                let _ = std::process::Command::new(explorer_path())
                    .args(["/select,", &path.to_string_lossy()])
                    .spawn();
            }
            FileAction::Delete => self.delete_enc(&path, &label),
        }
    }
}

/// 保险箱门上的三辐转盘与顶部品牌标记共用金色。
fn vault_illustration(p: &egui::Painter, c: egui::Pos2) {
    let box_at = |x, y, w, h| Rect::from_center_size(c + vec2(x, y), vec2(w, h));
    let steel = Color32::from_rgb(128, 166, 230);
    p.circle_filled(c, 61., BG);
    p.rect_filled(box_at(0., 44., 124., 5.), 3, PALE);
    for x in [-32., 32.] {
        p.rect_filled(box_at(x, 40., 13., 10.), 3, NAVY);
    }
    p.rect_filled(box_at(0., 1., 104., 82.), 14, NAVY);
    p.rect_filled(box_at(-3., -2., 99., 78.), 13, BLUE);
    p.rect(
        box_at(-3., -2., 81., 60.),
        8,
        PALE,
        Stroke::new(2.0_f32, NAVY),
        StrokeKind::Inside,
    );
    for y in [-19., 15.] {
        p.rect(
            box_at(-43., y, 9., 15.),
            3,
            WHITE,
            Stroke::new(1.8_f32, NAVY),
            StrokeKind::Inside,
        );
    }
    let dial = c + vec2(-4., -2.);
    p.circle_filled(dial + vec2(1.5, 2.), 22., steel);
    p.circle(dial, 21., WHITE, Stroke::new(2.0_f32, NAVY));
    for i in 0..12 {
        let axis = Vec2::angled(i as f32 * std::f32::consts::TAU / 12.);
        p.line_segment(
            [dial + axis * 15., dial + axis * 18.],
            Stroke::new(1.3_f32, steel),
        );
        if i % 4 == 1 {
            p.line_segment([dial, dial + axis * 12.], Stroke::new(3.0_f32, NAVY));
            p.circle_filled(dial + axis * 12., 2.5, NAVY);
        }
    }
    p.circle(dial, 5.8, GOLD, Stroke::new(2.0_f32, NAVY));
    for (dx, dy, r) in [(-69., -19., 5.), (63., -34., 7.), (72., 14., 3.)] {
        let a = c + vec2(dx, dy);
        p.line_segment(
            [a - vec2(r, 0.), a + vec2(r, 0.)],
            Stroke::new(2.0_f32, GOLD),
        );
        p.line_segment(
            [a - vec2(0., r), a + vec2(0., r)],
            Stroke::new(2.0_f32, GOLD),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 直接向 egui 帧传入事件，测试时不移动系统光标或接触真实保险箱。
    fn render(app: &mut VaultApp, events: Vec<egui::Event>) -> egui::FullOutput {
        let ctx = app.ctx.clone();
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, MAIN_MIN.into())),
            events,
            ..Default::default()
        };
        ctx.run(input, |ctx| {
            app.workspace(ctx);
            app.show_modal(ctx);
        })
    }

    fn click_label(app: &mut VaultApp, label: &str) {
        let output = render(app, vec![]);
        let pos = output
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == label => {
                    Some(t.pos + t.galley.size() / 2.)
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("未找到 {label}"));
        assert!(
            pos.x < MAIN_MIN[0] && pos.y < MAIN_MIN[1],
            "{label} 超出窗口"
        );
        click_at(app, pos);
    }

    fn click_at(app: &mut VaultApp, pos: egui::Pos2) {
        for pressed in [true, false] {
            render(
                app,
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
        }
    }

    #[test]
    fn floating_button_toggle_is_reachable_at_minimum_width() {
        let ctx = egui::Context::default();
        let mut app = VaultApp::new(&ctx, GateMode::Unlock);
        app.gate = None;
        assert!(app.floating.enabled);
        click_label(&mut app, "悬浮球");
        assert!(!app.floating.enabled);
        app.lock_now();
        assert!(!app.floating.enabled);
    }

    #[test]
    fn rdp_username_uses_system_input_for_english_and_chinese() {
        let ctx = egui::Context::default();
        let mut app = VaultApp::new(&ctx, GateMode::Unlock);
        app.gate = None;
        render(&mut app, vec![]);
        click_label(&mut app, "远程桌面");
        render(&mut app, vec![]);
        let frame = render(&mut app, vec![egui::Event::Paste("example.invalid".into())]);
        assert!(frame.platform_output.ime.is_some(), "地址框保留系统输入法");

        let field = |name| {
            ctx.read_response(egui::Id::new(name))
                .unwrap()
                .rect
                .center()
        };
        click_at(&mut app, field("rdp_user"));
        let frame = render(&mut app, vec![]);
        assert!(ctx.memory(|m| m.has_focus(egui::Id::new("rdp_user"))));
        assert!(
            frame.platform_output.ime.is_some(),
            "用户名框保留系统输入法"
        );
        render(&mut app, vec![egui::Event::Text("Abc".into())]);
        render(&mut app, vec![egui::Event::Paste("123".into())]);

        use egui::{Event::Ime, ImeEvent};
        render(
            &mut app,
            vec![Ime(ImeEvent::Enabled), Ime(ImeEvent::Preedit("ce".into()))],
        );
        render(
            &mut app,
            vec![Ime(ImeEvent::Commit("测".into())), Ime(ImeEvent::Disabled)],
        );
        render(&mut app, vec![egui::Event::Text("Z".into())]);
        click_at(&mut app, field("rdp_pw"));
        assert!(render(&mut app, vec![]).platform_output.ime.is_some());
        assert!(matches!(&app.modal, Some(Modal::Rdp {ip, user, pw, ..})
            if ip == "example.invalid" && user == "Abc123测Z" && pw.is_empty()));
        click_label(&mut app, "取消");
        assert!(app.modal.is_none());
    }

    #[test]
    fn select_search_and_cancel_text_at_minimum_size() {
        let ctx = egui::Context::default();
        let mut app = VaultApp::new(&ctx, GateMode::Unlock);
        app.gate = None;
        app.files
            .replace(vec!["one.txt.enc".into(), "笔记.txt.enc".into()]);
        render(&mut app, vec![]);
        click_label(&mut app, "笔记.txt");
        assert_eq!(app.files.selection(), Some("笔记.txt.enc"));
        let key = |key, modifiers| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        };
        render(&mut app, vec![key(egui::Key::F, egui::Modifiers::CTRL)]);
        render(&mut app, vec![egui::Event::Text("ONE".into())]);
        assert_eq!(app.files.visible, [0]);
        assert!(app.files.selection().is_none());
        click_label(&mut app, "加密文本");
        render(&mut app, vec![]);
        render(&mut app, vec![egui::Event::Text("sample".into())]);
        assert!(matches!(&app.modal,Some(Modal::TextIn{buf,..}) if buf.as_str()=="sample"));
        click_label(&mut app, "取消");
        assert!(app.modal.is_none());
        assert!(ctx
            .data_mut(|d| d
                .get_temp::<egui::widgets::text_edit::TextEditState>(egui::Id::new("textin_buf")))
            .is_none());
        click_label(&mut app, "修改密码");
        render(&mut app, vec![]);
        assert!(matches!(app.modal, Some(Modal::ChangePw { .. })));
        assert!(ctx.memory(|m| m.has_focus(egui::Id::new("cpw_new"))));
        click_label(&mut app, "取消");
        assert!(app.modal.is_none());
        click_label(&mut app, "立即上锁");
        assert!(app.gate.is_some() && app.files.names.is_empty());
    }

    #[test]
    fn protection_settings_are_reachable_and_cancel_without_changes() {
        let ctx = egui::Context::default();
        let mut app = VaultApp::new(&ctx, GateMode::Unlock);
        app.gate = None;
        app.session_pw = Some(Zeroizing::new("test session".into()));
        render(&mut app, vec![]);
        click_label(&mut app, "解锁保护");
        render(&mut app, vec![]);
        assert!(matches!(app.modal, Some(Modal::Guard(_))));
        click_label(&mut app, "取消");
        assert!(app.modal.is_none());
        assert_eq!(app.guard, attempts::View::Off);
    }

    #[test]
    fn enhanced_form_and_rotation_can_cancel_at_minimum_size() {
        let ctx = egui::Context::default();
        let mut app = VaultApp::new(&ctx, GateMode::Unlock);
        app.gate = None;
        for (label, submit) in [("增强安全", "备份并升级"), ("增强已启用", "备份并更新")]
        {
            render(&mut app, vec![]);
            click_label(&mut app, label);
            render(&mut app, vec![]);
            assert!(matches!(app.modal, Some(Modal::Security(_))));
            click_label(&mut app, submit);
            assert!(matches!(app.modal, Some(Modal::Security(_))));
            click_label(&mut app, "取消");
            assert!(app.modal.is_none());
            app.key = Some(Arc::new(enhanced::test_key(4)));
        }
        app.lock_now();
        assert!(app.key.is_none());
        assert!(matches!(
            app.gate.as_ref().map(|g| g.mode),
            Some(GateMode::Enhanced(_))
        ));
    }

    #[test]
    fn previous_enhanced_versions_offer_upgrade_and_keep_session_on_cancel() {
        let ctx = egui::Context::default();
        let mut app = VaultApp::new(&ctx, GateMode::Unlock);
        app.gate = None;
        for revision in [1, 2, 3] {
            let mut header = [0u8; 39];
            header[..4].copy_from_slice(enhanced::MAGIC);
            header[4..7].copy_from_slice(&[revision, 1, 0]);
            let mut key = enhanced::test_key(7);
            key.profile = Profile::parse(&header).unwrap();
            let session = Arc::new(key);
            app.key = Some(session.clone());
            render(&mut app, vec![]);
            click_label(&mut app, "增强可升级");
            render(&mut app, vec![]);
            let frame = render(&mut app, vec![]);
            assert!(frame.shapes.iter().any(|s| {
                matches!(&s.shape, egui::Shape::Text(t) if t.galley.text().contains("升级至 ENC4 v4 · SecretStream"))
            }));
            click_label(&mut app, "取消");
            assert!(app.modal.is_none());
            assert!(Arc::ptr_eq(app.key.as_ref().unwrap(), &session));
        }
    }

    #[test]
    fn filtering_and_refresh_preserve_identity() {
        let mut f = FileList::default();
        f.replace(vec!["A.enc".into(), "笔记.TXT.enc".into()]);
        f.selected = Some(1);
        f.search = "  笔记.txt ".into();
        f.filter();
        assert_eq!(f.visible, [1]);
        f.replace(vec!["笔记.TXT.enc".into()]);
        assert_eq!(f.selected, Some(0));
        f.replace(vec!["其他.enc".into()]);
        assert!(f.visible.is_empty() && f.selection().is_none());
    }
}
