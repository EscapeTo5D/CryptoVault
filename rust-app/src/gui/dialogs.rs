//! 居中弹窗统一处理焦点、取消和敏感输入的撤销历史。
use super::*;
use egui::{Key, RichText, Ui};

fn buttons(ui: &mut Ui, label: &str, err: &str) -> (bool, egui::Response) {
    if !err.is_empty() {
        ui.colored_label(theme::ERROR, err);
    }
    ui.add_space(4.);
    ui.horizontal(|ui| {
        let submit = ui
            .add_sized(
                [116., 34.],
                egui::Button::new(RichText::new(label).color(theme::WHITE)).fill(theme::BLUE),
            )
            .clicked();
        let cancel = ui.add_sized([76., 34.], egui::Button::new("取消"));
        (submit, cancel)
    })
    .inner
}

impl VaultApp {
    pub(super) fn show_modal(&mut self, ctx: &egui::Context) {
        let Some(mut modal) = self.modal.take() else {
            return;
        };
        let keep = egui::Modal::new(egui::Id::new("modal_mask"))
            .backdrop_color(egui::Color32::from_rgba_unmultiplied(15, 31, 60, 95))
            .show(ctx, |ui| self.render_modal(ui, &mut modal))
            .inner;
        if keep {
            self.modal = Some(modal);
        } else {
            wipe_secret_edit_states(ctx);
        }
    }

    fn render_modal(&mut self, ui: &mut Ui, modal: &mut Modal) -> bool {
        let enter = ui.input(|i| i.key_pressed(Key::Enter));
        let escape = ui.input(|i| i.key_pressed(Key::Escape));
        ui.set_width(365.);
        match modal {
            Modal::Guard(form) => {
                let Some(pw) = self.session_pw.as_deref() else {
                    return false;
                };
                match form.show(ui, pw) {
                    guard_form::Decision::Wait => true,
                    guard_form::Decision::Cancel => false,
                    guard_form::Decision::Apply(enable) => {
                        let dir = vault::vault_dir();
                        match attempts::configure(&dir, pw, self.key.as_deref(), enable) {
                            Ok(()) => {
                                self.guard = attempts::inspect(&dir);
                                self.set_status(if enable {
                                    "解锁保护已开启，第 5 次输错将永久删除密文和连接记录"
                                } else {
                                    "解锁保护已关闭"
                                });
                                false
                            }
                            Err(reason) => {
                                form.reject(reason);
                                wipe_secret_edit_states(&self.ctx);
                                true
                            }
                        }
                    }
                }
            }
            Modal::Security(config) => {
                ui.set_width(490.);
                match config.show(ui, false, self.key.is_some()) {
                    security::Decision::Wait => true,
                    security::Decision::Cancel => false,
                    security::Decision::Submit(config) => {
                        self.upgrade(config);
                        false
                    }
                }
            }
            Modal::AskPw {
                purpose,
                profile,
                keyfile,
                pw,
                err,
                focus,
            } => {
                ui.heading(if profile.is_some() {
                    "打开其他增强密文"
                } else {
                    "输入文件密码"
                });
                if let Some(p) = profile {
                    security::select_key(ui, keyfile, false, err);
                    if p.hardware() {
                        ui.colored_label(theme::MUTED, "还需配套 YubiKey，闪烁时请触摸");
                    }
                }
                let r = theme::password(ui, pw, "askpw_pw", "仅用于本次解密");
                theme::focus_once(&r, focus);
                let (submit, cancel) = buttons(ui, "解密", err);
                if cancel.clicked() || escape {
                    self.set_status("已取消");
                    return false;
                }
                if submit || enter {
                    if pw.is_empty() {
                        *err = "请输入密码".into();
                        *focus = true;
                        return true;
                    }
                    if profile.is_some() && keyfile.is_none() {
                        *err = "请选择配套的密钥文件".into();
                        return true;
                    }
                    if let Some(request) = purpose.take() {
                        self.open_with(request, std::mem::take(pw), (*profile).zip(keyfile.take()));
                    }
                    false
                } else {
                    true
                }
            }
            Modal::TextIn {
                kind,
                name,
                buf,
                err,
                focus,
            } => {
                ui.set_width(500.);
                let (title, hint, button) = match kind {
                    TextInKind::EncryptText => {
                        ("加密文本", "输入要保存为加密文件的内容", "保存密文")
                    }
                    TextInKind::EncryptB64 => (
                        "Base64 加密",
                        "输入要加密的内容，生成可复制的 Base64 密文",
                        "加密并复制",
                    ),
                    TextInKind::DecryptB64 => ("Base64 解密", "粘贴 Base64 密文", "解密并复制"),
                };
                ui.heading(title);
                let secure = self.key.is_some();
                let button = match (*kind, secure) {
                    (TextInKind::EncryptB64, true) => "生成密文",
                    (TextInKind::DecryptB64, true) => "解密预览",
                    _ => button,
                };
                if secure && *kind == TextInKind::EncryptText {
                    ui.add(
                        egui::TextEdit::singleline(name)
                            .id(egui::Id::new("textin_filename"))
                            .hint_text("加密文件名")
                            .desired_width(f32::INFINITY)
                            .margin(6),
                    );
                }
                let shortcut = ctrl_pressed(ui.ctx(), Key::Enter);
                egui::ScrollArea::vertical()
                    .max_height(if secure { 176. } else { 216. })
                    .show(ui, |ui| {
                        let r = ui.add(
                            egui::TextEdit::multiline(&mut **buf)
                                .desired_width(f32::INFINITY)
                                .desired_rows(10)
                                .margin(10)
                                .id(egui::Id::new("textin_buf"))
                                .font(egui::TextStyle::Monospace)
                                .hint_text(hint),
                        );
                        theme::focus_once(&r, focus);
                        if r.changed() {
                            err.clear();
                        }
                    });
                ui.small("Ctrl+Enter 提交，Esc 取消");
                let (submit, cancel) = buttons(ui, button, err);
                if cancel.clicked() || escape {
                    self.set_status("已取消");
                    return false;
                }
                if !submit && !shortcut {
                    return true;
                }
                if buf.trim().is_empty() {
                    *err = "内容不能为空".into();
                    *focus = true;
                    return true;
                }
                if *kind == TextInKind::DecryptB64 {
                    match crypto::paste_to_blob(buf) {
                        Ok(blob) => {
                            if let Some(pw) = self.session_pw.clone() {
                                self.start_open(OpenRequest::DecryptB64(blob), pw);
                            }
                        }
                        Err(e) => {
                            *err = e.to_string();
                            *focus = true;
                            return true;
                        }
                    }
                } else {
                    let dst = if secure && *kind == TextInKind::EncryptText {
                        if let Err(e) = enhanced::validate_name(name) {
                            *err = e;
                            return true;
                        }
                        let filename = match enhanced::random_filename() {
                            Ok(n) => n,
                            Err(e) => {
                                *err = e;
                                return true;
                            }
                        };
                        Some(vault::enc_path(&filename))
                    } else if *kind == TextInKind::EncryptText {
                        let Some(path) = FileDialog::new()
                            .set_title("保存密文文件")
                            .set_directory(vault::vault_dir())
                            .set_file_name("加密文本.enc")
                            .add_filter("加密文件 (*.enc)", &["enc"])
                            .save_file()
                        else {
                            *focus = true;
                            return true;
                        };
                        let name = path.file_name().unwrap_or_default().to_string_lossy();
                        if name.starts_with('.') || !vault::has_enc_extension(&name) {
                            *err = "请保存为 .enc 文件，名称不能以点开头".into();
                            return true;
                        }
                        Some(path)
                    } else {
                        None
                    };
                    self.encrypt_text(std::mem::take(buf), dst, std::mem::take(name));
                }
                false
            }
            Modal::Rdp {
                ip,
                user,
                pw,
                remember,
                profiles,
                sel,
                profiles_ok,
                profiles_changed,
                err,
                focus,
            } => {
                let mut submit = false;
                let mut close = escape;
                ui.set_width(426.);
                ui.heading("远程桌面连接");
                ui.label("已保存连接（双击直接连接）");
                egui::ScrollArea::vertical()
                    .max_height(76.0)
                    .show(ui, |ui| {
                        for (i, profile) in profiles.iter().enumerate() {
                            let label = format!("{} · {}", profile.ip, profile.username);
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
                        *profiles_changed = true;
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
                    theme::focus_once(&r, focus);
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
                    ui.colored_label(theme::ERROR, err.as_str());
                }
                if (close || submit) && *profiles_changed {
                    // 对话框里可能删除过连接: 取消也保留删除结果(错密码时不覆盖)
                    if let Some(pw) = self.session_pw.as_ref().filter(|_| *profiles_ok) {
                        if let Err(e) = vault::save_profiles(profiles, pw, self.key.as_deref()) {
                            error_box("无法保存连接记录", &e.to_string());
                        }
                    }
                }
                if close {
                    return false;
                }
                if submit {
                    let ip = ip.trim().to_string();
                    let user_s = user.trim().to_string();
                    if ip.is_empty() || pw.is_empty() {
                        *err = if ip.is_empty() {
                            "请填写服务器地址"
                        } else {
                            "请填写密码"
                        }
                        .into();
                        return true;
                    }
                    if rdp::has_control_chars(&ip) || rdp::has_control_chars(&user_s) {
                        *err = "地址/用户名包含控制字符（换行等），请检查是否粘贴了多行内容".into();
                        return true;
                    }
                    let remember = *remember;
                    self.run_rdp(ip, user_s, std::mem::take(&mut **pw), remember);
                    false
                } else {
                    true
                }
            }
            Modal::ChangePw {
                new,
                new2,
                err,
                focus,
            } => {
                ui.heading("修改主密码");
                ui.colored_label(theme::MUTED, "可用当前主密码打开的文件将一起更新。");
                let r = theme::password(ui, new, "cpw_new", "新密码");
                theme::focus_once(&r, focus);
                let second = theme::password(ui, new2, "cpw_new2", "确认新密码");
                let (submit, cancel) = buttons(ui, "修改密码", err);
                if win::dbg_enabled() {
                    self.e2e_rects.insert("cpw_cancel", cancel.rect);
                }
                if cancel.clicked() || escape {
                    return false;
                }
                if enter && r.lost_focus() && new2.is_empty() {
                    second.request_focus();
                    return true;
                }
                if !submit && !enter {
                    return true;
                }
                let Some(old) = self.session_pw.clone() else {
                    return false;
                };
                if new.is_empty() {
                    *err = "请输入新密码".into();
                } else if !crypto::passwords_match(new, new2) {
                    *err = "两次输入的新密码不一致".into();
                } else if crypto::passwords_match(&old, new) {
                    *err = "新密码与当前密码相同".into();
                } else if confirm_password_length(new) {
                    self.run_change_pw(old, std::mem::take(new));
                    return false;
                }
                true
            }
            Modal::Rename {
                target,
                name,
                err,
                focus,
            } => {
                ui.heading("重命名文件");
                let r = ui.add(
                    egui::TextEdit::singleline(name)
                        .id(egui::Id::new("rename_name"))
                        .desired_width(f32::INFINITY)
                        .margin(8),
                );
                theme::focus_once(&r, focus);
                ui.colored_label(theme::MUTED, "无需添加 .enc 后缀");
                let (submit, cancel) = buttons(ui, "重命名", err);
                if cancel.clicked() || escape {
                    return false;
                }
                if !enter && !submit {
                    return true;
                }
                let new = name.trim().to_string();
                if enhanced::is_enhanced(target) {
                    let Some(key) = self.key.clone() else {
                        *err = "请在对应的增强保险箱中重命名".into();
                        return true;
                    };
                    if let Err(e) = enhanced::validate_name(&new) {
                        *err = e;
                        return true;
                    }
                    let path = target.clone();
                    self.preview = None;
                    self.set_status("正在更新加密文件名…");
                    self.file_job(move |tx, _| {
                        let msg = match enhanced::rename_file(&key, &path, &new) {
                            Ok(()) => {
                                let _ = tx.send(Msg::FilesChanged);
                                Msg::Status("已更新加密文件名".into())
                            }
                            Err(e) => Msg::Error(e),
                        };
                        let _ = tx.send(msg);
                    });
                    return false;
                }
                let old = target
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let old_stem = vault::strip_enc(&old);
                if new.is_empty() {
                    *err = "请输入文件名".into();
                    return true;
                }
                if new == old_stem {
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
                let filename = format!("{new}.enc");
                let dst = target.with_file_name(&filename);
                if dst.exists() {
                    *err = format!("「{}」已存在", new);
                    return true;
                }
                match std::fs::rename(target, &dst) {
                    Ok(()) => {
                        self.preview = None;
                        self.refresh_files();
                        self.files.select_name(&filename);
                        self.set_status(format!("已重命名为：{}", new));
                        false
                    }
                    Err(e) => {
                        *err = e.to_string();
                        true
                    }
                }
            }
        }
    }
}
