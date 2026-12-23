//! 锁定小窗与首次设置共用布局。验证期间只允许一个后台请求。
use super::security::{Decision, Enrollment};
use super::*;
use egui::{Align, Layout};
use std::io::Write;
use theme::{action, Icon, Tone};

fn install_gate(dir: &Path, blob: &[u8]) -> Result<(), String> {
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(|e| e.to_string())?;
    tmp.write_all(blob)
        .and_then(|_| tmp.as_file().sync_all())
        .map_err(|e| e.to_string())?;
    tmp.persist_noclobber(dir.join(".gatekey"))
        .map_err(|_| "主密码保存失败，请检查权限或重新打开程序")?;
    Ok(())
}

fn create_enhanced(dir: &Path, config: Enrollment) -> Result<Credentials, String> {
    if vault::has_vault_files(dir) || dir.join(vault::PROFILES_FILE).exists() {
        return Err("已有密文或连接记录，请恢复原验证文件".into());
    }
    let key = config.derive(dir)?;
    install_gate(
        dir,
        &enhanced::seal(&key, Kind::Gate, "", vault::GATE_MARKER)?,
    )?;
    Ok((config.password, Some(key)))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GateMode {
    Unlock,
    Setup,
    Existing,
    Enhanced(Profile),
    NewEnhanced,
}

impl GateMode {
    pub fn detect() -> Self {
        Self::detect_in(&vault::vault_dir())
    }

    fn detect_in(dir: &Path) -> Self {
        let gate = dir.join(".gatekey");
        if gate.exists() {
            Profile::from_file(&gate)
                .map(Self::Enhanced)
                .unwrap_or(Self::Unlock)
        } else if vault::has_vault_files(dir) || dir.join(vault::PROFILES_FILE).exists() {
            Profile::from_file(&dir.join(vault::PROFILES_FILE))
                .ok()
                .or_else(|| {
                    vault::list_vault_files_in(dir)
                        .iter()
                        .find_map(|n| Profile::from_file(&dir.join(n)).ok())
                })
                .map(Self::Enhanced)
                .unwrap_or(Self::Existing)
        } else {
            Self::Setup
        }
    }

    pub fn window(self) -> (&'static str, [f32; 2]) {
        match self {
            Self::NewEnhanced => ("设置增强安全模式", [510., 464.]),
            Self::Enhanced(_) => ("解锁增强保险箱", [462., 314.]),
            Self::Unlock => ("输入主密码解锁加密保险箱", [420., 242.]),
            Self::Setup => ("设置主密码", [420., 302.]),
            Self::Existing => ("设置主密码", [420., 256.]),
        }
    }

    #[cfg(test)]
    fn verify(
        self,
        dir: &Path,
        pw: &str,
        keyfile: Option<&Path>,
    ) -> Result<Option<ActiveKey>, String> {
        self.verify_shown(dir, pw, keyfile, attempts::inspect(dir))
    }

    fn verify_shown(
        self,
        dir: &Path,
        pw: &str,
        keyfile: Option<&Path>,
        shown: attempts::View,
    ) -> Result<Option<ActiveKey>, String> {
        let gate = dir.join(".gatekey");
        if shown.seconds() > 0 {
            return Err("暂停解锁中，请稍后重试".into());
        }
        if let Self::Enhanced(profile) = self {
            let keyfile = keyfile.ok_or("请选择密钥文件")?;
            enhanced::check_keyfile(keyfile, dir)?;
            let key = Arc::new(profile.unlock(pw, keyfile)?);
            if gate.try_exists().map_err(|e| e.to_string())? {
                attempts::check(dir, pw, Some(&key), shown)?;
            } else {
                let valid = vault::list_vault_files_in(dir)
                    .into_iter()
                    .any(|n| enhanced::verify_file(&key, &dir.join(n)).is_ok())
                    || std::fs::read(dir.join(vault::PROFILES_FILE))
                        .is_ok_and(|blob| enhanced::open(&key, Kind::Profiles, &blob).is_ok());
                if !valid {
                    return Err("无法验证已有密文，请检查密码和密钥".into());
                }
                install_gate(
                    dir,
                    &enhanced::seal(&key, Kind::Gate, "", vault::GATE_MARKER)?,
                )?;
            }
            return Ok(Some(key));
        }
        if self == Self::Unlock {
            attempts::check(dir, pw, None, shown)?;
            return Ok(None);
        }
        if self == Self::NewEnhanced {
            return Err("请先完成增强模式设置".into());
        }
        if self == Self::Existing {
            let mut verified = false;
            let mut read_error = None;
            for name in vault::list_vault_files_in(dir)
                .into_iter()
                .chain(std::iter::once(vault::PROFILES_FILE.to_owned()))
            {
                let kind = if name == vault::PROFILES_FILE {
                    Kind::Profiles
                } else {
                    Kind::File
                };
                match crypto::verify_matching(&dir.join(&name), pw, kind) {
                    Ok(true) => {
                        verified = true;
                        break;
                    }
                    Ok(false) => {}
                    Err(crypto::CryptoError::Io(e))
                        if kind == Kind::Profiles && e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(crypto::CryptoError::Io(e)) => read_error = Some(e),
                    Err(e) => return Err(e.into()),
                }
            }
            if !verified {
                if let Some(e) = read_error {
                    return Err(format!("读取已有密文失败：{e}"));
                }
                return Err("无法打开已有密文，请检查主密码".into());
            }
        }
        if gate.exists() {
            return Err("主密码已在其他窗口设置，请重新打开程序".into());
        }
        install_gate(dir, &vault::make_gate_blob(pw)?)?;
        Ok(None)
    }
}

pub(super) struct Gate {
    pub mode: GateMode,
    protection: Option<attempts::View>,
    pw: Zeroizing<String>,
    confirm: Zeroizing<String>,
    error: String,
    focus: bool,
    busy: bool,
    keyfile: Option<PathBuf>,
    config: Option<SecurityForm>,
}

impl Gate {
    pub fn new(mode: GateMode) -> Self {
        Self {
            mode,
            protection: None,
            pw: Default::default(),
            confirm: Default::default(),
            error: String::new(),
            focus: true,
            busy: false,
            keyfile: None,
            config: (mode == GateMode::NewEnhanced).then(|| SecurityForm::new(None)),
        }
    }

    pub fn reject(&mut self, reason: String) {
        dbg_log("unlock rejected");
        self.protection = None;
        self.error = reason;
        self.focus = true;
        self.busy = false;
    }

    pub(super) fn focus_unlock(&mut self) {
        if matches!(self.mode, GateMode::Unlock | GateMode::Enhanced(_)) {
            self.focus = true;
        }
    }

    pub fn show(
        &mut self,
        ctx: &egui::Context,
        note: Option<&str>,
        changing: bool,
        floating_enabled: &mut bool,
    ) -> (bool, bool, Option<Enrollment>) {
        let mut close = self.config.is_none() && ctx.input(|i| i.key_pressed(egui::Key::Escape));
        let enter = ctx.input(|i| i.key_pressed(egui::Key::Enter));
        let mut submit = false;
        let mut disconnect = false;
        let unlock = matches!(self.mode, GateMode::Unlock | GateMode::Enhanced(_));
        let mut switch = false;
        let mut enrollment = None;
        let setup = self.mode == GateMode::Setup;
        let protection = self.protection.unwrap_or_default();
        let wait = protection.seconds();
        if wait > 0 {
            self.error.clear();
        }
        let disabled = self.busy || changing || wait > 0;
        let countdown = format!("连续输错 3 次，{wait} 秒后可再次尝试");
        egui::TopBottomPanel::top("gate_header")
            .frame(
                egui::Frame::new()
                    .fill(theme::NAVY)
                    .inner_margin(egui::Margin::symmetric(18, 10)),
            )
            .show_separator_line(false)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let mut drag = ui.max_rect();
                    drag.max.x -= 166.;
                    drag.max.y = drag.min.y + 34.;
                    if ui
                        .interact(drag, ui.id().with("drag"), egui::Sense::drag())
                        .drag_started()
                    {
                        ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                    }
                    theme::brand(ui);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        close |= action(ui, Icon::Close, "", Tone::Inverse, [30., 30.])
                            .on_hover_text("退出  Esc")
                            .clicked();
                        if action(ui, Icon::Minimize, "", Tone::Inverse, [30., 30.])
                            .on_hover_text("最小化")
                            .clicked()
                        {
                            self.focus_unlock();
                            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                        }
                        let enabled = *floating_enabled;
                        floating::toggle(ui, floating_enabled, true);
                        if enabled != *floating_enabled {
                            self.focus_unlock();
                        }
                    });
                });
            });
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(theme::WHITE)
                    .inner_margin(egui::Margin::symmetric(24, 16)),
            )
            .show(ctx, |ui| {
                if let Some(config) = &mut self.config {
                    if disabled {
                        ui.add_space(80.);
                        ui.vertical_centered(|ui| {
                            ui.spinner();
                            ui.label("正在生成增强密钥，若 YubiKey 闪烁请触摸");
                        });
                    } else {
                        match config.show(ui, true, false) {
                            Decision::Wait => {}
                            Decision::Cancel => switch = true,
                            Decision::Submit(c) => enrollment = Some(c),
                        }
                        if !self.error.is_empty() {
                            ui.colored_label(theme::ERROR, &self.error);
                        }
                    }
                    return;
                }
                ui.horizontal(|ui| {
                    ui.label(theme::title(
                        if unlock {
                            "解锁保险箱"
                        } else {
                            "设置主密码"
                        },
                        20.,
                    ));
                    if let Some(left) = protection.remaining() {
                        let color = if left == 1 {
                            theme::ERROR
                        } else {
                            theme::MUTED
                        };
                        ui.colored_label(color, format!("剩余 {left} 次尝试"));
                    }
                    if setup {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            switch = ui
                                .add_enabled(
                                    !disabled,
                                    egui::Button::new(
                                        egui::RichText::new("增强安全模式").color(theme::BLUE),
                                    ),
                                )
                                .clicked();
                        });
                    }
                    if unlock {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            disconnect =
                                action(ui, Icon::Disconnect, "关闭远程", Tone::Quiet, [94., 30.])
                                    .on_hover_text(REMOTE_WARNING)
                                    .clicked();
                        });
                    }
                });
                if !unlock {
                    ui.colored_label(
                        theme::MUTED,
                        if setup {
                            "请牢记主密码，忘记后无法找回。"
                        } else {
                            "检测到已有密文，请输入能打开它的密码。"
                        },
                    );
                } else {
                    ui.add_space(4.);
                }
                ui.add_enabled_ui(!disabled, |ui| {
                    let r = theme::password(
                        ui,
                        &mut self.pw,
                        if unlock { "unlock_pw" } else { "setup_pw" },
                        "输入主密码",
                    );
                    if self.focus && !disabled {
                        theme::focus_once(&r, &mut self.focus);
                        if !self.focus && unlock {
                            dbg_log("unlock ready");
                        }
                    }
                    if r.changed() {
                        self.error.clear();
                    }
                    let mut advance = false;
                    if setup {
                        let second =
                            theme::password(ui, &mut self.confirm, "setup_pw2", "再次输入主密码");
                        if second.changed() {
                            self.error.clear();
                        }
                        if enter && !self.pw.is_empty() && self.confirm.is_empty() && r.lost_focus()
                        {
                            second.request_focus();
                            advance = true;
                        }
                    }
                    if let GateMode::Enhanced(profile) = self.mode {
                        security::select_key(ui, &mut self.keyfile, false, &mut self.error);
                        let factors = if profile.hardware() {
                            "YubiKey 闪烁时请触摸"
                        } else {
                            "密钥文件"
                        };
                        let kdf = profile.kdf_label();
                        ui.small(format!("{kdf}  ·  {} GiB  ·  {factors}", profile.gib()));
                    }
                    let label = match self.mode {
                        GateMode::Enhanced(_) | GateMode::NewEnhanced => "解锁增强保险箱",
                        GateMode::Unlock => "解锁",
                        GateMode::Setup => "设置主密码",
                        GateMode::Existing => "验证并设置",
                    };
                    submit = action(
                        ui,
                        Icon::Lock,
                        if disabled { "请稍候…" } else { label },
                        Tone::Primary,
                        [ui.available_width(), 38.],
                    )
                    .clicked()
                        || (enter && !advance);
                });
                let (color, message) = if changing && !self.busy {
                    (theme::MUTED, "正在完成后台操作，请稍候")
                } else if self.busy {
                    (theme::BLUE, "正在验证主密码…")
                } else if wait > 0 {
                    (theme::ERROR, countdown.as_str())
                } else if !self.error.is_empty() {
                    (theme::ERROR, self.error.as_str())
                } else if protection == attempts::View::Suspended {
                    (theme::ERROR, "解锁保护已暂停，请解锁后重新设置")
                } else {
                    (
                        theme::MUTED,
                        note.unwrap_or(if unlock {
                            "按 Enter 解锁，Esc 退出"
                        } else {
                            "按 Enter 确认，Esc 退出"
                        }),
                    )
                };
                ui.vertical_centered(|ui| {
                    ui.small(egui::RichText::new(message).color(color));
                });
            });
        if close && !self.busy && !changing {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if switch {
            *self = Gate::new(if setup {
                GateMode::NewEnhanced
            } else {
                GateMode::Setup
            });
            wipe_secret_edit_states(ctx);
            ctx.request_repaint();
        }
        (
            submit && !close && !disabled && !switch,
            disconnect,
            enrollment,
        )
    }
}

impl VaultApp {
    pub(super) fn show_lock_window(&mut self, ctx: &egui::Context) {
        let Some(gate) = &mut self.gate else { return };
        if gate.protection.is_none()
            && matches!(gate.mode, GateMode::Unlock | GateMode::Enhanced(_))
        {
            gate.protection = Some(attempts::inspect(&vault::vault_dir()));
        }
        let (submit, disconnect, enrollment) = gate.show(
            ctx,
            self.lock_note.as_ref().map(|(s, _)| s.as_str()),
            self.pw_busy.load(Ordering::SeqCst) || self.file_busy.load(Ordering::SeqCst),
            &mut self.floating.enabled,
        );
        if disconnect {
            self.kill_remote();
            return;
        }
        if let Some(config) = enrollment {
            gate.busy = true;
            wipe_secret_edit_states(ctx);
            let busy = self.pw_busy.clone();
            busy.store(true, Ordering::SeqCst);
            self.spawn_op(move |tx, _| {
                let result = create_enhanced(&vault::vault_dir(), config);
                let _ = tx.send(Msg::GateResult(result));
                busy.store(false, Ordering::SeqCst);
            });
            return;
        }
        if !submit {
            return;
        }
        if gate.pw.is_empty()
            || (gate.mode == GateMode::Setup && !crypto::passwords_match(&gate.pw, &gate.confirm))
        {
            gate.error = if gate.pw.is_empty() {
                "请输入主密码"
            } else {
                "两次输入的密码不一致"
            }
            .into();
            gate.focus = true;
            return;
        }
        if matches!(gate.mode, GateMode::Enhanced(_)) && gate.keyfile.is_none() {
            gate.error = "请先选择密钥文件".into();
            return;
        }
        if matches!(gate.mode, GateMode::Setup | GateMode::Existing)
            && !confirm_password_length(&gate.pw)
        {
            gate.focus = true;
            return;
        }
        let mode = gate.mode;
        let shown = gate.protection.unwrap_or_default();
        let keyfile = gate.keyfile.clone();
        let pw = std::mem::take(&mut gate.pw);
        gate.confirm.zeroize();
        gate.error.clear();
        gate.busy = true;
        wipe_secret_edit_states(ctx);
        let busy = self.pw_busy.clone();
        busy.store(true, Ordering::SeqCst);
        self.spawn_op(move |tx, _| {
            let result = mode
                .verify_shown(&vault::vault_dir(), &pw, keyfile.as_deref(), shown)
                .map(|key| (pw, key));
            let _ = tx.send(Msg::GateResult(result));
            busy.store(false, Ordering::SeqCst);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn restoring_the_floating_button_keeps_unlock_input_ready() {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let mut gate = Gate::new(GateMode::Unlock);
        let mut enabled = false;
        let mut render = |events| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    GateMode::Unlock.window().1.into(),
                )),
                events,
                ..Default::default()
            };
            ctx.run(input, |ctx| {
                let (submit, disconnect, _) = gate.show(ctx, None, false, &mut enabled);
                assert!(!submit && !disconnect);
            })
        };
        let frame = render(vec![]);
        let pos = frame
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(t) if t.galley.text() == "悬浮球" => {
                    Some(t.pos + t.galley.size() / 2.)
                }
                _ => None,
            })
            .unwrap();
        for pressed in [true, false] {
            render(vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            ]);
        }
        assert!(enabled);
        assert!(ctx.memory(|m| m.has_focus(egui::Id::new("unlock_pw"))));
    }

    #[test]
    fn secretstream_label_fits_the_enhanced_unlock_window() {
        let ctx = egui::Context::default();
        theme::install(&ctx);
        let mode = GateMode::Enhanced(Profile::new(2, true).unwrap());
        let size = mode.window().1;
        let mut gate = Gate::new(mode);
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size.into())),
            ..Default::default()
        };
        let mut floating_enabled = true;
        let frame = ctx.run(input, |ctx| {
            gate.show(ctx, None, false, &mut floating_enabled);
        });
        let text = frame
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text().contains("SecretStream") => Some(t),
                _ => None,
            })
            .expect("解锁时应显示 SecretStream");
        assert!(text.galley.text().contains("YubiKey"));
        assert_eq!(text.galley.rows.len(), 1);
        assert!(text.pos.x + text.galley.size().x <= size[0]);
    }

    #[test]
    fn recovery_reports_unreadable_records_without_creating_a_gate() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join(vault::PROFILES_FILE)).unwrap();
        let result = GateMode::Existing.verify(dir.path(), "test", None);
        assert!(matches!(result, Err(e) if e.contains("读取已有密文失败")));
        assert!(!dir.path().join(".gatekey").exists());
    }

    #[test]
    fn standard_recovery_checks_the_record_kind_before_creating_a_gate() {
        let dir = tempfile::tempdir().unwrap();
        let profiles = dir.path().join(vault::PROFILES_FILE);
        let pw = "sample password";
        let seal = |kind| crypto::encrypt_kind(b"[]", pw, kind).unwrap();
        fs::write(&profiles, seal(Kind::File)).unwrap();
        let mode = GateMode::detect_in(dir.path());
        assert!(matches!(mode, GateMode::Existing));
        assert!(mode.verify(dir.path(), pw, None).is_err());
        assert!(!dir.path().join(".gatekey").exists());
        fs::write(profiles, seal(Kind::Profiles)).unwrap();
        assert!(mode.verify(dir.path(), pw, None).unwrap().is_none());
        assert!(dir.path().join(".gatekey").is_file());
    }

    #[test]
    fn upgrade_python_fixture_reopen_and_restore_both_formats() {
        vault::with_test_dir(|root| {
            let dir = root.join("vault");
            fs::create_dir(&dir).unwrap();
            let encoded = include_str!("../../test-vectors/vector2.hex").trim();
            let blob: Vec<u8> = (0..encoded.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&encoded[i..i + 2], 16).unwrap())
                .collect();
            let old_pw = "ascii-only-12345";
            let name = "样本.txt.enc";
            fs::write(dir.join(name), &blob).unwrap();
            let existing = GateMode::detect_in(&dir);
            assert!(matches!(existing, GateMode::Existing));
            assert!(existing.verify(&dir, old_pw, None).unwrap().is_none());
            let file = root.join("independent.cvkey");
            enhanced::generate_keyfile(&file, &dir).unwrap();
            let cfg = Enrollment {
                password: Zeroizing::new("new test password only 1048".into()),
                keyfile: file.clone(),
                backup: Some(root.into()),
                gib: 1,
                hardware: false,
            };
            let key = cfg.derive(&dir).unwrap();
            let report = vault::upgrade::run(&dir, root, old_pw, None, &key, |_, _| {}).unwrap();
            assert_eq!(report.changed, 1);
            assert!(GateMode::detect_in(&report.backup)
                .verify(&report.backup, old_pw, None)
                .unwrap()
                .is_none());
            let backup = fs::read(report.backup.join(name)).unwrap();
            assert_eq!(blob, backup);
            let expected = crypto::decrypt_kind(&backup, old_pw, Kind::File).unwrap();
            drop(key);
            let reopened = GateMode::detect_in(&dir)
                .verify(&dir, &cfg.password, Some(&file))
                .unwrap()
                .unwrap();
            assert!(!reopened.profile.needs_upgrade());
            let names = vault::list_vault_files_in(&dir);
            assert_eq!(names.len(), 1);
            assert_ne!(names[0], name);
            let src = dir.join(&names[0]);
            assert_eq!(enhanced::metadata(&reopened, &src).unwrap(), "样本.txt");
            let dst = root.join("restored.txt");
            enhanced::restore_file(&reopened, &src, &dst).unwrap();
            assert_eq!(fs::read(dst).unwrap(), expected);
        });
    }

    #[test]
    #[ignore = "需要 2 GiB 的实际 Argon2id 工作内存"]
    fn enhanced_setup_reopen_and_recover_gate_2gib() {
        vault::with_test_dir(|root| {
            let dir = root.join("保险箱");
            fs::create_dir(&dir).unwrap();
            let file = root.join("独立密钥.cvkey");
            enhanced::generate_keyfile(&file, &dir).unwrap();
            let config = Enrollment {
                password: Zeroizing::new("only a temporary passphrase 84".to_owned()),
                keyfile: file.clone(),
                backup: None,
                gib: 2,
                hardware: false,
            };
            assert!(matches!(GateMode::detect_in(&dir), GateMode::Setup));
            let (pw, key) = create_enhanced(&dir, config).unwrap();
            let key = key.unwrap();
            let mode = GateMode::detect_in(&dir);
            assert!(matches!(mode, GateMode::Enhanced(p) if p.gib() == 2 && !p.needs_upgrade()));
            assert!(mode.verify(&dir, &pw, None).is_err());
            let paste = enhanced::seal(&key, Kind::Paste, "", b"sample").unwrap();
            let reopened = mode.verify(&dir, &pw, Some(&file)).unwrap().unwrap();
            let data = crypto::paste_to_blob(&crypto::blob_to_paste(&paste)).unwrap();
            assert_eq!(
                &*enhanced::open(&reopened, Kind::Paste, &data).unwrap().1,
                b"sample"
            );
            let path = dir.join(enhanced::random_filename().unwrap());
            fs::write(
                &path,
                enhanced::seal(&key, Kind::File, "笔记.txt", b"sample").unwrap(),
            )
            .unwrap();
            fs::remove_file(dir.join(".gatekey")).unwrap();
            let recovered = GateMode::detect_in(&dir)
                .verify(&dir, &pw, Some(&file))
                .unwrap()
                .unwrap();
            assert_eq!(enhanced::metadata(&recovered, &path).unwrap(), "笔记.txt");
            assert!(dir.join(".gatekey").is_file());
        });
    }
}
