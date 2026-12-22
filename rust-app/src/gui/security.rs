//! 增强模式的首次设置、升级与密钥轮换。只在用户主动提交后切换现有保险箱。
use super::*;
use egui::{RichText, Ui};

pub(super) struct SecurityForm {
    password: Zeroizing<String>,
    confirm: Zeroizing<String>,
    keyfile: Option<PathBuf>,
    backup: Option<PathBuf>,
    gib: u8,
    needs_upgrade: bool,
    hardware: bool,
    confirmed: bool,
    error: String,
    focus: bool,
}

pub(super) enum Decision {
    Wait,
    Cancel,
    Submit(Enrollment),
}

pub(super) struct Enrollment {
    pub password: Zeroizing<String>,
    pub keyfile: PathBuf,
    pub backup: Option<PathBuf>,
    pub gib: u8,
    pub hardware: bool,
}

impl Enrollment {
    pub fn derive(&self, dir: &Path) -> Result<ActiveKey, String> {
        enhanced::password_policy(&self.password)?;
        enhanced::check_keyfile(&self.keyfile, dir)?;
        Ok(Arc::new(
            Profile::new(self.gib, self.hardware)?.unlock(&self.password, &self.keyfile)?,
        ))
    }
}

pub(super) fn select_key(
    ui: &mut Ui,
    keyfile: &mut Option<PathBuf>,
    create: bool,
    err: &mut String,
) {
    ui.horizontal(|ui| {
        if create && ui.button("生成密钥文件").clicked() {
            if let Some(path) = FileDialog::new()
                .set_title("保存到独立位置，例如 U 盘")
                .set_file_name("CryptoVault.cvkey")
                .add_filter("密钥文件", &["cvkey"])
                .save_file()
            {
                *keyfile = None;
                match enhanced::generate_keyfile(&path, &vault::vault_dir()) {
                    Ok(()) => {
                        *keyfile = Some(path);
                        err.clear();
                    }
                    Err(reason) => *err = reason,
                }
            }
        }
        if ui
            .button(if create {
                "选择已有密钥"
            } else {
                "选择密钥文件"
            })
            .clicked()
        {
            if let Some(path) = FileDialog::new()
                .set_title("选择增强模式密钥")
                .add_filter("密钥文件", &["cvkey"])
                .pick_file()
            {
                *keyfile = None;
                match enhanced::check_keyfile(&path, &vault::vault_dir()) {
                    Ok(()) => {
                        *keyfile = Some(path);
                        err.clear();
                    }
                    Err(reason) => *err = reason,
                }
            }
        }
        if let Some(path) = keyfile {
            ui.add(
                egui::Label::new(
                    RichText::new(path.file_name().unwrap_or_default().to_string_lossy())
                        .color(theme::BLUE),
                )
                .truncate(),
            )
            .on_hover_text(path.display().to_string());
        } else {
            ui.colored_label(theme::MUTED, "未选择");
        }
    });
}

impl SecurityForm {
    pub fn new(profile: Option<Profile>) -> Self {
        Self {
            password: Default::default(),
            confirm: Default::default(),
            keyfile: None,
            backup: None,
            gib: profile.map_or(2, Profile::gib),
            needs_upgrade: profile.is_some_and(Profile::needs_upgrade),
            hardware: profile.is_some_and(Profile::hardware),
            confirmed: false,
            error: String::new(),
            focus: true,
        }
    }

    pub fn show(&mut self, ui: &mut Ui, initial: bool, rotate: bool) -> Decision {
        ui.spacing_mut().item_spacing.y = if initial { 10. } else { 7. };
        ui.label(theme::title(
            if self.needs_upgrade {
                "升级至 ENC4 v4 · SecretStream"
            } else if rotate {
                "更新增强模式凭据 · SecretStream"
            } else {
                "增强安全模式 · SecretStream"
            },
            19.,
        ));
        ui.colored_label(
            theme::MUTED,
            if self.needs_upgrade {
                "先备份原密文，再升级可打开的文件。可沿用原密钥文件。"
            } else if initial {
                "使用 ENC4 v4 格式，需主密码和独立密钥文件。"
            } else {
                "先备份原密文，再迁移可打开的文件。独立密码文件会保留原样。"
            },
        );
        let pw = theme::password(
            ui,
            &mut self.password,
            "enhanced_pw",
            "新主密码，至少 16 个字符，含 6 种不同字符",
        );
        theme::focus_once(&pw, &mut self.focus);
        let confirm = theme::password(
            ui,
            &mut self.confirm,
            "enhanced_confirm",
            "再次输入新主密码",
        );
        if pw.changed() || confirm.changed() {
            self.error.clear();
        }
        ui.horizontal(|ui| {
            ui.label("Argon2id 内存");
            ui.selectable_value(&mut self.gib, 1, "1 GiB");
            ui.selectable_value(&mut self.gib, 2, "2 GiB");
            ui.small("内存越大，解锁耗时越长");
        });
        let previous = self.keyfile.clone();
        select_key(ui, &mut self.keyfile, true, &mut self.error);
        if previous != self.keyfile {
            self.confirmed = false;
        }
        if !initial {
            ui.horizontal(|ui| {
                if ui.button("选择备份目录").clicked() {
                    if let Some(path) = FileDialog::new()
                        .set_title("选择保险箱以外的备份位置")
                        .pick_folder()
                    {
                        self.backup = Some(path);
                        self.error.clear();
                    }
                }
                let label = self
                    .backup
                    .as_ref()
                    .map_or("原密文仍使用原保护方式".to_owned(), |p| {
                        p.display().to_string()
                    });
                ui.add(egui::Label::new(RichText::new(&label).color(theme::MUTED)).truncate())
                    .on_hover_text(label);
            });
        }
        let available = crate::hardware::available();
        let hardware = ui.add_enabled(
            available || self.hardware,
            egui::Checkbox::new(
                &mut self.hardware,
                if available {
                    "额外要求 YubiKey（已配置槽 2，闪烁时请触摸）"
                } else {
                    "额外要求 YubiKey（未检测到官方 ykman CLI）"
                },
            ),
        )
        .on_disabled_hover_text(
            "安装 YubiKey Manager CLI 后，在槽 2 预先配置 HMAC-SHA1 挑战响应。程序不会写入设备。",
        );
        if hardware.changed() {
            self.confirmed = false;
        }
        ui.checkbox(
            &mut self.confirmed,
            "已单独备份密钥，了解丢失任一必需凭据将无法恢复",
        );
        if !self.error.is_empty() {
            ui.colored_label(theme::ERROR, &self.error);
        }
        let (submit, cancel) = ui
            .horizontal(|ui| {
                let text = if initial {
                    "创建增强保险箱"
                } else if rotate {
                    "备份并更新"
                } else {
                    "备份并升级"
                };
                let submit = ui
                    .add_sized(
                        [152., 34.],
                        egui::Button::new(RichText::new(text).color(theme::WHITE))
                            .fill(theme::BLUE),
                    )
                    .clicked();
                (
                    submit,
                    ui.add_sized([80., 34.], egui::Button::new("取消"))
                        .clicked(),
                )
            })
            .inner;
        if cancel || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
            return Decision::Cancel;
        }
        if !submit {
            return Decision::Wait;
        }
        let failure = if let Err(e) = enhanced::password_policy(&self.password) {
            Some(e)
        } else if !crypto::passwords_match(&self.password, &self.confirm) {
            Some("两次主密码输入不一致".into())
        } else if self.keyfile.is_none() {
            Some("请先生成或选择独立密钥文件".into())
        } else if !initial && self.backup.is_none() {
            Some("请选择保险箱以外的备份位置".into())
        } else if !self.confirmed {
            Some("请确认已了解密钥备份要求".into())
        } else {
            None
        };
        if let Some(e) = failure {
            self.error = e;
            return Decision::Wait;
        }
        let Some(keyfile) = self.keyfile.take() else {
            return Decision::Wait;
        };
        self.confirm.zeroize();
        Decision::Submit(Enrollment {
            password: std::mem::take(&mut self.password),
            keyfile,
            backup: self.backup.take(),
            gib: self.gib,
            hardware: self.hardware,
        })
    }
}

impl VaultApp {
    pub(super) fn open_security(&mut self) {
        self.modal = Some(Modal::Security(SecurityForm::new(
            self.key.as_ref().map(|key| key.profile),
        )));
    }

    pub(super) fn upgrade(&mut self, config: Enrollment) {
        let Some(old_pw) = self.session_pw.clone() else {
            return;
        };
        let old_key = self.key.clone();
        let busy = self.pw_busy.clone();
        busy.store(true, Ordering::SeqCst);
        self.set_status(if config.hardware {
            "正在验证 YubiKey，闪烁时请触摸…"
        } else {
            "正在生成增强密钥，请稍候…"
        });
        self.spawn_op(move |tx, ctx| {
            let result = (|| {
                let parent = config.backup.as_deref().ok_or("缺少备份位置")?;
                let dir = vault::vault_dir();
                let new_key = config.derive(&dir)?;
                let _ = tx.send(Msg::Status("正在备份并核对原密文…".into()));
                ctx.request_repaint();
                let report = vault::upgrade::run(
                    &dir,
                    parent,
                    &old_pw,
                    old_key.as_deref(),
                    &new_key,
                    |i, n| {
                        let _ = tx.send(Msg::Status(format!("正在迁移文件  {i} / {n}")));
                        ctx.request_repaint();
                    },
                )?;
                Ok::<_, String>(Msg::Upgraded(config.password, new_key, report))
            })();
            let _ = tx.send(result.unwrap_or_else(Msg::Error));
            busy.store(false, Ordering::SeqCst);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_two_gib_and_preserves_existing_memory_setting() {
        assert_eq!(SecurityForm::new(None).gib, 2);
        for gib in [1, 2] {
            let profile = Profile::new(gib, false).unwrap();
            assert_eq!(SecurityForm::new(Some(profile)).gib, gib);
        }
    }
}
