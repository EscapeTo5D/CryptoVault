//! 解锁失败保护设置。只返回经过主密码确认的选择，由调用方保存。
use super::*;
use egui::{Button, Key, RichText, Ui};

pub(super) struct GuardForm {
    enabled: bool,
    acknowledged: bool,
    password: Zeroizing<String>,
    error: String,
    focus: bool,
}

pub(super) enum Decision {
    Wait,
    Cancel,
    Apply(bool),
}

impl GuardForm {
    pub(super) fn new(enabled: bool) -> Self {
        Self {
            enabled,
            acknowledged: false,
            password: Default::default(),
            error: String::new(),
            focus: true,
        }
    }

    pub(super) fn reject(&mut self, message: String) {
        self.password.zeroize();
        self.acknowledged = false;
        self.error = message;
        self.focus = true;
    }

    fn ready(&self) -> bool {
        !self.password.is_empty() && (self.enabled || self.acknowledged)
    }

    fn confirm(&mut self, session_pw: &str) -> Decision {
        if !self.ready() {
            return Decision::Wait;
        }
        if !crypto::passwords_match(&self.password, session_pw) {
            self.reject("当前主密码不正确，设置未更改".into());
            return Decision::Wait;
        }
        self.password.zeroize();
        Decision::Apply(!self.enabled)
    }

    pub(super) fn show(&mut self, ui: &mut Ui, session_pw: &str) -> Decision {
        let (escape, enter) = ui.input(|i| (i.key_pressed(Key::Escape), i.key_pressed(Key::Enter)));
        ui.set_width(460.);
        ui.spacing_mut().item_spacing.y = 7.;
        ui.horizontal(|ui| {
            ui.label(theme::title("解锁失败保护", 19.));
            if self.enabled {
                ui.colored_label(theme::ERROR, "已启用自动删除");
            } else {
                ui.colored_label(theme::MUTED, "已关闭（默认）");
            }
        });
        ui.label("启用后，输错 3 次暂停解锁 30 秒。重启保留次数，解锁成功清零。");
        ui.label(
            theme::title(
                "再错 2 次（累计 5 次）将永久删除，无需确认，不进回收站。",
                15.,
            )
            .color(theme::ERROR),
        );
        ui.label("删除当前「加密文件」目录下的 CryptoVault 密文（.enc）和连接记录，包括旧版密文和使用独立密码的密文。");
        ui.colored_label(theme::MUTED, "外部备份和密钥文件会保留。");
        if self.enabled {
            ui.label("任何人都能故意输错密码，触发永久删除。");
        } else {
            ui.checkbox(
                &mut self.acknowledged,
                "我了解任何人都能故意输错密码，触发永久删除",
            );
        }
        let pw = theme::password(
            ui,
            &mut self.password,
            "guard_pw",
            "输入当前主密码以更改设置",
        );
        theme::focus_once(&pw, &mut self.focus);
        if pw.changed() {
            self.error.clear();
        }
        if !self.error.is_empty() {
            ui.add(egui::Label::new(RichText::new(&self.error).color(theme::ERROR)).truncate())
                .on_hover_text(&self.error);
        }
        let (label, color) = if self.enabled {
            ("停用自动删除", theme::BLUE)
        } else {
            ("启用自动删除", theme::ERROR)
        };
        let (cancel, submit) = ui
            .horizontal(|ui| {
                let cancel = ui.add_sized([80., 34.], Button::new("取消")).clicked();
                let submit = ui
                    .add_enabled(
                        self.ready(),
                        Button::new(RichText::new(label).color(theme::WHITE))
                            .min_size(egui::vec2(132., 34.))
                            .fill(color),
                    )
                    .clicked();
                (cancel, submit)
            })
            .inner;
        if escape || cancel {
            return Decision::Cancel;
        }
        // 即使按钮获得键盘焦点，回车也不能更改自动删除设置。
        if !submit || enter {
            return Decision::Wait;
        }
        wipe_secret_edit_states(ui.ctx());
        self.confirm(session_pw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enabling_requires_acknowledgement_and_password_each_time() {
        libsodium_rs::ensure_init().unwrap();
        let mut form = GuardForm::new(false);
        form.password.push_str("test");
        assert!(matches!(form.confirm("test"), Decision::Wait));
        form.acknowledged = true;
        assert!(matches!(form.confirm("other"), Decision::Wait));
        assert!(form.password.is_empty() && !form.acknowledged);
        form.password.push_str("test");
        form.acknowledged = true;
        assert!(matches!(form.confirm("test"), Decision::Apply(true)));
        form.reject("未保存".into());
        assert!(!form.ready() && !form.enabled && !form.acknowledged);
    }

    #[test]
    fn disabling_requires_nonempty_current_password() {
        libsodium_rs::ensure_init().unwrap();
        let mut form = GuardForm::new(true);
        assert!(matches!(form.confirm(""), Decision::Wait));
        form.password.push_str("wrong");
        assert!(matches!(form.confirm("test"), Decision::Wait));
        form.password.push_str("test");
        assert!(matches!(form.confirm("test"), Decision::Apply(false)));
        assert!(form.password.is_empty());
    }
}
