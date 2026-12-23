//! 关闭远程桌面的桌面悬浮球。交互和偏好设置独立于保险箱的解锁状态。

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

mod native;
mod paint;

type Pos = [i32; 2];
type WorkArea = [i32; 4];

pub(super) enum Event {
    Closed(u32),
    Show,
    Lock,
    Hide,
    Moved(Pos),
}

pub(super) struct Floating {
    pub enabled: bool,
    saved: Preferences,
    file: Option<PathBuf>,
    window: Option<native::Window>,
}

impl Floating {
    pub fn new() -> Self {
        let file = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute() && !cfg!(test))
            .map(|dir| dir.join("CryptoVault").join("remote-button.json"));
        let saved = file.as_deref().map(Preferences::read).unwrap_or_default();
        Self {
            enabled: saved.visible,
            saved,
            file,
            window: None,
        }
    }

    pub fn is_window(&self, hwnd: crate::win::HWND) -> bool {
        self.window
            .as_ref()
            .is_some_and(|w| w.hwnd as isize == hwnd)
    }

    pub fn sync(&mut self, ctx: &egui::Context) -> Vec<Event> {
        let mut events = vec![];
        let mut prefs = self.saved;
        if let Some(window) = &self.window {
            for event in window.events.try_iter() {
                match event {
                    Event::Moved(pos) => prefs.position = Some(pos),
                    Event::Hide => self.enabled = false,
                    other => events.push(other),
                }
            }
        }
        if !self.enabled {
            self.window = None;
        } else if self.window.is_none() {
            self.window = native::Window::new(
                ctx,
                prefs.position,
                crate::win::has_mstsc_session,
                crate::win::kill_all_mstsc,
            );
            if self.window.is_none() {
                self.enabled = false;
                super::dbg_log("无法创建远程悬浮球");
                return events;
            }
        }
        prefs.visible = self.enabled;
        if self.saved != prefs {
            self.saved = prefs;
            if let Some(path) = &self.file {
                if prefs.save(path).is_err() {
                    super::dbg_log("无法保存悬浮球偏好");
                }
            }
        }
        events
    }
}

/// 锁定窗口和主界面共用同一个自动显示开关。
pub(super) fn toggle(ui: &mut egui::Ui, enabled: &mut bool, dark: bool) {
    use super::theme;
    use egui::{pos2, vec2, Align2, Color32, FontId, Rect, Sense};
    let (rect, response) = ui.allocate_exact_size(vec2(80., 28.), Sense::click());
    if response.clicked() {
        *enabled = !*enabled;
        ui.ctx().request_repaint();
    }
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::WidgetType::Checkbox, true, *enabled, "悬浮球")
    });
    let p = ui.painter();
    let fg = if dark { theme::WHITE } else { theme::MUTED };
    if response.hovered() || response.has_focus() {
        p.rect_filled(
            rect,
            6,
            if dark {
                Color32::from_white_alpha(32)
            } else {
                theme::PALE
            },
        );
    }
    let y = rect.center().y;
    p.text(
        pos2(rect.left() + 4., y),
        Align2::LEFT_CENTER,
        "悬浮球",
        FontId::proportional(13.),
        fg,
    );
    let track = Rect::from_center_size(pos2(rect.right() - 17., y), vec2(26., 15.));
    let on = if dark { theme::GOLD } else { theme::BLUE };
    p.rect_filled(
        track,
        8,
        if *enabled {
            on
        } else {
            Color32::from_rgb(140, 155, 178)
        },
    );
    p.circle_filled(
        track.center() + vec2(if *enabled { 5.5 } else { -5.5 }, 0.),
        5.5,
        if dark && *enabled {
            theme::NAVY
        } else {
            theme::WHITE
        },
    );
    response.on_hover_text("连接远程桌面时自动显示悬浮球，全部断开后自动隐藏。\n单击悬浮球关闭全部远程桌面，拖动可换位置。");
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Preferences {
    // 沿用旧版配置字段，只保存用户开关，自动显隐不写入偏好。
    visible: bool,
    position: Option<Pos>,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            visible: true,
            position: None,
        }
    }
}

impl Preferences {
    fn read(file: &Path) -> Self {
        std::fs::read(file)
            .ok()
            .and_then(|data| serde_json::from_slice(&data).ok())
            .unwrap_or_default()
    }

    fn save(self, file: &Path) -> std::io::Result<()> {
        let dir = file.parent().unwrap();
        std::fs::create_dir_all(dir)?;
        let mut temp = tempfile::NamedTempFile::new_in(dir)?;
        serde_json::to_writer(&mut temp, &self)?;
        temp.persist(file)?;
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Release {
    Click,
    Move(Pos),
}

struct Press {
    start: Pos,
    origin: Pos,
    threshold: i32,
    dragged: bool,
}

#[derive(Default)]
struct Gesture(Option<Press>);

impl Gesture {
    fn begin(&mut self, start: Pos, origin: Pos, threshold: i32) {
        self.0 = Some(Press {
            start,
            origin,
            threshold,
            dragged: false,
        });
    }

    fn motion(&mut self, [x, y]: Pos) -> Option<Pos> {
        let p = self.0.as_mut()?;
        let dx = x - p.start[0];
        let dy = y - p.start[1];
        // 一旦拖动过，即使移回按下的位置也不能触发断开。
        p.dragged |= dx.abs().max(dy.abs()) >= p.threshold;
        p.dragged.then_some([p.origin[0] + dx, p.origin[1] + dy])
    }

    fn finish(&mut self, at: Pos, inside: bool) -> Option<Release> {
        let moved = self.motion(at);
        self.0.take()?;
        moved
            .map(Release::Move)
            .or_else(|| inside.then_some(Release::Click))
    }

    fn cancel(&mut self) {
        self.0 = None;
    }
}

/// 记录展开时的位置。贴边只吸附左右两侧，不能压住任务栏或跑到被拔掉的显示器上。
fn place([x, y]: Pos, [l, t, r, b]: WorkArea, size: i32) -> Pos {
    let right = (r - size).max(l);
    let x = x.clamp(l, right);
    let snap = size / 5;
    let x = if x - l <= snap {
        l
    } else if right - x <= snap {
        right
    } else {
        x
    };
    [x, y.clamp(t, (b - size).max(t))]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn click_only_fires_once_after_press_and_release_inside() {
        let mut press = Gesture::default();
        assert_eq!(press.finish([120, 80], true), None);
        press.begin([120, 80], [100, 60], 5);
        assert_eq!(press.finish([122, 79], true), Some(Release::Click));
        assert_eq!(press.finish([122, 79], true), None);
        press.begin([120, 80], [100, 60], 5);
        assert_eq!(press.finish([119, 80], false), None);
    }

    #[test]
    fn drag_return_cancel_and_missing_move_never_disconnect() {
        let mut press = Gesture::default();
        press.begin([120, 80], [100, 60], 5);
        assert_eq!(press.motion([122, 78]), None);
        assert_eq!(press.motion([140, 74]), Some([120, 54]));
        assert_eq!(
            press.finish([120, 80], true),
            Some(Release::Move([100, 60]))
        );
        press.begin([120, 80], [100, 60], 5);
        assert_eq!(
            press.finish([160, 80], true),
            Some(Release::Move([140, 60]))
        );
        press.begin([120, 80], [100, 60], 5);
        press.cancel();
        assert_eq!(press.finish([120, 80], true), None);
    }

    #[test]
    fn placement_respects_work_area_and_negative_screen_coordinates() {
        let screen = [-1920, -100, 0, 940];
        assert_eq!(place([-800, 120], screen, 52), [-800, 120]);
        assert_eq!(place([-1916, 900], screen, 52), [-1920, 888]);
        assert_eq!(place([-59, -180], screen, 52), [-52, -100]);
        assert_eq!(place([i32::MAX, i32::MIN], screen, 52), [-52, -100]);
    }

    #[test]
    fn preferences_round_trip_and_ignore_damaged_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("floating.json");
        assert!(Preferences::read(&path).visible);
        let prefs = Preferences {
            visible: false,
            position: Some([-520, 640]),
        };
        prefs.save(&path).unwrap();
        assert_eq!(Preferences::read(&path), prefs);
        std::fs::write(&path, "bad json").unwrap();
        assert_eq!(Preferences::read(&path), Preferences::default());
    }
}
