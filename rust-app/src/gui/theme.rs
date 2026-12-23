//! 统一字体、色板与可随 DPI 缩放的线条图标。
use egui::{
    pos2, vec2, Align2, Color32, CursorIcon, FontFamily, FontId, Painter, Pos2, Rect, Response,
    RichText, Sense, Stroke, StrokeKind, TextStyle, Ui, Vec2,
};

pub const NAVY: Color32 = Color32::from_rgb(23, 51, 101);
pub const GOLD: Color32 = Color32::from_rgb(247, 197, 66);
pub const BLUE: Color32 = Color32::from_rgb(36, 91, 202);
pub const INK: Color32 = Color32::from_rgb(27, 44, 72);
pub const MUTED: Color32 = Color32::from_rgb(87, 107, 136);
pub const BG: Color32 = Color32::from_rgb(243, 246, 251);
pub const LINE: Color32 = Color32::from_rgb(215, 224, 236);
pub const PALE: Color32 = Color32::from_rgb(228, 238, 255);
pub const ERROR: Color32 = Color32::from_rgb(185, 49, 63);
pub const WHITE: Color32 = Color32::WHITE;

pub fn heading(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("heading".into()))
}

pub fn title(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).font(heading(size)).color(INK)
}

pub fn install(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let dir = std::path::PathBuf::from(crate::win::windows_dir()).join("Fonts");
    let mut heads = vec![];
    for (key, candidates) in [
        (
            "body",
            &[
                "msyh.ttc",
                "msyh.ttf",
                "Deng.ttf",
                "simhei.ttf",
                "simsun.ttc",
            ][..],
        ),
        ("bold", &["msyhbd.ttc", "Dengb.ttf"][..]),
    ] {
        if let Some(bytes) = candidates
            .iter()
            .find_map(|file| std::fs::read(dir.join(file)).ok())
        {
            fonts
                .font_data
                .insert(key.into(), egui::FontData::from_owned(bytes).into());
            if key == "body" {
                fonts
                    .families
                    .entry(FontFamily::Proportional)
                    .or_default()
                    .insert(0, key.into());
                fonts
                    .families
                    .entry(FontFamily::Monospace)
                    .or_default()
                    .push(key.into());
            } else {
                heads.push(key.to_owned());
            }
        }
    }
    heads.extend(fonts.families[&FontFamily::Proportional].iter().cloned());
    fonts.families.insert(heading(16.0).family, heads);
    ctx.set_fonts(fonts);
    ctx.set_theme(egui::Theme::Light);
    ctx.style_mut(|s| {
        s.text_styles.insert(TextStyle::Heading, heading(18.0));
        s.text_styles
            .insert(TextStyle::Body, FontId::proportional(14.0));
        s.text_styles
            .insert(TextStyle::Button, FontId::proportional(14.0));
        s.text_styles
            .insert(TextStyle::Small, FontId::proportional(12.5));
        s.text_styles
            .insert(TextStyle::Monospace, FontId::monospace(15.0));
        s.spacing.item_spacing = vec2(8.0, 8.0);
        s.spacing.interact_size.y = 28.0;
        s.spacing.button_padding = vec2(10.0, 5.0);
        s.spacing.window_margin = egui::Margin::same(18);
        let v = &mut s.visuals;
        v.window_fill = WHITE;
        v.panel_fill = WHITE;
        v.window_stroke = Stroke::new(1.0_f32, LINE);
        v.window_corner_radius = 12.into();
        v.window_highlight_topmost = false;
        v.extreme_bg_color = WHITE;
        v.faint_bg_color = BG;
        v.selection.bg_fill = Color32::from_rgb(184, 211, 255);
        v.selection.stroke = Stroke::new(1.5_f32, BLUE);
        v.interact_cursor = Some(CursorIcon::PointingHand);
        v.error_fg_color = ERROR;
        for w in [
            &mut v.widgets.noninteractive,
            &mut v.widgets.inactive,
            &mut v.widgets.hovered,
            &mut v.widgets.active,
            &mut v.widgets.open,
        ] {
            w.corner_radius = 6.into();
            w.fg_stroke.color = INK;
            w.bg_stroke = Stroke::new(1.0_f32, LINE);
            w.weak_bg_fill = BG;
            w.expansion = 0.0;
        }
        v.widgets.hovered.weak_bg_fill = PALE;
        v.widgets.hovered.bg_stroke.color = BLUE;
        v.widgets.active.weak_bg_fill = PALE;
    });
}

#[derive(Clone, Copy)]
pub enum Icon {
    Lock,
    Key,
    Monitor,
    Disconnect,
    Minimize,
    Close,
    Text,
    Upload,
    Encode,
    Decode,
    Search,
    Refresh,
    Folder,
    Preview,
    Copy,
    Restore,
    Clear,
    Clock,
}

/// 以 20×20 逻辑点设计，避免依赖系统 emoji 的字形和基线。
pub fn icon(p: &Painter, center: Pos2, glyph: Icon, color: Color32) {
    let at = |x, y| center + vec2(x - 10.0, y - 10.0);
    let pen = Stroke::new(1.55_f32, color);
    let line = |x, y, u, v| {
        p.line_segment([at(x, y), at(u, v)], pen);
    };
    let outline = |x, y, u, v, r| {
        p.rect_stroke(
            Rect::from_min_max(at(x, y), at(u, v)),
            r,
            pen,
            StrokeKind::Middle,
        );
    };
    match glyph {
        Icon::Lock => {
            outline(3.5, 8.5, 16.5, 18.0, 2);
            p.add(egui::Shape::line(
                (0..=14)
                    .map(|i| {
                        let a = std::f32::consts::PI * i as f32 / 14.0;
                        at(10.0 + 4.0 * a.cos(), 6.0 - 4.0 * a.sin())
                    })
                    .collect(),
                pen,
            ));
            line(6., 6., 6., 8.5);
            line(14., 6., 14., 8.5);
            line(10., 12., 10., 14.5);
        }
        Icon::Key => {
            p.circle_stroke(at(13.5, 6.5), 4.5, pen);
            line(10., 10., 2., 18.);
            line(4., 16., 6.5, 18.);
            line(6.5, 13.5, 9., 15.5);
        }
        Icon::Monitor | Icon::Disconnect => {
            outline(2., 3., 18., 14., 2);
            line(10., 14., 10., 17.);
            line(6., 17.5, 14., 17.5);
            if matches!(glyph, Icon::Disconnect) {
                line(8., 6.5, 12., 10.5);
                line(12., 6.5, 8., 10.5);
            }
        }
        Icon::Minimize => line(5., 10., 15., 10.),
        Icon::Close => {
            line(5., 5., 15., 15.);
            line(15., 5., 5., 15.);
        }
        Icon::Text => {
            outline(4., 2., 16., 18., 2);
            line(7., 7., 13., 7.);
            line(7., 10., 13., 10.);
            line(7., 13., 11., 13.);
        }
        Icon::Upload | Icon::Restore => {
            line(2., 13., 2., 17.);
            line(2., 17., 18., 17.);
            line(18., 13., 18., 17.);
            line(10., 2., 10., 13.);
            let (a, b) = if matches!(glyph, Icon::Upload) {
                (2., 6.)
            } else {
                (13., 9.)
            };
            line(6., b, 10., a);
            line(14., b, 10., a);
        }
        Icon::Encode | Icon::Decode => {
            let (x, d) = if matches!(glyph, Icon::Encode) {
                (16., 1.)
            } else {
                (4., -1.)
            };
            line(x - 13. * d, 10., x, 10.);
            line(x - 5. * d, 5., x, 10.);
            line(x - 5. * d, 15., x, 10.);
            line(x + 2. * d, 4., x + 2. * d, 16.);
        }
        Icon::Search => {
            p.circle_stroke(at(8.5, 8.5), 5.8, pen);
            line(13., 13., 17., 17.);
        }
        Icon::Refresh => {
            p.add(egui::Shape::line(
                (0..=24)
                    .map(|i| {
                        let a = 0.4 + 5.25 * i as f32 / 24.;
                        at(10. + 7. * a.cos(), 10. + 7. * a.sin())
                    })
                    .collect(),
                pen,
            ));
            line(16., 1.5, 16., 6.);
            line(16., 6., 11.5, 6.);
        }
        Icon::Folder => {
            p.add(egui::Shape::closed_line(
                vec![
                    at(2., 4.),
                    at(8., 4.),
                    at(10., 6.),
                    at(18., 6.),
                    at(18., 16.),
                    at(2., 16.),
                ],
                pen,
            ));
        }
        Icon::Preview => {
            p.add(egui::Shape::closed_line(
                (0..28)
                    .map(|i| {
                        let a = std::f32::consts::TAU * i as f32 / 28.;
                        at(10. + 8. * a.cos(), 10. + 5.3 * a.sin() * a.sin().abs())
                    })
                    .collect(),
                pen,
            ));
            p.circle_stroke(center, 2.3, pen);
        }
        Icon::Copy => {
            outline(7., 7., 17., 18., 2);
            line(12., 4., 12., 2.);
            line(12., 2., 3., 2.);
            line(3., 2., 3., 13.);
            line(3., 13., 5., 13.);
        }
        Icon::Clear => {
            line(3., 5., 17., 5.);
            line(8., 2., 12., 2.);
            outline(5., 5., 15., 17., 1);
            line(8., 8., 8., 14.);
            line(12., 8., 12., 14.);
        }
        Icon::Clock => {
            p.circle_stroke(center, 7.3, pen);
            line(10., 5., 10., 10.);
            line(10., 10., 13., 12.);
        }
    }
}

pub fn symbol(ui: &mut Ui, glyph: Icon, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(20.0), Sense::hover());
    icon(ui.painter(), rect.center(), glyph, color);
}

#[derive(Clone, Copy)]
pub enum Tone {
    Primary,
    Normal,
    Quiet,
    Inverse,
    Gold,
}

pub fn action(ui: &mut Ui, glyph: Icon, label: &str, tone: Tone, size: [f32; 2]) -> Response {
    let (rect, r) = ui.allocate_exact_size(size.into(), Sense::click());
    r.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), label));
    let hot = r.hovered() || r.has_focus();
    let transparent = Color32::TRANSPARENT;
    let (bg, fg, border) = match tone {
        Tone::Primary => (if hot { NAVY } else { BLUE }, WHITE, transparent),
        Tone::Normal => (
            if hot { PALE } else { WHITE },
            if hot { BLUE } else { INK },
            if hot { BLUE } else { LINE },
        ),
        Tone::Quiet => (
            if hot { PALE } else { transparent },
            if hot { BLUE } else { MUTED },
            transparent,
        ),
        Tone::Inverse => (
            if hot {
                Color32::from_white_alpha(32)
            } else {
                transparent
            },
            WHITE,
            transparent,
        ),
        Tone::Gold => (
            if hot {
                Color32::from_rgb(255, 215, 105)
            } else {
                GOLD
            },
            NAVY,
            transparent,
        ),
    };
    let p = ui.painter();
    p.rect(
        rect,
        7,
        bg,
        Stroke::new(1.0_f32, border),
        StrokeKind::Inside,
    );
    if r.has_focus() {
        p.rect_stroke(
            rect.expand(2.0),
            9,
            Stroke::new(
                1.5_f32,
                if matches!(tone, Tone::Inverse | Tone::Gold) {
                    GOLD
                } else {
                    BLUE
                },
            ),
            StrokeKind::Outside,
        );
    }
    let center = rect.center();
    if label.is_empty() {
        icon(p, center, glyph, fg);
    } else {
        let font = if matches!(tone, Tone::Primary | Tone::Gold) {
            heading(14.0)
        } else {
            FontId::proportional(14.0)
        };
        let text = p.layout_no_wrap(label.to_owned(), font, fg);
        let x = center.x - (text.size().x + 26.0) / 2.;
        icon(p, pos2(x + 10., center.y), glyph, fg);
        p.galley(pos2(x + 26., center.y - text.size().y / 2.), text, fg);
    }
    r.on_hover_cursor(CursorIcon::PointingHand)
}

pub fn brand(ui: &mut Ui) {
    let (rect, _) = ui.allocate_exact_size(vec2(156., 34.), Sense::hover());
    let p = ui.painter();
    let c = rect.left_center() + vec2(16., 0.);
    p.rect_filled(Rect::from_center_size(c, Vec2::splat(32.)), 9, GOLD);
    icon(p, c, Icon::Lock, NAVY);
    p.text(
        rect.left_center() + vec2(43., 0.),
        Align2::LEFT_CENTER,
        "CryptoVault",
        heading(18.),
        WHITE,
    );
}

pub fn focus_once(r: &Response, focus: &mut bool) {
    if *focus {
        r.request_focus();
        *focus = !r.ctx.memory(|mem| mem.has_focus(r.id));
    }
}

pub fn password(ui: &mut Ui, value: &mut String, id: &'static str, hint: &str) -> Response {
    ui.add(
        egui::TextEdit::singleline(value)
            .password(true)
            .id(egui::Id::new(id))
            .margin(egui::Margin::symmetric(11, 8))
            .desired_width(f32::INFINITY)
            .hint_text(hint),
    )
}
