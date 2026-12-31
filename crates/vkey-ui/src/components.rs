//! Reusable Stitch atomic components (buttons, switches, cards, badges, brand mark).

use crate::icons::{self, ic};
use crate::theme::{
    GUTTER_MD, GUTTER_SM, GUTTER_XS, LABEL_LG, LABEL_SM, Palette, R_DEFAULT, R_FULL, R_LG, TITLE_MD,
};
use rune::tok::motion;
use rune::{Color, El, Icon, Pixels, ScrollSpec, col, el, row, text};
use std::sync::OnceLock;

const BRAND_ICON_RGBA_64: &[u8] = include_bytes!("../../../assets/vkey-ui-64.rgba");

fn brand_icon_pixels() -> &'static Pixels {
    static PIXELS: OnceLock<Pixels> = OnceLock::new();
    PIXELS.get_or_init(|| {
        let pixels = Pixels::new();
        pixels.set(64, 64, BRAND_ICON_RGBA_64.to_vec());
        pixels
    })
}

pub fn divider_h(p: &Palette) -> El {
    el().w_full().h(1.0).fill(p.outline_variant)
}

pub fn divider_v(p: &Palette, height: f32) -> El {
    el().w(1.0).h(height).fill(p.outline_variant)
}

pub fn divider_v_full(p: &Palette) -> El {
    el().w(1.0).h_full().fill(p.outline_variant)
}

pub fn brand_badge(_p: &Palette, size: f32) -> El {
    el().size(size, size).pixels(brand_icon_pixels())
}

pub fn avatar_circle(p: &Palette, initials: String, size: f32, soft: bool) -> El {
    let (bg, fg) = if soft {
        (p.primary_10, p.primary)
    } else {
        (p.primary, p.on_primary)
    };
    el().size(size, size)
        .radius(R_FULL)
        .fill(bg)
        .center()
        .child(text(initials).font(TITLE_MD).color(fg))
}

pub fn status_dot(color: Color) -> El {
    el().size(8.0, 8.0).radius(R_FULL).fill(color)
}

pub fn sync_status_pill(p: &Palette, label: String, dot_color: Color) -> El {
    row()
        .key("sync-status-pill")
        .max_w(220.0)
        .px(GUTTER_SM)
        .py(GUTTER_XS)
        .gap(GUTTER_XS)
        .center_y()
        .radius(R_FULL)
        .fill(p.surface_container_low)
        .border(1.0, p.outline_variant)
        .child(status_dot(dot_color))
        .child(
            text(label)
                .min_w(0.0)
                .truncate()
                .font(LABEL_SM)
                .color(p.on_surface_variant),
        )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolbarUpdateStyle {
    Default,
    Highlight,
    UpToDate,
}

pub fn toolbar_update_btn<S: 'static>(
    key: &'static str,
    a11y_label: String,
    label: String,
    style: ToolbarUpdateStyle,
    disabled: bool,
    p: &Palette,
    on_press: impl Fn(&mut S) + 'static,
) -> El {
    let (bg, hover_bg, fg, icon_fg, icon, border) = match style {
        ToolbarUpdateStyle::Highlight => (
            p.primary,
            p.primary_hover,
            p.on_primary,
            p.on_primary,
            &icons::DOWNLOAD,
            None,
        ),
        ToolbarUpdateStyle::UpToDate => (
            p.surface_container_lowest,
            p.hover_surface,
            p.secondary,
            p.secondary,
            &icons::CHECK_CIRCLE,
            Some(p.secondary.alpha(0.45)),
        ),
        ToolbarUpdateStyle::Default => (
            p.surface_container_lowest,
            p.hover_surface,
            p.on_surface,
            p.on_surface_variant,
            &icons::DOWNLOAD,
            Some(p.outline_variant),
        ),
    };
    let mut r = row()
        .key(key)
        .label(a11y_label)
        .max_w(140.0)
        .px(10.0)
        .py(6.0)
        .gap(GUTTER_XS)
        .center_y()
        .radius(R_DEFAULT)
        .fill(bg)
        .motion(motion::SNAPPY)
        .child(ic(icon, 15.0, icon_fg))
        .child(text(label).min_w(0.0).truncate().font(LABEL_SM).color(fg));
    if let Some(border_color) = border {
        r = r.border(1.0, border_color);
    }
    if disabled {
        r = r.opacity(0.5);
    } else {
        r = r
            .hover_fill(hover_bg)
            .press_scale(0.97)
            .focusable(true)
            .on_press(on_press);
    }
    r
}

pub fn icon_btn_opt<S: 'static>(
    key: &'static str,
    label: &'static str,
    ic_ref: &'static Icon,
    disabled: bool,
    p: &Palette,
    on_press: impl Fn(&mut S) + 'static,
) -> El {
    let mut b = el()
        .key(key)
        .label(label)
        .size(36.0, 36.0)
        .radius(R_DEFAULT)
        .center()
        .motion(motion::SNAPPY)
        .child(ic(ic_ref, 18.0, p.on_surface_variant));
    if disabled {
        b = b.opacity(0.45);
    } else {
        b = b
            .hover_fill(p.hover_surface)
            .press_scale(0.95)
            .focusable(true)
            .on_press(on_press);
    }
    b
}

pub fn secondary_btn<S: 'static>(
    key: &'static str,
    label: &'static str,
    leading: Option<&'static Icon>,
    p: &Palette,
    on_press: impl Fn(&mut S) + 'static,
) -> El {
    secondary_btn_opt(key, label, leading, false, p, on_press)
}

pub fn secondary_btn_opt<S: 'static>(
    key: &'static str,
    label: &'static str,
    leading: Option<&'static Icon>,
    disabled: bool,
    p: &Palette,
    on_press: impl Fn(&mut S) + 'static,
) -> El {
    let mut r = row()
        .key(key)
        .px(12.0)
        .py(6.0)
        .gap(GUTTER_XS)
        .center_y()
        .radius(R_DEFAULT)
        .fill(p.surface_container_lowest)
        .border(1.0, p.outline_variant)
        .motion(motion::SNAPPY);
    if disabled {
        r = r.opacity(0.5);
    } else {
        r = r
            .hover_fill(p.hover_surface)
            .press_scale(0.97)
            .focusable(true)
            .on_press(on_press);
    }
    if let Some(i) = leading {
        r = r.child(ic(i, 16.0, p.on_surface_variant));
    }
    r.child(text(label).font(LABEL_SM).color(p.on_surface))
}

pub fn primary_btn_opt<S: 'static>(
    key: &'static str,
    label: &'static str,
    leading: Option<&'static Icon>,
    full_width: bool,
    disabled: bool,
    p: &Palette,
    on_press: impl Fn(&mut S) + 'static,
) -> El {
    let mut r = row()
        .key(key)
        .px(GUTTER_MD)
        .py(10.0)
        .gap(GUTTER_SM)
        .center()
        .radius(R_DEFAULT)
        .fill(p.primary)
        .motion(motion::SNAPPY);
    if full_width {
        r = r.w_full();
    }
    if disabled {
        r = r.opacity(0.6);
    } else {
        r = r
            .hover_fill(p.primary_hover)
            .press_scale(0.98)
            .focusable(true)
            .on_press(on_press);
    }
    if let Some(i) = leading {
        r = r.child(ic(i, 18.0, p.on_primary));
    }
    r.child(text(label).font(LABEL_LG).color(p.on_primary))
}

pub fn destructive_btn_opt<S: 'static>(
    key: &'static str,
    label: &'static str,
    disabled: bool,
    p: &Palette,
    on_press: impl Fn(&mut S) + 'static,
) -> El {
    let mut r = row()
        .key(key)
        .px(GUTTER_MD)
        .py(6.0)
        .center()
        .radius(R_DEFAULT)
        .fill(p.error_container)
        .motion(motion::SNAPPY)
        .child(text(label).font(LABEL_SM).color(p.on_error_container));
    if disabled {
        r = r.opacity(0.5);
    } else {
        r = r
            .hover_border(p.error)
            .press_scale(0.97)
            .focusable(true)
            .on_press(on_press);
    }
    r
}

/// Animated spring toggle switch matching `Settings.html` (`44×24px` pill + `18×18px` knob).
pub fn toggle_switch<S: 'static>(
    key: &'static str,
    label: &'static str,
    checked: bool,
    p: &Palette,
    on_press: impl Fn(&mut S) + 'static,
) -> El {
    let knob = el()
        .key(format!("{key}-knob"))
        .size(18.0, 18.0)
        .radius(R_FULL)
        .fill(if checked {
            p.on_primary
        } else {
            p.toggle_knob_off
        })
        .absolute(if checked { 23.0 } else { 3.0 }, 3.0);
    el().key(key)
        .role("switch")
        .label(label)
        .checked(checked)
        .size(44.0, 24.0)
        .radius(R_FULL)
        .fill(if checked { p.primary } else { p.surface_container_high })
        .border(1.0, if checked { p.primary } else { p.outline_variant })
        .hover_border(p.primary)
        .focusable(true)
        .motion(motion::SNAPPY)
        .on_press(on_press)
        .child(knob)
}

/// Dismissible feedback banner with semantic error/success icon.
pub fn feedback_banner<S: 'static>(
    key: &'static str,
    is_err: bool,
    msg: String,
    p: &Palette,
    on_dismiss: impl Fn(&mut S) + 'static,
) -> El {
    let (bg, fg, icon_ref) = if is_err {
        (p.error_container, p.on_error_container, &icons::ALERT_CIRCLE)
    } else {
        (
            p.secondary_container,
            p.on_secondary_container,
            &icons::CHECK_CIRCLE,
        )
    };
    row()
        .key(key)
        .w_full()
        .max_h(120.0)
        .px(GUTTER_MD)
        .py(GUTTER_SM)
        .gap(GUTTER_SM)
        .center_y()
        .radius(R_DEFAULT)
        .fill(bg)
        .child(ic(icon_ref, 16.0, fg))
        .child(
            el().min_w(0.0)
                .min_h(0.0)
                .max_h(100.0)
                .grow(1.0)
                .scroll(ScrollSpec::default())
                .child(
                    text(msg)
                        .wrap_anywhere()
                        .w_full()
                        .font(LABEL_SM)
                        .color(fg),
                ),
        )
        .child(
            el().key(format!("{key}-dismiss"))
                .label("关闭提示")
                .size(24.0, 24.0)
                .radius(R_DEFAULT)
                .center()
                .hover_fill(fg.alpha(0.12))
                .focusable(true)
                .on_press(on_dismiss)
                .child(ic(&icons::CLOSE, 14.0, fg)),
        )
}

/// Rounded-12px Bento card with `1px solid outline_variant` border.
pub fn card(p: &Palette) -> El {
    col()
        .w_full()
        .radius(R_LG)
        .fill(p.surface_container_lowest)
        .border(1.0, p.outline_variant)
}
