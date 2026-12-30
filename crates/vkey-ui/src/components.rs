//! Reusable Stitch atomic components (buttons, switches, cards, badges, brand mark).

use crate::icons::{self, ic};
use crate::theme::{GUTTER_MD, GUTTER_SM, GUTTER_XS, LABEL_LG, LABEL_SM, Palette, R_DEFAULT, R_FULL, R_LG, TITLE_MD};
use rune::tok::motion;
use rune::{Color, El, Icon, col, el, row, text};

pub fn divider_h(p: &Palette) -> El {
    el().w_full().h(1.0).fill(p.outline_variant)
}

pub fn divider_v(p: &Palette, height: f32) -> El {
    el().w(1.0).h(height).fill(p.outline_variant)
}

pub fn brand_badge(p: &Palette, size: f32) -> El {
    el().size(size, size)
        .radius(R_DEFAULT)
        .fill(p.primary)
        .center()
        .child(ic(&icons::SHIELD_LOCK, size * 0.56, p.on_primary))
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
        .px(GUTTER_SM)
        .py(GUTTER_XS)
        .gap(GUTTER_XS)
        .center_y()
        .radius(R_FULL)
        .fill(p.surface_container_low)
        .border(1.0, p.outline_variant)
        .child(status_dot(dot_color))
        .child(text(label).font(LABEL_SM).color(p.on_surface_variant))
}

pub fn icon_btn<S: 'static>(
    key: &'static str,
    label: &'static str,
    ic_ref: &'static Icon,
    p: &Palette,
    on_press: impl Fn(&mut S) + 'static,
) -> El {
    el().key(key)
        .label(label)
        .size(36.0, 36.0)
        .radius(R_DEFAULT)
        .center()
        .focusable(true)
        .motion(motion::SNAPPY)
        .on_press(on_press)
        .child(ic(ic_ref, 18.0, p.on_surface_variant))
}

pub fn secondary_btn<S: 'static>(
    key: &'static str,
    label: &'static str,
    leading: Option<&'static Icon>,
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
        .focusable(true)
        .motion(motion::SNAPPY)
        .on_press(on_press);
    if let Some(i) = leading {
        r = r.child(ic(i, 16.0, p.on_surface_variant));
    }
    r.child(text(label).font(LABEL_SM).color(p.on_surface))
}

pub fn primary_btn<S: 'static>(
    key: &'static str,
    label: &'static str,
    leading: Option<&'static Icon>,
    full_width: bool,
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
        .focusable(true)
        .motion(motion::SNAPPY)
        .on_press(on_press);
    if full_width {
        r = r.w_full();
    }
    if let Some(i) = leading {
        r = r.child(ic(i, 18.0, p.on_primary));
    }
    r.child(text(label).font(LABEL_LG).color(p.on_primary))
}

pub fn destructive_btn<S: 'static>(
    key: &'static str,
    label: &'static str,
    p: &Palette,
    on_press: impl Fn(&mut S) + 'static,
) -> El {
    row()
        .key(key)
        .px(GUTTER_MD)
        .py(6.0)
        .center()
        .radius(R_DEFAULT)
        .fill(p.error_container)
        .focusable(true)
        .motion(motion::SNAPPY)
        .on_press(on_press)
        .child(text(label).font(LABEL_SM).color(p.on_error_container))
}

/// Animated spring toggle switch matching `Settings.html` (`44×24px` pill + `20×20px` knob).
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
        .fill(p.on_primary)
        .absolute(if checked { 23.0 } else { 3.0 }, 3.0);
    el().key(key)
        .role("switch")
        .label(label)
        .checked(checked)
        .size(44.0, 24.0)
        .radius(R_FULL)
        .fill(if checked { p.primary } else { p.surface_container_high })
        .focusable(true)
        .motion(motion::SNAPPY)
        .on_press(on_press)
        .child(knob)
}

/// Rounded-12px Bento card with `1px solid outline_variant` border.
pub fn card(p: &Palette) -> El {
    col()
        .w_full()
        .radius(R_LG)
        .fill(p.surface_container_lowest)
        .border(1.0, p.outline_variant)
}
