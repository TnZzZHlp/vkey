//! Exact 1:1 Stitch Design Tokens from `tailwind.config.js` (Light & Dark palettes).

use rune::{Color, TextStyle};
use vkey_core::ThemeMode;

// Spacing tokens (`gutter-*`)
pub const GUTTER_XS: f32 = 4.0;
pub const GUTTER_SM: f32 = 8.0;
pub const GUTTER_MD: f32 = 16.0;
pub const GUTTER_LG: f32 = 24.0;
pub const GUTTER_XL: f32 = 32.0;

// Border radius tokens
pub const R_SM: f32 = 4.0;
pub const R_DEFAULT: f32 = 8.0;
pub const R_MD: f32 = 10.0;
pub const R_LG: f32 = 12.0;
pub const R_FULL: f32 = 9999.0;

// Typography tokens (`fontSize` in tailwind.config.js)
pub const HEADLINE_LG: TextStyle = TextStyle::new(24.0, 600.0).lh(32.0).tracking(-0.2);
pub const HEADLINE_MD: TextStyle = TextStyle::new(20.0, 600.0).lh(28.0);
pub const TITLE_MD: TextStyle = TextStyle::new(16.0, 600.0).lh(24.0);
pub const BODY_MD: TextStyle = TextStyle::new(14.0, 400.0).lh(22.0);
pub const BODY_SM: TextStyle = TextStyle::new(13.0, 400.0).lh(20.0);
pub const LABEL_LG: TextStyle = TextStyle::new(14.0, 500.0).lh(20.0);
pub const LABEL_SM: TextStyle = TextStyle::new(12.0, 500.0).lh(16.0).tracking(0.1);
pub const MONO_MD: TextStyle = TextStyle::new(14.0, 500.0).lh(20.0).tracking(0.2).mono();
pub const MONO_SM: TextStyle = TextStyle::new(12.0, 500.0).lh(16.0).mono();
pub const MONO_LG: TextStyle = TextStyle::new(20.0, 600.0).lh(28.0).tracking(1.5).mono();

#[allow(dead_code)]
#[derive(Clone, Copy)]
pub struct Palette {
    pub is_dark: bool,
    pub surface: Color,
    pub surface_container_lowest: Color,
    pub surface_container_low: Color,
    pub surface_container: Color,
    pub surface_container_high: Color,
    pub on_surface: Color,
    pub on_surface_variant: Color,
    pub outline_variant: Color,
    pub primary: Color,
    pub on_primary: Color,
    pub primary_container: Color,
    pub primary_hover: Color,
    pub primary_10: Color,
    pub primary_5: Color,
    pub hover_surface: Color,
    pub toggle_knob_off: Color,
    pub secondary: Color,
    pub secondary_container: Color,
    pub on_secondary_container: Color,
    pub warning: Color,
    pub error: Color,
    pub on_error: Color,
    pub error_container: Color,
    pub on_error_container: Color,
}

impl Palette {
    pub fn resolve(mode: ThemeMode, system_dark: bool) -> Self {
        let dark = match mode {
            ThemeMode::Light => false,
            ThemeMode::Dark => true,
            ThemeMode::System => system_dark,
        };
        if dark { Self::dark() } else { Self::light() }
    }

    pub fn light() -> Self {
        let primary = Color::srgb(0x0037B0);
        Self {
            is_dark: false,
            surface: Color::srgb(0xF7F9FC),
            surface_container_lowest: Color::srgb(0xFFFFFF),
            surface_container_low: Color::srgb(0xF2F4F7),
            surface_container: Color::srgb(0xECEEF1),
            surface_container_high: Color::srgb(0xE6E8EB),
            on_surface: Color::srgb(0x191C1E),
            on_surface_variant: Color::srgb(0x434655),
            outline_variant: Color::srgb(0xC4C5D7),
            primary,
            on_primary: Color::srgb(0xFFFFFF),
            primary_container: Color::srgb(0x1D4ED8),
            primary_hover: Color::srgb(0x002D91),
            primary_10: primary.alpha(0.10),
            primary_5: primary.alpha(0.06),
            hover_surface: Color::srgb(0xE8ECF2),
            toggle_knob_off: Color::srgb(0x5B5F71),
            secondary: Color::srgb(0x006C4A),
            secondary_container: Color::srgb(0xD6F5E7),
            on_secondary_container: Color::srgb(0x005237),
            warning: Color::srgb(0xB45309),
            error: Color::srgb(0xBA1A1A),
            on_error: Color::srgb(0xFFFFFF),
            error_container: Color::srgb(0xFFDAD6),
            on_error_container: Color::srgb(0x93000A),
        }
    }

    pub fn dark() -> Self {
        let primary = Color::srgb(0xB7C4FF);
        Self {
            is_dark: true,
            surface: Color::srgb(0x101416),
            surface_container_lowest: Color::srgb(0x0B0F11),
            surface_container_low: Color::srgb(0x191C1E),
            surface_container: Color::srgb(0x1D2022),
            surface_container_high: Color::srgb(0x272A2D),
            on_surface: Color::srgb(0xE0E3E6),
            on_surface_variant: Color::srgb(0xC4C5D7),
            outline_variant: Color::srgb(0x434655),
            primary,
            on_primary: Color::srgb(0x002682),
            primary_container: Color::srgb(0x1D4ED8),
            primary_hover: Color::srgb(0xCBD5FF),
            primary_10: primary.alpha(0.14),
            primary_5: primary.alpha(0.08),
            hover_surface: Color::srgb(0x252A2E),
            toggle_knob_off: Color::srgb(0xD4D8DD),
            secondary: Color::srgb(0x68DBA9),
            secondary_container: Color::srgb(0x133B2C),
            on_secondary_container: Color::srgb(0x82F5C1),
            warning: Color::srgb(0xF59E0B),
            error: Color::srgb(0xFFB4AB),
            on_error: Color::srgb(0x690005),
            error_container: Color::srgb(0x5C1517),
            on_error_container: Color::srgb(0xFFDAD6),
        }
    }
}
