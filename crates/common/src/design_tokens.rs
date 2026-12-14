//! Transport-neutral design tokens shared by the native and browser surfaces.
//!
//! The Rust values in this module are the single source of truth. WebUI CSS is
//! generated from them, while Tauri renders the same semantic colors using its
//! own color type. This keeps both surfaces from silently drifting apart.

use std::sync::OnceLock;

/// A semantic color with 8-bit straight-alpha channels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Color {
    /// Creates an opaque color from an `0xRRGGBB` value.
    pub const fn rgb(hex: u32) -> Self {
        Self {
            r: ((hex >> 16) & 0xff) as u8,
            g: ((hex >> 8) & 0xff) as u8,
            b: (hex & 0xff) as u8,
            a: 0xff,
        }
    }

    /// Creates a color from an `0xRRGGBBAA` value.
    pub const fn rgba(hex: u32) -> Self {
        Self {
            r: ((hex >> 24) & 0xff) as u8,
            g: ((hex >> 16) & 0xff) as u8,
            b: ((hex >> 8) & 0xff) as u8,
            a: (hex & 0xff) as u8,
        }
    }

    /// Replaces the alpha channel while preserving RGB.
    pub const fn with_alpha(self, alpha: u8) -> Self {
        Self { a: alpha, ..self }
    }

    /// Returns the opaque `0xRRGGBB` representation, dropping alpha.
    pub const fn rgb_hex(self) -> u32 {
        ((self.r as u32) << 16) | ((self.g as u32) << 8) | self.b as u32
    }

    /// Returns the `0xRRGGBBAA` representation expected by native rendering.
    pub const fn rgba_hex(self) -> u32 {
        ((self.r as u32) << 24) | ((self.g as u32) << 16) | ((self.b as u32) << 8) | self.a as u32
    }

    /// Composites this color over an opaque background.
    pub const fn composite_over(self, background: Self) -> Self {
        let alpha = self.a as u32;
        let inverse = 255 - alpha;
        Self {
            r: (((self.r as u32 * alpha) + (background.r as u32 * inverse) + 127) / 255) as u8,
            g: (((self.g as u32 * alpha) + (background.g as u32 * inverse) + 127) / 255) as u8,
            b: (((self.b as u32 * alpha) + (background.b as u32 * inverse) + 127) / 255) as u8,
            a: 0xff,
        }
    }

    /// Formats the color as a CSS color value.
    pub fn css(self) -> String {
        if self.a == 0xff {
            return format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b);
        }
        let mut alpha = format!("{:.3}", self.a as f64 / 255.0);
        while alpha.ends_with('0') {
            alpha.pop();
        }
        if alpha.ends_with('.') {
            alpha.pop();
        }
        format!("rgba({}, {}, {}, {})", self.r, self.g, self.b, alpha)
    }
}

/// Color pair used to render an entity capability without making color the
/// only source of meaning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapabilityColor {
    pub solid: Color,
    pub soft: Color,
}

/// Semantic color roles used by both UI implementations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThemeColors {
    pub background: Color,
    pub background_soft: Color,
    pub background_deep: Color,
    pub panel: Color,
    pub panel_solid: Color,
    pub panel_raised: Color,
    pub panel_inset: Color,
    pub surface: Color,
    pub surface_hover: Color,
    pub input_background: Color,
    pub border: Color,
    pub border_soft: Color,
    pub border_strong: Color,
    pub text: Color,
    pub text_secondary: Color,
    pub text_muted: Color,
    pub text_faint: Color,
    pub accent: Color,
    pub accent_secondary: Color,
    pub accent_soft: Color,
    pub accent_glow: Color,
    pub accent_pressed: Color,
    pub success: Color,
    pub success_soft: Color,
    pub success_glow: Color,
    pub warning: Color,
    pub warning_soft: Color,
    pub danger: Color,
    pub danger_soft: Color,
    pub danger_text: Color,
    pub info: Color,
    pub info_soft: Color,
    pub purple: Color,
    pub purple_soft: Color,
    pub coordinator: CapabilityColor,
    pub relay: CapabilityColor,
    pub exit: CapabilityColor,
    pub file: CapabilityColor,
}

/// Elevation values are CSS expressions because shadows are specific to the
/// browser rendering model. desktop clients may consume the same palette while rendering
/// native elevation in a later adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShadowTokens {
    pub panel: &'static str,
    pub popover: &'static str,
    pub accent: &'static str,
}

/// A complete color theme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThemeTokens {
    pub dark: bool,
    pub colors: ThemeColors,
    pub shadows: ShadowTokens,
}

pub const DARK_THEME: ThemeTokens = ThemeTokens {
    dark: true,
    colors: ThemeColors {
        background: Color::rgb(0x222120),
        background_soft: Color::rgb(0x272624),
        background_deep: Color::rgb(0x191817),
        panel: Color::rgb(0x2b2926),
        panel_solid: Color::rgb(0x2b2926),
        panel_raised: Color::rgb(0x322f2c),
        panel_inset: Color::rgb(0x201f1d),
        surface: Color::rgb(0x292724),
        surface_hover: Color::rgb(0x35322e),
        input_background: Color::rgb(0x242321),
        border: Color::rgb(0x393632),
        border_soft: Color::rgb(0x302e2b),
        border_strong: Color::rgb(0x625b53),
        text: Color::rgb(0xe8e3dc),
        text_secondary: Color::rgb(0xc0b9ad),
        text_muted: Color::rgb(0xa59e92),
        text_faint: Color::rgb(0x9a9388),
        accent: Color::rgb(0x72c492),
        accent_secondary: Color::rgb(0x8bd2a7),
        accent_soft: Color::rgb(0x283c30),
        accent_glow: Color::rgba(0x72c49200),
        accent_pressed: Color::rgb(0x66b987),
        success: Color::rgb(0x72c492),
        success_soft: Color::rgb(0x283c30),
        success_glow: Color::rgba(0x72c49200),
        warning: Color::rgb(0xe0b671),
        warning_soft: Color::rgb(0x3e3427),
        danger: Color::rgb(0xea9290),
        danger_soft: Color::rgb(0x402b2b),
        danger_text: Color::rgb(0xf0a5a0),
        info: Color::rgb(0x9abbd2),
        info_soft: Color::rgb(0x2a363e),
        purple: Color::rgb(0x9abbd2),
        purple_soft: Color::rgb(0x2a363e),
        coordinator: CapabilityColor {
            solid: Color::rgb(0x9abbd2),
            soft: Color::rgb(0x2a363e),
        },
        relay: CapabilityColor {
            solid: Color::rgb(0xbfaadb),
            soft: Color::rgb(0x382f42),
        },
        exit: CapabilityColor {
            solid: Color::rgb(0x8ecea1),
            soft: Color::rgb(0x283b2f),
        },
        file: CapabilityColor {
            solid: Color::rgb(0xe0b671),
            soft: Color::rgb(0x3e3427),
        },
    },
    shadows: ShadowTokens {
        panel: "none",
        popover: "0 12px 36px #0005",
        accent: "none",
    },
};

pub const LIGHT_THEME: ThemeTokens = ThemeTokens {
    dark: false,
    colors: ThemeColors {
        background: Color::rgb(0xf6f3ed),
        background_soft: Color::rgb(0xefebe4),
        background_deep: Color::rgb(0xece6dd),
        panel: Color::rgba(0xfaf7f1ff),
        panel_solid: Color::rgb(0xfaf7f1),
        panel_raised: Color::rgba(0xfdfaf5ff),
        panel_inset: Color::rgba(0xece6ddff),
        surface: Color::rgba(0xfaf7f1ff),
        surface_hover: Color::rgba(0x1f1c1712),
        input_background: Color::rgb(0xece6dd),
        border: Color::rgba(0x1f1c1729),
        border_soft: Color::rgba(0x1f1c1712),
        border_strong: Color::rgba(0x1f1c1747),
        text: Color::rgb(0x1f1c17),
        text_secondary: Color::rgb(0x4a443a),
        text_muted: Color::rgb(0x6f6555),
        text_faint: Color::rgb(0x72695d),
        accent: Color::rgb(0x2c6043),
        accent_secondary: Color::rgb(0x214d35),
        accent_soft: Color::rgb(0xe2ebe1),
        accent_glow: Color::rgba(0x1f1c1700),
        accent_pressed: Color::rgb(0x193e2a),
        success: Color::rgb(0x2c6043),
        success_soft: Color::rgba(0x2c604314),
        success_glow: Color::rgba(0x2c604300),
        warning: Color::rgb(0x8a6a1f),
        warning_soft: Color::rgba(0x8a6a1f14),
        danger: Color::rgb(0x8e2f22),
        danger_soft: Color::rgba(0x8e2f2214),
        danger_text: Color::rgb(0x6e241a),
        info: Color::rgb(0x2a4f6e),
        info_soft: Color::rgba(0x2a4f6e14),
        purple: Color::rgb(0x2a4f6e),
        purple_soft: Color::rgba(0x2a4f6e14),
        coordinator: CapabilityColor {
            solid: Color::rgb(0x2a4f6e),
            soft: Color::rgba(0x2a4f6e14),
        },
        relay: CapabilityColor {
            solid: Color::rgb(0x4b3f63),
            soft: Color::rgba(0x4b3f6314),
        },
        exit: CapabilityColor {
            solid: Color::rgb(0x2f5d3a),
            soft: Color::rgba(0x2f5d3a14),
        },
        file: CapabilityColor {
            solid: Color::rgb(0x8a6a1f),
            soft: Color::rgba(0x8a6a1f14),
        },
    },
    shadows: ShadowTokens {
        panel: "none",
        popover: "none",
        accent: "none",
    },
};

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TypeStep {
    pub size_px: u8,
    pub line_height: f32,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TypographyTokens {
    pub sans_family: &'static str,
    pub mono_family: &'static str,
    pub xs: TypeStep,
    pub sm: TypeStep,
    pub base: TypeStep,
    pub md: TypeStep,
    pub lg: TypeStep,
    pub xl: TypeStep,
    pub xxl: TypeStep,
    pub regular_weight: u16,
    pub medium_weight: u16,
    pub semibold_weight: u16,
    pub bold_weight: u16,
}

pub const TYPOGRAPHY: TypographyTokens = TypographyTokens {
    sans_family: "\"Inter\", \"SF Pro Text\", -apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, \"PingFang SC\", \"Hiragino Sans GB\", \"Microsoft YaHei\", \"Noto Sans SC\", sans-serif",
    mono_family: "\"JetBrains Mono\", \"SF Mono\", ui-monospace, SFMono-Regular, \"Cascadia Code\", \"Fira Code\", Menlo, Consolas, monospace",
    xs: TypeStep {
        size_px: 11,
        line_height: 1.45,
    },
    sm: TypeStep {
        size_px: 12,
        line_height: 1.5,
    },
    base: TypeStep {
        size_px: 13,
        line_height: 1.55,
    },
    md: TypeStep {
        size_px: 14,
        line_height: 1.55,
    },
    lg: TypeStep {
        size_px: 16,
        line_height: 1.45,
    },
    xl: TypeStep {
        size_px: 20,
        line_height: 1.3,
    },
    xxl: TypeStep {
        size_px: 24,
        line_height: 1.2,
    },
    regular_weight: 400,
    medium_weight: 500,
    semibold_weight: 600,
    bold_weight: 700,
};

pub const SPACING_PX: [u16; 13] = [0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 48];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RadiusTokens {
    pub xs_px: u16,
    pub sm_px: u16,
    pub md_px: u16,
    pub lg_px: u16,
    pub xl_px: u16,
    pub full_px: u16,
}

pub const RADII: RadiusTokens = RadiusTokens {
    // Flat surface: every container is square. `full` stays for status dots.
    xs_px: 0,
    sm_px: 0,
    md_px: 0,
    lg_px: 0,
    xl_px: 0,
    full_px: 9999,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DimensionTokens {
    pub sidebar_px: u16,
    pub topbar_px: u16,
    pub action_panel_compact_px: u16,
    pub action_panel_default_px: u16,
    pub detail_min_px: u16,
    pub detail_default_px: u16,
    pub detail_max_px: u16,
    pub bottom_nav_px: u16,
    pub content_max_px: u16,
    pub content_form_max_px: u16,
    pub mobile_breakpoint_px: u16,
    pub navigation_breakpoint_px: u16,
    pub detail_breakpoint_px: u16,
    pub control_sm_px: u16,
    pub control_md_px: u16,
    pub control_lg_px: u16,
    pub window_min_width_px: u16,
    pub window_min_height_px: u16,
    pub window_default_width_px: u16,
    pub window_default_height_px: u16,
}

/// Shared geometry for every application surface. Breakpoints are inclusive
/// lower bounds; `mobile_breakpoint_px` is the lower bound of compact mode, so
/// widths below it are the mobile single-column layout.
pub const DIMENSIONS: DimensionTokens = DimensionTokens {
    sidebar_px: 82,
    topbar_px: 58,
    action_panel_compact_px: 300,
    action_panel_default_px: 330,
    detail_min_px: 320,
    detail_default_px: 360,
    detail_max_px: 480,
    bottom_nav_px: 64,
    content_max_px: 1440,
    content_form_max_px: 960,
    mobile_breakpoint_px: 600,
    navigation_breakpoint_px: 1024,
    detail_breakpoint_px: 1280,
    control_sm_px: 32,
    control_md_px: 40,
    control_lg_px: 44,
    window_min_width_px: 960,
    window_min_height_px: 640,
    window_default_width_px: 1180,
    window_default_height_px: 800,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MotionTokens {
    pub instant_ms: u16,
    pub fast_ms: u16,
    pub base_ms: u16,
    pub slow_ms: u16,
    pub pulse_ms: u16,
    pub reduced_ms: u16,
    pub standard_easing: &'static str,
    pub entrance_easing: &'static str,
}

pub const MOTION: MotionTokens = MotionTokens {
    instant_ms: 0,
    fast_ms: 120,
    base_ms: 180,
    slow_ms: 220,
    pulse_ms: 2600,
    reduced_ms: 1,
    standard_easing: "ease",
    entrance_easing: "cubic-bezier(0.2, 0.8, 0.2, 1)",
};

impl ThemeTokens {
    /// Returns the CSS selector owned by this theme.
    pub const fn selector(self) -> &'static str {
        if self.dark {
            ":root"
        } else {
            "[data-theme=\"light\"]"
        }
    }

    fn push_color(css: &mut String, name: &str, color: Color) {
        css.push_str("  --");
        css.push_str(name);
        css.push_str(": ");
        css.push_str(&color.css());
        css.push_str(";\n");
    }

    fn push_px(css: &mut String, name: &str, value: u16) {
        css.push_str("  --");
        css.push_str(name);
        css.push_str(": ");
        css.push_str(&value.to_string());
        css.push_str("px;\n");
    }

    fn push_ms(css: &mut String, name: &str, value: u16) {
        css.push_str("  --");
        css.push_str(name);
        css.push_str(": ");
        css.push_str(&value.to_string());
        css.push_str("ms;\n");
    }

    /// Generates the theme-specific custom-property block.
    pub fn css_block(self) -> String {
        let colors = self.colors;
        let mut css = String::new();
        css.push_str(self.selector());
        css.push_str(" {\n");
        css.push_str(if self.dark {
            "  color-scheme: dark;\n\n"
        } else {
            "  color-scheme: light;\n\n"
        });

        for (name, color) in [
            ("bg", colors.background),
            ("bg-soft", colors.background_soft),
            ("bg-deep", colors.background_deep),
            ("panel", colors.panel),
            ("panel-solid", colors.panel_solid),
            ("panel-raised", colors.panel_raised),
            ("panel-inset", colors.panel_inset),
            ("surface", colors.surface),
            ("surface-hover", colors.surface_hover),
            ("input-bg", colors.input_background),
            ("border", colors.border),
            ("border-soft", colors.border_soft),
            ("border-strong", colors.border_strong),
            ("text", colors.text),
            ("text-main", colors.text),
            ("text-secondary", colors.text_secondary),
            ("text-muted", colors.text_muted),
            ("text-faint", colors.text_faint),
            ("accent", colors.accent),
            ("accent-2", colors.accent_secondary),
            ("accent-soft", colors.accent_soft),
            ("accent-glow", colors.accent_glow),
            ("accent-pressed", colors.accent_pressed),
            ("success", colors.success),
            ("success-soft", colors.success_soft),
            ("success-glow", colors.success_glow),
            ("warning", colors.warning),
            ("warning-soft", colors.warning_soft),
            ("danger", colors.danger),
            ("danger-soft", colors.danger_soft),
            ("danger-text", colors.danger_text),
            ("info", colors.info),
            ("info-soft", colors.info_soft),
            ("purple", colors.purple),
            ("purple-soft", colors.purple_soft),
            ("capability-coordinator", colors.coordinator.solid),
            ("capability-coordinator-soft", colors.coordinator.soft),
            ("capability-relay", colors.relay.solid),
            ("capability-relay-soft", colors.relay.soft),
            ("capability-exit", colors.exit.solid),
            ("capability-exit-soft", colors.exit.soft),
            ("capability-file", colors.file.solid),
            ("capability-file-soft", colors.file.soft),
        ] {
            Self::push_color(&mut css, name, color);
        }

        css.push_str("\n  /* Source-compatible semantic aliases. */\n");
        for (alias, target) in [
            ("background", "--bg"),
            ("background-soft", "--bg-soft"),
            ("background-deep", "--bg-deep"),
            ("surface-raised", "--panel-raised"),
            ("surface-selected", "--surface-hover"),
            ("text-primary", "--text"),
            ("accent-secondary", "--accent-2"),
            ("font-size-2xl", "--font-size-xxl"),
            ("shadow-sm", "--shadow-panel"),
            ("shadow-lg", "--shadow-panel"),
            ("green", "--success"),
            ("green-soft", "--success-soft"),
            ("green-glow", "--success-glow"),
            ("amber", "--warning"),
            ("amber-soft", "--warning-soft"),
            ("red", "--danger"),
            ("red-soft", "--danger-soft"),
            ("bg-card", "--panel-solid"),
            ("tone-cyan", "--accent"),
            ("tone-cyan-soft", "--accent-soft"),
            ("tone-violet", "--purple"),
            ("tone-violet-soft", "--purple-soft"),
            ("tone-emerald", "--success"),
            ("tone-emerald-soft", "--success-soft"),
            ("tone-amber", "--warning"),
            ("tone-amber-soft", "--warning-soft"),
            ("tone-blue", "--info"),
            ("tone-blue-soft", "--info-soft"),
            ("tone-rose", "--danger"),
            ("tone-rose-soft", "--danger-soft"),
        ] {
            css.push_str("  --");
            css.push_str(alias);
            css.push_str(": var(");
            css.push_str(target);
            css.push_str(");\n");
        }

        css.push_str("\n  --radius-xs: ");
        css.push_str(&RADII.xs_px.to_string());
        css.push_str("px;\n  --radius-sm: ");
        css.push_str(&RADII.sm_px.to_string());
        css.push_str("px;\n  --radius-md: ");
        css.push_str(&RADII.md_px.to_string());
        css.push_str("px;\n  --radius-lg: ");
        css.push_str(&RADII.lg_px.to_string());
        css.push_str("px;\n  --radius-xl: ");
        css.push_str(&RADII.xl_px.to_string());
        css.push_str("px;\n  --radius-full: ");
        css.push_str(&RADII.full_px.to_string());
        css.push_str("px;\n");
        // One floating-layer recipe and one control recipe (see
        // docs/DESIGN_SYSTEM.zh-CN.md): structure is square, only state marks
        // and identity glyphs are round.
        css.push_str("  --layer-bg: var(--panel-solid);\n  --layer-border: 1px solid var(--border);\n  --layer-radius: ");
        css.push_str(&RADII.lg_px.to_string());
        css.push_str("px;\n  --layer-shadow: var(--shadow-pop);\n  --layer-pad: ");
        css.push_str(&SPACING_PX[5].to_string());
        css.push_str("px;\n  --control-bg: var(--input-bg);\n  --control-border: 1px solid var(--border-soft);\n  --control-radius: ");
        css.push_str(&RADII.sm_px.to_string());
        css.push_str("px;\n  --focus-ring: 2px solid var(--accent);\n");
        // Emphasis accent (filled chips, active nav, stronger accent text) and
        // the only four stacking levels the product needs.
        css.push_str("  --accent-strong: var(--accent-2);\n  --disabled-opacity: 0.55;\n  --layer-scrim: color-mix(in srgb, var(--bg-deep) 55%, transparent);\n  --content-measure: 760px;\n  --content-wide: 1600px;\n");
        css.push_str("  --z-canvas: 70;\n  --z-nav-scrim: 110;\n  --z-nav: 120;\n  --z-modal-scrim: 225;\n  --z-modal: 230;\n  --z-modal-elevated: 250;\n  --z-menu: 1000;\n  --z-toast: 1010;\n");
        // Encoding palette for topology networks and capabilities. Deliberately
        // excludes the status hues (green / amber / red) so a hue never reads
        // as health; networks are always paired with a dash pattern and label.
        css.push_str(if self.dark {
            "  --data-1: #6f8ce0;\n  --data-2: #4fb0a6;\n  --data-3: #b184d4;\n  --data-4: #dd7ba6;\n"
        } else {
            "  --data-1: #3f6fa8;\n  --data-2: #2f8a86;\n  --data-3: #7a5fb0;\n  --data-4: #b0577f;\n"
        });
        css.push_str("  --cap-coordinator: var(--data-3);\n  --cap-relay: var(--data-2);\n  --cap-exit: var(--data-1);\n  --cap-file: var(--data-4);\n");
        css.push_str("  --shadow-panel: ");
        css.push_str(self.shadows.panel);
        css.push_str(";\n  --shadow-pop: ");
        css.push_str(self.shadows.popover);
        css.push_str(";\n  --shadow-accent: ");
        css.push_str(self.shadows.accent);
        css.push_str(";\n");
        css.push_str("}\n\n");
        css
    }
}

/// Generates the complete WebUI stylesheet from shared tokens plus the base
/// component stylesheet.
pub fn webui_css() -> &'static str {
    static WEBUI_CSS: OnceLock<String> = OnceLock::new();
    WEBUI_CSS.get_or_init(|| {
        let mut css = String::from(
            "/* Generated from crates/common/src/design_tokens.rs. Do not duplicate token values manually. */\n\n",
        );
        css.push_str("/* 1. Design tokens */\n");
        css.push_str(&DARK_THEME.css_block());
        css.push_str(&LIGHT_THEME.css_block());
        css.push_str(
            "/* Semantic tone hooks for badges, capability rings, and topology. */\n\
             [data-tone=\"neutral\"] { --tone: var(--text-muted); --tone-soft: var(--surface); }\n\
             [data-tone=\"accent\"], [data-tone=\"info\"] { --tone: var(--info); --tone-soft: var(--info-soft); }\n\
             [data-tone=\"success\"] { --tone: var(--success); --tone-soft: var(--success-soft); }\n\
             [data-tone=\"warning\"] { --tone: var(--warning); --tone-soft: var(--warning-soft); }\n\
             [data-tone=\"danger\"] { --tone: var(--danger); --tone-soft: var(--danger-soft); }\n\
             [data-capability=\"coordinator\"] { --capability-color: var(--capability-coordinator); --capability-soft: var(--capability-coordinator-soft); }\n\
             [data-capability=\"relay\"] { --capability-color: var(--capability-relay); --capability-soft: var(--capability-relay-soft); }\n\
             [data-capability=\"exit\"] { --capability-color: var(--capability-exit); --capability-soft: var(--capability-exit-soft); }\n\
             [data-capability=\"file\"] { --capability-color: var(--capability-file); --capability-soft: var(--capability-file-soft); }\n\n",
        );
        // 字体缩放：设置 → 常规 写 html[data-font-scale]，全部字号令牌按 --ui-font-scale 缩放。
        css.push_str("html[data-font-scale=\"s\"] { --ui-font-scale: 0.92; }\n");
        css.push_str("html[data-font-scale=\"l\"] { --ui-font-scale: 1.12; }\n");
        css.push_str("html[data-font-scale=\"xl\"] { --ui-font-scale: 1.25; }\n");
        css.push_str("/* 2. Typography, spacing, dimensions, and motion */\n");
        css.push_str(":root {\n");
        css.push_str("  --font-sans: ");
        css.push_str(TYPOGRAPHY.sans_family);
        css.push_str(";\n  --font-mono: ");
        css.push_str(TYPOGRAPHY.mono_family);
        css.push_str(";\n");
        for (name, step) in [
            ("xs", TYPOGRAPHY.xs),
            ("sm", TYPOGRAPHY.sm),
            ("base", TYPOGRAPHY.base),
            ("md", TYPOGRAPHY.md),
            ("lg", TYPOGRAPHY.lg),
            ("xl", TYPOGRAPHY.xl),
            ("xxl", TYPOGRAPHY.xxl),
        ] {
            css.push_str("  --font-size-");
            css.push_str(name);
            css.push_str(": calc(");
            css.push_str(&step.size_px.to_string());
            css.push_str("px * var(--ui-font-scale, 1));\n");
            css.push_str("  --line-height-");
            css.push_str(name);
            css.push_str(": ");
            css.push_str(&step.line_height.to_string());
            css.push_str(";\n");
        }
        css.push_str("  --font-weight-regular: 400;\n  --font-weight-medium: 500;\n  --font-weight-semibold: 600;\n  --font-weight-bold: 700;\n");
        for (index, value) in SPACING_PX.into_iter().enumerate() {
            ThemeTokens::push_px(&mut css, &format!("space-{index}"), value);
        }
        ThemeTokens::push_px(&mut css, "sidebar-w", DIMENSIONS.sidebar_px);
        ThemeTokens::push_px(&mut css, "topbar-h", DIMENSIONS.topbar_px);
        ThemeTokens::push_px(
            &mut css,
            "action-panel-compact-w",
            DIMENSIONS.action_panel_compact_px,
        );
        ThemeTokens::push_px(
            &mut css,
            "action-panel-w",
            DIMENSIONS.action_panel_default_px,
        );
        ThemeTokens::push_px(&mut css, "detail-min-w", DIMENSIONS.detail_min_px);
        ThemeTokens::push_px(&mut css, "detail-w", DIMENSIONS.detail_default_px);
        ThemeTokens::push_px(&mut css, "detail-max-w", DIMENSIONS.detail_max_px);
        ThemeTokens::push_px(&mut css, "bottom-nav-h", DIMENSIONS.bottom_nav_px);
        ThemeTokens::push_px(&mut css, "content-max-w", DIMENSIONS.content_max_px);
        ThemeTokens::push_px(
            &mut css,
            "content-form-max-w",
            DIMENSIONS.content_form_max_px,
        );
        ThemeTokens::push_px(
            &mut css,
            "breakpoint-mobile",
            DIMENSIONS.mobile_breakpoint_px,
        );
        ThemeTokens::push_px(
            &mut css,
            "breakpoint-navigation",
            DIMENSIONS.navigation_breakpoint_px,
        );
        ThemeTokens::push_px(
            &mut css,
            "breakpoint-detail",
            DIMENSIONS.detail_breakpoint_px,
        );
        ThemeTokens::push_px(&mut css, "control-sm-h", DIMENSIONS.control_sm_px);
        ThemeTokens::push_px(&mut css, "control-md-h", DIMENSIONS.control_md_px);
        ThemeTokens::push_px(&mut css, "control-lg-h", DIMENSIONS.control_lg_px);
        ThemeTokens::push_px(&mut css, "window-min-w", DIMENSIONS.window_min_width_px);
        ThemeTokens::push_px(&mut css, "window-min-h", DIMENSIONS.window_min_height_px);
        ThemeTokens::push_px(
            &mut css,
            "window-default-w",
            DIMENSIONS.window_default_width_px,
        );
        ThemeTokens::push_px(
            &mut css,
            "window-default-h",
            DIMENSIONS.window_default_height_px,
        );
        ThemeTokens::push_ms(&mut css, "motion-duration-instant", MOTION.instant_ms);
        ThemeTokens::push_ms(&mut css, "motion-duration-fast", MOTION.fast_ms);
        ThemeTokens::push_ms(&mut css, "motion-duration-base", MOTION.base_ms);
        ThemeTokens::push_ms(&mut css, "motion-duration-slow", MOTION.slow_ms);
        ThemeTokens::push_ms(&mut css, "motion-duration-pulse", MOTION.pulse_ms);
        css.push_str("  --motion-ease-standard: ");
        css.push_str(MOTION.standard_easing);
        css.push_str(";\n  --motion-ease-entrance: ");
        css.push_str(MOTION.entrance_easing);
        css.push_str(";\n");
        css.push_str(&format!(
            "  --motion-duration-reduced: {}ms;\n",
            MOTION.reduced_ms
        ));
        css.push_str("}\n\n");
        css.push_str(include_str!("../assets/webui.css"));
        css
    })
}
