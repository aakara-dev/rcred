//! Colour palettes, shared with rjira.

use std::sync::atomic::{AtomicUsize, Ordering};

use ratatui::style::Color;

pub struct Palette {
    pub name: &'static str,
    pub accent: Color,
    pub accent2: Color,
    pub muted: Color,
    pub text: Color,
    pub success: Color,
    pub warn: Color,
    pub error: Color,
    pub info: Color,
    /// Selected rows and cards.
    pub sel_bg: Color,
    /// Status bar and inactive column headers.
    pub bar_bg: Color,
}

const fn rgb(hex: u32) -> Color {
    Color::Rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

pub const PALETTES: &[Palette] = &[
    Palette {
        name: "tokyonight",
        accent: rgb(0x7aa2f7),
        accent2: rgb(0xbb9af7),
        muted: rgb(0x565f89),
        text: rgb(0xc0caf5),
        success: rgb(0x9ece6a),
        warn: rgb(0xe0af68),
        error: rgb(0xf7768e),
        info: rgb(0x7dcfff),
        sel_bg: rgb(0x292e42),
        bar_bg: rgb(0x1f2335),
    },
    Palette {
        name: "catppuccin",
        accent: rgb(0x89b4fa),
        accent2: rgb(0xcba6f7),
        muted: rgb(0x6c7086),
        text: rgb(0xcdd6f4),
        success: rgb(0xa6e3a1),
        warn: rgb(0xf9e2af),
        error: rgb(0xf38ba8),
        info: rgb(0x94e2d5),
        sel_bg: rgb(0x45475a),
        bar_bg: rgb(0x313244),
    },
    Palette {
        name: "gruvbox",
        accent: rgb(0x83a598),
        accent2: rgb(0xd3869b),
        muted: rgb(0x928374),
        text: rgb(0xebdbb2),
        success: rgb(0xb8bb26),
        warn: rgb(0xfabd2f),
        error: rgb(0xfb4934),
        info: rgb(0x8ec07c),
        sel_bg: rgb(0x504945),
        bar_bg: rgb(0x3c3836),
    },
    Palette {
        name: "nord",
        accent: rgb(0x88c0d0),
        accent2: rgb(0xb48ead),
        muted: rgb(0x616e88),
        text: rgb(0xeceff4),
        success: rgb(0xa3be8c),
        warn: rgb(0xebcb8b),
        error: rgb(0xbf616a),
        info: rgb(0x81a1c1),
        sel_bg: rgb(0x434c5e),
        bar_bg: rgb(0x3b4252),
    },
];

/// One UI per process, so the active palette is global; rendering reads it
/// on every frame.
static CURRENT: AtomicUsize = AtomicUsize::new(0);

pub fn names() -> Vec<&'static str> {
    PALETTES.iter().map(|p| p.name).collect()
}

/// Switches the palette; false for an unknown name.
pub fn set(name: &str) -> bool {
    match PALETTES
        .iter()
        .position(|p| p.name.eq_ignore_ascii_case(name.trim()))
    {
        Some(i) => {
            CURRENT.store(i, Ordering::Relaxed);
            true
        }
        None => false,
    }
}

pub fn pal() -> &'static Palette {
    &PALETTES[CURRENT.load(Ordering::Relaxed)]
}
