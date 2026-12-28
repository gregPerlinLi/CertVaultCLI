//! Colors of the web UI (DESIGN.md of CertVault), with its translucent tones blended onto the sky.

use ratatui::style::Color;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Dark,
    Light,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Depth {
    TrueColor,
    Ansi256,
    /// NO_COLOR: selections are shown inverted instead
    Mono,
}

type Rgb = (u8, u8, u8);

#[derive(Clone, Copy, Debug)]
pub struct Theme {
    pub mode: Mode,
    pub depth: Depth,
    pub sky: Rgb,
    pub panel: Rgb,
    pub overlay: Rgb,
    pub well: Rgb,
    pub hairline: Rgb,
    pub ink: Rgb,
    pub ink_muted: Rgb,
    pub ink_faint: Rgb,
    pub accent: Rgb,
    pub accent_soft: Rgb,
    pub accent_ink: Rgb,
    pub warn: Rgb,
    pub danger: Rgb,
    pub success: Rgb,
    pub star_live: Rgb,
    pub star_warn: Rgb,
    pub star_dead: Rgb,
    pub star_link: Rgb,
}

impl Theme {
    pub fn new(mode: Mode, depth: Depth) -> Self {
        match mode {
            Mode::Dark => Self {
                mode,
                depth,
                sky: (6, 10, 23),
                panel: (13, 19, 37),
                overlay: (17, 24, 45),
                well: (9, 14, 28),
                hairline: (38, 47, 72),
                ink: (242, 245, 252),
                ink_muted: (195, 204, 224),
                ink_faint: (154, 166, 194),
                accent: (107, 159, 247),
                accent_soft: (24, 42, 82),
                accent_ink: (6, 18, 43),
                warn: (251, 154, 79),
                danger: (248, 113, 113),
                success: (74, 222, 128),
                star_live: (207, 224, 255),
                star_warn: (251, 154, 79),
                star_dead: (95, 108, 140),
                star_link: (46, 66, 110),
            },
            Mode::Light => Self {
                mode,
                depth,
                sky: (232, 237, 247),
                panel: (247, 249, 253),
                overlay: (252, 253, 255),
                well: (237, 241, 248),
                hairline: (205, 212, 227),
                ink: (27, 35, 56),
                ink_muted: (70, 82, 111),
                ink_faint: (90, 103, 135),
                accent: (26, 98, 209),
                accent_soft: (219, 231, 249),
                accent_ink: (255, 255, 255),
                warn: (181, 65, 11),
                danger: (200, 30, 30),
                success: (21, 128, 61),
                star_live: (26, 98, 209),
                star_warn: (234, 88, 12),
                star_dead: (133, 146, 176),
                star_link: (170, 194, 233),
            },
        }
    }

    /// The color in what the terminal can show
    pub fn color(&self, c: Rgb) -> Color {
        match self.depth {
            Depth::TrueColor => Color::Rgb(c.0, c.1, c.2),
            Depth::Ansi256 => Color::Indexed(ansi256(c)),
            Depth::Mono => Color::Reset,
        }
    }

    pub fn mono(&self) -> bool {
        self.depth == Depth::Mono
    }

    /// `from` at 0.0, `to` at 1.0: fades and glows
    pub fn mix(&self, from: Rgb, to: Rgb, t: f32) -> Color {
        self.color(blend(from, to, t))
    }
}

pub fn blend(from: Rgb, to: Rgb, t: f32) -> Rgb {
    let t = t.clamp(0.0, 1.0);
    let ch = |a: u8, b: u8| (a as f32 + (b as f32 - a as f32) * t).round() as u8;
    (ch(from.0, to.0), ch(from.1, to.1), ch(from.2, to.2))
}

/// Nearest entry of the 6x6x6 cube or the gray ramp
fn ansi256(c: Rgb) -> u8 {
    const STEPS: [u8; 6] = [0, 95, 135, 175, 215, 255];
    let nearest = |v: u8| (0..6).min_by_key(|&i| STEPS[i].abs_diff(v)).unwrap_or(0);
    let distance = |a: Rgb, b: Rgb| {
        let d = |x: u8, y: u8| (x.abs_diff(y) as u32).pow(2);
        d(a.0, b.0) + d(a.1, b.1) + d(a.2, b.2)
    };
    let (r, g, b) = (nearest(c.0), nearest(c.1), nearest(c.2));
    let average = (c.0 as u32 + c.1 as u32 + c.2 as u32) / 3;
    let gray = (average.saturating_sub(3) / 10).min(23) as u8;
    let level = 8 + gray * 10;
    if distance(c, (level, level, level)) < distance(c, (STEPS[r], STEPS[g], STEPS[b])) {
        232 + gray
    } else {
        (16 + 36 * r + 6 * g + b) as u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blends_and_clamps() {
        assert_eq!(blend((0, 0, 0), (200, 100, 50), 0.5), (100, 50, 25));
        assert_eq!(blend((0, 0, 0), (200, 100, 50), 9.0), (200, 100, 50));
    }

    #[test]
    fn maps_to_256_colors() {
        assert_eq!(ansi256((0, 0, 0)), 16);
        assert_eq!(ansi256((255, 255, 255)), 231);
        assert_eq!(ansi256((128, 128, 128)), 244);
    }
}
