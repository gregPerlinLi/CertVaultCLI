//! The shield of CertVault CLI, drawn like the loading screen of the web UI: lines first, then color, then a light
//! running along the outline.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;

use crate::sky::Dots;
use crate::theme::{Theme, blend};

type Point = (f32, f32);

const BLUE: (u8, u8, u8) = (66, 133, 244);
const SHADE: (u8, u8, u8) = (40, 121, 234);
const WHITE: (u8, u8, u8) = (255, 255, 255);

fn curve(out: &mut Vec<Point>, a: Point, b: Point, c: Point) {
    let p = *out.last().expect("a curve starts somewhere");
    for i in 1..=16 {
        let t = i as f32 / 16.0;
        let u = 1.0 - t;
        let at =
            |p: f32, a: f32, b: f32, c: f32| u * u * u * p + 3.0 * u * u * t * a + 3.0 * u * t * t * b + t * t * t * c;
        out.push((at(p.0, a.0, b.0, c.0), at(p.1, a.1, b.1, c.1)));
    }
}

fn shield() -> Vec<Point> {
    let mut p = vec![(9.0, 0.0), (-0.7, 4.4), (-0.7, 10.9)];
    curve(&mut p, (-0.8, 17.0), (3.4, 22.6), (9.0, 24.0));
    curve(&mut p, (14.6, 22.6), (18.7, 17.0), (18.7, 10.9));
    p.extend([(18.7, 4.4), (9.0, 0.0)]);
    p
}

/// Points of `assets/icon-small.svg`, moved into the coordinates of the shield
fn place(points: &[Point]) -> Vec<Point> {
    let unit = 24.0 / 287.73;
    points.iter().map(|(x, y)| ((x - 105.4) * unit + 9.0, y * unit)).collect()
}

/// The certificate with its ribbon, which is also the terminal window
fn card() -> Vec<Point> {
    place(&[
        (37.0, 62.0),
        (174.0, 62.0),
        (182.5, 65.5),
        (186.0, 74.0),
        (186.0, 172.0),
        (182.5, 180.5),
        (174.0, 184.0),
        (156.0, 184.0),
        (156.0, 242.0),
        (130.0, 216.0),
        (104.0, 242.0),
        (104.0, 184.0),
        (37.0, 184.0),
        (28.5, 180.5),
        (25.0, 172.0),
        (25.0, 74.0),
        (28.5, 65.5),
        (37.0, 62.0),
    ])
}

fn prompt() -> Vec<Point> {
    place(&[(42.0, 80.0), (72.0, 80.0), (102.0, 123.0), (72.0, 166.0), (42.0, 166.0), (72.0, 123.0), (42.0, 80.0)])
}

fn cursor() -> Vec<Point> {
    place(&[(106.0, 144.0), (166.0, 144.0), (166.0, 166.0), (106.0, 166.0), (106.0, 144.0)])
}

/// The shadow of the card
fn shadow() -> Vec<Point> {
    place(&[(182.5, 65.5), (442.5, 325.5), (288.5, 440.5), (28.5, 180.5)])
}

fn inside(shape: &[Point], (x, y): Point) -> bool {
    let mut hit = false;
    let mut j = shape.len() - 1;
    for i in 0..shape.len() {
        let (a, b) = (shape[i], shape[j]);
        if (a.1 > y) != (b.1 > y) && x < (b.0 - a.0) * (y - a.1) / (b.1 - a.1) + a.0 {
            hit = !hit;
        }
        j = i;
    }
    hit
}

/// Points of a path between two shares of its length
fn section(shape: &[Point], from: f32, to: f32) -> Vec<Point> {
    let step = |w: &[Point]| (w[1].0 - w[0].0).hypot(w[1].1 - w[0].1);
    let total: f32 = shape.windows(2).map(step).sum();
    let mut done = 0.0;
    let mut out = Vec::new();
    for w in shape.windows(2) {
        let len = step(w);
        let n = (len * 10.0).ceil().max(1.0) as usize;
        for i in 0..n {
            let t = i as f32 / n as f32;
            let share = (done + len * t) / total;
            if share >= from && share <= to {
                out.push((w[0].0 + (w[1].0 - w[0].0) * t, w[0].1 + (w[1].1 - w[0].1) * t));
            }
        }
        done += len;
    }
    out
}

fn ease(from: f32, length: f32, ms: f32) -> f32 {
    let t = ((ms - from) / length).clamp(0.0, 1.0);
    1.0 - (1.0 - t).powi(3)
}

/// Cells needed for a logo of `rows` rows
pub fn width(rows: u16) -> u16 {
    rows * 2
}

/// Draws the logo as it looks `ms` after the animation started
pub fn draw(buf: &mut Buffer, area: Rect, th: &Theme, ms: f32) {
    let unit = 24.0 / (area.height as f32 * 2.0);
    let left = 9.0 - area.width as f32 * unit / 2.0;
    let (shield, card, prompt, cursor, shadow) = (shield(), card(), prompt(), cursor(), shadow());

    let body = ease(750.0, 400.0, ms);
    let mark = ease(850.0, 400.0, ms);
    // The cursor blinks once
    let blink = (1450.0..1750.0).contains(&ms);
    if body > 0.0 && !th.mono() {
        // 3x3 samples per half block keep the edges smooth
        let pixel = |cx: u16, half: u16| {
            let mut sum = [0.0f32; 3];
            for i in 0..9 {
                let p = (
                    left + (cx as f32 + (i % 3) as f32 / 3.0 + 0.17) * unit,
                    (half as f32 + (i / 3) as f32 / 3.0 + 0.17) * unit,
                );
                let mut c = th.sky;
                if inside(&shield, p) {
                    c = blend(c, if inside(&shadow, p) { SHADE } else { BLUE }, body);
                    if inside(&prompt, p) || (inside(&cursor, p) && !blink) {
                        c = blend(c, SHADE, mark);
                    } else if inside(&card, p) {
                        c = blend(c, WHITE, mark);
                    }
                }
                sum[0] += c.0 as f32;
                sum[1] += c.1 as f32;
                sum[2] += c.2 as f32;
            }
            ((sum[0] / 9.0) as u8, (sum[1] / 9.0) as u8, (sum[2] / 9.0) as u8)
        };
        for y in 0..area.height {
            for x in 0..area.width {
                let (top, bottom) = (pixel(x, y * 2), pixel(x, y * 2 + 1));
                if top == th.sky && bottom == th.sky {
                    continue;
                }
                if let Some(cell) = buf.cell_mut((area.x + x, area.y + y)) {
                    cell.set_symbol("▀").set_fg(th.color(top)).set_bg(th.color(bottom));
                }
            }
        }
    }

    let to_dot = |p: Point| (((p.0 - left) / unit * 2.0) as i32, (p.1 / unit * 2.0) as i32);
    let lines = if th.mono() { 1.0 } else { 1.0 - ease(900.0, 300.0, ms) };
    if lines > 0.0 {
        let mut dots = Dots::new(area);
        let color = blend(th.sky, th.accent, lines);
        for p in section(&shield, 0.0, ease(0.0, 700.0, ms)) {
            dots.set(to_dot(p), color);
        }
        for (shape, from) in [(&card, 250.0), (&prompt, 400.0), (&cursor, 500.0)] {
            if ms > from {
                for p in section(shape, 0.0, ease(from, 550.0, ms)) {
                    dots.set(to_dot(p), color);
                }
            }
        }
        dots.paint(buf, th, body < 0.5 || th.mono());
    }

    if ms > 1200.0 {
        let head = (ms - 1200.0) / 1000.0;
        if head < 1.2 {
            for p in section(&shield, head - 0.2, head) {
                let (x, y) = to_dot(p);
                if let Some(cell) = buf.cell_mut((area.x + (x / 2).max(0) as u16, area.y + (y / 4).max(0) as u16)) {
                    // The upper or lower half of the cell, whichever the point is in
                    let light = th.color(blend(BLUE, WHITE, 0.6));
                    if cell.symbol() == "▀" && y / 2 % 2 == 0 {
                        cell.set_fg(light);
                    } else if cell.symbol() == "▀" {
                        cell.set_bg(light);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everything_is_inside_the_shield() {
        let (shield, card) = (shield(), card());
        assert!(card.iter().all(|p| inside(&shield, *p)));
        assert!(prompt().iter().chain(&cursor()).all(|p| inside(&card, *p)));
        assert!(!inside(&shield, (-0.6, 23.0)));
    }

    #[test]
    fn sections_grow_with_the_animation() {
        let s = shield();
        assert!(section(&s, 0.0, 0.3).len() < section(&s, 0.0, 0.9).len());
    }
}
