//! The trust constellation: roots on the left, the certificates they vouch for on the right.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;

use crate::data::{Cross, Data, Phase, noise};
use crate::theme::{Theme, blend};

type Rgb = (u8, u8, u8);

/// Lines made of braille dots: 2 x 4 per cell
pub struct Dots {
    area: Rect,
    cells: Vec<(u8, Rgb)>,
}

impl Dots {
    pub fn new(area: Rect) -> Self {
        Self { area, cells: vec![(0, (0, 0, 0)); area.width as usize * area.height as usize] }
    }

    pub fn set(&mut self, (x, y): (i32, i32), color: Rgb) {
        const BITS: [[u8; 2]; 4] = [[0x01, 0x08], [0x02, 0x10], [0x04, 0x20], [0x40, 0x80]];
        if x < 0 || y < 0 || x >= self.area.width as i32 * 2 || y >= self.area.height as i32 * 4 {
            return;
        }
        let cell = &mut self.cells[(y / 4) as usize * self.area.width as usize + (x / 2) as usize];
        cell.0 |= BITS[(y % 4) as usize][(x % 2) as usize];
        cell.1 = color;
    }

    /// `over`: also replace what is already drawn there
    pub fn paint(&self, buf: &mut Buffer, th: &Theme, over: bool) {
        for (i, &(bits, color)) in self.cells.iter().enumerate() {
            let at = (
                self.area.x + (i % self.area.width as usize) as u16,
                self.area.y + (i / self.area.width as usize) as u16,
            );
            if let Some(cell) = buf.cell_mut(at) {
                if bits != 0 && (over || cell.symbol() == " ") {
                    let glyph = char::from_u32(0x2800 + bits as u32).unwrap_or(' ');
                    cell.set_char(glyph).set_fg(th.color(color));
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body {
    Ca(usize),
    Cert(usize),
    /// A CA of another admin
    Foreign(usize),
}

#[derive(Clone, Copy, Debug)]
pub struct Star {
    pub body: Body,
    pub x: u16,
    pub y: u16,
    pub tier: u8,
    pub phase: Phase,
    pub glyph: &'static str,
    parent: Option<usize>,
    /// 0..1, how close an expiring star is to its end
    urgency: f32,
    life: f32,
}

/// Places every star; positions only depend on the data and the size
pub fn layout(area: Rect, data: &Data) -> Vec<Star> {
    let Data { cas, certs, foreign, .. } = data;
    let (w, h) = (area.width.max(8) as f32, area.height.max(4) as f32);
    let mut stars: Vec<Star> = Vec::new();
    let is_parent = |i: usize| cas.iter().any(|c| c.parent == Some(i));
    let tier = |i: usize| match (cas[i].root, is_parent(i)) {
        (true, _) => 0u8,
        (_, true) => 1,
        _ => 2,
    };
    // CAs without sub-CAs are spread evenly in tree order and the others sit amid their children: no chain
    // crosses another
    fn settle(cas: &[crate::data::Ca], i: usize, next: &mut f32, row: &mut [f32]) {
        let children: Vec<usize> = (0..cas.len()).filter(|&k| cas[k].parent == Some(i)).collect();
        if children.is_empty() {
            row[i] = *next + 0.5;
            *next += 1.0;
            return;
        }
        for &k in &children {
            settle(cas, k, next, row);
        }
        row[i] = children.iter().map(|&k| row[k]).sum::<f32>() / children.len() as f32;
    }
    let mut row = vec![0.0f32; cas.len()];
    let mut ends = 0.0;
    for i in (0..cas.len()).filter(|&i| cas[i].parent.is_none()) {
        settle(cas, i, &mut ends, &mut row);
    }
    // Those of others below, where they are in nobody's way
    let below = ends;
    ends += foreign.len() as f32;
    row.iter_mut().for_each(|y| *y /= ends.max(1.0));
    let mut taken: Vec<(u16, u16)> = Vec::new();
    let mut place = |x: f32, y: f32| {
        let x = area.x + (x * w).clamp(1.0, w - 2.0) as u16;
        let y = area.y + (y * h).clamp(0.0, h - 1.0) as u16;
        // Keep stars apart, so each can be pointed at
        let mut at = (x, y);
        for d in 0..area.height {
            let options = [y.saturating_add(d), y.saturating_sub(d)];
            let free = options.into_iter().find(|&yy| {
                yy >= area.y && yy < area.bottom() && !taken.iter().any(|t| t.1 == yy && t.0.abs_diff(x) < 3)
            });
            if let Some(yy) = free {
                at = (x, yy);
                break;
            }
        }
        taken.push(at);
        at
    };
    for (i, c) in cas.iter().enumerate() {
        let t = tier(i);
        let along = [0.07, 0.31, 0.53][t as usize] + noise(&c.uuid, 1) * 0.06;
        let (x, y) = place(along, row[i]);
        stars.push(Star {
            body: Body::Ca(i),
            x,
            y,
            tier: t,
            phase: c.phase(),
            glyph: ["◉", "●", "◆"][t as usize],
            parent: c.parent,
            urgency: 1.0 - (c.days as f32 / 30.0).clamp(0.0, 1.0),
            life: c.life(),
        });
    }
    for (i, c) in foreign.iter().enumerate() {
        let tier = if c.signs { 0 } else { 1 };
        let along = [0.07, 0.31][tier] + noise(&c.uuid, 1) * 0.06;
        let (x, y) = place(along, (below + i as f32 + 0.5) / ends);
        stars.push(Star {
            body: Body::Foreign(i),
            x,
            y,
            tier: tier as u8,
            phase: Phase::Live,
            glyph: "○",
            parent: None,
            urgency: 0.0,
            life: 0.5,
        });
    }
    for (i, c) in certs.iter().enumerate() {
        let siblings: Vec<usize> = (0..certs.len()).filter(|&k| certs[k].ca == c.ca).collect();
        let n = siblings.iter().position(|&k| k == i).unwrap_or(0) as f32;
        let offset = ((n + 0.5) / siblings.len() as f32 - 0.5) / ends.max(1.0);
        let (x, y) = place(0.7 + noise(&c.uuid, 5) * 0.26, c.ca.map_or(0.5, |a| row[a]) + offset);
        stars.push(Star {
            body: Body::Cert(i),
            x,
            y,
            tier: 3,
            phase: c.phase(),
            glyph: if c.phase() == Phase::Expiring { "✦" } else { "•" },
            parent: c.ca,
            urgency: 1.0 - (c.days as f32 / 30.0).clamp(0.0, 1.0),
            life: c.life(),
        });
    }
    stars
}

/// Dashed arrows from the CA that signed to the one it vouches for, bent to one side so mutual ones stay apart
pub fn draw_cross(
    buf: &mut Buffer,
    area: Rect,
    th: &Theme,
    stars: &[Star],
    cross: &[Cross],
    light: &[[f32; 2]],
    ms: f32,
) {
    let shown = ((ms - 330.0) / 420.0).clamp(0.0, 1.0);
    if shown == 0.0 {
        return;
    }
    let mut dots = Dots::new(area);
    let mut heads = Vec::new();
    for (n, c) in cross.iter().enumerate() {
        let find = |b: Body| stars.iter().find(|s| s.body == b);
        let (Some(from), Some(to)) = (find(c.from), find(c.to)) else { continue };
        let [signer, signed] = light.get(n).copied().unwrap_or_default();
        // `t`: place on the line, from the CA that signed
        let color = |t: f32| {
            let lit = (signer > 0.0 && t <= signer) || (signed > 0.0 && 1.0 - t <= signed);
            blend(th.well, th.accent, shown * if lit { 1.0 } else { 0.7 })
        };
        // In dots, which are about square
        let at = |s: &Star| (((s.x - area.x) * 2 + 1) as f32, ((s.y - area.y) * 4 + 2) as f32);
        let ((x0, y0), (x1, y1)) = (at(from), at(to));
        let (dx, dy) = (x1 - x0, y1 - y0);
        let length = dx.hypot(dy).max(1.0);
        let bend = (6.0 + length * 0.18).min(26.0);
        let inside = |v: f32, most: u16| v.clamp(1.0, most as f32 - 2.0);
        let cx = inside((x0 + x1) / 2.0 - dy / length * bend, area.width * 2);
        let cy = inside((y0 + y1) / 2.0 + dx / length * bend, area.height * 4);
        let steps = (length * 1.6) as i32 + 4;
        let point = |i: i32| {
            let t = i as f32 / steps as f32;
            let u = 1.0 - t;
            (u * u * x0 + 2.0 * u * t * cx + t * t * x1, u * u * y0 + 2.0 * u * t * cy + t * t * y1)
        };
        let cell = |(x, y): (f32, f32)| (area.x + (x / 2.0) as u16, area.y + (y / 4.0) as u16);
        // The arrow head is the last cell that touches neither a star nor the brackets around it
        let free = |(x, y): (u16, u16)| !stars.iter().any(|s| s.y == y && s.x.abs_diff(x) < 2);
        let Some(end) = (0..=steps).rev().find(|&i| free(cell(point(i)))) else { continue };
        for i in (0..end).filter(|i| i / 5 % 2 == 0) {
            let (x, y) = point(i);
            dots.set((x as i32, y as i32), color(i as f32 / end as f32));
        }
        let ((x, y), (tx, ty)) = (point(end), (x1, y1));
        let head = match ((tx - x).abs() > (ty - y).abs(), tx > x, ty > y) {
            (true, true, _) => "▸",
            (true, false, _) => "◂",
            (false, _, true) => "▾",
            _ => "▴",
        };
        heads.push((cell((x, y)), head, color(1.0)));
    }
    dots.paint(buf, th, true);
    for (at, head, color) in heads {
        if let Some(cell) = buf.cell_mut(at) {
            cell.set_symbol(head).set_fg(th.color(color));
        }
    }
}

/// `light`: how much of the link from a star to its issuer is lit, and of each cross-signing from both ends. `ms`: time since the page opened, stars light up
/// tier by tier. `pulse`: seconds for the glow of expiring stars.
#[allow(clippy::too_many_arguments)]
pub fn draw(
    buf: &mut Buffer,
    area: Rect,
    th: &Theme,
    stars: &[Star],
    cross: &[Cross],
    focus: Option<Body>,
    (light, cross_light): (&[(Body, f32)], &[[f32; 2]]),
    ms: f32,
    pulse: f32,
) {
    // Faint stars far away
    for y in area.y..area.bottom() {
        for x in area.x..area.right() {
            let n = noise(&format!("{}/{}", x - area.x, y - area.y), 11);
            if n < 0.018 {
                if let Some(cell) = buf.cell_mut((x, y)) {
                    cell.set_symbol("·").set_fg(th.mix(th.well, th.ink_faint, 0.25 + n * 20.0));
                }
            }
        }
    }

    let seen = |tier: u8| ((ms - tier as f32 * 110.0) / 420.0).clamp(0.0, 1.0);
    let center = |s: &Star| (((s.x - area.x) * 2 + 1) as f32, ((s.y - area.y) * 4 + 2) as f32);

    // The light last, on top of all links
    for hot in [false, true] {
        let mut dots = Dots::new(area);
        for s in stars {
            let lit = light.iter().find(|l| l.0 == s.body).map_or(0.0, |l| l.1);
            if hot && lit == 0.0 {
                continue;
            }
            let Some(p) = s.parent.and_then(|p| stars.iter().find(|q| q.body == Body::Ca(p))) else { continue };
            let ((x0, y0), (x1, y1)) = (center(p), center(s));
            let dim = !matches!(s.phase, Phase::Live | Phase::Expiring);
            let color = if hot { th.accent } else { th.star_link };
            let grown = seen(s.tier);
            let steps = ((x1 - x0).abs().max((y1 - y0).abs()) * 1.5).max(2.0) as i32;
            for i in 0..=(steps as f32 * grown) as i32 {
                if dim && !hot && i / 3 % 2 == 1 {
                    continue;
                }
                let t = i as f32 / steps as f32;
                let u = 1.0 - t;
                if hot && u > lit {
                    continue;
                }
                let mid = (x0 + x1) / 2.0;
                let x = u * u * u * x0 + 3.0 * u * t * mid + t * t * t * x1;
                let y = u * u * (1.0 + 2.0 * t) * y0 + t * t * (3.0 - 2.0 * t) * y1;
                dots.set((x as i32, y as i32), blend(th.well, color, 0.3 + grown * 0.7));
            }
        }
        dots.paint(buf, th, true);
    }
    draw_cross(buf, area, th, stars, cross, cross_light, ms);

    for s in stars {
        let shown = seen(s.tier);
        if shown == 0.0 {
            continue;
        }
        let base = match s.phase {
            Phase::Live => blend(th.star_dead, th.star_live, 0.45 + s.life * 0.55),
            Phase::Expiring => {
                let wave = 0.5 + 0.5 * (pulse * (2.4 + s.urgency * 2.8)).sin();
                blend(th.star_warn, th.well, 0.45 * wave)
            }
            _ => th.star_dead,
        };
        let focused = focus == Some(s.body);
        let color = if focused { th.accent } else { blend(th.well, base, shown) };
        if s.tier == 0 || focused {
            for (dx, glyph) in [(-1i32, "("), (1, ")")] {
                if let Some(cell) = buf.cell_mut(((s.x as i32 + dx) as u16, s.y)) {
                    cell.set_symbol(glyph).set_fg(th.mix(th.well, color, 0.6));
                }
            }
        }
        if let Some(cell) = buf.cell_mut((s.x, s.y)) {
            cell.set_symbol(s.glyph).set_fg(th.color(color));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stars_stay_inside_at_any_size() {
        let data = crate::data::demo();
        for (w, h) in [(20, 5), (60, 14), (200, 60)] {
            let area = Rect::new(3, 2, w, h);
            let stars = layout(area, &data);
            assert_eq!(stars.len(), data.cas.len() + data.certs.len() + data.foreign.len());
            assert!(stars.iter().all(|s| area.contains((s.x, s.y).into())));
        }
    }
}
