//! Drawing: islands over a sky, like the web UI.

use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::app::*;
use crate::demo::{self, Phase};
use crate::logo;
use crate::sky::{self, Body};
use crate::theme::{Theme, blend};

type Rgb = (u8, u8, u8);

/// Cuts to a width in cells; Chinese characters take two
pub fn fit(s: &str, width: u16) -> String {
    if s.width() <= width as usize {
        return s.to_string();
    }
    let mut out = String::new();
    let mut used = 1;
    for c in s.chars() {
        used += c.width().unwrap_or(0);
        if used > width as usize {
            break;
        }
        out.push(c);
    }
    if width > 0 {
        out.push('…');
    }
    out
}

fn cells(s: &str) -> u16 {
    s.width() as u16
}

struct Painter<'a> {
    buf: &'a mut Buffer,
    th: Theme,
    lang: Lang,
    hits: Vec<(Rect, Action)>,
    mouse: Option<(u16, u16)>,
}

impl Painter<'_> {
    fn fill(&mut self, r: Rect, bg: Rgb) {
        let r = r.intersection(self.buf.area);
        let (fg, bg) = (self.th.color(self.th.ink), self.th.color(bg));
        for y in r.y..r.bottom() {
            for x in r.x..r.right() {
                self.buf[(x, y)].reset();
                self.buf[(x, y)].set_fg(fg).set_bg(bg);
            }
        }
    }

    /// Writes at most `width` cells and returns the used ones; the background stays
    fn text(&mut self, x: u16, y: u16, width: u16, s: &str, color: Rgb) -> u16 {
        self.styled(x, y, width, s, Style::new().fg(self.th.color(color)))
    }

    fn bold(&mut self, x: u16, y: u16, width: u16, s: &str, color: Rgb) -> u16 {
        self.styled(x, y, width, s, Style::new().fg(self.th.color(color)).add_modifier(Modifier::BOLD))
    }

    fn styled(&mut self, x: u16, y: u16, width: u16, s: &str, style: Style) -> u16 {
        let area = self.buf.area;
        if y >= area.bottom() || x >= area.right() {
            return 0;
        }
        let s = fit(s, width.min(area.right() - x));
        self.buf.set_string(x, y, &s, style);
        cells(&s)
    }

    fn right(&mut self, right: u16, y: u16, s: &str, color: Rgb) {
        self.text(right.saturating_sub(cells(s)), y, cells(s), s, color);
    }

    fn center(&mut self, r: Rect, y: u16, s: &str, color: Rgb) {
        let w = cells(s).min(r.width);
        self.text(r.x + (r.width - w) / 2, y, w, s, color);
    }

    fn hover(&self, r: Rect) -> bool {
        self.mouse.is_some_and(|m| r.contains(m.into()))
    }

    fn click(&mut self, r: Rect, a: Action) {
        self.hits.push((r, a));
    }

    /// A rounded panel; returns the inside
    fn island(&mut self, r: Rect, title: &str, bg: Rgb, line: Rgb) -> Rect {
        if r.width < 4 || r.height < 3 {
            return Rect::new(r.x, r.y, 0, 0);
        }
        self.fill(r, bg);
        let (x1, y1) = (r.right() - 1, r.bottom() - 1);
        let line_color = self.th.color(line);
        let mut put = |x: u16, y: u16, s: &str| {
            if let Some(c) = self.buf.cell_mut((x, y)) {
                c.set_symbol(s).set_fg(line_color);
            }
        };
        for x in r.x + 1..x1 {
            put(x, r.y, "─");
            put(x, y1, "─");
        }
        for y in r.y + 1..y1 {
            put(r.x, y, "│");
            put(x1, y, "│");
        }
        for (x, y, s) in [(r.x, r.y, "╭"), (x1, r.y, "╮"), (r.x, y1, "╰"), (x1, y1, "╯")] {
            put(x, y, s);
        }
        if !title.is_empty() {
            let title = format!(" {title} ");
            self.bold(r.x + 2, r.y, r.width.saturating_sub(4), &title, self.th.ink);
        }
        Rect::new(r.x + 2, r.y + 1, r.width - 4, r.height - 2)
    }

    /// A pill; returns the cells it takes
    fn button(&mut self, x: u16, y: u16, label: &str, primary: bool, focused: bool, action: Action) -> u16 {
        let label = format!(" {label} ");
        let r = Rect::new(x, y, cells(&label), 1);
        let hot = focused || self.hover(r);
        let (fg, bg) = match (primary, hot) {
            (true, false) => (self.th.accent_ink, self.th.accent),
            (true, true) => (self.th.accent_ink, blend(self.th.accent, self.th.ink, 0.35)),
            (false, false) => (self.th.accent, self.th.accent_soft),
            (false, true) => (self.th.accent_ink, self.th.accent),
        };
        let style = Style::new().fg(self.th.color(fg)).bg(self.th.color(bg)).add_modifier(Modifier::BOLD);
        let style = if self.th.mono() && (primary || hot) { style.add_modifier(Modifier::REVERSED) } else { style };
        self.styled(x, y, r.width, &label, style);
        self.click(r, action);
        r.width
    }

    fn row_background(&mut self, r: Rect, selected: bool) {
        let bg = match (selected, self.hover(r)) {
            (true, _) => self.th.accent_soft,
            (false, true) => blend(self.th.panel, self.th.accent_soft, 0.5),
            _ => return,
        };
        self.fill(r, bg);
        if selected && self.th.mono() {
            self.buf.set_style(r, Style::new().add_modifier(Modifier::REVERSED));
        }
    }

    fn phase_color(&self, p: Phase) -> Rgb {
        match p {
            Phase::Live => self.th.success,
            Phase::Expiring => self.th.warn,
            Phase::Expired => self.th.danger,
            Phase::Disabled => self.th.ink_faint,
        }
    }

    fn phase_name(&self, p: Phase) -> &'static str {
        match p {
            Phase::Live => self.lang.t("Valid", "有效"),
            Phase::Expiring => self.lang.t("Expiring", "即将到期"),
            Phase::Expired => self.lang.t("Expired", "已过期"),
            Phase::Disabled => self.lang.t("Disabled", "已停用"),
        }
    }

    fn days(&self, d: i64) -> String {
        match (self.lang, d) {
            (Lang::En, d) if d < 0 => format!("{}d ago", -d),
            (Lang::En, d) => format!("{d}d left"),
            (Lang::Zh, d) if d < 0 => format!("过期 {} 天", -d),
            (Lang::Zh, d) => format!("剩 {d} 天"),
        }
    }

    /// Label and value on one line
    fn pair(&mut self, r: Rect, y: u16, label: &str, value: &str, color: Rgb) {
        if y < r.bottom() {
            self.text(r.x, y, 11, label, self.th.ink_faint);
            self.text(r.x + 12, y, r.width.saturating_sub(12), value, color);
        }
    }

    fn meter(&mut self, x: u16, y: u16, width: u16, share: f32, color: Rgb) {
        let full = (share.clamp(0.0, 1.0) * width as f32).round() as u16;
        for i in 0..width {
            let (line, c) = if i < full { ("━", color) } else { ("─", self.th.hairline) };
            self.text(x + i, y, 1, line, c);
        }
    }
}

/// Moves the colors of an area towards one color: 0 leaves them, 1 hides everything
fn veil(buf: &mut Buffer, area: Rect, to: Rgb, amount: f32) {
    let mixed = |c: Color| match c {
        Color::Rgb(r, g, b) => {
            let (r, g, b) = blend((r, g, b), to, amount);
            Color::Rgb(r, g, b)
        }
        other => other,
    };
    let area = area.intersection(buf.area);
    for y in area.y..area.bottom() {
        for x in area.x..area.right() {
            let cell = &mut buf[(x, y)];
            cell.fg = mixed(cell.fg);
            cell.bg = mixed(cell.bg);
        }
    }
}

fn ease_out(ms: f32, length: f32) -> f32 {
    1.0 - (1.0 - (ms / length).clamp(0.0, 1.0)).powi(3)
}

pub fn draw(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    let mut p = Painter { buf: frame.buffer_mut(), th: app.theme, lang: app.lang, hits: Vec::new(), mouse: app.mouse };
    p.fill(area, p.th.sky);
    if area.width < 46 || area.height < 16 {
        let hint = p.lang.t("Please enlarge the window", "请放大窗口");
        p.center(area, area.y + area.height / 2, hint, p.th.ink_muted);
        app.hits.clear();
        return;
    }
    if app.splash {
        splash(&mut p, area, app);
        app.hits.clear();
        return;
    }

    if app.overlay.is_some() {
        // Things behind a dialog do not react to the mouse
        p.mouse = None;
    }
    let content = shell(&mut p, area, app);
    match app.page {
        Page::Dashboard => dashboard(&mut p, content, app),
        Page::Certs => certs(&mut p, content, app),
        Page::Cas => authorities(&mut p, content, app),
        Page::Tools => tools(&mut p, content),
        Page::Activity => activity(&mut p, content),
    }
    let shown = ease_out(app.since(app.page_since), 260.0);
    if shown < 1.0 {
        veil(p.buf, content, p.th.sky, 1.0 - shown);
    }

    if let Some(overlay) = &app.overlay {
        let shown = ease_out(app.since(app.overlay_since), 200.0);
        veil(p.buf, area, p.th.sky, 0.6 * shown);
        p.mouse = app.mouse;
        p.click(area, Action::Close);
        let lift = if shown < 0.7 { 1 } else { 0 };
        match overlay {
            Overlay::Palette { query, selected } => palette(&mut p, area, app, query, *selected, lift),
            Overlay::Issue(form) => issue(&mut p, area, app, form, lift),
            Overlay::Cert(i) => certificate(&mut p, area, app, *i, lift),
            Overlay::Help => help(&mut p, area, lift),
        }
    }
    if let Some((message, _)) = &app.toast {
        let text = format!("✓ {message}");
        let w = cells(&text) + 4;
        let r = Rect::new(area.right().saturating_sub(w + 2), area.bottom() - 5, w, 3);
        let inner = p.island(r, "", p.th.overlay, p.th.success);
        p.text(inner.x, inner.y, inner.width, &text, p.th.success);
    }
    app.hits = p.hits;
}

fn splash(p: &mut Painter, area: Rect, app: &App) {
    let ms = app.since(app.started);
    let rows = (area.height - 6).min(18);
    let w = logo::width(rows).min(area.width);
    let top = area.y + (area.height - rows - 4) / 2;
    let th = p.th;
    logo::draw(p.buf, Rect::new(area.x + (area.width - w) / 2, top, w, rows), &th, ms);
    let shown = ease_out(ms - 900.0, 500.0);
    if ms > 900.0 {
        let name = "C e r t V a u l t";
        p.center(area, top + rows + 1, name, blend(th.sky, th.ink, shown));
        let line = p.lang.t("Trust, charted.", "星图信任链");
        p.center(area, top + rows + 3, line, blend(th.sky, th.ink_faint, shown));
    }
    let leaving = ease_out(ms - 2050.0, 250.0);
    if ms > 2050.0 {
        veil(p.buf, area, th.sky, leaving);
    }
}

/// Navigation, header and key hints; returns the area of the page
fn shell(p: &mut Painter, area: Rect, app: &App) -> Rect {
    let th = p.th;
    let tabs = area.width < 72;
    let side = if area.width >= 104 { 22 } else { 7 };
    let body = Rect::new(area.x + 1, area.y, area.width - 2, area.height - 1);
    let main = if tabs {
        let w = body.width / Page::ALL.len() as u16;
        for (i, page) in Page::ALL.into_iter().enumerate() {
            let r = Rect::new(body.x + i as u16 * w, body.bottom() - 1, w, 1);
            let active = app.page == page;
            if active {
                p.fill(r, th.accent_soft);
            }
            let label = if w >= 14 { format!("{} {}", page.icon(), page.title(p.lang)) } else { page.icon().into() };
            p.center(r, r.y, &label, if active { th.accent } else { th.ink_muted });
            p.click(r, Action::Go(page));
        }
        Rect::new(body.x, body.y, body.width, body.height - 1)
    } else {
        let nav = p.island(Rect::new(body.x, body.y, side, body.height), "", th.panel, th.hairline);
        let wide = side > 7;
        let mark = if wide { "◈ CertVault" } else { "◈" };
        p.bold(nav.x + 1, nav.y, nav.width, mark, th.accent);
        for (i, page) in Page::ALL.into_iter().enumerate() {
            let r = Rect::new(nav.x - 1, nav.y + 2 + i as u16 * 2, nav.width + 2, 1);
            if r.y >= nav.bottom() {
                break;
            }
            let active = app.page == page;
            p.row_background(r, active);
            let color = if active { th.accent } else { th.ink_muted };
            if active {
                p.text(r.x, r.y, 1, "▎", th.accent);
            }
            p.text(r.x + 2, r.y, 1, page.icon(), color);
            if wide {
                p.styled(r.x + 5, r.y, r.width - 5, page.title(p.lang), {
                    let s = Style::new().fg(th.color(color));
                    if active { s.add_modifier(Modifier::BOLD) } else { s }
                });
            }
            p.click(r, Action::Go(page));
        }
        if wide && nav.height > 18 {
            let y = nav.bottom() - 3;
            p.text(nav.x + 1, y, nav.width, "alice", th.ink);
            p.text(nav.x + 1, y + 1, nav.width, p.lang.t("Admin", "管理员"), th.accent);
            p.text(nav.x + 1, y + 2, nav.width, "vault.example.com", th.ink_faint);
        }
        Rect::new(body.x + side + 1, body.y, body.width - side - 1, body.height)
    };

    let head = p.island(Rect::new(main.x, main.y, main.width, 3), "", th.panel, th.hairline);
    p.bold(head.x, head.y, head.width, app.page.title(p.lang), th.ink);
    let issue = p.lang.t("+ Issue", "+ 签发证书");
    let mut x = head.right() - cells(issue) - 2;
    p.button(x, head.y, issue, true, false, Action::Issue);
    for (label, action) in [
        (p.lang.t("中文", "EN"), Action::Lang),
        (if th.mode == crate::theme::Mode::Dark { "☾" } else { "☀" }, Action::Theme),
        (p.lang.t("⌕ Ctrl+P", "⌕ Ctrl+P"), Action::Palette),
    ] {
        x = x.saturating_sub(cells(label) + 3);
        if x > head.x + 16 {
            p.button(x, head.y, label, false, false, action);
        }
    }

    let hints: &[(&str, &str)] = match (app.searching, app.page) {
        (true, _) => &[("Enter", p.lang.t("done", "完成")), ("Esc", p.lang.t("clear", "清除"))],
        (_, Page::Certs) => &[
            ("↑↓", p.lang.t("select", "选择")),
            ("Enter", p.lang.t("open", "打开")),
            ("/", p.lang.t("search", "搜索")),
            ("n", p.lang.t("issue", "签发")),
            ("?", p.lang.t("help", "帮助")),
            ("q", p.lang.t("quit", "退出")),
        ],
        _ => &[
            ("↑↓", p.lang.t("select", "选择")),
            ("Tab", p.lang.t("next page", "下一页")),
            ("Ctrl+P", p.lang.t("commands", "命令")),
            ("?", p.lang.t("help", "帮助")),
            ("q", p.lang.t("quit", "退出")),
        ],
    };
    let mut x = area.x + 2;
    for (key, what) in hints {
        let need = cells(key) + cells(what) + 4;
        if x + need > area.right() {
            break;
        }
        x += p.bold(x, area.bottom() - 1, 10, key, th.accent) + 1;
        x += p.text(x, area.bottom() - 1, 20, what, th.ink_faint) + 3;
    }
    let demo = p.lang.t("fictional demo data", "虚构演示数据");
    if x + cells(demo) + 2 < area.right() {
        p.right(area.right() - 2, area.bottom() - 1, demo, th.ink_faint);
    }
    Rect::new(main.x, main.y + 3, main.width, main.height - 3)
}

fn dashboard(p: &mut Painter, r: Rect, app: &App) {
    let th = p.th;
    let mut r = r;
    if r.height >= 20 {
        let healthy = app.count(Phase::Live) * 100 / app.certs.len().max(1);
        let tiles = [
            (app.cas.len().to_string(), p.lang.t("Authorities", "CA 证书"), th.accent),
            (app.certs.len().to_string(), p.lang.t("Certificates", "SSL 证书"), th.accent),
            (app.count(Phase::Expiring).to_string(), p.lang.t("Expiring soon", "即将到期"), th.warn),
            (format!("{healthy}%"), p.lang.t("Healthy", "健康"), th.success),
        ];
        let w = r.width / 4;
        for (i, (value, label, color)) in tiles.iter().enumerate() {
            let x = r.x + i as u16 * w;
            let width = if i == 3 { r.right() - x } else { w };
            let inner = p.island(Rect::new(x, r.y, width, 4), "", th.panel, th.hairline);
            p.bold(inner.x, inner.y, inner.width, value, *color);
            p.text(inner.x, inner.y + 1, inner.width, label, th.ink_muted);
        }
        r = Rect::new(r.x, r.y + 4, r.width, r.height - 4);
    }
    let (left, right) = if r.width >= 96 {
        let w = r.width * 64 / 100;
        (Rect { width: w, ..r }, Some(Rect::new(r.x + w, r.y, r.width - w, r.height)))
    } else if r.height >= 22 {
        let h = r.height * 60 / 100;
        (Rect { height: h, ..r }, Some(Rect::new(r.x, r.y + h, r.width, r.height - h)))
    } else {
        (r, None)
    };

    let inner = p.island(left, p.lang.t("Trust constellation", "信任星图"), th.well, th.hairline);
    if inner.height >= 5 {
        let map = Rect::new(inner.x, inner.y + 1, inner.width, inner.height - 3);
        let heads =
            [p.lang.t("ROOTS", "根 CA"), p.lang.t("INTERMEDIATES", "中间 CA"), p.lang.t("CERTIFICATES", "SSL 证书")];
        p.text(inner.x, inner.y, inner.width / 3, heads[0], th.ink_faint);
        p.center(inner, inner.y, heads[1], th.ink_faint);
        p.right(inner.right(), inner.y, heads[2], th.ink_faint);
        let stars = sky::layout(map, &app.cas, &app.certs);
        let pulse = if app.reduced { 0.0 } else { app.started.elapsed().as_secs_f32() };
        sky::draw(p.buf, map, &th, &stars, app.focus, app.since(app.page_since), pulse);
        for s in &stars {
            p.click(Rect::new(s.x.saturating_sub(1), s.y, 3, 1), Action::Focus(s.body));
        }
        let y = inner.bottom() - 1;
        match app.focus {
            Some(body) => {
                let (name, kind, phase, days) = match body {
                    Body::Ca(i) => {
                        let c = &app.cas[i];
                        (&c.name, "CA", c.phase(), c.days)
                    }
                    Body::Cert(i) => {
                        let c = &app.certs[i];
                        (&c.name, "SSL", c.phase(), c.days)
                    }
                };
                let used = p.bold(inner.x, y, inner.width / 2, name, th.ink);
                let rest = format!("  {kind} · {} · {}", p.phase_name(phase), p.days(days));
                p.text(inner.x + used, y, inner.width - used, &rest, p.phase_color(phase));
            }
            None => {
                let mut x = inner.x;
                for phase in [Phase::Live, Phase::Expiring, Phase::Expired] {
                    let dot = if phase == Phase::Live { th.star_live } else { p.phase_color(phase) };
                    x += p.text(x, y, 2, "● ", dot);
                    let label = format!("{} {}", app.count(phase), p.phase_name(phase));
                    x += p.text(x, y, inner.right().saturating_sub(x), &label, th.ink_muted) + 3;
                }
            }
        }
    }

    if let Some(right) = right {
        runway(p, right, app);
    }
}

fn runway(p: &mut Painter, r: Rect, app: &App) {
    let th = p.th;
    let inner = p.island(r, p.lang.t("Expiry runway", "到期时间线"), th.panel, th.hairline);
    if inner.height < 5 {
        return;
    }
    let mut due: Vec<usize> = (0..app.certs.len()).filter(|&i| app.certs[i].days <= 90).collect();
    due.sort_by_key(|&i| app.certs[i].days);
    let w = inner.width;
    for x in 0..w {
        let warm = 1.0 - (x as f32 / (w as f32 / 3.0)).min(1.0);
        let bg = blend(th.well, th.warn, warm * 0.28);
        p.fill(Rect::new(inner.x + x, inner.y + 1, 1, 1), bg);
    }
    let grown = ease_out(app.since(app.page_since), 700.0) * 90.0;
    for &i in &due {
        let d = app.certs[i].days.max(0) as f32;
        if d <= grown {
            let x = inner.x + (d / 90.0 * (w - 1) as f32) as u16;
            let c = if d <= 30.0 { th.warn } else { th.accent };
            p.text(x, inner.y + 1, 1, "┃", c);
        }
    }
    p.text(inner.x, inner.y + 2, w, p.lang.t("today", "今天"), th.ink_faint);
    p.text(inner.x + w / 3, inner.y + 2, 4, "30", th.ink_faint);
    p.text(inner.x + w * 2 / 3, inner.y + 2, 4, "60", th.ink_faint);
    p.right(inner.right(), inner.y + 2, p.lang.t("90 days", "90 天"), th.ink_faint);

    // Two lines per certificate when there is room
    let list = Rect::new(inner.x, inner.y + 4, w, inner.height.saturating_sub(4));
    let step = if list.height as usize >= due.len() * 2 { 2 } else { 1 };
    for (n, &i) in due.iter().take((list.height / step) as usize).enumerate() {
        let c = &app.certs[i];
        let y = list.y + n as u16 * step;
        let row = Rect::new(list.x - 1, y, w + 2, 1);
        p.row_background(row, false);
        let days = p.days(c.days);
        let color = match c.phase() {
            Phase::Live => th.ink_muted,
            other => p.phase_color(other),
        };
        p.text(list.x, y, w.saturating_sub(cells(&days) + 1), &c.name, th.ink);
        p.right(list.right(), y, &days, color);
        p.click(row, Action::OpenCert(i));
    }
}

fn certs(p: &mut Painter, r: Rect, app: &App) {
    let th = p.th;
    let split = r.width >= 100;
    let list = if split { Rect { width: r.width * 62 / 100, ..r } } else { r };
    let visible = app.visible_certs();
    let title = format!("{} · {}", p.lang.t("Certificates", "SSL 证书"), visible.len());
    let inner = p.island(list, &title, th.panel, th.hairline);
    if inner.height < 5 {
        return;
    }

    let bar = Rect::new(inner.x, inner.y, inner.width, 1);
    p.fill(bar, if app.searching { th.accent_soft } else { th.well });
    p.text(bar.x + 1, bar.y, 1, "⌕", if app.searching { th.accent } else { th.ink_faint });
    if app.search.is_empty() && !app.searching {
        let hint = p.lang.t("Search name, comment, CA or UUID", "搜索名称、备注、CA 或 UUID");
        p.text(bar.x + 3, bar.y, bar.width - 4, hint, th.ink_faint);
    } else {
        let used = p.text(bar.x + 3, bar.y, bar.width - 5, &app.search, th.ink);
        if app.searching {
            p.text(bar.x + 3 + used, bar.y, 1, "▏", th.accent);
        }
    }
    p.click(bar, Action::Search);

    let w = inner.width;
    let show_ca = w >= 74;
    let show_algorithm = w >= 58;
    let expiry = 12;
    let ca_width = if show_ca { 22 } else { 0 };
    let algorithm_width = if show_algorithm { 11 } else { 0 };
    let name_width = w - 2 - expiry - ca_width - algorithm_width;
    let head = inner.y + 2;
    let x_ca = inner.x + 2 + name_width;
    let x_algorithm = x_ca + ca_width;
    p.text(inner.x + 2, head, name_width, p.lang.t("NAME", "名称"), th.ink_faint);
    if show_ca {
        p.text(x_ca, head, ca_width, p.lang.t("ISSUER", "签发 CA"), th.ink_faint);
    }
    if show_algorithm {
        p.text(x_algorithm, head, algorithm_width, p.lang.t("KEY", "密钥"), th.ink_faint);
    }
    p.right(inner.right(), head, p.lang.t("EXPIRES", "有效期"), th.ink_faint);

    let rows = Rect::new(inner.x, head + 1, w, inner.bottom().saturating_sub(head + 1));
    if visible.is_empty() {
        p.center(rows, rows.y + rows.height / 2, p.lang.t("Nothing matches", "没有匹配的证书"), th.ink_muted);
        return;
    }
    let selected = visible.iter().position(|&i| i == app.cert).unwrap_or(0);
    let step = if rows.height as usize >= visible.len() * 2 { 2 } else { 1 };
    let page = (rows.height / step).max(1) as usize;
    let first = selected.saturating_sub(page / 2).min(visible.len().saturating_sub(page));
    for (n, &i) in visible.iter().skip(first).take(page).enumerate() {
        let c = &app.certs[i];
        let y = rows.y + n as u16 * step;
        let row = Rect::new(rows.x - 1, y, w + 2, 1);
        let active = i == app.cert;
        p.row_background(row, active);
        if active {
            p.text(row.x, y, 1, "▎", th.accent);
        }
        p.text(rows.x, y, 1, "●", p.phase_color(c.phase()));
        if active {
            p.bold(rows.x + 2, y, name_width - 1, &c.name, th.ink);
        } else {
            p.text(rows.x + 2, y, name_width - 1, &c.name, th.ink);
        }
        if show_ca {
            p.text(x_ca, y, ca_width - 2, &app.cas[c.ca].name, th.ink_muted);
        }
        if show_algorithm {
            p.text(x_algorithm, y, algorithm_width - 1, &c.algorithm, th.ink_faint);
        }
        let color = match c.phase() {
            Phase::Live => th.ink_muted,
            other => p.phase_color(other),
        };
        p.right(rows.right(), y, &p.days(c.days), color);
        p.click(row, Action::PickCert(i));
    }

    if split {
        let side = Rect::new(list.right(), r.y, r.width - list.width, r.height);
        let inner = p.island(side, p.lang.t("Details", "详细信息"), th.panel, th.hairline);
        cert_details(p, inner, app, app.cert);
    }
}

fn cert_details(p: &mut Painter, r: Rect, app: &App, i: usize) {
    let th = p.th;
    let c = &app.certs[i];
    if r.height < 4 {
        return;
    }
    p.bold(r.x, r.y, r.width, &c.name, th.ink);
    p.text(r.x, r.y + 1, r.width, &c.comment, th.ink_muted);
    let color = p.phase_color(c.phase());
    let status = format!("● {} · {}", p.phase_name(c.phase()), p.days(c.days));
    p.text(r.x, r.y + 3, r.width, &status, color);
    if r.height > 4 {
        p.meter(r.x, r.y + 4, r.width, c.life(), color);
    }
    let mut y = r.y + 6;
    let validity = format!("{} {}", c.validity, p.lang.t("days", "天"));
    for (label, value) in [
        (p.lang.t("Issuer", "签发 CA"), app.cas[c.ca].name.clone()),
        (p.lang.t("Key", "密钥"), c.algorithm.clone()),
        (p.lang.t("Validity", "有效期"), validity),
        ("UUID", c.uuid.clone()),
    ] {
        p.pair(r, y, label, &value, th.ink);
        y += 1;
    }
    for (n, san) in c.sans.iter().enumerate() {
        let label = if n == 0 { p.lang.t("Names", "备用名称") } else { "" };
        p.pair(r, y, label, san, th.ink);
        y += 1;
    }

    // The chain from the root down, drawn like the constellation
    let mut chain = vec![c.ca];
    while let Some(parent) = app.cas[chain[chain.len() - 1]].parent {
        chain.push(parent);
    }
    y += 1;
    if y + chain.len() as u16 * 2 + 1 < r.bottom() {
        p.text(r.x, y, r.width, p.lang.t("CHAIN OF TRUST", "信任链"), th.ink_faint);
        y += 1;
        for (n, &ca) in chain.iter().rev().enumerate() {
            let glyph = if n == 0 {
                "◉"
            } else if n + 1 == chain.len() {
                "◆"
            } else {
                "●"
            };
            p.text(r.x + 1, y, 1, glyph, th.star_live);
            p.text(r.x + 4, y, r.width - 4, &app.cas[ca].name, th.ink_muted);
            p.text(r.x + 1, y + 1, 1, "│", th.star_link);
            y += 2;
        }
        p.text(r.x + 1, y, 1, "✦", color);
        p.text(r.x + 4, y, r.width - 4, &c.name, th.ink);
    }
}

fn authorities(p: &mut Painter, r: Rect, app: &App) {
    let th = p.th;
    let split = r.width >= 86;
    let list = if split { Rect { width: r.width * 58 / 100, ..r } } else { r };
    let inner = p.island(list, p.lang.t("Authorities", "CA 证书"), th.panel, th.hairline);
    let tree = app.ca_tree();
    let step = if inner.height as usize > tree.len() * 2 { 2 } else { 1 };
    for (n, &(i, depth)) in tree.iter().enumerate() {
        let c = &app.cas[i];
        let y = inner.y + 1 + n as u16 * step;
        if y >= inner.bottom() {
            break;
        }
        let row = Rect::new(inner.x - 1, y, inner.width + 2, 1);
        p.row_background(row, app.ca == i);
        let x = inner.x + depth as u16 * 4;
        // Lines of every level above that has more to come below this row
        for level in 1..=depth {
            let more = tree[n + 1..].iter().take_while(|t| t.1 >= level).any(|t| t.1 == level);
            let x = inner.x + level as u16 * 4 - 3;
            if level == depth {
                p.text(x, y, 2, if more { "├─" } else { "╰─" }, th.star_link);
            } else if more {
                p.text(x, y, 1, "│", th.star_link);
            }
            if step == 2 && (more || level == depth) {
                p.text(x, y - 1, 1, "│", th.star_link);
            }
        }
        let glyph = ["◉", "●", "◆"][depth.min(2)];
        let color = if c.phase() == Phase::Live { th.star_live } else { p.phase_color(c.phase()) };
        p.text(x, y, 1, glyph, color);
        let days = if c.available { p.days(c.days) } else { p.phase_name(Phase::Disabled).into() };
        let space = inner.right().saturating_sub(x + 3 + cells(&days));
        p.text(x + 2, y, space, &c.name, if c.available { th.ink } else { th.ink_faint });
        let color = if c.phase() == Phase::Live { th.ink_muted } else { p.phase_color(c.phase()) };
        p.right(inner.right(), y, &days, color);
        p.click(row, Action::PickCa(i));
    }
    if split {
        let side = Rect::new(list.right(), r.y, r.width - list.width, r.height);
        let inner = p.island(side, p.lang.t("Details", "详细信息"), th.panel, th.hairline);
        let c = &app.cas[app.ca];
        p.bold(inner.x, inner.y, inner.width, &c.name, th.ink);
        let color = p.phase_color(c.phase());
        let status = format!("● {} · {}", p.phase_name(c.phase()), p.days(c.days));
        p.text(inner.x, inner.y + 2, inner.width, &status, color);
        p.meter(inner.x, inner.y + 3, inner.width, c.days as f32 / c.validity as f32, color);
        let parent =
            c.parent.map_or(p.lang.t("Self-signed root", "自签名根 CA").into(), |i| app.cas[i].name.clone());
        let signed = app.certs.iter().filter(|k| k.ca == app.ca).count().to_string();
        for (n, (label, value)) in [
            (p.lang.t("Issuer", "签发者"), parent),
            (p.lang.t("Key", "密钥"), c.algorithm.to_string()),
            (p.lang.t("Signed", "已签发"), signed),
            ("UUID", c.uuid.clone()),
        ]
        .into_iter()
        .enumerate()
        {
            p.pair(inner, inner.y + 5 + n as u16, label, &value, th.ink);
        }
    }
}

fn tools(p: &mut Painter, r: Rect) {
    let th = p.th;
    let cards = [
        (
            "⌕",
            p.lang.t("Inspect", "解析证书"),
            p.lang.t("Read a certificate, CSR or PFX", "查看证书、CSR 或 PFX 的内容"),
        ),
        ("⛓", p.lang.t("Check a chain", "检查证书链"), p.lang.t("Order and verify a chain", "排序并验证证书链")),
        (
            "⚿",
            p.lang.t("Check a private key", "检查私钥"),
            p.lang.t("Does it match the certificate?", "是否与证书匹配"),
        ),
        ("⇄", p.lang.t("Convert", "格式转换"), "PEM · DER · PFX"),
    ];
    let columns = if r.width >= 76 { 2 } else { 1 };
    let w = r.width / columns;
    let h = 5.min(r.height / (4 / columns)).max(4);
    for (i, (icon, name, about)) in cards.into_iter().enumerate() {
        let column = i as u16 % columns;
        let x = r.x + column * w;
        let width = if column + 1 == columns { r.right() - x } else { w };
        let card = Rect::new(x, r.y + i as u16 / columns * h, width, h);
        if card.bottom() > r.bottom() {
            break;
        }
        let line = if p.hover(card) { th.accent } else { th.hairline };
        let inner = p.island(card, "", th.panel, line);
        p.text(inner.x, inner.y, 2, icon, th.accent);
        p.bold(inner.x + 3, inner.y, inner.width - 3, name, th.ink);
        p.text(inner.x + 3, inner.y + 1, inner.width - 3, about, th.ink_muted);
    }
}

fn activity(p: &mut Painter, r: Rect) {
    let th = p.th;
    let inner = p.island(r, p.lang.t("Your recent operations", "你最近的操作"), th.panel, th.hairline);
    for (n, (en, zh, target, minutes, client)) in demo::ACTIVITY.iter().enumerate() {
        let y = inner.y + 1 + n as u16 * 2;
        if y >= inner.bottom() {
            break;
        }
        let when = match (p.lang, minutes) {
            (Lang::En, m) if *m < 60 => format!("{m} min ago"),
            (Lang::En, m) if *m < 1440 => format!("{} h ago", m / 60),
            (Lang::En, m) => format!("{} d ago", m / 1440),
            (Lang::Zh, m) if *m < 60 => format!("{m} 分钟前"),
            (Lang::Zh, m) if *m < 1440 => format!("{} 小时前", m / 60),
            (Lang::Zh, m) => format!("{} 天前", m / 1440),
        };
        p.text(inner.x, y, 1, "●", th.accent);
        if y + 1 < inner.bottom() && n + 1 < demo::ACTIVITY.len() {
            p.text(inner.x, y + 1, 1, "│", th.hairline);
        }
        p.text(inner.x + 3, y, 21, p.lang.t(en, zh), th.ink);
        p.text(inner.x + 25, y, inner.width.saturating_sub(42), target, th.ink_muted);
        p.right(inner.right(), y, &when, th.ink_faint);
        if inner.width > 70 {
            p.right(inner.right() - 13, y, client, th.accent);
        }
    }
}

/// A dialog in the middle; `lift` starts it a row lower
fn dialog(p: &mut Painter, area: Rect, w: u16, h: u16, title: &str, lift: u16) -> Rect {
    let w = w.min(area.width - 2);
    let h = h.min(area.height - 2);
    let y = (area.y + (area.height - h) / 2 + lift).min(area.bottom() - h);
    let r = Rect::new(area.x + (area.width - w) / 2, y, w, h);
    // Wide characters cut in half by the edges: the left ones would shift the line, the right ones leave a hole
    for y in r.y..r.bottom() {
        if r.x > 0 && p.buf[(r.x - 1, y)].symbol().width() > 1 {
            p.buf[(r.x - 1, y)].set_symbol(" ");
        }
        if r.right() < area.right() && p.buf[(r.right() - 1, y)].symbol().width() > 1 {
            let bg = p.buf[(r.right() - 1, y)].bg;
            p.buf[(r.right(), y)].set_symbol(" ").set_bg(bg);
        }
    }
    let inner = p.island(r, title, p.th.overlay, p.th.accent);
    p.click(r, Action::Nothing);
    let close = Rect::new(r.right() - 5, r.y, 3, 1);
    p.text(close.x, close.y, 3, " × ", p.th.ink_muted);
    p.click(close, Action::Close);
    inner
}

fn palette(p: &mut Painter, area: Rect, app: &App, query: &str, selected: usize, lift: u16) {
    let th = p.th;
    let commands = app.commands(query);
    let r = dialog(p, area, 64, 17, p.lang.t("Commands", "命令面板"), lift);
    let used = p.text(r.x + 2, r.y, r.width - 4, query, th.ink);
    p.text(r.x, r.y, 1, "›", th.accent);
    p.text(r.x + 2 + used, r.y, 1, "▏", th.accent);
    if query.is_empty() {
        let hint = p.lang.t("Type a command or certificate", "输入命令或证书名称");
        p.text(r.x + 3, r.y, r.width - 3, hint, th.ink_faint);
    }
    for x in r.x..r.right() {
        p.text(x, r.y + 1, 1, "─", th.hairline);
    }
    let rows = (r.height - 2) as usize;
    let first = selected.saturating_sub(rows - 1);
    if commands.is_empty() {
        p.center(r, r.y + 5, p.lang.t("Nothing matches", "没有匹配的结果"), th.ink_muted);
    }
    for (n, (name, key, _)) in commands.iter().enumerate().skip(first).take(rows) {
        let y = r.y + 2 + (n - first) as u16;
        let row = Rect::new(r.x - 1, y, r.width + 2, 1);
        p.row_background(row, n == selected);
        p.text(r.x + 1, y, r.width - 8, name, if n == selected { th.accent } else { th.ink });
        p.right(r.right(), y, key, th.ink_faint);
        p.click(row, Action::Run(n));
    }
}

fn issue(p: &mut Painter, area: Rect, app: &App, f: &IssueForm, lift: u16) {
    let th = p.th;
    let r = dialog(p, area, 76, 19, p.lang.t("Issue a certificate", "签发证书"), lift);
    if let Some(sent) = f.sent {
        return issuing(p, r, app, f, app.since(sent));
    }
    let gap = if r.height >= 16 { 2 } else { 1 };
    let label_width = 14;
    let x = r.x + label_width;
    let w = r.width - label_width;
    let issuers: Vec<String> = app.issuers().iter().map(|&i| app.cas[i].name.clone()).collect();
    let days: Vec<String> = VALIDITY.iter().map(|d| format!("{d} {}", p.lang.t("days", "天"))).collect();
    let algorithms: Vec<String> = ALGORITHMS.iter().map(|a| a.to_string()).collect();
    let labels = [
        p.lang.t("Name *", "名称 *"),
        p.lang.t("Other names", "备用名称"),
        p.lang.t("Issuer", "签发 CA"),
        p.lang.t("Key", "密钥算法"),
        p.lang.t("Validity", "有效期"),
        p.lang.t("Comment", "备注"),
    ];
    for (n, label) in labels.into_iter().enumerate() {
        let y = r.y + 1 + n as u16 * gap;
        let focused = f.focus == n;
        p.text(r.x, y, label_width - 1, label, if focused { th.accent } else { th.ink_muted });
        let choices = match n {
            F_CA => Some((&issuers, f.ca)),
            F_ALGORITHM => Some((&algorithms, f.algorithm)),
            F_VALIDITY => Some((&days, f.validity)),
            _ => None,
        };
        let Some((options, chosen)) = choices else {
            let (value, hint) = match n {
                F_NAME => (&f.name, "app.example.com"),
                F_SAN => (&f.san, "www.example.com, 10.0.0.1"),
                _ => (&f.comment, p.lang.t("What is it for?", "这张证书的用途是？")),
            };
            let field = Rect::new(x, y, w, 1);
            p.fill(field, if focused { th.accent_soft } else { th.well });
            if f.error && n == F_NAME {
                p.text(x + 1, y, w - 2, p.lang.t("Enter a name first", "请先填写名称"), th.danger);
            } else if value.is_empty() {
                p.text(x + 2, y, w - 3, hint, th.ink_faint);
            }
            let used = p.text(x + 1, y, w - 3, value, th.ink);
            if focused {
                p.text(x + 1 + used, y, 1, "▏", th.accent);
            }
            p.click(field, Action::Field(n));
            continue;
        };
        // All choices side by side when they fit, else the chosen one between arrows
        let total: u16 = options.iter().map(|o| cells(o) + 3).sum();
        if total <= w {
            let mut at = x;
            for (k, option) in options.iter().enumerate() {
                at += p.button(at, y, option, k == chosen, false, Action::Choose(n, k)) + 1;
            }
            if focused {
                p.text(x - 2, y, 1, "›", th.accent);
            }
        } else {
            let len = options.len();
            let mut at = x + p.button(x, y, "‹", false, false, Action::Choose(n, (chosen + len - 1) % len)) + 1;
            at += p.button(at, y, &options[chosen], true, focused, Action::Field(n)) + 1;
            p.button(at, y, "›", false, false, Action::Choose(n, (chosen + 1) % len));
        }
    }
    let y = r.bottom() - 1;
    let label = p.lang.t("Issue", "签发");
    p.button(r.right() - cells(label) - 2, y, label, true, f.focus == F_SUBMIT, Action::Submit);
    let hint = p.lang.t("Tab next · ←→ choose · Esc cancel", "Tab 下一项 · ←→ 选择 · Esc 取消");
    p.text(r.x, y, r.width - 12, hint, th.ink_faint);
}

/// The new star joins its chain
fn issuing(p: &mut Painter, r: Rect, app: &App, f: &IssueForm, ms: f32) {
    let th = p.th;
    let ca = &app.cas[app.issuers()[f.ca]];
    let y = r.y + r.height / 2 - 2;
    let (left, right) = (r.x + r.width / 5, r.right() - r.width / 5);
    let done = f.done.is_some();
    let reach = if done { 1.0 } else { ease_out(ms, 1300.0) };
    let end = left + 2 + ((right - left - 4) as f32 * reach) as u16;
    for x in left + 2..end {
        let t = (x - left) as f32 / (right - left) as f32;
        p.text(x, y, 1, "─", blend(th.star_link, if done { th.success } else { th.accent }, t));
    }
    p.text(left, y, 1, "◆", th.star_live);
    p.text(right, y, 1, if done { "✦" } else { "·" }, if done { th.success } else { th.ink_faint });
    let around = |x: u16| Rect::new(x.saturating_sub(14).max(r.x), y, 28.min(r.width / 2), 1);
    p.center(around(left), y + 1, &ca.name, th.ink_muted);
    p.center(around(right).intersection(r), y + 1, f.name.trim(), th.ink);
    if done {
        p.center(r, y - 3, p.lang.t("✓ Certificate issued", "✓ 证书已签发"), th.success);
        let note = p.lang.t("The private key stays off the screen.", "私钥不会显示在屏幕上。");
        p.center(r, y + 4, note, th.ink_muted);
        let label = p.lang.t("Show certificate", "查看证书");
        let x = r.x + (r.width - cells(label) - 2) / 2;
        p.button(x, r.bottom() - 1, label, true, false, Action::Submit);
    } else {
        p.center(r, y - 3, p.lang.t("Signing…", "正在签名…"), th.accent);
    }
}

fn certificate(p: &mut Painter, area: Rect, app: &App, i: usize, lift: u16) {
    let r = dialog(p, area, 66, 26, p.lang.t("Certificate", "证书"), lift);
    cert_details(p, r, app, i);
}

fn help(p: &mut Painter, area: Rect, lift: u16) {
    let th = p.th;
    let r = dialog(p, area, 56, 16, p.lang.t("Keyboard shortcuts", "键盘快捷键"), lift);
    let keys = [
        ("Ctrl+P", p.lang.t("Command palette", "命令面板")),
        ("1 – 5", p.lang.t("Go to a page", "切换页面")),
        ("Tab", p.lang.t("Next page or field", "下一页或下一项")),
        ("↑ ↓", p.lang.t("Move the selection", "移动选择")),
        ("Enter", p.lang.t("Open", "打开")),
        ("/", p.lang.t("Search certificates", "搜索证书")),
        ("n", p.lang.t("Issue a certificate", "签发证书")),
        ("t", p.lang.t("Light or dark theme", "切换深色或浅色主题")),
        ("l", p.lang.t("Switch to Chinese", "切换为英文")),
        ("Esc", p.lang.t("Close or clear", "关闭或清除")),
        ("q", p.lang.t("Quit", "退出")),
    ];
    for (n, (key, what)) in keys.into_iter().enumerate() {
        let y = r.y + 1 + n as u16;
        if y < r.bottom() {
            p.bold(r.x + 1, y, 10, key, th.accent);
            p.text(r.x + 14, y, r.width - 14, what, th.ink);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::{Depth, Mode};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    #[test]
    fn fits_wide_characters() {
        assert_eq!(fit("证书工具", 5), "证书…");
        assert_eq!(fit("abc", 3), "abc");
    }

    /// Every page and dialog in every size, language and theme: nothing may panic
    #[test]
    fn draws_at_any_size() {
        let overlays =
            [None, Some(Action::Palette), Some(Action::Issue), Some(Action::OpenCert(0)), Some(Action::Help)];
        for (w, h) in [(10, 4), (46, 16), (71, 20), (80, 24), (104, 30), (140, 40), (240, 70)] {
            for lang in [Lang::En, Lang::Zh] {
                for (mode, depth) in
                    [(Mode::Dark, Depth::TrueColor), (Mode::Light, Depth::Ansi256), (Mode::Dark, Depth::Mono)]
                {
                    let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
                    let mut app = App::new(lang, Theme::new(mode, depth), true);
                    app.focus = Some(Body::Cert(0));
                    for page in Page::ALL {
                        for overlay in overlays {
                            app.act(Action::Go(page));
                            overlay.into_iter().for_each(|o| app.act(o));
                            terminal.draw(|f| draw(f, &mut app)).unwrap();
                        }
                    }
                    let mut animated = App::new(lang, Theme::new(mode, depth), false);
                    terminal.draw(|f| draw(f, &mut animated)).unwrap();
                }
            }
        }
    }
}
