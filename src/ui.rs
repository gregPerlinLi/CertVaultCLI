//! Drawing: islands over a sky, like the web UI.

use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::app::*;
use crate::data::Phase;
use crate::sky::{self, Body};
use crate::theme::{Theme, blend};
use crate::{dialogs, logo};

pub type Rgb = (u8, u8, u8);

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

pub fn cells(s: &str) -> u16 {
    s.width() as u16
}

pub struct Painter<'a> {
    pub buf: &'a mut Buffer,
    pub th: Theme,
    pub lang: Lang,
    hits: Vec<(Rect, Action)>,
    /// Buttons for the Tab key, and the one that has the focus
    stops: Vec<(Rect, Action)>,
    ring: Option<Action>,
    mouse: Option<(u16, u16)>,
}

impl Painter<'_> {
    pub fn fill(&mut self, r: Rect, bg: Rgb) {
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
    pub fn text(&mut self, x: u16, y: u16, width: u16, s: &str, color: Rgb) -> u16 {
        self.styled(x, y, width, s, Style::new().fg(self.th.color(color)))
    }

    pub fn bold(&mut self, x: u16, y: u16, width: u16, s: &str, color: Rgb) -> u16 {
        self.styled(x, y, width, s, Style::new().fg(self.th.color(color)).add_modifier(Modifier::BOLD))
    }

    pub fn styled(&mut self, x: u16, y: u16, width: u16, s: &str, style: Style) -> u16 {
        let area = self.buf.area;
        if y >= area.bottom() || x >= area.right() {
            return 0;
        }
        let s = fit(s, width.min(area.right() - x));
        self.buf.set_string(x, y, &s, style);
        cells(&s)
    }

    pub fn right(&mut self, right: u16, y: u16, s: &str, color: Rgb) {
        self.text(right.saturating_sub(cells(s)), y, cells(s), s, color);
    }

    pub fn center(&mut self, r: Rect, y: u16, s: &str, color: Rgb) {
        let w = cells(s).min(r.width);
        self.text(r.x + (r.width - w) / 2, y, w, s, color);
    }

    fn hover(&self, r: Rect) -> bool {
        self.mouse.is_some_and(|m| r.contains(m.into()))
    }

    pub fn click(&mut self, r: Rect, a: Action) {
        self.hits.push((r, a));
    }

    /// The keyboard reaches this place with Tab; returns whether it is there
    pub fn stop(&mut self, r: Rect, a: Action) -> bool {
        if !self.stops.iter().any(|s| s.1 == a) {
            self.stops.push((r, a));
        }
        self.ring == Some(a)
    }

    /// A rounded panel; returns the inside
    pub fn island(&mut self, r: Rect, title: &str, bg: Rgb, line: Rgb) -> Rect {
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
    pub fn button(&mut self, x: u16, y: u16, label: &str, primary: bool, focused: bool, action: Action) -> u16 {
        self.pill(x, y, label, self.th.accent, primary, focused, action)
    }

    /// A button in any color
    #[allow(clippy::too_many_arguments)]
    pub fn pill(&mut self, x: u16, y: u16, label: &str, color: Rgb, primary: bool, focused: bool, a: Action) -> u16 {
        let r = Rect::new(x, y, cells(label) + 2, 1);
        let focused = self.stop(r, a) || focused;
        // Brackets, because a color alone is easy to miss
        let label = if focused { format!("[{label}]") } else { format!(" {label} ") };
        let hot = focused || self.hover(r);
        let soft = if color == self.th.accent { self.th.accent_soft } else { blend(self.th.overlay, color, 0.16) };
        let (fg, bg) = match (primary, hot) {
            (true, false) | (false, true) => (self.th.accent_ink, color),
            (true, true) => (self.th.accent_ink, blend(color, self.th.ink, 0.35)),
            (false, false) => (color, soft),
        };
        let style = Style::new().fg(self.th.color(fg)).bg(self.th.color(bg)).add_modifier(Modifier::BOLD);
        let style = if self.th.mono() && (primary || hot) { style.add_modifier(Modifier::REVERSED) } else { style };
        self.styled(x, y, r.width, &label, style);
        self.click(r, a);
        r.width
    }

    pub fn rule(&mut self, r: Rect, y: u16) {
        for x in r.x..r.right() {
            self.text(x, y, 1, "─", self.th.hairline);
        }
    }

    pub fn row_background(&mut self, r: Rect, selected: bool) {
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

    /// Of admins and superadmins, as in the web UI
    pub fn role_color(&self, role: u8) -> Option<Rgb> {
        match role {
            1 => None,
            2 => Some(self.th.accent),
            _ => Some(self.th.danger),
        }
    }

    fn phase_color(&self, p: Phase) -> Rgb {
        match p {
            Phase::Live => self.th.success,
            Phase::Expiring => self.th.warn,
            Phase::Expired => self.th.danger,
            Phase::Disabled | Phase::Revoked => self.th.ink_faint,
        }
    }

    fn phase_name(&self, p: Phase) -> &'static str {
        match p {
            Phase::Live => self.lang.t("Valid", "有效"),
            Phase::Expiring => self.lang.t("Expiring", "即将到期"),
            Phase::Expired => self.lang.t("Expired", "已过期"),
            Phase::Disabled => self.lang.t("Disabled", "已停用"),
            Phase::Revoked => self.lang.t("Revoked", "已吊销"),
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

    /// The days left mean nothing once it is revoked
    fn status(&self, phase: Phase, days: i64) -> String {
        let name = self.phase_name(phase);
        if phase == Phase::Revoked { name.to_string() } else { format!("{name} · {}", self.days(days)) }
    }

    /// Label and value on one line
    pub fn pair(&mut self, r: Rect, y: u16, label: &str, value: &str, color: Rgb) {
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

pub fn ease_out(ms: f32, length: f32) -> f32 {
    1.0 - (1.0 - (ms / length).clamp(0.0, 1.0)).powi(3)
}

pub fn spinner(app: &App) -> &'static str {
    const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    if app.reduced { "…" } else { FRAMES[(app.started.elapsed().as_millis() / 90) as usize % FRAMES.len()] }
}

pub fn draw(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    let mut p = Painter {
        buf: frame.buffer_mut(),
        th: app.theme,
        lang: app.lang,
        hits: Vec::new(),
        stops: Vec::new(),
        ring: None,
        mouse: app.mouse,
    };
    if app.overlay.is_none() {
        p.ring = app.focused();
    }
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
    // The Tab key first goes to what belongs to the page, then along the header and the navigation
    let (navigation, mut header): (Vec<_>, Vec<_>) =
        std::mem::take(&mut p.stops).into_iter().partition(|s| matches!(s.1, Action::Go(_) | Action::Servers));
    header.sort_by_key(|s| s.0.x);
    match app.page {
        Page::Tools => tools(&mut p, content, app),
        _ if app.loaded.is_none() => no_data(&mut p, content, app),
        Page::Dashboard => dashboard(&mut p, content, app),
        Page::Certs => certs(&mut p, content, app),
        Page::Cas => authorities(&mut p, content, app),
        Page::Activity => activity(&mut p, content, app),
    }
    let shown = ease_out(app.since(app.page_since), 260.0);
    if shown < 1.0 {
        veil(p.buf, content, p.th.sky, 1.0 - shown);
    }

    p.stops.extend(header.into_iter().chain(navigation));
    let mut most = 0;
    if app.overlay.is_some() {
        p.stops.clear();
        p.ring = app.focused();
        let shown = ease_out(app.since(app.overlay_since), 200.0);
        veil(p.buf, area, p.th.sky, 0.6 * shown);
        p.mouse = app.mouse;
        // A click beside a form does not throw away what was typed
        let outside = if matches!(app.overlay, Some(Overlay::Form(_))) { Action::Nothing } else { Action::Close };
        p.click(area, outside);
        most = dialogs::draw(&mut p, area, app, if shown < 0.7 { 1 } else { 0 });
        p.stops.sort_by_key(|s| (s.0.y, s.0.x));
    }
    if let Some((message, good, _)) = &app.toast {
        let (mark, color) = if *good { ("✓", p.th.success) } else { ("✗", p.th.danger) };
        let text = format!("{mark} {}", message.lines().next().unwrap_or_default());
        let w = (cells(&text) + 4).min(area.width - 4);
        // Over the header, where it hides nothing that is needed
        let r = Rect::new(area.x + (area.width - w) / 2, area.y, w, 3);
        let inner = p.island(r, "", p.th.overlay, color);
        p.text(inner.x, inner.y, inner.width, &text, color);
    }
    app.hits = p.hits;
    app.set_stops(p.stops.into_iter().map(|s| s.1).collect());
    if let Some(Overlay::Show { scroll, .. }) = &mut app.overlay {
        *scroll = (*scroll).min(most);
    }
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
        let name = "C e r t V a u l t   C L I";
        p.center(area, top + rows + 1, name, blend(th.sky, th.ink, shown));
        let line = p.lang.t("Trust, charted.", "星图信任链");
        p.center(area, top + rows + 3, line, blend(th.sky, th.ink_faint, shown));
    }
    let leaving = ease_out(ms - 2050.0, 250.0);
    if ms > 2050.0 {
        veil(p.buf, area, th.sky, leaving);
    }
}

fn host(app: &App) -> String {
    app.server().split("://").last().unwrap_or_default().to_string()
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
            let label = if p.stop(r, Action::Go(page)) { format!("[{label}]") } else { label };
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
            let focused = p.stop(r, Action::Go(page));
            p.row_background(r, active || focused);
            let color = if active || focused { th.accent } else { th.ink_muted };
            if focused {
                p.text(r.x, r.y, 1, "[", th.accent);
                p.right(r.right(), r.y, "]", th.accent);
            } else if active {
                p.text(r.x, r.y, 1, "▎", th.accent);
            }
            p.text(r.x + 2, r.y, 1, page.icon(), color);
            if wide {
                p.styled(r.x + 5, r.y, r.width - 5, page.title(p.lang), {
                    let s = Style::new().fg(th.color(color));
                    if active { s.add_modifier(Modifier::BOLD) } else { s }
                });
            }
            if wide {
                p.right(r.right() - 1, r.y, &(i + 1).to_string(), th.ink_faint);
            }
            p.click(r, Action::Go(page));
        }
        if wide && nav.height > 18 {
            let y = nav.bottom() - 3;
            if let Some(user) = &app.data.user {
                let color = p.role_color(user.role);
                p.bold(nav.x + 1, y, nav.width - 1, &user.username, color.unwrap_or(th.ink));
                p.text(nav.x + 1, y + 1, nav.width - 1, app.ctx.role(user.role), color.unwrap_or(th.ink_muted));
            }
            p.text(nav.x + 1, y + 2, nav.width - 1, &host(app), th.ink_faint);
            let corner = Rect::new(nav.x, y, nav.width, 3);
            // Without data the page has a button for it
            if !offers_servers(app) && p.stop(corner, Action::Servers) {
                for line in y..y + 3 {
                    p.text(nav.x - 1, line, 1, "[", th.accent);
                    p.right(nav.right() + 1, line, "]", th.accent);
                }
            }
            p.click(corner, Action::Servers);
        }
        Rect::new(body.x + side + 1, body.y, body.width - side - 1, body.height)
    };

    let head = p.island(Rect::new(main.x, main.y, main.width, 3), "", th.panel, th.hairline);
    let used = p.bold(head.x, head.y, head.width, app.page.title(p.lang), th.ink);
    if app.pending > 0 {
        p.text(head.x + used + 1, head.y, 1, spinner(app), th.accent);
    }
    let create = app.page == Page::Cas && app.data.user.as_ref().is_some_and(|u| u.role > 1);
    let (label, action) = if create {
        (p.lang.t("+ Create a CA", "+ 创建 CA"), Action::CreateCa)
    } else {
        (p.lang.t("+ Issue", "+ 签发证书"), Action::Issue)
    };
    let mut x = head.right() - cells(label) - 2;
    p.button(x, head.y, label, true, false, action);
    let mut more = vec![
        (p.lang.t("中文", "EN"), Action::Lang),
        (if th.mode == crate::theme::Mode::Dark { "☾" } else { "☀" }, Action::Theme),
        ("↻", Action::Refresh),
        (p.lang.t("⌕ Ctrl+P", "⌕ Ctrl+P"), Action::Palette),
    ];
    if create {
        more.insert(0, (p.lang.t("↥ Import", "↥ 导入"), Action::ImportCa));
    }
    if offers_servers(app) {
        // The page has a button for it
        more.retain(|m| m.1 != Action::Refresh);
    }
    for (label, action) in more {
        x = x.saturating_sub(cells(label) + 3);
        if x > head.x + 16 {
            p.button(x, head.y, label, false, false, action);
        }
    }

    let what = app.focused().map(|a| describe(app, a)).unwrap_or_default();
    let hints: &[(&str, &str)] = match (app.searching, app.page) {
        _ if app.overlay.is_none() && app.focused().is_some() => &[
            ("Enter", &what),
            ("Tab ←→", p.lang.t("next button", "下一个按钮")),
            ("Esc", p.lang.t("back to the list", "回到列表")),
        ],
        (true, _) => &[("Enter", p.lang.t("done", "完成")), ("Esc", p.lang.t("clear", "清除"))],
        (_, Page::Certs) => &[
            ("↑↓", p.lang.t("select", "选择")),
            ("Enter", p.lang.t("open", "打开")),
            ("Tab", p.lang.t("buttons", "选择按钮")),
            ("/", p.lang.t("search", "搜索")),
            ("n", p.lang.t("issue", "签发")),
            ("Ctrl+P", p.lang.t("commands", "命令")),
            ("?", p.lang.t("help", "帮助")),
            ("q", p.lang.t("quit", "退出")),
        ],
        (_, Page::Dashboard) if app.loaded.is_some() => &[
            ("←→", p.lang.t("issuer, issued", "上级、下级")),
            ("↑↓", p.lang.t("same column", "同一列")),
            ("Enter", p.lang.t("open", "打开")),
            ("Tab", p.lang.t("buttons", "选择按钮")),
            ("Ctrl+P", p.lang.t("commands", "命令")),
            ("?", p.lang.t("help", "帮助")),
            ("q", p.lang.t("quit", "退出")),
        ],
        _ => &[
            ("↑↓", p.lang.t("select", "选择")),
            ("Enter", p.lang.t("open", "打开")),
            ("Tab", p.lang.t("buttons", "选择按钮")),
            ("1-5", p.lang.t("pages", "切换页面")),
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
    let about = match app.data.version.as_str() {
        "" => format!("cvcli {}", env!("CARGO_PKG_VERSION")),
        version => format!("CertVault {version} · cvcli {}", env!("CARGO_PKG_VERSION")),
    };
    if x + cells(&about) + 2 < area.right() {
        p.right(area.right() - 2, area.bottom() - 1, &about, th.ink_faint);
    }
    Rect::new(main.x, main.y + 3, main.width, main.height - 3)
}

/// Whether the page is replaced by the reason why there is no data, with buttons to go on
fn offers_servers(app: &App) -> bool {
    app.loaded.is_none() && app.problem.is_some() && app.page != Page::Tools
}

/// What a button does, for those that only show an icon
fn describe(app: &App, a: Action) -> String {
    let l = app.lang;
    match a {
        Action::Theme => l.t("switch theme", "切换主题").into(),
        Action::Lang => l.t("switch to 中文", "切换为 English").into(),
        Action::Refresh => l.t("refresh", "刷新").into(),
        Action::Palette => l.t("all commands", "打开命令面板").into(),
        Action::Issue => l.t("issue a certificate", "签发证书").into(),
        Action::CreateCa => l.t("create a CA", "创建 CA").into(),
        Action::ImportCa => l.t("import a CA", "导入 CA").into(),
        Action::Servers => l.t("switch server", "切换服务器").into(),
        Action::Search => l.t("search", "搜索").into(),
        Action::Cross => l.t("show or hide cross-signings", "显示或隐藏交叉签发").into(),
        Action::SignIn => l.t("sign in", "登录").into(),
        Action::Go(page) => page.title(l).into(),
        Action::Do(verb) => verb.label(l, app.ca_available()).into(),
        Action::OpenCa(i) => app.data.cas.get(i).map_or(String::new(), |c| c.name.clone()),
        _ => l.t("confirm", "确认").into(),
    }
}

/// While loading, or when that failed
fn no_data(p: &mut Painter, r: Rect, app: &App) {
    let th = p.th;
    let inner = p.island(r, "", th.panel, th.hairline);
    let middle = inner.y + inner.height / 2;
    let Some(problem) = &app.problem else {
        let host = host(app);
        let text = tr!("Loading {host}", "正在加载 {host}");
        p.center(inner, middle, &format!("{} {text}", spinner(app)), th.accent);
        return;
    };
    let mut lines = dialogs::wrap(&problem.message, inner.width.saturating_sub(4));
    lines.truncate(6);
    let mut y = middle.saturating_sub(lines.len() as u16 / 2 + 2).max(inner.y);
    for line in lines {
        p.center(inner, y, &line, th.danger);
        y += 1;
    }
    if let Some(hint) = &problem.hint {
        p.center(inner, y, &hint.replace('`', ""), th.ink_muted);
    }
    let buttons = [
        (p.lang.t("Try again", "重试"), Action::Refresh),
        (p.lang.t("Sign in", "登录"), Action::SignIn),
        (p.lang.t("Switch server", "切换服务器"), Action::Servers),
    ];
    let total: u16 = buttons.iter().map(|b| cells(b.0) + 3).sum();
    let mut x = inner.x + inner.width.saturating_sub(total) / 2;
    for (i, (label, action)) in buttons.into_iter().enumerate() {
        x += p.button(x, y + 2, label, i == 0, false, action) + 1;
    }
}

fn dashboard(p: &mut Painter, r: Rect, app: &App) {
    let th = p.th;
    let (all_cas, all_certs) = (&app.data.cas, &app.data.certs);
    let mut r = r;
    if r.height >= 20 {
        let active = all_certs.len() - app.count(Phase::Revoked);
        let healthy = match active {
            0 => "—".to_string(),
            n => format!("{}%", app.count(Phase::Live) * 100 / n),
        };
        let tiles = [
            (all_cas.len().to_string(), p.lang.t("Authorities", "CA 证书"), th.accent),
            (all_certs.len().to_string(), p.lang.t("Certificates", "SSL 证书"), th.accent),
            (app.count(Phase::Expiring).to_string(), p.lang.t("Expiring soon", "即将到期"), th.warn),
            (healthy, p.lang.t("Healthy", "健康"), th.success),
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
        let stars = sky::layout(map, &app.data);
        let cross = if app.show_cross { &app.data.cross[..] } else { &[] };
        let pulse = if app.reduced { 0.0 } else { app.started.elapsed().as_secs_f32() };
        sky::draw(
            p.buf,
            map,
            &th,
            &stars,
            cross,
            app.focus,
            (&app.light, &app.cross_light),
            app.since(app.page_since),
            pulse,
        );
        for s in &stars {
            p.click(Rect::new(s.x.saturating_sub(1), s.y, 3, 1), Action::Focus(s.body));
        }
        if stars.is_empty() {
            let text = p.lang.t("No CA or certificate yet", "还没有 CA 和证书");
            p.center(map, map.y + map.height / 2, text, th.ink_muted);
        }
        let y = inner.bottom() - 1;
        let whole = inner;
        let mut inner = inner;
        if !app.data.cross.is_empty() {
            // The name of what is selected needs the room
            let label = match app.focus {
                None => format!("⇢ {} {} x", app.data.cross.len(), p.lang.t("cross-signed", "交叉签发")),
                Some(_) => format!("⇢ {} x", app.data.cross.len()),
            };
            let place = Rect::new(whole.right().saturating_sub(cells(&label) + 2), y, cells(&label) + 2, 1);
            let focused = p.stop(place, Action::Cross);
            let color = if app.show_cross { th.accent } else { th.ink_faint };
            let text = if focused { format!("[{label}]") } else { format!(" {label} ") };
            let mut style = Style::new().fg(th.color(color));
            if !app.show_cross {
                style = style.add_modifier(Modifier::CROSSED_OUT);
            }
            if focused || p.hover(place) {
                style = style.bg(th.color(th.accent_soft)).add_modifier(Modifier::BOLD);
            }
            p.styled(place.x, y, place.width, &text, style);
            p.click(place, Action::Cross);
            inner.width = inner.width.saturating_sub(place.width + 1);
        }
        if let Some(Body::Foreign(i)) = app.focus {
            if let Some(c) = app.data.foreign.get(i) {
                let used = p.bold(inner.x, y, inner.width / 2, &c.name, th.ink);
                let text = p.lang.t("  CA of another admin", "  其他管理员的 CA");
                p.text(inner.x + used, y, inner.width - used, text, th.ink_muted);
            }
        }
        let focused = app.focus.and_then(|body| match body {
            Body::Foreign(_) => None,
            Body::Ca(i) => all_cas.get(i).map(|c| (&c.name, "CA", c.phase(), c.days)),
            Body::Cert(i) => all_certs.get(i).map(|c| (&c.name, "SSL", c.phase(), c.days)),
        });
        match focused {
            Some((name, kind, phase, days)) => {
                let used = p.bold(inner.x, y, inner.width / 2, name, th.ink);
                let rest = format!("  {kind} · {}", p.status(phase, days));
                let mut x = inner.x + used;
                x += p.text(x, y, inner.right().saturating_sub(x), &rest, p.phase_color(phase));
                let by: Vec<&str> =
                    cross.iter().filter(|c| Some(c.to) == app.focus).map(|c| body_name(app, c.from)).collect();
                if !by.is_empty() {
                    let by = by.join(", ");
                    let text = tr!("  ⇠ cross-signed by {by}", "  ⇠ 由 {by} 交叉签发");
                    p.text(x, y, inner.right().saturating_sub(x), &text, th.accent);
                }
            }
            None if matches!(app.focus, Some(Body::Foreign(_))) => {}
            None => {
                let mut x = inner.x;
                for phase in [Phase::Live, Phase::Expiring, Phase::Expired, Phase::Revoked] {
                    if phase == Phase::Revoked && app.count(phase) == 0 {
                        continue;
                    }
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
    let certs = &app.data.certs;
    let mut due: Vec<usize> = (0..certs.len()).filter(|&i| certs[i].days <= 90 && !certs[i].revoked).collect();
    due.sort_by_key(|&i| certs[i].days);
    let w = inner.width;
    for x in 0..w {
        let warm = 1.0 - (x as f32 / (w as f32 / 3.0)).min(1.0);
        let bg = blend(th.well, th.warn, warm * 0.28);
        p.fill(Rect::new(inner.x + x, inner.y + 1, 1, 1), bg);
    }
    let grown = ease_out(app.since(app.page_since), 700.0) * 90.0;
    for &i in &due {
        let d = certs[i].days.max(0) as f32;
        if d <= grown {
            let x = inner.x + (d / 90.0 * (w - 1) as f32) as u16;
            let c = if d < 30.0 { th.warn } else { th.accent };
            p.text(x, inner.y + 1, 1, "┃", c);
        }
    }
    p.text(inner.x, inner.y + 2, w, p.lang.t("today", "今天"), th.ink_faint);
    p.text(inner.x + w / 3, inner.y + 2, 4, "30", th.ink_faint);
    p.text(inner.x + w * 2 / 3, inner.y + 2, 4, "60", th.ink_faint);
    p.right(inner.right(), inner.y + 2, p.lang.t("90 days", "90 天"), th.ink_faint);

    // Two lines per certificate when there is room
    let list = Rect::new(inner.x, inner.y + 4, w, inner.height.saturating_sub(4));
    if due.is_empty() {
        let text = p.lang.t("Nothing expires in 90 days", "90 天内没有证书到期");
        p.center(list, list.y + list.height / 3, text, th.ink_muted);
    }
    let step = if list.height as usize >= due.len() * 2 { 2 } else { 1 };
    for (n, &i) in due.iter().take((list.height / step) as usize).enumerate() {
        let c = &certs[i];
        let y = list.y + n as u16 * step;
        let row = Rect::new(list.x - 1, y, w + 2, 1);
        p.row_background(row, app.focus == Some(Body::Cert(i)));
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
    let list = if split { Rect { width: r.width * 60 / 100, ..r } } else { r };
    let visible = app.visible_certs();
    let title = format!("{} · {}", p.lang.t("Certificates", "SSL 证书"), visible.len());
    let inner = p.island(list, &title, th.panel, th.hairline);
    if inner.height < 5 {
        return;
    }

    let bar = Rect::new(inner.x, inner.y, inner.width, 1);
    let active = app.searching || p.ring == Some(Action::Search);
    p.fill(bar, if active { th.accent_soft } else { th.well });
    p.text(bar.x + 1, bar.y, 1, "⌕", if active { th.accent } else { th.ink_faint });
    if active && !app.searching {
        p.text(bar.x, bar.y, 1, "[", th.accent);
        p.right(bar.right(), bar.y, "]", th.accent);
    }
    if app.search.is_empty() && !app.searching {
        let hint = p.lang.t("Search name, CA, owner or UUID", "搜索名称、CA、所有者或 UUID");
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
    let rows = Rect::new(inner.x, head + 1, w, inner.bottom().saturating_sub(head + 1));
    if visible.is_empty() {
        let text = if app.data.certs.is_empty() {
            p.lang.t("No certificates yet. Press n to issue one", "还没有证书，按 n 签发一张")
        } else {
            p.lang.t("Nothing matches", "没有匹配的证书")
        };
        p.center(rows, rows.y + rows.height / 2, text, th.ink_muted);
    } else {
        p.text(inner.x + 2, head, name_width, p.lang.t("NAME", "名称"), th.ink_faint);
        if show_ca {
            p.text(x_ca, head, ca_width, p.lang.t("ISSUER", "签发 CA"), th.ink_faint);
        }
        if show_algorithm {
            p.text(x_algorithm, head, algorithm_width, p.lang.t("KEY", "密钥"), th.ink_faint);
        }
        p.right(inner.right(), head, p.lang.t("EXPIRES", "有效期"), th.ink_faint);
    }

    let selected = visible.iter().position(|&i| i == app.cert).unwrap_or(0);
    let step = if rows.height as usize >= visible.len() * 2 { 2 } else { 1 };
    let page = (rows.height / step).max(1) as usize;
    let first = selected.saturating_sub(page / 2).min(visible.len().saturating_sub(page));
    for (n, &i) in visible.iter().skip(first).take(page).enumerate() {
        let c = &app.data.certs[i];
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
            p.text(rows.x + 2, y, name_width - 1, &c.name, if c.revoked { th.ink_faint } else { th.ink });
        }
        if show_ca {
            p.text(x_ca, y, ca_width - 2, ca_name(app, c.ca), th.ink_muted);
        }
        if show_algorithm {
            p.text(x_algorithm, y, algorithm_width - 1, &c.algorithm, th.ink_faint);
        }
        let (text, color) = match c.phase() {
            Phase::Live => (p.days(c.days), th.ink_muted),
            Phase::Revoked => (p.phase_name(Phase::Revoked).into(), th.ink_faint),
            other => (p.days(c.days), p.phase_color(other)),
        };
        p.right(rows.right(), y, &text, color);
        p.click(row, Action::PickCert(i));
    }

    if split {
        let side = Rect::new(list.right(), r.y, r.width - list.width, r.height);
        let inner = p.island(side, p.lang.t("Details", "详细信息"), th.panel, th.hairline);
        if !visible.is_empty() {
            cert_details(p, inner, app);
        }
    }
    // After the buttons for the certificate, which are needed more often
    p.stop(bar, Action::Search);
}

fn body_name(app: &App, body: Body) -> &str {
    match body {
        Body::Ca(i) => app.data.cas.get(i).map_or("—", |c| &c.name),
        Body::Foreign(i) => app.data.foreign.get(i).map_or("—", |c| &c.name),
        Body::Cert(i) => app.data.certs.get(i).map_or("—", |c| &c.name),
    }
}

fn ca_name(app: &App, ca: Option<usize>) -> &str {
    ca.and_then(|i| app.data.cas.get(i)).map_or("—", |c| &c.name)
}

/// The buttons for the selection at the bottom of an area; returns the rest
fn verbs(p: &mut Painter, r: Rect, app: &App) -> Rect {
    let labels: Vec<(Verb, String)> = app
        .verbs()
        .into_iter()
        .map(|v| (v, format!("{} {} {}", v.icon(), v.label(p.lang, app.ca_available()), v.key())))
        .collect();
    let (mut rows, mut x) = (1, 0);
    let mut places = Vec::new();
    for (_, label) in &labels {
        let w = cells(label) + 2;
        if x > 0 && x + w > r.width {
            rows += 1;
            x = 0;
        }
        places.push((x, rows - 1));
        x += w + 1;
    }
    // With a gap between the rows when there is room
    let gap = if r.height > 20 { 2 } else { 1 };
    let rows = (rows - 1) * gap + 1;
    if labels.is_empty() || r.height < rows + 5 {
        return r;
    }
    let top = r.bottom() - rows;
    for ((verb, label), (x, row)) in labels.iter().zip(places) {
        let color = if verb.dangerous() { p.th.danger } else { p.th.accent };
        p.pill(r.x + x, top + row * gap, label, color, false, false, Action::Do(*verb));
    }
    Rect { height: r.height - rows - 1, ..r }
}

pub fn cert_details(p: &mut Painter, r: Rect, app: &App) {
    let th = p.th;
    let Some(c) = app.data.certs.get(app.cert) else { return };
    if r.height < 4 {
        return;
    }
    let r = verbs(p, r, app);
    p.bold(r.x, r.y, r.width, &c.name, th.ink);
    let color = p.phase_color(c.phase());
    p.text(r.x, r.y + 2, r.width, &format!("● {}", p.status(c.phase(), c.days)), color);
    if r.height > 4 {
        p.meter(r.x, r.y + 3, r.width, c.life(), color);
    }
    let mut y = r.y + 5;
    let validity = c.validity;
    for (label, value) in [
        (p.lang.t("Issuer", "签发 CA"), ca_name(app, c.ca).to_string()),
        (p.lang.t("Key", "密钥"), c.algorithm.clone()),
        (p.lang.t("Until", "到期"), format!("{}  ({})", c.until, tr!("{validity} days", "共 {validity} 天"))),
        (p.lang.t("Owner", "所有者"), c.owner.clone()),
        ("UUID", c.uuid.clone()),
    ] {
        p.pair(r, y, label, &value, th.ink);
        y += 1;
    }
    let loading = vec!["…".to_string()];
    let names = app.names.get(&c.uuid).and_then(Option::as_ref).unwrap_or(&loading);
    for (n, name) in names.iter().take(6).enumerate() {
        let label = if n == 0 { p.lang.t("Names", "备用名称") } else { "" };
        let more = if n == 5 && names.len() > 6 { format!("{name}  +{}", names.len() - 6) } else { name.clone() };
        p.pair(r, y, label, &more, th.ink);
        y += 1;
    }

    // The chain from the root down, drawn like the constellation
    let mut chain: Vec<usize> = Vec::new();
    let mut next = c.ca;
    while let Some(i) = next.filter(|i| !chain.contains(i)) {
        chain.push(i);
        next = app.data.cas[i].parent;
    }
    y += 1;
    if !chain.is_empty() && y + chain.len() as u16 * 2 + 1 < r.bottom() {
        p.text(r.x, y, r.width, p.lang.t("CHAIN OF TRUST", "信任链"), th.ink_faint);
        y += 1;
        for (n, &i) in chain.iter().rev().enumerate() {
            let ca = &app.data.cas[i];
            let glyph = if ca.root {
                "◉"
            } else if n + 1 == chain.len() {
                "◆"
            } else {
                "●"
            };
            p.text(r.x + 1, y, 1, glyph, th.star_live);
            let place = Rect::new(r.x, y, r.width, 1);
            if p.stop(place, Action::OpenCa(i)) {
                p.bold(r.x + 3, y, r.width - 3, &format!("[{}]", ca.name), th.accent);
            } else {
                p.text(r.x + 4, y, r.width - 4, &ca.name, th.ink_muted);
            }
            p.click(place, Action::OpenCa(i));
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
    let list = if split { Rect { width: r.width * 54 / 100, ..r } } else { r };
    let inner = p.island(list, p.lang.t("Authorities", "CA 证书"), th.panel, th.hairline);
    let tree = app.ca_tree();
    if tree.is_empty() {
        let text = p.lang.t("No CA is available to your account", "你的账户没有可用的 CA");
        p.center(inner, inner.y + inner.height / 2, text, th.ink_muted);
    }
    let step = if inner.height as usize > tree.len() * 2 { 2 } else { 1 };
    let page = (inner.height.saturating_sub(1) / step).max(1) as usize;
    let selected = tree.iter().position(|t| t.0 == app.ca).unwrap_or(0);
    let first = selected.saturating_sub(page / 2).min(tree.len().saturating_sub(page));
    for (n, &(i, depth)) in tree.iter().enumerate().skip(first).take(page) {
        let c = &app.data.cas[i];
        let y = inner.y + 1 + (n - first) as u16 * step;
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
        let glyph = match (c.root, app.data.cas.iter().any(|k| k.parent == Some(i))) {
            (true, _) => "◉",
            (_, true) => "●",
            _ => "◆",
        };
        let color = if c.phase() == Phase::Live { th.star_live } else { p.phase_color(c.phase()) };
        p.text(x, y, 1, glyph, color);
        let quiet = matches!(c.phase(), Phase::Disabled | Phase::Revoked);
        let days = if quiet { p.phase_name(c.phase()).into() } else { p.days(c.days) };
        let space = inner.right().saturating_sub(x + 3 + cells(&days));
        p.text(x + 2, y, space, &c.name, if quiet { th.ink_faint } else { th.ink });
        let color = if c.phase() == Phase::Live { th.ink_muted } else { p.phase_color(c.phase()) };
        p.right(inner.right(), y, &days, color);
        p.click(row, Action::PickCa(i));
    }
    if split {
        let side = Rect::new(list.right(), r.y, r.width - list.width, r.height);
        let inner = p.island(side, p.lang.t("Details", "详细信息"), th.panel, th.hairline);
        ca_details(p, inner, app);
    }
}

pub fn ca_details(p: &mut Painter, r: Rect, app: &App) {
    let th = p.th;
    let Some(c) = app.data.cas.get(app.ca) else { return };
    if r.height < 5 {
        return;
    }
    let r = verbs(p, r, app);
    p.bold(r.x, r.y, r.width, &c.name, th.ink);
    let color = p.phase_color(c.phase());
    p.text(r.x, r.y + 2, r.width, &format!("● {}", p.status(c.phase(), c.days)), color);
    p.meter(r.x, r.y + 3, r.width, c.life(), color);
    let parent = match (c.root, c.parent) {
        (true, _) => p.lang.t("Self-signed root", "自签名根 CA").to_string(),
        (_, parent) => ca_name(app, parent).to_string(),
    };
    let signed = app.data.certs.iter().filter(|k| k.ca == Some(app.ca)).count().to_string();
    let yes = |b: bool| if b { p.lang.t("yes", "是") } else { p.lang.t("no", "否") };
    let mut rows = vec![
        (p.lang.t("Issuer", "签发者"), parent),
        (p.lang.t("Key", "密钥"), c.algorithm.clone()),
        (p.lang.t("Until", "到期"), c.until.clone()),
        (p.lang.t("Owner", "所有者"), c.owner.clone()),
        (p.lang.t("Sub-CAs", "可签子 CA"), yes(c.allow_sub).to_string()),
        (p.lang.t("Signed", "已签发"), signed),
        ("UUID", c.uuid.clone()),
    ];
    // A long name is cut, not the date
    let room = r.width.saturating_sub(12);
    for x in &app.data.cross {
        let until = &x.until;
        let name = |body| fit(body_name(app, body), room.saturating_sub(22).max(8));
        if x.to == Body::Ca(app.ca) {
            let by = name(x.from);
            rows.push((p.lang.t("Cross", "交叉签发"), tr!("⇠ by {by}, to {until}", "⇠ 由 {by}，至 {until}")));
        } else if x.from == Body::Ca(app.ca) {
            let to = name(x.to);
            rows.push((p.lang.t("Cross", "交叉签发"), tr!("⇢ for {to}, to {until}", "⇢ 为 {to}，至 {until}")));
        }
    }
    for (n, (label, value)) in rows.into_iter().enumerate() {
        p.pair(r, r.y + 5 + n as u16, label, &value, th.ink);
    }
}

fn tools(p: &mut Painter, r: Rect, app: &App) {
    let th = p.th;
    let names = crate::app::tools(p.lang);
    let cards = [
        ("⌕", p.lang.t("Read a certificate, key, PFX or P7B", "查看证书、私钥、PFX 或 P7B 的内容")),
        ("⛓", p.lang.t("Order and verify a chain", "排序并验证证书链")),
        ("⚿", p.lang.t("Does it match the certificate?", "是否与证书匹配")),
        ("⇄", "PEM · DER · PFX · P7B · Nginx · Apache · HAProxy · Tomcat · Apple"),
    ];
    let columns = if r.width >= 76 { 2 } else { 1 };
    let w = r.width / columns;
    let h = 5.min(r.height / (4 / columns)).max(4);
    for (i, (icon, about)) in cards.into_iter().enumerate() {
        let column = i as u16 % columns;
        let x = r.x + column * w;
        let width = if column + 1 == columns { r.right() - x } else { w };
        let card = Rect::new(x, r.y + i as u16 / columns * h, width, h);
        if card.bottom() > r.bottom() {
            break;
        }
        let active = app.tool == i;
        let line = if p.hover(card) || active { th.accent } else { th.hairline };
        let inner = p.island(card, "", th.panel, line);
        p.text(inner.x, inner.y, 2, icon, th.accent);
        p.bold(inner.x + 3, inner.y, inner.width - 3, names[i], if active { th.accent } else { th.ink });
        p.text(inner.x + 3, inner.y + 1, inner.width - 3, about, th.ink_muted);
        p.click(card, Action::Tool(i));
    }
    let y = r.y + h * (4 / columns) + 1;
    if y < r.bottom() {
        let text = p.lang.t("Files are read on this computer only", "文件只在本机读取，不会上传到服务器");
        p.text(r.x + 2, y, r.width - 2, text, th.ink_faint);
    }
}

fn activity(p: &mut Painter, r: Rect, app: &App) {
    let th = p.th;
    let inner = p.island(r, p.lang.t("Your recent operations", "你最近的操作"), th.panel, th.hairline);
    let entries = &app.data.activity;
    if entries.is_empty() {
        p.center(inner, inner.y + inner.height / 2, p.lang.t("Nothing yet", "还没有操作记录"), th.ink_muted);
    }
    let page = (inner.height.saturating_sub(1) / 2).max(1) as usize;
    let first = app.entry.saturating_sub(page / 2).min(entries.len().saturating_sub(page));
    let now = time::OffsetDateTime::now_utc();
    let wide = inner.width > 84;
    for (n, e) in entries.iter().enumerate().skip(first).take(page) {
        let y = inner.y + 1 + (n - first) as u16 * 2;
        let minutes = (now - e.time).whole_minutes().max(0);
        let (hours, days) = (minutes / 60, minutes / 1440);
        let when = match minutes {
            0 => tr!("just now", "刚刚"),
            1..60 => tr!("{minutes} min ago", "{minutes} 分钟前"),
            60..1440 => tr!("{hours} h ago", "{hours} 小时前"),
            _ if days < 30 => tr!("{days} d ago", "{days} 天前"),
            _ => crate::cli::date(e.time),
        };
        p.row_background(Rect::new(inner.x - 1, y, inner.width + 2, 1), n == app.entry);
        p.text(inner.x, y, 1, if e.success { "●" } else { "✗" }, if e.success { th.accent } else { th.danger });
        if y + 1 < inner.bottom() && n + 1 < entries.len() {
            p.text(inner.x, y + 1, 1, "│", th.hairline);
        }
        let name_width = if wide { 34 } else { inner.width.saturating_sub(16) / 2 };
        p.text(inner.x + 3, y, name_width, crate::actions::name(&e.action), th.ink);
        let target = e.target_name.as_deref().or(e.target_id.as_deref()).unwrap_or_default();
        let x = inner.x + 4 + name_width;
        let end = inner.right().saturating_sub(if wide { 24 } else { 14 });
        p.text(x, y, end.saturating_sub(x), target, th.ink_muted);
        p.right(inner.right(), y, &when, th.ink_faint);
        if wide {
            p.right(inner.right() - 14, y, e.client.as_deref().unwrap_or(""), th.accent);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::app;
    use crate::data::Data;
    use crate::theme::{Depth, Mode};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    #[test]
    fn fits_wide_characters() {
        assert_eq!(fit("证书工具", 5), "证书…");
        assert_eq!(fit("abc", 3), "abc");
    }

    /// What the keyboard is at now, as the actions a click could cause there
    fn reached(app: &App) -> Vec<Action> {
        use crate::forms::Input;
        let mut v: Vec<Action> = app.focused().into_iter().collect();
        match &app.overlay {
            None if app.page == Page::Certs => v.push(Action::PickCert(app.cert)),
            None if app.page == Page::Cas => v.push(Action::PickCa(app.ca)),
            None if app.page == Page::Tools => v.push(Action::Tool(app.tool)),
            None => match app.focus {
                Some(Body::Cert(i)) => v.extend([Action::Focus(Body::Cert(i)), Action::OpenCert(i)]),
                Some(b) => v.push(Action::Focus(b)),
                None => {}
            },
            Some(Overlay::Palette { selected, .. }) => v.push(Action::Run(*selected)),
            Some(Overlay::Servers { selected, .. }) => v.push(Action::Server(*selected)),
            Some(Overlay::Users(u)) => v.push(Action::User(u.selected)),
            Some(Overlay::Form(f)) => match (&f.browser, f.fields.get(f.focus)) {
                (Some(b), _) => v.push(Action::Entry(b.selected)),
                (_, None) => v.push(Action::Submit),
                _ if f.beside => v.extend(f.side()),
                (_, Some(field)) => {
                    v.push(Action::Field(f.focus));
                    match &field.input {
                        Input::Choice { options, .. } => {
                            v.extend((0..options.len()).map(|k| Action::Choose(f.focus, k)));
                        }
                        Input::Number { presets, .. } => {
                            v.extend(presets.iter().map(|d| Action::Choose(f.focus, *d as usize)));
                        }
                        Input::Button => v.push(Action::AddName),
                        _ => {}
                    }
                }
            },
            _ => {}
        }
        v
    }

    #[test]
    fn arrows_follow_the_constellation() {
        use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
        for (w, h) in [(60, 30), (80, 24), (140, 40)] {
            let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
            let mut app = app(Lang::En, Theme::new(Mode::Dark, Depth::TrueColor), true);
            terminal.draw(|f| draw(f, &mut app)).unwrap();
            let press = |app: &mut App, from: Option<Body>, code| {
                app.focus = from;
                app.handle(Event::Key(KeyEvent::new(code, KeyModifiers::NONE)));
                app.focus.unwrap()
            };
            let start = press(&mut app, None, KeyCode::Down);
            assert!(matches!(start, Body::Ca(i) if app.data.cas[i].root));
            // To the CA that signed it, and back again
            let cert = Body::Cert(1);
            let ca = press(&mut app, Some(cert), KeyCode::Left);
            assert_eq!(ca, Body::Ca(app.data.certs[1].ca.unwrap()));
            assert_eq!(press(&mut app, Some(ca), KeyCode::Right), cert);
            // Every star from every direction
            let mut seen = vec![start];
            let mut n = 0;
            while let Some(&body) = seen.get(n) {
                for code in [KeyCode::Up, KeyCode::Down, KeyCode::Left, KeyCode::Right] {
                    let next = press(&mut app, Some(body), code);
                    if !seen.contains(&next) {
                        seen.push(next);
                    }
                    let place = |b| app.hits.iter().find(|h| h.1 == Action::Focus(b)).unwrap().0;
                    let (from, to) = (place(body), place(next));
                    match code {
                        KeyCode::Up => assert!(to.y <= from.y),
                        KeyCode::Down => assert!(to.y >= from.y),
                        KeyCode::Left => assert!(to.x <= from.x),
                        _ => assert!(to.x >= from.x),
                    }
                }
                n += 1;
            }
            assert_eq!(seen.len(), app.data.cas.len() + app.data.certs.len() + app.data.foreign.len(), "{w}x{h}");
        }
    }

    /// Whatever can be clicked can be reached with the keyboard too
    #[test]
    fn nothing_needs_a_mouse() {
        use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
        let mut states: Vec<Vec<Action>> = Page::ALL.iter().map(|p| vec![Action::Go(*p)]).collect();
        let certs = Action::Go(Page::Certs);
        let cas = Action::Go(Page::Cas);
        states.extend([
            vec![Action::Palette],
            vec![Action::SignIn],
            vec![Action::Issue, Action::AddName, Action::AddName],
            vec![Action::Issue, Action::Browse(5)],
            vec![Action::CreateCa],
            vec![Action::ImportCa],
            vec![Action::OpenCert(0)],
            vec![Action::OpenCa(2)],
            vec![Action::Servers],
        ]);
        states.extend((0..4).map(|n| vec![Action::Tool(n)]));
        for verb in [Verb::Renew, Verb::Export, Verb::Comment, Verb::Revoke, Verb::Delete] {
            states.push(vec![certs, Action::Do(verb)]);
            states.push(vec![cas, Action::Do(verb)]);
        }
        let mut missing: Vec<String> = Vec::new();
        for (w, h) in [(60, 30), (80, 24), (140, 40)] {
            let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
            for (loaded, state) in [true, false].into_iter().flat_map(|l| states.iter().map(move |s| (l, s))) {
                let mut app = app(Lang::En, Theme::new(Mode::Dark, Depth::TrueColor), true);
                if !loaded {
                    app.loaded = None;
                    app.problem = Some(crate::error::Error::failed("x"));
                }
                state.iter().for_each(|a| app.act(*a));
                let (mut clickable, mut seen) = (Vec::new(), Vec::new());
                for code in [KeyCode::Tab, KeyCode::Esc, KeyCode::Down, KeyCode::Right] {
                    // Changes the options of a form, and with them its fields
                    if code == KeyCode::Right && matches!(app.overlay, Some(Overlay::Form(_))) {
                        continue;
                    }
                    // Escape would close a dialog; it only leaves the buttons of a page
                    if code == KeyCode::Esc && app.overlay.is_some() {
                        continue;
                    }
                    for _ in 0..if code == KeyCode::Esc { 1 } else { 60 } {
                        terminal.draw(|f| draw(f, &mut app)).unwrap();
                        // Without what is covered, such as the page behind a dialog
                        let on_top = |r: Rect| (r.x..r.right()).filter_map(|x| app.hit(x, r.y)).collect::<Vec<_>>();
                        clickable.extend(app.hits.iter().filter(|h| on_top(h.0).contains(&h.1)).map(|h| h.1));
                        seen.extend(reached(&app));
                        // Tab goes through these one by one, as the first round shows
                        if matches!(app.overlay, None | Some(Overlay::Cert | Overlay::Ca)) && code != KeyCode::Tab {
                            seen.extend(app.stops.iter().copied());
                        }
                        app.handle(Event::Key(KeyEvent::new(code, KeyModifiers::NONE)));
                    }
                }
                // Escape is the key for these
                clickable.retain(|a| !matches!(a, Action::Close | Action::Nothing));
                // The stars and the certificates beside them have a test of their own
                if app.page == Page::Dashboard {
                    clickable.retain(|a| !matches!(a, Action::Focus(_) | Action::OpenCert(_)));
                }
                for a in clickable.into_iter().filter(|a| !seen.contains(a)) {
                    let text = format!("{a:?} in {state:?} at {w}x{h}, loaded: {loaded}");
                    if !missing.contains(&text) {
                        missing.push(text);
                    }
                }
            }
        }
        assert!(missing.is_empty(), "only with a mouse:\n{}", missing.join("\n"));
    }

    /// Every page and dialog in every size, language and theme: nothing may panic
    #[test]
    fn draws_at_any_size() {
        let mut overlays = vec![
            Action::Nothing,
            Action::Palette,
            Action::Issue,
            Action::CreateCa,
            Action::ImportCa,
            Action::OpenCert(0),
            Action::OpenCa(1),
            Action::SignIn,
            Action::Help,
        ];
        overlays.extend((0..4).map(Action::Tool));
        overlays.extend([Verb::Renew, Verb::Export, Verb::Revoke, Verb::Delete, Verb::Users].map(Action::Do));
        for (w, h) in [(10, 4), (46, 16), (71, 20), (80, 24), (104, 30), (140, 40), (240, 70)] {
            for lang in [Lang::En, Lang::Zh] {
                for (mode, depth) in
                    [(Mode::Dark, Depth::TrueColor), (Mode::Light, Depth::Ansi256), (Mode::Dark, Depth::Mono)]
                {
                    let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
                    let theme = Theme::new(mode, depth);
                    let mut app = app(lang, theme, true);
                    app.focus = Some(Body::Cert(0));
                    for page in Page::ALL {
                        for overlay in &overlays {
                            app.act(Action::Go(page));
                            app.act(*overlay);
                            terminal.draw(|f| draw(f, &mut app)).unwrap();
                            app.act(Action::Browse(0));
                            terminal.draw(|f| draw(f, &mut app)).unwrap();
                        }
                    }
                    app.overlay = None;
                    app.data = Data::default();
                    for loaded in [app.loaded, None] {
                        app.loaded = loaded;
                        for page in Page::ALL {
                            app.act(Action::Go(page));
                            terminal.draw(|f| draw(f, &mut app)).unwrap();
                        }
                    }
                    let mut animated = crate::app::tests::app(lang, theme, false);
                    terminal.draw(|f| draw(f, &mut animated)).unwrap();
                }
            }
        }
    }
}
