//! State of the interface and how it reacts to keys and the mouse.

use std::time::{Duration, Instant};

use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind};
use ratatui::layout::Rect;

use crate::demo::{self, Ca, Cert, Phase};
use crate::sky::Body;
use crate::theme::{Mode, Theme};

const SPLASH: Duration = Duration::from_millis(2300);
const ISSUING: Duration = Duration::from_millis(1500);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    En,
    Zh,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    Dashboard,
    Certs,
    Cas,
    Tools,
    Activity,
}

impl Page {
    pub const ALL: [Page; 5] = [Page::Dashboard, Page::Certs, Page::Cas, Page::Tools, Page::Activity];

    pub fn icon(self) -> &'static str {
        match self {
            Page::Dashboard => "✦",
            Page::Certs => "▤",
            Page::Cas => "◆",
            Page::Tools => "⚒",
            Page::Activity => "≡",
        }
    }

    pub fn title(self, lang: Lang) -> &'static str {
        match self {
            Page::Dashboard => lang.t("Dashboard", "仪表盘"),
            Page::Certs => lang.t("Certificates", "SSL 证书"),
            Page::Cas => lang.t("Authorities", "CA 证书"),
            Page::Tools => lang.t("Tools", "证书工具"),
            Page::Activity => lang.t("Activity", "操作记录"),
        }
    }
}

impl Lang {
    pub fn t(self, en: &'static str, zh: &'static str) -> &'static str {
        match self {
            Lang::En => en,
            Lang::Zh => zh,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Go(Page),
    PickCert(usize),
    PickCa(usize),
    OpenCert(usize),
    Focus(Body),
    Issue,
    Palette,
    Run(usize),
    Search,
    Field(usize),
    Choose(usize, usize),
    Submit,
    Theme,
    Lang,
    Help,
    Close,
    /// Takes clicks without doing anything: the inside of a dialog
    Nothing,
    Quit,
}

pub const ALGORITHMS: [&str; 5] = ["EC P-256", "EC P-384", "Ed25519", "RSA 2048", "RSA 3072"];
pub const VALIDITY: [i64; 4] = [30, 90, 180, 365];

/// Fields of the issue dialog, in order
pub const F_NAME: usize = 0;
pub const F_SAN: usize = 1;
pub const F_CA: usize = 2;
pub const F_ALGORITHM: usize = 3;
pub const F_VALIDITY: usize = 4;
pub const F_COMMENT: usize = 5;
pub const F_SUBMIT: usize = 6;

#[derive(Clone, Debug, Default)]
pub struct IssueForm {
    pub focus: usize,
    pub name: String,
    pub san: String,
    pub comment: String,
    /// Position in `issuers()`
    pub ca: usize,
    pub algorithm: usize,
    pub validity: usize,
    pub error: bool,
    pub sent: Option<Instant>,
    pub done: Option<usize>,
}

impl IssueForm {
    fn text(&mut self) -> Option<&mut String> {
        match self.focus {
            F_NAME => Some(&mut self.name),
            F_SAN => Some(&mut self.san),
            F_COMMENT => Some(&mut self.comment),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub enum Overlay {
    Palette { query: String, selected: usize },
    Issue(IssueForm),
    Cert(usize),
    Help,
}

pub struct App {
    pub lang: Lang,
    pub theme: Theme,
    pub reduced: bool,
    pub page: Page,
    pub cas: Vec<Ca>,
    pub certs: Vec<Cert>,
    pub cert: usize,
    pub ca: usize,
    pub focus: Option<Body>,
    pub search: String,
    pub searching: bool,
    pub overlay: Option<Overlay>,
    pub toast: Option<(String, Instant)>,
    pub started: Instant,
    pub splash: bool,
    pub page_since: Instant,
    pub overlay_since: Instant,
    /// What can be clicked, filled while drawing; later entries are on top
    pub hits: Vec<(Rect, Action)>,
    pub mouse: Option<(u16, u16)>,
    pub quit: bool,
}

impl App {
    pub fn new(lang: Lang, theme: Theme, reduced: bool) -> Self {
        let now = Instant::now();
        Self {
            lang,
            theme,
            reduced,
            page: Page::Dashboard,
            cas: demo::cas(),
            certs: demo::certs(),
            cert: 0,
            ca: 0,
            focus: None,
            search: String::new(),
            searching: false,
            overlay: None,
            toast: None,
            started: now,
            splash: !reduced,
            page_since: now,
            overlay_since: now,
            hits: Vec::new(),
            mouse: None,
            quit: false,
        }
    }

    /// Milliseconds since `at`; everything is already in place with reduced motion
    pub fn since(&self, at: Instant) -> f32 {
        if self.reduced { 60_000.0 } else { at.elapsed().as_secs_f32() * 1000.0 }
    }

    pub fn tick(&mut self) {
        if self.splash && self.started.elapsed() > SPLASH {
            self.end_splash();
        }
        if self.toast.as_ref().is_some_and(|(_, at)| at.elapsed() > Duration::from_secs(4)) {
            self.toast = None;
        }
        let issued = match &self.overlay {
            Some(Overlay::Issue(f)) if f.done.is_none() && f.sent.is_some_and(|t| t.elapsed() > ISSUING) => {
                Some(f.clone())
            }
            _ => None,
        };
        if let Some(mut form) = issued {
            let mut sans = vec![form.name.trim().to_string()];
            sans.extend(form.san.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));
            let days = VALIDITY[form.validity];
            let comment = if form.comment.trim().is_empty() { form.name.trim() } else { form.comment.trim() };
            self.certs.push(Cert {
                uuid: demo::uuid(&format!("{}{}", form.name, self.certs.len())),
                name: form.name.trim().into(),
                comment: comment.into(),
                ca: self.issuers()[form.ca],
                algorithm: ALGORITHMS[form.algorithm].into(),
                sans,
                days,
                validity: days,
            });
            form.done = Some(self.certs.len() - 1);
            self.overlay = Some(Overlay::Issue(form));
        }
    }

    /// How long to wait for input before drawing again: short only while something moves
    pub fn frame_time(&self) -> Duration {
        let moving = self.splash
            || self.since(self.page_since) < 900.0
            || self.since(self.overlay_since) < 300.0
            || matches!(&self.overlay, Some(Overlay::Issue(f)) if f.sent.is_some() && f.done.is_none());
        if moving {
            Duration::from_millis(33)
        } else if self.page == Page::Dashboard && !self.reduced && self.overlay.is_none() {
            Duration::from_millis(90)
        } else {
            Duration::from_millis(400)
        }
    }

    /// CAs that sign certificates and can be used now
    pub fn issuers(&self) -> Vec<usize> {
        (0..self.cas.len())
            .filter(|&i| self.cas[i].available && self.cas[i].parent.is_some())
            .filter(|&i| !self.cas.iter().any(|c| c.parent == Some(i)))
            .collect()
    }

    /// Certificates matching the search, the most urgent first
    pub fn visible_certs(&self) -> Vec<usize> {
        let q = self.search.to_lowercase();
        let mut v: Vec<usize> = (0..self.certs.len())
            .filter(|&i| {
                let c = &self.certs[i];
                [&c.name, &c.comment, &c.uuid, &self.cas[c.ca].name].iter().any(|s| s.to_lowercase().contains(&q))
            })
            .collect();
        v.sort_by_key(|&i| self.certs[i].days);
        v
    }

    /// CAs in tree order with their depth
    pub fn ca_tree(&self) -> Vec<(usize, usize)> {
        fn walk(cas: &[Ca], parent: Option<usize>, depth: usize, out: &mut Vec<(usize, usize)>) {
            for i in (0..cas.len()).filter(|&i| cas[i].parent == parent) {
                out.push((i, depth));
                walk(cas, Some(i), depth + 1, out);
            }
        }
        let mut out = Vec::new();
        walk(&self.cas, None, 0, &mut out);
        out
    }

    pub fn count(&self, phase: Phase) -> usize {
        self.certs.iter().filter(|c| c.phase() == phase).count()
    }

    pub fn commands(&self, query: &str) -> Vec<(String, &'static str, Action)> {
        let l = self.lang;
        let mut v: Vec<(String, &'static str, Action)> = vec![
            (l.t("Issue a certificate", "签发证书").into(), "n", Action::Issue),
            (l.t("Search certificates", "搜索证书").into(), "/", Action::Search),
        ];
        for (i, p) in Page::ALL.into_iter().enumerate() {
            v.push((format!("{} {}", l.t("Go to", "前往"), p.title(l)), ["1", "2", "3", "4", "5"][i], Action::Go(p)));
        }
        v.push((l.t("Switch light / dark theme", "切换深色 / 浅色主题").into(), "t", Action::Theme));
        v.push((l.t("Switch language to 中文", "切换语言为 English").into(), "l", Action::Lang));
        v.push((l.t("Keyboard shortcuts", "键盘快捷键").into(), "?", Action::Help));
        v.push((l.t("Quit", "退出").into(), "q", Action::Quit));
        let q = query.to_lowercase();
        v.retain(|(name, _, _)| name.to_lowercase().contains(&q));
        if !q.is_empty() {
            for i in 0..self.certs.len() {
                if self.certs[i].name.contains(&q) {
                    v.push((self.certs[i].name.clone(), "", Action::OpenCert(i)));
                }
            }
        }
        v
    }

    fn end_splash(&mut self) {
        self.splash = false;
        self.page_since = Instant::now();
    }

    fn show(&mut self, overlay: Overlay) {
        self.overlay = Some(overlay);
        self.overlay_since = Instant::now();
    }

    pub fn act(&mut self, action: Action) {
        match action {
            Action::Go(page) => {
                self.overlay = None;
                self.searching = false;
                if self.page != page {
                    self.page = page;
                    self.focus = None;
                    self.page_since = Instant::now();
                }
            }
            Action::PickCert(i) if self.cert == i => self.show(Overlay::Cert(i)),
            Action::PickCert(i) => self.cert = i,
            Action::PickCa(i) => self.ca = i,
            Action::OpenCert(i) => {
                self.cert = i;
                self.show(Overlay::Cert(i));
            }
            Action::Focus(Body::Cert(i)) => self.act(Action::OpenCert(i)),
            Action::Focus(Body::Ca(i)) => {
                self.ca = i;
                self.act(Action::Go(Page::Cas));
            }
            Action::Issue => self.show(Overlay::Issue(IssueForm { validity: 1, ..Default::default() })),
            Action::Palette => self.show(Overlay::Palette { query: String::new(), selected: 0 }),
            Action::Run(i) => {
                if let Some(Overlay::Palette { query, .. }) = &self.overlay {
                    let command = self.commands(query).get(i).map(|c| c.2);
                    self.overlay = None;
                    if let Some(a) = command {
                        self.act(a);
                    }
                }
            }
            Action::Search => {
                self.act(Action::Go(Page::Certs));
                self.searching = true;
            }
            Action::Field(n) => {
                if let Some(Overlay::Issue(f)) = &mut self.overlay {
                    f.focus = n;
                }
            }
            Action::Choose(field, n) => {
                if let Some(Overlay::Issue(f)) = &mut self.overlay {
                    f.focus = field;
                    match field {
                        F_CA => f.ca = n,
                        F_ALGORITHM => f.algorithm = n,
                        _ => f.validity = n,
                    }
                }
            }
            Action::Submit => self.submit(),
            Action::Theme => {
                let mode = if self.theme.mode == Mode::Dark { Mode::Light } else { Mode::Dark };
                self.theme = Theme::new(mode, self.theme.depth);
            }
            Action::Lang => self.lang = if self.lang == Lang::En { Lang::Zh } else { Lang::En },
            Action::Help => self.show(Overlay::Help),
            Action::Close => self.overlay = None,
            Action::Nothing => {}
            Action::Quit => self.quit = true,
        }
    }

    fn submit(&mut self) {
        let Some(Overlay::Issue(f)) = &mut self.overlay else { return };
        if let Some(i) = f.done {
            self.cert = i;
            self.search.clear();
            self.toast = Some((self.lang.t("Certificate issued", "证书已签发").into(), Instant::now()));
            self.act(Action::Go(Page::Certs));
        } else if f.name.trim().is_empty() {
            f.error = true;
            f.focus = F_NAME;
        } else if f.sent.is_none() {
            f.sent = Some(Instant::now());
        }
    }

    pub fn handle(&mut self, event: Event) {
        match event {
            Event::Key(k) if k.kind != KeyEventKind::Release => self.key(k),
            Event::Paste(text) => text.chars().filter(|c| !c.is_control()).for_each(|c| self.typed(c)),
            Event::Mouse(m) => {
                self.mouse = Some((m.column, m.row));
                match m.kind {
                    MouseEventKind::Down(MouseButton::Left) if self.splash => self.end_splash(),
                    MouseEventKind::Down(MouseButton::Left) => {
                        if let Some(a) = self.hit(m.column, m.row) {
                            self.act(a);
                        }
                    }
                    MouseEventKind::ScrollDown => self.step(1),
                    MouseEventKind::ScrollUp => self.step(-1),
                    MouseEventKind::Moved if self.overlay.is_none() => {
                        if let Some(Action::Focus(b)) = self.hit(m.column, m.row) {
                            self.focus = Some(b);
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    pub fn hit(&self, x: u16, y: u16) -> Option<Action> {
        self.hits.iter().rev().find(|(r, _)| r.contains((x, y).into())).map(|h| h.1)
    }

    fn typed(&mut self, c: char) {
        match &mut self.overlay {
            Some(Overlay::Palette { query, selected }) => {
                query.push(c);
                *selected = 0;
            }
            Some(Overlay::Issue(f)) if f.sent.is_none() => {
                f.error = false;
                if let Some(t) = f.text() {
                    t.push(c);
                }
            }
            None if self.searching => {
                self.search.push(c);
                self.first_match();
            }
            _ => {}
        }
    }

    /// Keeps the selection on a certificate the search still shows
    fn first_match(&mut self) {
        let v = self.visible_certs();
        if !v.contains(&self.cert) {
            self.cert = v.first().copied().unwrap_or(0);
        }
    }

    fn key(&mut self, k: KeyEvent) {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && k.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        if self.splash {
            self.end_splash();
            return;
        }
        if ctrl && matches!(k.code, KeyCode::Char('p' | 'k')) {
            return self.act(Action::Palette);
        }
        if ctrl {
            return;
        }
        if self.overlay.is_some() {
            return self.overlay_key(k.code);
        }
        if self.searching {
            match k.code {
                KeyCode::Esc => {
                    self.search.clear();
                    self.searching = false;
                }
                KeyCode::Enter => self.searching = false,
                KeyCode::Backspace => {
                    self.search.pop();
                    self.first_match();
                }
                KeyCode::Down => self.step(1),
                KeyCode::Up => self.step(-1),
                KeyCode::Char(c) => self.typed(c),
                _ => {}
            }
            return;
        }
        match k.code {
            KeyCode::Char('q') => self.act(Action::Quit),
            KeyCode::Char('n') => self.act(Action::Issue),
            KeyCode::Char('/') => self.act(Action::Search),
            KeyCode::Char('t') => self.act(Action::Theme),
            KeyCode::Char('l') => self.act(Action::Lang),
            KeyCode::Char('?') => self.act(Action::Help),
            KeyCode::Char(c @ '1'..='5') => self.act(Action::Go(Page::ALL[c as usize - '1' as usize])),
            KeyCode::Tab | KeyCode::BackTab => {
                let i = Page::ALL.iter().position(|&p| p == self.page).unwrap_or(0);
                let next = if k.code == KeyCode::Tab { i + 1 } else { i + Page::ALL.len() - 1 };
                self.act(Action::Go(Page::ALL[next % Page::ALL.len()]));
            }
            KeyCode::Down | KeyCode::Right | KeyCode::Char('j') => self.step(1),
            KeyCode::Up | KeyCode::Left | KeyCode::Char('k') => self.step(-1),
            KeyCode::Esc => {
                self.focus = None;
                self.search.clear();
            }
            KeyCode::Enter => match self.page {
                Page::Certs if !self.visible_certs().is_empty() => self.act(Action::OpenCert(self.cert)),
                Page::Dashboard => {
                    if let Some(b) = self.focus {
                        self.act(Action::Focus(b));
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }

    fn overlay_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Esc => return self.act(Action::Close),
            KeyCode::Down | KeyCode::Tab => return self.step(1),
            KeyCode::Up | KeyCode::BackTab => return self.step(-1),
            _ => {}
        }
        let issuers = self.issuers().len();
        match &mut self.overlay {
            Some(Overlay::Palette { query, selected }) => match code {
                KeyCode::Enter => {
                    let i = *selected;
                    self.act(Action::Run(i));
                }
                KeyCode::Backspace => {
                    query.pop();
                    *selected = 0;
                }
                KeyCode::Char(c) => self.typed(c),
                _ => {}
            },
            Some(Overlay::Issue(f)) => match code {
                KeyCode::Enter if f.focus == F_SUBMIT || f.done.is_some() => self.act(Action::Submit),
                KeyCode::Enter => f.focus += 1,
                KeyCode::Left | KeyCode::Right if f.sent.is_none() => {
                    let (value, len) = match f.focus {
                        F_CA => (&mut f.ca, issuers),
                        F_ALGORITHM => (&mut f.algorithm, ALGORITHMS.len()),
                        F_VALIDITY => (&mut f.validity, VALIDITY.len()),
                        _ => return,
                    };
                    let by = if code == KeyCode::Right { 1 } else { len - 1 };
                    *value = (*value + by) % len;
                }
                KeyCode::Backspace if f.sent.is_none() => {
                    if let Some(t) = f.text() {
                        t.pop();
                    }
                }
                KeyCode::Char(c) => self.typed(c),
                _ => {}
            },
            Some(Overlay::Cert(_) | Overlay::Help) if matches!(code, KeyCode::Enter | KeyCode::Char('q')) => {
                self.act(Action::Close);
            }
            _ => {}
        }
    }

    /// Moves the selection of whatever is in front
    fn step(&mut self, by: i32) {
        let wrap = |i: usize, len: usize| (i as i32 + by).rem_euclid(len.max(1) as i32) as usize;
        let stop = |i: usize, len: usize| (i as i32 + by).clamp(0, len.max(1) as i32 - 1) as usize;
        let matches = match &self.overlay {
            Some(Overlay::Palette { query, .. }) => self.commands(query).len(),
            _ => 0,
        };
        match &mut self.overlay {
            Some(Overlay::Palette { selected, .. }) => *selected = wrap(*selected, matches),
            Some(Overlay::Issue(f)) if f.sent.is_none() => f.focus = wrap(f.focus, F_SUBMIT + 1),
            Some(_) => {}
            None => match self.page {
                Page::Dashboard => {
                    // From root to certificate, in the order of the data
                    let total = self.cas.len() + self.certs.len();
                    let next = match self.focus {
                        None => 0,
                        Some(Body::Ca(i)) => wrap(i, total),
                        Some(Body::Cert(i)) => wrap(self.cas.len() + i, total),
                    };
                    let cas = self.cas.len();
                    self.focus = Some(if next < cas { Body::Ca(next) } else { Body::Cert(next - cas) });
                }
                Page::Certs => {
                    let v = self.visible_certs();
                    let i = v.iter().position(|&c| c == self.cert).unwrap_or(0);
                    if let Some(&c) = v.get(stop(i, v.len())) {
                        self.cert = c;
                    }
                }
                Page::Cas => {
                    let v = self.ca_tree();
                    let i = v.iter().position(|c| c.0 == self.ca).unwrap_or(0);
                    self.ca = v[stop(i, v.len())].0;
                }
                _ => {}
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::Depth;

    fn app() -> App {
        App::new(Lang::En, Theme::new(Mode::Dark, Depth::TrueColor), true)
    }

    fn press(app: &mut App, code: KeyCode) {
        app.handle(Event::Key(KeyEvent::new(code, KeyModifiers::NONE)));
    }

    #[test]
    fn search_keeps_a_visible_selection() {
        let mut a = app();
        a.act(Action::Search);
        "mail".chars().for_each(|c| press(&mut a, KeyCode::Char(c)));
        assert_eq!(a.visible_certs(), vec![a.cert]);
        assert_eq!(a.certs[a.cert].name, "mail.corp.example");
    }

    #[test]
    fn an_empty_name_is_not_issued() {
        let mut a = app();
        a.act(Action::Issue);
        a.act(Action::Submit);
        assert!(matches!(&a.overlay, Some(Overlay::Issue(f)) if f.error && f.sent.is_none()));
    }

    #[test]
    fn palette_runs_the_selected_command() {
        let mut a = app();
        a.act(Action::Palette);
        "authorities".chars().for_each(|c| press(&mut a, KeyCode::Char(c)));
        press(&mut a, KeyCode::Enter);
        assert_eq!(a.page, Page::Cas);
        assert!(a.overlay.is_none());
    }

    #[test]
    fn disabled_cas_cannot_issue() {
        let a = app();
        assert!(a.issuers().iter().all(|&i| a.cas[i].available));
    }
}
