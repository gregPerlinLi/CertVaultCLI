//! State of the interface and how it reacts to keys and the mouse. Everything slow runs in threads, which send back
//! what is to be done with their result.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind};
use ratatui::layout::Rect;

use crate::api::{Client, Profile};
use crate::cli::Context;
use crate::config::{self, Config};
use crate::data::{self, Data, Phase};
use crate::error::{Error, Kind, Result};
use crate::forms::{self, Browser, Busy, Form, Input, Outcome, Progress, Task};
use crate::sky::Body;
use crate::theme::{Mode, Theme};
use crate::tool::Section;
use crate::{lang, login, x509};

const SPLASH: Duration = Duration::from_millis(2300);
const REFRESH: Duration = Duration::from_secs(120);
/// For one link of the constellation to light up or go dark
const LIGHT: Duration = Duration::from_millis(260);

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

/// What can be done with the selected certificate or CA
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verb {
    Renew,
    Export,
    Comment,
    Users,
    Toggle,
    Revoke,
    Delete,
}

impl Verb {
    pub fn key(self) -> char {
        match self {
            Verb::Renew => 'r',
            Verb::Export => 'e',
            Verb::Comment => 'c',
            Verb::Users => 'u',
            Verb::Toggle => 's',
            Verb::Revoke => 'x',
            Verb::Delete => 'd',
        }
    }

    pub fn icon(self) -> &'static str {
        match self {
            Verb::Renew => "↻",
            Verb::Export => "↓",
            Verb::Comment => "✎",
            Verb::Users => "◎",
            Verb::Toggle => "◐",
            Verb::Revoke => "⊘",
            Verb::Delete => "✕",
        }
    }

    /// `available`: of the CA it is for
    pub fn label(self, lang: Lang, available: bool) -> &'static str {
        match self {
            Verb::Renew => lang.t("Renew", "续期"),
            Verb::Export => lang.t("Export", "导出"),
            Verb::Comment => lang.t("Rename", "修改备注"),
            Verb::Users => lang.t("Users", "用户绑定"),
            Verb::Toggle if available => lang.t("Disable", "停用"),
            Verb::Toggle => lang.t("Enable", "启用"),
            Verb::Revoke => lang.t("Revoke", "吊销"),
            Verb::Delete => lang.t("Delete", "删除"),
        }
    }

    pub fn dangerous(self) -> bool {
        matches!(self, Verb::Revoke | Verb::Delete)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Go(Page),
    PickCert(usize),
    PickCa(usize),
    OpenCert(usize),
    OpenCa(usize),
    Focus(Body),
    Do(Verb),
    Issue,
    CreateCa,
    ImportCa,
    /// Shows or hides cross-signings
    Cross,
    Tool(usize),
    Refresh,
    Servers,
    /// The one after the last server signs in to a new one
    Server(usize),
    SignIn,
    SignOut,
    User(usize),
    Palette,
    Run(usize),
    Search,
    Field(usize),
    Choose(usize, usize),
    AddName,
    RemoveName(usize),
    Browse(usize),
    Entry(usize),
    /// Takes the directory the browser shows
    TakeDirectory,
    OpenLink,
    CopyLink,
    Submit,
    Theme,
    Lang,
    Help,
    Close,
    /// Takes clicks without doing anything: the inside of a dialog
    Nothing,
    Quit,
}

pub struct Users {
    pub ca: String,
    pub name: String,
    /// `None` while loading; with whether they are bound
    pub list: Option<Vec<(Profile, bool)>>,
    pub selected: usize,
    /// Waits for the server
    pub busy: bool,
    pub error: Option<Error>,
}

pub enum Overlay {
    Palette {
        query: String,
        selected: usize,
    },
    Form(Box<Form>),
    /// The selected certificate or CA
    Cert,
    Ca,
    Users(Users),
    Servers {
        list: Vec<(String, String)>,
        selected: usize,
    },
    Show {
        title: String,
        sections: Vec<Section>,
        note: String,
        scroll: usize,
    },
    Help,
}

type Done = Box<dyn FnOnce(&mut App) + Send>;

pub struct App {
    pub ctx: Context,
    pub lang: Lang,
    pub theme: Theme,
    pub reduced: bool,
    pub page: Page,
    pub data: Data,
    /// Whether `data` comes from the server
    pub loaded: Option<Instant>,
    /// Why there is no data
    pub problem: Option<Error>,
    client: Option<Arc<Client>>,
    /// Names in certificates by UUID; `None` while they are fetched
    pub names: HashMap<String, Option<Vec<String>>>,
    pub cert: usize,
    pub ca: usize,
    pub tool: usize,
    pub entry: usize,
    pub focus: Option<Body>,
    /// How much of the link from a star to its issuer is lit, 0..1, starting at the star
    pub light: Vec<(Body, f32)>,
    /// The same for each cross-signing, from the CA that signed and from the one that was signed
    pub cross_light: Vec<[f32; 2]>,
    light_at: Instant,
    /// Whether the constellation shows cross-signings
    pub show_cross: bool,
    /// The star the left arrow key came from, so the right one goes back to it
    came_from: Option<Body>,
    pub search: String,
    pub searching: bool,
    pub overlay: Option<Overlay>,
    /// Text, and whether it is good news
    pub toast: Option<(String, bool, Instant)>,
    pub started: Instant,
    pub splash: bool,
    pub page_since: Instant,
    pub overlay_since: Instant,
    selected_since: Instant,
    last_key: Instant,
    pasting: bool,
    /// The button that has the keyboard focus on the page and in the dialog; `None` when the list or form has it
    ring: Option<Action>,
    dialog_ring: Option<Action>,
    /// Buttons the Tab key goes through, filled while drawing
    pub stops: Vec<Action>,
    /// What can be clicked, filled while drawing; later entries are on top
    pub hits: Vec<(Rect, Action)>,
    pub mouse: Option<(u16, u16)>,
    pub quit: bool,
    /// Running threads whose result is awaited
    pub pending: usize,
    /// Results for an earlier server are dropped
    epoch: u64,
    serial: u64,
    sender: Sender<Done>,
    results: Receiver<Done>,
}

impl App {
    pub fn new(ctx: Context, theme: Theme) -> Self {
        let now = Instant::now();
        let (sender, results) = channel();
        let (lang, reduced) = (ctx.lang, ctx.still);
        Self {
            ctx,
            lang,
            theme,
            reduced,
            page: Page::Dashboard,
            data: Data::default(),
            loaded: None,
            problem: None,
            client: None,
            names: HashMap::new(),
            cert: 0,
            ca: 0,
            tool: 0,
            entry: 0,
            focus: None,
            light: Vec::new(),
            cross_light: Vec::new(),
            light_at: now,
            came_from: None,
            show_cross: true,
            search: String::new(),
            searching: false,
            overlay: None,
            toast: None,
            started: now,
            splash: !reduced,
            page_since: now,
            overlay_since: now,
            selected_since: now,
            last_key: now,
            pasting: false,
            ring: None,
            dialog_ring: None,
            stops: Vec::new(),
            hits: Vec::new(),
            mouse: None,
            quit: false,
            pending: 0,
            epoch: 0,
            serial: 0,
            sender,
            results,
        }
    }

    // ---- work in the background ----

    fn spawn<T: Send + 'static>(
        &mut self,
        job: impl FnOnce() -> T + Send + 'static,
        done: impl FnOnce(&mut App, T) + Send + 'static,
    ) {
        self.pending += 1;
        let (sender, epoch) = (self.sender.clone(), self.epoch);
        std::thread::spawn(move || {
            let result = job();
            let _ = sender.send(Box::new(move |app: &mut App| {
                app.pending -= 1;
                if app.epoch == epoch {
                    done(app, result);
                }
            }));
        });
    }

    /// Opens the server of the context
    pub fn connect(&mut self) {
        self.epoch += 1;
        self.client = None;
        self.data = Data::default();
        self.loaded = None;
        self.problem = None;
        self.names.clear();
        self.focus = None;
        self.search.clear();
        let ctx = self.ctx.clone();
        self.spawn(
            move || {
                let client = Arc::new(ctx.client()?);
                let data = data::load(&client);
                Ok((client, data))
            },
            |app, result: Result<(Arc<Client>, Result<Data>)>| match result {
                Ok((client, data)) => {
                    app.client = Some(client);
                    app.receive(data);
                }
                Err(e) => app.receive(Err(e)),
            },
        );
    }

    fn reload(&mut self) {
        match self.client.clone() {
            Some(client) => self.spawn(move || data::load(&client), App::receive),
            None => self.connect(),
        }
    }

    fn receive(&mut self, result: Result<Data>) {
        let new = match result {
            Ok(new) => new,
            Err(e) => {
                let sign_in = e.kind == Kind::SignIn;
                if self.loaded.is_some() && !sign_in {
                    // Tried again after the usual time
                    self.loaded = Some(Instant::now());
                    self.toast(e.message, false);
                } else {
                    self.problem = Some(e);
                    self.ring = Some(Action::Refresh);
                }
                if sign_in && self.overlay.is_none() {
                    self.act(Action::SignIn);
                }
                return;
            }
        };
        let cert = self.data.certs.get(self.cert).map(|c| c.uuid.clone());
        let ca = self.data.cas.get(self.ca).map(|c| c.uuid.clone());
        let focus = self.focus.and_then(|b| match b {
            Body::Ca(i) => self.data.cas.get(i).map(|c| c.uuid.clone()),
            Body::Cert(i) => self.data.certs.get(i).map(|c| c.uuid.clone()),
            Body::Foreign(i) => self.data.foreign.get(i).map(|c| c.uuid.clone()),
        });
        let first = self.loaded.is_none();
        if first {
            // It was on a button to try again
            self.ring = None;
        }
        self.data = new;
        self.loaded = Some(Instant::now());
        self.problem = None;
        self.cert = self.find_cert(cert.as_deref()).unwrap_or(usize::MAX);
        self.first_match();
        let tree = self.ca_tree();
        self.ca = self.find_ca(ca.as_deref()).or(tree.first().map(|t| t.0)).unwrap_or(0);
        self.focus = self
            .find_ca(focus.as_deref())
            .map(Body::Ca)
            .or_else(|| self.find_cert(focus.as_deref()).map(Body::Cert))
            .or_else(|| self.data.foreign.iter().position(|c| Some(&c.uuid) == focus.as_ref()).map(Body::Foreign));
        // The stars have new numbers
        self.light = self.lit_path().into_iter().map(|b| (b, 1.0)).collect();
        self.cross_light = self.lit_cross();
        self.entry = self.entry.min(self.data.activity.len().saturating_sub(1));
        if first && !self.splash {
            self.page_since = Instant::now();
        }
    }

    fn find_cert(&self, uuid: Option<&str>) -> Option<usize> {
        self.data.certs.iter().position(|c| Some(c.uuid.as_str()) == uuid)
    }

    fn find_ca(&self, uuid: Option<&str>) -> Option<usize> {
        self.data.cas.iter().position(|c| Some(c.uuid.as_str()) == uuid)
    }

    /// The names are not in the list of the server, so they are fetched for the certificate that is looked at
    fn fetch_names(&mut self) {
        let looking = matches!(self.overlay, Some(Overlay::Cert)) || self.page == Page::Certs;
        if !looking || self.selected_since.elapsed() < Duration::from_millis(150) {
            return;
        }
        let (Some(cert), Some(client)) = (self.data.certs.get(self.cert), self.client.clone()) else { return };
        let uuid = cert.uuid.clone();
        if self.names.contains_key(&uuid) {
            return;
        }
        self.names.insert(uuid.clone(), None);
        let wanted = uuid.clone();
        self.spawn(
            move || client.pem("ssl", &wanted, false, false).and_then(|pem| x509::read(&pem)).map(|i| i.names),
            move |app, names| {
                app.names.insert(uuid, Some(names.unwrap_or_default()));
            },
        );
    }

    fn toast(&mut self, text: String, good: bool) {
        self.toast = Some((text, good, Instant::now()));
    }

    /// Milliseconds since `at`; everything is already in place with reduced motion
    pub fn since(&self, at: Instant) -> f32 {
        if self.reduced { 60_000.0 } else { at.elapsed().as_secs_f32() * 1000.0 }
    }

    pub fn tick(&mut self) {
        while let Ok(done) = self.results.try_recv() {
            done(self);
        }
        if self.splash && self.started.elapsed() > SPLASH {
            self.end_splash();
        }
        // Bad news stay a little longer
        if self
            .toast
            .as_ref()
            .is_some_and(|(_, good, at)| at.elapsed() > Duration::from_secs(if *good { 4 } else { 8 }))
        {
            self.toast = None;
        }
        self.fetch_names();
        // At most two frames at once, so the light does not jump after a pause
        let passed = self.light_at.elapsed().as_secs_f32().min(0.066);
        self.light_at = Instant::now();
        self.move_light(if self.reduced { f32::INFINITY } else { passed / LIGHT.as_secs_f32() });
        let idle = self.pending == 0 && self.overlay.is_none() && self.client.is_some();
        if idle && self.loaded.is_some_and(|at| at.elapsed() > REFRESH) {
            self.reload();
        }
    }

    /// Address of the server, empty before it is known
    pub fn server(&self) -> &str {
        self.client.as_ref().map_or("", |c| &c.url)
    }

    pub fn busy(&self) -> Option<&Busy> {
        match &self.overlay {
            Some(Overlay::Form(f)) => f.busy.as_ref(),
            _ => None,
        }
    }

    /// How long to wait for input before drawing again: short only while something moves
    pub fn frame_time(&self) -> Duration {
        let moving = self.splash
            || self.since(self.page_since) < 900.0
            || self.since(self.overlay_since) < 300.0
            || self.light_moves()
            || matches!(&self.overlay, Some(Overlay::Form(f)) if f.task == Task::Issue && f.busy.is_some());
        if moving {
            Duration::from_millis(33)
        } else if self.pending > 0 || (self.page == Page::Dashboard && !self.reduced && self.overlay.is_none()) {
            Duration::from_millis(90)
        } else {
            // Long enough to stay quiet, short enough for names of a new selection
            Duration::from_millis(250)
        }
    }

    // ---- what is shown ----

    /// Certificates matching the search, the most urgent first and revoked ones last
    pub fn visible_certs(&self) -> Vec<usize> {
        let q = self.search.to_lowercase();
        let certs = &self.data.certs;
        let mut v: Vec<usize> = (0..certs.len())
            .filter(|&i| {
                let c = &certs[i];
                let ca = c.ca.map_or("", |a| &self.data.cas[a].name);
                [&c.name, ca, &c.uuid, &c.owner].iter().any(|s| s.to_lowercase().contains(&q))
            })
            .collect();
        v.sort_by_key(|&i| (certs[i].revoked, certs[i].days));
        v
    }

    /// CAs in tree order with their depth
    pub fn ca_tree(&self) -> Vec<(usize, usize)> {
        fn walk(cas: &[data::Ca], parent: Option<usize>, depth: usize, out: &mut Vec<(usize, usize)>) {
            for i in (0..cas.len()).filter(|&i| cas[i].parent == parent) {
                out.push((i, depth));
                walk(cas, Some(i), depth + 1, out);
            }
        }
        let mut out = Vec::new();
        walk(&self.data.cas, None, 0, &mut out);
        out
    }

    pub fn count(&self, phase: Phase) -> usize {
        self.data.certs.iter().filter(|c| c.phase() == phase).count()
    }

    /// For the selected certificate or CA, whichever is in front
    pub fn verbs(&self) -> Vec<Verb> {
        if self.on_ca() {
            let Some(c) = self.data.cas.get(self.ca) else { return Vec::new() };
            let mut v = vec![Verb::Export];
            if c.managed {
                if !c.revoked {
                    v.insert(0, Verb::Renew);
                    v.extend([Verb::Users, Verb::Toggle]);
                }
                v.push(Verb::Comment);
                if !c.revoked && !c.root {
                    v.push(Verb::Revoke);
                }
                v.push(Verb::Delete);
            }
            return v;
        }
        let on_cert = matches!(self.overlay, Some(Overlay::Cert)) || self.page == Page::Certs;
        match self.data.certs.get(self.cert) {
            Some(c) if on_cert && c.revoked => vec![Verb::Export, Verb::Comment, Verb::Delete],
            Some(_) if on_cert => vec![Verb::Renew, Verb::Export, Verb::Comment, Verb::Revoke, Verb::Delete],
            _ => Vec::new(),
        }
    }

    fn on_ca(&self) -> bool {
        match self.overlay {
            Some(Overlay::Ca) => true,
            Some(Overlay::Cert) => false,
            _ => self.page == Page::Cas,
        }
    }

    pub fn ca_available(&self) -> bool {
        self.data.cas.get(self.ca).is_none_or(|c| c.available)
    }

    pub fn commands(&self, query: &str) -> Vec<(String, String, Action)> {
        let l = self.lang;
        let mut v: Vec<(String, String, Action)> = Vec::new();
        let mut add = |name: String, key: &str, action| v.push((name, key.to_string(), action));
        let selected = if self.on_ca() {
            self.data.cas.get(self.ca).map(|c| &c.name)
        } else {
            self.data.certs.get(self.cert).map(|c| &c.name)
        };
        if let Some(name) = selected {
            for verb in self.verbs() {
                let label = verb.label(l, self.ca_available());
                add(format!("{label}: {name}"), &verb.key().to_string(), Action::Do(verb));
            }
        }
        add(l.t("Issue a certificate", "签发证书").into(), "n", Action::Issue);
        add(l.t("Search certificates", "搜索证书").into(), "/", Action::Search);
        if self.data.user.as_ref().is_some_and(|u| u.role > 1) {
            add(l.t("Create a CA", "创建 CA").into(), "a", Action::CreateCa);
            add(l.t("Import a CA", "导入 CA").into(), "i", Action::ImportCa);
        }
        for (i, name) in tools(l).into_iter().enumerate() {
            add(format!("{}: {name}", l.t("Tool", "工具")), "", Action::Tool(i));
        }
        for (i, p) in Page::ALL.into_iter().enumerate() {
            add(format!("{} {}", l.t("Go to", "前往"), p.title(l)), &(i + 1).to_string(), Action::Go(p));
        }
        if self.page == Page::Dashboard && !self.data.cross.is_empty() {
            add(l.t("Show or hide cross-signings", "显示或隐藏交叉签发").into(), "x", Action::Cross);
        }
        add(l.t("Refresh", "刷新").into(), "F5", Action::Refresh);
        add(l.t("Switch server", "切换服务器").into(), "w", Action::Servers);
        add(l.t("Sign in to a server", "登录服务器").into(), "", Action::SignIn);
        if self.client.as_ref().is_some_and(|c| c.stores()) {
            add(l.t("Sign out", "退出登录").into(), "", Action::SignOut);
        }
        add(l.t("Switch light / dark theme", "切换深色 / 浅色主题").into(), "t", Action::Theme);
        add(l.t("Switch language to 中文", "切换语言为 English").into(), "l", Action::Lang);
        add(l.t("Keyboard shortcuts", "键盘快捷键").into(), "?", Action::Help);
        add(l.t("Quit", "退出").into(), "q", Action::Quit);
        let q = query.to_lowercase();
        v.retain(|(name, _, _)| name.to_lowercase().contains(&q));
        if !q.is_empty() {
            for (i, c) in self.data.certs.iter().enumerate().filter(|(_, c)| c.name.to_lowercase().contains(&q)) {
                v.push((c.name.clone(), "SSL".into(), Action::OpenCert(i)));
            }
            for (i, c) in self.data.cas.iter().enumerate().filter(|(_, c)| c.name.to_lowercase().contains(&q)) {
                v.push((c.name.clone(), "CA".into(), Action::OpenCa(i)));
            }
        }
        v
    }

    // ---- actions ----

    fn end_splash(&mut self) {
        self.splash = false;
        self.page_since = Instant::now();
    }

    // ---- keyboard focus ----

    /// The focused button of whatever is in front
    pub fn focused(&self) -> Option<Action> {
        if self.overlay.is_some() { self.dialog_ring } else { self.ring }
    }

    fn set_ring(&mut self, to: Option<Action>) {
        if self.overlay.is_some() { self.dialog_ring = to } else { self.ring = to }
    }

    /// After drawing: a button that is gone cannot keep the focus
    pub fn set_stops(&mut self, stops: Vec<Action>) {
        if self.focused().is_some_and(|a| !stops.contains(&a)) {
            self.set_ring(None);
        }
        self.stops = stops;
    }

    /// The next button; `through`: with the list between the last and the first one
    fn cycle(&mut self, by: isize, through: bool) {
        let len = self.stops.len() as isize;
        if len == 0 {
            return;
        }
        let at = self.focused().and_then(|a| self.stops.iter().position(|s| *s == a)).map(|i| i as isize);
        let next = match at {
            None if by > 0 => 0,
            None => len - 1,
            Some(i) => i + by,
        };
        let next = if (0..len).contains(&next) {
            Some(self.stops[next as usize])
        } else if through {
            None
        } else {
            Some(self.stops[next.rem_euclid(len) as usize])
        };
        self.set_ring(next);
    }

    /// Keys that move between buttons or press one; `list`: arrows belong to a list until a button has the focus
    fn button_key(&mut self, code: KeyCode, list: bool) -> bool {
        let focused = self.focused();
        match (code, focused) {
            (KeyCode::Tab, _) => self.cycle(1, list),
            (KeyCode::BackTab, _) => self.cycle(-1, list),
            (KeyCode::Down | KeyCode::Right, f) if f.is_some() || !list => self.cycle(1, list),
            (KeyCode::Up | KeyCode::Left, f) if f.is_some() || !list => self.cycle(-1, list),
            (KeyCode::Enter | KeyCode::Char(' '), Some(a)) => self.act(a),
            (KeyCode::Esc, Some(_)) if list => self.set_ring(None),
            _ => return false,
        }
        true
    }

    fn show(&mut self, overlay: Overlay) {
        self.overlay = Some(overlay);
        self.overlay_since = Instant::now();
        // Something visible has the focus from the start
        self.dialog_ring = match self.overlay {
            Some(Overlay::Cert | Overlay::Ca) => self.verbs().first().map(|v| Action::Do(*v)),
            _ => None,
        };
    }

    fn show_form(&mut self, mut form: Form) {
        self.serial += 1;
        form.serial = self.serial;
        self.show(Overlay::Form(Box::new(form)));
    }

    pub fn act(&mut self, action: Action) {
        match action {
            Action::Go(page) => {
                self.ring = None;
                self.overlay = None;
                self.searching = false;
                if self.page != page {
                    self.page = page;
                    self.focus = None;
                    self.page_since = Instant::now();
                }
            }
            Action::PickCert(i) if self.cert == i => self.show(Overlay::Cert),
            Action::PickCert(i) => self.select(i),
            Action::PickCa(i) if self.ca == i => self.show(Overlay::Ca),
            Action::PickCa(i) => self.ca = i,
            Action::OpenCert(i) => {
                self.select(i);
                self.show(Overlay::Cert);
            }
            Action::OpenCa(i) => {
                self.ca = i;
                self.show(Overlay::Ca);
            }
            Action::Focus(Body::Cert(i)) => self.act(Action::OpenCert(i)),
            Action::Focus(Body::Ca(i)) => self.act(Action::OpenCa(i)),
            Action::Focus(body) => {
                self.focus = Some(body);
                self.toast(tr!("This CA belongs to another admin", "这个 CA 属于其他管理员，无法查看详情"), false);
            }
            Action::Cross => self.show_cross = !self.show_cross,
            Action::Do(verb) => self.perform(verb),
            Action::Issue => self.show_form(Form::issue(&self.data.cas)),
            Action::CreateCa => self.show_form(Form::ca_create(&self.data.cas)),
            Action::ImportCa => self.show_form(Form::ca_import()),
            Action::Tool(n) => {
                self.tool = n;
                self.show_form(Form::tool(n));
            }
            Action::Refresh => {
                self.problem = None;
                self.reload();
            }
            Action::Servers => {
                let list = forms::servers();
                let url = self.client.as_ref().map(|c| c.url.clone());
                let selected = list.iter().position(|s| Some(&s.1) == url.as_ref()).unwrap_or(0);
                self.show(Overlay::Servers { list, selected });
            }
            Action::Server(n) => {
                let Some(Overlay::Servers { list, .. }) = &self.overlay else { return };
                match list.get(n).cloned() {
                    Some((name, _)) => {
                        self.overlay = None;
                        self.use_server(name);
                    }
                    None => self.show_form(Form::login("")),
                }
            }
            Action::SignIn => {
                // The server that asked for it, else an empty field
                let url = self.client.as_ref().map(|c| c.url.clone()).or_else(|| {
                    let wanted = self.ctx.server.as_deref();
                    Config::load().ok().and_then(|c| c.server(wanted).ok()).map(|s| s.url)
                });
                self.show_form(Form::login(url.as_deref().unwrap_or("")));
            }
            Action::SignOut => {
                let Some(client) = self.client.clone().filter(|c| c.stores()) else { return };
                self.spawn(
                    move || {
                        let told = client.sign_out();
                        config::remove_credential(&client.url).and(told)
                    },
                    |app, result| {
                        if let Err(e) = result {
                            app.toast(e.message, false);
                        }
                        app.connect();
                    },
                );
            }
            Action::User(n) => self.toggle_user(n),
            Action::Palette => self.show(Overlay::Palette { query: String::new(), selected: 0 }),
            Action::Run(i) => {
                if let Some(Overlay::Palette { query, .. }) = &self.overlay {
                    let query = query.clone();
                    self.overlay = None;
                    if let Some(command) = self.commands(&query).get(i) {
                        self.act(command.2);
                    }
                }
            }
            Action::Search => {
                self.act(Action::Go(Page::Certs));
                self.searching = true;
            }
            Action::Field(n) => {
                if let Some(f) = self.form() {
                    f.focus = n;
                    f.beside = false;
                    f.current().into_iter().for_each(forms::Field::refresh);
                }
            }
            Action::Choose(field, n) => {
                if let Some(Overlay::Form(f)) = &mut self.overlay {
                    f.focus = field;
                    f.beside = false;
                    match &mut f.fields[field].input {
                        Input::Choice { chosen, .. } => *chosen = n,
                        Input::Number { .. } => {
                            f.fields[field].set(&n.to_string());
                            f.fields[field].refresh();
                        }
                        _ => {}
                    }
                    f.error = None;
                    f.changed(&self.data.cas);
                }
            }
            Action::AddName => {
                if let Some(f) = self.form() {
                    f.error = None;
                    f.add_name("");
                }
            }
            Action::RemoveName(n) => {
                if let Some(f) = self.form() {
                    f.error = None;
                    f.remove_name(n);
                }
            }
            Action::Browse(n) => {
                if let Some(f) = self.form() {
                    if let Some(Input::Path { directory }) = f.fields.get(n).map(|f| f.input.clone()) {
                        f.focus = n;
                        f.browser = Some(Browser::open(n, directory, &f.fields[n].text));
                    }
                }
            }
            Action::Entry(n) => {
                if let Some(f) = self.form() {
                    let Some(b) = &mut f.browser else { return };
                    if let Some(path) = b.enter(n) {
                        let field = b.field;
                        f.fields[field].set(&path.display().to_string());
                        f.browser = None;
                    }
                }
            }
            Action::TakeDirectory => {
                if let Some(f) = self.form() {
                    if let Some(b) = f.browser.take() {
                        f.fields[b.field].set(&b.at.display().to_string());
                    }
                }
            }
            Action::OpenLink => {
                if let Some(w) = self.busy().and_then(|b| b.waiting.as_ref()) {
                    login::open_browser(&w.url);
                }
            }
            Action::CopyLink => {
                if let Some(url) = self.busy().and_then(|b| b.waiting.as_ref()).map(|w| w.url.clone()) {
                    copy(&url);
                    self.toast(tr!("Link copied, if your terminal allows it", "已复制链接（需要终端支持）"), true);
                }
            }
            Action::Submit => self.submit(),
            Action::Theme => {
                let mode = if self.theme.mode == Mode::Dark { Mode::Light } else { Mode::Dark };
                self.theme = Theme::new(mode, self.theme.depth);
            }
            Action::Lang => {
                self.lang = if self.lang == Lang::En { Lang::Zh } else { Lang::En };
                self.ctx.lang = self.lang;
                lang::set(self.lang);
            }
            Action::Help => self.show(Overlay::Help),
            Action::Close => {
                if let Some(busy) = self.busy() {
                    busy.cancel.store(true, Ordering::Relaxed);
                }
                self.overlay = None;
            }
            Action::Nothing => {}
            Action::Quit => self.quit = true,
        }
    }

    /// The dialog, as long as it can be edited
    fn form(&mut self) -> Option<&mut Form> {
        match &mut self.overlay {
            Some(Overlay::Form(f)) if f.busy.is_none() && f.done.is_none() => Some(f),
            _ => None,
        }
    }

    fn select(&mut self, cert: usize) {
        if self.cert != cert {
            self.cert = cert;
            self.selected_since = Instant::now();
        }
    }

    fn use_server(&mut self, name: String) {
        // Also for the commands, like `cvcli server use`
        if let Ok(mut config) = Config::load() {
            config.current = Some(name.clone());
            let _ = config.save();
        }
        self.ctx.server = Some(name);
        self.connect();
    }

    fn perform(&mut self, verb: Verb) {
        if !self.verbs().contains(&verb) {
            return;
        }
        if !self.on_ca() {
            let cert = &self.data.certs[self.cert];
            return self.show_form(match verb {
                Verb::Renew => Form::renew(cert),
                Verb::Export => Form::export(cert),
                Verb::Comment => Form::comment(cert),
                Verb::Revoke => Form::revoke(cert),
                _ => Form::delete(cert),
            });
        }
        let ca = &self.data.cas[self.ca];
        let below = self.data.cas.iter().filter(|c| c.parent == Some(self.ca)).count()
            + self.data.certs.iter().filter(|c| c.ca == Some(self.ca)).count();
        self.show_form(match verb {
            Verb::Renew => Form::ca_renew(ca),
            Verb::Export => Form::ca_export(ca),
            Verb::Comment => Form::ca_comment(ca),
            Verb::Revoke => Form::ca_end(ca, below, true),
            Verb::Delete => Form::ca_end(ca, below, false),
            Verb::Toggle if ca.available => Form::ca_disable(ca),
            Verb::Toggle => {
                let (Some(client), uuid) = (self.client.clone(), ca.uuid.clone()) else { return };
                return self.spawn(
                    move || forms::set_available(&client, &uuid, true),
                    |app, result| match result {
                        Ok(()) => {
                            app.toast(tr!("CA enabled", "CA 已启用"), true);
                            app.reload();
                        }
                        Err(e) => app.toast(e.message, false),
                    },
                );
            }
            Verb::Users => {
                let (uuid, name) = (ca.uuid.clone(), ca.name.clone());
                self.show(Overlay::Users(Users {
                    ca: uuid.clone(),
                    name,
                    list: None,
                    selected: 0,
                    busy: false,
                    error: None,
                }));
                return self.load_users(uuid);
            }
        });
    }

    fn load_users(&mut self, ca: String) {
        let Some(client) = self.client.clone() else { return };
        let wanted = ca.clone();
        self.spawn(
            move || -> Result<Vec<(Profile, bool)>> {
                let mut all: Vec<(Profile, bool)> =
                    client.ca_users(&wanted, true)?.into_iter().map(|u| (u, true)).collect();
                all.extend(client.ca_users(&wanted, false)?.into_iter().map(|u| (u, false)));
                Ok(all)
            },
            move |app, result| {
                if let Some(Overlay::Users(u)) = &mut app.overlay {
                    if u.ca == ca {
                        match result {
                            Ok(list) => u.list = Some(list),
                            Err(e) => u.error = Some(e),
                        }
                    }
                }
            },
        );
    }

    fn toggle_user(&mut self, n: usize) {
        let Some(client) = self.client.clone() else { return };
        let Some(Overlay::Users(u)) = &mut self.overlay else { return };
        u.selected = n;
        let Some((user, bound)) = u.list.as_ref().and_then(|l| l.get(n)) else { return };
        if u.busy {
            return;
        }
        let (ca, name, bind) = (u.ca.clone(), user.username.clone(), !bound);
        u.busy = true;
        u.error = None;
        let target = (ca.clone(), name.clone());
        self.spawn(
            move || client.bind(&ca, &[name], bind),
            move |app, result| {
                let Some(Overlay::Users(u)) = &mut app.overlay else { return };
                if u.ca != target.0 {
                    return;
                }
                u.busy = false;
                match result {
                    Ok(()) => {
                        let user = u.list.iter_mut().flatten().find(|x| x.0.username == target.1);
                        user.into_iter().for_each(|x| x.1 = bind);
                    }
                    Err(e) => u.error = Some(e),
                }
            },
        );
    }

    fn submit(&mut self) {
        let Some(Overlay::Form(f)) = &mut self.overlay else { return };
        if let Some(uuid) = f.done.clone() {
            self.search.clear();
            self.act(Action::Go(Page::Certs));
            if let Some(i) = self.find_cert(Some(&uuid)) {
                self.select(i);
            }
            return;
        }
        if f.busy.is_some() {
            return;
        }
        f.beside = false;
        let job = match f.plan(&self.ctx, self.client.clone(), &self.data.cas) {
            Ok(job) => job,
            Err(e) => {
                f.error = Some(e);
                return;
            }
        };
        let cancel = Arc::new(AtomicBool::new(false));
        f.error = None;
        f.busy = Some(Busy { since: Instant::now(), waiting: None, cancel: cancel.clone() });
        let (serial, sender) = (f.serial, self.sender.clone());
        let show = move |waiting| {
            let _ = sender.send(Box::new(move |app: &mut App| {
                if let Some(busy) = app.form_of(serial).and_then(|f| f.busy.as_mut()) {
                    busy.waiting = Some(waiting);
                    app.dialog_ring = Some(Action::OpenLink);
                }
            }));
        };
        let progress = Progress { show: Box::new(show), cancel };
        self.spawn(move || job(&progress), move |app, result| app.finish(serial, result));
    }

    fn form_of(&mut self, serial: u64) -> Option<&mut Form> {
        match &mut self.overlay {
            Some(Overlay::Form(f)) if f.serial == serial => Some(f),
            _ => None,
        }
    }

    /// The dialog may have been closed in the meantime; then a message tells the result
    fn finish(&mut self, serial: u64, result: Result<Outcome>) {
        let open = self.form_of(serial).is_some();
        match result {
            Ok(Outcome::Changed(text)) => {
                if open {
                    self.overlay = None;
                }
                self.toast(text, true);
                self.reload();
            }
            Ok(Outcome::Issued(uuid)) => {
                match self.form_of(serial) {
                    Some(f) => f.done = Some(uuid),
                    None => self.toast(tr!("Certificate issued", "证书已签发"), true),
                }
                self.reload();
            }
            Ok(Outcome::Show { title, sections, note }) if open => {
                self.show(Overlay::Show { title, sections, note, scroll: 0 });
            }
            Ok(Outcome::Show { title, .. }) => self.toast(title, true),
            Ok(Outcome::SignedIn(name)) => {
                if open {
                    self.overlay = None;
                }
                self.ctx.server = Some(name);
                self.connect();
            }
            Err(e) => match self.form_of(serial) {
                Some(f) => {
                    f.busy = None;
                    f.error = Some(e);
                }
                // Closing the dialog was the cancellation
                None if e.kind == Kind::NotApproved => {}
                None => self.toast(e.message, false),
            },
        }
    }

    // ---- input ----

    pub fn handle(&mut self, event: Event) {
        match event {
            Event::Key(k) if k.kind != KeyEventKind::Release => self.key(k),
            Event::Paste(text) => self.paste(&text),
            Event::Mouse(m) => {
                self.mouse = Some((m.column, m.row));
                match m.kind {
                    MouseEventKind::Down(MouseButton::Left) if self.splash => self.end_splash(),
                    MouseEventKind::Down(MouseButton::Left) => {
                        self.ring = None;
                        if let Some(a) = self.hit(m.column, m.row) {
                            self.act(a);
                        }
                    }
                    MouseEventKind::ScrollDown => self.scroll(1),
                    MouseEventKind::ScrollUp => self.scroll(-1),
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

    /// The wheel does not move between the fields of a dialog
    fn scroll(&mut self, by: i32) {
        if !matches!(&self.overlay, Some(Overlay::Form(f)) if f.browser.is_none()) {
            self.step(by);
        }
    }

    pub fn hit(&self, x: u16, y: u16) -> Option<Action> {
        self.hits.iter().rev().find(|(r, _)| r.contains((x, y).into())).map(|h| h.1)
    }

    fn paste(&mut self, text: &str) {
        if let Some(f) = self.form().filter(|f| f.browser.is_none()) {
            if forms::is_content(text) {
                // Into the first empty field for a file when another one has the focus
                let here = f.fields.get(f.focus).is_some_and(|x| x.takes_content());
                let free = |x: &forms::Field| x.takes_content() && x.text.is_empty() && x.pasted.is_none();
                let target = if here { Some(f.focus) } else { f.fields.iter().position(free) };
                if let Some(n) = target {
                    f.focus = n;
                    f.error = None;
                    f.fields[n].set("");
                    // Terminals send carriage returns for line breaks
                    f.fields[n].pasted = Some(text.replace("\r\n", "\n").replace('\r', "\n"));
                    return;
                }
            }
            if f.paste_names(text) {
                f.error = None;
                return;
            }
        }
        text.trim_end_matches(['\r', '\n']).chars().filter(|c| !c.is_control()).for_each(|c| self.typed(c));
    }

    fn typed(&mut self, c: char) {
        let more = self.pasting;
        match &mut self.overlay {
            Some(Overlay::Palette { query, selected }) => {
                query.push(c);
                *selected = 0;
            }
            Some(Overlay::Form(f)) if f.busy.is_none() && f.done.is_none() => {
                f.error = None;
                if let Some(field) = f.current() {
                    field.insert(c, more);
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
            self.select(v.first().copied().unwrap_or(0));
        }
    }

    fn key(&mut self, k: KeyEvent) {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        // Faster than anybody types: the terminal sends pasted text as keys
        self.pasting = self.last_key.elapsed() < Duration::from_millis(60);
        self.last_key = Instant::now();
        if ctrl && k.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        if self.splash {
            self.end_splash();
            return;
        }
        if ctrl {
            match k.code {
                KeyCode::Char('p' | 'k') if self.busy().is_none() => self.act(Action::Palette),
                KeyCode::Char('r') if self.overlay.is_none() => self.act(Action::Refresh),
                KeyCode::Char('o') => {
                    if let Some(n) = self.form().map(|f| f.focus) {
                        self.act(Action::Browse(n));
                    }
                }
                KeyCode::Char('d') => {
                    if let Some(n) = self.form().map(|f| f.focus) {
                        self.act(Action::RemoveName(n));
                    }
                }
                // A line break, when the terminal does not turn it into Enter
                KeyCode::Char('j') => {
                    let more = self.pasting;
                    if let Some(field) = self.form().and_then(Form::current) {
                        field.line_break(more);
                    }
                }
                KeyCode::Char('u') => {
                    if let Some(field) = self.form().and_then(Form::current) {
                        field.set("");
                    }
                }
                _ => {}
            }
            return;
        }
        if self.overlay.is_some() {
            return self.overlay_key(k.code);
        }
        if self.searching && matches!(k.code, KeyCode::Tab | KeyCode::BackTab) {
            self.searching = false;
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
        // Without data there is no list, only buttons
        let list = self.loaded.is_some() || self.page == Page::Tools;
        if self.button_key(k.code, list) {
            return;
        }
        let manages = self.page == Page::Cas && self.data.user.as_ref().is_some_and(|u| u.role > 1);
        match k.code {
            KeyCode::Char('q') => self.act(Action::Quit),
            KeyCode::Char('n') => self.act(Action::Issue),
            KeyCode::Char('a') if manages => self.act(Action::CreateCa),
            KeyCode::Char('i') if manages => self.act(Action::ImportCa),
            KeyCode::Char('/') => self.act(Action::Search),
            KeyCode::Char('w') => self.act(Action::Servers),
            KeyCode::Char('t') => self.act(Action::Theme),
            KeyCode::Char('l') => self.act(Action::Lang),
            KeyCode::Char('?') => self.act(Action::Help),
            KeyCode::F(5) => self.act(Action::Refresh),
            KeyCode::Char(c @ '1'..='5') => self.act(Action::Go(Page::ALL[c as usize - '1' as usize])),
            // The tools lie side by side when there is room
            KeyCode::Down if self.page == Page::Tools => self.step(self.tool_columns()),
            KeyCode::Up if self.page == Page::Tools => self.step(-self.tool_columns()),
            KeyCode::Char('x') if self.page == Page::Dashboard && !self.data.cross.is_empty() => {
                self.act(Action::Cross)
            }
            KeyCode::Right if self.page == Page::Dashboard => self.star_along(true),
            KeyCode::Left if self.page == Page::Dashboard => self.star_along(false),
            KeyCode::Down | KeyCode::Right | KeyCode::Char('j') => self.step(1),
            KeyCode::Up | KeyCode::Left | KeyCode::Char('k') => self.step(-1),
            KeyCode::PageDown => self.step(10),
            KeyCode::PageUp => self.step(-10),
            KeyCode::Esc => {
                self.focus = None;
                self.search.clear();
            }
            KeyCode::Enter => match self.page {
                _ if self.problem.is_some() => self.act(Action::Refresh),
                Page::Certs if !self.visible_certs().is_empty() => self.act(Action::OpenCert(self.cert)),
                Page::Cas if !self.data.cas.is_empty() => self.act(Action::OpenCa(self.ca)),
                Page::Tools => self.act(Action::Tool(self.tool)),
                Page::Dashboard => match self.focus {
                    Some(b) => self.act(Action::Focus(b)),
                    None => self.step(1),
                },
                _ => {}
            },
            KeyCode::Char(c) => self.shortcut(c),
            _ => {}
        }
    }

    fn tool_columns(&self) -> i32 {
        let row = |n| self.hits.iter().find(|h| h.1 == Action::Tool(n)).map(|h| h.0.y);
        if row(0) == row(1) { 2 } else { 1 }
    }

    fn shortcut(&mut self, c: char) {
        if let Some(verb) = self.verbs().into_iter().find(|v| v.key() == c) {
            self.perform(verb);
        }
    }

    fn overlay_key(&mut self, code: KeyCode) {
        if self.form().is_some_and(|f| f.browser.is_some()) {
            return self.browser_key(code);
        }
        let only_buttons = matches!(self.overlay, Some(Overlay::Cert | Overlay::Ca)) || self.form_waits();
        if only_buttons && self.button_key(code, false) {
            return;
        }
        if let Some(f) = self.form() {
            if f.beside {
                match code {
                    KeyCode::Enter | KeyCode::Char(' ') => {
                        let action = f.side();
                        return action.into_iter().for_each(|a| self.act(a));
                    }
                    KeyCode::Left => {
                        f.beside = false;
                        return;
                    }
                    KeyCode::Char(_) | KeyCode::Backspace => f.beside = false,
                    _ => {}
                }
            }
            match code {
                KeyCode::Tab => return f.tab(1),
                KeyCode::BackTab => return f.tab(-1),
                _ => {}
            }
        }
        let more = self.pasting;
        if let Some(field) = self.form().and_then(Form::current) {
            if code == KeyCode::Enter && field.line_break(more) {
                return;
            }
            if matches!(field.input, Input::Button) && matches!(code, KeyCode::Enter | KeyCode::Char(' ')) {
                return self.act(Action::AddName);
            }
            // Deleting in an empty name removes its line
            if field.id == forms::Id::NameValue && field.text.is_empty() && code == KeyCode::Backspace {
                let n = self.form().map_or(0, |f| f.focus);
                return self.act(Action::RemoveName(n));
            }
        }
        match code {
            KeyCode::Esc => return self.act(Action::Close),
            KeyCode::Down | KeyCode::Tab => return self.step(1),
            KeyCode::Up | KeyCode::BackTab => return self.step(-1),
            KeyCode::PageDown => return self.step(10),
            KeyCode::PageUp => return self.step(-10),
            _ => {}
        }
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
            Some(Overlay::Form(f)) if f.busy.is_some() && f.done.is_none() => match code {
                KeyCode::Char('o') => self.act(Action::OpenLink),
                KeyCode::Char('y') => self.act(Action::CopyLink),
                _ => {}
            },
            Some(Overlay::Form(f)) => match code {
                KeyCode::Enter if f.focus >= f.fields.len() || f.done.is_some() => self.act(Action::Submit),
                KeyCode::Enter => f.step(1),
                KeyCode::Char(c) => self.typed(c),
                _ => {
                    let Some(field) = f.current() else { return };
                    match code {
                        KeyCode::Left => field.turn(-1),
                        KeyCode::Right => field.turn(1),
                        KeyCode::Home => field.cursor = 0,
                        KeyCode::End => field.cursor = field.text.chars().count(),
                        KeyCode::Backspace => field.erase(true),
                        KeyCode::Delete => field.erase(false),
                        _ => return,
                    }
                    f.error = None;
                    f.changed(&self.data.cas);
                }
            },
            Some(Overlay::Users(u)) => match code {
                KeyCode::Enter | KeyCode::Char(' ') => {
                    let i = u.selected;
                    self.act(Action::User(i));
                }
                KeyCode::Char('q') => self.act(Action::Close),
                _ => {}
            },
            Some(Overlay::Servers { selected, .. }) => match code {
                KeyCode::Enter => {
                    let i = *selected;
                    self.act(Action::Server(i));
                }
                KeyCode::Char('q') => self.act(Action::Close),
                _ => {}
            },
            Some(Overlay::Cert | Overlay::Ca | Overlay::Help | Overlay::Show { .. }) => match code {
                KeyCode::Enter | KeyCode::Char('q') => self.act(Action::Close),
                KeyCode::Char(c) if matches!(self.overlay, Some(Overlay::Cert | Overlay::Ca)) => self.shortcut(c),
                _ => {}
            },
            None => {}
        }
    }

    fn form_waits(&self) -> bool {
        matches!(&self.overlay, Some(Overlay::Form(f)) if f.done.is_none())
            && self.busy().is_some_and(|b| b.waiting.is_some())
    }

    fn browser_key(&mut self, code: KeyCode) {
        if !self.stops.is_empty() && self.button_key(code, true) {
            return;
        }
        let Some(f) = self.form() else { return };
        let Some(b) = &mut f.browser else { return };
        match code {
            KeyCode::Esc => f.browser = None,
            KeyCode::Down | KeyCode::Tab => self.step(1),
            KeyCode::Up | KeyCode::BackTab => self.step(-1),
            KeyCode::PageDown => self.step(10),
            KeyCode::PageUp => self.step(-10),
            KeyCode::Left | KeyCode::Backspace => b.up(),
            KeyCode::Enter | KeyCode::Right => {
                let i = b.selected;
                self.act(Action::Entry(i));
            }
            KeyCode::Char(' ') if b.directory => self.act(Action::TakeDirectory),
            // The next entry with this letter
            KeyCode::Char(c) => {
                let len = b.entries.len();
                let starts = |i: &usize| b.entries[*i].0.to_lowercase().starts_with(c.to_ascii_lowercase());
                if let Some(i) = (1..=len).map(|d| (b.selected + d) % len.max(1)).find(starts) {
                    b.selected = i;
                }
            }
            _ => {}
        }
    }

    // ---- the constellation ----

    /// Roots, the CAs below them, and certificates, as the headings say
    fn column(&self, body: Body) -> u8 {
        match body {
            Body::Ca(i) if self.data.cas.get(i).is_some_and(|c| c.root) => 0,
            Body::Ca(_) => 1,
            Body::Foreign(i) => u8::from(!self.data.foreign.get(i).is_some_and(|c| c.signs)),
            Body::Cert(_) => 2,
        }
    }

    fn issuer(&self, body: Body) -> Option<Body> {
        let parent = match body {
            Body::Ca(i) => self.data.cas.get(i)?.parent,
            Body::Cert(i) => self.data.certs.get(i)?.ca,
            Body::Foreign(_) => None,
        };
        parent.map(Body::Ca)
    }

    /// The selected star and the CAs above it, each standing for the link to its issuer; the root has none
    fn lit_path(&self) -> Vec<Body> {
        let mut path = Vec::new();
        let mut next = self.focus;
        while let Some(body) = next.filter(|b| !path.contains(b)) {
            next = self.issuer(body);
            if next.is_some() {
                path.push(body);
            }
        }
        path
    }

    /// Cross-signings light up from the end that is selected
    fn lit_cross(&self) -> Vec<[f32; 2]> {
        let lit = |b: Body| if self.focus == Some(b) { 1.0 } else { 0.0 };
        self.data.cross.iter().map(|c| [lit(c.from), lit(c.to)]).collect()
    }

    /// The light runs from the selected star to its root, link after link, and draws back when the selection moves on
    fn move_light(&mut self, by: f32) {
        let cross = self.lit_cross();
        self.cross_light.resize(cross.len(), [0.0; 2]);
        for (lit, to) in self.cross_light.iter_mut().flatten().zip(cross.into_iter().flatten()) {
            *lit = if to > *lit { (*lit + by).min(to) } else { (*lit - by).max(to) };
        }
        let path = self.lit_path();
        for (body, lit) in &mut self.light {
            if !path.contains(body) {
                *lit -= by;
            }
        }
        self.light.retain(|l| l.1 > 0.0);
        for body in path {
            let i = self.light.iter().position(|l| l.0 == body).unwrap_or_else(|| {
                self.light.push((body, 0.0));
                self.light.len() - 1
            });
            let lit = &mut self.light[i].1;
            *lit = (*lit + by).min(1.0);
            // The next link starts when the light is halfway through this one
            if *lit < 0.5 {
                break;
            }
        }
    }

    fn light_moves(&self) -> bool {
        let path = self.lit_path();
        self.light.len() != path.len()
            || self.light.iter().any(|l| l.1 < 1.0 || !path.contains(&l.0))
            || self.cross_light != self.lit_cross()
    }

    /// Where the stars were drawn, from top to bottom
    fn stars(&self) -> Vec<(Body, Rect)> {
        let star = |h: &(Rect, Action)| match h.1 {
            Action::Focus(body) => Some((body, h.0)),
            _ => None,
        };
        let mut stars: Vec<(Body, Rect)> = self.hits.iter().filter_map(star).collect();
        stars.sort_by_key(|s| (s.1.y, s.1.x));
        stars
    }

    /// Up and down: within a column. The first key only shows where the selection is.
    fn star_beside(&mut self, by: i32) {
        let stars = self.stars();
        let Some(focus) = self.focus else {
            self.focus = stars.iter().min_by_key(|s| self.column(s.0)).map(|s| s.0);
            return;
        };
        let column: Vec<Body> =
            stars.into_iter().map(|s| s.0).filter(|b| self.column(*b) == self.column(focus)).collect();
        let Some(at) = column.iter().position(|b| *b == focus) else { return };
        self.focus = Some(column[(at as i32 + by).clamp(0, column.len() as i32 - 1) as usize]);
        self.came_from = None;
    }

    /// Right: to what this CA signed. Left: to the CA that signed this. Without one, to the nearest star on that side.
    fn star_along(&mut self, right: bool) {
        let Some(focus) = self.focus else { return self.star_beside(1) };
        let stars = self.stars();
        let Some(place) = stars.iter().find(|s| s.0 == focus).map(|s| s.1) else { return };
        let here = self.column(focus);
        let related = |b: Body| if right { self.issuer(b) == Some(focus) } else { self.issuer(focus) == Some(b) };
        let on_side = |b: Body| if right { self.column(b) > here } else { self.column(b) < here };
        let crossed = |b: Body| {
            let pair = if right { (focus, b) } else { (b, focus) };
            self.show_cross && on_side(b) && self.data.cross.iter().any(|c| (c.from, c.to) == pair)
        };
        let distance = |s: &&(Body, Rect)| (self.column(s.0).abs_diff(here), s.1.y.abs_diff(place.y));
        let next = match self.came_from.filter(|b| right && related(*b)) {
            Some(back) => Some(back),
            None => stars
                .iter()
                .filter(|s| related(s.0))
                .min_by_key(|s| s.1.y.abs_diff(place.y))
                .or_else(|| stars.iter().filter(|s| crossed(s.0)).min_by_key(distance))
                .or_else(|| stars.iter().filter(|s| on_side(s.0)).min_by_key(distance))
                .map(|s| s.0),
        };
        if next.is_some() {
            self.came_from = Some(focus).filter(|_| !right);
            self.focus = next;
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
            Some(Overlay::Form(f)) if f.busy.is_none() && f.done.is_none() => match &mut f.browser {
                Some(b) => b.selected = stop(b.selected, b.entries.len()),
                None => f.step(by.signum()),
            },
            Some(Overlay::Users(u)) => u.selected = stop(u.selected, u.list.as_ref().map_or(0, Vec::len)),
            Some(Overlay::Servers { list, selected }) => *selected = wrap(*selected, list.len() + 1),
            Some(Overlay::Show { scroll, .. }) => *scroll = scroll.saturating_add_signed(by as isize),
            Some(_) => {}
            None => match self.page {
                Page::Dashboard => self.star_beside(by),
                Page::Certs => {
                    let v = self.visible_certs();
                    let i = v.iter().position(|&c| c == self.cert).unwrap_or(0);
                    if let Some(&c) = v.get(stop(i, v.len())) {
                        self.select(c);
                    }
                }
                Page::Cas => {
                    let v = self.ca_tree();
                    let i = v.iter().position(|c| c.0 == self.ca).unwrap_or(0);
                    if let Some(c) = v.get(stop(i, v.len())) {
                        self.ca = c.0;
                    }
                }
                Page::Tools => self.tool = wrap(self.tool, 4),
                Page::Activity => self.entry = stop(self.entry, self.data.activity.len()),
            },
        }
    }
}

/// Through the terminal (OSC 52), which also reaches the clipboard of the user over SSH
fn copy(text: &str) {
    use base64::Engine;
    use std::io::Write;
    let mut out = std::io::stdout();
    let _ = write!(out, "\x1b]52;c;{}\x07", base64::engine::general_purpose::STANDARD.encode(text));
    let _ = out.flush();
}

pub fn tools(l: Lang) -> [&'static str; 4] {
    [
        l.t("Inspect", "解析证书"),
        l.t("Check a chain", "检查证书链"),
        l.t("Check a private key", "检查私钥"),
        l.t("Convert", "格式转换"),
    ]
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::forms::Id;
    use crate::theme::Depth;

    /// With fictional data and without a server
    pub fn app(lang: Lang, theme: Theme, still: bool) -> App {
        let mut app = App::new(Context { lang, json: false, server: None, still }, theme);
        app.receive(Ok(data::demo()));
        app
    }

    fn plain() -> App {
        app(Lang::En, Theme::new(Mode::Dark, Depth::TrueColor), true)
    }

    fn press(app: &mut App, code: KeyCode) {
        app.handle(Event::Key(KeyEvent::new(code, KeyModifiers::NONE)));
    }

    #[test]
    fn search_keeps_a_visible_selection() {
        let mut a = plain();
        a.act(Action::Search);
        "mail".chars().for_each(|c| press(&mut a, KeyCode::Char(c)));
        assert_eq!(a.visible_certs(), vec![a.cert]);
        assert_eq!(a.data.certs[a.cert].name, "mail.corp.example");
    }

    #[test]
    fn an_empty_name_is_not_issued() {
        let mut a = plain();
        a.act(Action::Issue);
        a.act(Action::Submit);
        assert!(matches!(&a.overlay, Some(Overlay::Form(f)) if f.error.is_some() && f.busy.is_none() && f.focus == 0));
    }

    #[test]
    fn palette_runs_the_selected_command() {
        let mut a = plain();
        a.act(Action::Palette);
        "to authorities".chars().for_each(|c| press(&mut a, KeyCode::Char(c)));
        press(&mut a, KeyCode::Enter);
        assert_eq!(a.page, Page::Cas);
        assert!(a.overlay.is_none());
    }

    #[test]
    fn letters_in_a_dialog_are_not_shortcuts() {
        let mut a = plain();
        a.act(Action::Go(Page::Certs));
        press(&mut a, KeyCode::Char('c'));
        "qdx".chars().for_each(|c| press(&mut a, KeyCode::Char(c)));
        let Some(Overlay::Form(f)) = &a.overlay else { panic!("no dialog") };
        assert!(f.value(Id::Comment).ends_with("qdx") && !a.quit);
    }

    #[test]
    fn light_runs_to_the_root_and_back() {
        let mut a = plain();
        let (cert, issuer, middle) = (Body::Cert(0), Body::Ca(3), Body::Ca(2));
        a.focus = Some(cert);
        a.move_light(0.4);
        assert_eq!(a.light, [(cert, 0.4)]);
        a.move_light(0.4);
        assert_eq!(a.light, [(cert, 0.8), (issuer, 0.4)]);
        (0..5).for_each(|_| a.move_light(0.4));
        assert_eq!(a.light, [(cert, 1.0), (issuer, 1.0), (middle, 1.0)]);
        assert!(!a.light_moves());
        // What both have in common stays lit
        a.focus = Some(Body::Cert(1));
        a.move_light(0.4);
        assert!(a.light_moves());
        assert_eq!(a.light, [(cert, 0.6), (issuer, 1.0), (middle, 1.0), (Body::Cert(1), 0.4)]);
        a.focus = None;
        (0..3).for_each(|_| a.move_light(0.4));
        assert!(a.light.is_empty() && !a.light_moves());
    }

    #[test]
    fn cross_signings_light_up_from_the_selected_end() {
        let mut a = plain();
        let (from, to) = (a.data.cross[0].from, a.data.cross[0].to);
        a.focus = Some(to);
        a.move_light(0.4);
        assert_eq!(a.cross_light[0], [0.0, 0.4]);
        assert!(a.light_moves());
        (0..5).for_each(|_| a.move_light(0.4));
        assert_eq!(a.cross_light[0], [0.0, 1.0]);
        assert!(!a.light_moves());
        a.focus = Some(from);
        a.move_light(f32::INFINITY);
        assert_eq!(a.cross_light[0], [1.0, 0.0]);
    }

    #[test]
    fn deleting_a_ca_needs_its_name() {
        let mut a = plain();
        a.act(Action::Go(Page::Cas));
        press(&mut a, KeyCode::Char('d'));
        "Wrong".chars().for_each(|c| press(&mut a, KeyCode::Char(c)));
        a.act(Action::Submit);
        assert!(matches!(&a.overlay, Some(Overlay::Form(f)) if f.busy.is_none() && f.error.is_some()));
    }

    #[test]
    fn pasted_certificates_replace_the_path() {
        let mut a = plain();
        a.act(Action::Tool(0));
        a.handle(Event::Paste("-----BEGIN CERTIFICATE-----\rAA==\r-----END CERTIFICATE-----\r".into()));
        let Some(Overlay::Form(f)) = &a.overlay else { panic!("no dialog") };
        assert!(f.get(Id::File).unwrap().pasted.as_ref().unwrap().contains("-----\nAA==\n"));
    }

    /// Terminals without bracketed paste send every character and line break as a key
    #[test]
    fn content_that_arrives_as_keys_is_no_path() {
        let mut a = plain();
        a.act(Action::Tool(0));
        let pem = "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n";
        for c in pem.repeat(2).chars() {
            press(&mut a, if c == '\n' { KeyCode::Enter } else { KeyCode::Char(c) });
        }
        let Some(Overlay::Form(f)) = &a.overlay else { panic!("no dialog") };
        let field = f.get(Id::File).unwrap();
        assert!(f.focus == 0 && field.text.is_empty() && !field.incomplete());
        assert_eq!(field.pasted.as_deref(), Some(pem.repeat(2).as_str()));
    }

    #[test]
    fn a_bare_key_is_never_shown() {
        // An Ed25519 key without the lines around it
        let body = "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
        for keys in [false, true] {
            let mut a = plain();
            a.act(Action::Tool(0));
            if keys {
                body.chars().for_each(|c| press(&mut a, KeyCode::Char(c)));
            } else {
                a.handle(Event::Paste(body.into()));
            }
            let Some(Overlay::Form(f)) = &a.overlay else { panic!("no dialog") };
            let field = f.get(Id::File).unwrap();
            assert!(field.text.is_empty() && !field.incomplete());
            assert_eq!(field.pasted.as_deref(), Some(body));
        }
    }

    #[test]
    fn disabled_cas_cannot_issue() {
        let a = plain();
        let v = forms::issuers(&a.data.cas);
        assert!(!v.is_empty() && v.iter().all(|c| c.available && c.bound));
    }

    #[test]
    fn arrows_work_right_after_the_first_loading() {
        let mut a = plain();
        a.loaded = None;
        a.receive(Err(Error::failed("no answer")));
        assert_eq!(a.focused(), Some(Action::Refresh));
        a.receive(Ok(data::demo()));
        assert_eq!(a.focused(), None);
    }

    #[test]
    fn nothing_is_selected_without_data() {
        let mut a = plain();
        a.receive(Ok(Data::default()));
        for page in Page::ALL {
            a.act(Action::Go(page));
            for code in [KeyCode::Down, KeyCode::Enter, KeyCode::Char('e'), KeyCode::Char('d'), KeyCode::Esc] {
                press(&mut a, code);
            }
        }
    }
}
