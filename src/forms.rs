//! The dialogs with fields: what they ask for and what happens when they are sent.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ::time::OffsetDateTime;

use crate::api::Client;
use crate::app::Action;
use crate::bundle::{self, Bundle};
use crate::cli::{self, Context, Issue, Target};
use crate::config::{Config, Credential, normalize};
use crate::data::{Ca, Cert};
use crate::error::{Error, Kind, Result};
use crate::formats::Format;
use crate::style::Tone;
use crate::tool::{self, Section};
use crate::{ca, config, files, login};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Id {
    Address,
    Method,
    Token,
    Name,
    /// Type and value of an alternative name; the two follow each other and share a line
    NameType,
    NameValue,
    AddName,
    Ca,
    Key,
    Days,
    Comment,
    Directory,
    Format,
    WithKey,
    Confirm,
    AccountPassword,
    Password,
    Again,
    Legacy,
    Reason,
    AlsoRevoke,
    TypedName,
    AllowSub,
    Country,
    Province,
    City,
    Organization,
    Unit,
    File,
    File2,
    File3,
    FilePassword,
    Chain,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Task {
    Login,
    Issue,
    Renew(String),
    Export(String),
    Comment(String),
    Revoke(String),
    Delete(String),
    CaCreate,
    CaImport,
    CaRenew(String),
    CaExport(String),
    CaComment(String),
    CaDisable(String),
    /// UUID and the name to type
    CaRevoke(String, String),
    CaDelete(String, String),
    Inspect,
    Chain,
    Match,
    Convert,
}

#[derive(Clone, Debug)]
pub enum Input {
    Text {
        secret: bool,
    },
    Path {
        directory: bool,
    },
    Choice {
        options: Vec<String>,
        chosen: usize,
    },
    /// Days, typed or taken from the suggestions
    Number {
        presets: Vec<u32>,
        max: u32,
    },
    Button,
}

#[derive(Clone, Debug)]
pub struct Field {
    pub id: Id,
    pub label: String,
    pub hint: String,
    pub input: Input,
    pub text: String,
    /// In characters
    pub cursor: usize,
    /// Content of a file that was pasted instead of its path
    pub pasted: Option<String>,
    pub required: bool,
    /// The next digit replaces the number
    fresh: bool,
    /// Shown only while these fields have one of these choices
    when: Vec<(Id, Vec<usize>)>,
}

/// Something to be done in the browser
#[derive(Clone, Debug)]
pub struct Waiting {
    pub text: String,
    pub url: String,
    pub code: Option<String>,
    pub note: String,
    pub until: Option<OffsetDateTime>,
}

#[derive(Clone, Debug)]
pub struct Busy {
    pub since: Instant,
    pub waiting: Option<Waiting>,
    pub cancel: Arc<AtomicBool>,
}

/// Chooses a file or directory for a field
#[derive(Clone, Debug)]
pub struct Browser {
    pub field: usize,
    pub directory: bool,
    pub at: PathBuf,
    /// Name and whether it is a directory
    pub entries: Vec<(String, bool)>,
    pub selected: usize,
}

#[derive(Clone, Debug)]
pub struct Form {
    /// Tells whether an answer belongs to the dialog that is open
    pub serial: u64,
    pub task: Task,
    pub title: String,
    pub note: String,
    pub submit: String,
    pub danger: bool,
    pub fields: Vec<Field>,
    /// Index of a field; after the last one comes the button
    pub focus: usize,
    /// The button beside the field has the focus
    pub beside: bool,
    pub error: Option<Error>,
    pub busy: Option<Busy>,
    pub browser: Option<Browser>,
    /// UUID of the certificate that was issued
    pub done: Option<String>,
}

/// How a task ended well
pub enum Outcome {
    /// Something on the server is different now
    Changed(String),
    Issued(String),
    Show {
        title: String,
        sections: Vec<Section>,
        note: String,
    },
    SignedIn(String),
}

pub type Job = Box<dyn FnOnce(&Progress) -> Result<Outcome> + Send>;

/// What a running task tells the dialog
pub struct Progress {
    pub show: Box<dyn Fn(Waiting) + Send>,
    pub cancel: Arc<AtomicBool>,
}

impl Progress {
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

const FORMATS: [(Format, &str); 9] = [
    (Format::Pem, "PEM"),
    (Format::Nginx, "Nginx"),
    (Format::Apache, "Apache"),
    (Format::Haproxy, "HAProxy"),
    (Format::Tomcat, "Tomcat"),
    (Format::Der, "DER"),
    (Format::Pfx, "PFX"),
    (Format::P7b, "P7B"),
    (Format::Apple, "Apple"),
];
/// Suggestions and limits of the web UI, in days
const VALIDITY: [u32; 3] = [30, 90, 365];
const MOST: u32 = 365;
const CA_VALIDITY: [u32; 3] = [365, 1825, 3650];
const CA_MOST: u32 = 7300;
const REASONS: [u8; 5] = [0, 1, 3, 4, 5];
const CA_REASONS: [u8; 6] = [0, 1, 2, 3, 4, 5];
const ROOT_KEYS: [(&str, ca::Algorithm, u32); 5] = [
    ("EC P-384", ca::Algorithm::Ec, 384),
    ("EC P-521", ca::Algorithm::Ec, 521),
    ("Ed25519", ca::Algorithm::Ed25519, 256),
    ("RSA 3072", ca::Algorithm::Rsa, 3072),
    ("RSA 4096", ca::Algorithm::Rsa, 4096),
];

fn field(id: Id, label: String, hint: impl Into<String>, input: Input) -> Field {
    Field {
        id,
        label,
        hint: hint.into(),
        input,
        text: String::new(),
        cursor: 0,
        pasted: None,
        required: false,
        fresh: true,
        when: Vec::new(),
    }
}

fn text(id: Id, label: String, hint: impl Into<String>) -> Field {
    field(id, label, hint, Input::Text { secret: false })
}

fn secret(id: Id, label: String, hint: impl Into<String>) -> Field {
    field(id, label, hint, Input::Text { secret: true })
}

fn file(id: Id, label: String) -> Field {
    field(id, label, tr!("Path, or paste the content", "填写路径，或直接粘贴内容"), Input::Path { directory: false })
}

fn directory(label: String, hint: String) -> Field {
    field(Id::Directory, label, hint, Input::Path { directory: true })
}

fn choice(id: Id, label: String, options: Vec<String>) -> Field {
    field(id, label, "", Input::Choice { options, chosen: 0 })
}

fn validity(presets: &[u32], max: u32, days: i64) -> Field {
    let input = Input::Number { presets: presets.to_vec(), max };
    let days = days.clamp(1, i64::from(max));
    field(Id::Days, tr!("Validity", "有效期"), "", input).with(&days.to_string()).required()
}

/// Kinds of alternative names, with an example. EDI party names are left out: the server writes them in a way that makes
/// all names of the certificate unreadable.
const DNS: usize = 0;
const IP: usize = 1;
const URI: usize = 2;
const EMAIL: usize = 3;
const DIRECTORY: usize = 4;
const NAME_EXAMPLES: [&str; 5] =
    ["www.example.com", "10.0.0.1", "https://example.com", "admin@example.com", "CN=Example,O=Example Org,C=CN"];

pub fn name_types() -> Vec<String> {
    vec![
        tr!("DNS name", "DNS 域名"),
        tr!("IP address", "IP 地址"),
        "URI".into(),
        tr!("Email", "邮箱"),
        tr!("Directory name", "目录名"),
    ]
}

/// The kind a name looks like
fn name_type(value: &str) -> usize {
    match value {
        v if v.parse::<std::net::IpAddr>().is_ok() => IP,
        v if v.contains("://") => URI,
        v if v.contains('@') => EMAIL,
        _ => DNS,
    }
}

fn name_fits(kind: usize, value: &str) -> bool {
    let pair = |p: &str| p.split_once('=').is_some_and(|(k, v)| !k.trim().is_empty() && !v.trim().is_empty());
    match kind {
        DNS => {
            let name = value.strip_prefix("*.").unwrap_or(value);
            let part = |p: &str| {
                let inside = p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
                !p.is_empty() && p.len() <= 63 && inside && !p.starts_with('-') && !p.ends_with('-')
            };
            name_type(value) == DNS && name.split('.').all(part)
        }
        IP => name_type(value) == IP,
        URI => {
            let rest = value.strip_prefix("https://").or_else(|| value.strip_prefix("http://"));
            rest.is_some_and(|r| !r.is_empty() && !r.contains(char::is_whitespace))
        }
        EMAIL => {
            let sides = value.split_once('@').is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && !b.contains('@'));
            sides && name_type(value) == EMAIL && !value.contains(char::is_whitespace)
        }
        _ => value.split(',').all(pair),
    }
}

/// The Base64 of a certificate or key without the lines around it. It must never be taken for a path, because then it
/// would be shown.
fn is_bare(text: &str) -> bool {
    let body = |c: char| c.is_ascii_alphanumeric() || "+/=".contains(c) || c.is_whitespace();
    text.len() >= 60 && ["MI", "MC", "MF", "MG", "MH"].iter().any(|m| text.starts_with(m)) && text.chars().all(body)
}

pub fn is_content(text: &str) -> bool {
    let text = text.trim_start();
    text.contains("-----BEGIN ") || is_bare(text)
}

/// Whether pasted content has its end
fn is_complete(text: &str) -> bool {
    if !text.contains("-----BEGIN ") {
        return bundle::from_base64(text).is_some();
    }
    let ends = text.rsplit("-----END ").next().is_some_and(|rest| rest.contains("-----"));
    text.matches("-----BEGIN ").count() == text.matches("-----END ").count() && ends
}

fn yes_no() -> Vec<String> {
    vec![tr!("No", "否"), tr!("Yes", "是")]
}

fn reasons(codes: &[u8]) -> Vec<String> {
    codes
        .iter()
        .map(|code| match code {
            1 => tr!("Key compromised", "私钥泄露"),
            2 => tr!("CA compromised", "CA 泄露"),
            3 => tr!("Affiliation changed", "隶属关系变更"),
            4 => tr!("Superseded", "已被取代"),
            5 => tr!("No longer used", "停止使用"),
            _ => tr!("Unspecified", "未指定"),
        })
        .collect()
}

fn format_field() -> Field {
    choice(Id::Format, tr!("Format", "格式"), FORMATS.iter().map(|f| f.1.to_string()).collect())
}

/// Positions of the formats for which this is true
fn formats(which: fn(Format) -> bool) -> Vec<usize> {
    (0..FORMATS.len()).filter(|&i| which(FORMATS[i].0)).collect()
}

fn password_fields() -> [Field; 2] {
    let protects = formats(|f| !matches!(f, Format::Der | Format::P7b));
    [
        secret(
            Id::Password,
            tr!("File password", "文件密码"),
            tr!("Encrypts the key; PFX, Tomcat and Apple need it", "加密私钥，PFX、Tomcat、Apple 必填"),
        )
        .when(Id::Format, &protects),
        secret(Id::Again, tr!("Repeat it", "确认密码"), "").when(Id::Format, &protects),
    ]
}

impl Field {
    fn required(mut self) -> Self {
        self.required = true;
        self
    }

    fn with(mut self, value: &str) -> Self {
        self.set(value);
        self
    }

    fn chosen(mut self, n: usize) -> Self {
        if let Input::Choice { chosen, .. } = &mut self.input {
            *chosen = n;
        }
        self
    }

    fn when(mut self, id: Id, choices: &[usize]) -> Self {
        self.when.push((id, choices.to_vec()));
        self
    }

    pub fn set(&mut self, value: &str) {
        self.text = value.to_string();
        self.cursor = value.chars().count();
        self.pasted = None;
    }

    fn at(&self, cursor: usize) -> usize {
        self.text.char_indices().nth(cursor).map_or(self.text.len(), |c| c.0)
    }

    /// `more`: right after the character before, so it was pasted and not typed
    pub fn insert(&mut self, c: char, more: bool) {
        if matches!(self.input, Input::Choice { .. } | Input::Button) || c.is_control() {
            return;
        }
        if let Input::Number { .. } = self.input {
            if !c.is_ascii_digit() {
                return;
            }
            if std::mem::take(&mut self.fresh) {
                self.set("");
                self.fresh = false;
            }
            if self.text.len() >= 5 {
                return;
            }
        }
        if let Some(content) = &mut self.pasted {
            if more || !is_complete(content) {
                content.push(c);
                return;
            }
            self.pasted = None;
        }
        self.text.insert(self.at(self.cursor), c);
        self.cursor += 1;
        // Not every terminal marks what is pasted, so the content of a file can arrive as if it was typed
        if self.takes_content() && is_content(&self.text) {
            self.pasted = Some(std::mem::take(&mut self.text));
            self.cursor = 0;
        }
    }

    /// A line break inside of pasted content; `false` when it is none
    pub fn line_break(&mut self, more: bool) -> bool {
        match &mut self.pasted {
            Some(content) if more || !is_complete(content) => {
                content.push('\n');
                true
            }
            _ => false,
        }
    }

    /// A file that is read, whose content can be given instead
    pub fn takes_content(&self) -> bool {
        self.id != Id::Directory && matches!(self.input, Input::Path { directory: false })
    }

    /// Whether pasted content still lacks its end
    pub fn incomplete(&self) -> bool {
        self.pasted.as_ref().is_some_and(|p| !is_complete(p))
    }

    pub fn refresh(&mut self) {
        self.fresh = true;
    }

    /// The character before the cursor, or the one on it
    pub fn erase(&mut self, before: bool) {
        if self.pasted.take().is_some() || (before && self.cursor == 0) {
            return;
        }
        self.fresh = false;
        self.cursor -= usize::from(before);
        let at = self.at(self.cursor);
        if at < self.text.len() {
            self.text.remove(at);
        }
    }

    /// Left and right: moves the cursor, or chooses
    pub fn turn(&mut self, by: isize) {
        match &mut self.input {
            Input::Choice { options, chosen } => {
                *chosen = (*chosen as isize + by).rem_euclid(options.len().max(1) as isize) as usize;
            }
            Input::Number { presets, .. } => {
                let now = self.text.parse().unwrap_or(0);
                let next =
                    if by > 0 { presets.iter().find(|p| **p > now) } else { presets.iter().rev().find(|p| **p < now) };
                if let Some(next) = next.map(u32::to_string) {
                    self.set(&next);
                    self.fresh = true;
                }
            }
            _ => self.cursor = self.cursor.saturating_add_signed(by).min(self.text.chars().count()),
        }
    }

    fn is_empty(&self) -> bool {
        match &self.input {
            Input::Choice { options, .. } => options.is_empty(),
            Input::Button => false,
            _ => self.text.trim().is_empty() && self.pasted.is_none(),
        }
    }
}

impl Browser {
    pub fn open(field: usize, directory: bool, typed: &str) -> Self {
        let typed = expand(if typed.trim().is_empty() { "." } else { typed });
        let mut at = std::path::absolute(&typed).unwrap_or(typed);
        while !at.is_dir() {
            if !at.pop() {
                break;
            }
        }
        let mut new = Self { field, directory, at, entries: Vec::new(), selected: 0 };
        new.read();
        new
    }

    fn read(&mut self) {
        let mut found: Vec<(String, bool)> = std::fs::read_dir(&self.at)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path().is_dir()))
            .filter(|(name, is_dir)| !name.starts_with('.') && (*is_dir || !self.directory))
            .collect();
        found.sort_by_key(|(name, is_dir)| (!is_dir, name.to_lowercase()));
        self.entries = if self.at.parent().is_some() { vec![("..".to_string(), true)] } else { Vec::new() };
        self.entries.extend(found);
        self.selected = 0;
    }

    pub fn up(&mut self) {
        let from = self.at.file_name().map(|n| n.to_string_lossy().into_owned());
        if self.at.pop() {
            self.read();
            self.selected = self.entries.iter().position(|e| Some(&e.0) == from.as_ref()).unwrap_or(0);
        }
    }

    /// Goes into a directory; the path of a file
    pub fn enter(&mut self, n: usize) -> Option<PathBuf> {
        let (name, is_dir) = self.entries.get(n)?.clone();
        match (name.as_str(), is_dir) {
            ("..", _) => self.up(),
            (_, true) => {
                self.at.push(name);
                self.read();
            }
            _ => return Some(self.at.join(name)),
        }
        None
    }
}

fn expand(path: &str) -> PathBuf {
    let path = path.trim();
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    match (path.strip_prefix('~'), home) {
        (Some(rest), Some(home)) if rest.is_empty() || rest.starts_with(['/', '\\']) => {
            PathBuf::from(home).join(rest.trim_start_matches(['/', '\\']))
        }
        _ => PathBuf::from(path),
    }
}

/// CAs that can issue certificates now, those without sub-CAs first
pub fn issuers(cas: &[Ca]) -> Vec<&Ca> {
    let mut v: Vec<&Ca> = cas.iter().filter(|c| c.bound && c.available && !c.revoked && c.days >= 0).collect();
    v.sort_by_key(|c| c.allow_sub);
    v
}

fn parents(cas: &[Ca]) -> Vec<&Ca> {
    cas.iter().filter(|c| c.managed && c.allow_sub && c.available && !c.revoked && c.days >= 0).collect()
}

fn key_sizes(family: &str) -> &'static [(&'static str, u32)] {
    match family {
        "RSA" => &[("RSA 2048", 2048), ("RSA 3072", 3072), ("RSA 4096", 4096)],
        "EC" => &[("EC P-256", 256), ("EC P-384", 384), ("EC P-521", 521)],
        _ => &[("Ed25519", 256)],
    }
}

/// A directory name from the name of a certificate
fn folder(name: &str) -> String {
    let safe = |c: char| if c.is_alphanumeric() || "-_.".contains(c) { c } else { '_' };
    let name: String = name.chars().map(safe).collect();
    Path::new(".").join(name.trim_start_matches('.')).display().to_string()
}

impl Form {
    fn new(task: Task, title: String, submit: String, fields: Vec<Field>) -> Self {
        Self {
            serial: 0,
            task,
            title,
            note: String::new(),
            submit,
            danger: false,
            fields,
            focus: 0,
            beside: false,
            error: None,
            busy: None,
            browser: None,
            done: None,
        }
    }

    fn note(mut self, note: String) -> Self {
        self.note = note;
        self
    }

    fn danger(mut self) -> Self {
        self.danger = true;
        self
    }

    pub fn login(address: &str) -> Self {
        let methods = vec![tr!("Browser", "浏览器"), tr!("Code", "代码"), tr!("API token", "API 令牌")];
        Self::new(
            Task::Login,
            tr!("Sign in to CertVault", "登录 CertVault"),
            tr!("Sign in", "登录"),
            vec![
                text(Id::Address, tr!("Server", "服务器地址"), "vault.example.com").with(address).required(),
                choice(Id::Method, tr!("With", "登录方式"), methods).chosen(usize::from(!login::has_browser())),
                secret(Id::Token, tr!("Token", "令牌"), "cvt_…").when(Id::Method, &[2]).required(),
            ],
        )
        .note(tr!(
            "\"Code\" is for computers without a browser: you enter it on another device",
            "“代码”适合没有浏览器的机器：在其他设备上打开网页并输入代码"
        ))
    }

    pub fn issue(cas: &[Ca]) -> Self {
        let names = issuers(cas).iter().map(|c| c.name.clone()).collect();
        let mut form = Self::new(
            Task::Issue,
            tr!("Issue a certificate", "签发证书"),
            tr!("Issue", "签发"),
            vec![
                text(Id::Name, tr!("Name", "名称"), "app.example.com").required(),
                choice(Id::Ca, tr!("Issuer", "签发 CA"), names).required(),
                choice(Id::Key, tr!("Key", "密钥算法"), Vec::new()),
                validity(&VALIDITY, MOST, 365),
                field(Id::AddName, tr!("Other names", "备用名称"), "", Input::Button),
                text(Id::Comment, tr!("Comment", "备注"), tr!("The name by default", "默认与名称相同")),
                directory(
                    tr!("Save to", "保存到"),
                    tr!("Directory for certificate and key, optional", "证书和私钥的保存目录，可不填"),
                ),
            ],
        );
        form.changed(cas);
        form
    }

    pub fn renew(cert: &Cert) -> Self {
        let (name, until) = (&cert.name, &cert.until);
        Self::new(
            Task::Renew(cert.uuid.clone()),
            tr!("Renew {name}", "续期 {name}"),
            tr!("Renew", "续期"),
            vec![
                validity(&VALIDITY, MOST, cert.validity),
                choice(Id::AlsoRevoke, tr!("Revoke old", "吊销旧版本"), yes_no()),
            ],
        )
        .note(tr!("Valid until {until}. The private key stays the same.", "当前有效期至 {until}。续期后私钥不变。"))
    }

    pub fn export(cert: &Cert) -> Self {
        let name = &cert.name;
        let keyed = formats(Format::has_key);
        let [password, again] = password_fields();
        let ways = vec![tr!("In the web UI", "在网页中批准"), tr!("Account password", "账户密码")];
        Self::new(
            Task::Export(cert.uuid.clone()),
            tr!("Export {name}", "导出 {name}"),
            tr!("Export", "导出"),
            vec![
                format_field(),
                directory(tr!("Directory", "保存目录"), String::new()).with(&folder(name)).required(),
                choice(Id::WithKey, tr!("Private key", "包含私钥"), yes_no()).chosen(1).when(Id::Format, &keyed),
                password.when(Id::WithKey, &[1]),
                again.when(Id::WithKey, &[1]),
                choice(Id::Legacy, tr!("Old Windows", "兼容旧 Windows"), yes_no())
                    .when(Id::Format, &formats(|f| f == Format::Pfx)),
                choice(Id::Confirm, tr!("Confirm", "确认方式"), ways).when(Id::Format, &keyed).when(Id::WithKey, &[1]),
                secret(Id::AccountPassword, tr!("Password", "账户密码"), tr!("Of your account", "你的登录密码"))
                    .when(Id::Format, &keyed)
                    .when(Id::WithKey, &[1])
                    .when(Id::Confirm, &[1])
                    .required(),
            ],
        )
        .note(tr!("The private key is only written to files.", "私钥只会写入文件，不会显示在屏幕上。"))
    }

    pub fn comment(cert: &Cert) -> Self {
        Self::rename(Task::Comment(cert.uuid.clone()), &cert.name)
    }

    fn rename(task: Task, name: &str) -> Self {
        let comment = text(Id::Comment, tr!("Comment", "备注"), "").with(name).required();
        Self::new(task, tr!("Change the comment", "修改备注"), tr!("Save", "保存"), vec![comment])
    }

    pub fn revoke(cert: &Cert) -> Self {
        let name = &cert.name;
        Self::new(
            Task::Revoke(cert.uuid.clone()),
            tr!("Revoke {name}", "吊销 {name}"),
            tr!("Revoke", "吊销"),
            vec![choice(Id::Reason, tr!("Reason", "原因"), reasons(&REASONS))],
        )
        .note(tr!("Clients will reject it. This cannot be undone.", "吊销后客户端将不再信任它，且无法撤销。"))
        .danger()
    }

    pub fn delete(cert: &Cert) -> Self {
        let name = &cert.name;
        let also = choice(Id::AlsoRevoke, tr!("Also revoke", "同时吊销"), yes_no());
        Self::new(
            Task::Delete(cert.uuid.clone()),
            tr!("Delete {name}", "删除 {name}"),
            tr!("Delete", "删除"),
            if cert.revoked { Vec::new() } else { vec![also] },
        )
        .note(tr!("Its private key is lost too. This cannot be undone.", "服务器上的私钥也会一起删除，且无法撤销。"))
        .danger()
    }

    pub fn ca_create(cas: &[Ca]) -> Self {
        let mut signers = vec![tr!("None (root CA)", "无（根 CA）")];
        signers.extend(parents(cas).iter().map(|c| c.name.clone()));
        let below: Vec<usize> = (1..signers.len()).collect();
        let subject = |id, label| text(id, label, "");
        let mut form = Self::new(
            Task::CaCreate,
            tr!("Create a CA", "创建 CA"),
            tr!("Create", "创建"),
            vec![
                text(Id::Name, tr!("Name", "名称"), "Example Issuing CA").required(),
                choice(Id::Ca, tr!("Signed by", "上级 CA"), signers),
                choice(Id::Key, tr!("Key", "密钥算法"), Vec::new()),
                validity(&CA_VALIDITY, CA_MOST, 1825),
                choice(Id::AllowSub, tr!("Sub-CAs", "允许子 CA"), yes_no()).when(Id::Ca, &below),
                text(Id::Comment, tr!("Comment", "备注"), tr!("The name by default", "默认与名称相同")),
                subject(Id::Country, tr!("Country", "国家代码")),
                subject(Id::Province, tr!("Province", "省 / 州")),
                subject(Id::City, tr!("City", "城市")),
                subject(Id::Organization, tr!("Organization", "组织")),
                subject(Id::Unit, tr!("Unit", "组织单位")),
            ],
        );
        form.changed(cas);
        form
    }

    pub fn ca_import() -> Self {
        Self::new(
            Task::CaImport,
            tr!("Import a CA", "导入 CA"),
            tr!("Import", "导入"),
            vec![
                file(Id::File, tr!("Certificate", "证书")).required(),
                file(Id::File2, tr!("Private key", "私钥")),
                secret(
                    Id::FilePassword,
                    tr!("Password", "文件密码"),
                    tr!("If a file is protected", "文件受保护时填写"),
                ),
                text(Id::Comment, tr!("Comment", "备注"), tr!("The common name by default", "默认使用通用名称")),
            ],
        )
        .note(tr!(
            "A PFX file contains both, so the second field stays empty.",
            "PFX 文件同时包含两者，私钥一栏可不填。"
        ))
    }

    pub fn ca_renew(ca: &Ca) -> Self {
        let (name, until) = (&ca.name, &ca.until);
        let validity = validity(&CA_VALIDITY, CA_MOST, ca.validity);
        Self::new(
            Task::CaRenew(ca.uuid.clone()),
            tr!("Renew {name}", "续期 {name}"),
            tr!("Renew", "续期"),
            vec![validity],
        )
        .note(tr!("Valid until {until}. The private key stays the same.", "当前有效期至 {until}。续期后私钥不变。"))
    }

    pub fn ca_export(ca: &Ca) -> Self {
        let name = &ca.name;
        let file = format!("{}.pem", folder(name));
        Self::new(
            Task::CaExport(ca.uuid.clone()),
            tr!("Export {name}", "导出 {name}"),
            tr!("Export", "导出"),
            vec![
                field(Id::File, tr!("File", "文件"), "", Input::Path { directory: false }).with(&file).required(),
                choice(Id::Chain, tr!("With chain", "包含上级 CA"), yes_no()),
            ],
        )
        .note(tr!("Only the certificate; the key of a CA stays on the server.", "只导出证书，CA 私钥不会离开服务器。"))
    }

    pub fn ca_comment(ca: &Ca) -> Self {
        Self::rename(Task::CaComment(ca.uuid.clone()), &ca.name)
    }

    pub fn ca_disable(ca: &Ca) -> Self {
        let name = &ca.name;
        Self::new(
            Task::CaDisable(ca.uuid.clone()),
            tr!("Disable {name}", "停用 {name}"),
            tr!("Disable", "停用"),
            Vec::new(),
        )
        .note(tr!(
            "It issues no more certificates until it is enabled again. Existing ones stay valid.",
            "停用后不能再签发证书，可以随时重新启用。已签发的证书不受影响。"
        ))
    }

    /// Revoking and deleting ask for the name, because everything below the CA is affected
    pub fn ca_end(ca: &Ca, below: usize, revoke: bool) -> Self {
        let (name, uuid) = (ca.name.clone(), ca.uuid.clone());
        let typed = text(Id::TypedName, tr!("Type its name", "输入 CA 名称"), &name).required();
        let note = if below > 0 {
            tr!(
                "It signed {below} CAs and certificates. This cannot be undone.",
                "它签发了 {below} 个 CA 和证书。此操作无法撤销。"
            )
        } else {
            tr!("This cannot be undone.", "此操作无法撤销。")
        };
        if revoke {
            let reason = choice(Id::Reason, tr!("Reason", "原因"), reasons(&CA_REASONS));
            let title = tr!("Revoke {name}", "吊销 {name}");
            Self::new(Task::CaRevoke(uuid, name), title, tr!("Revoke", "吊销"), vec![reason, typed])
        } else {
            let title = tr!("Delete {name}", "删除 {name}");
            Self::new(Task::CaDelete(uuid, name), title, tr!("Delete", "删除"), vec![typed])
        }
        .note(note)
        .danger()
    }

    pub fn tool(n: usize) -> Self {
        let password =
            || secret(Id::FilePassword, tr!("Password", "文件密码"), tr!("If a file is protected", "文件受保护时填写"));
        let check = || tr!("Check", "检查");
        match n {
            0 => Self::new(
                Task::Inspect,
                tr!("Inspect", "解析证书"),
                tr!("Show", "查看"),
                vec![file(Id::File, tr!("File", "文件")).required(), password()],
            )
            .note(tr!("PEM, DER, PFX or P7B; read on this computer only", "支持 PEM、DER、PFX 和 P7B，只在本机读取")),
            1 => Self::new(
                Task::Chain,
                tr!("Check a chain", "检查证书链"),
                check(),
                vec![
                    file(Id::File, tr!("File", "文件")).required(),
                    file(Id::File2, tr!("More", "更多文件")),
                    file(Id::File3, tr!("More", "更多文件")),
                ],
            )
            .note(tr!("In any order, in one file or several", "顺序不限，可以是一个或多个文件")),
            2 => Self::new(
                Task::Match,
                tr!("Check a private key", "检查私钥"),
                check(),
                vec![
                    file(Id::File, tr!("Certificate", "证书")).required(),
                    file(Id::File2, tr!("Private key", "私钥")).required(),
                    password(),
                ],
            ),
            _ => {
                let [new, again] = password_fields();
                Self::new(
                    Task::Convert,
                    tr!("Convert", "格式转换"),
                    tr!("Convert", "转换"),
                    vec![
                        file(Id::File, tr!("File", "文件")).required(),
                        file(Id::File2, tr!("Chain or key", "证书链或私钥")),
                        file(Id::File3, tr!("Chain or key", "证书链或私钥")),
                        password(),
                        format_field().chosen(6),
                        new,
                        again,
                        choice(Id::Legacy, tr!("Old Windows", "兼容旧 Windows"), yes_no())
                            .when(Id::Format, &formats(|f| f == Format::Pfx)),
                        directory(tr!("Directory", "保存目录"), String::new()).with(".").required(),
                    ],
                )
            }
        }
    }

    // ---- fields ----

    pub fn get(&self, id: Id) -> Option<&Field> {
        self.fields.iter().find(|f| f.id == id)
    }

    pub fn value(&self, id: Id) -> String {
        self.get(id).map_or(String::new(), |f| f.text.trim().to_string())
    }

    pub fn choice(&self, id: Id) -> usize {
        match self.get(id).map(|f| &f.input) {
            Some(Input::Choice { chosen, .. }) => *chosen,
            _ => 0,
        }
    }

    pub fn shown(&self, n: usize) -> bool {
        self.fields[n].when.iter().all(|(id, choices)| choices.contains(&self.choice(*id)))
    }

    fn active(&self, id: Id) -> bool {
        (0..self.fields.len()).any(|n| self.fields[n].id == id && self.shown(n))
    }

    pub fn current(&mut self) -> Option<&mut Field> {
        self.fields.get_mut(self.focus)
    }

    pub fn step(&mut self, by: i32) {
        self.beside = false;
        let len = self.fields.len() as i32 + 1;
        loop {
            self.focus = (self.focus as i32 + by).rem_euclid(len) as usize;
            if self.focus == self.fields.len() || self.shown(self.focus) {
                break;
            }
        }
        self.current().into_iter().for_each(Field::refresh);
    }

    /// What the button beside the field does
    pub fn side(&self) -> Option<Action> {
        let f = self.fields.get(self.focus)?;
        match f.input {
            Input::Path { .. } => Some(Action::Browse(self.focus)),
            _ if f.id == Id::NameValue => Some(Action::RemoveName(self.focus - 1)),
            _ => None,
        }
    }

    /// Like `step`, but also stops at the buttons beside the fields
    pub fn tab(&mut self, by: i32) {
        if by > 0 && !self.beside && self.side().is_some() {
            self.beside = true;
        } else if by < 0 && self.beside {
            self.beside = false;
        } else {
            self.step(by);
            self.beside = by < 0 && self.side().is_some();
        }
    }

    // ---- alternative names ----

    fn is_name(&self, n: usize) -> bool {
        self.fields.get(n).is_some_and(|f| matches!(f.id, Id::NameType | Id::NameValue))
    }

    /// Another line, of the type of the last one unless it is known, and with the cursor in it
    pub fn add_name(&mut self, value: &str) {
        let Some(at) = self.fields.iter().position(|f| f.id == Id::AddName) else { return };
        let last = match self.fields[..at].iter().rfind(|f| f.id == Id::NameType).map(|f| &f.input) {
            Some(Input::Choice { chosen, .. }) => *chosen,
            _ => DNS,
        };
        let kind = if value.is_empty() { last } else { name_type(value) };
        self.fields.insert(at, choice(Id::NameType, String::new(), name_types()).chosen(kind));
        self.fields.insert(at + 1, text(Id::NameValue, String::new(), NAME_EXAMPLES[kind]).with(value));
        self.focus = at + 1;
        self.beside = false;
        self.label_names();
    }

    /// `n`: its type or its value
    pub fn remove_name(&mut self, n: usize) {
        if !self.is_name(n) {
            return;
        }
        let first = if self.fields[n].id == Id::NameType { n } else { n - 1 };
        self.fields.drain(first..first + 2);
        self.focus = self.fields.iter().position(|f| f.id == Id::AddName).unwrap_or(0);
        self.beside = false;
        self.label_names();
    }

    /// Several names at once, each on its own line; `false` when the focus is elsewhere
    pub fn paste_names(&mut self, text: &str) -> bool {
        let n = self.focus;
        if self.fields.get(n).is_none_or(|f| f.id != Id::NameValue) || self.name_kind(n) == DIRECTORY {
            return false;
        }
        let separators = |c: char| c.is_whitespace() || [',', '，', ';', '；', '、'].contains(&c);
        let mut names = text.split(separators).filter(|s| !s.is_empty());
        let empty = self.fields[n].is_empty();
        let first = names.next().unwrap_or_default().to_string();
        let more: Vec<String> = names.map(String::from).collect();
        if !empty && more.is_empty() {
            return false;
        }
        if empty {
            self.fields[n].set(&first);
            let kind = name_type(&first);
            self.fields[n - 1] = self.fields[n - 1].clone().chosen(kind);
        } else {
            self.add_name(&first);
        }
        more.iter().for_each(|name| self.add_name(name));
        true
    }

    /// Of the value at `n`
    fn name_kind(&self, n: usize) -> usize {
        match n.checked_sub(1).map(|t| &self.fields[t].input) {
            Some(Input::Choice { chosen, .. }) => *chosen,
            _ => DNS,
        }
    }

    /// Whether the value at `n` is not of its type
    pub fn wrong_name(&self, n: usize) -> bool {
        let f = &self.fields[n];
        f.id == Id::NameValue && !f.is_empty() && !name_fits(self.name_kind(n), f.text.trim())
    }

    fn label_names(&mut self) {
        let label = tr!("Other names", "备用名称");
        let mut first = true;
        for f in self.fields.iter_mut().filter(|f| matches!(f.id, Id::NameType | Id::AddName)) {
            f.label = if std::mem::take(&mut first) { label.clone() } else { String::new() };
        }
    }

    fn names(&mut self) -> Result<Vec<String>> {
        let types = name_types();
        let mut all = Vec::new();
        for n in 0..self.fields.len() {
            let value = self.fields[n].text.trim().to_string();
            if self.fields[n].id != Id::NameValue || value.is_empty() {
                continue;
            }
            let kind = self.name_kind(n);
            if self.wrong_name(n) {
                self.focus = n;
                let kind = &types[kind];
                return Err(Error::new(Kind::Usage, tr!("Not a valid {kind}: {value}", "{kind}格式不正确：{value}")));
            }
            all.push(if kind == DIRECTORY { format!("{}{value}", cli::DIRECTORY_NAME) } else { value });
        }
        Ok(all)
    }

    /// The days that were typed; nothing for dialogs that do not ask
    fn days(&mut self) -> Result<u32> {
        let Some(n) = self.fields.iter().position(|f| f.id == Id::Days) else { return Ok(0) };
        let Input::Number { max, .. } = self.fields[n].input else { return Ok(0) };
        match self.fields[n].text.parse() {
            Ok(days) if (1..=max).contains(&days) => Ok(days),
            _ => {
                self.focus = n;
                self.fields[n].refresh();
                Err(Error::new(Kind::Usage, tr!("The validity must be 1 to {max} days", "有效期必须为 1 到 {max} 天")))
            }
        }
    }

    /// The keys that are possible follow the CA, the example of a name its type
    pub fn changed(&mut self, cas: &[Ca]) {
        for n in 0..self.fields.len() {
            if self.fields[n].id == Id::NameValue {
                self.fields[n].hint = NAME_EXAMPLES[self.name_kind(n)].into();
            }
        }
        let chosen = self.choice(Id::Ca);
        let options: Vec<String> = match self.task {
            Task::Issue => {
                let family = issuers(cas).get(chosen).map_or(String::new(), |c| c.family.clone());
                key_sizes(&family).iter().map(|k| k.0.to_string()).collect()
            }
            Task::CaCreate => {
                let parent = chosen.checked_sub(1).and_then(|i| parents(cas).get(i).map(|c| c.family.clone()));
                let hint = match parent {
                    Some(_) => tr!("Same as the CA above", "默认与上级 CA 相同"),
                    None => String::new(),
                };
                for f in &mut self.fields {
                    let example = match f.id {
                        Id::Country => "CN",
                        Id::Province => "Guangdong",
                        Id::City => "Guangzhou",
                        Id::Organization => "Example Corp",
                        Id::Unit => "IT",
                        _ => continue,
                    };
                    f.hint = if parent.is_some() { hint.clone() } else { example.into() };
                    f.required = parent.is_none();
                }
                ca_keys(parent.as_deref()).iter().map(|k| k.0.to_string()).collect()
            }
            _ => return,
        };
        if let Some(Field { input, .. }) = self.fields.iter_mut().find(|f| f.id == Id::Key) {
            match input {
                Input::Choice { options: old, .. } if *old == options => {}
                _ => *input = Input::Choice { options, chosen: 0 },
            }
        }
    }

    fn source(&self, id: Id) -> Option<Source> {
        let f = self.get(id).filter(|f| !f.is_empty())?;
        Some(match &f.pasted {
            Some(content) => Source {
                name: tr!("Pasted content", "粘贴的内容"),
                content: Some(content.clone()),
                path: PathBuf::new(),
            },
            None => Source { name: f.text.trim().to_string(), content: None, path: expand(&f.text) },
        })
    }

    fn sources(&self) -> Vec<Source> {
        [Id::File, Id::File2, Id::File3].into_iter().filter_map(|id| self.source(id)).collect()
    }

    /// The new password of a file, when one is wanted
    fn new_password(&self, format: Format, with_key: bool) -> Result<Option<String>> {
        if !with_key || !self.active(Id::Password) {
            return Ok(None);
        }
        // Not trimmed: spaces count in passwords
        let raw = |id| self.get(id).map_or("", |f| f.text.as_str());
        let password = raw(Id::Password);
        if password != raw(Id::Again) {
            return Err(Error::new(Kind::Usage, tr!("The two passwords differ", "两次输入的密码不一致")));
        }
        if password.is_empty() && format.needs_password() {
            return Err(Error::new(Kind::Usage, tr!("This format needs a password", "这种格式需要密码")));
        }
        Ok(Some(password.to_string()).filter(|p| !p.is_empty()))
    }

    /// Checks the fields and returns what is to be done. Tools work without a server.
    pub fn plan(&mut self, ctx: &Context, client: Option<Arc<Client>>, cas: &[Ca]) -> Result<Job> {
        if let Some(n) = (0..self.fields.len()).find(|&n| {
            let f = &self.fields[n];
            f.required && self.shown(n) && f.is_empty()
        }) {
            self.focus = n;
            let label = &self.fields[n].label;
            return Err(Error::new(Kind::Usage, tr!("Please fill in: {label}", "请填写：{label}")));
        }
        let ctx = ctx.clone();
        let server =
            || client.clone().ok_or_else(|| Error::new(Kind::SignIn, tr!("You are not signed in", "你还没有登录")));
        let format = FORMATS[self.choice(Id::Format)].0;
        let days = self.days()?;
        let names = self.names()?;
        let file_password = self.get(Id::FilePassword).map_or(String::new(), |f| f.text.clone());
        let yes = |id| self.choice(id) == 1;
        Ok(match self.task.clone() {
            Task::Login => {
                let (address, method) = (self.value(Id::Address), self.choice(Id::Method));
                let token = self.value(Id::Token);
                Box::new(move |p| sign_in(p, &address, method, token))
            }
            Task::Issue => {
                let client = server()?;
                let issuers = issuers(cas);
                let ca = issuers.get(self.choice(Id::Ca)).ok_or_else(no_issuer)?;
                if i64::from(days) > ca.days {
                    let (name, until) = (&ca.name, &ca.until);
                    return Err(Error::new(
                        Kind::Usage,
                        tr!("{name} itself is only valid until {until}", "{name} 本身的有效期只到 {until}"),
                    )
                    .hint(tr!("Choose a shorter validity", "请缩短有效期")));
                }
                let size = key_sizes(&ca.family).get(self.choice(Id::Key)).map(|k| k.1);
                let uuid = ca.uuid.clone();
                let args = Issue {
                    cn: self.value(Id::Name),
                    san: names,
                    ca: Some(uuid.clone()),
                    days,
                    key_size: size,
                    comment: Some(self.value(Id::Comment)).filter(|c| !c.is_empty()),
                    out: Some(self.value(Id::Directory)).filter(|d| !d.is_empty()).map(|d| expand(&d)),
                    format: Format::Pem,
                };
                Box::new(move |_| {
                    let ca = client.cas()?.into_iter().find(|c| c.uuid == uuid).ok_or_else(no_issuer)?;
                    Ok(Outcome::Issued(cli::request(&client, &args, &ca)?.0))
                })
            }
            Task::Renew(uuid) => {
                let (client, revoke) = (server()?, yes(Id::AlsoRevoke));
                Box::new(move |_| {
                    let date = ctx.date(client.renew(&uuid, days, revoke)?.not_after);
                    Ok(Outcome::Changed(tr!("Renewed until {date}", "已续期至 {date}")))
                })
            }
            Task::Export(uuid) => {
                let with_key = format.has_key() && yes(Id::WithKey);
                let export = Export {
                    uuid,
                    directory: expand(&self.value(Id::Directory)),
                    target: Target { format, password_file: None, legacy: format == Format::Pfx && yes(Id::Legacy) },
                    with_key,
                    password: self.new_password(format, with_key)?,
                    account: (with_key && yes(Id::Confirm))
                        .then(|| self.get(Id::AccountPassword).map_or(String::new(), |f| f.text.clone())),
                };
                let client = server()?;
                Box::new(move |p| export.run(&ctx, &client, p))
            }
            Task::Comment(uuid) => {
                let (client, comment) = (server()?, self.value(Id::Comment));
                Box::new(move |_| {
                    client.comment(&uuid, &comment)?;
                    Ok(Outcome::Changed(tr!("Comment changed", "备注已修改")))
                })
            }
            Task::Revoke(uuid) => {
                let (client, reason) = (server()?, REASONS[self.choice(Id::Reason)]);
                Box::new(move |_| {
                    client.revoke(&uuid, reason, false)?;
                    Ok(Outcome::Changed(tr!("Certificate revoked", "证书已吊销")))
                })
            }
            Task::Delete(uuid) => {
                let (client, reason) = (server()?, yes(Id::AlsoRevoke).then_some(5));
                Box::new(move |_| {
                    client.delete(&uuid, reason)?;
                    Ok(Outcome::Changed(tr!("Certificate deleted", "证书已删除")))
                })
            }
            Task::CaCreate => {
                let client = server()?;
                let parent = self.choice(Id::Ca).checked_sub(1).and_then(|i| parents(cas).get(i).copied());
                let keys = ca_keys(parent.map(|p| p.family.as_str()));
                let (_, algorithm, size) = keys[self.choice(Id::Key).min(keys.len() - 1)];
                let optional = |id| Some(self.value(id)).filter(|v| !v.is_empty());
                let args = ca::Create {
                    cn: self.value(Id::Name),
                    parent: parent.map(|p| p.uuid.clone()),
                    allow_sub_ca: yes(Id::AllowSub),
                    algorithm,
                    key_size: Some(size),
                    days,
                    comment: optional(Id::Comment),
                    country: optional(Id::Country),
                    province: optional(Id::Province),
                    city: optional(Id::City),
                    organization: optional(Id::Organization),
                    unit: optional(Id::Unit),
                };
                Box::new(move |_| {
                    let name = args.cn.clone();
                    ca::create(&client, &ca::all(&client)?, args)?;
                    Ok(Outcome::Changed(tr!("{name} created", "{name} 已创建")))
                })
            }
            Task::CaImport => {
                let (client, sources) = (server()?, self.sources());
                let comment = Some(self.value(Id::Comment)).filter(|c| !c.is_empty());
                Box::new(move |_| {
                    let found = read_all(&sources, &file_password)?;
                    let name = ca::import(&client, &found, comment)?.1;
                    Ok(Outcome::Changed(tr!("{name} was imported", "已导入 {name}")))
                })
            }
            Task::CaRenew(uuid) => {
                let client = server()?;
                Box::new(move |_| {
                    let date = ctx.date(client.renew_ca(&uuid, days)?.not_after);
                    Ok(Outcome::Changed(tr!("Renewed until {date}", "已续期至 {date}")))
                })
            }
            Task::CaExport(uuid) => {
                let (client, path, chain) = (server()?, expand(&self.value(Id::File)), yes(Id::Chain));
                Box::new(move |_| {
                    files::write(&path, client.pem("ca", &uuid, chain, true)?.as_bytes(), files::PUBLIC)?;
                    Ok(written(&[path], None))
                })
            }
            Task::CaComment(uuid) => {
                let (client, comment) = (server()?, self.value(Id::Comment));
                Box::new(move |_| {
                    client.comment_ca(&uuid, &comment)?;
                    Ok(Outcome::Changed(tr!("Comment changed", "备注已修改")))
                })
            }
            Task::CaDisable(uuid) => {
                let client = server()?;
                Box::new(move |_| {
                    set_available(&client, &uuid, false)?;
                    Ok(Outcome::Changed(tr!("CA disabled", "CA 已停用")))
                })
            }
            Task::CaRevoke(uuid, name) => {
                self.check_name(&name)?;
                let (client, reason) = (server()?, CA_REASONS[self.choice(Id::Reason)]);
                Box::new(move |_| {
                    client.revoke_ca(&uuid, reason)?;
                    Ok(Outcome::Changed(tr!("CA revoked", "CA 已吊销")))
                })
            }
            Task::CaDelete(uuid, name) => {
                self.check_name(&name)?;
                let client = server()?;
                Box::new(move |_| {
                    client.delete_ca(&uuid)?;
                    Ok(Outcome::Changed(tr!("CA deleted", "CA 已删除")))
                })
            }
            Task::Inspect => {
                let (sources, title) = (self.sources(), self.title.clone());
                Box::new(move |_| {
                    let found = sources[0].read(&file_password)?;
                    Ok(Outcome::Show { title, sections: tool::sections(&ctx, &found)?, note: String::new() })
                })
            }
            Task::Chain => {
                let (sources, title) = (self.sources(), self.title.clone());
                Box::new(move |_| {
                    let checked = tool::check(&read_all(&sources, &file_password)?.certs)?;
                    let sections = checked.sections(&ctx);
                    let note = match checked.verdict() {
                        Ok(text) => format!("✓ {text}"),
                        Err(e) => format!("✗ {}", e.message),
                    };
                    Ok(Outcome::Show { title, sections, note })
                })
            }
            Task::Match => {
                let (sources, title) = (self.sources(), self.title.clone());
                Box::new(move |_| {
                    let (cert, key) = (sources[0].read(&file_password)?, sources[1].read(&file_password)?);
                    tool::matching(&cert, &key)?;
                    let both = Bundle { certs: cert.certs[..1].to_vec(), key: key.key, format: cert.format };
                    let note = tr!("✓ The private key belongs to the certificate", "✓ 私钥与证书匹配");
                    Ok(Outcome::Show { title, sections: tool::sections(&ctx, &both)?, note })
                })
            }
            Task::Convert => {
                let (sources, dir) = (self.sources(), expand(&self.value(Id::Directory)));
                let password = self.new_password(format, true);
                let legacy = format == Format::Pfx && yes(Id::Legacy);
                Box::new(move |_| {
                    let all = read_all(&sources, &file_password)?;
                    // Without a key there is nothing to protect
                    let password = if all.key.is_some() { password? } else { None };
                    Ok(written(&tool::convert(&all, format, &dir, legacy, password.as_deref())?, None))
                })
            }
        })
    }

    fn check_name(&self, name: &str) -> Result<()> {
        if self.value(Id::TypedName) == name.trim() {
            return Ok(());
        }
        Err(Error::new(Kind::Usage, tr!("The name does not match", "输入的名称不一致")))
    }
}

/// Root CAs choose any key, others follow the CA above
fn ca_keys(parent: Option<&str>) -> Vec<(&'static str, ca::Algorithm, u32)> {
    ROOT_KEYS
        .into_iter()
        .filter(|k| match parent {
            Some("RSA") => k.1 == ca::Algorithm::Rsa,
            Some("EC") => k.1 == ca::Algorithm::Ec,
            Some(_) => k.1 == ca::Algorithm::Ed25519,
            None => true,
        })
        .collect()
}

fn no_issuer() -> Error {
    Error::new(Kind::NotFound, tr!("No CA is available to your account", "你的账户没有可用的 CA"))
        .hint(tr!("Ask an administrator to bind you to one", "请联系管理员为你绑定 CA"))
}

/// The server only switches, so its current state is read first
pub fn set_available(client: &Client, uuid: &str, wanted: bool) -> Result<()> {
    let now = client.managed_cas()?.into_iter().find(|c| c.uuid == uuid).map(|c| c.available);
    if now == Some(wanted) { Ok(()) } else { client.toggle_ca(uuid) }
}

struct Source {
    name: String,
    content: Option<String>,
    path: PathBuf,
}

impl Source {
    fn read(&self, password: &str) -> Result<Bundle> {
        let data = match &self.content {
            Some(text) => text.clone().into_bytes(),
            None => std::fs::read(&self.path).map_err(|e| Error::from(e).context(&self.name))?,
        };
        let mut ask = || match password {
            "" => Err(Error::new(
                Kind::Usage,
                tr!("The file is protected, enter its password", "文件受保护，请填写文件密码"),
            )),
            p => Ok(p.to_string()),
        };
        bundle::read(&data, &mut ask).map_err(|e| e.context(&self.name))
    }
}

fn read_all(sources: &[Source], password: &str) -> Result<Bundle> {
    Ok(bundle::merge(sources.iter().map(|s| s.read(password)).collect::<Result<_>>()?))
}

fn written(files: &[PathBuf], usage: Option<String>) -> Outcome {
    let absolute = |p: &PathBuf| std::path::absolute(p).unwrap_or_else(|_| p.clone()).display().to_string();
    let mut sections = vec![Section {
        title: tr!("Files", "文件"),
        tone: Tone::Good,
        status: tr!("✓ written", "✓ 已写入"),
        facts: files.iter().map(|f| ("", absolute(f))).collect(),
    }];
    if let Some(usage) = usage {
        sections.push(Section {
            title: tr!("Configuration", "配置示例"),
            tone: Tone::Faint,
            status: String::new(),
            facts: usage.lines().map(|l| ("", l.to_string())).collect(),
        });
    }
    Outcome::Show { title: tr!("Done", "已完成"), sections, note: String::new() }
}

struct Export {
    uuid: String,
    directory: PathBuf,
    target: Target,
    with_key: bool,
    password: Option<String>,
    /// Password of the account, instead of the approval in the web UI
    account: Option<String>,
}

impl Export {
    fn run(self, ctx: &Context, client: &Client, progress: &Progress) -> Result<Outcome> {
        // Before the approval, so nobody approves in vain
        let at = |e: std::io::Error| Error::from(e).context(self.directory.display());
        std::fs::create_dir_all(&self.directory).map_err(at)?;
        tempfile::tempfile_in(&self.directory).map_err(at)?;
        let key = match (&self.account, self.with_key) {
            (_, false) => None,
            (Some(password), _) => Some(client.privkey(&self.uuid, password)?),
            (None, _) => {
                let show = |ticket: &crate::api::Ticket, recipient: &crate::seal::Recipient| {
                    (progress.show)(Waiting {
                        text: tr!("Approve the export in the web UI", "请在网页中批准导出"),
                        url: ticket.url.clone(),
                        code: Some(recipient.code(&ticket.uuid)),
                        note: ctx
                            .t("Approve only if the web page shows the same code", "网页中的校验码与此相同时才能批准")
                            .into(),
                        until: Some(ticket.expires_at),
                    });
                    if login::has_browser() {
                        login::open_browser(&ticket.url);
                    }
                };
                let pause = |_: &crate::api::Ticket| {
                    for _ in 0..20 {
                        if progress.cancelled() {
                            return false;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    true
                };
                let certs = [(self.uuid.clone(), self.directory.clone())];
                cli::fetch_keys(client, &certs, &self.target, show, pause)?.into_iter().next().map(|k| k.1)
            }
        };
        let password = self.password.as_deref();
        let files = cli::write_files(client, &self.uuid, &self.directory, key.as_deref(), &self.target, password)?;
        let dir = std::path::absolute(&self.directory).unwrap_or(self.directory);
        Ok(written(&files, self.target.format.usage(&dir)))
    }
}

fn sign_in(progress: &Progress, address: &str, method: usize, token: String) -> Result<Outcome> {
    let mut config = Config::load()?;
    let url = config.servers.get(address).map_or_else(|| normalize(address), |s| Ok(s.url.clone()))?;
    let anonymous = Client::new(url.clone(), None, false);
    let credential = match method {
        0 => login::browser(&anonymous, |url| {
            login::open_browser(url);
            (progress.show)(Waiting {
                text: tr!("Sign in with your browser", "请在浏览器中登录"),
                url: url.to_string(),
                code: None,
                note: tr!("Press o if it did not open", "没有自动打开时，按 o 键"),
                until: None,
            });
        })?,
        1 => login::device(&anonymous, |d| {
            (progress.show)(Waiting {
                text: tr!("Open this page on any device and enter the code", "在任意设备上打开这个页面，并输入代码"),
                url: d.verification_uri.clone(),
                code: Some(d.user_code.clone()),
                note: String::new(),
                until: None,
            });
        })?,
        _ => Credential::Token { token },
    };
    if progress.cancelled() {
        let _ = Client::new(url, Some(credential), false).sign_out();
        return Err(Error::new(Kind::NotApproved, tr!("Cancelled", "已取消")));
    }
    Ok(Outcome::SignedIn(cli::keep(&mut config, None, &url, &credential)?.0))
}

/// Names and addresses of the servers that are set up
pub fn servers() -> Vec<(String, String)> {
    let config = config::Config::load().unwrap_or_default();
    config.servers.into_iter().map(|(name, s)| (name, s.url)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::ValueEnum;

    fn choose(form: &mut Form, id: Id, n: usize) {
        let f = form.fields.iter_mut().find(|f| f.id == id).unwrap();
        *f = f.clone().chosen(n);
    }

    #[test]
    fn formats_are_complete() {
        assert_eq!(FORMATS.len(), Format::value_variants().len());
    }

    #[test]
    fn edits_in_the_middle() {
        let mut f = text(Id::Name, String::new(), "").with("名x");
        f.turn(-1);
        f.insert('称', false);
        assert_eq!((f.text.as_str(), f.cursor), ("名称x", 2));
        f.erase(true);
        f.erase(false);
        assert_eq!(f.text, "名");
        f.erase(false);
        f.turn(5);
        assert_eq!((f.text.as_str(), f.cursor), ("名", 1));
    }

    #[test]
    fn names_have_to_fit_their_type() {
        for (kind, good, bad) in [
            (DNS, ["a.example", "*.a.example", "localhost"], ["10.0.0.1", "a b", "https://a.example"]),
            (IP, ["10.0.0.1", "::1", "2001:db8::1"], ["10.0.0.256", "a.example", "10.0.0"]),
            (URI, ["https://a", "http://a/b", "https://a?b=c"], ["ftp://a", "https://", "a.example"]),
            (EMAIL, ["a@b", "a.b@c.d", "a+b@c"], ["a", "@b", "a@b@c"]),
            (DIRECTORY, ["CN=a", "CN=a,O=b", "CN=a, O=b c"], ["a", "CN=", "CN=a,b"]),
        ] {
            assert!(good.iter().all(|v| name_fits(kind, v)), "{good:?}");
            assert!(!bad.iter().any(|v| name_fits(kind, v)), "{bad:?}");
        }
    }

    #[test]
    fn pasted_names_get_a_line_each() {
        let data = crate::data::demo();
        let mut f = Form::issue(&data.cas);
        f.add_name("");
        assert!(f.paste_names("a.example, 10.0.0.1\nme@a.example"));
        assert_eq!(f.names().unwrap(), ["a.example", "10.0.0.1", "me@a.example"]);
        assert_eq!(f.name_kind(f.focus), EMAIL);
        f.remove_name(f.focus);
        assert_eq!(f.names().unwrap().len(), 2);
        f.add_name("");
        assert_eq!(f.name_kind(f.focus), IP, "like the line before");
        f.current().unwrap().set("nonsense");
        let n = f.focus;
        f.focus = 0;
        assert!(f.names().is_err() && f.focus == n);
    }

    #[test]
    fn any_number_of_days() {
        let data = crate::data::demo();
        let mut f = Form::renew(&data.certs[0]);
        assert_eq!(f.days().unwrap(), 365);
        "45x".chars().for_each(|c| f.current().unwrap().insert(c, false));
        assert_eq!(f.days().unwrap(), 45, "typing replaces the number");
        f.current().unwrap().turn(1);
        assert_eq!(f.days().unwrap(), 90);
        for bad in ["0", "366", ""] {
            f.current().unwrap().set(bad);
            assert!(f.days().is_err(), "{bad}");
        }
    }

    #[test]
    fn export_asks_only_for_what_is_needed() {
        let data = crate::data::demo();
        let mut f = Form::export(&data.certs[0]);
        assert!(f.active(Id::Password) && !f.active(Id::AccountPassword) && !f.active(Id::Legacy));
        choose(&mut f, Id::Confirm, 1);
        assert!(f.active(Id::AccountPassword));
        choose(&mut f, Id::Format, 7);
        assert!(!f.active(Id::Password) && !f.active(Id::AccountPassword) && !f.active(Id::WithKey), "no key in P7B");
        choose(&mut f, Id::Format, 6);
        assert!(f.active(Id::Legacy));
        assert!(f.new_password(Format::Pfx, true).is_err());
        assert_eq!(f.new_password(Format::Pem, true).unwrap(), None);
    }

    #[test]
    fn keys_follow_the_ca() {
        let data = crate::data::demo();
        let mut f = Form::ca_create(&data.cas);
        let count = |f: &Form| match &f.get(Id::Key).unwrap().input {
            Input::Choice { options, .. } => options.len(),
            _ => 0,
        };
        assert_eq!(count(&f), 5);
        assert!(f.get(Id::Country).unwrap().required);
        choose(&mut f, Id::Ca, 1);
        f.changed(&data.cas);
        assert_eq!(count(&f), 2, "the first parent is an RSA CA");
        assert!(!f.get(Id::Country).unwrap().required);
    }

    #[test]
    fn names_make_safe_directories() {
        for bad in ["../../etc", "a/b", "*.example.com", ".ssh"] {
            let path = folder(bad);
            assert_eq!(Path::new(&path).components().count(), 2, "{path}");
        }
    }
}
