//! The commands. Results go to stdout, everything meant for people watching to stderr.

use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Subcommand, ValueEnum, ValueHint};
use clap_complete::engine::ArgValueCompleter;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;

use crate::actions;
use crate::api::{Ca, Cert, Client, Issued, Profile, Ticket};
use crate::app::Lang;
use crate::bundle::{self, Key};
use crate::ca::{self, CaCommand};
use crate::completion::{self, Shell};
use crate::config::{self, Config, Credential, Store};
use crate::error::{Error, Kind, Result};
use crate::files;
use crate::formats::{self, Content, Format};
use crate::login;
use crate::renew::{self, Renew};
use crate::seal::Recipient;
use crate::skill::{self, SkillCommand};
use crate::style::{self, Cell, Tone, cell, print as out};
use crate::tool::{self, ToolCommand};
use crate::x509;

#[derive(Subcommand)]
pub enum Command {
    /// Sign in to a server
    Login(Login),
    /// Sign out and forget the credentials
    Logout,
    /// Show the server and the account in use
    Status,
    /// Servers that are set up
    #[command(subcommand)]
    Server(ServerCommand),
    /// SSL certificates
    #[command(subcommand)]
    Cert(CertCommand),
    /// Certificate authorities you can use
    #[command(subcommand)]
    Ca(CaCommand),
    /// Tools for certificate files; nothing is sent to the server
    #[command(subcommand)]
    Tool(ToolCommand),
    /// Renew the certificates managed on this computer
    Renew(Renew),
    /// Private key requests waiting for approval in the web UI
    #[command(subcommand)]
    Request(RequestCommand),
    /// Teach AI agents to use cvcli
    #[command(subcommand)]
    Skill(SkillCommand),
    /// Your recent operations
    Audit {
        /// How many
        #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..=100))]
        limit: u32,
    },
    /// Set up completion with the Tab key
    Completion {
        /// Your shell, when it is not the one in use
        #[arg(value_enum)]
        shell: Option<Shell>,
        /// Change the configuration of the shell instead of printing the script
        #[arg(long)]
        install: bool,
    },
}

#[derive(Args)]
pub struct Login {
    /// Address of the server; the current one by default
    address: Option<String>,
    /// Name for this server
    #[arg(long)]
    name: Option<String>,
    /// Show a code to enter on another device
    #[arg(long, conflicts_with = "token_stdin")]
    device: bool,
    /// Read an API token from standard input
    #[arg(long)]
    token_stdin: bool,
}

#[derive(Subcommand)]
pub enum ServerCommand {
    /// List the servers
    List,
    /// Use a server from now on
    Use {
        /// Name of the server
        #[arg(add = ArgValueCompleter::new(completion::servers))]
        name: String,
    },
    /// Forget a server and its credentials
    Remove {
        /// Name of the server
        #[arg(add = ArgValueCompleter::new(completion::servers))]
        name: String,
    },
}

#[derive(Subcommand)]
pub enum CertCommand {
    /// List your certificates, the most urgent first
    List {
        /// Search in names and UUIDs
        search: Option<String>,
        /// Only those that expire within this many days
        #[arg(long)]
        expiring: Option<i64>,
    },
    /// Show one certificate
    Show {
        /// Name, UUID or start of the UUID
        #[arg(add = ArgValueCompleter::new(completion::certs))]
        cert: String,
    },
    /// Issue a certificate
    Issue(Issue),
    /// Renew a certificate; it keeps its key and UUID
    Renew {
        /// Name, UUID or start of the UUID
        #[arg(add = ArgValueCompleter::new(completion::certs))]
        cert: String,
        /// Validity in days
        #[arg(long, default_value_t = 365, value_parser = clap::value_parser!(u32).range(1..=3650))]
        days: u32,
        /// Revoke the version that is replaced
        #[arg(long)]
        revoke_old: bool,
    },
    /// Write a certificate, its chain and its private key to files
    Export(Export),
    /// Issue, renew or only download, whatever is needed; made for CI
    Ensure(Ensure),
    /// Change the comment, which is the name shown in CertVault
    Comment {
        /// Name, UUID or start of the UUID
        #[arg(add = ArgValueCompleter::new(completion::certs))]
        cert: String,
        /// New comment
        comment: String,
    },
    /// Revoke a certificate; this cannot be undone
    Revoke {
        /// Name, UUID or start of the UUID
        #[arg(add = ArgValueCompleter::new(completion::certs))]
        cert: String,
        /// Why it is revoked
        #[arg(long, value_enum, default_value = "unspecified")]
        reason: Reason,
        /// Also revoke earlier versions, which have the same key
        #[arg(long)]
        all_versions: bool,
        /// Do not ask
        #[arg(long)]
        yes: bool,
    },
    /// Delete a certificate; this cannot be undone
    Delete {
        /// Name, UUID or start of the UUID
        #[arg(add = ArgValueCompleter::new(completion::certs))]
        cert: String,
        /// Also revoke it
        #[arg(long)]
        revoke: bool,
        /// Do not ask
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Args, Clone)]
pub struct Issue {
    /// Common name, usually the host name
    #[arg(long)]
    pub cn: String,
    /// Further host names, IP addresses, URIs or emails; the common name is included
    #[arg(long, value_delimiter = ',')]
    pub san: Vec<String>,
    /// Name or UUID of the CA; not needed when there is only one
    #[arg(long, add = ArgValueCompleter::new(completion::cas))]
    pub ca: Option<String>,
    /// Validity in days
    #[arg(long, default_value_t = 365, value_parser = clap::value_parser!(u32).range(1..=3650))]
    pub days: u32,
    /// Bits of the key. The algorithm is that of the CA
    #[arg(long)]
    pub key_size: Option<u32>,
    /// Name shown in CertVault; the common name by default
    #[arg(long)]
    pub comment: Option<String>,
    /// Write the certificate, the chain and the private key to this directory
    #[arg(long, value_hint = ValueHint::DirPath)]
    pub out: Option<PathBuf>,
    /// Format of the files; those without a password
    #[arg(long, value_enum, default_value = "pem", requires = "out")]
    pub format: Format,
}

#[derive(Args)]
pub struct Ensure {
    #[command(flatten)]
    issue: Issue,
    /// Renew when fewer days are left; a third of the validity by default
    #[arg(long)]
    renew_before: Option<i64>,
}

#[derive(Args)]
pub struct Export {
    /// Names, UUIDs or starts of UUIDs
    #[arg(required = true, num_args = 1..=20, add = ArgValueCompleter::new(completion::certs))]
    certs: Vec<String>,
    /// Directory to write to; several certificates get one each in it
    #[arg(long, default_value = ".", value_hint = ValueHint::DirPath)]
    out: PathBuf,
    /// Format of the files
    #[arg(long, value_enum, default_value = "pem")]
    format: Format,
    /// Read the password that protects the private key from this file
    #[arg(long, value_hint = ValueHint::FilePath)]
    password_file: Option<PathBuf>,
    /// Old encryption for Windows versions before 2019
    #[arg(long)]
    legacy: bool,
    /// Only the certificate and its chain
    #[arg(long)]
    no_key: bool,
    /// Confirm with the account password from standard input instead of the web UI
    #[arg(long, conflicts_with = "no_key")]
    password_stdin: bool,
    /// Print the request instead of waiting for the approval; go on with: cvcli request wait
    #[arg(long, conflicts_with_all = ["no_key", "password_stdin"])]
    no_wait: bool,
    /// Print to standard output, private key included. Do not use it where an AI reads along
    #[arg(long, conflicts_with_all = ["out", "no_wait", "json", "format"])]
    stdout: bool,
}

#[derive(Subcommand)]
pub enum RequestCommand {
    /// Wait for the approval and write the files
    Wait {
        /// ID of the request
        id: String,
    },
    /// Take a request back
    Cancel {
        /// ID of the request
        id: String,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Reason {
    Unspecified = 0,
    KeyCompromise = 1,
    AffiliationChanged = 3,
    Superseded = 4,
    CessationOfOperation = 5,
}

/// Options of every command
#[derive(Clone)]
pub struct Context {
    pub lang: Lang,
    pub json: bool,
    pub server: Option<String>,
    /// No animations
    pub still: bool,
}

/// Kept while a request is open, so another call can collect the keys
#[derive(Serialize, Deserialize)]
struct Pending {
    server: String,
    secret: String,
    /// UUID and directory of each certificate
    certs: Vec<(String, PathBuf)>,
    target: Target,
}

/// How exported files look
#[derive(Clone, Serialize, Deserialize)]
pub struct Target {
    pub format: Format,
    pub password_file: Option<PathBuf>,
    pub legacy: bool,
}

impl Target {
    pub fn of(format: Format) -> Self {
        Self { format, password_file: None, legacy: false }
    }
}

pub fn run(ctx: &Context, command: Command) -> Result<()> {
    match command {
        Command::Login(args) => sign_in(ctx, args),
        Command::Logout => {
            let client = ctx.client()?;
            // Forgotten here even when the server cannot be told
            let told = client.sign_out();
            config::remove_credential(&client.url)?;
            completion::forget(&client.url);
            ctx.done(json!({"server": client.url}), ctx.t("Signed out", "已退出登录"));
            told
        }
        Command::Status => status(ctx),
        Command::Server(c) => servers(ctx, c),
        Command::Cert(c) => certs(ctx, c),
        Command::Ca(c) => ca::run(ctx, c),
        Command::Tool(c) => tool::run(ctx, c),
        Command::Renew(args) => renew::run(ctx, args),
        Command::Request(RequestCommand::Wait { id }) => {
            let pending = load_pending(&id)?;
            let client = client_for(&pending.server)?;
            let recipient = Recipient::restore(&pending.secret)?;
            let ticket = client.ticket(&id)?;
            let password =
                password_for_file(ctx, pending.target.format, true, pending.target.password_file.as_deref())?;
            let keys = await_keys(ctx, &client, &recipient, &ticket)?;
            write_all(ctx, &client, &pending.certs, keys, &pending.target, password.as_deref())
        }
        Command::Request(RequestCommand::Cancel { id }) => {
            let pending = load_pending(&id)?;
            client_for(&pending.server)?.cancel(&id)?;
            forget_pending(&id);
            ctx.done(json!({"request": id, "status": "CANCELLED"}), ctx.t("Request cancelled", "请求已取消"));
            Ok(())
        }
        Command::Skill(c) => skill::run(ctx, c),
        Command::Audit { limit } => audit(ctx, limit),
        Command::Completion { shell, install } => complete(ctx, shell, install),
    }
}

impl Context {
    pub fn t(&self, en: &'static str, zh: &'static str) -> &'static str {
        self.lang.t(en, zh)
    }

    pub fn client(&self) -> Result<Client> {
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let url = match (&self.server, env("CVCLI_SERVER")) {
            (Some(s), _) => Config::load()?.server(Some(s))?.url,
            (None, Some(s)) => Config::load()?.server(Some(&s))?.url,
            (None, None) => Config::load()?.server(None)?.url,
        };
        client_for(&url)
    }

    pub fn print(&self, value: &Value) {
        out(&format!("{value:#}\n"));
    }

    /// The outcome of a change
    pub fn done(&self, value: Value, text: &str) {
        if self.json { self.print(&value) } else { style::success(text) }
    }

    pub fn date(&self, at: OffsetDateTime) -> String {
        date(at)
    }

    pub fn left(&self, at: OffsetDateTime) -> String {
        match (self.lang, days_left(at)) {
            (Lang::En, d) if d < 0 => format!("expired {}d ago", -d),
            (Lang::En, d) => format!("{d}d left"),
            (Lang::Zh, d) if d < 0 => format!("过期 {} 天", -d),
            (Lang::Zh, d) => format!("剩 {d} 天"),
        }
    }

    pub fn note(&self, text: &str) {
        if !self.json {
            style::success(text);
        }
    }

    pub fn role(&self, role: u8) -> &'static str {
        match role {
            1 => self.t("User", "用户"),
            2 => self.t("Admin", "管理员"),
            _ => self.t("Superadmin", "超级管理员"),
        }
    }

    /// Whether somebody can answer
    pub fn interactive(&self) -> bool {
        !self.json && std::io::stdin().is_terminal()
    }

    pub fn ask(&self, question: &str) -> Result<String> {
        eprint!("  {question} ");
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        Ok(answer.trim_end_matches(['\r', '\n']).to_string())
    }

    pub fn confirm(&self, question: &str, yes: bool) -> Result<()> {
        if yes {
            return Ok(());
        }
        if !std::io::stdin().is_terminal() {
            return Err(Error::new(
                Kind::Usage,
                tr!("This cannot be undone, so it has to be confirmed", "此操作无法撤销，需要确认"),
            )
            .hint(tr!("In scripts, add --yes", "在脚本中请加上 --yes")));
        }
        eprintln!("{} {}", style::err(Tone::Warn, "!"), style::err(Tone::Bold, question));
        let answer =
            self.ask(&format!("{} [y/N]", self.t("This cannot be undone. Continue?", "此操作无法撤销，继续吗？")))?;
        if matches!(answer.trim(), "y" | "Y" | "yes") {
            Ok(())
        } else {
            Err(Error::failed(tr!("Cancelled, nothing was changed", "已取消，没有做任何更改")))
        }
    }
}

pub fn client_for(url: &str) -> Result<Client> {
    let token = match (std::env::var("CVCLI_TOKEN"), std::env::var("CVCLI_TOKEN_FILE")) {
        (Ok(t), _) if !t.is_empty() => Some(t),
        (_, Ok(path)) if !path.is_empty() => {
            Some(std::fs::read_to_string(&path).map_err(|e| Error::from(e).context(&path))?)
        }
        _ => None,
    };
    if let Some(token) = token {
        let credential = Credential::Token { token: token.trim().to_string() };
        return Ok(Client::new(url.to_string(), Some(credential), false));
    }
    Ok(Client::new(url.to_string(), config::credential(url)?, true))
}

/// With an API token from a file
pub fn client_with(url: &str, token_file: &Path) -> Result<Client> {
    let token = std::fs::read_to_string(token_file).map_err(|e| Error::from(e).context(token_file.display()))?;
    Ok(Client::new(url.to_string(), Some(Credential::Token { token: token.trim().to_string() }), false))
}

/// The first line of a file
pub fn password_from(path: &Path) -> Result<String> {
    let text = std::fs::read_to_string(path).map_err(|e| Error::from(e).context(path.display()))?;
    let password = text.lines().next().unwrap_or_default().to_string();
    if password.is_empty() {
        return Err(Error::failed(tr!("The file with the password is empty", "密码文件是空的")).context(path.display()));
    }
    Ok(password)
}

/// The password of a protected file that is read
pub fn password_for_input(ctx: &Context, path: &Path) -> Result<String> {
    if let Some(p) = std::env::var("CVCLI_FILE_PASSWORD").ok().filter(|p| !p.is_empty()) {
        return Ok(p);
    }
    if !ctx.interactive() {
        return Err(Error::new(Kind::Usage, tr!("The file is protected with a password", "文件受密码保护"))
            .hint(tr!("Set CVCLI_FILE_PASSWORD", "请设置 CVCLI_FILE_PASSWORD")));
    }
    let name = path.display();
    Ok(rpassword::prompt_password(tr!("Password of {name}: ", "{name} 的密码："))?)
}

/// The password for a private key that is written: from a file, asked for, or none when the format allows it
pub fn password_for_file(ctx: &Context, format: Format, has_key: bool, file: Option<&Path>) -> Result<Option<String>> {
    if let Some(path) = file {
        return password_from(path).map(Some);
    }
    if !has_key || !format.needs_password() {
        return Ok(None);
    }
    if !ctx.interactive() {
        return Err(Error::new(Kind::Usage, tr!("This format needs a password", "这种格式需要密码"))
            .hint(tr!("Put it into a file and add --password-file", "请把密码存入文件，并加上 --password-file")));
    }
    let password = rpassword::prompt_password(tr!("New password for the file: ", "为文件设置密码："))?;
    let again = rpassword::prompt_password(tr!("Again: ", "再输入一次："))?;
    if password.is_empty() || password != again {
        return Err(Error::new(Kind::Usage, tr!("The passwords are empty or differ", "密码为空，或两次输入不一致")));
    }
    Ok(Some(password))
}

/// In the time zone of this computer. It can only be found out while there is a single thread, so `main` asks first
pub fn local(at: OffsetDateTime) -> OffsetDateTime {
    static OFFSET: std::sync::OnceLock<time::UtcOffset> = std::sync::OnceLock::new();
    at.to_offset(*OFFSET.get_or_init(|| time::UtcOffset::current_local_offset().unwrap_or(time::UtcOffset::UTC)))
}

pub fn date(at: OffsetDateTime) -> String {
    let at = local(at);
    format!("{:04}-{:02}-{:02}", at.year(), at.month() as u8, at.day())
}

pub fn days_left(at: OffsetDateTime) -> i64 {
    (at - OffsetDateTime::now_utc()).whole_seconds().div_euclid(86_400)
}

fn state(cert: &Cert) -> &'static str {
    match days_left(cert.not_after) {
        _ if cert.revoked_at.is_some() => "revoked",
        d if d < 0 => "expired",
        d if d < 30 => "expiring",
        _ => "valid",
    }
}

fn cert_tone(state: &str) -> Tone {
    match state {
        "revoked" | "expired" => Tone::Bad,
        "expiring" => Tone::Warn,
        _ => Tone::Good,
    }
}

/// `2027-03-28  剩 90 天`, the second part in the tone of the state
pub fn expiry(ctx: &Context, at: OffsetDateTime, tone: Tone) -> [Cell; 2] {
    [cell(Tone::Plain, ctx.date(at)), cell(if tone == Tone::Good { Tone::Faint } else { tone }, ctx.left(at))]
}

pub fn head(titles: &[&str]) -> Vec<Cell> {
    titles.iter().map(|t| cell(Tone::Faint, *t)).collect()
}

pub fn short(uuid: &str) -> Cell {
    cell(Tone::Faint, &uuid[..8.min(uuid.len())])
}

/// Name and state above the facts of one thing
pub fn title(name: &str, state: &str, tone: Tone) {
    out(&format!("\n  {}  {}\n\n", style::out(Tone::Bold, name), style::out(tone, &format!("● {state}"))));
}

/// The part of the validity that is left
pub fn life(from: OffsetDateTime, to: OffsetDateTime) -> f64 {
    let total = (to - from).as_seconds_f64();
    if total <= 0.0 { 0.0 } else { (to - OffsetDateTime::now_utc()).as_seconds_f64() / total }
}

// ---- servers and sign-in ----

fn sign_in(ctx: &Context, args: Login) -> Result<()> {
    let mut config = Config::load()?;
    let url = match &args.address {
        Some(a) => config.servers.get(a).map_or_else(|| config::normalize(a), |s| Ok(s.url.clone()))?,
        None => config.server(ctx.server.as_deref())?.url,
    };
    let anonymous = Client::new(url.clone(), None, false);
    let credential = if args.token_stdin {
        let mut token = String::new();
        std::io::stdin().read_to_string(&mut token)?;
        Credential::Token { token: token.trim().to_string() }
    } else if args.device || !login::has_browser() {
        login::device(&anonymous, |d| {
            eprintln!(
                "{}\n\n  {}\n",
                ctx.t("Open this page on any device and enter the code:", "在任意设备上打开这个页面，并输入代码："),
                style::err(Tone::Accent, &d.verification_uri)
            );
            code_panel(ctx.t("Code", "代码"), &d.user_code);
            if let Some(url) = &d.verification_uri_complete {
                eprintln!("\n{} {url}", style::err(Tone::Faint, ctx.t("Or open directly:", "或直接打开：")));
            }
        })?
    } else {
        login::browser(&anonymous, |url| {
            login::open_browser(url);
            eprintln!(
                "{}\n\n  {}\n",
                ctx.t("Sign in with your browser. If it does not open:", "请在浏览器中登录。没有自动打开时，请访问："),
                style::err(Tone::Accent, url)
            );
        })?
    };
    let (name, profile, store) = keep(&mut config, args.name.as_deref(), &url, &credential)?;
    if store == Store::File && !ctx.json {
        let path = config::dir()?.join("credentials.toml");
        eprintln!(
            "{}",
            style::err(
                Tone::Faint,
                &format!(
                    "{} {}",
                    ctx.t("No system keyring; the credentials are in", "没有系统钥匙串，凭据保存在"),
                    path.display()
                )
            )
        );
    }
    let text = match ctx.lang {
        Lang::En => format!("Signed in to {name} as {}", profile.username),
        Lang::Zh => format!("已登录 {name}，账户 {}", profile.username),
    };
    ctx.done(json!({"server": name, "url": url, "username": profile.username, "role": profile.role}), &text);
    if !ctx.json {
        style::tip(&tr!("Next: `cvcli cert list`", "接下来可以试试：`cvcli cert list`"));
        if completion::Shell::current().is_some() {
            style::tip(&tr!(
                "Completion with Tab: `cvcli completion --install`",
                "启用 Tab 补全：`cvcli completion --install`"
            ));
        }
    }
    Ok(())
}

/// Tries new credentials and keeps them, with the server as the current one
pub fn keep(
    config: &mut Config,
    name: Option<&str>,
    url: &str,
    credential: &Credential,
) -> Result<(String, Profile, Store)> {
    let profile = Client::new(url.to_string(), Some(credential.clone()), false).profile()?;
    let store = config::save_credential(url, credential)?;
    let name = config.add(name, url)?;
    config.save()?;
    Ok((name, profile, store))
}

/// As in the web UI: blue for admins and red for superadmins
pub fn role_tone(role: u8) -> Tone {
    match role {
        1 => Tone::Faint,
        2 => Tone::Accent,
        _ => Tone::Bad,
    }
}

fn status(ctx: &Context) -> Result<()> {
    let client = ctx.client()?;
    let profile = client.profile()?;
    let version = client.version()?;
    if ctx.json {
        ctx.print(&json!({"url": client.url, "version": version, "username": profile.username, "role": profile.role}));
        return Ok(());
    }
    let (role, tone) = (ctx.role(profile.role), role_tone(profile.role));
    out("\n");
    style::facts(&[
        (
            ctx.t("Server", "服务器"),
            format!("{}  {}", style::out(Tone::Accent, &client.url), style::out(Tone::Faint, &version)),
        ),
        (
            ctx.t("Account", "账户"),
            format!("{}  {}", style::out(Tone::Bold, &profile.username), style::out(tone, role)),
        ),
        (
            ctx.t("Sign-in", "登录方式"),
            (if client.uses_token() { ctx.t("API token", "API 令牌") } else { ctx.t("Browser", "浏览器登录") }).into(),
        ),
    ]);
    out("\n");
    Ok(())
}

fn servers(ctx: &Context, command: ServerCommand) -> Result<()> {
    let mut config = Config::load()?;
    let known = |c: &Config, name: &str| match c.servers.get(name) {
        Some(s) => Ok(s.url.clone()),
        None => Err(c.unknown(name)),
    };
    match command {
        ServerCommand::List if ctx.json => ctx.print(&json!(
            config
                .servers
                .iter()
                .map(|(n, s)| json!({"name": n, "url": s.url, "current": config.current.as_deref() == Some(n)}))
                .collect::<Vec<_>>()
        )),
        ServerCommand::List => {
            let mut rows = vec![head(&["", ctx.t("NAME", "名称"), ctx.t("ADDRESS", "地址")])];
            rows.extend(config.servers.iter().map(|(n, s)| {
                let current = config.current.as_deref() == Some(n);
                let (mark, tone) = if current { ("●", Tone::Bold) } else { (" ", Tone::Plain) };
                vec![cell(Tone::Good, mark), cell(tone, n), cell(Tone::Faint, &s.url)]
            }));
            if config.servers.is_empty() {
                style::tip(&tr!("No server yet: `cvcli login <address>`", "还没有服务器：`cvcli login <服务器地址>`"));
            } else {
                style::table(&rows, 1, &[]);
            }
        }
        ServerCommand::Use { name } => {
            let url = known(&config, &name)?;
            config.current = Some(name.clone());
            config.save()?;
            ctx.done(json!({"name": name, "url": url}), &tr!("Now using {name}", "当前服务器：{name}"));
        }
        ServerCommand::Remove { name } => {
            let url = known(&config, &name)?;
            config::remove_credential(&url)?;
            completion::forget(&url);
            config.servers.remove(&name);
            if config.current.as_deref() == Some(&name) {
                config.current = config.servers.keys().next().cloned();
            }
            config.save()?;
            ctx.done(json!({"name": name}), ctx.t("Server removed", "服务器已移除"));
        }
    }
    Ok(())
}

// ---- certificates ----

/// Exactly one item by UUID, start of the UUID, or name; never a guess
fn find<'a, T>(items: &'a [T], wanted: &str, uuid: fn(&T) -> &str, name: fn(&T) -> &str) -> Result<&'a T> {
    let lower = wanted.to_lowercase();
    if let Some(item) = items.iter().find(|i| uuid(i) == lower) {
        return Ok(item);
    }
    let named: Vec<&T> = items.iter().filter(|i| name(i).to_lowercase() == lower).collect();
    let matches = if named.is_empty() && lower.len() >= 4 {
        items.iter().filter(|i| uuid(i).starts_with(&lower)).collect()
    } else {
        named
    };
    match matches[..] {
        [one] => Ok(one),
        [] => {
            let error = Error::new(Kind::NotFound, tr!("Nothing is named \"{wanted}\"", "找不到“{wanted}”"));
            Err(match style::similar(wanted, items.iter().map(name)) {
                Some(near) => error.hint(tr!("Did you mean `{near}`?", "你是不是想找 `{near}`？")),
                None => error,
            })
        }
        _ => {
            let list: Vec<String> = matches.iter().map(|i| format!("{}  {}", uuid(i), name(i))).collect();
            let list = list.join("\n");
            Err(Error::new(
                Kind::Ambiguous,
                tr!("\"{wanted}\" matches several:\n{list}", "有多个匹配“{wanted}”的结果：\n{list}"),
            )
            .hint(tr!("Use the UUID, or the first characters of it", "请使用 UUID，或 UUID 的前几位")))
        }
    }
}

pub fn find_cert<'a>(certs: &'a [Cert], wanted: &str) -> Result<&'a Cert> {
    find(certs, wanted, |c| &c.uuid, |c| &c.comment)
        .map_err(|e| elsewhere(e, tr!("All certificates: `cvcli cert list`", "查看所有证书：`cvcli cert list`")))
}

pub fn find_ca<'a>(cas: &'a [Ca], wanted: &str) -> Result<&'a Ca> {
    find(cas, wanted, |c| &c.uuid, |c| &c.comment)
        .map_err(|e| elsewhere(e, tr!("All CAs: `cvcli ca list`", "查看所有 CA：`cvcli ca list`")))
}

/// A hint for errors that have none
fn elsewhere(e: Error, hint: String) -> Error {
    if e.hint.is_none() { e.hint(hint) } else { e }
}

fn cert_json(cert: &Cert) -> Value {
    let mut v = json!(cert);
    v["status"] = state(cert).into();
    v["daysLeft"] = days_left(cert.not_after).into();
    v
}

pub fn key_name(algorithm: &str, size: Option<u32>) -> String {
    match (algorithm, size) {
        ("EC", Some(n)) => format!("EC P-{n}"),
        ("RSA", Some(n)) => format!("RSA {n}"),
        _ => algorithm.to_string(),
    }
}

fn state_name(ctx: &Context, state: &str) -> &'static str {
    match state {
        "revoked" => ctx.t("revoked", "已吊销"),
        "expired" => ctx.t("expired", "已过期"),
        "expiring" => ctx.t("expiring", "即将到期"),
        _ => ctx.t("valid", "有效"),
    }
}

fn certs(ctx: &Context, command: CertCommand) -> Result<()> {
    let client = ctx.client()?;
    match command {
        CertCommand::List { search, expiring } => {
            let mut certs = client.certs(search.as_deref().unwrap_or(""))?;
            certs.retain(|c| expiring.is_none_or(|n| c.revoked_at.is_none() && days_left(c.not_after) <= n));
            certs.sort_by_key(|c| c.not_after);
            if ctx.json {
                ctx.print(&json!(certs.iter().map(cert_json).collect::<Vec<_>>()));
                return Ok(());
            }
            if certs.is_empty() {
                eprintln!("{}", ctx.t("No certificates found", "没有找到证书"));
                style::tip(&tr!(
                    "Issue one: `cvcli cert issue --cn <name>`",
                    "签发一张：`cvcli cert issue --cn <域名>`"
                ));
                return Ok(());
            }
            let mut rows = vec![head(&[
                "UUID",
                ctx.t("NAME", "名称"),
                ctx.t("KEY", "密钥"),
                ctx.t("STATUS", "状态"),
                ctx.t("EXPIRES", "到期"),
                ctx.t("LEFT", "剩余"),
            ])];
            rows.extend(certs.iter().map(|c| {
                let state = state(c);
                let tone = cert_tone(state);
                // The days left mean nothing once it is revoked
                let [date, left] = expiry(ctx, c.not_after, if state == "revoked" { Tone::Good } else { tone });
                vec![
                    short(&c.uuid),
                    cell(Tone::Bold, &c.comment),
                    cell(Tone::Faint, key_name(&c.algorithm, c.key_size)),
                    cell(tone, format!("● {}", state_name(ctx, state))),
                    date,
                    left,
                ]
            }));
            style::table(&rows, 1, &[2, 4, 0]);
            let urgent = certs.iter().filter(|c| state(c) == "expiring").count();
            if urgent > 0 && std::io::stdout().is_terminal() {
                let text = tr!(
                    "{urgent} expiring soon. Renew with `cvcli cert renew <name>`",
                    "{urgent} 张即将到期，续期：`cvcli cert renew <名称>`"
                );
                eprintln!();
                style::tip(&text);
            }
            Ok(())
        }
        CertCommand::Show { cert } => {
            let all = client.certs("")?;
            let cert = find_cert(&all, &cert)?;
            let info = x509::read(&client.pem("ssl", &cert.uuid, false, false)?)?;
            if ctx.json {
                let mut v = cert_json(cert);
                v["names"] = json!(info.names);
                ctx.print(&v);
                return Ok(());
            }
            let cas = client.cas()?;
            let ca = cas.iter().find(|c| c.uuid == cert.ca_uuid).map_or(&cert.ca_uuid, |c| &c.comment);
            let state = state(cert);
            let tone = cert_tone(state);
            title(&cert.comment, state_name(ctx, state), tone);
            style::facts(&[
                ("UUID", cert.uuid.clone()),
                (ctx.t("Issuer", "签发 CA"), ca.clone()),
                (ctx.t("Key", "密钥"), key_name(&cert.algorithm, cert.key_size)),
                (ctx.t("Names", "备用名称"), info.names.join(ctx.t(", ", "、"))),
                (ctx.t("Valid", "有效期"), format!("{} – {}", ctx.date(cert.not_before), ctx.date(cert.not_after))),
                (
                    "",
                    format!(
                        "{}  {}",
                        style::meter(life(cert.not_before, cert.not_after), tone),
                        style::out(tone, &ctx.left(cert.not_after))
                    ),
                ),
            ]);
            out("\n");
            Ok(())
        }
        CertCommand::Issue(args) => issue(ctx, &client, args),
        CertCommand::Ensure(args) => ensure(ctx, &client, args),
        CertCommand::Export(args) => export(ctx, &client, args),
        CertCommand::Renew { cert, days, revoke_old } => {
            let all = client.certs("")?;
            let cert = find_cert(&all, &cert)?;
            let renewed = client.renew(&cert.uuid, days, revoke_old)?;
            let text = match ctx.lang {
                Lang::En => format!("{} renewed until {}", cert.comment, ctx.date(renewed.not_after)),
                Lang::Zh => format!("{} 已续期至 {}", cert.comment, ctx.date(renewed.not_after)),
            };
            ctx.done(json!({"uuid": cert.uuid, "notAfter": rfc3339(renewed.not_after)}), &text);
            Ok(())
        }
        CertCommand::Comment { cert, comment } => {
            let all = client.certs("")?;
            let cert = find_cert(&all, &cert)?;
            client.comment(&cert.uuid, &comment)?;
            ctx.done(json!({"uuid": cert.uuid, "comment": comment}), ctx.t("Comment changed", "备注已修改"));
            Ok(())
        }
        CertCommand::Revoke { cert, reason, all_versions, yes } => {
            let all = client.certs("")?;
            let cert = find_cert(&all, &cert)?;
            ctx.confirm(&format!("{} {} ({})", ctx.t("Revoke", "吊销"), cert.comment, cert.uuid), yes)?;
            client.revoke(&cert.uuid, reason as u8, all_versions)?;
            ctx.done(json!({"uuid": cert.uuid, "status": "revoked"}), ctx.t("Certificate revoked", "证书已吊销"));
            Ok(())
        }
        CertCommand::Delete { cert, revoke, yes } => {
            let all = client.certs("")?;
            let cert = find_cert(&all, &cert)?;
            ctx.confirm(&format!("{} {} ({})", ctx.t("Delete", "删除"), cert.comment, cert.uuid), yes)?;
            client.delete(&cert.uuid, revoke.then_some(Reason::CessationOfOperation as u8))?;
            ctx.done(json!({"uuid": cert.uuid, "status": "deleted"}), ctx.t("Certificate deleted", "证书已删除"));
            Ok(())
        }
    }
}

pub fn rfc3339(at: OffsetDateTime) -> String {
    at.format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

/// Before names that are a whole subject, such as `CN=Example,O=Example Org`
pub const DIRECTORY_NAME: &str = "dirName:";

/// The type of a name from how it looks
fn san(value: &str) -> Value {
    if let Some(name) = value.strip_prefix(DIRECTORY_NAME) {
        return json!({"type": "DIRECTORY_NAME", "value": name});
    }
    if let Ok(ip) = value.parse::<std::net::Ipv6Addr>() {
        // The server knows only the long form
        let groups: Vec<String> = ip.segments().iter().map(|s| format!("{s:x}")).collect();
        return json!({"type": "IP_ADDRESS", "value": groups.join(":")});
    }
    let kind = if value.parse::<std::net::Ipv4Addr>().is_ok() {
        "IP_ADDRESS"
    } else if value.contains("://") {
        "URI"
    } else if value.contains('@') {
        "EMAIL"
    } else {
        "DNS_NAME"
    };
    json!({"type": kind, "value": value})
}

/// The common name and the others, without repeating any. A common name with spaces is not a host name.
fn all_names(cn: &str, others: &[String]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let cn = Some(cn.to_string()).filter(|c| !c.contains(' '));
    for name in cn.into_iter().chain(others.iter().map(|s| s.trim().to_string())) {
        if !name.is_empty() && !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// Issuing writes the files at once, without asking for a password
fn plain(format: Format) -> Result<()> {
    if !format.needs_password() {
        return Ok(());
    }
    Err(Error::new(
        Kind::Usage,
        tr!("This format needs a password and cannot be used here", "这种格式需要密码，不能在这里使用"),
    )
    .hint(tr!(
        "Export it afterwards: `cvcli cert export <name> --format pfx`",
        "请在签发后导出：`cvcli cert export <名称> --format pfx`"
    )))
}

fn choose_ca(client: &Client, wanted: Option<&str>) -> Result<Ca> {
    let cas: Vec<Ca> = client.cas()?.into_iter().filter(|c| c.available && c.revoked_at.is_none()).collect();
    match (wanted, &cas[..]) {
        (Some(w), _) => find_ca(&cas, w).cloned(),
        (None, [one]) => Ok(one.clone()),
        (None, []) => {
            Err(Error::new(Kind::NotFound, tr!("No CA is available to your account", "你的账户没有可用的 CA"))
                .hint(tr!("Ask an administrator to bind you to one", "请联系管理员为你绑定 CA")))
        }
        (None, _) => {
            let list: Vec<String> = cas.iter().map(|c| format!("{}  {}", c.uuid, c.comment)).collect();
            let list = list.join("\n");
            Err(Error::new(Kind::Ambiguous, tr!("There are several CAs:\n{list}", "有多个 CA 可用：\n{list}"))
                .hint(tr!("Choose one with --ca <name>", "请用 --ca <名称> 指定一个")))
        }
    }
}

impl Issue {
    /// The same certificate once more, with a new key
    pub fn again(info: &x509::Info, comment: &str, ca: &str, days: u32, key_size: Option<u32>) -> Self {
        Self {
            cn: info.common_name.clone(),
            san: info.names.clone(),
            ca: Some(ca.to_string()),
            days,
            key_size,
            comment: Some(comment.to_string()),
            out: None,
            format: Format::Pem,
        }
    }
}

/// `args.ca` must be the UUID here
pub fn issue_like(client: &Client, args: &Issue, subject: &x509::Subject, algorithm: &str) -> Result<Issued> {
    let size = args.key_size.unwrap_or(if algorithm == "RSA" { 2048 } else { 256 });
    let names: Vec<Value> = all_names(&args.cn, &args.san).iter().map(|n| san(n)).collect();
    client.issue(json!({
        "caUuid": args.ca,
        "algorithm": algorithm,
        "keySize": size,
        "commonName": args.cn,
        "subjectAltNames": names,
        "expiry": args.days,
        "comment": args.comment.as_deref().unwrap_or(&args.cn),
        "country": subject.country,
        "province": subject.province,
        "city": subject.city,
        "organization": subject.organization,
        "organizationalUnit": subject.unit,
    }))
}

/// Issues and, with `out`, writes the files: the private key is only sent this once without an approval
pub fn request(client: &Client, args: &Issue, ca: &Ca) -> Result<(String, OffsetDateTime, Vec<PathBuf>)> {
    if let Some(dir) = &args.out {
        // Before issuing, so the key is not lost to a directory that cannot be written
        std::fs::create_dir_all(dir).map_err(|e| Error::from(e).context(dir.display()))?;
        tempfile::tempfile_in(dir).map_err(|e| Error::from(e).context(dir.display()))?;
    }
    let subject = x509::read(&client.pem("ca", &ca.uuid, false, false)?)?.subject;
    let issued = issue_like(client, &Issue { ca: Some(ca.uuid.clone()), ..args.clone() }, &subject, &ca.algorithm)?;
    let mut files = Vec::new();
    if let Some(dir) = &args.out {
        let key = issued.privkey.as_deref().map(crate::api::decode).transpose()?;
        files = write_files(client, &issued.uuid, dir, key.as_deref(), &Target::of(args.format), None)?;
    }
    Ok((issued.uuid, issued.not_after, files))
}

fn issue(ctx: &Context, client: &Client, args: Issue) -> Result<()> {
    plain(args.format)?;
    let ca = choose_ca(client, args.ca.as_deref())?;
    let (uuid, not_after, files) = request(client, &args, &ca)?;
    let text = match ctx.lang {
        Lang::En => format!("{} issued by {}, valid until {}\n  {uuid}", args.cn, ca.comment, ctx.date(not_after)),
        Lang::Zh => format!("{} 已由 {} 签发，有效期至 {}\n  {uuid}", args.cn, ca.comment, ctx.date(not_after)),
    };
    ctx.done(json!({"uuid": uuid, "notAfter": rfc3339(not_after), "files": files}), &text);
    list_files(ctx, &files);
    Ok(())
}

fn ensure(ctx: &Context, client: &Client, args: Ensure) -> Result<()> {
    plain(args.issue.format)?;
    let ca = choose_ca(client, args.issue.ca.as_deref())?;
    let name = args.issue.comment.as_deref().unwrap_or(&args.issue.cn);
    let wanted = all_names(&args.issue.cn, &args.issue.san);
    let mut fits: Vec<Cert> = client
        .certs("")?
        .into_iter()
        .filter(|c| c.comment == name && c.ca_uuid == ca.uuid && c.revoked_at.is_none())
        .collect();
    fits.sort_by_key(|c| std::cmp::Reverse(c.not_after));
    let mut found = None;
    for cert in fits {
        let info = x509::read(&client.pem("ssl", &cert.uuid, false, false)?)?;
        if wanted.iter().all(|n| info.names.iter().any(|m| m.eq_ignore_ascii_case(n))) {
            found = Some((cert, info.public_key));
            break;
        }
    }
    let Some((cert, public_key)) = found else {
        let (uuid, not_after, files) = request(client, &args.issue, &ca)?;
        ctx.done(
            json!({"action": "issued", "uuid": uuid, "notAfter": rfc3339(not_after), "files": files}),
            ctx.t("Certificate issued", "证书已签发"),
        );
        list_files(ctx, &files);
        return Ok(());
    };
    let limit = args.renew_before.unwrap_or((cert.not_after - cert.not_before).whole_days() / 3);
    let (mut action, mut not_after) = ("unchanged", cert.not_after);
    if days_left(cert.not_after) < limit {
        not_after = client.renew(&cert.uuid, args.issue.days, false)?.not_after;
        action = "renewed";
    }
    let mut files = Vec::new();
    if let Some(dir) = &args.issue.out {
        let key = if has_key(dir, args.issue.format, &public_key) {
            None
        } else {
            let certs = [(cert.uuid.clone(), dir.clone())];
            keys_for(ctx, client, &certs)?.into_iter().next().map(|k| k.1)
        };
        files = write_files(client, &cert.uuid, dir, key.as_deref(), &Target::of(args.issue.format), None)?;
    }
    let text = match action {
        "renewed" => ctx.t("Certificate renewed", "证书已续期"),
        _ => ctx.t("Certificate is still valid", "证书仍然有效"),
    };
    ctx.done(json!({"action": action, "uuid": cert.uuid, "notAfter": rfc3339(not_after), "files": files}), text);
    list_files(ctx, &files);
    Ok(())
}

/// Whether the directory already has the private key of a certificate
fn has_key(dir: &Path, format: Format, public_key: &[u8]) -> bool {
    let name = match format {
        Format::Haproxy => "haproxy.pem",
        Format::Der => "privkey.der",
        Format::P7b => return true,
        _ => "privkey.pem",
    };
    let Ok(data) = std::fs::read(dir.join(name)) else { return false };
    let key = Key::from_pem(&String::from_utf8_lossy(&data)).or_else(|| Key::from_der(&data));
    // HAProxy has key and certificate in one file, which is written anew
    format != Format::Haproxy && key.and_then(|k| k.public).as_deref() == Some(public_key)
}

// ---- export ----

pub fn write_files(
    client: &Client,
    uuid: &str,
    dir: &Path,
    key: Option<&[u8]>,
    target: &Target,
    password: Option<&str>,
) -> Result<Vec<PathBuf>> {
    let mut chain = bundle::certs(&client.pem("ssl", uuid, true, target.format.needs_root())?);
    let last_is_root = chain.len() > 1 && chain.last().is_some_and(|c| bundle::self_signed(c));
    let root = if last_is_root { chain.pop() } else { None };
    let unknown = || Error::failed(tr!("The server sent an unknown private key", "服务器返回了无法识别的私钥"));
    let key = key.map(|k| Key::from_pem(&String::from_utf8_lossy(k)).ok_or_else(unknown)).transpose()?;
    let content = Content {
        chain: &chain,
        root: root.as_deref(),
        key: key.as_ref(),
        password,
        legacy: target.legacy,
        identifier: &formats::apple_identifier(&client.url, uuid),
    };
    let mut files = Vec::new();
    for file in formats::files(target.format, &content)? {
        let path = dir.join(file.name);
        files::write(&path, &file.content, file.mode)?;
        files.push(path);
    }
    Ok(files)
}

pub fn list_files(ctx: &Context, files: &[PathBuf]) {
    if !ctx.json {
        for f in files {
            let name = f.file_name().unwrap_or_default().to_string_lossy();
            let path = f.display().to_string();
            // Secret files stand out; piped, the plain path is left
            let secret = ["privkey.pem", "privkey.der", "haproxy.pem"].contains(&&*name)
                || [".pfx", ".p12", ".mobileconfig"].iter().any(|e| name.ends_with(e));
            out(&style::out(if secret { Tone::Warn } else { Tone::Plain }, &path));
            out("\n");
        }
    }
}

pub type Keys = Vec<(String, Vec<u8>)>;

fn write_all(
    ctx: &Context,
    client: &Client,
    certs: &[(String, PathBuf)],
    keys: Keys,
    target: &Target,
    password: Option<&str>,
) -> Result<()> {
    let mut results = Vec::new();
    let mut files = Vec::new();
    for (uuid, dir) in certs {
        let key = keys.iter().find(|k| &k.0 == uuid).map(|k| &k.1[..]);
        let written = write_files(client, uuid, dir, key, target, password)?;
        results.push(json!({"uuid": uuid, "files": written}));
        files.extend(written);
    }
    ctx.done(json!(results), ctx.t("Exported", "已导出"));
    list_files(ctx, &files);
    if let ([(_, dir)], false, true) = (certs, ctx.json, std::io::stderr().is_terminal()) {
        let dir = std::path::absolute(dir).unwrap_or_else(|_| dir.clone());
        if let Some(usage) = target.format.usage(&dir) {
            eprintln!("\n{}", style::err(Tone::Faint, &usage));
        }
    }
    Ok(())
}

fn export(ctx: &Context, client: &Client, args: Export) -> Result<()> {
    let all = client.certs("")?;
    let mut certs: Vec<(String, PathBuf)> = Vec::new();
    for wanted in &args.certs {
        let cert = find_cert(&all, wanted)?;
        // The UUID, because names can be the same or contain anything
        let dir = if args.certs.len() > 1 { args.out.join(&cert.uuid) } else { args.out.clone() };
        if !certs.iter().any(|c| c.0 == cert.uuid) {
            certs.push((cert.uuid.clone(), dir));
        }
    }
    if args.legacy && !args.format.needs_password() {
        return Err(Error::new(Kind::Usage, tr!("--legacy is only for PFX files", "--legacy 只能用于 PFX 文件")));
    }
    let absolute = |p: &PathBuf| std::path::absolute(p).unwrap_or_else(|_| p.clone());
    let target =
        Target { format: args.format, password_file: args.password_file.as_ref().map(absolute), legacy: args.legacy };
    let with_key = !args.no_key && args.format.has_key();
    if args.no_wait && with_key {
        if args.format.needs_password() && args.password_file.is_none() {
            return Err(Error::new(Kind::Usage, tr!("This format needs a password", "这种格式需要密码"))
                .hint(tr!("Put it into a file and add --password-file", "请把密码存入文件，并加上 --password-file")));
        }
        let (ticket, recipient) = ask(client, &certs, &target)?;
        let value = json!({
            "request": ticket.uuid,
            "status": ticket.status,
            "code": recipient.code(&ticket.uuid),
            "url": ticket.url,
            "expiresAt": rfc3339(ticket.expires_at),
            "next": format!("cvcli request wait {}", ticket.uuid),
        });
        if ctx.json {
            ctx.print(&value);
        } else {
            show_request(ctx, &ticket, &recipient);
            out(&format!("cvcli request wait {}\n", ticket.uuid));
        }
        return Ok(());
    }
    // Asked for before the approval, so nobody waits in vain
    let password = password_for_file(ctx, args.format, with_key, args.password_file.as_deref())?;
    let keys = if !with_key {
        Vec::new()
    } else if args.password_stdin {
        let mut password = String::new();
        std::io::stdin().read_line(&mut password)?;
        let password = password.trim_end_matches(['\r', '\n']);
        certs.iter().map(|(u, _)| Ok((u.clone(), client.privkey(u, password)?))).collect::<Result<_>>()?
    } else {
        keys_for(ctx, client, &certs)?
    };
    if args.stdout {
        for (uuid, _) in &certs {
            if let Some((_, key)) = keys.iter().find(|k| &k.0 == uuid) {
                out(&String::from_utf8_lossy(key));
            }
            out(&client.pem("ssl", uuid, true, false)?);
        }
        return Ok(());
    }
    write_all(ctx, client, &certs, keys, &target, password.as_deref())
}

fn ask(client: &Client, certs: &[(String, PathBuf)], target: &Target) -> Result<(Ticket, Recipient)> {
    let recipient = Recipient::new();
    let uuids: Vec<String> = certs.iter().map(|c| c.0.clone()).collect();
    let ticket = client.ask(&recipient, &uuids, host_name())?;
    let absolute = |p: &PathBuf| std::path::absolute(p).unwrap_or_else(|_| p.clone());
    let pending = Pending {
        server: client.url.clone(),
        secret: recipient.secret(),
        certs: certs.iter().map(|(u, d)| (u.clone(), absolute(d))).collect(),
        target: target.clone(),
    };
    let path = pending_path(&ticket.uuid)?;
    files::private_dir(path.parent().expect("inside the configuration"))?;
    files::write(&path, json!(pending).to_string().as_bytes(), files::SECRET)?;
    Ok((ticket, recipient))
}

/// Without anyone when the token may, else approved in the web UI
pub fn keys_for(ctx: &Context, client: &Client, certs: &[(String, PathBuf)]) -> Result<Keys> {
    let show = |ticket: &Ticket, recipient: &Recipient| {
        show_request(ctx, ticket, recipient);
        if login::has_browser() && std::io::stderr().is_terminal() {
            login::open_browser(&ticket.url);
        }
    };
    fetch_keys(client, certs, &Target::of(Format::Pem), show, spinner(ctx))
}

/// `show` presents a request that needs an approval; `pause` waits before the next look at it, `false` takes it back
pub fn fetch_keys(
    client: &Client,
    certs: &[(String, PathBuf)],
    target: &Target,
    show: impl FnOnce(&Ticket, &Recipient),
    pause: impl FnMut(&Ticket) -> bool,
) -> Result<Keys> {
    let mut first = None;
    if client.uses_token() {
        let keys: Result<Keys> = certs.iter().map(|(u, _)| Ok((u.clone(), client.privkey_unattended(u)?))).collect();
        match keys {
            // The token may still ask for an approval. If it may not either, the first refusal says more, unless it
            // is about the permission itself.
            Err(e) if e.kind == Kind::Denied => first = Some(e).filter(|e| !e.message.contains("unattended")),
            other => return other,
        }
    }
    let (ticket, recipient) =
        ask(client, certs, target).map_err(|e| first.filter(|_| e.kind == Kind::Denied).unwrap_or(e))?;
    show(&ticket, &recipient);
    poll_keys(client, &recipient, &ticket, pause)
}

fn show_request(ctx: &Context, ticket: &Ticket, recipient: &Recipient) {
    eprintln!(
        "{}\n\n  {}\n",
        ctx.t("Approve the export in the web UI:", "请在网页中批准导出："),
        style::err(Tone::Accent, &ticket.url)
    );
    code_panel(ctx.t("Code", "校验码"), &recipient.code(&ticket.uuid));
    let same = ctx.t("Approve only if the web page shows the same code", "网页中的校验码与此相同时才能批准");
    eprintln!("  {}\n", style::err(Tone::Faint, same));
}

fn code_panel(label: &str, code: &str) {
    style::panel(&[vec![cell(Tone::Faint, label), cell(Tone::Plain, "  "), cell(Tone::Bold, code)]]);
}

/// Two seconds of a spinner with the time that is left
fn spinner(ctx: &Context) -> impl FnMut(&Ticket) -> bool {
    let live = std::io::stderr().is_terminal() && !ctx.json;
    let (still, text) = (ctx.still, ctx.t("Waiting for your approval", "等待你的批准"));
    let mut frame = 0;
    move |ticket| {
        for _ in 0..20 {
            if live {
                const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
                let left = (ticket.expires_at - OffsetDateTime::now_utc()).whole_seconds().max(0);
                let mark = if still { "…" } else { SPINNER[frame % SPINNER.len()] };
                let time = style::err(Tone::Faint, &format!("{}:{:02}", left / 60, left % 60));
                eprint!("\r  {} {text} {time} ", style::err(Tone::Accent, mark));
                frame += 1;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if live {
            eprint!("\r\x1b[K");
        }
        true
    }
}

fn await_keys(ctx: &Context, client: &Client, recipient: &Recipient, ticket: &Ticket) -> Result<Keys> {
    poll_keys(client, recipient, ticket, spinner(ctx))
}

fn poll_keys(
    client: &Client,
    recipient: &Recipient,
    ticket: &Ticket,
    mut pause: impl FnMut(&Ticket) -> bool,
) -> Result<Keys> {
    let mut status = ticket.status.clone();
    while status == "PENDING" {
        if !pause(ticket) {
            client.cancel(&ticket.uuid)?;
            status = "CANCELLED".into();
            break;
        }
        match client.ticket(&ticket.uuid) {
            Ok(t) => status = t.status,
            // A short interruption does not end the request
            Err(e) if e.kind == Kind::Network && ticket.expires_at > OffsetDateTime::now_utc() => {}
            Err(e) => return Err(e),
        }
    }
    if status == "APPROVED" {
        let keys = client.collect(recipient, &ticket.uuid)?;
        forget_pending(&ticket.uuid);
        return Ok(keys);
    }
    forget_pending(&ticket.uuid);
    let message = match status.as_str() {
        "REJECTED" => tr!("The export was rejected in the web UI", "导出请求在网页中被拒绝"),
        "CANCELLED" => tr!("The request was cancelled", "请求已取消"),
        "COLLECTED" => tr!("The private keys of this request were already collected", "这个请求的私钥已经领取过"),
        _ => tr!("Nobody approved the export in time", "没有在规定时间内批准"),
    };
    let error = Error::new(Kind::NotApproved, message);
    Err(if status == "REJECTED" {
        error
    } else {
        error.hint(tr!("Run the export again to make a new request", "重新运行导出命令即可发起新的请求"))
    })
}

fn pending_path(id: &str) -> Result<PathBuf> {
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        return Err(Error::new(Kind::Usage, tr!("Not the ID of a request: {id}", "这不是有效的请求编号：{id}")));
    }
    Ok(config::dir()?.join("requests").join(format!("{id}.json")))
}

fn load_pending(id: &str) -> Result<Pending> {
    let text = std::fs::read_to_string(pending_path(id)?).map_err(|_| {
        Error::new(
            Kind::NotFound,
            tr!("There is no open request {id} on this computer", "这台电脑上没有编号为 {id} 的待领取请求"),
        )
    })?;
    serde_json::from_str(&text).map_err(|e| Error::failed(e.to_string()))
}

fn forget_pending(id: &str) {
    if let Ok(path) = pending_path(id) {
        let _ = std::fs::remove_file(path);
    }
}

fn host_name() -> Option<String> {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // SAFETY: the buffer has the length given, and its last byte stays 0
        let ok = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len() - 1) } == 0;
        let end = buf.iter().position(|&b| b == 0)?;
        ok.then(|| String::from_utf8_lossy(&buf[..end]).into_owned())
    }
    #[cfg(not(unix))]
    std::env::var("COMPUTERNAME").ok()
}

// ---- activity ----

fn audit(ctx: &Context, limit: u32) -> Result<()> {
    let entries = ctx.client()?.activity(limit)?;
    if ctx.json {
        ctx.print(&json!(entries));
        return Ok(());
    }
    if entries.is_empty() {
        eprintln!("{}", ctx.t("No operations yet", "还没有操作记录"));
        return Ok(());
    }
    let mut rows = vec![head(&[
        ctx.t("TIME", "时间"),
        "",
        ctx.t("OPERATION", "操作"),
        ctx.t("TARGET", "对象"),
        ctx.t("CLIENT", "客户端"),
    ])];
    rows.extend(entries.iter().map(|e| {
        let at = local(e.time);
        let (tone, mark) = if e.success { (Tone::Good, "✓") } else { (Tone::Bad, "✗") };
        vec![
            cell(Tone::Faint, format!("{} {:02}:{:02}", ctx.date(e.time), at.hour(), at.minute())),
            cell(tone, mark),
            cell(Tone::Bold, actions::name(&e.action)),
            cell(Tone::Plain, e.target_name.clone().or(e.target_id.clone()).unwrap_or_default()),
            cell(Tone::Faint, e.client.clone().unwrap_or_default()),
        ]
    }));
    style::table(&rows, 3, &[4, 0]);
    Ok(())
}

fn complete(ctx: &Context, shell: Option<Shell>, install: bool) -> Result<()> {
    let Some(shell) = shell.or_else(Shell::current) else {
        return Err(Error::new(Kind::Usage, tr!("Your shell was not recognized", "无法识别你使用的 Shell"))
            .hint(tr!("Name it: `cvcli completion bash`", "请指定名称：`cvcli completion bash`")));
    };
    if install {
        let path = completion::install(shell)?;
        ctx.done(
            json!({"file": path}),
            &format!("{} {}", ctx.t("Completion is set up in", "补全已写入"), path.display()),
        );
        if !ctx.json {
            style::tip(&tr!("It works in every new terminal", "重新打开终端后生效"));
        }
        return Ok(());
    }
    out(&completion::script(shell)?);
    if std::io::stdout().is_terminal() {
        eprintln!();
        style::tip(&tr!("To set it up: `cvcli completion --install`", "自动设置：`cvcli completion --install`"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_one_or_explains() {
        let items = [("aaaa1111", "web"), ("aaaa2222", "mail"), ("bbbb3333", "web")];
        let f = |w: &str| find(&items, w, |i| i.0, |i| i.1).map(|i| i.0).map_err(|e| e.kind);
        assert_eq!(f("Mail"), Ok("aaaa2222"));
        assert_eq!(f("bbbb"), Ok("bbbb3333"));
        assert_eq!(f("AAAA1111"), Ok("aaaa1111"));
        assert_eq!(f("web"), Err(Kind::Ambiguous));
        assert_eq!(f("aaaa"), Err(Kind::Ambiguous));
        assert_eq!(f("aa"), Err(Kind::NotFound), "too short to be the start of a UUID");
    }

    #[test]
    fn recognizes_names() {
        for (v, kind) in [
            ("a.example", "DNS_NAME"),
            ("*.a.example", "DNS_NAME"),
            ("10.0.0.1", "IP_ADDRESS"),
            ("::1", "IP_ADDRESS"),
            ("https://a.example", "URI"),
            ("dirName:CN=a,O=b", "DIRECTORY_NAME"),
            ("me@a.example", "EMAIL"),
        ] {
            assert_eq!(san(v)["type"], kind, "{v}");
        }
        assert_eq!(all_names("a.example", &["b.example".into(), "a.example".into()]), ["a.example", "b.example"]);
        assert!(all_names("Build Server", &[]).is_empty());
    }

    #[test]
    fn request_ids_cannot_leave_the_directory() {
        assert!(pending_path("../../etc/passwd").is_err());
        assert!(pending_path("").is_err());
    }
}
