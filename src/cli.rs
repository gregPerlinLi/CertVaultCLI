//! The commands. Results go to stdout, everything meant for people watching to stderr.

use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use unicode_width::UnicodeWidthStr;

use crate::api::{Ca, Cert, Client, Ticket};
use crate::app::Lang;
use crate::config::{self, Config, Credential, Store};
use crate::error::{Error, Kind, Result};
use crate::files;
use crate::login;
use crate::seal::Recipient;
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
    /// Private key requests waiting for approval in the web UI
    #[command(subcommand)]
    Request(RequestCommand),
    /// Your recent operations
    Audit {
        #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..=100))]
        limit: u32,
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
    Use { name: String },
    /// Forget a server and its credentials
    Remove { name: String },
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
    Show { cert: String },
    /// Issue a certificate
    Issue(Issue),
    /// Renew a certificate; it keeps its key and UUID
    Renew {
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
    Comment { cert: String, comment: String },
    /// Revoke a certificate; this cannot be undone
    Revoke {
        cert: String,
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
        cert: String,
        /// Also revoke it
        #[arg(long)]
        revoke: bool,
        /// Do not ask
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Args)]
pub struct Issue {
    /// Common name, usually the host name
    #[arg(long)]
    cn: String,
    /// Further host names, IP addresses, URIs or emails; the common name is included
    #[arg(long, value_delimiter = ',')]
    san: Vec<String>,
    /// Name or UUID of the CA; not needed when there is only one
    #[arg(long)]
    ca: Option<String>,
    /// Validity in days
    #[arg(long, default_value_t = 365, value_parser = clap::value_parser!(u32).range(1..=3650))]
    days: u32,
    /// Bits of the key. The algorithm is that of the CA
    #[arg(long)]
    key_size: Option<u32>,
    /// Name shown in CertVault; the common name by default
    #[arg(long)]
    comment: Option<String>,
    /// Write the certificate, the chain and the private key to this directory
    #[arg(long)]
    out: Option<PathBuf>,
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
    /// UUID, the start of one, or the name shown in CertVault
    #[arg(required = true, num_args = 1..=20)]
    certs: Vec<String>,
    /// Directory to write to; several certificates get one each in it
    #[arg(long, default_value = ".")]
    out: PathBuf,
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
    #[arg(long, conflicts_with_all = ["out", "no_wait", "json"])]
    stdout: bool,
}

#[derive(Subcommand)]
pub enum CaCommand {
    /// List the CAs
    List,
    /// Show one CA
    Show { ca: String },
    /// Write the certificate of a CA to a file, or print it
    Export {
        ca: String,
        /// With the CAs above it, root included
        #[arg(long)]
        chain: bool,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub enum RequestCommand {
    /// Wait for the approval and write the files
    Wait { id: String },
    /// Take a request back
    Cancel { id: String },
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
pub struct Context {
    pub lang: Lang,
    pub json: bool,
    pub server: Option<String>,
}

/// Kept while a request is open, so another call can collect the keys
#[derive(Serialize, Deserialize)]
struct Pending {
    server: String,
    secret: String,
    /// UUID and directory of each certificate
    certs: Vec<(String, PathBuf)>,
}

pub fn run(ctx: &Context, command: Command) -> Result<()> {
    match command {
        Command::Login(args) => sign_in(ctx, args),
        Command::Logout => {
            let client = ctx.client()?;
            // Forgotten here even when the server cannot be told
            let told = client.sign_out();
            config::remove_credential(&client.url)?;
            ctx.done(json!({"server": client.url}), ctx.t("Signed out", "已退出登录"));
            told
        }
        Command::Status => status(ctx),
        Command::Server(c) => servers(ctx, c),
        Command::Cert(c) => certs(ctx, c),
        Command::Ca(c) => cas(ctx, c),
        Command::Request(RequestCommand::Wait { id }) => {
            let pending = load_pending(&id)?;
            let client = client_for(&pending.server)?;
            let recipient = Recipient::restore(&pending.secret)?;
            let ticket = client.ticket(&id)?;
            let keys = await_keys(ctx, &client, &recipient, &ticket)?;
            write_all(ctx, &client, &pending.certs, keys)
        }
        Command::Request(RequestCommand::Cancel { id }) => {
            let pending = load_pending(&id)?;
            client_for(&pending.server)?.cancel(&id)?;
            forget_pending(&id);
            ctx.done(json!({"request": id, "status": "CANCELLED"}), ctx.t("Request cancelled", "请求已取消"));
            Ok(())
        }
        Command::Audit { limit } => audit(ctx, limit),
    }
}

impl Context {
    fn t(&self, en: &'static str, zh: &'static str) -> &'static str {
        self.lang.t(en, zh)
    }

    fn client(&self) -> Result<Client> {
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let url = match (&self.server, env("CVCLI_SERVER")) {
            (Some(s), _) => Config::load()?.server(Some(s))?.url,
            (None, Some(s)) => Config::load()?.server(Some(&s))?.url,
            (None, None) => Config::load()?.server(None)?.url,
        };
        client_for(&url)
    }

    fn print(&self, value: &Value) {
        out(&format!("{value:#}\n"));
    }

    /// The outcome of a change
    fn done(&self, value: Value, text: &str) {
        if self.json { self.print(&value) } else { eprintln!("✓ {text}") }
    }

    fn date(&self, at: OffsetDateTime) -> String {
        let at = at.to_offset(time::UtcOffset::current_local_offset().unwrap_or(at.offset()));
        format!("{:04}-{:02}-{:02}", at.year(), at.month() as u8, at.day())
    }

    fn left(&self, at: OffsetDateTime) -> String {
        match (self.lang, days_left(at)) {
            (Lang::En, d) if d < 0 => format!("expired {}d ago", -d),
            (Lang::En, d) => format!("{d}d left"),
            (Lang::Zh, d) if d < 0 => format!("过期 {} 天", -d),
            (Lang::Zh, d) => format!("剩 {d} 天"),
        }
    }

    fn confirm(&self, question: &str, yes: bool) -> Result<()> {
        if yes {
            return Ok(());
        }
        if !std::io::stdin().is_terminal() {
            return Err(Error::new(Kind::Usage, "This cannot be undone. Add --yes to confirm"));
        }
        eprint!("{question} [y/N] ");
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if matches!(answer.trim(), "y" | "Y" | "yes") { Ok(()) } else { Err(Error::failed("Cancelled")) }
    }
}

/// A closed pipe, as with `| head`, is not worth a message
fn out(text: &str) {
    let _ = std::io::stdout().write_all(text.as_bytes());
}

fn client_for(url: &str) -> Result<Client> {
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

/// Columns as wide as needed; Chinese characters take two cells
fn table(rows: &[Vec<String>]) {
    let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
    let widths: Vec<usize> =
        (0..columns).map(|c| rows.iter().filter_map(|r| r.get(c)).map(|s| s.width()).max().unwrap_or(0)).collect();
    for row in rows {
        let mut line = String::new();
        for (c, cell) in row.iter().enumerate() {
            line.push_str(cell);
            line.push_str(&" ".repeat(widths[c] - cell.width() + 2));
        }
        out(&format!("{}\n", line.trim_end()));
    }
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
            eprintln!("{}\n\n  {}\n", ctx.t("Open this page on any device:", "在任意设备上打开："), d.verification_uri);
            eprintln!("{}  {}\n", ctx.t("and enter the code", "并输入代码"), d.user_code);
            if let Some(url) = &d.verification_uri_complete {
                eprintln!("{} {url}", ctx.t("or directly:", "或直接打开："));
            }
        })?
    } else {
        login::browser(&anonymous, |url| {
            login::open_browser(url);
            eprintln!("{}\n\n  {url}\n", ctx.t("Sign in with your browser. If it does not open:", "请在浏览器中登录。没有自动打开时，请访问："));
        })?
    };
    let client = Client::new(url.clone(), Some(credential.clone()), false);
    let profile = client.profile()?;
    let store = config::save_credential(&url, &credential)?;
    let name = config.add(args.name.as_deref(), &url)?;
    config.save()?;
    if store == Store::File && !ctx.json {
        let path = config::dir()?.join("credentials.toml");
        eprintln!("{} {}", ctx.t("No system keyring; the credentials are in", "没有系统钥匙串，凭据保存在"), path.display());
    }
    let text = match ctx.lang {
        Lang::En => format!("Signed in to {name} as {}", profile.username),
        Lang::Zh => format!("已登录 {name}，账户 {}", profile.username),
    };
    ctx.done(json!({"server": name, "url": url, "username": profile.username, "role": profile.role}), &text);
    Ok(())
}

fn status(ctx: &Context) -> Result<()> {
    let client = ctx.client()?;
    let profile = client.profile()?;
    let version = client.version()?;
    if ctx.json {
        ctx.print(&json!({"url": client.url, "version": version, "username": profile.username, "role": profile.role}));
        return Ok(());
    }
    let role = match profile.role {
        1 => ctx.t("User", "用户"),
        2 => ctx.t("Admin", "管理员"),
        _ => ctx.t("Superadmin", "超级管理员"),
    };
    table(&[
        vec![ctx.t("Server", "服务器").into(), format!("{} ({version})", client.url)],
        vec![ctx.t("Account", "账户").into(), format!("{} · {role}", profile.username)],
    ]);
    Ok(())
}

fn servers(ctx: &Context, command: ServerCommand) -> Result<()> {
    let mut config = Config::load()?;
    let known = |c: &Config, name: &str| match c.servers.get(name) {
        Some(s) => Ok(s.url.clone()),
        None => Err(Error::new(Kind::NotFound, format!("There is no server named {name}"))),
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
            let mark = |n: &str| if config.current.as_deref() == Some(n) { "●" } else { " " }.to_string();
            let rows: Vec<_> = config.servers.iter().map(|(n, s)| vec![mark(n), n.clone(), s.url.clone()]).collect();
            table(&rows);
        }
        ServerCommand::Use { name } => {
            let url = known(&config, &name)?;
            config.current = Some(name.clone());
            config.save()?;
            ctx.done(json!({"name": name, "url": url}), &url);
        }
        ServerCommand::Remove { name } => {
            let url = known(&config, &name)?;
            config::remove_credential(&url)?;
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
        [] => Err(Error::new(Kind::NotFound, format!("Nothing is named {wanted}"))),
        _ => {
            let list: Vec<String> = matches.iter().map(|i| format!("  {}  {}", uuid(i), name(i))).collect();
            Err(Error::new(Kind::Ambiguous, format!("{wanted} matches several, use the UUID:\n{}", list.join("\n"))))
        }
    }
}

fn find_cert<'a>(certs: &'a [Cert], wanted: &str) -> Result<&'a Cert> {
    find(certs, wanted, |c| &c.uuid, |c| &c.comment)
}

fn find_ca<'a>(cas: &'a [Ca], wanted: &str) -> Result<&'a Ca> {
    find(cas, wanted, |c| &c.uuid, |c| &c.comment)
}

fn cert_json(cert: &Cert) -> Value {
    let mut v = json!(cert);
    v["status"] = state(cert).into();
    v["daysLeft"] = days_left(cert.not_after).into();
    v
}

fn key_name(algorithm: &str, size: Option<u32>) -> String {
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
            let mut rows = vec![vec![
                "UUID".into(),
                ctx.t("NAME", "名称").into(),
                ctx.t("KEY", "密钥").into(),
                ctx.t("STATUS", "状态").into(),
                ctx.t("EXPIRES", "到期").into(),
            ]];
            rows.extend(certs.iter().map(|c| {
                vec![
                    c.uuid[..8.min(c.uuid.len())].to_string(),
                    c.comment.clone(),
                    key_name(&c.algorithm, c.key_size),
                    state_name(ctx, state(c)).into(),
                    format!("{}  {}", ctx.date(c.not_after), ctx.left(c.not_after)),
                ]
            }));
            table(&rows);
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
            table(&[
                vec![ctx.t("Name", "名称").into(), cert.comment.clone()],
                vec!["UUID".into(), cert.uuid.clone()],
                vec![ctx.t("Status", "状态").into(), state_name(ctx, state(cert)).into()],
                vec![
                    ctx.t("Valid", "有效期").into(),
                    format!("{} – {}  {}", ctx.date(cert.not_before), ctx.date(cert.not_after), ctx.left(cert.not_after)),
                ],
                vec![ctx.t("Key", "密钥").into(), key_name(&cert.algorithm, cert.key_size)],
                vec![ctx.t("Issuer", "签发 CA").into(), ca.clone()],
                vec![ctx.t("Names", "备用名称").into(), info.names.join(", ")],
            ]);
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
            ctx.confirm(&format!("{} {} ({})?", ctx.t("Revoke", "吊销"), cert.comment, cert.uuid), yes)?;
            client.revoke(&cert.uuid, reason as u8, all_versions)?;
            ctx.done(json!({"uuid": cert.uuid, "status": "revoked"}), ctx.t("Certificate revoked", "证书已吊销"));
            Ok(())
        }
        CertCommand::Delete { cert, revoke, yes } => {
            let all = client.certs("")?;
            let cert = find_cert(&all, &cert)?;
            ctx.confirm(&format!("{} {} ({})?", ctx.t("Delete", "删除"), cert.comment, cert.uuid), yes)?;
            client.delete(&cert.uuid, revoke.then_some(Reason::CessationOfOperation as u8))?;
            ctx.done(json!({"uuid": cert.uuid, "status": "deleted"}), ctx.t("Certificate deleted", "证书已删除"));
            Ok(())
        }
    }
}

fn rfc3339(at: OffsetDateTime) -> String {
    at.format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

/// The type of a name from how it looks
fn san(value: &str) -> Value {
    let kind = if value.parse::<std::net::IpAddr>().is_ok() {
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

fn choose_ca(client: &Client, wanted: Option<&str>) -> Result<Ca> {
    let cas: Vec<Ca> = client.cas()?.into_iter().filter(|c| c.available && c.revoked_at.is_none()).collect();
    match (wanted, &cas[..]) {
        (Some(w), _) => find_ca(&cas, w).cloned(),
        (None, [one]) => Ok(one.clone()),
        (None, []) => Err(Error::new(Kind::NotFound, "No CA is available to your account")),
        (None, _) => {
            let list: Vec<String> = cas.iter().map(|c| format!("  {}  {}", c.uuid, c.comment)).collect();
            Err(Error::new(Kind::Ambiguous, format!("Choose a CA with --ca:\n{}", list.join("\n"))))
        }
    }
}

/// Issues and, with `out`, writes the files: the private key is only sent this once without an approval
fn request(client: &Client, args: &Issue, ca: &Ca) -> Result<(String, OffsetDateTime, Vec<PathBuf>)> {
    if let Some(dir) = &args.out {
        // Before issuing, so the key is not lost to a directory that cannot be written
        std::fs::create_dir_all(dir).map_err(|e| Error::from(e).context(dir.display()))?;
        tempfile::tempfile_in(dir).map_err(|e| Error::from(e).context(dir.display()))?;
    }
    let subject = x509::read(&client.pem("ca", &ca.uuid, false, false)?)?.subject;
    let size = args.key_size.unwrap_or(if ca.algorithm == "RSA" { 2048 } else { 256 });
    let names: Vec<Value> = all_names(&args.cn, &args.san).iter().map(|n| san(n)).collect();
    let issued = client.issue(json!({
        "caUuid": ca.uuid,
        "algorithm": ca.algorithm,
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
    }))?;
    let mut files = Vec::new();
    if let Some(dir) = &args.out {
        let key = issued.privkey.as_deref().map(crate::api::decode).transpose()?;
        files = write_files(client, &issued.uuid, dir, key.as_deref())?;
    }
    Ok((issued.uuid, issued.not_after, files))
}

fn issue(ctx: &Context, client: &Client, args: Issue) -> Result<()> {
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
        let key = if has_key(dir, &public_key) {
            None
        } else {
            let certs = [(cert.uuid.clone(), dir.clone())];
            keys_for(ctx, client, &certs)?.into_iter().next().map(|k| k.1)
        };
        files = write_files(client, &cert.uuid, dir, key.as_deref())?;
    }
    let text = match action {
        "renewed" => ctx.t("Certificate renewed", "证书已续期"),
        _ => ctx.t("Certificate is still valid", "证书仍然有效"),
    };
    ctx.done(json!({"action": action, "uuid": cert.uuid, "notAfter": rfc3339(not_after), "files": files}), text);
    list_files(ctx, &files);
    Ok(())
}

/// The key in a directory is written together with its certificate, so their public keys tell whether it fits
fn has_key(dir: &Path, public_key: &[u8]) -> bool {
    dir.join("privkey.pem").exists()
        && std::fs::read_to_string(dir.join("cert.pem"))
            .ok()
            .and_then(|pem| x509::read(&pem).ok())
            .is_some_and(|info| info.public_key == public_key)
}

// ---- export ----

fn write_files(client: &Client, uuid: &str, dir: &Path, key: Option<&[u8]>) -> Result<Vec<PathBuf>> {
    let chain = x509::blocks(&client.pem("ssl", uuid, true, false)?);
    let mut files = Vec::new();
    let mut write = |name: &str, content: &[u8], mode: u32| {
        let path = dir.join(name);
        files::write(&path, content, mode)?;
        files.push(path);
        Ok::<_, Error>(())
    };
    // The key first: a certificate without its key would stop a web server
    if let Some(key) = key {
        write("privkey.pem", key, files::SECRET)?;
    }
    write("cert.pem", chain.first().map_or("", |c| c).as_bytes(), files::PUBLIC)?;
    write("chain.pem", chain.get(1..).unwrap_or_default().concat().as_bytes(), files::PUBLIC)?;
    write("fullchain.pem", chain.concat().as_bytes(), files::PUBLIC)?;
    Ok(files)
}

fn list_files(ctx: &Context, files: &[PathBuf]) {
    if !ctx.json {
        for f in files {
            out(&format!("{}\n", f.display()));
        }
    }
}

type Keys = Vec<(String, Vec<u8>)>;

fn write_all(ctx: &Context, client: &Client, certs: &[(String, PathBuf)], keys: Keys) -> Result<()> {
    let mut results = Vec::new();
    let mut files = Vec::new();
    for (uuid, dir) in certs {
        let key = keys.iter().find(|k| &k.0 == uuid).map(|k| &k.1[..]);
        let written = write_files(client, uuid, dir, key)?;
        results.push(json!({"uuid": uuid, "files": written}));
        files.extend(written);
    }
    ctx.done(json!(results), ctx.t("Exported", "已导出"));
    list_files(ctx, &files);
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
    if args.no_wait {
        let (ticket, recipient) = ask(client, &certs)?;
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
    let keys = if args.no_key {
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
    write_all(ctx, client, &certs, keys)
}

fn ask(client: &Client, certs: &[(String, PathBuf)]) -> Result<(Ticket, Recipient)> {
    let recipient = Recipient::new();
    let uuids: Vec<String> = certs.iter().map(|c| c.0.clone()).collect();
    let ticket = client.ask(&recipient, &uuids, host_name())?;
    let absolute = |p: &PathBuf| std::path::absolute(p).unwrap_or_else(|_| p.clone());
    let pending = Pending {
        server: client.url.clone(),
        secret: recipient.secret(),
        certs: certs.iter().map(|(u, d)| (u.clone(), absolute(d))).collect(),
    };
    let path = pending_path(&ticket.uuid)?;
    files::private_dir(path.parent().expect("inside the configuration"))?;
    files::write(&path, json!(pending).to_string().as_bytes(), files::SECRET)?;
    Ok((ticket, recipient))
}

/// Without anyone when the token may, else approved in the web UI
fn keys_for(ctx: &Context, client: &Client, certs: &[(String, PathBuf)]) -> Result<Keys> {
    if client.uses_token() {
        let keys: Result<Keys> = certs.iter().map(|(u, _)| Ok((u.clone(), client.privkey_unattended(u)?))).collect();
        match keys {
            Err(e) if e.kind == Kind::Denied => {}
            other => return other,
        }
    }
    let (ticket, recipient) = ask(client, certs)?;
    show_request(ctx, &ticket, &recipient);
    if login::has_browser() && std::io::stderr().is_terminal() {
        login::open_browser(&ticket.url);
    }
    await_keys(ctx, client, &recipient, &ticket)
}

fn show_request(ctx: &Context, ticket: &Ticket, recipient: &Recipient) {
    eprintln!("{}\n\n  {}\n", ctx.t("Approve the export in the web UI:", "请在网页中批准导出："), ticket.url);
    eprintln!("  {}  {}\n", ctx.t("Code", "校验码"), recipient.code(&ticket.uuid));
}

fn await_keys(ctx: &Context, client: &Client, recipient: &Recipient, ticket: &Ticket) -> Result<Keys> {
    let live = std::io::stderr().is_terminal() && !ctx.json;
    let mut status = ticket.status.clone();
    while status == "PENDING" {
        if live {
            let left = (ticket.expires_at - OffsetDateTime::now_utc()).whole_seconds().max(0);
            eprint!("\r  {} {}:{:02} ", ctx.t("Waiting", "等待批准"), left / 60, left % 60);
        }
        std::thread::sleep(Duration::from_secs(2));
        match client.ticket(&ticket.uuid) {
            Ok(t) => status = t.status,
            // A short interruption does not end the request
            Err(e) if e.kind == Kind::Network && ticket.expires_at > OffsetDateTime::now_utc() => {}
            Err(e) => return Err(e),
        }
    }
    if live {
        eprint!("\r\x1b[K");
    }
    if status == "APPROVED" {
        let keys = client.collect(recipient, &ticket.uuid)?;
        forget_pending(&ticket.uuid);
        return Ok(keys);
    }
    forget_pending(&ticket.uuid);
    let message = match status.as_str() {
        "REJECTED" => "The export was rejected in the web UI",
        "CANCELLED" => "The request was cancelled",
        "COLLECTED" => "The private keys of this request were already collected",
        _ => "Nobody approved the export in time",
    };
    Err(Error::new(Kind::NotApproved, message))
}

fn pending_path(id: &str) -> Result<PathBuf> {
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        return Err(Error::new(Kind::Usage, format!("Not a request: {id}")));
    }
    Ok(config::dir()?.join("requests").join(format!("{id}.json")))
}

fn load_pending(id: &str) -> Result<Pending> {
    let text = std::fs::read_to_string(pending_path(id)?)
        .map_err(|_| Error::new(Kind::NotFound, format!("There is no open request {id} on this computer")))?;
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

// ---- CAs and activity ----

fn cas(ctx: &Context, command: CaCommand) -> Result<()> {
    let client = ctx.client()?;
    let mut all = client.cas()?;
    // Admins also see the CAs they manage without being bound to them
    if let Ok(managed) = client.managed_cas() {
        for ca in managed {
            if !all.iter().any(|c| c.uuid == ca.uuid) {
                all.push(ca);
            }
        }
    }
    let kind = |c: &Ca| if c.parent_ca.is_none() { ctx.t("root", "根") } else { ctx.t("intermediate", "中间") };
    let state = |c: &Ca| match () {
        _ if c.revoked_at.is_some() => ctx.t("revoked", "已吊销"),
        _ if !c.available => ctx.t("disabled", "已停用"),
        _ if days_left(c.not_after) < 0 => ctx.t("expired", "已过期"),
        _ => ctx.t("valid", "有效"),
    };
    match command {
        CaCommand::List if ctx.json => ctx.print(&json!(all)),
        CaCommand::List => {
            let mut rows = vec![vec![
                "UUID".into(),
                ctx.t("NAME", "名称").into(),
                ctx.t("TYPE", "类型").into(),
                ctx.t("KEY", "密钥").into(),
                ctx.t("STATUS", "状态").into(),
                ctx.t("EXPIRES", "到期").into(),
            ]];
            rows.extend(all.iter().map(|c| {
                vec![
                    c.uuid[..8.min(c.uuid.len())].to_string(),
                    c.comment.clone(),
                    kind(c).into(),
                    key_name(&c.algorithm, c.key_size),
                    state(c).into(),
                    format!("{}  {}", ctx.date(c.not_after), ctx.left(c.not_after)),
                ]
            }));
            table(&rows);
        }
        CaCommand::Show { ca } => {
            let ca = find_ca(&all, &ca)?;
            if ctx.json {
                ctx.print(&json!(ca));
                return Ok(());
            }
            table(&[
                vec![ctx.t("Name", "名称").into(), ca.comment.clone()],
                vec!["UUID".into(), ca.uuid.clone()],
                vec![ctx.t("Type", "类型").into(), kind(ca).into()],
                vec![ctx.t("Status", "状态").into(), state(ca).into()],
                vec![ctx.t("Valid", "有效期").into(), format!("{} – {}", ctx.date(ca.not_before), ctx.date(ca.not_after))],
                vec![ctx.t("Key", "密钥").into(), key_name(&ca.algorithm, ca.key_size)],
                vec![ctx.t("Owner", "所有者").into(), ca.owner.clone()],
            ]);
        }
        CaCommand::Export { ca, chain, out: path } => {
            let ca = find_ca(&all, &ca)?;
            let pem = client.pem("ca", &ca.uuid, chain, true)?;
            match path {
                Some(path) => {
                    files::write(&path, pem.as_bytes(), files::PUBLIC)?;
                    ctx.done(json!({"uuid": ca.uuid, "files": [path]}), &path.display().to_string());
                }
                None if ctx.json => ctx.print(&json!({"uuid": ca.uuid, "pem": pem})),
                None => out(&pem),
            }
        }
    }
    Ok(())
}

fn audit(ctx: &Context, limit: u32) -> Result<()> {
    let entries = ctx.client()?.activity(limit)?;
    if ctx.json {
        ctx.print(&json!(entries));
        return Ok(());
    }
    let rows: Vec<_> = entries
        .iter()
        .map(|e| {
            let at = e.time.to_offset(time::UtcOffset::current_local_offset().unwrap_or(e.time.offset()));
            vec![
                format!("{} {:02}:{:02}", ctx.date(e.time), at.hour(), at.minute()),
                if e.success { "✓" } else { "✗" }.into(),
                e.action.clone(),
                e.client.clone().unwrap_or_default(),
                e.target_name.clone().or(e.target_id.clone()).unwrap_or_default(),
            ]
        })
        .collect();
    table(&rows);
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
