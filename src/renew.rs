//! Automatic renewal: each managed certificate is a file in `certs.d`, a timer runs `cvcli renew` twice a day.
//!
//! New files are written next to the old ones and swapped in. When the reload command fails, the old files come
//! back and the command runs again, so a server keeps working with its old certificate.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use clap::{Args, Subcommand, ValueHint};
use clap_complete::engine::ArgValueCompleter;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::{Cert, Client};
use crate::bundle::{self, Key};
use crate::cli::{Context, Issue, client_for, client_with, days_left, find_cert, head, issue_like, keys_for, rfc3339};
use crate::error::{Error, Kind, Result};
use crate::formats::{Content, Format, files as format_files};
use crate::style::{self, Tone, cell};
use crate::{completion, config, files, x509};

#[derive(Args)]
pub struct Renew {
    #[command(subcommand)]
    pub command: Option<RenewCommand>,
    /// Only this certificate, by the name of its file
    #[arg(long)]
    only: Option<String>,
    /// Renew even if it is not due yet
    #[arg(long, requires = "only")]
    force: bool,
    /// Only show what would be done
    #[arg(long)]
    dry_run: bool,
    /// Wait a random time up to this many minutes first, for timers
    #[arg(long, hide = true)]
    splay: Option<u64>,
}

#[derive(Subcommand)]
pub enum RenewCommand {
    /// Manage a certificate on this computer: write its files and keep them renewed
    Add(Add),
    /// List the managed certificates
    List,
    /// Stop managing a certificate; its files stay
    Remove {
        /// Name of the file in certs.d
        name: String,
    },
    /// Run the renewal automatically, twice a day
    Schedule {
        /// Remove the timer again
        #[arg(long)]
        remove: bool,
        /// Print the lines for cron instead of installing a timer
        #[arg(long)]
        cron: bool,
    },
}

#[derive(Args)]
pub struct Add {
    /// Name, UUID or start of the UUID
    #[arg(add = ArgValueCompleter::new(completion::certs))]
    cert: String,
    /// Directory for the files
    #[arg(long, value_hint = ValueHint::DirPath)]
    out: PathBuf,
    /// Format of the files
    #[arg(long, value_enum, default_value = "pem")]
    format: Format,
    /// Read the password for the private key from this file
    #[arg(long, value_hint = ValueHint::FilePath)]
    password_file: Option<PathBuf>,
    /// Command that makes the server load the new files
    #[arg(long)]
    reload: Option<String>,
    /// Owner of the files, as user or user:group
    #[arg(long)]
    owner: Option<String>,
    /// Permissions of the private key; 640 lets the group read it
    #[arg(long, value_parser = parse_mode)]
    mode: Option<u32>,
    /// Validity of renewed certificates in days
    #[arg(long, default_value_t = 365, value_parser = clap::value_parser!(u32).range(1..=3650))]
    days: u32,
    /// Renew when fewer days are left; a third of the validity by default
    #[arg(long)]
    renew_before: Option<i64>,
    /// Issue a certificate with a new key instead of renewing
    #[arg(long)]
    rotate_key: bool,
    /// Revoke the replaced certificate once the new one is in use
    #[arg(long, requires = "rotate_key")]
    revoke_old: bool,
    /// File with the API token to use; needed for timers
    #[arg(long, value_hint = ValueHint::FilePath)]
    token_file: Option<PathBuf>,
    /// Name of the file in certs.d; that of the certificate by default
    #[arg(long)]
    name: Option<String>,
}

fn parse_mode(text: &str) -> std::result::Result<u32, String> {
    match u32::from_str_radix(text, 8) {
        Ok(mode) if mode & !0o770 == 0 && mode & 0o400 != 0 => Ok(mode),
        _ => Err(tr!(
            "Use 600, 640 or 660; others must not read the key",
            "请使用 600、640 或 660，不能允许其他用户读取私钥"
        )),
    }
}

/// A file in `certs.d`
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Managed {
    /// Address or name of the server
    server: String,
    /// UUID; replaced after each renewal with a new key
    cert: String,
    #[serde(default = "year")]
    days: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    renew_before: Option<i64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    rotate_key: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    revoke_old: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token_file: Option<PathBuf>,
    deploy: Deploy,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Deploy {
    directory: PathBuf,
    #[serde(default = "pem")]
    format: Format,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    password_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner: Option<String>,
    /// Octal, for files with a private key
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reload: Option<String>,
}

fn year() -> u32 {
    365
}

fn pem() -> Format {
    Format::Pem
}

/// `/etc/cvcli` for root, unless another directory is set
fn dir() -> Result<PathBuf> {
    let chosen = std::env::var_os("CVCLI_CONFIG_DIR").is_some_and(|d| !d.is_empty());
    let base = if is_root() && !chosen { PathBuf::from("/etc/cvcli") } else { config::dir()? };
    Ok(base.join("certs.d"))
}

fn is_root() -> bool {
    #[cfg(unix)]
    // SAFETY: no arguments and no way to fail
    return unsafe { libc::geteuid() } == 0;
    #[cfg(not(unix))]
    false
}

fn path_of(name: &str) -> Result<PathBuf> {
    if name.is_empty() || name.starts_with('.') || name.contains(['/', '\\']) {
        return Err(Error::new(Kind::Usage, tr!("\"{name}\" cannot be the name of a file", "“{name}”不能用作文件名")));
    }
    Ok(dir()?.join(format!("{name}.toml")))
}

fn load(path: &Path) -> Result<Managed> {
    let text = fs::read_to_string(path).map_err(|e| Error::from(e).context(path.display()))?;
    toml::from_str(&text).map_err(|e| Error::failed(e.message().to_string()).context(path.display()))
}

fn save(path: &Path, managed: &Managed) -> Result<()> {
    let text = toml::to_string_pretty(managed).map_err(|e| Error::failed(e.to_string()))?;
    files::write(path, text.as_bytes(), files::SECRET)
}

/// Name and path of every file, sorted
fn managed() -> Result<Vec<(String, PathBuf)>> {
    let mut out: Vec<(String, PathBuf)> = fs::read_dir(dir()?)
        .map(|entries| entries.flatten().map(|e| e.path()).collect::<Vec<_>>())
        .unwrap_or_default()
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "toml"))
        .filter_map(|p| Some((p.file_stem()?.to_str()?.to_string(), p)))
        .collect();
    out.sort();
    Ok(out)
}

fn client(m: &Managed) -> Result<Client> {
    let url = if m.server.contains("://") {
        config::normalize(&m.server)?
    } else {
        config::Config::load()?.server(Some(&m.server))?.url
    };
    match &m.token_file {
        Some(path) => client_with(&url, path),
        None => client_for(&url),
    }
}

fn unknown(name: &str) -> Error {
    Error::new(Kind::NotFound, tr!("No managed certificate is named \"{name}\"", "没有名为“{name}”的托管证书"))
        .hint(tr!("All of them: `cvcli renew list`", "查看全部：`cvcli renew list`"))
}

pub fn run(ctx: &Context, args: Renew) -> Result<()> {
    match args.command {
        Some(RenewCommand::Add(add)) => self::add(ctx, add),
        Some(RenewCommand::List) => list(ctx),
        Some(RenewCommand::Remove { name }) => {
            let path = path_of(&name)?;
            fs::remove_file(&path).map_err(|_| unknown(&name))?;
            // The copies kept beside it, not the deployed files
            let _ = fs::remove_file(key_path(&path));
            let _ = fs::remove_file(path.with_extension("crt"));
            ctx.done(json!({"name": name}), ctx.t("No longer managed; the files stay", "已停止托管，证书文件仍保留"));
            Ok(())
        }
        Some(RenewCommand::Schedule { remove, cron }) => schedule(ctx, remove, cron),
        None => all(ctx, &args),
    }
}

fn add(ctx: &Context, args: Add) -> Result<()> {
    let absolute = |p: PathBuf| std::path::absolute(&p).unwrap_or(p);
    let url = ctx.client()?.url;
    let token_file = args.token_file.map(absolute);
    let client = match &token_file {
        Some(path) => client_with(&url, path)?,
        None => ctx.client()?,
    };
    let certs = client.certs("")?;
    let cert = find_cert(&certs, &args.cert)?;
    if args.format.needs_password() && args.password_file.is_none() {
        return Err(Error::new(Kind::Usage, tr!("This format needs a password", "这种格式需要密码"))
            .hint(tr!("Put it into a file and add --password-file", "请把密码存入文件，并加上 --password-file")));
    }
    let safe = |c: char| if c.is_alphanumeric() || "-._".contains(c) { c } else { '-' };
    let name = args.name.unwrap_or_else(|| cert.comment.chars().map(safe).collect::<String>());
    let path = path_of(&name)?;
    if path.exists() {
        return Err(Error::failed(tr!("\"{name}\" is already managed", "“{name}”已经在托管中"))
            .hint(tr!("Remove it first: `cvcli renew remove {name}`", "请先移除：`cvcli renew remove {name}`")));
    }
    let managed = Managed {
        server: url,
        cert: cert.uuid.clone(),
        days: args.days,
        renew_before: args.renew_before,
        rotate_key: args.rotate_key,
        revoke_old: args.revoke_old,
        token_file,
        deploy: Deploy {
            directory: absolute(args.out),
            format: args.format,
            password_file: args.password_file.map(absolute),
            owner: args.owner,
            mode: args.mode.map(|m| format!("{m:o}")),
            reload: args.reload,
        },
    };
    let key = if args.format.has_key() {
        let keys = keys_for(ctx, &client, &[(cert.uuid.clone(), managed.deploy.directory.clone())])?;
        keys.into_iter().next().map(|k| parse_key(&k.1)).transpose()?
    } else {
        None
    };
    files::private_dir(path.parent().expect("certs.d"))?;
    put(&client, &path, &managed, key.as_ref())?;
    save(&path, &managed)?;
    ctx.done(json!({"name": name, "file": path}), &tr!("{name} is managed now", "已开始托管 {name}"));
    if !ctx.json {
        style::tip(&tr!("Run it automatically: `cvcli renew schedule`", "设置自动运行：`cvcli renew schedule`"));
        if !client.uses_token() {
            style::tip(&tr!(
                "Your sign-in ends when it is not used for 30 days; an API token with --token-file is safer for timers",
                "登录状态 30 天未使用就会失效，定时任务建议用 --token-file 指定 API 令牌"
            ));
        }
    }
    Ok(())
}

fn parse_key(pem: &[u8]) -> Result<Key> {
    Key::from_pem(&String::from_utf8_lossy(pem))
        .ok_or_else(|| Error::failed(tr!("The server sent an unknown private key", "服务器返回了无法识别的私钥")))
}

/// The key is kept beside the configuration, because deployed files may be encrypted or in another format
fn key_path(config: &Path) -> PathBuf {
    config.with_extension("key")
}

fn save_key(config: &Path, key: &Key) -> Result<()> {
    files::write(&key_path(config), key.pem().as_bytes(), files::SECRET)
}

fn list(ctx: &Context) -> Result<()> {
    let mut rows = vec![head(&[
        ctx.t("NAME", "名称"),
        ctx.t("DIRECTORY", "目录"),
        ctx.t("FORMAT", "格式"),
        ctx.t("EXPIRES", "到期"),
        ctx.t("RELOAD", "重载命令"),
    ])];
    let mut values = Vec::new();
    for (name, path) in managed()? {
        let m = load(&path)?;
        let format = clap::ValueEnum::to_possible_value(&m.deploy.format).map(|v| v.get_name().to_string());
        let format = format.unwrap_or_default();
        // From the deployed file, so this works without the server
        let until =
            fs::read(path.with_extension("crt")).ok().and_then(|d| x509::read_der(&d).ok()).map(|i| i.not_after);
        values.push(json!({
            "name": name, "cert": m.cert, "server": m.server, "directory": m.deploy.directory, "format": format,
            "notAfter": until.map(rfc3339), "reload": m.deploy.reload,
        }));
        rows.push(vec![
            cell(Tone::Bold, name),
            cell(Tone::Plain, m.deploy.directory.display().to_string()),
            cell(Tone::Faint, format),
            until.map_or(cell(Tone::Faint, "—"), |u| {
                let tone = if days_left(u) < 14 { Tone::Warn } else { Tone::Good };
                cell(tone, format!("{}  {}", ctx.date(u), ctx.left(u)))
            }),
            cell(Tone::Faint, m.deploy.reload.unwrap_or_default()),
        ]);
    }
    if ctx.json {
        ctx.print(&json!(values));
    } else if values.is_empty() {
        eprintln!("{}", ctx.t("No certificate is managed on this computer", "这台电脑上没有托管的证书"));
        style::tip(&tr!(
            "Add one: `cvcli renew add <name> --out <directory>`",
            "添加一张：`cvcli renew add <名称> --out <目录>`"
        ));
    } else {
        style::table(&rows, 1, &[4, 2]);
    }
    Ok(())
}

fn all(ctx: &Context, args: &Renew) -> Result<()> {
    let mut list = managed()?;
    if let Some(only) = &args.only {
        list.retain(|(name, _)| name == only);
        if list.is_empty() {
            return Err(unknown(only));
        }
    }
    if let Some(minutes) = args.splay {
        std::thread::sleep(Duration::from_secs(rand::random_range(0..=minutes * 60)));
    }
    files::private_dir(&dir()?)?;
    let lock = fs::File::options().create(true).truncate(false).write(true).open(dir()?.join(".lock"))?;
    if lock.try_lock().is_err() {
        return Err(Error::failed(tr!("Another renewal is running", "另一个续期任务正在运行")));
    }
    let mut results = Vec::new();
    let mut failed = 0;
    for (name, path) in &list {
        let result = one(ctx, path, args.force, args.dry_run);
        let (status, value): (&str, Value) = match &result {
            Ok((status, at)) => (status, json!({"name": name, "status": status, "notAfter": rfc3339(*at)})),
            Err(e) => ("failed", json!({"name": name, "status": "failed", "error": e.message, "kind": e.kind.name()})),
        };
        results.push(value);
        if ctx.json {
            failed += usize::from(result.is_err());
            continue;
        }
        match result {
            Ok((_, at)) => {
                let date = ctx.date(at);
                let text = match status {
                    "renewed" => tr!("{name}: renewed until {date}", "{name}：已续期至 {date}"),
                    "deployed" => {
                        tr!("{name}: new files written, valid until {date}", "{name}：已更新文件，有效期至 {date}")
                    }
                    "due" => tr!("{name}: would be renewed", "{name}：需要续期"),
                    _ => tr!("{name}: nothing to do, valid until {date}", "{name}：无需续期，有效期至 {date}"),
                };
                style::success(&text);
            }
            Err(e) => {
                failed += 1;
                style::failure(&format!("{name}：{}", e.message), e.hint.as_slice());
            }
        }
    }
    if ctx.json {
        ctx.print(&json!(results));
    } else if list.is_empty() {
        return self::list(ctx);
    }
    if failed > 0 {
        return Err(Error::failed(tr!("{failed} certificates could not be renewed", "{failed} 张证书续期失败")));
    }
    Ok(())
}

/// Renews when due and deploys whatever is newer on the server than in the files
fn one(ctx: &Context, path: &Path, force: bool, dry_run: bool) -> Result<(&'static str, ::time::OffsetDateTime)> {
    let mut m = load(path)?;
    let client = client(&m)?;
    let certs = client.certs("")?;
    let cert = certs.iter().find(|c| c.uuid == m.cert).ok_or_else(|| {
        Error::new(Kind::NotFound, tr!("The certificate no longer exists on the server", "服务器上已没有这张证书"))
    })?;
    if cert.revoked_at.is_some() {
        return Err(Error::failed(tr!("The certificate is revoked", "证书已被吊销")));
    }
    let limit = m.renew_before.unwrap_or((cert.not_after - cert.not_before).whole_days() / 3);
    let due = force || days_left(cert.not_after) < limit;
    if dry_run {
        return Ok((if due { "due" } else { "unchanged" }, cert.not_after));
    }
    let key = fs::read(key_path(path)).ok().map(|pem| parse_key(&pem)).transpose()?;
    if due && m.rotate_key {
        return rotate(&client, path, &mut m, cert).map(|at| ("renewed", at));
    }
    if due {
        let at = client.renew(&m.cert, m.days, false)?.not_after;
        put(&client, path, &m, key.as_ref())?;
        return Ok(("renewed", at));
    }
    let current = bundle::certs(&client.pem("ssl", &m.cert, false, false)?);
    if current.first().map(Vec::as_slice) != fs::read(path.with_extension("crt")).ok().as_deref() {
        // Renewed elsewhere, or the last deployment failed
        let key = match key {
            None if m.deploy.format.has_key() => {
                let keys = keys_for(ctx, &client, &[(m.cert.clone(), m.deploy.directory.clone())])?;
                keys.into_iter().next().map(|k| parse_key(&k.1)).transpose()?
            }
            key => key,
        };
        put(&client, path, &m, key.as_ref())?;
        return Ok(("deployed", cert.not_after));
    }
    Ok(("unchanged", cert.not_after))
}

/// A new certificate with a new key; the old one is only revoked once the new one is in use
fn rotate(client: &Client, path: &Path, m: &mut Managed, old: &Cert) -> Result<::time::OffsetDateTime> {
    let info = x509::read(&client.pem("ssl", &old.uuid, false, false)?)?;
    let issue = Issue::again(&info, &old.comment, &old.ca_uuid, m.days, old.key_size);
    let issued = issue_like(client, &issue, &info.subject, &old.algorithm)?;
    let pem = issued.privkey.as_deref().map(crate::api::decode).transpose()?.unwrap_or_default();
    let key = parse_key(&pem)?;
    let replaced = std::mem::replace(&mut m.cert, issued.uuid.clone());
    let result = put(client, path, m, Some(&key)).and_then(|()| save(path, m));
    if let Err(e) = result {
        // Nobody uses the new one: the next run starts over with the old certificate
        let _ = client.revoke(&issued.uuid, 5, false);
        return Err(e);
    }
    if m.revoke_old {
        client.revoke(&replaced, 4, false)?;
    }
    Ok(issued.not_after)
}

fn put(client: &Client, path: &Path, m: &Managed, key: Option<&Key>) -> Result<()> {
    deploy(client, m, &m.cert, key)?;
    if let Some(key) = key {
        save_key(path, key)?;
    }
    remember(client, path, &m.cert)
}

/// What is deployed, to notice newer versions and to show the expiry without the server
fn remember(client: &Client, path: &Path, uuid: &str) -> Result<()> {
    let certs = bundle::certs(&client.pem("ssl", uuid, false, false)?);
    files::write(&path.with_extension("crt"), certs.first().map_or(&[][..], Vec::as_slice), files::PUBLIC)
}

// ---- deployment ----

fn deploy(client: &Client, m: &Managed, uuid: &str, key: Option<&Key>) -> Result<()> {
    let d = &m.deploy;
    let mut chain = bundle::certs(&client.pem("ssl", uuid, true, d.format.needs_root())?);
    if let (Some(key), Some(cert)) = (key, chain.first()) {
        if key.fits(cert) == Some(false) {
            return Err(Error::failed(tr!("The private key does not belong to the certificate", "私钥与证书不匹配")));
        }
    }
    let last_is_root = chain.len() > 1 && chain.last().is_some_and(|c| bundle::self_signed(c));
    let root = if last_is_root { chain.pop() } else { None };
    let password = d.password_file.as_deref().map(crate::cli::password_from).transpose()?;
    let content = Content {
        chain: &chain,
        root: root.as_deref(),
        key,
        password: password.as_deref(),
        legacy: false,
        identifier: &crate::formats::apple_identifier(&client.url, uuid),
    };
    let owner = d.owner.as_deref().map(find_owner).transpose()?;
    let secret = d.mode.as_deref().map(parse_mode).transpose().map_err(Error::failed)?.unwrap_or(files::SECRET);
    let mut swapped: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    let result = (|| {
        for file in format_files(d.format, &content)? {
            let path = d.directory.join(file.name);
            // A hard link keeps the old file with its owner and mode
            let backup = path.with_file_name(format!(".{}.old", file.name));
            let _ = fs::remove_file(&backup);
            let backup = if path.exists() {
                fs::hard_link(&path, &backup)
                    .or_else(|_| fs::copy(&path, &backup).map(drop))
                    .map_err(|e| Error::from(e).context(path.display()))?;
                Some(backup)
            } else {
                None
            };
            swapped.push((path.clone(), backup));
            let mode = if file.mode == files::SECRET { secret } else { file.mode };
            files::write_owned(&path, &file.content, mode, owner)?;
        }
        d.reload.as_deref().map_or(Ok(()), reload)
    })();
    for (path, backup) in &swapped {
        match (&result, backup) {
            (Ok(()), Some(backup)) => drop(fs::remove_file(backup)),
            (Err(_), Some(backup)) => drop(fs::rename(backup, path)),
            (Err(_), None) => drop(fs::remove_file(path)),
            _ => {}
        }
    }
    if let Err(e) = result {
        // The server may already have stopped: start it again with the old files
        let had_files = swapped.iter().any(|s| s.1.is_some());
        if let (true, Some(command)) = (had_files, d.reload.as_deref()) {
            let _ = reload(command);
        }
        return Err(e.hint(tr!("The old files were put back", "已恢复原来的文件")));
    }
    Ok(())
}

fn reload(command: &str) -> Result<()> {
    let output = if cfg!(windows) {
        Command::new("cmd").args(["/C", command]).output()
    } else {
        Command::new("sh").args(["-c", command]).output()
    }?;
    if output.status.success() {
        return Ok(());
    }
    let text = String::from_utf8_lossy(&output.stderr);
    let tail: Vec<&str> = text.lines().rev().take(5).collect();
    let tail = tail.into_iter().rev().collect::<Vec<_>>().join("\n");
    Err(Error::failed(tr!("The reload command failed: {command}\n{tail}", "重载命令执行失败：{command}\n{tail}")))
}

/// Numeric user and group; without a group, that of the user
#[cfg(unix)]
fn find_owner(text: &str) -> Result<(u32, u32)> {
    let (user, group) = text.split_once(':').map_or((text, None), |(u, g)| (u, Some(g)));
    let lookup = |file: &str, name: &str, column: usize| -> Option<u32> {
        let output = Command::new("getent").args([file, name]).output().ok().filter(|o| o.status.success());
        let line = match output {
            Some(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
            None => {
                let all = fs::read_to_string(format!("/etc/{file}")).ok()?;
                all.lines().find(|l| l.split(':').next() == Some(name))?.to_string()
            }
        };
        line.trim().split(':').nth(column)?.parse().ok()
    };
    let uid = user.parse().ok().or_else(|| lookup("passwd", user, 2));
    let gid = match group {
        Some(g) => g.parse().ok().or_else(|| lookup("group", g, 2)),
        None => lookup("passwd", user, 3).or(uid),
    };
    uid.zip(gid).ok_or_else(|| Error::failed(tr!("There is no user or group {text}", "没有 {text} 这个用户或用户组")))
}

#[cfg(not(unix))]
fn find_owner(_: &str) -> Result<(u32, u32)> {
    Err(Error::failed(tr!("Owners can only be set on Linux and macOS", "只有 Linux 和 macOS 可以设置所有者")))
}

// ---- timer ----

fn schedule(ctx: &Context, remove: bool, cron: bool) -> Result<()> {
    let program = std::env::current_exe()?.display().to_string();
    if cron {
        let user = if is_root() { "" } else { ctx.t("# crontab -e\n", "# 用 crontab -e 添加\n") };
        style::print(&format!("{user}23 5,17 * * * '{program}' renew --splay 60\n"));
        return Ok(());
    }
    if cfg!(windows) {
        let task = ["/TN", "CertVault CLI renew"];
        let action = format!("\"{program}\" renew --splay 60");
        let mut command = Command::new("schtasks");
        if remove {
            command.args(["/Delete", "/F"]).args(task);
        } else {
            command.args(["/Create", "/F", "/SC", "HOURLY", "/MO", "12"]).args(task).args(["/TR", &action]);
        }
        return finish(ctx, command, remove, "schtasks");
    }
    if cfg!(target_os = "macos") {
        return launchd(ctx, &program, remove);
    }
    if !Path::new("/run/systemd/system").exists() {
        return Err(Error::failed(tr!("systemd is not running here", "这台机器没有运行 systemd"))
            .hint(tr!("Use cron: `cvcli renew schedule --cron`", "请使用 cron：`cvcli renew schedule --cron`")));
    }
    let units = if is_root() { PathBuf::from("/etc/systemd/system") } else { config::base()?.join("systemd/user") };
    let systemctl = |args: &[&str]| {
        let mut command = Command::new("systemctl");
        if !is_root() {
            command.arg("--user");
        }
        command.args(args);
        command
    };
    let (service, timer) = (units.join("cvcli-renew.service"), units.join("cvcli-renew.timer"));
    if remove {
        let _ = systemctl(&["disable", "--now", "cvcli-renew.timer"]).output();
        let _ = fs::remove_file(service);
        let _ = fs::remove_file(timer);
        return finish(ctx, systemctl(&["daemon-reload"]), true, "systemd");
    }
    let chosen = std::env::var("CVCLI_CONFIG_DIR").ok().filter(|d| !d.is_empty());
    let (service_text, timer_text) = units_text(&program, chosen.as_deref());
    files::write(&service, service_text.as_bytes(), files::PUBLIC)?;
    files::write(&timer, timer_text.as_bytes(), files::PUBLIC)?;
    systemctl(&["daemon-reload"]).output()?;
    finish(ctx, systemctl(&["enable", "--now", "cvcli-renew.timer"]), false, "systemd")?;
    if !is_root() && !ctx.json {
        style::tip(&tr!(
            "It only runs while you are signed in, unless you allow it: `loginctl enable-linger`",
            "只有你登录系统时才会运行；要一直运行，请执行：`loginctl enable-linger`"
        ));
    }
    Ok(())
}

/// `config`: a directory other than the usual one
fn units_text(program: &str, config: Option<&str>) -> (String, String) {
    let environment =
        config.map(|d| format!("Environment=\"CVCLI_CONFIG_DIR={}\"\n", d.replace('%', "%%"))).unwrap_or_default();
    let service = format!(
        "[Unit]\nDescription=Renew CertVault certificates\nWants=network-online.target\nAfter=network-online.target\n\n\
         [Service]\nType=oneshot\n{environment}ExecStart=\"{}\" renew\n",
        program.replace('%', "%%")
    );
    let timer = "[Unit]\nDescription=Renew CertVault certificates twice a day\n\n[Timer]\nOnCalendar=*-*-* 05,17:00:00\n\
                 RandomizedDelaySec=1h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n";
    (service, timer.to_string())
}

fn launchd(ctx: &Context, program: &str, remove: bool) -> Result<()> {
    const LABEL: &str = "com.certvault.cvcli.renew";
    let base = if is_root() {
        PathBuf::from("/Library/LaunchDaemons")
    } else {
        PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join("Library/LaunchAgents")
    };
    let path = base.join(format!("{LABEL}.plist"));
    let mut unload = Command::new("launchctl");
    unload.arg("unload").arg(&path);
    if remove {
        let _ = unload.output();
        let _ = fs::remove_file(&path);
        return finish(ctx, Command::new("true"), true, "launchd");
    }
    let program = program.replace('&', "&amp;").replace('<', "&lt;");
    let text = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n\
         <key>Label</key><string>{LABEL}</string>\n<key>ProgramArguments</key><array><string>{program}</string>\
         <string>renew</string><string>--splay</string><string>60</string></array>\n\
         <key>StartInterval</key><integer>43200</integer>\n</dict></plist>\n"
    );
    let _ = unload.output();
    files::write(&path, text.as_bytes(), files::PUBLIC)?;
    let mut load = Command::new("launchctl");
    load.arg("load").arg(&path);
    finish(ctx, load, false, "launchd")
}

fn finish(ctx: &Context, mut command: Command, removed: bool, by: &str) -> Result<()> {
    let output = command.output()?;
    if !output.status.success() {
        let text = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(Error::failed(tr!("{by} refused the timer\n{text}", "{by} 设置定时任务失败\n{text}")).hint(tr!(
            "Use cron instead: `cvcli renew schedule --cron`",
            "可以改用 cron：`cvcli renew schedule --cron`"
        )));
    }
    let text = if removed {
        ctx.t("The timer is removed", "已移除定时任务")
    } else {
        ctx.t("Certificates are renewed automatically, twice a day", "已设置自动续期，每天检查两次")
    };
    ctx.done(json!({"timer": by, "active": !removed}), text);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_small_file() {
        let text = "server = \"prod\"\ncert = \"u\"\n[deploy]\ndirectory = \"/etc/tls\"\n";
        let m: Managed = toml::from_str(text).unwrap();
        assert!(m.days == 365 && m.deploy.format == Format::Pem && !m.rotate_key);
        assert!(toml::from_str::<Managed>(&text.replace("cert =", "crt =")).is_err(), "typos are reported");
    }

    #[test]
    fn keys_stay_private() {
        assert_eq!(parse_mode("640"), Ok(0o640));
        for bad in ["644", "777", "060", "x", ""] {
            assert!(parse_mode(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn names_stay_in_the_directory() {
        for bad in ["", ".x", "a/b", "../x", "a\\b"] {
            assert!(path_of(bad).is_err(), "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn finds_owners() {
        assert_eq!(find_owner("12:34").unwrap(), (12, 34));
        assert_eq!(find_owner("root").unwrap(), (0, 0));
        assert!(find_owner("nobody-has-this-name").is_err());
    }
}
