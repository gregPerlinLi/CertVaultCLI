//! Certificate authorities: using them and, for admins, managing them.

use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum, ValueHint};
use clap_complete::engine::ArgValueCompleter;
use serde_json::json;

use crate::api::{Ca, Client, Issued};
use crate::bundle::{self, Bundle};
use crate::cli::{
    Context, days_left, expiry, find_ca, head, key_name, life, password_for_input, rfc3339, role_tone, short, title,
};
use crate::completion;
use crate::error::{Error, Kind, Result};
use crate::style::{self, Tone, cell, print as out};
use crate::{files, x509};

#[derive(Subcommand)]
pub enum CaCommand {
    /// List the CAs
    List,
    /// Show one CA
    Show {
        /// Name or UUID of the CA
        #[arg(add = ArgValueCompleter::new(completion::cas))]
        ca: String,
    },
    /// Write the certificate of a CA to a file, or print it
    Export {
        /// Name or UUID of the CA
        #[arg(add = ArgValueCompleter::new(completion::cas))]
        ca: String,
        /// With the CAs above it, root included
        #[arg(long)]
        chain: bool,
        /// File to write; printed when omitted
        #[arg(long, value_hint = ValueHint::FilePath)]
        out: Option<PathBuf>,
    },
    /// Create a root CA, or an intermediate CA with --parent
    Create(Create),
    /// Import a CA with its private key
    Import {
        /// File with the certificate, or a PFX file with both
        #[arg(value_hint = ValueHint::FilePath)]
        cert: PathBuf,
        /// File with the private key
        #[arg(value_hint = ValueHint::FilePath)]
        key: Option<PathBuf>,
        /// Name shown in CertVault; the common name by default
        #[arg(long)]
        comment: Option<String>,
    },
    /// Renew a CA; it keeps its key
    Renew {
        /// Name or UUID of the CA
        #[arg(add = ArgValueCompleter::new(completion::cas))]
        ca: String,
        /// Validity in days
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=36500))]
        days: u32,
    },
    /// Change the comment, which is the name shown in CertVault
    Comment {
        /// Name or UUID of the CA
        #[arg(add = ArgValueCompleter::new(completion::cas))]
        ca: String,
        /// New comment
        comment: String,
    },
    /// Let a CA issue certificates again
    Enable {
        /// Name or UUID of the CA
        #[arg(add = ArgValueCompleter::new(completion::cas))]
        ca: String,
    },
    /// Stop a CA from issuing certificates
    Disable {
        /// Name or UUID of the CA
        #[arg(add = ArgValueCompleter::new(completion::cas))]
        ca: String,
    },
    /// Revoke an intermediate CA; this cannot be undone
    Revoke {
        /// Name or UUID of the CA
        #[arg(add = ArgValueCompleter::new(completion::cas))]
        ca: String,
        /// Why it is revoked
        #[arg(long, value_enum, default_value = "unspecified")]
        reason: CaReason,
        #[command(flatten)]
        confirm: Confirm,
    },
    /// Delete a CA; this cannot be undone
    Delete {
        /// Name or UUID of the CA
        #[arg(add = ArgValueCompleter::new(completion::cas))]
        ca: String,
        #[command(flatten)]
        confirm: Confirm,
    },
    /// List the users who can use a CA
    Users {
        /// Name or UUID of the CA
        #[arg(add = ArgValueCompleter::new(completion::cas))]
        ca: String,
        /// List those who cannot use it instead
        #[arg(long)]
        others: bool,
    },
    /// Let users request certificates from a CA
    Bind {
        /// Name or UUID of the CA
        #[arg(add = ArgValueCompleter::new(completion::cas))]
        ca: String,
        /// Usernames
        #[arg(required = true)]
        users: Vec<String>,
    },
    /// Stop users from requesting certificates from a CA
    Unbind {
        /// Name or UUID of the CA
        #[arg(add = ArgValueCompleter::new(completion::cas))]
        ca: String,
        /// Usernames
        #[arg(required = true)]
        users: Vec<String>,
    },
}

/// Revoking or deleting a CA affects everything below it, so scripts have to name it twice
#[derive(Args)]
pub struct Confirm {
    /// Do not ask; needs --confirm-name too
    #[arg(long, requires = "confirm_name")]
    yes: bool,
    /// Name of the CA, to confirm that it is the right one
    #[arg(long)]
    confirm_name: Option<String>,
}

#[derive(Args)]
pub struct Create {
    /// Common name of the CA
    #[arg(long)]
    pub cn: String,
    /// CA that signs the new one; a root CA is created without it
    #[arg(long, add = ArgValueCompleter::new(completion::cas))]
    pub parent: Option<String>,
    /// Let the new CA sign further CAs; root CAs always can
    #[arg(long, requires = "parent")]
    pub allow_sub_ca: bool,
    /// Algorithm of a root CA; intermediate CAs follow their parent
    #[arg(long, value_enum, default_value = "ec", conflicts_with = "parent")]
    pub algorithm: Algorithm,
    /// Bits of the key: 2048 to 5120 for RSA, 384 or 521 for EC
    #[arg(long)]
    pub key_size: Option<u32>,
    /// Validity in days
    #[arg(long, default_value_t = 1825, value_parser = clap::value_parser!(u32).range(1..=36500))]
    pub days: u32,
    /// Name shown in CertVault; the common name by default
    #[arg(long)]
    pub comment: Option<String>,
    /// Two-letter country code; that of the parent by default
    #[arg(long)]
    pub country: Option<String>,
    /// Province or state
    #[arg(long)]
    pub province: Option<String>,
    /// City
    #[arg(long)]
    pub city: Option<String>,
    /// Organization
    #[arg(long)]
    pub organization: Option<String>,
    /// Organizational unit
    #[arg(long)]
    pub unit: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Algorithm {
    Rsa,
    Ec,
    Ed25519,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum CaReason {
    Unspecified = 0,
    KeyCompromise = 1,
    CaCompromise = 2,
    AffiliationChanged = 3,
    Superseded = 4,
    CessationOfOperation = 5,
}

/// All CAs of the account; admins also see those they manage without being bound to them
pub fn all(client: &Client) -> Result<Vec<Ca>> {
    let mut all = client.cas()?;
    match client.managed_cas() {
        Ok(managed) => {
            for ca in managed {
                if !all.iter().any(|c| c.uuid == ca.uuid) {
                    all.push(ca);
                }
            }
        }
        // Not an admin, or not granted to this sign-in
        Err(e) if e.kind == Kind::Denied => {}
        Err(e) => return Err(e),
    }
    if client.stores() {
        completion::remember_cas(&client.url, all.iter().map(|c| (c.uuid.clone(), c.comment.clone())).collect());
    }
    Ok(all)
}

fn state(ctx: &Context, c: &Ca) -> (Tone, &'static str) {
    match days_left(c.not_after) {
        _ if c.revoked_at.is_some() => (Tone::Bad, ctx.t("revoked", "已吊销")),
        _ if !c.available => (Tone::Faint, ctx.t("disabled", "已停用")),
        d if d < 0 => (Tone::Bad, ctx.t("expired", "已过期")),
        d if d < 30 => (Tone::Warn, ctx.t("expiring", "即将到期")),
        _ => (Tone::Good, ctx.t("valid", "有效")),
    }
}

fn kind(ctx: &Context, c: &Ca) -> &'static str {
    if c.parent_ca.is_none() { ctx.t("root", "根") } else { ctx.t("intermediate", "中间") }
}

pub fn run(ctx: &Context, command: CaCommand) -> Result<()> {
    let client = ctx.client()?;
    let all = all(&client)?;
    match command {
        CaCommand::List => list(ctx, &all),
        CaCommand::Show { ca } => show(ctx, &all, find_ca(&all, &ca)?),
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
        CaCommand::Create(args) => {
            let comment = args.comment.clone().unwrap_or_else(|| args.cn.clone());
            let ca = create(&client, &all, args)?;
            let (uuid, date) = (&ca.uuid, ctx.date(ca.not_after));
            ctx.done(
                json!({"uuid": uuid, "notAfter": rfc3339(ca.not_after)}),
                &tr!("{comment} created, valid until {date}\n  {uuid}", "{comment} 已创建，有效期至 {date}\n  {uuid}"),
            );
        }
        CaCommand::Import { cert, key, comment } => {
            let read = |path: &PathBuf| {
                let data = std::fs::read(path).map_err(|e| Error::from(e).context(path.display()))?;
                bundle::read(&data, &mut || password_for_input(ctx, path)).map_err(|e| e.context(path.display()))
            };
            let mut found = read(&cert)?;
            if let Some(path) = &key {
                found.key = read(path)?.key;
            }
            let (ca, comment) = import(&client, &found, comment)?;
            ctx.done(
                json!({"uuid": ca.uuid, "notAfter": rfc3339(ca.not_after)}),
                &tr!("{comment} was imported", "已导入 {comment}"),
            );
        }
        CaCommand::Renew { ca, days } => {
            let ca = find_ca(&all, &ca)?;
            let renewed = client.renew_ca(&ca.uuid, days)?;
            let (name, date) = (&ca.comment, ctx.date(renewed.not_after));
            ctx.done(
                json!({"uuid": ca.uuid, "notAfter": rfc3339(renewed.not_after)}),
                &tr!("{name} renewed until {date}", "{name} 已续期至 {date}"),
            );
        }
        CaCommand::Comment { ca, comment } => {
            let ca = find_ca(&all, &ca)?;
            client.comment_ca(&ca.uuid, &comment)?;
            ctx.done(json!({"uuid": ca.uuid, "comment": comment}), ctx.t("Comment changed", "备注已修改"));
        }
        CaCommand::Enable { ca } => available(ctx, &client, find_ca(&all, &ca)?, true)?,
        CaCommand::Disable { ca } => available(ctx, &client, find_ca(&all, &ca)?, false)?,
        CaCommand::Revoke { ca, reason, confirm } => {
            let ca = find_ca(&all, &ca)?;
            if ca.parent_ca.is_none() {
                return Err(Error::failed(tr!("A root CA cannot be revoked", "根 CA 不能吊销")).hint(tr!(
                    "Disable it, and remove it from the devices that trust it: `cvcli ca disable`",
                    "请停用它，并从信任它的设备上移除：`cvcli ca disable`"
                )));
            }
            confirmed(ctx, ca, &all, confirm, ctx.t("Revoke", "吊销"))?;
            client.revoke_ca(&ca.uuid, reason as u8)?;
            ctx.done(json!({"uuid": ca.uuid, "status": "revoked"}), ctx.t("CA revoked", "CA 已吊销"));
        }
        CaCommand::Delete { ca, confirm } => {
            let ca = find_ca(&all, &ca)?;
            confirmed(ctx, ca, &all, confirm, ctx.t("Delete", "删除"))?;
            client.delete_ca(&ca.uuid)?;
            ctx.done(json!({"uuid": ca.uuid, "status": "deleted"}), ctx.t("CA deleted", "CA 已删除"));
        }
        CaCommand::Users { ca, others } => {
            let users = client.ca_users(&find_ca(&all, &ca)?.uuid, !others)?;
            if ctx.json {
                ctx.print(&json!(users));
                return Ok(());
            }
            if users.is_empty() {
                eprintln!("{}", ctx.t("No users", "没有用户"));
                return Ok(());
            }
            let mut rows = vec![head(&[
                ctx.t("USERNAME", "用户名"),
                ctx.t("NAME", "名称"),
                ctx.t("EMAIL", "邮箱"),
                ctx.t("ROLE", "角色"),
            ])];
            rows.extend(users.iter().map(|u| {
                vec![
                    cell(Tone::Bold, &u.username),
                    cell(Tone::Plain, u.display_name.clone().unwrap_or_default()),
                    cell(Tone::Faint, u.email.clone().unwrap_or_default()),
                    cell(role_tone(u.role), ctx.role(u.role)),
                ]
            }));
            style::table(&rows, 2, &[3, 1]);
        }
        CaCommand::Bind { ca, users } => {
            let ca = find_ca(&all, &ca)?;
            client.bind(&ca.uuid, &users, true)?;
            ctx.done(json!({"uuid": ca.uuid, "bound": users}), ctx.t("Users can now use the CA", "已绑定用户"));
        }
        CaCommand::Unbind { ca, users } => {
            let ca = find_ca(&all, &ca)?;
            client.bind(&ca.uuid, &users, false)?;
            let text = ctx.t("Users can no longer use the CA", "已解绑用户");
            ctx.done(json!({"uuid": ca.uuid, "unbound": users}), text);
        }
    }
    Ok(())
}

/// The server only switches, so nothing is sent when it already is as wanted
fn available(ctx: &Context, client: &Client, ca: &Ca, wanted: bool) -> Result<()> {
    if wanted && ca.revoked_at.is_some() {
        return Err(Error::failed(tr!("A revoked CA cannot be used again", "已吊销的 CA 不能重新启用")));
    }
    if ca.available != wanted {
        client.toggle_ca(&ca.uuid)?;
    }
    let text = if wanted { ctx.t("CA enabled", "CA 已启用") } else { ctx.t("CA disabled", "CA 已停用") };
    ctx.done(json!({"uuid": ca.uuid, "available": wanted}), text);
    Ok(())
}

fn confirmed(ctx: &Context, ca: &Ca, all: &[Ca], confirm: Confirm, verb: &str) -> Result<()> {
    let name = &ca.comment;
    let below = all.iter().filter(|c| c.parent_ca.as_deref() == Some(&ca.uuid)).count();
    let typed = match confirm.confirm_name {
        Some(typed) => typed,
        None if !ctx.interactive() => {
            return Err(Error::new(
                Kind::Usage,
                tr!("This cannot be undone, so the name of the CA is needed", "此操作无法撤销，需要用 CA 名称确认"),
            )
            .hint(tr!(
                "In scripts, add --yes --confirm-name \"{name}\"",
                "在脚本中请加上 --yes --confirm-name \"{name}\""
            )));
        }
        None => {
            eprintln!(
                "{} {}",
                style::err(Tone::Warn, "!"),
                style::err(Tone::Bold, &format!("{verb} {name} ({})", ca.uuid))
            );
            if below > 0 {
                eprintln!("  {}", tr!("{below} CAs were signed by it", "它签发了 {below} 个下级 CA"));
            }
            let question = ctx.t(
                "This cannot be undone. Type the name of the CA to go on:",
                "此操作无法撤销。请输入 CA 名称以继续：",
            );
            ctx.ask(question)?
        }
    };
    if typed.trim() != name.trim() {
        return Err(Error::new(
            Kind::Usage,
            tr!("The name does not match, nothing was changed", "名称不一致，没有做任何更改"),
        ));
    }
    Ok(())
}

pub fn create(client: &Client, all: &[Ca], args: Create) -> Result<Issued> {
    let parent = args.parent.as_deref().map(|p| find_ca(all, p)).transpose()?;
    let above = match parent {
        Some(p) => x509::read(&client.pem("ca", &p.uuid, false, false)?)?.subject,
        None => Default::default(),
    };
    let algorithm = match (parent, args.algorithm) {
        (Some(p), _) => p.algorithm.as_str(),
        (None, Algorithm::Rsa) => "RSA",
        (None, Algorithm::Ec) => "EC",
        (None, Algorithm::Ed25519) => "Ed25519",
    };
    let size = match (algorithm, args.key_size) {
        ("RSA", size @ (None | Some(2048 | 3072 | 4096 | 5120))) => size.unwrap_or(4096),
        ("EC", size @ (None | Some(384 | 521))) => size.unwrap_or(384),
        ("Ed25519", _) => 256,
        (_, size) => {
            let size = size.unwrap_or_default();
            return Err(Error::new(
                Kind::Usage,
                tr!("{algorithm} CAs cannot have {size} bits", "{algorithm} CA 不能使用 {size} 位密钥"),
            )
            .hint(tr!("RSA: 2048, 3072, 4096, 5120; EC: 384, 521", "RSA：2048、3072、4096、5120；EC：384、521")));
        }
    };
    let mut missing = Vec::new();
    let mut field = |given: Option<String>, above: String, option: &'static str| {
        let value = given.unwrap_or(above);
        if value.trim().is_empty() {
            missing.push(option);
        }
        value
    };
    let country = field(args.country, above.country, "--country").to_uppercase();
    let province = field(args.province, above.province, "--province");
    let city = field(args.city, above.city, "--city");
    let organization = field(args.organization, above.organization, "--organization");
    let unit = field(args.unit, above.unit, "--unit");
    if !missing.is_empty() {
        let missing = missing.join(", ");
        return Err(Error::new(Kind::Usage, tr!("Missing: {missing}", "缺少参数：{missing}"))
            .hint(tr!("A CA needs the whole subject", "CA 需要完整的主体信息")));
    }
    let comment = args.comment.as_deref().unwrap_or(&args.cn);
    client.create_ca(json!({
        "caUuid": parent.map(|p| &p.uuid),
        "allowSubCa": parent.is_none() || args.allow_sub_ca,
        "algorithm": algorithm,
        "keySize": size,
        "commonName": args.cn,
        "country": country,
        "province": province,
        "city": city,
        "organization": organization,
        "organizationalUnit": unit,
        "expiry": args.days,
        "comment": comment,
    }))
}

/// Returns the name too
pub fn import(client: &Client, found: &Bundle, comment: Option<String>) -> Result<(Issued, String)> {
    let (Some(cert), Some(key)) = (found.certs.first(), &found.key) else {
        return Err(Error::new(
            Kind::Usage,
            tr!("The certificate and its private key are both needed", "需要同时提供证书和私钥"),
        )
        .hint(tr!("For example: `cvcli ca import ca.pem ca.key`", "例如：`cvcli ca import ca.pem ca.key`")));
    };
    let info = x509::read_der(cert)?;
    if !info.ca {
        return Err(Error::failed(tr!("This is not the certificate of a CA", "这不是 CA 证书")));
    }
    if key.fits(cert) == Some(false) {
        return Err(Error::failed(tr!("The private key does not belong to the certificate", "私钥与证书不匹配")));
    }
    let comment = comment.unwrap_or(info.common_name);
    Ok((client.import_ca(&bundle::pem("CERTIFICATE", cert), &key.pem(), &comment)?, comment))
}

fn list(ctx: &Context, all: &[Ca]) {
    if ctx.json {
        return ctx.print(&json!(all));
    }
    if all.is_empty() {
        eprintln!("{}", ctx.t("No CA is available to your account", "你的账户没有可用的 CA"));
        return;
    }
    let mut rows = vec![head(&[
        "UUID",
        ctx.t("NAME", "名称"),
        ctx.t("TYPE", "类型"),
        ctx.t("KEY", "密钥"),
        ctx.t("STATUS", "状态"),
        ctx.t("EXPIRES", "到期"),
        ctx.t("LEFT", "剩余"),
    ])];
    rows.extend(all.iter().map(|c| {
        let (tone, name) = state(ctx, c);
        let quiet = tone == Tone::Faint || c.revoked_at.is_some();
        let [date, left] = expiry(ctx, c.not_after, if quiet { Tone::Good } else { tone });
        vec![
            short(&c.uuid),
            cell(Tone::Bold, &c.comment),
            cell(Tone::Plain, kind(ctx, c)),
            cell(Tone::Faint, key_name(&c.algorithm, c.key_size)),
            cell(tone, format!("● {name}")),
            date,
            left,
        ]
    }));
    style::table(&rows, 1, &[3, 5, 2, 0]);
}

fn show(ctx: &Context, all: &[Ca], ca: &Ca) {
    if ctx.json {
        return ctx.print(&json!(ca));
    }
    let (tone, name) = state(ctx, ca);
    title(&ca.comment, name, tone);
    let parent = ca.parent_ca.as_ref().map(|p| all.iter().find(|c| &c.uuid == p).map_or(p, |c| &c.comment).clone());
    let mut rows = vec![("UUID", ca.uuid.clone()), (ctx.t("Type", "类型"), kind(ctx, ca).into())];
    rows.extend(parent.map(|p| (ctx.t("Issuer", "签发者"), p)));
    rows.extend([
        (ctx.t("Key", "密钥"), key_name(&ca.algorithm, ca.key_size)),
        (ctx.t("Owner", "所有者"), ca.owner.clone()),
        (ctx.t("Valid", "有效期"), format!("{} – {}", ctx.date(ca.not_before), ctx.date(ca.not_after))),
        (
            "",
            format!(
                "{}  {}",
                style::meter(life(ca.not_before, ca.not_after), tone),
                style::out(tone, &ctx.left(ca.not_after))
            ),
        ),
    ]);
    style::facts(&rows);
    out("\n");
}
