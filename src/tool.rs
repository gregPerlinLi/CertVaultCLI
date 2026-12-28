//! Tools for certificate files. They work on this computer and send nothing to the server.

use std::io::Read;
use std::path::{Path, PathBuf};

use clap::{Subcommand, ValueHint};
use serde_json::{Value, json};
use x509_parser::prelude::parse_x509_certificate;

use crate::bundle::{self, Bundle, Key};
use crate::cli::{Context, days_left, list_files, password_for_file, password_for_input, rfc3339};
use crate::error::{Error, Kind, Result};
use crate::formats::{self, Content, Format};
use crate::style::{self, Tone, print as out};
use crate::{files, x509};

#[derive(Subcommand)]
pub enum ToolCommand {
    /// Show what is in a certificate, key, PFX or P7B file
    Inspect {
        /// File to read; standard input for -
        #[arg(value_hint = ValueHint::FilePath)]
        file: PathBuf,
    },
    /// Check a chain of certificates: order, signatures and validity
    Chain {
        /// Files to read; standard input for -
        #[arg(required = true, value_hint = ValueHint::FilePath)]
        files: Vec<PathBuf>,
    },
    /// Check whether a private key belongs to a certificate
    Match {
        /// File with the certificate
        #[arg(value_hint = ValueHint::FilePath)]
        cert: PathBuf,
        /// File with the private key
        #[arg(value_hint = ValueHint::FilePath)]
        key: PathBuf,
    },
    /// Convert certificates and keys to another format
    Convert {
        /// Files to read, e.g. a certificate, its chain and its key
        #[arg(required = true, value_hint = ValueHint::FilePath)]
        files: Vec<PathBuf>,
        /// Format to write
        #[arg(long, value_enum)]
        to: Format,
        /// Directory to write to
        #[arg(long, default_value = ".", value_hint = ValueHint::DirPath)]
        out: PathBuf,
        /// Old encryption for Windows versions before 2019
        #[arg(long)]
        legacy: bool,
        /// Read the password for the new file from this file
        #[arg(long, value_hint = ValueHint::FilePath)]
        password_file: Option<PathBuf>,
    },
}

fn load(ctx: &Context, path: &Path) -> Result<Bundle> {
    let mut data = Vec::new();
    if path == Path::new("-") {
        std::io::stdin().read_to_end(&mut data)?;
    } else {
        data = std::fs::read(path).map_err(|e| Error::from(e).context(path.display()))?;
    }
    let mut ask = || password_for_input(ctx, path);
    bundle::read(&data, &mut ask).map_err(|e| e.context(path.display()))
}

fn load_all(ctx: &Context, paths: &[PathBuf]) -> Result<Bundle> {
    let mut all = Bundle::default();
    for path in paths {
        let one = load(ctx, path)?;
        all.certs.extend(one.certs);
        all.key = one.key.or(all.key);
    }
    let public = all.key.as_ref().and_then(|k| k.public.clone());
    all.certs = bundle::order(all.certs, public.as_deref());
    Ok(all)
}

/// Whether the second certificate signed the first; `None` when the algorithm is not supported
fn signed_by(cert: &[u8], issuer: &[u8]) -> Option<bool> {
    let (_, cert) = parse_x509_certificate(cert).ok()?;
    let (_, issuer) = parse_x509_certificate(issuer).ok()?;
    if cert.issuer().as_raw() != issuer.subject().as_raw() {
        return Some(false);
    }
    match cert.verify_signature(Some(issuer.public_key())) {
        Ok(()) => Some(true),
        Err(x509_parser::error::X509Error::SignatureUnsupportedAlgorithm) => None,
        Err(_) => Some(false),
    }
}

fn state(ctx: &Context, info: &x509::Info) -> (Tone, String) {
    let now = ::time::OffsetDateTime::now_utc();
    let tone = match days_left(info.not_after) {
        d if d < 0 => Tone::Bad,
        d if d < 30 => Tone::Warn,
        _ => Tone::Good,
    };
    if info.not_before > now {
        return (Tone::Warn, ctx.t("not valid yet", "尚未生效").into());
    }
    (tone, ctx.left(info.not_after))
}

fn cert_json(info: &x509::Info) -> Value {
    json!({
        "commonName": info.common_name,
        "subject": info.subject_text,
        "issuer": info.issuer_text,
        "names": info.names,
        "serial": info.serial,
        "notBefore": rfc3339(info.not_before),
        "notAfter": rfc3339(info.not_after),
        "ca": info.ca,
        "key": info.algorithm,
        "sha256": info.sha256,
    })
}

fn key_name(key: &Key) -> String {
    match (key.algorithm.as_str(), key.size) {
        ("EC", Some(n)) => format!("EC P-{n}"),
        (a, Some(n)) => format!("{a} {n}"),
        (a, None) => a.to_string(),
    }
}

pub fn run(ctx: &Context, command: ToolCommand) -> Result<()> {
    match command {
        ToolCommand::Inspect { file } => inspect(ctx, &load(ctx, &file)?),
        ToolCommand::Chain { files } => chain(ctx, &load_all(ctx, &files)?.certs),
        ToolCommand::Match { cert, key } => {
            let certs = load(ctx, &cert)?.certs;
            let name = |p: &Path| p.display().to_string();
            let cert = certs.first().ok_or_else(|| {
                let file = name(&cert);
                Error::failed(tr!("{file} contains no certificate", "{file} 中没有证书"))
            })?;
            let key = load(ctx, &key)?.key.ok_or_else(|| {
                let file = name(&key);
                Error::failed(tr!("{file} contains no private key", "{file} 中没有私钥"))
            })?;
            match key.fits(cert) {
                Some(true) => {
                    let text = ctx.t("The private key belongs to the certificate", "私钥与证书匹配");
                    ctx.done(json!({"match": true}), text);
                    Ok(())
                }
                Some(false) => {
                    Err(Error::failed(tr!("The private key does not belong to the certificate", "私钥与证书不匹配")))
                }
                None => Err(unknown_public_key()),
            }
        }
        ToolCommand::Convert { files, to, out, legacy, password_file } => {
            let all = load_all(ctx, &files)?;
            convert(ctx, &all, to, &out, legacy, password_file.as_deref())
        }
    }
}

fn unknown_public_key() -> Error {
    Error::failed(tr!(
        "The key does not contain its public key, so it cannot be checked",
        "私钥文件中没有公钥信息，无法检查"
    ))
    .hint(tr!(
        "Add it: `openssl pkey -in key.pem -out new.pem`",
        "补上公钥信息：`openssl pkey -in key.pem -out new.pem`"
    ))
}

fn inspect(ctx: &Context, found: &Bundle) -> Result<()> {
    let infos = found.certs.iter().map(|c| x509::read_der(c)).collect::<Result<Vec<_>>>()?;
    let fits = found.key.as_ref().zip(found.certs.first()).and_then(|(k, c)| k.fits(c));
    if ctx.json {
        ctx.print(&json!({
            "format": found.format,
            "certificates": infos.iter().map(cert_json).collect::<Vec<_>>(),
            "privateKey": found.key.as_ref().map(|k| json!({"key": key_name(k), "matches": fits})),
        }));
        return Ok(());
    }
    for info in &infos {
        let (tone, left) = state(ctx, info);
        let name = if info.common_name.is_empty() { &info.subject_text } else { &info.common_name };
        out(&format!("\n  {}  {}\n\n", style::out(Tone::Bold, name), style::out(tone, &format!("● {left}"))));
        let kind = if info.ca { ctx.t("CA certificate", "CA 证书") } else { ctx.t("Certificate", "证书") };
        style::facts(&[
            (ctx.t("Type", "类型"), format!("{kind} ({})", found.format)),
            (ctx.t("Subject", "主体"), info.subject_text.clone()),
            (ctx.t("Issuer", "签发者"), info.issuer_text.clone()),
            (ctx.t("Names", "备用名称"), info.names.join(ctx.t(", ", "、"))),
            (ctx.t("Valid", "有效期"), format!("{} – {}", ctx.date(info.not_before), ctx.date(info.not_after))),
            (ctx.t("Key", "密钥"), info.algorithm.clone()),
            (ctx.t("Serial", "序列号"), info.serial.clone()),
            ("SHA-256", info.sha256.clone()),
        ]);
    }
    if let Some(key) = &found.key {
        let (tone, text) = match fits {
            Some(true) => (Tone::Good, ctx.t("belongs to the certificate", "与证书匹配")),
            Some(false) => (Tone::Bad, ctx.t("does not belong to the certificate", "与证书不匹配")),
            None => (Tone::Faint, ""),
        };
        out(&format!("\n  {}  {}\n\n", style::out(Tone::Bold, ctx.t("Private key", "私钥")), style::out(tone, text)));
        style::facts(&[(ctx.t("Key", "密钥"), key_name(key))]);
    }
    out("\n");
    Ok(())
}

fn chain(ctx: &Context, certs: &[Vec<u8>]) -> Result<()> {
    let infos = certs.iter().map(|c| x509::read_der(c)).collect::<Result<Vec<_>>>()?;
    if infos.is_empty() {
        return Err(Error::failed(tr!("No certificates found", "没有找到证书")));
    }
    // Whether each certificate is signed by the next one, the last one by itself
    let links: Vec<Option<bool>> =
        (0..certs.len()).map(|i| signed_by(&certs[i], certs.get(i + 1).unwrap_or(&certs[i]))).collect();
    let last = certs.len() - 1;
    let complete = bundle::self_signed(&certs[last]);
    let broken = links[..last].contains(&Some(false)) || (complete && links[last] == Some(false));
    let expired = infos.iter().any(|i| days_left(i.not_after) < 0);
    let status = if broken {
        "broken"
    } else if expired {
        "expired"
    } else if complete {
        "complete"
    } else {
        "incomplete"
    };
    if ctx.json {
        let list = infos.iter().enumerate().map(|(i, info)| {
            let mut v = cert_json(info);
            v["signatureValid"] = if i < last || complete { json!(links[i]) } else { Value::Null };
            v
        });
        ctx.print(&json!({"status": status, "chain": list.collect::<Vec<_>>()}));
    } else {
        out("\n");
        for (i, info) in infos.iter().enumerate().rev() {
            let mark = if bundle::self_signed(&certs[i]) {
                "◉"
            } else if info.ca {
                "◆"
            } else {
                "✦"
            };
            let (tone, left) = state(ctx, info);
            let name = if info.common_name.is_empty() { &info.subject_text } else { &info.common_name };
            out(&format!(
                "  {} {}  {}\n",
                style::out(Tone::Accent, mark),
                style::out(Tone::Bold, name),
                style::out(tone, &left)
            ));
            if i > 0 {
                let (tone, line) = match links[i - 1] {
                    Some(true) => (Tone::Good, "│"),
                    Some(false) => (Tone::Bad, ctx.t("╳ signature does not match", "╳ 签名不匹配")),
                    None => (Tone::Faint, ctx.t("┆ signature not checked", "┆ 无法检查签名")),
                };
                out(&format!("  {}\n", style::out(tone, line)));
            }
        }
        out("\n");
    }
    match status {
        "broken" => Err(Error::failed(tr!("The chain is broken", "证书链有断裂"))),
        "expired" => Err(Error::failed(tr!("A certificate of the chain has expired", "证书链中有证书已过期"))),
        "complete" => {
            ctx.note(ctx.t("The chain is complete up to its root", "证书链完整，包含根证书"));
            Ok(())
        }
        _ => {
            let missing = &infos[last].issuer_text;
            ctx.note(&tr!("The chain is valid. Not included: {missing}", "证书链有效，未包含：{missing}"));
            Ok(())
        }
    }
}

fn convert(ctx: &Context, all: &Bundle, to: Format, dir: &Path, legacy: bool, password: Option<&Path>) -> Result<()> {
    if all.certs.is_empty() && !(all.key.is_some() && matches!(to, Format::Pem | Format::Der)) {
        return Err(Error::new(Kind::Usage, tr!("This format needs a certificate", "这种格式需要证书"))
            .hint(tr!("Add the file with the certificate", "请加上证书文件")));
    }
    if let (Some(key), Some(cert)) = (&all.key, all.certs.first()) {
        if key.fits(cert) == Some(false) {
            return Err(Error::failed(tr!(
                "The private key belongs to none of the certificates",
                "私钥与这些证书都不匹配"
            )));
        }
    }
    let password = password_for_file(ctx, to, all.key.is_some(), password)?;
    let mut chain = all.certs.clone();
    let root = if chain.len() > 1 && chain.last().is_some_and(|c| bundle::self_signed(c)) { chain.pop() } else { None };
    let new = if chain.is_empty() {
        let key = all.key.as_ref().expect("checked above");
        let pem = to == Format::Pem && password.is_none();
        let (name, content) =
            if pem { ("privkey.pem", key.pem().into_bytes()) } else { ("privkey.der", key.der.clone()) };
        vec![formats::File { name, content, mode: files::SECRET }]
    } else {
        let identifier =
            formats::apple_identifier("", &x509::read_der(&chain[0])?.sha256.replace(':', "")[..32].to_lowercase());
        let content = Content {
            chain: &chain,
            root: root.as_deref(),
            key: all.key.as_ref(),
            password: password.as_deref(),
            legacy,
            identifier: &identifier,
        };
        formats::files(to, &content)?
    };
    let mut written = Vec::new();
    for file in new {
        let path = dir.join(file.name);
        files::write(&path, &file.content, file.mode)?;
        written.push(path);
    }
    ctx.done(json!({"files": written}), ctx.t("Converted", "已转换"));
    list_files(ctx, &written);
    Ok(())
}
