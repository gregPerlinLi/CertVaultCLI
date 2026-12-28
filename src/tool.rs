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
    Ok(bundle::merge(paths.iter().map(|p| load(ctx, p)).collect::<Result<_>>()?))
}

/// One certificate or key of a result, for the commands and the interface
#[derive(Clone, Debug)]
pub struct Section {
    pub title: String,
    pub tone: Tone,
    pub status: String,
    pub facts: Vec<(&'static str, String)>,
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
            matching(&load(ctx, &cert)?, &load(ctx, &key)?)?;
            ctx.done(json!({"match": true}), ctx.t("The private key belongs to the certificate", "私钥与证书匹配"));
            Ok(())
        }
        ToolCommand::Convert { files, to, out, legacy, password_file } => {
            let all = load_all(ctx, &files)?;
            convertible(&all, to)?;
            let password = password_for_file(ctx, to, all.key.is_some(), password_file.as_deref())?;
            let written = convert(&all, to, &out, legacy, password.as_deref())?;
            ctx.done(json!({"files": written}), ctx.t("Converted", "已转换"));
            list_files(ctx, &written);
            Ok(())
        }
    }
}

/// An error says why the key does not belong to the certificate
pub fn matching(cert: &Bundle, key: &Bundle) -> Result<()> {
    let cert = cert
        .certs
        .first()
        .ok_or_else(|| Error::failed(tr!("The first file contains no certificate", "第一个文件中没有证书")))?;
    let key = key
        .key
        .as_ref()
        .ok_or_else(|| Error::failed(tr!("The second file contains no private key", "第二个文件中没有私钥")))?;
    match key.fits(cert) {
        Some(true) => Ok(()),
        Some(false) => {
            Err(Error::failed(tr!("The private key does not belong to the certificate", "私钥与证书不匹配")))
        }
        None => Err(unknown_public_key()),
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
    for s in sections(ctx, found)? {
        out(&format!("\n  {}  {}\n\n", style::out(Tone::Bold, &s.title), style::out(s.tone, &s.status)));
        style::facts(&s.facts);
    }
    out("\n");
    Ok(())
}

fn title(info: &x509::Info) -> String {
    if info.common_name.is_empty() { info.subject_text.clone() } else { info.common_name.clone() }
}

pub fn sections(ctx: &Context, found: &Bundle) -> Result<Vec<Section>> {
    let mut all = Vec::new();
    for cert in &found.certs {
        let info = x509::read_der(cert)?;
        let (tone, left) = state(ctx, &info);
        let kind = if info.ca { ctx.t("CA certificate", "CA 证书") } else { ctx.t("Certificate", "证书") };
        all.push(Section {
            title: title(&info),
            tone,
            status: format!("● {left}"),
            facts: vec![
                (ctx.t("Type", "类型"), format!("{kind} ({})", found.format)),
                (ctx.t("Subject", "主体"), info.subject_text.clone()),
                (ctx.t("Issuer", "签发者"), info.issuer_text.clone()),
                (ctx.t("Names", "备用名称"), info.names.join(ctx.t(", ", "、"))),
                (ctx.t("Valid", "有效期"), format!("{} – {}", ctx.date(info.not_before), ctx.date(info.not_after))),
                (ctx.t("Key", "密钥"), info.algorithm.clone()),
                (ctx.t("Serial", "序列号"), info.serial.clone()),
                ("SHA-256", info.sha256.clone()),
            ],
        });
    }
    if let Some(key) = &found.key {
        let (tone, text) = match found.certs.first().and_then(|c| key.fits(c)) {
            Some(true) => (Tone::Good, ctx.t("belongs to the certificate", "与证书匹配")),
            Some(false) => (Tone::Bad, ctx.t("does not belong to the certificate", "与证书不匹配")),
            None => (Tone::Faint, ""),
        };
        all.push(Section {
            title: ctx.t("Private key", "私钥").into(),
            tone,
            status: text.into(),
            facts: vec![(ctx.t("Key", "密钥"), key_name(key))],
        });
    }
    Ok(all)
}

pub struct Checked {
    infos: Vec<x509::Info>,
    /// Whether each certificate is signed by the next one, the last one by itself
    links: Vec<Option<bool>>,
    roots: Vec<bool>,
    status: &'static str,
}

pub fn check(certs: &[Vec<u8>]) -> Result<Checked> {
    let infos = certs.iter().map(|c| x509::read_der(c)).collect::<Result<Vec<_>>>()?;
    if infos.is_empty() {
        return Err(Error::failed(tr!("No certificates found", "没有找到证书")));
    }
    let links: Vec<Option<bool>> =
        (0..certs.len()).map(|i| signed_by(&certs[i], certs.get(i + 1).unwrap_or(&certs[i]))).collect();
    let last = certs.len() - 1;
    let roots: Vec<bool> = certs.iter().map(|c| bundle::self_signed(c)).collect();
    let complete = roots[last];
    let broken = links[..last].contains(&Some(false)) || (complete && links[last] == Some(false));
    let status = if broken {
        "broken"
    } else if infos.iter().any(|i| days_left(i.not_after) < 0) {
        "expired"
    } else if complete {
        "complete"
    } else {
        "incomplete"
    };
    Ok(Checked { infos, links, roots, status })
}

impl Checked {
    /// From the root down; the status tells about the signature by the certificate above
    pub fn sections(&self, ctx: &Context) -> Vec<Section> {
        let mut all = Vec::new();
        for (i, info) in self.infos.iter().enumerate().rev() {
            let mark = if self.roots[i] {
                "◉"
            } else if info.ca {
                "◆"
            } else {
                "✦"
            };
            let (tone, status) = state(ctx, info);
            let mut facts = Vec::new();
            if i + 1 < self.infos.len() {
                let text = match self.links[i] {
                    Some(true) => ctx.t("valid", "有效"),
                    Some(false) => ctx.t("does not match", "不匹配"),
                    None => ctx.t("not checked", "无法检查"),
                };
                facts.push((ctx.t("Signature", "签名"), text.to_string()));
            }
            all.push(Section { title: format!("{mark} {}", title(info)), tone, status, facts });
        }
        all
    }

    pub fn verdict(&self) -> Result<String> {
        match self.status {
            "broken" => Err(Error::failed(tr!("The chain is broken", "证书链有断裂"))),
            "expired" => Err(Error::failed(tr!("A certificate of the chain has expired", "证书链中有证书已过期"))),
            "complete" => Ok(tr!("The chain is complete up to its root", "证书链完整，包含根证书")),
            _ => {
                let missing = self.infos.last().map_or("", |i| &i.issuer_text);
                Ok(tr!("The chain is valid. Not included: {missing}", "证书链有效，未包含：{missing}"))
            }
        }
    }
}

fn chain(ctx: &Context, certs: &[Vec<u8>]) -> Result<()> {
    let checked = check(certs)?;
    let last = certs.len() - 1;
    if ctx.json {
        let list = checked.infos.iter().enumerate().map(|(i, info)| {
            let mut v = cert_json(info);
            v["signatureValid"] = if i < last || checked.roots[last] { json!(checked.links[i]) } else { Value::Null };
            v
        });
        ctx.print(&json!({"status": checked.status, "chain": list.collect::<Vec<_>>()}));
    } else {
        out("\n");
        for (n, s) in checked.sections(ctx).iter().enumerate() {
            if n > 0 {
                let (tone, line) = match checked.links[last - n] {
                    Some(true) => (Tone::Good, "│"),
                    Some(false) => (Tone::Bad, ctx.t("╳ signature does not match", "╳ 签名不匹配")),
                    None => (Tone::Faint, ctx.t("┆ signature not checked", "┆ 无法检查签名")),
                };
                out(&format!("  {}\n", style::out(tone, line)));
            }
            out(&format!("  {}  {}\n", style::out(Tone::Bold, &s.title), style::out(s.tone, &s.status)));
        }
        out("\n");
    }
    ctx.note(&checked.verdict()?);
    Ok(())
}

/// Checked before a password is asked for
pub fn convertible(all: &Bundle, to: Format) -> Result<()> {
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
    Ok(())
}

pub fn convert(all: &Bundle, to: Format, dir: &Path, legacy: bool, password: Option<&str>) -> Result<Vec<PathBuf>> {
    convertible(all, to)?;
    let mut chain = all.certs.clone();
    let root = if chain.len() > 1 && chain.last().is_some_and(|c| bundle::self_signed(c)) { chain.pop() } else { None };
    let id = chain.first().map(|c| x509::read_der(c)).transpose()?;
    let id = id.map_or(String::new(), |i| i.sha256.replace(':', "")[..32].to_lowercase());
    let content = Content {
        chain: &chain,
        root: root.as_deref(),
        key: all.key.as_ref(),
        password,
        legacy,
        identifier: &formats::apple_identifier("", &id),
    };
    let new = match &all.key {
        // Only a key
        Some(key) if chain.is_empty() => {
            let (name, content) = match to {
                Format::Der => ("privkey.der", key.der.clone()),
                _ => ("privkey.pem", formats::key_pem(&content)?.unwrap_or_default().into_bytes()),
            };
            vec![formats::File { name, content, mode: files::SECRET }]
        }
        _ => formats::files(to, &content)?,
    };
    let mut written = Vec::new();
    for file in new {
        let path = dir.join(file.name);
        files::write(&path, &file.content, file.mode)?;
        written.push(path);
    }
    Ok(written)
}
