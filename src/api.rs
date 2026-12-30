//! The REST API of the server.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig};
use ureq::unversioned::transport::DefaultConnector;

use crate::completion;
use crate::config::{self, Credential};
use crate::dns;
use crate::error::{Error, Kind, Result};
use crate::lang::server_message;
use crate::seal::Recipient;

pub const CLIENT_ID: &str = "certvault-cli";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Cert {
    pub uuid: String,
    #[serde(default)]
    pub comment: String,
    pub algorithm: String,
    pub key_size: Option<u32>,
    pub ca_uuid: String,
    pub owner: String,
    #[serde(with = "time::serde::rfc3339")]
    pub not_before: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub revoked_at: Option<OffsetDateTime>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ca {
    pub uuid: String,
    #[serde(default)]
    pub comment: String,
    pub algorithm: String,
    pub key_size: Option<u32>,
    pub parent_ca: Option<String>,
    pub allow_sub_ca: Option<bool>,
    pub available: bool,
    pub owner: String,
    #[serde(default)]
    pub external_issuer: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub not_before: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub revoked_at: Option<OffsetDateTime>,
}

/// A certificate that was just issued or renewed
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Issued {
    pub uuid: String,
    /// Base64 of the PEM; only when issued
    pub privkey: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
}

/// A certificate for the key of a CA, of which there can be several: its own, earlier ones, and cross certificates
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaCertificate {
    pub ca_uuid: String,
    pub ca_name: Option<String>,
    pub issuer_uuid: Option<String>,
    pub issuer_name: Option<String>,
    /// SELF, PARENT, EXTERNAL or CROSS
    pub kind: String,
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
    /// Used in exported chains
    pub published: bool,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub revoked_at: Option<OffsetDateTime>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub username: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    /// 1 user, 2 admin, 3 superadmin
    pub role: u8,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Activity {
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub action: String,
    pub success: bool,
    #[serde(rename = "self")]
    pub by_me: Option<bool>,
    pub client: Option<String>,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub target_name: Option<String>,
}

/// A request for private keys that the user answers in the web UI
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ticket {
    pub uuid: String,
    pub status: String,
    pub url: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SealedKey {
    cert_uuid: String,
    enc: String,
    ciphertext: String,
}

#[derive(Deserialize)]
struct Page<T> {
    total: u64,
    list: Option<Vec<T>>,
}

#[derive(Deserialize)]
struct Envelope {
    code: i32,
    #[serde(default)]
    msg: String,
    #[serde(default)]
    data: Value,
}

#[derive(Deserialize)]
pub struct Tokens {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_in: i64,
}

impl Tokens {
    pub fn credential(self, old_refresh: &str) -> Credential {
        Credential::OAuth {
            access: self.access_token,
            refresh: self.refresh_token.unwrap_or_else(|| old_refresh.to_string()),
            expires: OffsetDateTime::now_utc().unix_timestamp() + self.expires_in,
        }
    }
}

pub struct Client {
    agent: Agent,
    dns: dns::Cached,
    pub url: String,
    credential: Mutex<Option<Credential>>,
    /// Credentials from the environment are never written to disk
    stored: bool,
}

// ring builds for every target without a C toolchain of its own; the other provider would add post-quantum key exchange
#[allow(deprecated)]
fn agent(dns: dns::Cached) -> Agent {
    // The roots of the system: the server itself often has a certificate of a private CA
    let tls = TlsConfig::builder()
        .root_certs(RootCerts::PlatformVerifier)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build();
    let config = Agent::config_builder()
        .tls_config(tls)
        // As many as the interface uses at once when it loads
        .max_idle_connections_per_host(8)
        .http_status_as_error(false)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_global(Some(Duration::from_secs(60)))
        .user_agent(format!("CertVaultCLI/{} ({})", env!("CARGO_PKG_VERSION"), std::env::consts::OS))
        .build();
    Agent::with_parts(config, DefaultConnector::default(), dns)
}

fn network(e: ureq::Error) -> Error {
    let detail = e.to_string();
    let lower = detail.to_lowercase();
    let (message, hint) = if lower.contains("certificate") || lower.contains("unknownissuer") {
        (
            tr!("The certificate of the server is not trusted", "服务器的证书不受信任"),
            tr!(
                "If it was issued by a private CA, install its root certificate on this computer",
                "如果它由私有 CA 签发，请先在这台电脑上安装对应的根证书"
            ),
        )
    } else if matches!(e, ureq::Error::HostNotFound) || lower.contains("lookup") || lower.contains("resolve") {
        (
            tr!("The server name was not found", "找不到这台服务器"),
            tr!("Check the address: `cvcli server list`", "请检查地址是否正确：`cvcli server list`"),
        )
    } else if matches!(e, ureq::Error::Timeout(_)) {
        (
            tr!("The server does not answer", "服务器没有响应"),
            tr!("Check the network and try again", "请检查网络后重试"),
        )
    } else {
        (
            tr!("The server cannot be reached", "无法连接服务器"),
            tr!("Check the network and whether the server is running", "请检查网络，以及服务器是否在运行"),
        )
    };
    Error::new(Kind::Network, format!("{message}\n{detail}")).hint(hint)
}

fn unexpected(detail: impl std::fmt::Display) -> Error {
    Error::failed(tr!("The server sent something unexpected", "服务器返回了无法识别的内容") + &format!("\n{detail}"))
}

fn sign_in_again(message: String) -> Error {
    Error::new(Kind::SignIn, message).hint(tr!("Sign in: `cvcli login`", "重新登录：`cvcli login`"))
}

/// A refusal names the missing permission; say where to get it
fn denied(message: &str) -> Error {
    let missing = message.split_once(" the ").and_then(|(_, r)| r.split_once(" permission")).map(|(p, _)| p);
    let permission = match missing {
        Some(p) if !p.contains(' ') => p,
        _ => return Error::new(Kind::Denied, crate::lang::server_message(message)),
    };
    if message.starts_with("The API token") {
        Error::new(
            Kind::Denied,
            tr!("The API token does not have the {permission} permission", "API 令牌没有 {permission} 权限"),
        )
        .hint(tr!(
            "Add it in the web UI: My account → API & integrations",
            "在网页的“我的账户 → API 与集成”中为令牌添加这项权限"
        ))
    } else {
        Error::new(
            Kind::Denied,
            tr!("You did not grant the {permission} permission when signing in", "登录时没有授予 {permission} 权限"),
        )
        .hint(tr!("Sign in again and grant it: `cvcli login`", "重新登录并勾选这项权限：`cvcli login`"))
    }
}

pub fn decode(base64: &str) -> Result<Vec<u8>> {
    let clean: String = base64.split_whitespace().collect();
    STANDARD.decode(clean).map_err(unexpected)
}

impl Client {
    pub fn new(url: String, credential: Option<Credential>, stored: bool) -> Self {
        let dns = dns::Cached::default();
        Self { agent: agent(dns.clone()), dns, url, credential: Mutex::new(credential), stored }
    }

    /// A form post to an OAuth endpoint: the answer, or the error code
    pub fn oauth<T: DeserializeOwned>(
        &self,
        path: &str,
        form: &[(&str, &str)],
    ) -> Result<std::result::Result<T, String>> {
        let mut response =
            self.agent.post(format!("{}{path}", self.url)).send_form(form.iter().copied()).map_err(network)?;
        let status = response.status().as_u16();
        let body: Value = response.body_mut().read_json().map_err(|_| {
            Error::failed(tr!(
                "The server does not offer browser sign-in (status {status})",
                "服务器没有开启浏览器登录（状态码 {status}）"
            ))
            .hint(tr!(
                "Use an API token instead: `cvcli login --token-stdin`",
                "请改用 API 令牌：`cvcli login --token-stdin`"
            ))
        })?;
        if status == 200 {
            return serde_json::from_value(body).map(Ok).map_err(|e| Error::failed(e.to_string()));
        }
        Ok(Err(body["error"].as_str().unwrap_or("server_error").to_string()))
    }

    pub fn uses_token(&self) -> bool {
        matches!(&*self.credential.lock().expect("no panic while refreshing"), Some(Credential::Token { .. }))
    }

    /// Signed in on this computer, not with a token from the environment
    pub fn stores(&self) -> bool {
        self.stored
    }

    fn bearer(&self) -> Result<String> {
        let mut current = self.credential.lock().expect("no panic while refreshing");
        let now = OffsetDateTime::now_utc().unix_timestamp();
        match &*current {
            None => Err(sign_in_again(tr!("You are not signed in", "你还没有登录"))),
            Some(Credential::Token { token }) => Ok(token.clone()),
            Some(Credential::OAuth { access, expires, .. }) if *expires > now + 30 => Ok(access.clone()),
            Some(Credential::OAuth { refresh, .. }) => {
                let _lock = config::lock()?;
                // Another process may have been faster
                let mut refresh = refresh.clone();
                if self.stored {
                    if let Some(c @ Credential::OAuth { .. }) = config::credential(&self.url)? {
                        if let Credential::OAuth { access, refresh: newer, expires } = &c {
                            refresh = newer.clone();
                            if *expires > now + 30 {
                                let access = access.clone();
                                *current = Some(c);
                                return Ok(access);
                            }
                        }
                    }
                }
                let form = [("grant_type", "refresh_token"), ("client_id", CLIENT_ID), ("refresh_token", &refresh)];
                match self.oauth::<Tokens>("/oauth/token", &form)? {
                    Ok(tokens) => {
                        let access = tokens.access_token.clone();
                        let new = tokens.credential(&refresh);
                        if self.stored {
                            config::save_credential(&self.url, &new)?;
                        }
                        *current = Some(new);
                        Ok(access)
                    }
                    Err(code) if code == "invalid_grant" => {
                        Err(sign_in_again(tr!("Your sign-in has expired or was revoked", "登录已过期或被撤销")))
                    }
                    Err(code) => {
                        Err(sign_in_again(tr!("The sign-in could not be renewed: {code}", "登录状态续期失败：{code}")))
                    }
                }
            }
        }
    }

    /// Ends the sign-in on the server too; API tokens stay valid
    pub fn sign_out(&self) -> Result<()> {
        let refresh = match &*self.credential.lock().expect("no panic while refreshing") {
            Some(Credential::OAuth { refresh, .. }) => refresh.clone(),
            _ => return Ok(()),
        };
        let form = [("token", refresh.as_str()), ("client_id", CLIENT_ID)];
        self.agent.post(format!("{}/oauth/revoke", self.url)).send_form(form).map_err(network)?;
        Ok(())
    }

    fn call(&self, method: &str, path: &str, query: &[(&str, String)], body: Option<Value>) -> Result<Value> {
        let bearer = self.bearer()?;
        let mut request = ureq::http::Request::builder()
            .method(method)
            .uri(format!("{}/api/v1{path}{}", self.url, query_string(query)))
            .header("Authorization", format!("Bearer {bearer}"));
        let sent = match body {
            Some(v) => {
                request = request.header("Content-Type", "application/json");
                self.agent.run(request.body(v.to_string()).map_err(|e| Error::failed(e.to_string()))?)
            }
            None if matches!(method, "GET" | "DELETE") => {
                self.agent.run(request.body(()).map_err(|e| Error::failed(e.to_string()))?)
            }
            None => self.agent.run(request.body(String::new()).map_err(|e| Error::failed(e.to_string()))?),
        };
        let mut response = sent.map_err(|e| {
            self.dns.forget();
            network(e)
        })?;
        let status = response.status().as_u16();
        let envelope: Envelope = response.body_mut().read_json().map_err(|_| {
            let url = &self.url;
            Error::failed(tr!(
                "{url} does not answer like CertVault (status {status})",
                "{url} 不像是 CertVault 服务器（状态码 {status}）"
            ))
            .hint(tr!("Check the address: `cvcli server list`", "请检查地址是否正确：`cvcli server list`"))
        })?;
        match envelope.code {
            200 | 204 => Ok(envelope.data),
            // An empty list
            404 if envelope.data.get("total").is_some() => Ok(envelope.data),
            401 => Err(sign_in_again(server_message(&envelope.msg))),
            403 => Err(denied(&envelope.msg)),
            404 => Err(Error::new(Kind::NotFound, server_message(&envelope.msg))),
            _ => Err(Error::failed(server_message(&envelope.msg))),
        }
    }

    fn get<T: DeserializeOwned>(&self, path: &str, query: &[(&str, String)]) -> Result<T> {
        parse(self.call("GET", path, query, None)?)
    }

    /// Every page of a list
    fn all<T: DeserializeOwned>(&self, path: &str, query: &[(&str, String)]) -> Result<Vec<T>> {
        let mut out: Vec<T> = Vec::new();
        for page in 1.. {
            let mut q = query.to_vec();
            q.extend([("page", page.to_string()), ("limit", "100".into())]);
            let answer: Page<T> = self.get(path, &q)?;
            let list = answer.list.unwrap_or_default();
            let done = list.is_empty();
            out.extend(list);
            if done || out.len() as u64 >= answer.total {
                break;
            }
        }
        Ok(out)
    }

    pub fn profile(&self) -> Result<Profile> {
        self.get("/user/profile", &[])
    }

    pub fn version(&self) -> Result<String> {
        let v: Value = self.get("/user/about", &[])?;
        Ok(v["version"].as_str().unwrap_or_default().to_string())
    }

    pub fn certs(&self, keyword: &str) -> Result<Vec<Cert>> {
        let certs: Vec<Cert> =
            self.all("/user/cert/ssl", &[("keyword", keyword.into()), ("orderBy", "notAfter".into())])?;
        if self.stored && keyword.is_empty() {
            completion::remember_certs(&self.url, certs.iter().map(|c| (c.uuid.clone(), c.comment.clone())).collect());
        }
        Ok(certs)
    }

    /// CAs certificates can be requested from
    pub fn cas(&self) -> Result<Vec<Ca>> {
        self.all("/user/cert/ca", &[])
    }

    /// CAs an admin manages
    pub fn managed_cas(&self) -> Result<Vec<Ca>> {
        self.all("/admin/cert/ca", &[])
    }

    /// Certificates of a managed CA, and the cross certificates it signed for others
    pub fn ca_certificates(&self, uuid: &str) -> Result<Vec<CaCertificate>> {
        #[derive(Deserialize)]
        struct Both {
            certificates: Vec<CaCertificate>,
            signed: Vec<CaCertificate>,
        }
        let both: Both = self.get(&format!("/admin/cert/ca/{uuid}/certificates"), &[])?;
        Ok([both.certificates, both.signed].concat())
    }

    pub fn activity(&self, limit: u32) -> Result<Vec<Activity>> {
        let page: Page<Activity> = self.get("/user/audit", &[("limit", limit.to_string())])?;
        Ok(page.list.unwrap_or_default())
    }

    /// PEM of a certificate (`kind`: ssl or ca), with its chain when asked for
    pub fn pem(&self, kind: &str, uuid: &str, chain: bool, root: bool) -> Result<String> {
        let query = [("isChain", chain.to_string()), ("needRootCa", root.to_string())];
        let data: String = self.get(&format!("/user/cert/{kind}/{uuid}/cer"), &query)?;
        String::from_utf8(decode(&data)?).map_err(unexpected)
    }

    pub fn issue(&self, body: Value) -> Result<Issued> {
        parse(self.call("POST", "/user/cert/ssl", &[], Some(body))?)
    }

    pub fn renew(&self, uuid: &str, days: u32, revoke_old: bool) -> Result<Issued> {
        let body = json!({"expiry": days, "revokeOld": revoke_old});
        parse(self.call("PUT", &format!("/user/cert/ssl/{uuid}"), &[], Some(body))?)
    }

    pub fn comment(&self, uuid: &str, comment: &str) -> Result<()> {
        self.call("PATCH", &format!("/user/cert/ssl/{uuid}/comment"), &[], Some(json!({"comment": comment}))).map(drop)
    }

    pub fn revoke(&self, uuid: &str, reason: u8, all_versions: bool) -> Result<()> {
        let body = json!({"reason": reason, "allVersions": all_versions});
        self.call("POST", &format!("/user/cert/ssl/{uuid}/revoke"), &[], Some(body)).map(drop)
    }

    pub fn delete(&self, uuid: &str, revoke_reason: Option<u8>) -> Result<()> {
        let query: Vec<_> = revoke_reason.map(|r| ("revokeReason", r.to_string())).into_iter().collect();
        self.call("DELETE", &format!("/user/cert/ssl/{uuid}"), &query, None).map(drop)
    }

    // ---- managing CAs ----

    pub fn create_ca(&self, body: Value) -> Result<Issued> {
        parse(self.call("POST", "/admin/cert/ca", &[], Some(body))?)
    }

    pub fn import_ca(&self, cert: &str, key: &str, comment: &str) -> Result<Issued> {
        let body = json!({"certificate": STANDARD.encode(cert), "privkey": STANDARD.encode(key), "comment": comment});
        parse(self.call("POST", "/admin/cert/ca/import", &[], Some(body))?)
    }

    pub fn renew_ca(&self, uuid: &str, days: u32) -> Result<Issued> {
        parse(self.call("PUT", &format!("/admin/cert/ca/{uuid}"), &[], Some(json!({"expiry": days})))?)
    }

    pub fn comment_ca(&self, uuid: &str, comment: &str) -> Result<()> {
        let body = json!({"comment": comment});
        self.call("PATCH", &format!("/admin/cert/ca/{uuid}/comment"), &[], Some(body)).map(drop)
    }

    /// Enables a disabled CA and the other way round
    pub fn toggle_ca(&self, uuid: &str) -> Result<()> {
        self.call("PATCH", &format!("/admin/cert/ca/{uuid}/available"), &[], None).map(drop)
    }

    pub fn revoke_ca(&self, uuid: &str, reason: u8) -> Result<()> {
        self.call("POST", &format!("/admin/cert/ca/{uuid}/revoke"), &[], Some(json!({"reason": reason}))).map(drop)
    }

    pub fn delete_ca(&self, uuid: &str) -> Result<()> {
        self.call("DELETE", &format!("/admin/cert/ca/{uuid}"), &[], None).map(drop)
    }

    /// Users who are bound to a CA, or the others
    pub fn ca_users(&self, uuid: &str, bound: bool) -> Result<Vec<Profile>> {
        self.all(&format!("/admin/cert/ca/{uuid}/bind{}", if bound { "" } else { "/not" }), &[])
    }

    pub fn bind(&self, uuid: &str, users: &[String], bind: bool) -> Result<()> {
        let body: Vec<Value> = users.iter().map(|u| json!({"caUuid": uuid, "username": u})).collect();
        let action = if bind { "create" } else { "delete" };
        self.call("POST", &format!("/admin/cert/ca/binds/{action}"), &[], Some(json!(body))).map(drop)
    }

    // ---- private keys ----

    /// With the account password
    pub fn privkey(&self, uuid: &str, password: &str) -> Result<Vec<u8>> {
        let path = format!("/user/cert/ssl/{uuid}/privkey");
        decode(&parse::<String>(self.call("POST", &path, &[], Some(json!({"password": password})))?)?)
    }

    /// With an API token made for it (ssl:privkey:unattended)
    pub fn privkey_unattended(&self, uuid: &str) -> Result<Vec<u8>> {
        let path = format!("/user/cert/ssl/{uuid}/privkey/unattended");
        decode(&parse::<String>(self.call("POST", &path, &[], None)?)?)
    }

    pub fn ask(&self, recipient: &Recipient, certs: &[String], host: Option<String>) -> Result<Ticket> {
        let body = json!({
            "publicKey": recipient.public(),
            "certUuids": certs,
            "hostName": host,
            "clientVersion": env!("CARGO_PKG_VERSION"),
        });
        parse(self.call("POST", "/user/cli/privkey-request", &[], Some(body))?)
    }

    pub fn ticket(&self, uuid: &str) -> Result<Ticket> {
        self.get(&format!("/user/cli/privkey-request/{uuid}"), &[])
    }

    pub fn cancel(&self, uuid: &str) -> Result<()> {
        self.call("DELETE", &format!("/user/cli/privkey-request/{uuid}"), &[], None).map(drop)
    }

    /// The keys of an approved request with the UUIDs of their certificates; works once
    pub fn collect(&self, recipient: &Recipient, uuid: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let path = format!("/user/cli/privkey-request/{uuid}/collect");
        let keys: Vec<SealedKey> = parse(self.call("POST", &path, &[], None)?)?;
        keys.into_iter()
            .map(|k| Ok((k.cert_uuid.clone(), recipient.open(uuid, &k.cert_uuid, &k.enc, &k.ciphertext)?)))
            .collect()
    }
}

fn parse<T: DeserializeOwned>(value: Value) -> Result<T> {
    serde_json::from_value(value).map_err(unexpected)
}

fn query_string(query: &[(&str, String)]) -> String {
    let pairs: Vec<String> =
        query.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| format!("{k}={}", encode(v))).collect();
    if pairs.is_empty() { String::new() } else { format!("?{}", pairs.join("&")) }
}

/// Percent-encoding for query values
pub fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_the_missing_permission() {
        let e = denied("The API token does not have the ssl:issue permission.");
        assert!(e.message.contains("ssl:issue") && e.hint.unwrap().contains("API & integrations"));
        assert!(
            denied("The application was not granted the binding permission.").hint.unwrap().contains("cvcli login")
        );
        assert_eq!(denied("The CA is not yours.").message, "The CA is not yours.");
    }

    #[test]
    fn encodes_queries() {
        assert_eq!(query_string(&[("a", "x y&ü".into()), ("b", String::new())]), "?a=x%20y%26%C3%BC");
        assert_eq!(query_string(&[]), "");
    }
}
