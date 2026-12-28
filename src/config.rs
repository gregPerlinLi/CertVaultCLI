//! Servers and credentials of the user.
//!
//! Servers are in `config.toml`. Credentials go into the keyring of the system; without one, as on most servers,
//! into `credentials.toml`, which only the user can read.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Kind, Result};
use crate::files;

const SERVICE: &str = "certvault-cli";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Config {
    /// Name of the server used without --server
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<String>,
    #[serde(default)]
    pub servers: BTreeMap<String, Server>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Server {
    pub url: String,
}

/// What requests are authenticated with
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Credential {
    Token {
        token: String,
    },
    OAuth {
        access: String,
        refresh: String,
        /// Unix time the access token expires at
        expires: i64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Store {
    Keyring,
    File,
}

/// Where programs keep their configuration
pub fn base() -> Result<PathBuf> {
    let var = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    let base = if cfg!(windows) {
        var("APPDATA")
    } else {
        var("XDG_CONFIG_HOME").or_else(|| var("HOME").map(|h| h.join(".config")))
    };
    base.ok_or_else(|| {
        Error::failed(tr!("No home directory; set CVCLI_CONFIG_DIR", "找不到主目录，请设置 CVCLI_CONFIG_DIR"))
    })
}

/// `~/.config/cvcli`, or `%APPDATA%\cvcli` on Windows
pub fn dir() -> Result<PathBuf> {
    match std::env::var_os("CVCLI_CONFIG_DIR").filter(|v| !v.is_empty()) {
        Some(dir) => Ok(PathBuf::from(dir)),
        None => Ok(base()?.join("cvcli")),
    }
}

/// `None` when the file does not exist
fn read<T: serde::de::DeserializeOwned>(name: &str) -> Result<Option<T>> {
    let path = dir()?.join(name);
    match fs::read_to_string(&path) {
        Ok(text) => {
            toml::from_str(&text).map(Some).map_err(|e| Error::failed(format!("{}: {}", path.display(), e.message())))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::from(e).context(path.display())),
    }
}

fn save<T: Serialize>(name: &str, value: &T, mode: u32) -> Result<()> {
    let dir = dir()?;
    files::private_dir(&dir)?;
    let text = toml::to_string_pretty(value).map_err(|e| Error::failed(e.to_string()))?;
    files::write(&dir.join(name), text.as_bytes(), mode)
}

impl Config {
    pub fn load() -> Result<Self> {
        Ok(read("config.toml")?.unwrap_or_default())
    }

    pub fn save(&self) -> Result<()> {
        save("config.toml", self, files::PUBLIC)
    }

    /// The server to use: a name, a URL, or the current one
    pub fn server(&self, wanted: Option<&str>) -> Result<Server> {
        let Some(name) = wanted.or(self.current.as_deref()) else {
            return Err(Error::new(Kind::SignIn, tr!("No server is set up yet", "还没有添加服务器"))
                .hint(tr!("Sign in first: `cvcli login <address>`", "请先登录：`cvcli login <服务器地址>`")));
        };
        if let Some(server) = self.servers.get(name) {
            return Ok(server.clone());
        }
        if name.contains("://") {
            return Ok(Server { url: normalize(name)? });
        }
        Err(self.unknown(name))
    }

    pub fn unknown(&self, name: &str) -> Error {
        let near = crate::style::similar(name, self.servers.keys().map(String::as_str));
        let hint = match near {
            Some(near) => tr!("Did you mean `{near}`?", "你是不是想找 `{near}`？"),
            None => tr!("All servers: `cvcli server list`", "查看所有服务器：`cvcli server list`"),
        };
        Error::new(Kind::NotFound, tr!("There is no server named \"{name}\"", "没有名为“{name}”的服务器")).hint(hint)
    }

    /// Adds a server and makes it the current one; the name defaults to the host
    pub fn add(&mut self, name: Option<&str>, url: &str) -> Result<String> {
        let url = normalize(url)?;
        let known = self.servers.iter().find(|(_, s)| s.url == url).map(|(n, _)| n.clone());
        let name = match (name, known) {
            (Some(n), _) => n.to_string(),
            (None, Some(n)) => n,
            (None, None) => host(&url).to_string(),
        };
        self.servers.insert(name.clone(), Server { url });
        self.current = Some(name.clone());
        Ok(name)
    }
}

fn host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    rest.split('/').next().unwrap_or(rest)
}

/// `https://` is assumed. Plain http would send credentials in the clear, so it is only for this machine.
pub fn normalize(url: &str) -> Result<String> {
    let (scheme, rest) = url.trim().split_once("://").unwrap_or(("https", url.trim()));
    let rest = rest.trim_end_matches('/');
    let url = format!("{scheme}://{rest}");
    let host = host(&url);
    let port = |p: &str| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit());
    let name = host.rsplit_once(':').filter(|(_, p)| port(p)).map_or(host, |(h, _)| h);
    if name.is_empty() || name.ends_with(':') || host.contains(['@', '?', '#', ' ']) || rest != host {
        return Err(Error::new(
            Kind::Usage,
            tr!("Not the address of a server: {url}", "这不是有效的服务器地址：{url}"),
        ));
    }
    match scheme {
        "https" => Ok(url),
        "http" if matches!(name, "localhost" | "127.0.0.1" | "[::1]") => Ok(url),
        _ => Err(Error::new(Kind::Usage, tr!("The address must start with https://", "地址必须以 https:// 开头"))
            .hint(tr!(
                "Plain http would send your credentials unprotected; it is only allowed for localhost",
                "http 会明文传输凭据，只能用于 localhost"
            ))),
    }
}

type Credentials = BTreeMap<String, Credential>;

fn keyring_entry(url: &str) -> Option<keyring::Entry> {
    if std::env::var_os("CVCLI_NO_KEYRING").is_some() {
        return None;
    }
    keyring::Entry::new(SERVICE, url).ok()
}

pub fn credential(url: &str) -> Result<Option<Credential>> {
    if let Some(c) = read::<Credentials>("credentials.toml")?.and_then(|mut all| all.remove(url)) {
        return Ok(Some(c));
    }
    Ok(keyring_entry(url).and_then(|e| e.get_password().ok()).and_then(|json| serde_json::from_str(&json).ok()))
}

/// Returns where it is kept now
pub fn save_credential(url: &str, credential: &Credential) -> Result<Store> {
    let mut all: Credentials = read("credentials.toml")?.unwrap_or_default();
    let json = serde_json::to_string(credential).map_err(|e| Error::failed(e.to_string()))?;
    // One that is in the file stays there
    if !all.contains_key(url) && keyring_entry(url).is_some_and(|e| e.set_password(&json).is_ok()) {
        return Ok(Store::Keyring);
    }
    all.insert(url.to_string(), credential.clone());
    save("credentials.toml", &all, files::SECRET)?;
    Ok(Store::File)
}

pub fn remove_credential(url: &str) -> Result<()> {
    let mut all: Credentials = read("credentials.toml")?.unwrap_or_default();
    if all.remove(url).is_some() {
        save("credentials.toml", &all, files::SECRET)?;
    }
    if let Some(entry) = keyring_entry(url) {
        let _ = entry.delete_credential();
    }
    Ok(())
}

/// Held while tokens are refreshed: each refresh token works once, and using it twice ends the sign-in
pub fn lock() -> Result<File> {
    let dir = dir()?;
    files::private_dir(&dir)?;
    let file = File::options().create(true).truncate(false).write(true).open(dir.join("lock"))?;
    file.lock()?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_addresses() {
        assert_eq!(normalize("vault.example.com/").unwrap(), "https://vault.example.com");
        assert_eq!(normalize("http://127.0.0.1:1888").unwrap(), "http://127.0.0.1:1888");
        assert_eq!(normalize("http://[::1]:1888").unwrap(), "http://[::1]:1888");
        for bad in ["http://vault.example.com", "https://", "ftp://x", "https://a.example/path", "https://u@a.example"]
        {
            assert!(normalize(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn finds_servers_by_name_or_address() {
        let mut c = Config::default();
        assert_eq!(c.server(None).unwrap_err().kind, Kind::SignIn);
        assert_eq!(c.add(None, "vault.example.com").unwrap(), "vault.example.com");
        assert_eq!(c.add(Some("lab"), "https://lab.example.com").unwrap(), "lab");
        assert_eq!(c.server(None).unwrap().url, "https://lab.example.com");
        assert_eq!(c.server(Some("vault.example.com")).unwrap().url, "https://vault.example.com");
        assert_eq!(c.server(Some("https://new.example.com")).unwrap().url, "https://new.example.com");
        assert_eq!(c.server(Some("nope")).unwrap_err().kind, Kind::NotFound);
        // Signing in again does not add it twice
        assert_eq!(c.add(None, "https://lab.example.com").unwrap(), "lab");
    }

    #[test]
    fn credentials_survive_toml() {
        let all = Credentials::from([
            ("https://a".into(), Credential::Token { token: "cvt_x".into() }),
            ("https://b".into(), Credential::OAuth { access: "a".into(), refresh: "r".into(), expires: 5 }),
        ]);
        assert_eq!(toml::from_str::<Credentials>(&toml::to_string(&all).unwrap()).unwrap(), all);
    }
}
