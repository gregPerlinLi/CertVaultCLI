//! Shell completion, also of the names of certificates, CAs and servers.
//!
//! Pressing Tab never asks the server: names come from the lists that other commands loaded last.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use clap_complete::CompletionCandidate;
use clap_complete::env::Shells;
use serde::{Deserialize, Serialize};

use crate::config::{self, Config};
use crate::error::{Error, Kind, Result};
use crate::files;

/// Set by the script of the shell
pub const VARIABLE: &str = "CVCLI_COMPLETE";

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Shell {
    Bash,
    Zsh,
    Fish,
    Powershell,
    Elvish,
}

impl Shell {
    fn name(self) -> &'static str {
        match self {
            Shell::Bash => "bash",
            Shell::Zsh => "zsh",
            Shell::Fish => "fish",
            Shell::Powershell => "powershell",
            Shell::Elvish => "elvish",
        }
    }

    pub fn current() -> Option<Self> {
        let shell = std::env::var("SHELL").ok()?;
        Self::from_str(Path::new(&shell).file_name()?.to_str()?, true).ok()
    }
}

/// `cvcli` when the shell finds this program under that name, else its path
fn program() -> Result<String> {
    let me = std::env::current_exe()?;
    let same = |dir: PathBuf| dir.join("cvcli").canonicalize().is_ok_and(|p| Some(p) == me.canonicalize().ok());
    let found = std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(same));
    Ok(if found { "cvcli".into() } else { me.display().to_string() })
}

pub fn script(shell: Shell) -> Result<String> {
    let shells = Shells::builtins();
    let completer = shells.completer(shell.name()).ok_or_else(|| Error::failed("Unknown shell"))?;
    let mut text = Vec::new();
    completer.write_registration(VARIABLE, "cvcli", "cvcli", &program()?, &mut text)?;
    let text = String::from_utf8_lossy(&text).into_owned();
    Ok(if shell == Shell::Zsh {
        // Without a framework such as oh-my-zsh, nobody may have loaded the completion system
        format!("(( $+functions[compdef] )) || {{ autoload -Uz compinit && compinit }}\n{text}")
    } else {
        text
    })
}

/// Sets completion up for new shells; returns the file that was changed
pub fn install(shell: Shell) -> Result<PathBuf> {
    let var = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    let home = var("HOME").ok_or_else(|| Error::failed(tr!("No home directory", "找不到主目录")))?;
    match shell {
        Shell::Bash => {
            let data = var("XDG_DATA_HOME").unwrap_or_else(|| home.join(".local/share"));
            let path = data.join("bash-completion/completions/cvcli");
            files::write(&path, script(shell)?.as_bytes(), files::PUBLIC)?;
            Ok(path)
        }
        Shell::Fish => {
            let config = var("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
            let path = config.join("fish/completions/cvcli.fish");
            files::write(&path, script(shell)?.as_bytes(), files::PUBLIC)?;
            Ok(path)
        }
        Shell::Zsh => {
            use std::io::Write;
            let path = var("ZDOTDIR").unwrap_or(home).join(".zshrc");
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            if !text.contains("completion zsh)") {
                // Appended, not replaced: the file may be a link
                let mut file = std::fs::File::options().append(true).create(true).open(&path)?;
                let line_end = if text.is_empty() || text.ends_with('\n') { "" } else { "\n" };
                write!(file, "{line_end}\n# CertVault CLI\nsource <('{}' completion zsh)\n", program()?)?;
            }
            Ok(path)
        }
        Shell::Powershell | Shell::Elvish => {
            let name = shell.name();
            Err(Error::new(
                Kind::Usage,
                tr!("Completion for {name} cannot be installed automatically", "{name} 的补全不能自动安装"),
            )
            .hint(tr!(
                "Add the output of `cvcli completion {name}` to your profile",
                "请把 `cvcli completion {name}` 的输出加到配置文件中"
            )))
        }
    }
}

// ---- names ----

#[derive(Default, Serialize, Deserialize)]
struct Names {
    #[serde(default)]
    certs: Vec<(String, String)>,
    #[serde(default)]
    cas: Vec<(String, String)>,
}

type Cache = BTreeMap<String, Names>;

fn load() -> Cache {
    let read = || std::fs::read_to_string(config::dir().ok()?.join("names.json")).ok();
    read().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn store(cache: &Cache) {
    // Only a convenience: a failure is no reason to stop a command
    if let (Ok(dir), Ok(text)) = (config::dir(), serde_json::to_string(cache)) {
        let _ = files::private_dir(&dir)
            .and_then(|()| files::write(&dir.join("names.json"), text.as_bytes(), files::SECRET));
    }
}

pub fn remember_certs(url: &str, names: Vec<(String, String)>) {
    let mut cache = load();
    cache.entry(url.to_string()).or_default().certs = names;
    store(&cache);
}

pub fn remember_cas(url: &str, names: Vec<(String, String)>) {
    let mut cache = load();
    cache.entry(url.to_string()).or_default().cas = names;
    store(&cache);
}

pub fn forget(url: &str) {
    let mut cache = load();
    if cache.remove(url).is_some() {
        store(&cache);
    }
}

fn current() -> Names {
    let wanted = std::env::var("CVCLI_SERVER").ok().filter(|s| !s.is_empty());
    let url = Config::load().and_then(|c| c.server(wanted.as_deref())).map(|s| s.url).unwrap_or_default();
    load().remove(&url).unwrap_or_default()
}

/// By name, or by UUID when the name is not unique or would need quotes
fn candidates(names: Vec<(String, String)>, typed: &OsStr) -> Vec<CompletionCandidate> {
    let typed = typed.to_string_lossy().to_lowercase();
    let unique = |n: &str| names.iter().filter(|x| x.1.eq_ignore_ascii_case(n)).count() == 1;
    let plain = |n: &str| !n.is_empty() && n.chars().all(|c| c.is_alphanumeric() || "-._@*".contains(c));
    names
        .iter()
        .filter_map(|(uuid, name)| {
            let (value, help) = if plain(name) && unique(name) { (name, uuid) } else { (uuid, name) };
            let by_uuid = typed.len() >= 4 && uuid.starts_with(&typed);
            if value.to_lowercase().starts_with(&typed) {
                Some(CompletionCandidate::new(value).help(Some(help.clone().into())))
            } else {
                by_uuid.then(|| CompletionCandidate::new(uuid).help(Some(name.clone().into())))
            }
        })
        .collect()
}

pub fn certs(typed: &OsStr) -> Vec<CompletionCandidate> {
    candidates(current().certs, typed)
}

pub fn cas(typed: &OsStr) -> Vec<CompletionCandidate> {
    candidates(current().cas, typed)
}

pub fn servers(typed: &OsStr) -> Vec<CompletionCandidate> {
    let typed = typed.to_string_lossy();
    let servers = Config::load().unwrap_or_default().servers;
    servers
        .iter()
        .filter(|(name, _)| name.starts_with(&*typed))
        .map(|(name, s)| CompletionCandidate::new(name).help(Some(s.url.clone().into())))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offers_names_that_need_no_quotes() {
        let names = [("aaaa1111", "web"), ("bbbb2222", "My site"), ("cccc3333", "dup"), ("dddd4444", "dup")];
        let names = || names.iter().map(|(u, n)| (u.to_string(), n.to_string())).collect();
        let values = |typed: &str| -> Vec<String> {
            candidates(names(), OsStr::new(typed))
                .iter()
                .map(|c| c.get_value().to_string_lossy().into_owned())
                .collect()
        };
        assert_eq!(values(""), ["web", "bbbb2222", "cccc3333", "dddd4444"]);
        assert_eq!(values("W"), ["web"]);
        assert_eq!(values("aaaa"), ["aaaa1111"]);
    }

    #[test]
    fn scripts_exist_for_every_shell() {
        for shell in Shell::value_variants() {
            assert!(script(*shell).unwrap().contains("cvcli"), "{shell:?}");
        }
    }
}
