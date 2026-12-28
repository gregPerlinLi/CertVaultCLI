//! Signing in: through the browser, or with a code entered on another device.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::api::{CLIENT_ID, Client, Tokens, encode};
use crate::config::Credential;
use crate::error::{Error, Kind, Result};

/// What the CLI uses; managing users, sessions and the audit log of others is left to the web UI. The user can grant
/// less, and the server leaves out what the account may not do.
const SCOPES: &str = "profile:read ssl:read ca:read audit:read ssl:issue ssl:renew ssl:comment ssl:revoke ssl:delete \
                      ssl:privkey tools ca:view ca:manage ca:revoke binding";

const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// Requests expire on the server after 10 minutes
const PATIENCE: Duration = Duration::from_secs(600);

fn random() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

/// Whether a browser on this machine would be seen by the user
pub fn has_browser() -> bool {
    let set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
    if set("SSH_CONNECTION") || set("SSH_TTY") {
        return false;
    }
    cfg!(any(windows, target_os = "macos")) || set("DISPLAY") || set("WAYLAND_DISPLAY")
}

pub fn open_browser(url: &str) -> bool {
    let (program, args): (&str, &[&str]) = if cfg!(windows) {
        ("rundll32", &["url.dll,FileProtocolHandler"])
    } else if cfg!(target_os = "macos") {
        ("open", &[])
    } else {
        ("xdg-open", &[])
    };
    let null = Stdio::null;
    Command::new(program).args(args).arg(url).stdin(null()).stdout(null()).stderr(null()).spawn().is_ok()
}

/// `show` gets the address to open
pub fn browser(client: &Client, show: impl FnOnce(&str)) -> Result<Credential> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let redirect = format!("http://127.0.0.1:{}/callback", listener.local_addr()?.port());
    let (verifier, state) = (random(), random());
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(&verifier));
    show(&format!(
        "{}/oauth/authorize?response_type=code&client_id={CLIENT_ID}&redirect_uri={}&scope={}&state={state}\
         &code_challenge={challenge}&code_challenge_method=S256&resource={}",
        client.url,
        encode(&redirect),
        encode(SCOPES),
        encode(&format!("{}/api", client.url)),
    ));
    let code = wait(&listener, &state)?;
    let form = [
        ("grant_type", "authorization_code"),
        ("client_id", CLIENT_ID),
        ("code", &code),
        ("redirect_uri", &redirect),
        ("code_verifier", &verifier),
    ];
    match client.oauth::<Tokens>("/oauth/token", &form)? {
        Ok(tokens) => Ok(tokens.credential("")),
        Err(e) => Err(refused(&e)),
    }
}

/// The browser comes back with the code, after the user agreed
fn wait(listener: &TcpListener, state: &str) -> Result<String> {
    listener.set_nonblocking(true)?;
    let start = Instant::now();
    while start.elapsed() < PATIENCE {
        let Ok((stream, _)) = listener.accept() else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        if let Some(answer) = callback(stream, state) {
            return answer;
        }
    }
    Err(Error::new(Kind::NotApproved, tr!("Nobody signed in within 10 minutes", "10 分钟内没有完成登录")))
}

/// `None` for requests that are not the answer, such as the icon of the page
fn callback(mut stream: TcpStream, state: &str) -> Option<Result<String>> {
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut line = String::new();
    BufReader::new(&stream).read_line(&mut line).ok()?;
    let answer = parse_callback(&line, state);
    let (status, text) = match &answer {
        Some(Ok(_)) => (
            "200 OK",
            "You are signed in to the CertVault CLI. You can close this page.<br>已登录 CertVault CLI，可以关闭此页面。",
        ),
        Some(Err(_)) => {
            ("200 OK", "The sign-in was not completed. Go back to the terminal.<br>登录未完成，请回到终端查看。")
        }
        None => ("404 Not Found", ""),
    };
    let page = format!(
        "<!doctype html><meta charset=utf-8><meta name=color-scheme content=\"light dark\"><title>CertVault CLI</title>\
         <body style=\"font:16px/1.7 system-ui;display:grid;place-items:center;min-height:90vh;text-align:center\"><p>{text}"
    );
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
        page.len()
    );
    answer
}

fn parse_callback(line: &str, state: &str) -> Option<Result<String>> {
    let query = line.strip_prefix("GET /callback?")?.split(' ').next()?;
    // Codes, states and error names have no characters that need decoding
    let get = |key: &str| query.split('&').find_map(|p| p.strip_prefix(key)?.strip_prefix('='));
    if get("state") != Some(state) {
        return None;
    }
    match (get("code"), get("error")) {
        (Some(code), _) => Some(Ok(code.to_string())),
        (None, error) => Some(Err(refused(error.unwrap_or("server_error")))),
    }
}

#[derive(Deserialize)]
pub struct Device {
    device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: Option<String>,
    interval: Option<u64>,
}

pub fn device(client: &Client, show: impl FnOnce(&Device)) -> Result<Credential> {
    let form = [("client_id", CLIENT_ID), ("scope", SCOPES)];
    let device: Device = client.oauth("/oauth/device_authorization", &form)?.map_err(|e| refused(&e))?;
    show(&device);
    let mut interval = Duration::from_secs(device.interval.unwrap_or(5));
    let start = Instant::now();
    while start.elapsed() < PATIENCE {
        std::thread::sleep(interval);
        let form = [("grant_type", DEVICE_GRANT), ("client_id", CLIENT_ID), ("device_code", &device.device_code)];
        match client.oauth::<Tokens>("/oauth/token", &form)? {
            Ok(tokens) => return Ok(tokens.credential("")),
            Err(e) if e == "authorization_pending" => {}
            Err(e) if e == "slow_down" => interval += Duration::from_secs(5),
            Err(e) => return Err(refused(&e)),
        }
    }
    Err(refused("expired_token"))
}

fn refused(code: &str) -> Error {
    let message = match code {
        "access_denied" => tr!("The sign-in was refused", "登录被拒绝"),
        "expired_token" => tr!("The code has expired", "代码已过期"),
        other => tr!("The sign-in failed: {other}", "登录失败：{other}"),
    };
    Error::new(Kind::NotApproved, message).hint(tr!("Try again: `cvcli login`", "重新登录：`cvcli login`"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_its_own_callback() {
        assert_eq!(parse_callback("GET /callback?code=abc&state=s HTTP/1.1\r\n", "s").unwrap().unwrap(), "abc");
        assert!(parse_callback("GET /callback?error=access_denied&state=s HTTP/1.1\r\n", "s").unwrap().is_err());
        assert!(parse_callback("GET /callback?code=abc&state=other HTTP/1.1\r\n", "s").is_none());
        assert!(parse_callback("GET /favicon.ico HTTP/1.1\r\n", "s").is_none());
    }
}
