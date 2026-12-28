//! How many colors the terminal can show.

use crate::theme::Depth;

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_default()
}

/// Without asking the terminal, for commands
pub fn from_env() -> Depth {
    if !env("NO_COLOR").is_empty() || env("TERM") == "dumb" {
        Depth::Mono
    } else if cfg!(windows) || known(&env("COLORTERM"), &env("TERM"), &env("LC_TERMINAL")) {
        Depth::TrueColor
    } else {
        Depth::Ansi256
    }
}

/// Call this in raw mode and before reading events: it may ask the terminal, which answers on the input.
pub fn detect() -> Depth {
    if !env("NO_COLOR").is_empty() {
        return Depth::Mono;
    }
    if cfg!(windows) || known(&env("COLORTERM"), &env("TERM"), &env("LC_TERMINAL")) || ask() {
        Depth::TrueColor
    } else {
        Depth::Ansi256
    }
}

/// SSH passes on TERM and often LC_*, but not COLORTERM
fn known(colorterm: &str, term: &str, lc_terminal: &str) -> bool {
    matches!(colorterm, "truecolor" | "24bit")
        || lc_terminal == "iTerm2"
        || term.ends_with("-direct")
        || ["kitty", "ghostty", "alacritty", "wezterm", "foot"].iter().any(|t| term.contains(t))
}

/// Whether the reply repeats the color that was set, with `:` or `;` between its parts
fn confirms(reply: &[u8]) -> bool {
    let reply = String::from_utf8_lossy(reply).replace(':', ";");
    reply.contains("$r") && reply.contains(";6;10;23")
}

/// Sets a true color and asks for the current one (DECRQSS). The question after it (DA1) is one every terminal
/// answers, so there is no waiting for those that ignore the first.
#[cfg(unix)]
fn ask() -> bool {
    use std::io::Write;
    use std::time::{Duration, Instant};

    let mut out = std::io::stdout();
    if out.write_all(b"\x1b[48;2;6;10;23m\x1bP$qm\x1b\\\x1b[0m\x1b[c").and_then(|()| out.flush()).is_err() {
        return false;
    }
    let end = Instant::now() + Duration::from_millis(1000);
    let mut reply = Vec::new();
    loop {
        let left = end.saturating_duration_since(Instant::now()).as_millis() as i32;
        let mut fd = libc::pollfd { fd: libc::STDIN_FILENO, events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd, and a buffer of the length given
        let n = unsafe {
            if left == 0 || libc::poll(&mut fd, 1, left) <= 0 {
                break;
            }
            let mut buf = [0u8; 256];
            let n = libc::read(libc::STDIN_FILENO, buf.as_mut_ptr().cast(), buf.len());
            reply.extend_from_slice(&buf[..n.max(0) as usize]);
            n
        };
        if n <= 0 || answered(&reply) {
            break;
        }
    }
    confirms(&reply)
}

#[cfg(not(unix))]
fn ask() -> bool {
    false
}

/// The answer to DA1 is complete: `ESC [ ? … c`
#[cfg(unix)]
fn answered(reply: &[u8]) -> bool {
    reply.windows(3).position(|w| w == b"\x1b[?").is_some_and(|i| reply[i..].contains(&b'c'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_both_styles_of_reply() {
        assert!(confirms(b"\x1bP1$r0;48:2::6:10:23m\x1b\\\x1b[?62;c"));
        assert!(confirms(b"\x1bP1$r0;48;2;6;10;23m\x1b\\\x1b[?62;c"));
        assert!(!confirms(b"\x1bP1$r0;48;5;233m\x1b\\\x1b[?62;c"));
        assert!(!confirms(b"\x1b[?6c"));
    }

    #[test]
    fn knows_terminals_by_name() {
        assert!(known("", "xterm-kitty", "") && known("", "xterm-256color", "iTerm2"));
        assert!(!known("", "xterm-256color", ""));
    }
}
