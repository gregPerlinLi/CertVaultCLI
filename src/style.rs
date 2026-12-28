//! Colors and layout of what the commands print. The tones are readable on dark and light backgrounds, because a
//! command does not know the background of the terminal.

use std::io::{IsTerminal, Write};
use std::sync::OnceLock;

use ratatui::style::Color;
use unicode_width::UnicodeWidthStr;

use crate::color;
use crate::error::Error;
use crate::theme::{Depth, Mode, Theme};
use crate::ui::fit;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Plain,
    Bold,
    Faint,
    Accent,
    Good,
    Warn,
    Bad,
}

static OUT: OnceLock<Depth> = OnceLock::new();
static ERR: OnceLock<Depth> = OnceLock::new();

/// `choice`: --color, which also colors output that goes to a file
pub fn init(choice: Option<Depth>) {
    #[cfg(windows)]
    let _ = crossterm::ansi_support::supports_ansi();
    let depth = |terminal: bool| choice.unwrap_or(if terminal { color::from_env() } else { Depth::Mono });
    let _ = OUT.set(depth(std::io::stdout().is_terminal()));
    let _ = ERR.set(depth(std::io::stderr().is_terminal()));
}

pub fn colored_out() -> bool {
    OUT.get().is_some_and(|d| *d != Depth::Mono)
}

pub fn colored_err() -> bool {
    ERR.get().is_some_and(|d| *d != Depth::Mono)
}

fn paint(depth: Option<&Depth>, tone: Tone, text: &str) -> String {
    let depth = depth.copied().unwrap_or(Depth::Mono);
    let rgb = match tone {
        _ if depth == Depth::Mono || tone == Tone::Plain || text.is_empty() => return text.to_string(),
        Tone::Bold | Tone::Plain => return format!("\x1b[1m{text}\x1b[0m"),
        Tone::Faint => (128, 139, 165),
        Tone::Accent => (74, 139, 245),
        Tone::Good => (38, 166, 91),
        Tone::Warn => (222, 125, 30),
        Tone::Bad => (226, 72, 72),
    };
    match Theme::new(Mode::Dark, depth).color(rgb) {
        Color::Rgb(r, g, b) => format!("\x1b[38;2;{r};{g};{b}m{text}\x1b[0m"),
        Color::Indexed(n) => format!("\x1b[38;5;{n}m{text}\x1b[0m"),
        _ => text.to_string(),
    }
}

pub fn out(tone: Tone, text: &str) -> String {
    paint(OUT.get(), tone, text)
}

pub fn err(tone: Tone, text: &str) -> String {
    paint(ERR.get(), tone, text)
}

/// Commands between backticks get the accent color instead
fn commands(text: &str) -> String {
    text.split('`').enumerate().map(|(i, s)| if i % 2 == 1 { err(Tone::Accent, s) } else { s.to_string() }).collect()
}

pub fn success(text: &str) {
    eprintln!("{} {text}", err(Tone::Good, "✓"));
}

/// What could be done next, only for people
pub fn tip(text: &str) {
    if std::io::stderr().is_terminal() {
        eprintln!("  {}", commands(text));
    }
}

/// An error and how to go on; the lines of the message after the first are details
pub fn failure(message: &str, hints: &[String]) {
    let mut lines = message.lines();
    eprintln!("{} {}", err(Tone::Bad, "✗"), err(Tone::Bold, lines.next().unwrap_or_default()));
    for line in lines {
        eprintln!("  {}", err(Tone::Faint, line));
    }
    for hint in hints {
        eprintln!("  {}", commands(hint));
    }
}

/// For scripts: `kind` never changes with the language
pub fn failure_json(e: &Error) {
    let hint = e.hint.as_ref().map(|h| h.replace('`', ""));
    let body =
        serde_json::json!({"error": {"kind": e.kind.name(), "code": e.kind as u8, "message": e.message, "hint": hint}});
    eprintln!("{body:#}");
}

#[derive(Clone, Debug)]
pub struct Cell {
    pub tone: Tone,
    pub text: String,
}

pub fn cell(tone: Tone, text: impl Into<String>) -> Cell {
    Cell { tone, text: text.into() }
}

/// A closed pipe, as with `| head`, is not worth a message
pub fn print(text: &str) {
    let _ = std::io::stdout().write_all(text.as_bytes());
}

/// A table whose first row is the header, with lines in a terminal and as plain aligned text elsewhere. In a narrow
/// terminal the `optional` columns are left out, in that order, and then the `name` column is cut.
pub fn table(rows: &[Vec<Cell>], name: usize, optional: &[usize]) {
    let limit = std::io::stdout().is_terminal().then(|| crossterm::terminal::size().map_or(80, |s| s.0));
    print(&layout(rows, name, optional, limit));
}

/// `limit`: width of the terminal, `None` for plain text
fn layout(rows: &[Vec<Cell>], name: usize, optional: &[usize], limit: Option<u16>) -> String {
    let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
    let mut widths: Vec<usize> =
        (0..columns).map(|c| rows.iter().filter_map(|r| r.get(c)).map(|s| s.text.width()).max().unwrap_or(0)).collect();
    let mut shown: Vec<usize> = (0..columns).collect();
    if let (Some(limit), true) = (limit, name < columns) {
        let limit = limit as usize;
        // Every column has a space on both sides and a line, and there is one more line at the end
        let others = |shown: &[usize], widths: &[usize]| {
            4 + shown.iter().filter(|c| **c != name).map(|c| widths[*c] + 3).sum::<usize>()
        };
        for column in optional {
            if others(&shown, &widths) + widths[name].min(24) > limit {
                shown.retain(|c| c != column);
            }
        }
        widths[name] = widths[name].min(limit.saturating_sub(others(&shown, &widths)).max(8));
    }
    let framed = limit.is_some();
    let rule = |left: &str, cross: &str, right: &str| {
        let parts: Vec<String> = shown.iter().map(|c| "─".repeat(widths[*c] + 2)).collect();
        out(Tone::Faint, &format!("{left}{}{right}", parts.join(cross))) + "\n"
    };
    let bar = out(Tone::Faint, "│");
    let mut text = String::new();
    if framed {
        text.push_str(&rule("╭", "┬", "╮"));
    }
    for (n, row) in rows.iter().enumerate() {
        let cells: Vec<String> = shown
            .iter()
            .map(|&c| {
                let (tone, content) = row.get(c).map_or((Tone::Plain, ""), |cell| (cell.tone, &cell.text));
                let content = fit(content, widths[c] as u16);
                out(tone, &content) + &" ".repeat(widths[c] - content.width())
            })
            .collect();
        if framed {
            text.push_str(&format!("{bar} {} {bar}\n", cells.join(&format!(" {bar} "))));
        } else {
            text.push_str(cells.join("  ").trim_end());
            text.push('\n');
        }
        if framed && n == 0 {
            text.push_str(&rule("├", "┼", "┤"));
        }
    }
    if framed {
        text.push_str(&rule("╰", "┴", "╯"));
    }
    text
}

/// Labels and values, indented under a title
pub fn facts(rows: &[(&str, String)]) {
    let width = rows.iter().map(|r| r.0.width()).max().unwrap_or(0) + 3;
    for (label, value) in rows {
        print(&format!("  {}{}{value}\n", out(Tone::Faint, label), " ".repeat(width - label.width())));
    }
}

/// What is left of a validity
pub fn meter(share: f64, tone: Tone) -> String {
    const WIDTH: usize = 28;
    let full = (share.clamp(0.0, 1.0) * WIDTH as f64).round() as usize;
    out(tone, &"━".repeat(full)) + &out(Tone::Faint, &"─".repeat(WIDTH - full))
}

/// A frame on stderr
pub fn panel(lines: &[Vec<Cell>]) {
    let width = |l: &Vec<Cell>| l.iter().map(|c| c.text.width()).sum::<usize>();
    let inner = lines.iter().map(width).max().unwrap_or(0) + 4;
    let line = |s: &str| err(Tone::Accent, s);
    eprintln!("  {}", line(&format!("╭{}╮", "─".repeat(inner))));
    for l in lines {
        let text: String = l.iter().map(|c| err(c.tone, &c.text)).collect();
        eprintln!("  {}  {text}{}{}", line("│"), " ".repeat(inner - 2 - width(l)), line("│"));
    }
    eprintln!("  {}", line(&format!("╰{}╯", "─".repeat(inner))));
}

/// The one of `names` that was probably meant
pub fn similar<'a>(wanted: &str, names: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let wanted = wanted.to_lowercase();
    names
        .map(|n| (distance(&wanted, &n.to_lowercase()), n))
        .filter(|(d, n)| *d <= wanted.chars().count().max(n.chars().count()) / 3)
        .min_by_key(|(d, _)| *d)
        .map(|(_, n)| n)
}

/// Letters to insert, delete or replace
fn distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.chars().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, y) in b.iter().enumerate() {
            let replaced = diagonal + usize::from(x != *y);
            diagonal = row[j + 1];
            row[j + 1] = replaced.min(diagonal + 1).min(row[j] + 1);
        }
    }
    row[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aligns_and_adapts_to_the_width() {
        let row = |cells: &[&str]| cells.iter().map(|c| cell(Tone::Plain, *c)).collect::<Vec<_>>();
        let small = [row(&["a", "证书", "x"]), row(&["bb", "n", "y"])];
        assert_eq!(layout(&small, 1, &[], None), "a   证书  x\nbb  n     y\n");
        let framed = "╭────┬──────┬───╮\n│ a  │ 证书 │ x │\n├────┼──────┼───┤\n│ bb │ n    │ y │\n╰────┴──────┴───╯\n";
        assert_eq!(layout(&small, 1, &[], Some(80)), framed);
        let wide = [row(&["12345678", &"n".repeat(30), "EC P-256", "valid"])];
        assert!(layout(&wide, 1, &[2, 0], Some(80)).contains("EC P-256"));
        for limit in 20..80 {
            let text = layout(&wide, 1, &[2, 0], Some(limit));
            assert!(text.lines().all(|l| l.width() <= limit as usize) && text.contains("valid"), "{limit}: {text}");
        }
    }

    #[test]
    fn guesses_what_was_meant() {
        assert_eq!(
            similar("www.exmaple.com", ["api.example.com", "www.example.com"].into_iter()),
            Some("www.example.com")
        );
        assert_eq!(similar("grafana", ["www.example.com"].into_iter()), None);
    }
}
