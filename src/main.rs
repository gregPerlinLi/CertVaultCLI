#[macro_use]
mod lang;

mod actions;
mod api;
mod app;
mod bundle;
mod ca;
mod cli;
mod color;
mod completion;
mod config;
mod data;
mod der;
mod dialogs;
mod dns;
mod error;
mod files;
mod formats;
mod forms;
mod login;
mod logo;
mod renew;
mod seal;
mod skill;
mod sky;
mod style;
mod theme;
mod tool;
mod ui;
mod usage;
mod x509;

use std::io::{self, stdout};
use std::time::Duration;

use app::{App, Lang};
use clap::{FromArgMatches, Parser, ValueEnum};
use clap_complete::engine::ArgValueCompleter;
use crossterm::event::{self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture};
use crossterm::execute;
use theme::{Depth, Mode, Theme};

#[derive(Clone, Copy, ValueEnum)]
enum LangArg {
    En,
    Zh,
}

#[derive(Clone, Copy, ValueEnum)]
enum ThemeArg {
    Dark,
    Light,
}

#[derive(Clone, Copy, ValueEnum)]
enum ColorArg {
    Truecolor,
    #[value(name = "256")]
    Ansi256,
    None,
}

/// CertVault in the terminal. Without a command, the interface opens
#[derive(Parser)]
#[command(name = "cvcli", version)]
struct Args {
    #[command(subcommand)]
    command: Option<cli::Command>,
    /// Name or address of the server, instead of the current one
    #[arg(long, global = true, add = ArgValueCompleter::new(completion::servers))]
    server: Option<String>,
    /// Print JSON
    #[arg(long, global = true)]
    json: bool,
    /// Language, follows the system by default
    #[arg(long, global = true, value_enum, env = "CVCLI_LANG")]
    lang: Option<LangArg>,
    /// Color theme
    #[arg(long, value_enum, env = "CVCLI_THEME")]
    theme: Option<ThemeArg>,
    /// Colors to use, detected by default
    #[arg(long, global = true, value_enum, env = "CVCLI_COLOR")]
    color: Option<ColorArg>,
    /// Show everything without animations
    #[arg(long, global = true, env = "CVCLI_REDUCED_MOTION")]
    reduced_motion: bool,
}

fn system_lang() -> Lang {
    let value = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .filter_map(|k| std::env::var(k).ok())
        .find(|v| !v.is_empty())
        .unwrap_or_default();
    if value.starts_with("zh") { Lang::Zh } else { Lang::En }
}

fn system_mode() -> Mode {
    let background = std::env::var("COLORFGBG").ok().and_then(|v| v.rsplit(';').next()?.parse::<u8>().ok());
    match background {
        Some(7 | 9..=15) => Mode::Light,
        _ => Mode::Dark,
    }
}

/// An option that is needed before the arguments are parsed, because it decides how their errors look
fn early<T: ValueEnum>(args: &[String], option: &str, variable: &str) -> Option<T> {
    let mut words = args.iter();
    let given = words.find_map(|a| match a.strip_prefix(option)? {
        "" => Some(None),
        rest => rest.strip_prefix('=').map(|v| Some(v.to_string())),
    });
    let value = match given {
        Some(Some(value)) => Some(value),
        Some(None) => words.next().cloned(),
        None => std::env::var(variable).ok(),
    };
    T::from_str(&value?, true).ok()
}

fn main() -> std::process::ExitCode {
    let arguments: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let lang = match early(&arguments, "--lang", "CVCLI_LANG") {
        Some(LangArg::En) => Lang::En,
        Some(LangArg::Zh) => Lang::Zh,
        None => system_lang(),
    };
    lang::set(lang);
    cli::local(time::OffsetDateTime::now_utc());
    clap_complete::CompleteEnv::with_factory(usage::command).var(completion::VARIABLE).bin("cvcli").complete();
    let depth = early(&arguments, "--color", "CVCLI_COLOR").map(|c| match c {
        ColorArg::Truecolor => Depth::TrueColor,
        ColorArg::Ansi256 => Depth::Ansi256,
        ColorArg::None => Depth::Mono,
    });
    style::init(depth);
    let parsed = usage::command().try_get_matches().and_then(|m| Args::from_arg_matches(&m));
    let args = match parsed {
        Ok(args) => args,
        Err(e) => return std::process::ExitCode::from(usage::report(&e, &arguments)),
    };
    let context = cli::Context { lang, json: args.json, server: args.server, still: args.reduced_motion };
    if let Some(command) = args.command {
        return match cli::run(&context, command) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(e) => {
                if args.json {
                    style::failure_json(&e);
                } else {
                    style::failure(&e.message, e.hint.as_slice());
                }
                std::process::ExitCode::from(e.kind as u8)
            }
        };
    }
    let mode = match args.theme {
        Some(ThemeArg::Dark) => Mode::Dark,
        Some(ThemeArg::Light) => Mode::Light,
        None => system_mode(),
    };
    // Also restores the terminal after a panic
    let mut terminal = ratatui::init();
    let depth = depth.unwrap_or_else(color::detect);
    // crossterm drops all colors on its own when NO_COLOR is set
    crossterm::style::force_color_output(depth != Depth::Mono);
    let mut app = App::new(context, Theme::new(mode, depth));
    app.connect();
    let result =
        execute!(stdout(), EnableMouseCapture, EnableBracketedPaste).and_then(|()| run(&mut terminal, &mut app));
    let _ = execute!(stdout(), DisableMouseCapture, DisableBracketedPaste);
    ratatui::restore();
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("✗ {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run(terminal: &mut ratatui::DefaultTerminal, app: &mut App) -> io::Result<()> {
    while !app.quit {
        app.tick();
        terminal.draw(|frame| ui::draw(frame, app))?;
        if event::poll(app.frame_time())? {
            app.handle(event::read()?);
            // Mouse movement arrives in bursts: take all of it before drawing again
            while !app.quit && event::poll(Duration::ZERO)? {
                app.handle(event::read()?);
            }
        }
    }
    Ok(())
}
