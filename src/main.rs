mod api;
mod app;
mod cli;
mod color;
mod config;
mod demo;
mod error;
mod files;
mod login;
mod logo;
mod seal;
mod sky;
mod theme;
mod ui;
mod x509;

use std::io::{self, stdout};
use std::time::Duration;

use app::{App, Lang};
use clap::{Parser, ValueEnum};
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

/// CertVault in the terminal. Without a command, the interface opens (still a prototype with fictional data)
#[derive(Parser)]
#[command(name = "cvcli", version)]
struct Args {
    #[command(subcommand)]
    command: Option<cli::Command>,
    /// Name or address of the server, instead of the current one
    #[arg(long, global = true)]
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
    #[arg(long, value_enum, env = "CVCLI_COLOR")]
    color: Option<ColorArg>,
    /// Show everything without animations
    #[arg(long, env = "CVCLI_REDUCED_MOTION")]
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

fn main() -> std::process::ExitCode {
    let args = Args::parse();
    let lang = match args.lang {
        Some(LangArg::En) => Lang::En,
        Some(LangArg::Zh) => Lang::Zh,
        None => system_lang(),
    };
    if let Some(command) = args.command {
        let context = cli::Context { lang, json: args.json, server: args.server };
        return match cli::run(&context, command) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("✗ {e}");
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
    let depth = match args.color {
        Some(ColorArg::Truecolor) => Depth::TrueColor,
        Some(ColorArg::Ansi256) => Depth::Ansi256,
        Some(ColorArg::None) => Depth::Mono,
        None => color::detect(),
    };
    // crossterm drops all colors on its own when NO_COLOR is set
    crossterm::style::force_color_output(depth != Depth::Mono);
    let mut app = App::new(lang, Theme::new(mode, depth), args.reduced_motion);
    let result = execute!(stdout(), EnableMouseCapture, EnableBracketedPaste).and_then(|()| run(&mut terminal, &mut app));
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
