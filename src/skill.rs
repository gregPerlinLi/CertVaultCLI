//! Instructions for AI agents, installed where they look for skills.

use std::path::{Path, PathBuf};

use clap::{Subcommand, ValueHint};
use serde_json::json;

use crate::cli::Context;
use crate::error::{Error, Result};
use crate::{files, style};

const SKILL: &str = include_str!("../skill/SKILL.md");

#[derive(Subcommand)]
pub enum SkillCommand {
    /// Install the skill for OpenCode, Claude Code, Codex and others
    Install {
        /// Only for the project in the current directory
        #[arg(long)]
        project: bool,
        /// Directory with skills, for other agents
        #[arg(long, conflicts_with = "project", value_hint = ValueHint::DirPath)]
        dir: Option<PathBuf>,
    },
    /// Print the skill
    Show,
}

pub fn run(ctx: &Context, command: SkillCommand) -> Result<()> {
    let (project, dir) = match command {
        SkillCommand::Show => {
            style::print(SKILL);
            return Ok(());
        }
        SkillCommand::Install { project, dir } => (project, dir),
    };
    let targets = match dir {
        Some(dir) => vec![dir],
        None if project => directories(Path::new("."), true),
        None => {
            let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
            let home = home
                .filter(|h| !h.is_empty())
                .ok_or_else(|| Error::failed(tr!("No home directory; use --dir", "找不到主目录，请使用 --dir")))?;
            let home = PathBuf::from(home);
            directories(&home, home.join(".claude").is_dir())
        }
    };
    let mut written = Vec::new();
    for target in targets {
        let path = target.join("cvcli").join("SKILL.md");
        files::write(&path, SKILL.as_bytes(), files::PUBLIC)?;
        written.push(path);
    }
    let list: Vec<String> = written.iter().map(|p| format!("\n  {}", p.display())).collect();
    ctx.done(json!({"files": written}), &(tr!("Skill installed", "技能已安装") + &list.concat()));
    if !ctx.json {
        style::tip(&tr!("It works in every new session of your agent", "重新开始 AI 助手的会话后生效"));
    }
    Ok(())
}

/// `.agents` is read by most agents, Claude Code only knows its own
fn directories(base: &Path, claude: bool) -> Vec<PathBuf> {
    let mut all = vec![base.join(".agents/skills")];
    if claude {
        all.push(base.join(".claude/skills"));
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usage;

    /// Every command in the table has to exist
    #[test]
    fn mentions_only_real_commands() {
        let command = usage::command();
        let rows = SKILL.lines().filter(|l| l.starts_with("| ") && l.contains('`'));
        let mut checked = 0;
        for example in rows.flat_map(|l| l.rsplit("| ").next().unwrap_or_default().split('`').skip(1).step_by(2)) {
            let mut at = &command;
            for word in example.split_whitespace().take(2) {
                match at.find_subcommand(word) {
                    Some(next) => at = next,
                    None => assert!(!at.has_subcommands(), "{example}"),
                }
            }
            checked += 1;
        }
        assert!(checked > 15);
    }
}
