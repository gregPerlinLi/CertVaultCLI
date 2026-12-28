//! Help and explanations of wrong arguments, in the language of the user.

use clap::builder::styling::{AnsiColor, Styles};
use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{Arg, ArgAction, ColorChoice, Command, CommandFactory};

use crate::Args;
use crate::lang::zh;
use crate::style;

/// Shown in the help of a command, the first also when an argument is missing
const EXAMPLES: &[(&str, &[&str])] = &[
    ("cvcli", &["cvcli login vault.example.com", "cvcli cert list", "cvcli cert export www.example.com --out ./tls"]),
    ("cvcli login", &["cvcli login vault.example.com", "cvcli login vault.example.com --token-stdin < token.txt"]),
    ("cvcli server", &["cvcli server list", "cvcli server use lab"]),
    ("cvcli server use", &["cvcli server use lab"]),
    ("cvcli server remove", &["cvcli server remove lab"]),
    ("cvcli cert", &["cvcli cert list", "cvcli cert show www.example.com"]),
    ("cvcli cert list", &["cvcli cert list", "cvcli cert list --expiring 30", "cvcli cert list example.com --json"]),
    ("cvcli cert show", &["cvcli cert show www.example.com"]),
    ("cvcli cert issue", &["cvcli cert issue --cn app.example.com --san www.app.example.com,10.0.0.1 --out ./tls"]),
    ("cvcli cert renew", &["cvcli cert renew www.example.com --days 90"]),
    (
        "cvcli cert export",
        &["cvcli cert export www.example.com --out ./tls", "cvcli cert export www.example.com --format pfx"],
    ),
    ("cvcli cert ensure", &["cvcli cert ensure --cn app.example.com --out ./tls"]),
    ("cvcli cert comment", &["cvcli cert comment www.example.com \"Public website\""]),
    ("cvcli cert revoke", &["cvcli cert revoke www.example.com --reason key-compromise"]),
    ("cvcli cert delete", &["cvcli cert delete www.example.com"]),
    ("cvcli ca", &["cvcli ca list"]),
    ("cvcli ca show", &["cvcli ca show \"Web CA\""]),
    ("cvcli ca export", &["cvcli ca export \"Web CA\" --chain --out ca.pem"]),
    ("cvcli ca create", &["cvcli ca create --cn \"Web CA\" --parent \"Root CA\" --days 1825"]),
    ("cvcli ca import", &["cvcli ca import ca.pem ca.key", "cvcli ca import ca.pfx"]),
    ("cvcli ca renew", &["cvcli ca renew \"Web CA\" --days 1825"]),
    ("cvcli ca comment", &["cvcli ca comment \"Web CA\" \"Public website\""]),
    ("cvcli ca enable", &["cvcli ca enable \"Web CA\""]),
    ("cvcli ca disable", &["cvcli ca disable \"Web CA\""]),
    ("cvcli ca revoke", &["cvcli ca revoke \"Web CA\" --reason ca-compromise"]),
    ("cvcli ca delete", &["cvcli ca delete \"Web CA\""]),
    ("cvcli ca users", &["cvcli ca users \"Web CA\""]),
    ("cvcli ca bind", &["cvcli ca bind \"Web CA\" alice bob"]),
    ("cvcli ca unbind", &["cvcli ca unbind \"Web CA\" bob"]),
    ("cvcli tool", &["cvcli tool inspect server.pfx", "cvcli tool convert cert.pem key.pem --to pfx"]),
    ("cvcli tool inspect", &["cvcli tool inspect server.pfx"]),
    ("cvcli tool chain", &["cvcli tool chain fullchain.pem ca.pem"]),
    ("cvcli tool match", &["cvcli tool match cert.pem key.pem"]),
    ("cvcli tool convert", &["cvcli tool convert cert.pem chain.pem key.pem --to pfx --out ./windows"]),
    (
        "cvcli renew",
        &[
            "cvcli renew add www.example.com --out /etc/nginx/tls --reload \"systemctl reload nginx\"",
            "cvcli renew",
            "cvcli renew schedule",
        ],
    ),
    (
        "cvcli renew add",
        &[
            "cvcli renew add www.example.com --out /etc/nginx/tls --reload \"systemctl reload nginx\" --token-file /etc/cvcli/token",
        ],
    ),
    ("cvcli renew remove", &["cvcli renew remove www.example.com"]),
    ("cvcli renew schedule", &["cvcli renew schedule", "cvcli renew schedule --cron"]),
    ("cvcli request wait", &["cvcli request wait 3885be11-4084-4538-9fa0-70ffe4c4cbe0"]),
    ("cvcli request cancel", &["cvcli request cancel 3885be11-4084-4538-9fa0-70ffe4c4cbe0"]),
    ("cvcli skill", &["cvcli skill install"]),
    ("cvcli skill install", &["cvcli skill install", "cvcli skill install --project"]),
    ("cvcli completion", &["cvcli completion --install", "cvcli completion zsh"]),
];

const ZH: &[(&str, &str)] = &[
    ("Teach AI agents to use cvcli", "让 AI 助手学会使用 cvcli"),
    ("Install the skill for OpenCode, Claude Code, Codex and others", "为 OpenCode、Claude Code、Codex 等安装技能"),
    ("Only for the project in the current directory", "只安装到当前目录的项目"),
    ("Directory with skills, for other agents", "存放技能的目录，用于其他 AI 助手"),
    ("Print the skill", "输出技能内容"),
    ("Tools for certificate files; nothing is sent to the server", "证书文件工具，不会向服务器发送任何内容"),
    ("Renew the certificates managed on this computer", "续期这台电脑上托管的证书"),
    ("Create a root CA, or an intermediate CA with --parent", "创建根 CA；加上 --parent 则创建中间 CA"),
    ("Import a CA with its private key", "导入 CA 及其私钥"),
    ("File with the certificate, or a PFX file with both", "证书文件，或同时包含证书和私钥的 PFX 文件"),
    ("File with the private key", "私钥文件"),
    ("File with the certificate", "证书文件"),
    ("Renew a CA; it keeps its key", "续期 CA，私钥不变"),
    ("Let a CA issue certificates again", "启用 CA，允许它继续签发证书"),
    ("Stop a CA from issuing certificates", "停用 CA，不再签发证书"),
    ("Revoke an intermediate CA; this cannot be undone", "吊销中间 CA，无法撤销"),
    ("Delete a CA; this cannot be undone", "删除 CA，无法撤销"),
    ("Do not ask; needs --confirm-name too", "不再询问，需要同时使用 --confirm-name"),
    ("Name of the CA, to confirm that it is the right one", "CA 的名称，用来确认没有选错"),
    ("List the users who can use a CA", "列出可以使用某个 CA 的用户"),
    ("List those who cannot use it instead", "改为列出不能使用它的用户"),
    ("Let users request certificates from a CA", "绑定用户，允许他们向 CA 申请证书"),
    ("Stop users from requesting certificates from a CA", "解绑用户，不再允许他们向 CA 申请证书"),
    ("Usernames", "用户名，可以有多个"),
    ("Common name of the CA", "CA 的通用名称"),
    ("CA that signs the new one; a root CA is created without it", "签发新 CA 的上级 CA，省略时创建根 CA"),
    ("Let the new CA sign further CAs; root CAs always can", "允许新 CA 再签发子 CA，根 CA 始终可以"),
    ("Algorithm of a root CA; intermediate CAs follow their parent", "根 CA 的算法，中间 CA 与上级相同"),
    ("Bits of the key: 2048 to 5120 for RSA, 384 or 521 for EC", "密钥长度：RSA 为 2048 到 5120，EC 为 384 或 521"),
    ("Two-letter country code; that of the parent by default", "两位国家代码，默认与上级 CA 相同，下面几项也一样"),
    ("Province or state", "省 / 州"),
    ("City", "城市"),
    ("Organization", "组织"),
    ("Organizational unit", "组织单位"),
    ("Show what is in a certificate, key, PFX or P7B file", "查看证书、私钥、PFX 或 P7B 文件的内容"),
    ("File to read; standard input for -", "要读取的文件，- 表示标准输入"),
    ("Check a chain of certificates: order, signatures and validity", "检查证书链的顺序、签名和有效期"),
    ("Files to read; standard input for -", "要读取的文件，可以有多个，- 表示标准输入"),
    ("Check whether a private key belongs to a certificate", "检查私钥与证书是否匹配"),
    ("Convert certificates and keys to another format", "转换证书和私钥的格式"),
    ("Files to read, e.g. a certificate, its chain and its key", "要读取的文件，例如证书、证书链和私钥"),
    ("Format to write", "目标格式"),
    ("Directory to write to", "输出目录"),
    ("Old encryption for Windows versions before 2019", "使用旧的加密方式，兼容 2019 之前的 Windows"),
    ("Read the password for the new file from this file", "从这个文件读取新文件的密码"),
    ("Format of the files; those without a password", "文件格式，仅限不需要密码的格式"),
    ("Format of the files", "文件格式"),
    ("Read the password that protects the private key from this file", "从这个文件读取保护私钥的密码"),
    ("Only this certificate, by the name of its file", "只处理这一张，填写托管名称"),
    ("Renew even if it is not due yet", "即使未到续期时间也续期"),
    ("Only show what would be done", "只显示会做什么，不实际执行"),
    ("Wait a random time up to this many minutes first, for timers", "先随机等待，最多这么多分钟，供定时任务使用"),
    (
        "Manage a certificate on this computer: write its files and keep them renewed",
        "在这台电脑上托管一张证书：写入文件并保持续期",
    ),
    ("List the managed certificates", "列出托管的证书"),
    ("Stop managing a certificate; its files stay", "停止托管，证书文件会保留"),
    ("Name of the file in certs.d", "托管名称，即 certs.d 中的文件名"),
    ("Run the renewal automatically, twice a day", "设置自动续期，每天检查两次"),
    ("Remove the timer again", "移除定时任务"),
    ("Print the lines for cron instead of installing a timer", "只输出 cron 配置，不安装定时任务"),
    ("Directory for the files", "存放文件的目录"),
    ("Read the password for the private key from this file", "从这个文件读取私钥密码"),
    ("Command that makes the server load the new files", "让服务重新加载证书的命令"),
    ("Owner of the files, as user or user:group", "文件所有者，格式为 用户 或 用户:用户组"),
    ("Permissions of the private key; 640 lets the group read it", "私钥权限，640 表示用户组可读"),
    ("Validity of renewed certificates in days", "续期后的有效期（天）"),
    ("Issue a certificate with a new key instead of renewing", "签发使用新私钥的证书，而不是续期"),
    ("Revoke the replaced certificate once the new one is in use", "新证书启用后吊销旧证书"),
    ("File with the API token to use; needed for timers", "存放 API 令牌的文件，定时任务建议使用"),
    ("Name of the file in certs.d; that of the certificate by default", "托管名称，默认与证书名称相同"),
    ("CertVault in the terminal. Without a command, the interface opens", "在终端中使用 CertVault。不带命令时打开界面"),
    ("Sign in to a server", "登录服务器"),
    ("Sign out and forget the credentials", "退出登录并删除凭据"),
    ("Show the server and the account in use", "显示当前的服务器和账户"),
    ("Servers that are set up", "管理已添加的服务器"),
    ("SSL certificates", "SSL 证书"),
    ("Certificate authorities you can use", "你可以使用的 CA"),
    ("Private key requests waiting for approval in the web UI", "等待网页批准的私钥请求"),
    ("Your recent operations", "你最近的操作"),
    ("Set up completion with the Tab key", "设置 Tab 键补全"),
    ("Name or address of the server, instead of the current one", "使用指定的服务器（名称或地址），而不是当前服务器"),
    ("Print JSON", "以 JSON 输出"),
    ("Language, follows the system by default", "语言，默认跟随系统"),
    ("Color theme", "界面主题"),
    ("Colors to use, detected by default", "使用的颜色，默认自动识别"),
    ("Show everything without animations", "不显示动画"),
    ("Address of the server; the current one by default", "服务器地址，默认为当前服务器"),
    ("Name for this server", "为这台服务器取的名称"),
    ("Show a code to enter on another device", "显示代码，在另一台设备上输入"),
    ("Read an API token from standard input", "从标准输入读取 API 令牌"),
    ("List the servers", "列出服务器"),
    ("Use a server from now on", "切换当前服务器"),
    ("Forget a server and its credentials", "移除服务器及其凭据"),
    ("Name of the server", "服务器名称"),
    ("List your certificates, the most urgent first", "列出你的证书，最快到期的在前"),
    ("Search in names and UUIDs", "搜索名称和 UUID"),
    ("Only those that expire within this many days", "只列出多少天内到期的证书"),
    ("Show one certificate", "查看一张证书"),
    ("Issue a certificate", "签发证书"),
    ("Renew a certificate; it keeps its key and UUID", "续期证书，私钥和 UUID 不变"),
    ("Validity in days", "有效期（天）"),
    ("Revoke the version that is replaced", "同时吊销被替换的版本"),
    ("Write a certificate, its chain and its private key to files", "把证书、证书链和私钥导出为文件"),
    ("Issue, renew or only download, whatever is needed; made for CI", "按需签发、续期或只下载，适合在 CI 中使用"),
    ("Change the comment, which is the name shown in CertVault", "修改备注，也就是 CertVault 中显示的名称"),
    ("Revoke a certificate; this cannot be undone", "吊销证书，无法撤销"),
    ("Also revoke earlier versions, which have the same key", "同时吊销使用同一私钥的历史版本"),
    ("Do not ask", "不再询问，直接执行"),
    ("Delete a certificate; this cannot be undone", "删除证书，无法撤销"),
    ("Also revoke it", "同时吊销"),
    ("Name, UUID or start of the UUID", "证书名称、UUID 或 UUID 开头"),
    ("New comment", "新的备注"),
    ("Why it is revoked", "吊销原因"),
    ("Common name, usually the host name", "通用名称，通常是域名"),
    (
        "Further host names, IP addresses, URIs or emails; the common name is included",
        "其他域名、IP 地址、URI 或邮箱，用逗号分隔；会自动包含通用名称",
    ),
    ("Name or UUID of the CA; not needed when there is only one", "CA 的名称或 UUID，只有一个 CA 时可以省略"),
    ("Bits of the key. The algorithm is that of the CA", "密钥长度，算法与 CA 相同"),
    ("Name shown in CertVault; the common name by default", "CertVault 中显示的名称，默认为通用名称"),
    ("Write the certificate, the chain and the private key to this directory", "把证书、证书链和私钥写入这个目录"),
    (
        "Renew when fewer days are left; a third of the validity by default",
        "剩余天数少于此值时续期，默认为有效期的三分之一",
    ),
    ("Names, UUIDs or starts of UUIDs", "证书名称、UUID 或 UUID 开头，可以有多个"),
    ("Directory to write to; several certificates get one each in it", "导出目录；导出多张证书时各建一个子目录"),
    ("Only the certificate and its chain", "只导出证书和证书链"),
    (
        "Confirm with the account password from standard input instead of the web UI",
        "从标准输入读取账户密码来确认，不经过网页",
    ),
    (
        "Print the request instead of waiting for the approval; go on with: cvcli request wait",
        "只显示请求，不等待批准；之后用 cvcli request wait 继续",
    ),
    (
        "Print to standard output, private key included. Do not use it where an AI reads along",
        "输出到标准输出，包含私钥。AI 能看到输出时请勿使用",
    ),
    ("List the CAs", "列出 CA"),
    ("Show one CA", "查看一个 CA"),
    ("Write the certificate of a CA to a file, or print it", "导出 CA 证书到文件，或直接输出"),
    ("Name or UUID of the CA", "CA 的名称或 UUID"),
    ("With the CAs above it, root included", "包含所有上级 CA 和根 CA"),
    ("File to write; printed when omitted", "写入的文件，省略时直接输出"),
    ("Wait for the approval and write the files", "等待批准并写入文件"),
    ("Take a request back", "取消请求"),
    ("ID of the request", "请求编号"),
    ("How many", "显示多少条"),
    ("Your shell, when it is not the one in use", "Shell 类型，默认为当前使用的 Shell"),
    ("Change the configuration of the shell instead of printing the script", "直接写入 Shell 配置，而不是输出脚本"),
];

/// The commands with help in the language of the user
pub fn command() -> Command {
    let color = |on| if on { ColorChoice::Always } else { ColorChoice::Never };
    dress(Args::command(), "cvcli").color(color(style::colored_out())).styles(
        Styles::styled()
            .header(AnsiColor::Blue.on_default().bold())
            .usage(AnsiColor::Blue.on_default().bold())
            .literal(AnsiColor::Cyan.on_default())
            .placeholder(AnsiColor::BrightBlack.on_default()),
    )
}

fn dress(cmd: Command, path: &str) -> Command {
    let root = path == "cvcli";
    let flag =
        |id: &'static str, short, action, help: String| Arg::new(id).short(short).long(id).action(action).help(help);
    let mut cmd = cmd.disable_help_subcommand(true).disable_help_flag(true).disable_version_flag(true).arg(flag(
        "help",
        'h',
        ArgAction::Help,
        tr!("Show this help", "显示帮助"),
    ));
    if root {
        cmd = cmd.arg(flag("version", 'V', ArgAction::Version, tr!("Show the version", "显示版本")));
    }
    cmd = cmd.mut_args(|arg| {
        let mut help = arg.get_help().map(|h| translate(&h.to_string())).unwrap_or_default();
        let details = details(&arg);
        if !details.is_empty() {
            help = format!("{help} [{}]", details.join(tr!("; ", "；").as_str()));
        }
        let arg = arg.help(help).hide_env(true);
        let takes_values = arg.get_action().takes_values();
        let arg = if takes_values { arg.hide_default_value(true).hide_possible_values(true) } else { arg };
        match (arg.is_positional(), arg.is_global_set()) {
            (_, true) => arg.help_heading(tr!("Global options", "全局选项").leak() as &'static str),
            (true, _) if zh() => arg.help_heading("参数"),
            (false, _) if zh() => arg.help_heading("选项"),
            _ => arg,
        }
    });
    if let Some(about) = cmd.get_about().map(|a| translate(&a.to_string())) {
        cmd = cmd.about(about);
    }
    if zh() {
        cmd = cmd
            .subcommand_help_heading("命令")
            .subcommand_value_name("命令")
            .help_template("{about}\n\n\x1b[1m\x1b[34m用法：\x1b[0m{usage}\n\n{all-args}{after-help}");
    }
    if zh() {
        // Everything after the name of the command, which is not known to be a subcommand here
        let usage = cmd.clone().render_usage().to_string();
        let rest = usage.split_once(cmd.get_name()).map_or("", |(_, r)| r);
        cmd = cmd.override_usage(format!("{path}{}", rest.replace("[OPTIONS]", "[选项]")));
    }
    let examples = examples(path);
    if !examples.is_empty() {
        let title = tr!("Examples:", "示例：");
        cmd = cmd.after_help(format!("\x1b[1m\x1b[34m{title}\x1b[0m\n  {}", examples.join("\n  ")));
    }
    let names: Vec<String> = cmd.get_subcommands().map(|c| c.get_name().to_string()).collect();
    for name in names {
        let path = format!("{path} {name}");
        cmd = cmd.mut_subcommand(name, |c| dress(c, &path));
    }
    cmd
}

/// What clap would add to the help in English
fn details(arg: &Arg) -> Vec<String> {
    let mut out = Vec::new();
    let join = |v: Vec<String>| v.join(tr!(", ", "、").as_str());
    let values: Vec<String> = arg.get_possible_values().iter().map(|v| v.get_name().to_string()).collect();
    if arg.get_action().takes_values() && !values.is_empty() {
        out.push(join(values));
    }
    let default: Vec<String> = arg.get_default_values().iter().map(|v| v.to_string_lossy().into_owned()).collect();
    if arg.get_action().takes_values() && !default.is_empty() {
        let default = join(default);
        out.push(tr!("default: {default}", "默认：{default}"));
    }
    if let Some(name) = arg.get_env() {
        let name = name.to_string_lossy();
        out.push(tr!("or set {name}", "或设置 {name}"));
    }
    out
}

fn translate(text: &str) -> String {
    let found = ZH.iter().find(|(en, _)| zh() && *en == text);
    found.map_or(text, |(_, t)| t).to_string()
}

fn examples(path: &str) -> &'static [&'static str] {
    EXAMPLES.iter().find(|(p, _)| *p == path).map_or(&[], |(_, e)| e)
}

/// The command that was typed as far as it exists, e.g. `cvcli cert`
fn typed_path(args: &[String]) -> String {
    let root = Args::command();
    let (mut cmd, mut path) = (&root, "cvcli".to_string());
    for arg in args.iter().filter(|a| !a.starts_with('-')) {
        if let Some(next) = cmd.find_subcommand(arg) {
            cmd = next;
            path = format!("{path} {arg}");
        }
    }
    path
}

/// What was typed, with one word replaced
fn corrected(args: &[String], wrong: &str, right: &str) -> String {
    let quote = |a: &str| if a.contains([' ', '"', '$', '*', '`']) { format!("'{a}'") } else { a.to_string() };
    let mut done = false;
    let mut words = vec!["cvcli".to_string()];
    for arg in args {
        let (name, value) = arg.split_once('=').map_or((arg.as_str(), None), |(n, v)| (n, Some(v)));
        if !done && (arg == wrong || name == wrong || value == Some(wrong)) {
            done = true;
            words.push(quote(&arg.replacen(wrong, right, 1)));
        } else {
            words.push(quote(arg));
        }
    }
    words.join(" ")
}

/// Explains what is wrong with the arguments; returns the message and how to go on
fn explain(e: &clap::Error, args: &[String]) -> Option<(String, Vec<String>)> {
    let strings = |kind| match e.get(kind) {
        Some(ContextValue::String(s)) => vec![s.clone()],
        Some(ContextValue::Strings(s)) => s.clone(),
        Some(ContextValue::StyledStr(s)) => vec![s.to_string()],
        Some(ContextValue::StyledStrs(s)) => s.iter().map(|s| s.to_string()).collect(),
        _ => Vec::new(),
    };
    let first = |kind| strings(kind).into_iter().next().unwrap_or_default();
    let name = |s: String| s.split_whitespace().next().unwrap_or_default().to_string();
    let path = typed_path(args);
    let mut hints = Vec::new();
    let mut suggest = |wrong: &str, right: &str| {
        let fixed = corrected(args, wrong, right);
        hints.push(tr!("Did you mean `{fixed}`?", "你是不是想输入：`{fixed}`"));
    };
    let message = match e.kind() {
        ErrorKind::InvalidSubcommand => {
            let wrong = first(ContextKind::InvalidSubcommand);
            let mut near = strings(ContextKind::SuggestedSubcommand);
            // The most similar one is the last
            if let Some(right) = near.pop() {
                suggest(&wrong, &right);
            }
            tr!("There is no command \"{wrong}\"", "没有“{wrong}”这个命令")
        }
        ErrorKind::UnknownArgument => {
            let wrong = name(first(ContextKind::InvalidArg));
            if let Some(right) = strings(ContextKind::SuggestedArg).into_iter().next() {
                suggest(&wrong, &name(right));
            }
            if wrong.starts_with('-') {
                tr!("`{path}` has no option {wrong}", "`{path}` 没有 {wrong} 这个选项")
            } else {
                tr!("\"{wrong}\" is one argument too many", "多了一个参数“{wrong}”")
            }
            .replace('`', "")
        }
        ErrorKind::MissingRequiredArgument => {
            let missing = strings(ContextKind::InvalidArg).join(tr!(", ", "、").as_str());
            if let Some(example) = examples(&path).first() {
                hints.push(tr!("For example: `{example}`", "例如：`{example}`"));
            }
            tr!("Missing: {missing}", "缺少参数：{missing}")
        }
        ErrorKind::InvalidValue | ErrorKind::ValueValidation => {
            let (option, value) = (name(first(ContextKind::InvalidArg)), first(ContextKind::InvalidValue));
            let valid = strings(ContextKind::ValidValue);
            if let Some(right) = strings(ContextKind::SuggestedValue).into_iter().next() {
                suggest(&value, &right);
            }
            let source = std::error::Error::source(e).map(|s| s.to_string()).unwrap_or_default();
            if !valid.is_empty() {
                let list = valid.join(tr!(", ", "、").as_str());
                hints.push(tr!("Possible values: {list}", "可以使用：{list}"));
            } else if let Some((min, max)) = source.split_once(" is not in ").and_then(|(_, r)| r.split_once("..=")) {
                hints.push(tr!("Use a number from {min} to {max}", "请输入 {min} 到 {max} 之间的整数"));
            } else if source.contains("digit") || source.contains("integer") {
                hints.push(tr!("Use a whole number", "请输入整数"));
            } else if !source.is_empty() {
                hints.push(source);
            }
            if value.is_empty() {
                tr!("{option} needs a value", "{option} 后面缺少值")
            } else {
                tr!("\"{value}\" cannot be used for {option}", "“{value}”不能用于 {option}")
            }
        }
        ErrorKind::ArgumentConflict => {
            let one = name(first(ContextKind::InvalidArg));
            let other: Vec<String> = strings(ContextKind::PriorArg).into_iter().map(name).collect();
            let other = other.join(tr!(", ", "、").as_str());
            if other.is_empty() || other == one {
                tr!("{one} can only be given once", "{one} 只能使用一次")
            } else {
                tr!("{one} and {other} cannot be used together", "{one} 和 {other} 不能同时使用")
            }
        }
        _ => return None,
    };
    hints.push(tr!("All options: `{path} --help`", "查看用法：`{path} --help`"));
    Some((message, hints))
}

/// Prints help or an error of the arguments; returns the exit code
pub fn report(e: &clap::Error, args: &[String]) -> u8 {
    if !e.use_stderr() {
        let _ = e.print();
        return 0;
    }
    match explain(e, args) {
        Some((message, hints)) => style::failure(&message, &hints),
        None if style::colored_err() => eprint!("{}", e.render().ansi()),
        None => eprint!("{}", e.render()),
    }
    2
}

#[cfg(test)]
mod tests {
    use super::*;

    fn visit(cmd: &Command, path: String, f: &mut dyn FnMut(&Command, &str)) {
        f(cmd, &path);
        for c in cmd.get_subcommands() {
            visit(c, format!("{path} {}", c.get_name()), f);
        }
    }

    #[test]
    fn everything_is_explained_in_both_languages() {
        let mut missing = Vec::new();
        visit(&Args::command(), "cvcli".into(), &mut |cmd, path| {
            let mut check = |what: String, help: Option<String>| match help {
                Some(h) if ZH.iter().any(|(en, _)| *en == h) => {}
                other => missing.push(format!("{what}: {other:?}")),
            };
            check(path.into(), cmd.get_about().map(|a| a.to_string()));
            for a in cmd.get_arguments() {
                check(format!("{path} {}", a.get_id()), a.get_help().map(|h| h.to_string()));
            }
        });
        assert!(missing.is_empty(), "{missing:#?}");
    }

    #[test]
    fn examples_are_valid() {
        for (path, examples) in EXAMPLES {
            for example in *examples {
                assert!(example.starts_with(path), "{example}");
                let example = example.split(" < ").next().unwrap();
                let words: Vec<String> = example
                    .split('"')
                    .enumerate()
                    .flat_map(|(i, part)| match i % 2 {
                        1 => vec![part.to_string()],
                        _ => part.split_whitespace().map(String::from).collect(),
                    })
                    .collect();
                let result = Args::command().try_get_matches_from(words);
                assert!(result.is_ok(), "{example}: {}", result.unwrap_err());
            }
        }
    }

    fn explained(line: &str) -> (String, Vec<String>) {
        let args: Vec<String> = line.split(' ').map(String::from).collect();
        let e = dress(Args::command(), "cvcli").try_get_matches_from(line.split(' ')).unwrap_err();
        explain(&e, &args[1..]).unwrap()
    }

    #[test]
    fn explains_mistakes() {
        assert!(explained("cvcli cert lst").1[0].contains("`cvcli cert list`"));
        assert!(explained("cvcli cert issue --cnn x").1[0].contains("`cvcli cert issue --cn x`"));
        assert!(explained("cvcli cert issue").0.contains("--cn"));
        assert!(explained("cvcli cert issue").1[0].contains("cvcli cert issue --cn"));
        assert_eq!(explained("cvcli cert list --expiring abc").1[0], "Use a whole number");
        assert_eq!(explained("cvcli cert renew x --days 0").1[0], "Use a number from 1 to 3650");
        assert!(explained("cvcli cert revoke x --reason foo").1[0].contains("key-compromise"));
        assert!(explained("cvcli login a --device --token-stdin").0.contains("cannot be used together"));
    }
}
