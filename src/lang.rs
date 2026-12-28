//! The language of messages, set once at the start.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::app::Lang;

static ZH: AtomicBool = AtomicBool::new(false);

pub fn set(lang: Lang) {
    ZH.store(lang == Lang::Zh, Ordering::Relaxed);
}

pub fn zh() -> bool {
    ZH.load(Ordering::Relaxed)
}

/// `tr!("{n} days", "{n} 天")`: a formatted message in the language of the user
macro_rules! tr {
    ($en:literal, $zh:literal $(,)?) => {
        if $crate::lang::zh() { format!($zh) } else { format!($en) }
    };
}

/// Messages of the server that people run into. Others are shown as they are.
pub fn server_message(message: &str) -> String {
    if !zh() {
        return message.to_string();
    }
    let known = match message {
        "The certificate does not exist." => "证书不存在",
        "The certificate is not yours." => "这张证书不属于你",
        "The CA does not exist." => "CA 不存在，或者已停用",
        "The CA is not yours." => "你不能使用这个 CA",
        "The CA does not allow sub CA." | "The parent CA does not allow sub CA." => "上级 CA 不允许签发子 CA",
        "Certificate expiry cannot exceed CA expiry" => "有效期不能超过签发 CA 的到期时间",
        "The user does not exist." => "用户不存在",
        "The request does not exist." => "请求不存在",
        "Password validation failed." => "账户密码不正确",
        "Invalid or expired API token." => "API 令牌无效或已过期",
        "Invalid or expired access token." | "The session has ended." => "登录已失效",
        "Insufficient privileges." => "你的账户没有这项权限",
        "The API token does not have the write scope." => "API 令牌没有 write 权限",
        "Too many requests are waiting for approval. Answer them in the web UI first." => {
            "等待批准的请求太多，请先在网页中处理"
        }
        other => return other.to_string(),
    };
    known.to_string()
}
