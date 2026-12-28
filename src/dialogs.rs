//! Everything that opens on top of a page.

use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use time::OffsetDateTime;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::app::*;
use crate::error::Error;
use crate::forms::{self, Browser, Field, Form, Id, Input, Task, Waiting};
use crate::style::Tone;
use crate::theme::blend;
use crate::tool::Section;
use crate::ui::{Painter, Rgb, ca_details, cells, cert_details, ease_out, spinner};

const LABEL: u16 = 16;

/// Lines of at most `width` cells, broken at spaces or between Chinese characters
pub fn wrap(text: &str, width: u16) -> Vec<String> {
    let width = width.max(4) as usize;
    let mut out = Vec::new();
    for line in text.lines() {
        let mut rest = line;
        while rest.width() > width {
            let (mut used, mut end, mut good) = (0, 0, 0);
            for (i, c) in rest.char_indices() {
                let w = c.width().unwrap_or(0);
                if used + w > width {
                    break;
                }
                used += w;
                end = i + c.len_utf8();
                if c == ' ' || (w == 2 && !rest[end..].starts_with(['，', '。', '、', '：', '；', '）', '”'])) {
                    good = end;
                }
            }
            let at = if good > 0 { good } else { end };
            out.push(rest[..at].trim_end().to_string());
            rest = rest[at..].trim_start();
        }
        out.push(rest.to_string());
    }
    out
}

fn plain(hint: &str) -> String {
    hint.replace('`', "")
}

fn error_lines(e: &Error, width: u16) -> Vec<(String, bool)> {
    let mut lines: Vec<(String, bool)> = wrap(&e.message, width).into_iter().map(|l| (l, true)).collect();
    lines.extend(e.hint.iter().flat_map(|h| wrap(&plain(h), width)).map(|l| (l, false)));
    lines
}

/// Draws the open dialog; returns how far it can be scrolled
pub fn draw(p: &mut Painter, area: Rect, app: &App, lift: u16) -> usize {
    match &app.overlay {
        Some(Overlay::Palette { query, selected }) => palette(p, area, app, query, *selected, lift),
        Some(Overlay::Form(f)) => form(p, area, app, f, lift),
        Some(Overlay::Cert) => {
            let r = dialog(p, area, 72, 32, p.lang.t("Certificate", "证书"), lift);
            let r = button_hint(p, r);
            cert_details(p, r, app);
        }
        Some(Overlay::Ca) => {
            let r = dialog(p, area, 72, 24, p.lang.t("Certificate authority", "CA 证书"), lift);
            let r = button_hint(p, r);
            ca_details(p, r, app);
        }
        Some(Overlay::Users(u)) => users(p, area, app, u, lift),
        Some(Overlay::Servers { list, selected }) => servers(p, area, list, *selected, lift),
        Some(Overlay::Show { title, sections, note, scroll }) => {
            return show(p, area, title, sections, note, *scroll, lift);
        }
        Some(Overlay::Help) => help(p, area, lift),
        None => {}
    }
    0
}

/// The keys of a dialog with buttons on its last line; returns the rest
fn button_hint(p: &mut Painter, r: Rect) -> Rect {
    let hint =
        p.lang.t("Tab or arrows choose · Enter confirm · Esc close", "Tab 或方向键 选择 · Enter 确认 · Esc 关闭");
    p.text(r.x, r.bottom().saturating_sub(1), r.width, hint, p.th.ink_faint);
    Rect { height: r.height.saturating_sub(2), ..r }
}

/// A dialog in the middle; `lift` starts it a row lower
fn dialog(p: &mut Painter, area: Rect, w: u16, h: u16, title: &str, lift: u16) -> Rect {
    let w = w.min(area.width - 2);
    let h = h.min(area.height - 2);
    let y = (area.y + (area.height - h) / 2 + lift).min(area.bottom() - h);
    let r = Rect::new(area.x + (area.width - w) / 2, y, w, h);
    // Wide characters cut in half by the edges: the left ones would shift the line, the right ones leave a hole
    for y in r.y..r.bottom() {
        if r.x > 0 && p.buf[(r.x - 1, y)].symbol().width() > 1 {
            p.buf[(r.x - 1, y)].set_symbol(" ");
        }
        if r.right() < area.right() && p.buf[(r.right() - 1, y)].symbol().width() > 1 {
            let bg = p.buf[(r.right() - 1, y)].bg;
            p.buf[(r.right(), y)].set_symbol(" ").set_bg(bg);
        }
    }
    let inner = p.island(r, title, p.th.overlay, p.th.accent);
    p.click(r, Action::Nothing);
    let close = Rect::new(r.right() - 5, r.y, 3, 1);
    p.text(close.x, close.y, 3, " × ", p.th.ink_muted);
    p.click(close, Action::Close);
    inner
}

/// The first entry of a list to show, so the selected one is visible
fn first(selected: usize, len: usize, rows: usize) -> usize {
    selected.saturating_sub(rows / 2).min(len.saturating_sub(rows))
}

fn palette(p: &mut Painter, area: Rect, app: &App, query: &str, selected: usize, lift: u16) {
    let th = p.th;
    let commands = app.commands(query);
    let r = dialog(p, area, 68, 20, p.lang.t("Commands", "命令面板"), lift);
    let used = p.text(r.x + 2, r.y, r.width - 4, query, th.ink);
    p.text(r.x, r.y, 1, "›", th.accent);
    p.text(r.x + 2 + used, r.y, 1, "▏", th.accent);
    if query.is_empty() {
        let hint = p.lang.t("Type a command, certificate or CA", "输入命令、证书或 CA 名称");
        p.text(r.x + 3, r.y, r.width - 3, hint, th.ink_faint);
    }
    p.rule(r, r.y + 1);
    let rows = (r.height - 2) as usize;
    let first = selected.saturating_sub(rows - 1);
    if commands.is_empty() {
        p.center(r, r.y + 5, p.lang.t("Nothing matches", "没有匹配的结果"), th.ink_muted);
    }
    for (n, (name, key, _)) in commands.iter().enumerate().skip(first).take(rows) {
        let y = r.y + 2 + (n - first) as u16;
        let row = Rect::new(r.x - 1, y, r.width + 2, 1);
        p.row_background(row, n == selected);
        p.text(r.x + 1, y, r.width - 8, name, if n == selected { th.accent } else { th.ink });
        p.right(r.right(), y, key, th.ink_faint);
        p.click(row, Action::Run(n));
    }
}

fn form(p: &mut Painter, area: Rect, app: &App, f: &Form, lift: u16) {
    let th = p.th;
    let width = 92.min(area.width - 2);
    let inside = width - 4;
    // The value of a name is on the line of its type
    let shown: Vec<usize> = (0..f.fields.len()).filter(|&n| f.shown(n) && f.fields[n].id != Id::NameValue).collect();
    let line = |n: usize| if f.fields.get(n).is_some_and(|x| x.id == Id::NameValue) { n - 1 } else { n };
    let note = wrap(&f.note, inside);
    let error = f.error.as_ref().map_or(Vec::new(), |e| error_lines(e, inside));
    let extra = |lines: usize| if lines > 0 { lines as u16 + 1 } else { 0 };
    let around = extra(note.len()) + extra(error.len()) + 4;
    let room = area.height.saturating_sub(2 + around);
    let gap = if shown.len() as u16 * 2 <= room { 2 } else { 1 };
    let mut height = around + (shown.len() as u16 * gap).min(room);
    if f.browser.is_some() {
        height = height.max(24);
    } else if f.busy.is_some() || f.done.is_some() {
        height = height.max(15);
    }
    let r = dialog(p, area, width, height, &f.title, lift);
    if f.task == Task::Issue && (f.busy.is_some() || f.done.is_some()) {
        return issuing(p, r, app, f);
    }
    if let Some(busy) = &f.busy {
        return waiting(p, r, app, busy.waiting.as_ref(), app.since(busy.since));
    }
    if let Some(b) = &f.browser {
        return browser(p, r, b);
    }

    let mut y = r.y;
    for line in &note {
        p.text(r.x, y, r.width, line, if f.danger { th.warn } else { th.ink_faint });
        y += 1;
    }
    y += u16::from(!note.is_empty());
    let bottom = r.bottom().saturating_sub(2 + extra(error.len()));
    let rows = (bottom.saturating_sub(y) / gap).max(1) as usize;
    let at = shown.iter().position(|&n| n == line(f.focus)).unwrap_or(shown.len().saturating_sub(1));
    let start = if f.focus >= f.fields.len() { shown.len().saturating_sub(rows) } else { first(at, shown.len(), rows) };
    for &n in shown.iter().skip(start).take(rows) {
        let place = Rect::new(r.x, y, r.width, 1);
        if f.fields[n].id == Id::NameType {
            name(p, place, f, n);
        } else {
            field(p, place, &f.fields[n], n, f.focus == n, f.beside);
        }
        y += gap;
    }
    if start + rows < shown.len() {
        p.right(r.right(), r.bottom() - 2, p.lang.t("↓ more", "↓ 还有更多"), th.ink_faint);
    }
    let mut y = r.bottom().saturating_sub(1 + extra(error.len()));
    for (line, bad) in &error {
        p.text(r.x, y, r.width, line, if *bad { th.danger } else { th.ink_muted });
        y += 1;
    }

    let y = r.bottom() - 1;
    let color = if f.danger { th.danger } else { th.accent };
    let x = r.right() - cells(&f.submit) - 2;
    p.pill(x, y, &f.submit, color, true, f.focus >= f.fields.len(), Action::Submit);
    let hint = match f.fields.get(f.focus).map(|f| &f.input) {
        Some(Input::Path { .. }) if f.beside => {
            p.lang.t("Enter browse · Tab next · Esc cancel", "Enter 浏览文件 · Tab 下一项 · Esc 取消")
        }
        Some(_) if f.beside => {
            p.lang.t("Enter remove this name · Tab next", "Enter 删除此名称 · Tab 下一项 · Esc 取消")
        }
        Some(Input::Choice { .. }) if f.fields[f.focus].id == Id::NameType => {
            p.lang.t("←→ change the type · Tab next · Esc cancel", "←→ 切换类型 · Tab 下一项 · Esc 取消")
        }
        Some(Input::Choice { .. }) => p.lang.t("←→ choose · Tab next · Esc cancel", "←→ 选择 · Tab 下一项 · Esc 取消"),
        Some(Input::Number { .. }) => {
            p.lang.t("Type the days, or ←→ · Tab next · Esc cancel", "直接输入天数，或按 ←→ · Tab 下一项 · Esc 取消")
        }
        Some(Input::Button) => p.lang.t("Enter add · Tab next · Esc cancel", "Enter 添加 · Tab 下一项 · Esc 取消"),
        Some(_) if f.fields[f.focus].id == Id::NameValue => {
            p.lang.t("Tab next · Ctrl+D remove · Esc cancel", "Tab 下一项 · Ctrl+D 删除此名称 · Esc 取消")
        }
        Some(Input::Path { .. }) => {
            p.lang.t("Ctrl+O browse · Tab next · Esc cancel", "Ctrl+O 浏览 · Tab 下一项 · Esc 取消")
        }
        Some(_) => p.lang.t("Tab next · Esc cancel", "Tab 下一项 · Esc 取消"),
        None => p.lang.t("Enter confirm · Esc cancel", "Enter 确认 · Esc 取消"),
    };
    p.text(r.x, y, x.saturating_sub(r.x + 1), hint, th.ink_faint);
}

fn field(p: &mut Painter, r: Rect, f: &Field, n: usize, focused: bool, beside: bool) {
    let th = p.th;
    let y = r.y;
    let label = if f.required { format!("{} *", f.label) } else { f.label.clone() };
    p.text(r.x, y, LABEL - 1, &label, if focused { th.accent } else { th.ink_muted });
    let (x, w) = (r.x + LABEL, r.width - LABEL);
    match &f.input {
        Input::Number { presets, .. } => return number(p, Rect::new(x, y, w, 1), f, presets, n, focused),
        Input::Button => {
            let used = p.button(x, y, p.lang.t("+ Add a name", "+ 添加名称"), false, focused, Action::AddName);
            let note = p.lang.t("The name above is always included", "上面的名称会自动包含");
            p.text(x + used + 2, y, w.saturating_sub(used + 2), note, th.ink_faint);
            return;
        }
        _ => {}
    }
    let Input::Choice { options, chosen } = &f.input else {
        let browse = matches!(f.input, Input::Path { .. });
        let w = if browse { w - 4 } else { w };
        text_field(p, Rect::new(x, y, w, 1), f, n, focused && !beside);
        if browse {
            p.button(x + w + 1, y, "…", false, focused && beside, Action::Browse(n));
        }
        return;
    };
    if focused {
        p.text(x - 2, y, 1, "›", th.accent);
    }
    if options.is_empty() {
        p.text(x, y, w, p.lang.t("None available", "没有可选项"), th.warn);
        return;
    }
    // All choices side by side when they fit, else the chosen one between arrows
    let total: u16 = options.iter().map(|o| cells(o) + 3).sum();
    if total <= w + 1 {
        let mut at = x;
        for (k, option) in options.iter().enumerate() {
            at += p.button(at, y, option, k == *chosen, false, Action::Choose(n, k)) + 1;
        }
        return;
    }
    let len = options.len();
    let mut at = x + p.button(x, y, "‹", false, false, Action::Choose(n, (chosen + len - 1) % len)) + 1;
    let name = crate::ui::fit(&options[*chosen], w.saturating_sub(20));
    at += p.button(at, y, &name, true, focused, Action::Field(n)) + 1;
    at += p.button(at, y, "›", false, false, Action::Choose(n, (chosen + 1) % len)) + 1;
    p.text(at, y, 9, &format!("{}/{len}", chosen + 1), th.ink_faint);
}

/// Days with suggestions and the date they lead to
fn number(p: &mut Painter, r: Rect, f: &Field, presets: &[u32], n: usize, focused: bool) {
    let th = p.th;
    if focused {
        p.text(r.x - 2, r.y, 1, "›", th.accent);
    }
    text_field(p, Rect::new(r.x, r.y, 8, 1), f, n, focused);
    let mut x = r.x + 9;
    x += p.text(x, r.y, 5, p.lang.t("days", "天"), th.ink_muted) + 2;
    let days: Option<u32> = f.text.parse().ok();
    for &preset in presets {
        let label = preset.to_string();
        if x + cells(&label) + 2 > r.right() {
            return;
        }
        x += p.button(x, r.y, &label, days == Some(preset), false, Action::Choose(n, preset as usize)) + 1;
    }
    if let Some(days) = days.filter(|d| (1..=36500).contains(d)) {
        let date = crate::cli::date(OffsetDateTime::now_utc() + time::Duration::days(days.into()));
        let text = tr!("until {date}", "至 {date}");
        if x + 1 + cells(&text) <= r.right() {
            p.text(x + 1, r.y, cells(&text), &text, th.ink_faint);
        }
    }
}

/// Type, value and a button to remove the name; `n` is its type
fn name(p: &mut Painter, r: Rect, form: &Form, n: usize) {
    let th = p.th;
    let (kind, value) = (&form.fields[n], &form.fields[n + 1]);
    let (on_type, on_value) = (form.focus == n, form.focus == n + 1 && !form.beside);
    let on_remove = form.focus == n + 1 && form.beside;
    p.text(r.x, r.y, LABEL - 1, &kind.label, if on_type || on_value || on_remove { th.accent } else { th.ink_muted });
    let x = r.x + LABEL;
    let Input::Choice { options, chosen } = &kind.input else { return };
    if on_type {
        p.text(x - 2, r.y, 1, "›", th.accent);
    }
    let width = options.iter().map(|o| cells(o)).max().unwrap_or(0);
    let label = format!("{}{} ▾", options[*chosen], " ".repeat((width - cells(&options[*chosen])) as usize));
    let used = p.button(x, r.y, &label, false, on_type, Action::Choose(n, (chosen + 1) % options.len()));
    let field = Rect::new(x + used + 1, r.y, r.width.saturating_sub(LABEL + used + 5), 1);
    text_field(p, field, value, n + 1, on_value);
    // Not while it is typed
    if !on_value && form.wrong_name(n + 1) {
        p.fill(field, th.well);
        p.text(field.x + 1, r.y, field.width - 2, &format!("✗ {}", value.text), th.danger);
    }
    p.pill(field.right() + 1, r.y, "×", th.danger, false, on_remove, Action::RemoveName(n));
}

fn text_field(p: &mut Painter, r: Rect, f: &Field, n: usize, focused: bool) {
    let th = p.th;
    p.fill(r, if focused { th.accent_soft } else { th.well });
    p.click(r, Action::Field(n));
    if let Some(content) = &f.pasted {
        let lines = content.lines().count();
        if f.incomplete() {
            let text = tr!("{lines} lines, the end is missing", "已粘贴 {lines} 行，内容不完整");
            p.text(r.x + 1, r.y, r.width - 2, &text, th.warn);
        } else {
            p.text(r.x + 1, r.y, r.width - 2, &tr!("✓ {lines} lines pasted", "✓ 已粘贴 {lines} 行"), th.success);
        }
        return;
    }
    let secret = matches!(f.input, Input::Text { secret: true });
    let all: Vec<char> = f.text.chars().map(|c| if secret { '•' } else { c }).collect();
    let size = |c: &char| c.width().unwrap_or(0) as u16;
    // Starts later when the cursor would be outside
    let mut start = 0;
    while all[start..f.cursor].iter().map(size).sum::<u16>() > r.width - 3 {
        start += 1;
    }
    if all.is_empty() {
        p.text(r.x + 2, r.y, r.width - 3, &f.hint, th.ink_faint);
    }
    let text: String = all[start..].iter().collect();
    p.text(r.x + 1, r.y, r.width - 2, &text, th.ink);
    if focused {
        let at = r.x + 1 + all[start..f.cursor].iter().map(size).sum::<u16>();
        let style = Style::new().fg(th.color(th.accent_ink)).bg(th.color(th.accent));
        let style = if th.mono() { style.add_modifier(Modifier::REVERSED) } else { style };
        let under = all.get(f.cursor).map_or(" ".to_string(), char::to_string);
        p.styled(at, r.y, 2, &under, style);
    }
}

fn browser(p: &mut Painter, r: Rect, b: &Browser) {
    let th = p.th;
    p.bold(r.x, r.y, r.width, &b.at.display().to_string(), th.accent);
    p.rule(r, r.y + 1);
    let list = Rect::new(r.x, r.y + 2, r.width, r.height - 4);
    let rows = list.height as usize;
    let start = first(b.selected, b.entries.len(), rows);
    for (i, (name, is_dir)) in b.entries.iter().enumerate().skip(start).take(rows) {
        let y = list.y + (i - start) as u16;
        let row = Rect::new(r.x - 1, y, r.width + 2, 1);
        p.row_background(row, i == b.selected);
        let (mark, color) = if *is_dir { ("▸", th.accent) } else { (" ", th.ink) };
        p.text(r.x, y, 1, mark, th.accent);
        p.text(r.x + 2, y, r.width - 2, name, color);
        p.click(row, Action::Entry(i));
    }
    let y = r.bottom() - 1;
    let mut end = r.right();
    if b.directory {
        let label = p.lang.t("Use this directory", "使用此目录");
        end -= cells(label) + 2;
        p.button(end, y, label, true, false, Action::TakeDirectory);
    }
    let hint = if b.directory {
        p.lang.t("Enter open · ← up · Tab use this directory", "Enter 打开 · ← 上级 · Tab 使用此目录")
    } else {
        p.lang.t("Enter open · ← up · Esc back", "Enter 打开 · ← 上级 · Esc 返回")
    };
    p.text(r.x, y, end.saturating_sub(r.x + 1), hint, th.ink_faint);
}

/// A running task, perhaps with something to do in the browser
fn waiting(p: &mut Painter, r: Rect, app: &App, w: Option<&Waiting>, ms: f32) {
    let th = p.th;
    let Some(w) = w else {
        let text = format!("{} {}", spinner(app), p.lang.t("Working…", "正在处理…"));
        // Quick answers need no message
        if ms > 200.0 {
            p.center(r, r.y + r.height / 2, &text, th.accent);
        }
        return;
    };
    p.center(r, r.y + 1, &w.text, th.ink);
    let url = wrap(&w.url, r.width);
    let mut y = r.y + 3;
    let rows = if w.code.is_some() { 2 } else { 6 };
    for line in url.iter().take(rows) {
        p.center(r, y, line, th.accent);
        p.click(Rect::new(r.x, y, r.width, 1), Action::OpenLink);
        y += 1;
    }
    if let Some(code) = &w.code {
        let spaced = format!("   {code}   ");
        let box_ = Rect::new(r.x + (r.width.saturating_sub(cells(&spaced))) / 2, y + 1, cells(&spaced), 1);
        p.fill(box_, th.accent_soft);
        p.bold(box_.x, box_.y, box_.width, &spaced, th.ink);
        y += 3;
    }
    for line in wrap(&w.note, r.width) {
        p.center(r, y, &line, th.ink_faint);
        y += 1;
    }
    let left = w.until.map(|u| (u - OffsetDateTime::now_utc()).whole_seconds().max(0));
    let left = left.map_or(String::new(), |s| format!(" {}:{:02}", s / 60, s % 60));
    let text = format!("{} {}{left}", spinner(app), p.lang.t("Waiting", "等待中"));
    let y = r.bottom() - 1;
    p.text(r.x, y, r.width, &text, th.accent);
    let open = p.lang.t("Open page (o)", "打开网页 (o)");
    let cancel = p.lang.t("Cancel", "取消");
    let x = r.right() - cells(open) - 2;
    p.button(x, y, open, true, false, Action::OpenLink);
    let copy = p.lang.t("Copy link (y)", "复制链接 (y)");
    let x = x - cells(copy) - 3;
    p.button(x, y, copy, false, false, Action::CopyLink);
    if x > r.x + cells(&text) + cells(cancel) + 4 {
        p.button(x - cells(cancel) - 3, y, cancel, false, false, Action::Close);
    }
}

/// The new star joins its chain
fn issuing(p: &mut Painter, r: Rect, app: &App, f: &Form) {
    let th = p.th;
    let ca = forms::issuers(&app.data.cas).get(f.choice(Id::Ca)).map_or(String::new(), |c| c.name.clone());
    let y = r.y + r.height / 2 - 1;
    let (left, right) = (r.x + r.width / 5, r.right() - r.width / 5);
    let done = f.done.is_some();
    let ms = f.busy.as_ref().map_or(0.0, |b| app.since(b.since));
    // Slows down, so the line only arrives with the certificate
    let reach = if done { 1.0 } else { 0.9 * ease_out(ms, 2500.0) };
    let end = left + 2 + ((right - left - 4) as f32 * reach) as u16;
    for x in left + 2..end {
        let t = (x - left) as f32 / (right - left) as f32;
        p.text(x, y, 1, "─", blend(th.star_link, if done { th.success } else { th.accent }, t));
    }
    p.text(left, y, 1, "◆", th.star_live);
    p.text(right, y, 1, if done { "✦" } else { "·" }, if done { th.success } else { th.ink_faint });
    let around = |x: u16| Rect::new(x.saturating_sub(14).max(r.x), y, 28.min(r.width / 2), 1);
    p.center(around(left), y + 1, &ca, th.ink_muted);
    p.center(around(right).intersection(r), y + 1, &f.value(Id::Name), th.ink);
    if !done {
        p.center(r, y - 3, p.lang.t("Signing…", "正在签名…"), th.accent);
        return;
    }
    p.center(r, y - 3, p.lang.t("✓ Certificate issued", "✓ 证书已签发"), th.success);
    let dir = f.value(Id::Directory);
    let note = if dir.is_empty() {
        p.lang.t("Export it to get the private key", "需要私钥时，可以随时导出").to_string()
    } else {
        tr!("Certificate and key are in {dir}", "证书和私钥已保存到 {dir}")
    };
    p.center(r, y + 3, &note, th.ink_muted);
    let label = p.lang.t("Show certificate", "查看证书");
    p.button(r.x + (r.width - cells(label) - 2) / 2, r.bottom() - 1, label, true, true, Action::Submit);
}

fn users(p: &mut Painter, area: Rect, app: &App, u: &Users, lift: u16) {
    let th = p.th;
    let name = &u.name;
    let r = dialog(p, area, 76, 24, &tr!("Users of {name}", "{name} 的用户"), lift);
    let hint = p.lang.t("Bound users can request certificates from this CA", "绑定后，用户可以向这个 CA 申请证书");
    p.text(r.x, r.y, r.width, hint, th.ink_faint);
    let list = Rect::new(r.x, r.y + 2, r.width, r.height.saturating_sub(5));
    match &u.list {
        None if u.error.is_none() => p.center(r, r.y + r.height / 2, spinner(app), th.accent),
        None => {}
        Some(all) => {
            let rows = list.height as usize;
            let start = first(u.selected, all.len(), rows);
            for (i, (user, bound)) in all.iter().enumerate().skip(start).take(rows) {
                let y = list.y + (i - start) as u16;
                let row = Rect::new(r.x - 1, y, r.width + 2, 1);
                p.row_background(row, i == u.selected);
                let (mark, color) = if *bound { ("●", th.success) } else { ("○", th.ink_faint) };
                p.text(r.x, y, 1, mark, color);
                p.bold(r.x + 3, y, 18, &user.username, p.role_color(user.role).unwrap_or(th.ink));
                p.text(r.x + 22, y, 22, user.display_name.as_deref().unwrap_or(""), th.ink_muted);
                if r.width >= 68 {
                    let color = p.role_color(user.role).unwrap_or(th.ink_muted);
                    p.text(r.x + 46, y, 12, app.ctx.role(user.role), color);
                }
                let state = if *bound { p.lang.t("bound", "已绑定") } else { p.lang.t("not bound", "未绑定") };
                p.right(r.right(), y, state, color);
                p.click(row, Action::User(i));
            }
        }
    }
    if let Some(e) = &u.error {
        p.text(r.x, r.bottom() - 2, r.width, &e.message, th.danger);
    }
    let hint = if u.busy {
        format!("{} {}", spinner(app), p.lang.t("Saving…", "正在保存…"))
    } else {
        p.lang.t("Enter bind or unbind · Esc close", "Enter 绑定或解绑 · Esc 关闭").to_string()
    };
    p.text(r.x, r.bottom() - 1, r.width, &hint, th.ink_faint);
}

fn servers(p: &mut Painter, area: Rect, list: &[(String, String)], selected: usize, lift: u16) {
    let th = p.th;
    let height = (list.len() as u16 + 6).max(9);
    let r = dialog(p, area, 68, height, p.lang.t("Servers", "服务器"), lift);
    let rows = r.height.saturating_sub(3).max(1) as usize;
    let start = first(selected, list.len() + 1, rows);
    let new = (p.lang.t("+ Sign in to another server", "+ 登录其他服务器").to_string(), String::new());
    for (i, (name, url)) in list.iter().chain([&new]).enumerate().skip(start).take(rows) {
        let y = r.y + 1 + (i - start) as u16;
        let row = Rect::new(r.x - 1, y, r.width + 2, 1);
        p.row_background(row, i == selected);
        let used = p.bold(r.x + 1, y, r.width / 2, name, if i == list.len() { th.accent } else { th.ink });
        p.right(r.right(), y, &crate::ui::fit(url, r.width.saturating_sub(used + 4)), th.ink_faint);
        p.click(row, Action::Server(i));
    }
    let hint = p.lang.t("Enter use · Esc close", "Enter 使用 · Esc 关闭");
    p.text(r.x, r.bottom() - 1, r.width, hint, th.ink_faint);
}

fn show(p: &mut Painter, area: Rect, title: &str, sections: &[Section], note: &str, scroll: usize, lift: u16) -> usize {
    let th = p.th;
    let width = 92.min(area.width - 2);
    let inside = width - 4;
    let color = |tone: Tone| -> Rgb {
        match tone {
            Tone::Good => th.success,
            Tone::Warn => th.warn,
            Tone::Bad => th.danger,
            Tone::Accent => th.accent,
            _ => th.ink_faint,
        }
    };
    // Label, text, color of the text, and whether it is a heading
    let mut lines: Vec<(&str, String, Rgb, bool)> = Vec::new();
    let mut statuses: Vec<(usize, &str, Rgb)> = Vec::new();
    if !note.is_empty() {
        let tone = if note.starts_with('✗') { th.danger } else { th.success };
        lines.extend(wrap(note, inside).into_iter().map(|l| ("", l, tone, false)));
        lines.push(("", String::new(), th.ink, false));
    }
    for s in sections {
        statuses.push((lines.len(), &s.status, color(s.tone)));
        lines.push(("", s.title.clone(), th.ink, true));
        for (label, value) in s.facts.iter().filter(|f| !f.1.is_empty()) {
            let room = if label.is_empty() { inside } else { inside - 12 };
            for (i, line) in wrap(value, room).into_iter().enumerate() {
                let label = if i > 0 && !label.is_empty() { " " } else { label };
                lines.push((label, line, th.ink_muted, false));
            }
        }
        lines.push(("", String::new(), th.ink, false));
    }
    let r = dialog(p, area, width, lines.len() as u16 + 4, title, lift);
    let rows = r.height.saturating_sub(2) as usize;
    let most = lines.len().saturating_sub(rows);
    let from = scroll.min(most);
    for (i, (label, text, tone, heading)) in lines.iter().enumerate().skip(from).take(rows) {
        let y = r.y + (i - from) as u16;
        if *heading {
            let used = p.bold(r.x, y, r.width, text, *tone);
            if let Some((_, status, tone)) = statuses.iter().find(|s| s.0 == i) {
                p.text(r.x + used + 2, y, r.width.saturating_sub(used + 2), status, *tone);
            }
        } else if label.is_empty() {
            p.text(r.x, y, r.width, text, *tone);
        } else {
            p.pair(Rect::new(r.x, y, r.width, 1), y, label, text, *tone);
        }
    }
    let close = p.lang.t("Close", "关闭");
    let x = r.right() - cells(close) - 2;
    p.button(x, r.bottom() - 1, close, true, true, Action::Close);
    if most > 0 {
        let hint = p.lang.t("↑↓ scroll", "↑↓ 滚动");
        p.text(r.x, r.bottom() - 1, r.width - 12, hint, th.ink_faint);
    }
    most
}

fn help(p: &mut Painter, area: Rect, lift: u16) {
    let th = p.th;
    let keys = [
        ("Ctrl+P", p.lang.t("Command palette: everything", "命令面板：所有操作")),
        ("1 – 5", p.lang.t("Go to a page", "切换页面")),
        ("Tab", p.lang.t("Next button or field, Shift+Tab back", "下一个按钮或输入项，Shift+Tab 返回")),
        ("↑↓ ←→", p.lang.t("Move in the list, choose an option", "在列表中移动，切换选项")),
        ("", p.lang.t("Dashboard: ←→ issuer or issued, ↑↓ same column", "仪表盘：←→ 上级或下级，↑↓ 同一列")),
        ("", p.lang.t("Dashboard: x shows or hides cross-signings", "仪表盘：x 显示或隐藏交叉签发")),
        ("Enter", p.lang.t("Open or confirm", "打开或确认")),
        ("Esc", p.lang.t("Close or clear", "关闭或清除")),
        ("", ""),
        ("n", p.lang.t("Issue a certificate", "签发证书")),
        ("/", p.lang.t("Search certificates", "搜索证书")),
        ("r e c", p.lang.t("Renew, export, rename", "续期、导出、修改备注")),
        ("x d", p.lang.t("Revoke, delete", "吊销、删除")),
        ("u s", p.lang.t("Users of a CA, disable or enable it", "CA 的用户绑定、停用或启用")),
        ("a i", p.lang.t("Create or import a CA (on its page)", "创建、导入 CA（在 CA 页面）")),
        ("", ""),
        ("w", p.lang.t("Switch server", "切换服务器")),
        ("F5", p.lang.t("Refresh", "刷新")),
        ("t l", p.lang.t("Theme, language", "切换主题、语言")),
        ("q", p.lang.t("Quit", "退出")),
    ];
    let r = dialog(p, area, 60, keys.len() as u16 + 3, p.lang.t("Keyboard shortcuts", "键盘快捷键"), lift);
    for (n, (key, what)) in keys.into_iter().enumerate() {
        let y = r.y + n as u16;
        if y < r.bottom() {
            p.bold(r.x + 1, y, 10, key, th.accent);
            p.text(r.x + 14, y, r.width - 14, what, th.ink);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wraps_words_and_chinese() {
        assert_eq!(wrap("one two three", 8), ["one two", "three"]);
        assert_eq!(wrap("证书已签发", 6), ["证书已", "签发"]);
        assert_eq!(wrap("abcdefghij", 4), ["abcd", "efgh", "ij"]);
        assert!(wrap("", 9).is_empty());
    }
}
