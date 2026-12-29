<h1><img src="assets/logo.svg" alt="CertVault CLI" height="80"></h1>

[English](README.md)

[CertVault](https://github.com/gregPerlinLi/CertVault)（自托管私有 PKI）的终端界面和命令行工具。适合日常使用、AI 助手调用、CI，也能让服务器自动续期证书。

4.0 用 Rust 重写，需要 CertVault 4.0。

## 安装

Linux 和 macOS：

```bash
curl -fsSL https://raw.githubusercontent.com/gregPerlinLi/CertVaultCLI/main/install.sh | sh
```

Windows（PowerShell）：

```powershell
irm https://raw.githubusercontent.com/gregPerlinLi/CertVaultCLI/main/install.ps1 | iex
```

也可以从[发布页面](https://github.com/gregPerlinLi/CertVaultCLI/releases)下载，使用镜像 `ghcr.io/gregperlinli/cvcli`，或用 `cargo build --release` 自行构建。

## 开始使用

```bash
cvcli login vault.example.com   # 打开浏览器登录；没有浏览器的机器加 --device
cvcli                           # 打开界面
cvcli cert list                 # 或直接使用命令
cvcli completion --install      # Tab 补全，也能补全证书和 CA 名称
```

界面中按 `Ctrl+P` 可以找到所有操作，按 `?` 查看快捷键。`cvcli <命令> --help` 有中英文说明和示例。

## 私钥

私钥只写入仅你可读的文件。每次导出都要在网页中核对校验码后批准，传输时用这台电脑的临时公钥加密。也可以用 `--password-stdin` 改为输入账户密码。

```bash
cvcli cert export www.example.com --out ./tls
cvcli cert export www.example.com --format pfx
```

支持的格式：`pem`、`der`、`pfx`、`p7b`、`apple`，以及可直接用于对应服务的 `nginx`、`apache`、`haproxy`、`tomcat`。

## 自动续期

```bash
cvcli renew add www.example.com --out /etc/nginx/tls --format nginx \
  --reload "systemctl reload nginx" --token-file /etc/cvcli/token
cvcli renew schedule
```

第一条命令写入证书文件，并把证书记录在 `/etc/cvcli/certs.d`（非 root 用户为 `~/.config/cvcli/certs.d`）。第二条命令设置定时任务，每天检查两次，支持 systemd、launchd 和 Windows 任务计划；`--cron` 会输出 cron 配置。有效期剩三分之一时续期。重载命令失败时会恢复原来的文件。加上 `--rotate-key` 则每次都换新私钥。

令牌文件中存放有写入权限的 API 令牌，需要 `ssl:renew` 和 `ssl:privkey:unattended` 权限；使用 `--rotate-key` 时还需要 `ssl:issue` 和 `ssl:revoke`。

## CI

```yaml
certificate:
  image: ghcr.io/gregperlinli/cvcli:4.0.1
  variables:
    CVCLI_SERVER: https://vault.example.com
    # CVCLI_TOKEN：在 CI 设置中添加隐藏变量，填入 API 令牌
  script:
    - cvcli cert ensure --cn app.example.com --ca "Web CA" --out ./tls
```

`ensure` 会按需签发、续期，或只下载。

## AI 助手

`cvcli skill install` 为 OpenCode、Claude Code、Codex 等安装技能。AI 导出私钥时需要你批准，并且技能要求它不得读取私钥。

`--json` 输出 JSON，错误也以 JSON 写到标准错误。

| 退出码 | |
|---|---|
| 1 | 失败 |
| 2 | 参数错误 |
| 3 | 未登录 |
| 4 | 没有权限 |
| 5 | 找不到 |
| 6 | 名称匹配到多个 |
| 7 | 无法连接服务器 |
| 8 | 未获批准 |

## 设置

| 选项 | 环境变量 | |
|---|---|---|
| `--server` | `CVCLI_SERVER` | 服务器名称或地址 |
| | `CVCLI_TOKEN`、`CVCLI_TOKEN_FILE` | 用 API 令牌代替登录 |
| | `CVCLI_CONFIG_DIR` | 配置目录 |
| | `CVCLI_FILE_PASSWORD` | 读取受保护文件时的密码 |
| `--lang en\|zh` | `CVCLI_LANG` | 语言，默认跟随系统 |
| `--color truecolor\|256\|none` | `CVCLI_COLOR` | 颜色，默认自动识别，遵循 `NO_COLOR` |
| `--reduced-motion` | `CVCLI_REDUCED_MOTION=true` | 关闭动画 |
| `--theme dark\|light` | `CVCLI_THEME` | 界面主题 |

## 测试

`cargo test`，以及针对测试服务器运行的 `tests/e2e.py`（不要用于正式环境）。

## 许可证

[Apache License 2.0](LICENSE)
