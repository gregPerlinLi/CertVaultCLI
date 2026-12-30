<div align="center">

<img src="assets/logo.svg" width="400" alt="CertVault CLI">

**在终端中管理私有证书，适合日常使用、脚本、服务器和 AI 助手。**

[![Release](https://img.shields.io/github/v/release/gregPerlinLi/CertVaultCLI)](https://github.com/gregPerlinLi/CertVaultCLI/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/gregPerlinLi/CertVaultCLI/build.yaml?branch=main)](https://github.com/gregPerlinLi/CertVaultCLI/actions/workflows/build.yaml)
[![License](https://img.shields.io/github/license/gregPerlinLi/CertVaultCLI)](LICENSE)

**中文** · [English](README.md)

[安装](#安装) · [开始使用](#开始使用) · [使用文档](https://github.com/gregPerlinLi/CertVault/wiki/CLI-CN) · [更新日志](CHANGELOG.md)

</div>

![终端界面，包含信任星图和到期跑道](assets/readme/cli-tui-dashboard.zh.png)

`cvcli` 是自托管私有 PKI [CertVault](https://github.com/gregPerlinLi/CertVault/blob/main/README_CN.md) 的命令行工具。

- **终端界面**：支持键盘和鼠标，有中英文界面和深浅主题。
- **命令**：签发、续期、导出和吊销证书，管理 CA；可输出 JSON，退出码固定。
- **自动续期**：让服务器上的证书保持有效，续期后重载服务，重载失败时恢复原来的文件。
- **私钥**：经你在网页中批准后才会导出，只写入仅你可读的文件。
- **单个文件**：不需要运行环境，支持 Linux、macOS 和 Windows 的 x86_64 与 ARM64。

4.x 版本需要 CertVault 4.0 或更高版本。

## 安装

Linux 和 macOS：

```bash
curl -fsSL https://raw.githubusercontent.com/gregPerlinLi/CertVaultCLI/main/install.sh | sh
```

Windows（在 PowerShell 中运行）：

```powershell
irm https://raw.githubusercontent.com/gregPerlinLi/CertVaultCLI/main/install.ps1 | iex
```

也可以从[发布页面](https://github.com/gregPerlinLi/CertVaultCLI/releases)下载安装包，或使用容器镜像 `ghcr.io/gregperlinli/cvcli`。macOS 和 Windows 的程序没有签名。

## 开始使用

```bash
cvcli login https://certvault.example.com   # 用浏览器登录
cvcli                                       # 打开终端界面
cvcli cert list                             # 或直接使用命令
```

- 没有浏览器的电脑请加上 `--device`，然后在另一台设备上输入代码。
- 使用 API 令牌时，运行 `cvcli login <地址> --token-stdin`。
- 运行 `cvcli completion --install` 后，可以用 Tab 键补全命令、证书和 CA 名称。

## 终端界面

| 证书列表 | 签发证书 |
|---|---|
| ![证书列表和所选证书的详情](assets/readme/cli-tui-certificates.zh.png) | ![签发证书的对话框，填有备用名称](assets/readme/cli-tui-issue.zh.png) |
| **命令面板**（`Ctrl+P`） | **导出** |
| ![命令面板，搜索到几张证书](assets/readme/cli-tui-palette.zh.png) | ![导出证书的对话框](assets/readme/cli-tui-export.zh.png) |

所有功能都可以只用键盘操作：`Tab` 在按钮之间移动，`Ctrl+P` 查找操作、证书和 CA，`?` 显示全部快捷键。

## 命令

![cvcli cert list 和 cvcli cert show 的输出](assets/readme/cli-commands.zh.png)

| 命令 | 用途 |
|---|---|
| `cvcli cert list`、`show` | 查看证书 |
| `cvcli cert issue`、`renew`、`export` | 签发、续期和导出 |
| `cvcli cert comment`、`revoke`、`delete` | 修改备注、吊销和删除 |
| `cvcli cert ensure` | 按需签发、续期，或只下载 |
| `cvcli ca …` | 创建、导入、续期、停用、吊销和导出 CA，绑定用户 |
| `cvcli tool …` | 在本机读取、检查和转换证书文件 |
| `cvcli renew …` | 自动续期 |
| `cvcli audit` | 最近的操作记录 |

`cvcli <命令> --help` 提供选项说明和示例。证书和 CA 可以用名称、UUID 或 UUID 的开头部分指定。

## 导出私钥

```bash
cvcli cert export www.example.com --out ./tls
cvcli cert export www.example.com --format nginx --out ./tls
```

CLI 会显示一个链接和一组校验码。确认网页上的校验码相同后再批准。私钥在传输过程中加密，也不会显示在屏幕上。

支持的格式：`pem`、`der`、`pfx`、`p7b`、`apple`，以及直接生成对应服务所需文件的 `nginx`、`apache`、`haproxy`、`tomcat`。

## 自动续期

在使用证书的服务器上运行：

```bash
sudo cvcli --server https://certvault.example.com renew add www.example.com \
  --out /etc/nginx/tls --format nginx \
  --reload "systemctl reload nginx" --token-file /etc/cvcli/token
sudo cvcli renew schedule
```

第一条命令写入证书文件，并记住这张证书。第二条命令设置每天检查两次的定时任务，支持 systemd、launchd 和 Windows 任务计划程序。默认在有效期剩余三分之一时续期。

令牌文件中存放可读写的 API 令牌，需要 `ssl:renew` 和 `ssl:privkey:unattended` 权限。如何创建令牌、如何在续期时更换私钥，见[使用文档](https://github.com/gregPerlinLi/CertVault/wiki/CLI-CN#自动续期)。

## CI

以 GitLab CI 为例：

```yaml
certificate:
  image: ghcr.io/gregperlinli/cvcli:4.0.4
  variables:
    CVCLI_SERVER: https://certvault.example.com
  script:
    - cvcli cert ensure --cn app.example.com --ca "Web Issuing CA" --out ./tls
```

把 API 令牌放入隐藏变量 `CVCLI_TOKEN`，它需要 `ssl:issue`、`ssl:renew` 和 `ssl:privkey:unattended` 权限。

加上 `--json` 后，结果以 JSON 写到标准输出，错误以 JSON 写到标准错误。

| 退出码 | 含义 |
|---|---|
| 1 | 失败 |
| 2 | 参数错误 |
| 3 | 未登录 |
| 4 | 没有权限 |
| 5 | 找不到 |
| 6 | 名称匹配到多个 |
| 7 | 无法连接服务器 |
| 8 | 未获批准 |

## AI 助手

```bash
cvcli skill install
```

这会为 OpenCode、Claude Code、Codex 等安装使用 `cvcli` 的技能（Skill）。技能要求 AI 不得读取私钥，每次导出都由你批准。

## 设置

| 选项 | 环境变量 | 用途 |
|---|---|---|
| `--server` | `CVCLI_SERVER` | 服务器名称或地址 |
| | `CVCLI_TOKEN`、`CVCLI_TOKEN_FILE` | 用 API 令牌代替登录 |
| | `CVCLI_CONFIG_DIR` | 配置目录 |
| | `CVCLI_FILE_PASSWORD` | 读取受密码保护的文件时使用的密码 |
| `--lang en\|zh` | `CVCLI_LANG` | 语言，默认跟随系统 |
| `--theme dark\|light` | `CVCLI_THEME` | 终端界面的主题 |
| `--color truecolor\|256\|none` | `CVCLI_COLOR` | 颜色，默认自动识别，遵循 `NO_COLOR` |
| `--reduced-motion` | `CVCLI_REDUCED_MOTION=true` | 关闭动画 |

## 构建与测试

```bash
cargo build --release
cargo test
```

`tests/e2e.py` 会在服务器上实际运行所有命令，其中包括创建和删除证书，因此只能用于测试服务器。

## 许可证

[Apache License 2.0](LICENSE)
