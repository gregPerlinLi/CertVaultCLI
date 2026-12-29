<div align="center">

<img src="assets/logo.svg" width="400" alt="CertVault CLI">

**Your private certificates, from the terminal: for people, scripts, servers and AI agents.**

[![Release](https://img.shields.io/github/v/release/gregPerlinLi/CertVaultCLI)](https://github.com/gregPerlinLi/CertVaultCLI/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/gregPerlinLi/CertVaultCLI/build.yaml?branch=main)](https://github.com/gregPerlinLi/CertVaultCLI/actions/workflows/build.yaml)
[![License](https://img.shields.io/github/license/gregPerlinLi/CertVaultCLI)](LICENSE)

[中文](README_CN.md) · **English**

[Install](#install) · [Get started](#get-started) · [Documentation](https://github.com/gregPerlinLi/CertVault/wiki/CLI) · [Changelog](CHANGELOG.md)

</div>

![The interface with the trust constellation and the expiry runway](assets/readme/cli-tui-dashboard.en.png)

`cvcli` is the command line tool of [CertVault](https://github.com/gregPerlinLi/CertVault), a self-hosted private PKI.

- **Interface:** a full terminal UI for keyboard and mouse, in English and Chinese, dark and light.
- **Commands:** issue, renew, export and revoke certificates, and manage CAs, with JSON output and fixed exit codes.
- **Automatic renewal:** keeps the certificates of a server renewed, reloads the service, and puts the old files back if that fails.
- **Private keys:** written only to files that you alone can read, after you approved the export in the web UI.
- **One file:** no runtime needed, for Linux, macOS and Windows on x86_64 and ARM64.

Version 4 needs CertVault 4.0 or later.

## Install

Linux and macOS:

```bash
curl -fsSL https://raw.githubusercontent.com/gregPerlinLi/CertVaultCLI/main/install.sh | sh
```

Windows, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/gregPerlinLi/CertVaultCLI/main/install.ps1 | iex
```

You can also download a package from the [releases](https://github.com/gregPerlinLi/CertVaultCLI/releases) or use the container image `ghcr.io/gregperlinli/cvcli`. The programs for macOS and Windows are not signed.

## Get started

```bash
cvcli login https://certvault.example.com   # sign in with the browser
cvcli                                       # open the interface
cvcli cert list                             # or use commands
```

- On a computer without a browser, add `--device` and enter the code on another device.
- With an API token, use `cvcli login <address> --token-stdin`.
- `cvcli completion --install` completes commands, certificates and CAs with the Tab key.

## Interface

| Certificates | Issue a certificate |
|---|---|
| ![List of certificates with the details of the selected one](assets/readme/cli-tui-certificates.en.png) | ![Dialog for issuing a certificate with alternative names](assets/readme/cli-tui-issue.en.png) |
| **Command palette** (`Ctrl+P`) | **Export** |
| ![Command palette with the certificates it found](assets/readme/cli-tui-palette.en.png) | ![Dialog for exporting a certificate](assets/readme/cli-tui-export.en.png) |

Everything works with the keyboard alone: `Tab` goes through the buttons, `Ctrl+P` finds every action, certificate and CA, and `?` shows all keys.

## Commands

![The output of cvcli cert list and cvcli cert show](assets/readme/cli-commands.en.png)

| Command | Purpose |
|---|---|
| `cvcli cert list`, `show` | Look at certificates |
| `cvcli cert issue`, `renew`, `export` | Issue, renew and export |
| `cvcli cert comment`, `revoke`, `delete` | Rename, revoke and delete |
| `cvcli cert ensure` | Issue, renew or only download, whatever is needed |
| `cvcli ca …` | Create, import, renew, disable, revoke and export CAs, and bind users |
| `cvcli tool …` | Read, check and convert certificate files on your computer |
| `cvcli renew …` | Renew automatically |
| `cvcli audit` | Your recent operations |

`cvcli <command> --help` explains the options with examples. Certificates and CAs are found by name, UUID, or the start of the UUID.

## Export a private key

```bash
cvcli cert export www.example.com --out ./tls
cvcli cert export www.example.com --format nginx --out ./tls
```

The CLI shows a link and a code. Approve in the web UI if it shows the same code. The key is encrypted on its way and never appears on the screen.

Formats: `pem`, `der`, `pfx`, `p7b`, `apple`, and `nginx`, `apache`, `haproxy`, `tomcat` with the files these servers need.

## Renew automatically

On the server that uses the certificate:

```bash
sudo cvcli --server https://certvault.example.com renew add www.example.com \
  --out /etc/nginx/tls --format nginx \
  --reload "systemctl reload nginx" --token-file /etc/cvcli/token
sudo cvcli renew schedule
```

The first command writes the files and remembers the certificate. The second checks twice a day, with systemd, launchd or the Windows task scheduler. By default, a certificate is renewed when a third of its validity is left.

The token file contains an API token that may read and write, with the permissions `ssl:renew` and `ssl:privkey:unattended`. The [documentation](https://github.com/gregPerlinLi/CertVault/wiki/CLI#renew-automatically) explains how to create it, and how to get a new key with each renewal.

## CI

For GitLab CI, for example:

```yaml
certificate:
  image: ghcr.io/gregperlinli/cvcli:4.0.1
  variables:
    CVCLI_SERVER: https://certvault.example.com
  script:
    - cvcli cert ensure --cn app.example.com --ca "Web Issuing CA" --out ./tls
```

Put an API token with the permissions `ssl:issue`, `ssl:renew` and `ssl:privkey:unattended` into the masked variable `CVCLI_TOKEN`.

With `--json`, results are JSON on standard output, and errors are JSON on standard error.

| Exit code | Meaning |
|---|---|
| 1 | Failed |
| 2 | Wrong arguments |
| 3 | Not signed in |
| 4 | Not allowed |
| 5 | Not found |
| 6 | A name matches several |
| 7 | Server not reachable |
| 8 | Not approved |

## AI agents

```bash
cvcli skill install
```

This teaches OpenCode, Claude Code, Codex and others to use `cvcli`. The skill tells them never to read a private key, and to let you approve each export.

## Settings

| Option | Environment variable | Purpose |
|---|---|---|
| `--server` | `CVCLI_SERVER` | Name or address of the server |
| | `CVCLI_TOKEN`, `CVCLI_TOKEN_FILE` | API token, instead of a sign-in |
| | `CVCLI_CONFIG_DIR` | Directory of the configuration |
| | `CVCLI_FILE_PASSWORD` | Password of files that are read |
| `--lang en\|zh` | `CVCLI_LANG` | Language, follows the system by default |
| `--theme dark\|light` | `CVCLI_THEME` | Theme of the interface |
| `--color truecolor\|256\|none` | `CVCLI_COLOR` | Colors, detected by default; `NO_COLOR` is respected |
| `--reduced-motion` | `CVCLI_REDUCED_MOTION=true` | No animations |

## Build and test

```bash
cargo build --release
cargo test
```

`tests/e2e.py` runs all commands against a server. It creates and deletes certificates, so only use a test server.

## License

[Apache License 2.0](LICENSE)
