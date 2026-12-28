# CertVault CLI

[中文](README_CN.md)

Terminal UI and command line for [CertVault](https://github.com/gregPerlinLi/CertVault), a self-hosted private PKI. For people, for AI agents, for CI, and for servers that renew their certificates themselves.

Version 4 is a rewrite in Rust and needs CertVault 4.0. It is a beta: please report what does not work.

## Install

Linux and macOS:

```bash
curl -fsSL https://raw.githubusercontent.com/gregPerlinLi/CertVaultCLI/dev/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/gregPerlinLi/CertVaultCLI/dev/install.ps1 | iex
```

Or take a package from the [releases](https://github.com/gregPerlinLi/CertVaultCLI/releases), the image `ghcr.io/gregperlinli/cvcli`, or build it with `cargo build --release`.

## Start

```bash
cvcli login vault.example.com   # opens the browser; --device on a computer without one
cvcli                           # the interface
cvcli cert list                 # or commands
cvcli completion --install      # Tab completes names of certificates and CAs too
```

In the interface, `Ctrl+P` finds everything and `?` shows the keys. `cvcli <command> --help` explains each command with examples, in English or Chinese.

## Private keys

They are only written to files that you alone can read. You approve each export in the web UI after comparing a code, and the key is encrypted for this computer on its way. `--password-stdin` uses the account password instead.

```bash
cvcli cert export www.example.com --out ./tls
cvcli cert export www.example.com --format pfx
```

Formats: `pem`, `der`, `pfx`, `p7b`, `apple`, and `nginx`, `apache`, `haproxy`, `tomcat` with files that fit these servers.

## Renew automatically

```bash
cvcli renew add www.example.com --out /etc/nginx/tls --format nginx \
  --reload "systemctl reload nginx" --token-file /etc/cvcli/token
cvcli renew schedule
```

The first command writes the files and remembers the certificate in `/etc/cvcli/certs.d` (`~/.config/cvcli/certs.d` when you are not root). The second checks twice a day: with systemd, launchd or the Windows task scheduler; `--cron` prints a line for cron. A certificate is renewed when a third of its validity is left. If the reload command fails, the old files come back. `--rotate-key` issues a new key each time.

The token file contains an API token with write access and the permissions `ssl:renew` and `ssl:privkey:unattended`; add `ssl:issue` and `ssl:revoke` for `--rotate-key`.

## CI

```yaml
certificate:
  image: ghcr.io/gregperlinli/cvcli:4.0.0-beta.2
  variables:
    CVCLI_SERVER: https://vault.example.com
    # CVCLI_TOKEN: a masked variable with an API token
  script:
    - cvcli cert ensure --cn app.example.com --ca "Web CA" --out ./tls
```

`ensure` issues, renews or only downloads, whatever is needed.

## AI agents

`cvcli skill install` installs a skill for OpenCode, Claude Code, Codex and others. Agents ask you to approve each private key and are told never to read one.

`--json` prints JSON, also for errors (on standard error).

| Exit code | |
|---|---|
| 1 | Failed |
| 2 | Wrong arguments |
| 3 | Not signed in |
| 4 | Not allowed |
| 5 | Not found |
| 6 | A name matches several |
| 7 | Server not reachable |
| 8 | Not approved |

## Settings

| Option | Environment | |
|---|---|---|
| `--server` | `CVCLI_SERVER` | Name or address of the server |
| | `CVCLI_TOKEN`, `CVCLI_TOKEN_FILE` | API token, instead of a sign-in |
| | `CVCLI_CONFIG_DIR` | Directory of the configuration |
| | `CVCLI_FILE_PASSWORD` | Password of files that are read |
| `--lang en\|zh` | `CVCLI_LANG` | Language, follows the system by default |
| `--color truecolor\|256\|none` | `CVCLI_COLOR` | Colors, detected by default; `NO_COLOR` is respected |
| `--reduced-motion` | `CVCLI_REDUCED_MOTION=true` | No animations |
| `--theme dark\|light` | `CVCLI_THEME` | Theme of the interface |

## Tests

`cargo test`, and `tests/e2e.py` against a test server (never one that is in use).

## License

[Apache License 2.0](LICENSE)
