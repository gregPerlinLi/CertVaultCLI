# Changelog

## 4.0.4

- Cross-signings in the trust constellation light up and go dark the same way, starting at the selected CA

## 4.0.3

- In the trust constellation, light runs from the selected star up to its root, link after link, and draws back when you select another one

## 4.0.2

- The interface and all commands with several requests load much faster where the name server is slow: the address of the server is looked up once instead of before every request

## 4.0.1

- CertVault CLI has a logo of its own: the shield of CertVault with a certificate that is also a terminal window. The start screen of the interface shows it, and `cvcli.exe` has it as its icon

## 4.0.0

A complete rewrite in Rust. It needs CertVault 4.0; the Go version (2.0.0) cannot sign in to CertVault 3 or later.

**Interface**

- `cvcli` without a command opens an interface in English and Chinese, light and dark: trust constellation, certificates, CAs, tools and recent operations. Everything works with the keyboard alone, and with the mouse too
- The trust constellation is explored with the arrow keys and shows cross-signings of the CAs you manage
- Issue, renew, export, rename, revoke and delete certificates, with the validity in days and a line for each alternative name; create, import, renew, disable, revoke and delete CAs and choose their users
- Command palette with `Ctrl+P`, several servers, file chooser, pasting of certificates and keys

**Commands**

- Sign in with the browser, with a code from another device, or with an API token; credentials are kept in the keyring of the system
- `cert`, `ca`, `tool`, `audit`, `server` and `request` cover what the web UI offers for certificates, with tables, colors, `--json` and fixed exit codes
- Private keys are only written to files (mode 600). Each export is approved in the web UI by comparing a code, and the key is encrypted end to end
- Formats: PEM, DER, PFX, P7B, Apple profile, and files ready for Nginx, Apache, HAProxy and Tomcat; keys can be encrypted
- `cvcli cert ensure` for CI: issues, renews or only downloads, whatever is needed
- `cvcli renew` keeps the certificates of a server renewed: writes the files, reloads the service, and puts the old files back if that fails. `cvcli renew schedule` sets up systemd, launchd or the Windows task scheduler
- `cvcli tool` inspects, checks and converts certificate files on your computer
- `cvcli skill install` teaches AI agents such as OpenCode and Claude Code to use it, without letting them see private keys
- Completion for Bash, Zsh, Fish, PowerShell and Elvish: `cvcli completion --install`

**Packages**

- Linux (static), macOS and Windows, each for x86_64 and ARM64, an install script and a container image
