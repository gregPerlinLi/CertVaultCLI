# Changelog

## 4.0.0-beta.6

**Added**

- The trust constellation shows cross-signings of the CAs you manage: dashed arrows from the CA that signed to the one it vouches for. CAs of other admins at the far end are hollow. `x` hides and shows them
- The details of a CA list its cross-signings with the day they end

**Fixed**

- After signing in for the first time, the arrow keys moved between the buttons of the header instead of the stars

## 4.0.0-beta.5

**Changed**

- The arrow keys follow the trust constellation: left goes to the CA that signed the selected one, right to what it signed, up and down move within the column. Right after left goes back to where you came from
- The certificate that is selected in the constellation is marked in the expiry runway too

## 4.0.0-beta.4

**Changed**

- Everything in the interface can be reached with the keyboard: Tab and Shift+Tab go through all buttons, Enter presses the one with the focus, Esc goes back to the list. The focus is shown with brackets as well as with a color, and the last line says what Enter does
- Tab no longer switches the page; the keys 1 to 5 do, and are shown in the navigation
- Dialogs with details start with the focus on their first button, and the arrow keys move between the buttons

## 4.0.0-beta.3

**Changed**

- Issuing and renewing take any number of days in the interface, with 30, 90 and 365 as suggestions; for CAs too
- Alternative names have a line each, with a type that is checked; pasting a list makes a line for every name. Directory names are possible now
- Usernames and roles have the colors of the web UI: blue for admins, red for superadmins

**Fixed**

- A pasted certificate or private key was taken for a path, and shown, when the terminal sent it as keys, in one line, or without its first and last line
- Short IPv6 addresses such as `::1` were refused by the server

## 4.0.0-beta.2

- GitLab builds, tests and publishes the packages for all platforms itself; before, it copied them from GitHub
- No changes in `cvcli` itself since 4.0.0-beta.1

## 4.0.0-beta.1

A complete rewrite in Rust. It needs CertVault 4.0; the Go version (2.0.0) cannot sign in to CertVault 3 or later.

**Interface**

- `cvcli` without a command opens an interface for keyboard and mouse, in English and Chinese, light and dark: trust constellation, certificates, CAs, tools and recent operations
- Issue, renew, export, rename, revoke and delete certificates; create, import, renew, disable, revoke and delete CAs and choose their users
- Command palette with `Ctrl+P`, several servers, file chooser, pasting of certificates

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
