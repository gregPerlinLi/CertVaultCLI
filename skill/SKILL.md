---
name: cvcli
description: Manage TLS certificates of a CertVault server (private PKI) with the cvcli command. Use when the user wants to issue, renew, export, deploy or revoke an SSL certificate from CertVault, manage its CAs, renew certificates automatically, or inspect and convert certificate files (PEM, DER, PFX, P7B).
---

# cvcli

Always pass `--json`: results go to standard output, errors to standard error as `{"error": {"kind", "code", "message", "hint"}}`. `cvcli <command> --help` lists all options.

## Private keys

- Never print, read or quote a private key. Do not use `cert export --stdout`, and do not open `privkey.pem`, `*.pfx`, `*.p12`, `haproxy.pem` or `*.mobileconfig`.
- Never ask the user for the account password, an API token or a file password in the conversation. Let the user run `cvcli login` in their own terminal, or put a file password into a file for `--password-file`.
- Exporting a key needs the approval of the user in the web UI. Do it in two steps, so the user sees the code while you wait:
  1. `cvcli --json cert export <cert> --out <dir> --no-wait` returns `request`, `code` and `url`.
  2. Show the user the `url` and the `code`, and say that they should approve only if the web page shows the same code.
  3. `cvcli --json request wait <request>` waits up to 10 minutes and writes the files. Exit code 8 means rejected or expired: ask before trying again.

## Before a change

- `cvcli --json status` shows server and account. Exit code 3 means not signed in: ask the user to run `cvcli login <address>`.
- Certificates and CAs are found by name, UUID, or the first 4+ characters of the UUID. Exit code 6 means that a name matches several: use the UUID.
- Revoking and deleting cannot be undone. Ask the user first, and only then add `--yes` (for CAs also `--confirm-name "<name>"`).

## Tasks

| Task | Command |
|---|---|
| List, or only those that expire soon | `cert list`, `cert list --expiring 30` |
| Details with all names | `cert show <cert>` |
| Issue, with key and certificate in a directory | `cert issue --cn app.example.com --san 10.0.0.1 --ca "<CA>" --days 365 --out <dir>` |
| Renew (same key and UUID) | `cert renew <cert> --days 365` |
| Only certificate and chain, no approval needed | `cert export <cert> --no-key --out <dir>` |
| Other formats | `cert export <cert> --format nginx\|apache\|haproxy\|tomcat\|der\|pfx\|p7b\|apple` |
| Issue, renew or only download, whatever is needed (CI) | `cert ensure --cn app.example.com --out <dir>` |
| Revoke, delete | `cert revoke <cert> --reason superseded --yes`, `cert delete <cert> --yes` |
| CAs | `ca list`, `ca show`, `ca export <ca> --chain --out ca.pem`, `ca create`, `ca import`, `ca renew`, `ca disable`, `ca bind <ca> <user>` |
| Read files, locally | `tool inspect <file>`, `tool chain <files>`, `tool match <cert> <key>`, `tool convert <files> --to pfx` |
| Recent operations | `audit` |

`cert issue --out` writes the new key without an approval, because it was just made. The algorithm of a certificate is that of its CA.

## Renew automatically on a server

```bash
cvcli renew add <cert> --out /etc/nginx/tls --format nginx --reload "systemctl reload nginx" --token-file /etc/cvcli/token
cvcli renew --dry-run
cvcli renew schedule
```

`renew add` writes the files once and keeps the certificate in `certs.d`. `renew` renews what is due, replaces the files and runs the reload command; when that fails, the old files come back. The token file needs an API token with `ssl:privkey:unattended`, which the user creates in the web UI.

## Exit codes

1 failed · 2 wrong arguments · 3 not signed in · 4 not allowed · 5 not found · 6 matches several · 7 server not reachable · 8 not approved
