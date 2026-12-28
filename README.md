# CertVault CLI

Terminal UI and command line for [CertVault](https://github.com/gregPerlinLi/CertVault), a self-hosted private PKI.

Version 4 is a rewrite in Rust and still in development; it needs CertVault 4.0. The commands work with a server. **The interface that opens without a command is still a prototype with fictional data.** The Go version (2.0.0) is in the history of this repository; it cannot sign in to CertVault 3.x or later.

## Use it

```bash
cargo build --release

cvcli login vault.example.com
cvcli cert list
cvcli cert export www.example.com --out ./tls
cvcli completion --install
```

`cvcli --help` and `cvcli <command> --help` explain everything else, in English or Chinese.

- **Private keys** are only written to files, with access for you alone. You approve each export in the web UI after comparing a code.
- **CI**: `cvcli cert ensure --cn app.example.com --out ./tls` issues, renews or only downloads. Set `CVCLI_SERVER` and `CVCLI_TOKEN` (or `CVCLI_TOKEN_FILE`) to an API token with `ssl:privkey:unattended`.
- **Scripts**: `--json` prints JSON, also for errors (on standard error).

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
| `--lang en\|zh` | `CVCLI_LANG` | Language, follows the system by default |
| `--color truecolor\|256\|none` | `CVCLI_COLOR` | Colors, detected by default; `NO_COLOR` is respected |
| `--reduced-motion` | `CVCLI_REDUCED_MOTION=true` | No animations |
| `--theme dark\|light` | `CVCLI_THEME` | Theme of the interface |

## Tests

`cargo test`, and `tests/e2e.py` against a test server (never one that is in use).

## License

[Apache License 2.0](LICENSE)
