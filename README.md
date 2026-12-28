# CertVault CLI

Terminal UI and command line for [CertVault](https://github.com/gregPerlinLi/CertVault), a self-hosted private PKI.

Version 4 is a rewrite in Rust and still in development. **This state is a prototype of the terminal UI with fictional data: it does not connect to a server yet.** The Go version (2.0.0) is in the history of this repository; it cannot sign in to CertVault 3.x.

## Try the prototype

```bash
cargo run --release
```

| Option | Environment | |
|---|---|---|
| `--lang en\|zh` | `CVCLI_LANG` | Language, follows the system by default |
| `--theme dark\|light` | `CVCLI_THEME` | Color theme, follows the terminal when it says so |
| `--reduced-motion` | `CVCLI_REDUCED_MOTION=true` | No animations |

Everything works with the keyboard and the mouse. `Ctrl+P` opens the commands, `?` shows the shortcuts. Terminals without true color get 256 colors, and `NO_COLOR` is respected.

## License

[Apache License 2.0](LICENSE)
