#!/bin/sh
# Installs cvcli on Linux and macOS:
#
#   curl -fsSL https://raw.githubusercontent.com/gregPerlinLi/CertVaultCLI/main/install.sh | sh
#
# CVCLI_VERSION      version to install, e.g. 4.0.0; the newest by default
# CVCLI_INSTALL_DIR  target directory; /usr/local/bin for root, else ~/.local/bin
# CVCLI_BASE_URL     mirror with the files of a release
set -eu

REPO=gregPerlinLi/CertVaultCLI

fail() {
  echo "✗ $*" >&2
  exit 1
}

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL --retry 3 "$1" -o "$2"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q "$1" -O "$2"; }
else
  fail "curl or wget is needed"
fi

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=macos ;;
  *) fail "Unsupported system: $(uname -s)" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=x86_64 ;;
  aarch64 | arm64) arch=aarch64 ;;
  *) fail "Unsupported processor: $(uname -m)" ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

version=${CVCLI_VERSION:-}
if [ -z "$version" ]; then
  # A final version when there is one, else the newest pre-release
  fetch "https://api.github.com/repos/$REPO/releases/latest" "$tmp/release" 2>/dev/null ||
    fetch "https://api.github.com/repos/$REPO/releases?per_page=1" "$tmp/release" ||
    fail "The newest version could not be found; set CVCLI_VERSION"
  version=$(sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p' "$tmp/release" | head -n 1)
fi
version=${version#v}
[ -n "$version" ] || fail "The newest version could not be found; set CVCLI_VERSION"

file="cvcli-$version-$os-$arch.tar.gz"
base=${CVCLI_BASE_URL:-https://github.com/$REPO/releases/download/v$version}
echo "Downloading cvcli $version ($os, $arch)"
fetch "$base/$file" "$tmp/$file" || fail "Download failed: $base/$file"
fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || fail "Download failed: $base/SHA256SUMS"

wanted=$(awk -v f="$file" '$2 == f { print $1 }' "$tmp/SHA256SUMS")
if command -v sha256sum >/dev/null 2>&1; then
  found=$(sha256sum "$tmp/$file" | cut -d ' ' -f 1)
else
  found=$(shasum -a 256 "$tmp/$file" | cut -d ' ' -f 1)
fi
[ -n "$wanted" ] && [ "$wanted" = "$found" ] || fail "The checksum of $file does not match"

tar -xzf "$tmp/$file" -C "$tmp"
if [ "$(id -u)" = 0 ]; then dir=/usr/local/bin; else dir=$HOME/.local/bin; fi
dir=${CVCLI_INSTALL_DIR:-$dir}
mkdir -p "$dir"
# Moved into place, so a running cvcli is not disturbed
cp "$tmp/cvcli" "$dir/.cvcli.new"
chmod 755 "$dir/.cvcli.new"
mv "$dir/.cvcli.new" "$dir/cvcli"

echo "✓ Installed $dir/cvcli"
case ":$PATH:" in
  *":$dir:"*) ;;
  *) echo "  Add it to your PATH: export PATH=\"$dir:\$PATH\"" ;;
esac
echo "→ Next: cvcli login <address of your server>"
