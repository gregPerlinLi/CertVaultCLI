#!/bin/sh
# Builds and packs one platform on Linux with cargo-zigbuild, into files/:
#
#   scripts/package.sh linux-x86_64 x86_64-unknown-linux-musl
#
# Used by GitLab. GitHub builds on machines of each platform.
set -eu
cd "$(dirname "$0")/.."

name=$1
target=$2
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
file="cvcli-$version-$name"

rustup target add "$target"
cargo zigbuild --locked --release --target "$target"

pack=$(mktemp -d)
cp LICENSE README.md README_CN.md CHANGELOG.md "$pack"
mkdir -p files
case "$name" in
  windows-*)
    cp "target/$target/release/cvcli.exe" "$pack"
    python3 -c 'import shutil, sys; shutil.make_archive(sys.argv[1], "zip", sys.argv[2])' "files/$file" "$pack"
    ;;
  *)
    cp "target/$target/release/cvcli" "$pack"
    tar -czf "files/$file.tar.gz" -C "$pack" .
    ;;
esac
rm -r "$pack"
ls -l files
