#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 1 ] || [ ! -d "$1" ]; then
    echo "Usage: bash GameLauncher/bundle-wintun.sh <Windows x64 publish directory>" >&2
    exit 2
fi

archive="$(mktemp)"
dll="$1/wintun.dll.download"
license="$1/wintun-LICENSE.txt.download"
trap 'rm -f "$archive" "$dll" "$license"' EXIT

curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 \
    https://www.wintun.net/builds/wintun-0.14.1.zip -o "$archive"
printf '%s  %s\n' '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51' "$archive" | sha256sum --check
unzip -p "$archive" wintun/bin/amd64/wintun.dll > "$dll"
unzip -p "$archive" wintun/LICENSE.txt > "$license"
test -s "$dll" && test -s "$license"
mv -f "$license" "$1/wintun-LICENSE.txt"
mv -f "$dll" "$1/wintun.dll"
