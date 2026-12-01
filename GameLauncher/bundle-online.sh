#!/usr/bin/env bash
# Copies the Game OS online helper (built from GameOS.Online) into the package.
set -euo pipefail
if [ "$#" -ne 2 ]; then
    echo "Usage: bash GameLauncher/bundle-online.sh <Windows publish directory> <built exe dir>" >&2
    exit 2
fi
dir="$1/Online"
mkdir -p "$dir"
cp "$2/gameos-online.exe" "$dir/gameos-online.exe"
cp GameOS.Online/LICENSE "$dir/LICENSE"
cp GameOS.Online/THIRD-PARTY-NOTICES.md "$dir/THIRD-PARTY-NOTICES.md"
