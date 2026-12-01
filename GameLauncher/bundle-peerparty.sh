#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 1 ]; then
    echo "Usage: bash GameLauncher/bundle-peerparty.sh <Windows publish directory>" >&2
    exit 2
fi

dir="$1/PeerParty"
mkdir -p "$dir"
exe="$dir/peerparty.exe.download"
notices="$dir/THIRD-PARTY-NOTICES.md.download"
license="$dir/LICENSE.download"
trap 'rm -f "$exe" "$notices" "$license"' EXIT

release="https://github.com/MaximumFreak/PeerParty/releases/download/v1.4.1"
source="https://raw.githubusercontent.com/MaximumFreak/PeerParty/81187ad6ae52ad7cda50736471c4a10cb9bf7642"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 "$release/peerparty.exe" -o "$exe"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 "$release/THIRD-PARTY-NOTICES.md" -o "$notices"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 "$source/LICENSE" -o "$license"

printf '%s  %s\n' \
    'e54743febe44da954807ebe0c5ba169c0131cd8436723a2f490bcfa214eb19ee' "$exe" \
    'f07286814ec830224548cba85edc0ae1c0fe7ce217abc337a38e405ae4199cb4' "$notices" \
    '65afd2cb75e6691fe8e1046c095e8a14341edc6b02e755f0d56dd3ebf118dd17' "$license" | sha256sum --check

mv -f "$exe" "$dir/peerparty.exe"
mv -f "$notices" "$dir/THIRD-PARTY-NOTICES.md"
mv -f "$license" "$dir/LICENSE"
