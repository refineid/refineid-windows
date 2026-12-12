#!/bin/sh
# Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
#
# Stamps the workspace version with the UTC day when it differs, refreshes
# the lock file to match, and prints the change; prints nothing when the
# version already names today.
set -eu
cd "$(dirname "$0")/.."

manifest=Cargo.toml
yy=$(date -u +%y); yy=${yy#0}
mo=$(date -u +%m); mo=${mo#0}
dd=$(date -u +%d); dd=${dd#0}
today="$yy.$mo.$dd"

current=$(awk -F'"' '/^version = "[^"]*"/ { print $2; exit }' "$manifest")
if [ -z "$current" ]; then
    echo "version-stamp: no workspace version in $manifest" >&2
    exit 1
fi
[ "$current" != "$today" ] || exit 0

tmp="${manifest}.tmp.$$"
trap 'rm -f "$tmp"' EXIT INT TERM
awk -v old="$current" -v new="$today" '
    BEGIN { prefix = "version = \"" old "\"" }
    !done && substr($0, 1, length(prefix)) == prefix {
        $0 = "version = \"" new "\"" substr($0, length(prefix) + 1)
        done = 1
    }
    { print }
    END { if (!done) exit 1 }
' "$manifest" > "$tmp"
mv "$tmp" "$manifest"
trap - EXIT INT TERM

cargo check --workspace --quiet
echo "workspace version $current -> $today (UTC day change)"
