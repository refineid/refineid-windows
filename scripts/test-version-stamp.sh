#!/usr/bin/env bash
# Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
#
# Regression tests for scripts/version-stamp.sh in an isolated sandbox.

set -euo pipefail

script_src="$(cd "$(dirname "$0")" && pwd)/version-stamp.sh"

sandbox=$(mktemp -d)
trap 'rm -rf "$sandbox"' EXIT

fake_bin="$sandbox/bin"
mkdir -p "$fake_bin"
cat > "$fake_bin/cargo" <<'EOF'
#!/bin/sh
exit 0
EOF
cat > "$fake_bin/date" <<'EOF'
#!/bin/sh
case "$*" in
    "-u +%y") echo "26" ;;
    "-u +%m") echo "12" ;;
    "-u +%d") echo "12" ;;
    *) /bin/date "$@" ;;
esac
EOF
chmod +x "$fake_bin/cargo" "$fake_bin/date"

setup_case() {
    local dir="$sandbox/$1"
    mkdir -p "$dir/scripts"
    cp "$script_src" "$dir/scripts/version-stamp.sh"
    chmod +x "$dir/scripts/version-stamp.sh"
    printf '%s\n' "$dir"
}

# 1. Missing workspace version fails loudly naming Cargo.toml and prints nothing to stdout.
dir=$(setup_case missing)
cat > "$dir/Cargo.toml" <<'EOF'
[workspace]
members = []
EOF
out_file="$dir/stdout"
err_file="$dir/stderr"
if PATH="$fake_bin:$PATH" "$dir/scripts/version-stamp.sh" >"$out_file" 2>"$err_file"; then
    echo "FAIL: expected non-zero exit for missing version" >&2
    exit 1
fi
if [ -s "$out_file" ]; then
    echo "FAIL: expected empty stdout for missing version, got: $(cat "$out_file")" >&2
    exit 1
fi
if ! grep -q "Cargo.toml" "$err_file"; then
    echo "FAIL: expected stderr to name Cargo.toml, got: $(cat "$err_file")" >&2
    exit 1
fi

# 2. Two identical version lines: only the first is rewritten.
dir=$(setup_case duplicate)
cat > "$dir/Cargo.toml" <<'EOF'
[workspace.package]
version = "26.12.3"

[package]
version = "26.12.3"
EOF
out=$(PATH="$fake_bin:$PATH" "$dir/scripts/version-stamp.sh")
[ "$out" = "workspace version 26.12.3 -> 26.12.12 (UTC day change)" ] || {
    echo "FAIL: unexpected stdout: $out" >&2
    exit 1
}
expected=$'[workspace.package]\nversion = "26.12.12"\n\n[package]\nversion = "26.12.3"'
actual=$(cat "$dir/Cargo.toml")
[ "$actual" = "$expected" ] || {
    echo "FAIL: duplicate version test mismatch:" >&2
    printf '%s\n' "$actual" >&2
    exit 1
}

# 3. Dots in previous version are matched literally (26x12x3 untouched).
dir=$(setup_case literal-dots)
cat > "$dir/Cargo.toml" <<'EOF'
[workspace.package]
version = "26.12.3"

[metadata]
version = "26x12x3"
EOF
PATH="$fake_bin:$PATH" "$dir/scripts/version-stamp.sh" >/dev/null
grep -qx 'version = "26.12.12"' "$dir/Cargo.toml" || {
    echo "FAIL: workspace version not stamped" >&2
    exit 1
}
grep -qx 'version = "26x12x3"' "$dir/Cargo.toml" || {
    echo "FAIL: literal-dots line was altered" >&2
    exit 1
}

# 4. Already stamped today: exits 0 and prints nothing.
out=$(PATH="$fake_bin:$PATH" "$dir/scripts/version-stamp.sh")
[ -z "$out" ] || {
    echo "FAIL: expected empty stdout when already today, got: $out" >&2
    exit 1
}

echo "version-stamp.sh tests passed"
