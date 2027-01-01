#!/bin/bash
# cargo_override.sh - Generate a temporary Cargo.toml under target/ with
# overridden git dependency settings (COMMIT, BRANCH, PR, and/or REPO) so
# Rust modules can be built against arbitrary upstream revisions without
# modifying tracked Cargo.toml or Cargo.lock files.
#
# Usage: cargo_override.sh <manifest_path> <default_git_url> <output_manifest>
#
# Environment variables (at least one must be set; COMMIT, BRANCH, and PR are
# mutually exclusive):
#   COMMIT  Git commit SHA or revision to pin via `rev = "..."`
#   BRANCH  Git branch name to track via `branch = "..."`
#   PR      Numeric pull request ID to fetch via `rev = "refs/pull/<PR>/head"`
#   REPO    Alternate git repository URL replacing <default_git_url>

set -euo pipefail

MANIFEST="${1:-}"
DEFAULT_URL="${2:-}"
OUT_MANIFEST="${3:-}"

if [ -z "$MANIFEST" ] || [ -z "$DEFAULT_URL" ] || [ -z "$OUT_MANIFEST" ]; then
    echo "Usage: $0 <manifest_path> <default_git_url> <output_manifest>" >&2
    exit 1
fi

if [ ! -f "$MANIFEST" ]; then
    echo "Error: Manifest '$MANIFEST' not found" >&2
    exit 1
fi

COMMIT="${COMMIT:-}"
BRANCH="${BRANCH:-}"
PR="${PR:-}"
REPO="${REPO:-}"

REF_COUNT=0
[ -n "$COMMIT" ] && REF_COUNT=$((REF_COUNT + 1))
[ -n "$BRANCH" ] && REF_COUNT=$((REF_COUNT + 1))
[ -n "$PR" ] && REF_COUNT=$((REF_COUNT + 1))

if [ "$REF_COUNT" -gt 1 ]; then
    echo "Error: Set at most one of COMMIT, BRANCH, or PR" >&2
    exit 1
fi

if [ "$REF_COUNT" -eq 0 ] && [ -z "$REPO" ]; then
    echo "Error: Set at least one of COMMIT, BRANCH, PR, or REPO" >&2
    exit 1
fi

validate_toml_str() {
    local name="$1"
    local val="$2"
    case "$val" in
        *\"*|*\\*|*$'\n'*|*$'\r'*)
            echo "Error: $name contains unsupported characters (quotes, backslashes, or newlines)" >&2
            exit 1
            ;;
    esac
}

validate_toml_str "COMMIT" "$COMMIT"
validate_toml_str "BRANCH" "$BRANCH"
validate_toml_str "REPO" "$REPO"

REF_KV=""
if [ -n "$COMMIT" ]; then
    REF_KV="rev = \"$COMMIT\""
elif [ -n "$BRANCH" ]; then
    REF_KV="branch = \"$BRANCH\""
elif [ -n "$PR" ]; then
    if [[ ! "$PR" =~ ^[0-9]+$ ]]; then
        echo "Error: PR must be a numeric pull request ID (got '$PR')" >&2
        exit 1
    fi
    REF_KV="rev = \"refs/pull/$PR/head\""
fi

TARGET_URL="${REPO:-$DEFAULT_URL}"

MANIFEST_DIR="$(cd "$(dirname "$MANIFEST")" && pwd)"
LIB_PATH="$MANIFEST_DIR/src/lib.rs"
if [ ! -f "$LIB_PATH" ]; then
    echo "Error: Expected library entrypoint '$LIB_PATH' not found" >&2
    exit 1
fi

OUT_DIR="$(dirname "$OUT_MANIFEST")"
mkdir -p "$OUT_DIR"
# Copy the tracked Cargo.lock so Cargo keeps all unrelated dependencies pinned
# to their tracked versions and only updates the overridden crate (while still
# refreshing moving refs like BRANCH/PR/REPO against the base lockfile).
if [ -f "$MANIFEST_DIR/Cargo.lock" ]; then
    cp "$MANIFEST_DIR/Cargo.lock" "$OUT_DIR/Cargo.lock"
else
    rm -f "$OUT_DIR/Cargo.lock"
fi

TMP_OUT="$(mktemp "$OUT_DIR/Cargo.toml.XXXXXX")"
trap 'rm -f "$TMP_OUT"' EXIT

awk \
    -v default_url="$DEFAULT_URL" \
    -v target_url="$TARGET_URL" \
    -v ref_kv="$REF_KV" \
    -v lib_path="$LIB_PATH" \
'
BEGIN {
    in_lib = 0
    saw_lib = 0
    has_lib_path = 0
    matched = 0
    old_quoted = "\"" default_url "\""
    new_quoted = "\"" target_url "\""
}
function flush_lib_path() {
    if (in_lib && !has_lib_path) {
        print "path = \"" lib_path "\""
        has_lib_path = 1
    }
}
{
    line = $0

    if (line ~ /^[[:space:]]*\[/) {
        flush_lib_path()
        in_lib = (line ~ /^[[:space:]]*\[lib\][[:space:]]*(#.*)?$/) ? 1 : 0
        if (in_lib) {
            saw_lib = 1
        }
        print line
        next
    }

    if (in_lib && !has_lib_path && line ~ /^[[:space:]]*$/) {
        flush_lib_path()
        print line
        next
    }

    if (in_lib && line ~ /^[[:space:]]*path[[:space:]]*=/) {
        has_lib_path = 1
        print line
        next
    }

    if (line !~ /^[[:space:]]*#/) {
        pos = index(line, old_quoted)
        if (pos > 0) {
            matched++
            line = substr(line, 1, pos - 1) new_quoted substr(line, pos + length(old_quoted))
            gsub(/,[[:space:]]*(rev|branch|tag)[[:space:]]*=[[:space:]]*"[^"]*"/, "", line)
            gsub(/(rev|branch|tag)[[:space:]]*=[[:space:]]*"[^"]*"[[:space:]]*,[[:space:]]*/, "", line)
            if (ref_kv != "") {
                npos = index(line, new_quoted)
                line = substr(line, 1, npos + length(new_quoted) - 1) ", " ref_kv substr(line, npos + length(new_quoted))
            }
        }
    }

    print line
}
END {
    flush_lib_path()
    if (!saw_lib) {
        print "Error: No [lib] section found in manifest" > "/dev/stderr"
        exit 2
    }
    if (matched == 0) {
        print "Error: No dependency matching " default_url " found in manifest" > "/dev/stderr"
        exit 3
    }
}
' "$MANIFEST" > "$TMP_OUT"

mv "$TMP_OUT" "$OUT_MANIFEST"
trap - EXIT

echo "Using Cargo override ($OUT_MANIFEST): git=$TARGET_URL${REF_KV:+, $REF_KV}"
