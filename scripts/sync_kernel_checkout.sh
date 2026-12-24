#!/usr/bin/env bash
set -euo pipefail

checkout_dir="$1"
url="$2"
ref="$3"
reference_dir="${4:-}"

if [ ! -d "${checkout_dir}/.git" ]; then
  if [ -n "$reference_dir" ]; then
    git clone --reference "$reference_dir" "$url" "$checkout_dir"
  else
    git clone "$url" "$checkout_dir"
  fi
fi

git -C "$checkout_dir" remote set-url origin "$url"

if [[ "$ref" =~ ^[0-9a-fA-F]{7,40}$ ]]; then
  # A cached commit remains usable even when its original remote changes.
  if ! git -C "$checkout_dir" cat-file -e "${ref}^{commit}" 2>/dev/null; then
    git -C "$checkout_dir" fetch --no-tags origin
  fi
  resolved=$(git -C "$checkout_dir" rev-parse --verify "${ref}^{commit}") || {
    echo "ERROR: commit $ref not found after fetch." >&2
    exit 1
  }
else
  # Resolve named refs on the configured remote, never against stale local refs.
  remote_refs=$(git -C "$checkout_dir" ls-remote origin "refs/heads/$ref" "refs/tags/$ref")
  remote_ref=$(printf '%s\n' "$remote_refs" | awk -v name="refs/heads/$ref" '$2 == name { print $2; exit }')
  if [ -z "$remote_ref" ]; then
    remote_ref=$(printf '%s\n' "$remote_refs" | awk -v name="refs/tags/$ref" '$2 == name { print $2; exit }')
  fi
  if [ -z "$remote_ref" ]; then
    echo "ERROR: ref $ref not found on origin ($url)." >&2
    exit 1
  fi
  git -C "$checkout_dir" fetch --no-tags origin "$remote_ref"
  resolved=$(git -C "$checkout_dir" rev-parse --verify 'FETCH_HEAD^{commit}')
fi

current=$(git -C "$checkout_dir" rev-parse --verify HEAD)
if [ "$current" != "$resolved" ]; then
  git -C "$checkout_dir" checkout --detach "$resolved"
fi
echo "Bitcoin Core at commit $resolved (ref $ref)"
