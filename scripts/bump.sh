#!/usr/bin/env bash
# Move every commit pin of one upstream repository to a new commit and stage it.
#
#   scripts/bump.sh               list the repositories it can bump
#   scripts/bump.sh <repo> [ref]  ref: branch, tag or full SHA
#
# Pins are submodules (external/<repo>), Cargo git deps with rev, direct Go
# deps on a pseudo-version, replaced or not, and git+ lines pinned to a full SHA
# in modules/*/requirements.txt; released versions are left alone.
# Without [ref] it follows the .gitmodules branch or the remote's default branch.
# cargo, go and jq are needed only when the repository has pins of that kind.
# It does not commit, since a bump often needs wrapper changes in the same commit.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

die() {
    echo "error: $*" >&2
    exit 1
}

have() {
    command -v "$1" >/dev/null
}

need() {
    have "$1" || die "$1 is needed to bump $name"
}

[ $# -le 2 ] || die "usage: $0 [<repo> [ref]]"
name=${1:-}
ref=${2:-}

# Paths this run has started to change, each recorded before its first edit.
changed=()
# assert_clean checked every one matched HEAD, so restoring them loses nothing
# and a retry starts clean.
rollback() {
    [ ${#changed[@]} -gt 0 ] || return 0
    git restore -q --source=HEAD --staged --worktree -- "${changed[@]}"
    [ -z "$sub" ] || git submodule update -q --init --recursive -- "$sub"
    echo "error: bump failed; restored ${changed[*]}" >&2
}

tmp=$(mktemp -d)
trap '[ $? -eq 0 ] || rollback; rm -rf "$tmp"' EXIT
# A signal reaches the EXIT trap with the last command's status, often 0.
trap 'exit 130' INT
trap 'exit 143' TERM

declare -A clones
# Sets $sha to the commit $ref names in <url> and $upstream to a commits-only
# clone of its history.
resolve() {
    local url=$1
    upstream=${clones[$url]:-}
    if [ -z "$upstream" ]; then
        upstream=$(mktemp -d -p "$tmp")
        git init -q --bare "$upstream"
        git -C "$upstream" fetch -q --filter=tree:0 "$url" "${ref:-HEAD}"
        clones[$url]=$upstream
    fi
    sha=$(git -C "$upstream" rev-parse 'FETCH_HEAD^{commit}')
}

# A fork's default branch is not always the branch we pin, so without an
# explicit [ref] refuse to move a pin to a commit that does not descend from it.
assert_forward() {
    local repo=$1 old=$2
    git -C "$repo" merge-base --is-ancestor "$old" "$sha" 2>/dev/null && return
    [ -n "$ref" ] || die "$sha does not descend from the current pin $old; pass the branch it tracks as [ref]"
    echo "warning: $sha does not descend from the current pin $old" >&2
}

# Refuses to touch paths with local changes, so the staged diff is only the bump.
assert_clean() {
    git diff --quiet HEAD -- "$@" || die "local changes in $*; commit or discard them first"
}

submodule_paths() {
    git config -f .gitmodules --get-regexp '^submodule\..*\.path$' | awk '{print $2}'
}

cargo_urls() {
    git grep -h -o -E 'git *= *"[^"]+"' -- 'modules/*/Cargo.toml' | sed -E 's/.*"(.*)"/\1/' | sort -u
}

# Repositories pinned with git+<url>@<ref> in the Python requirements files.
pip_urls() {
    git grep -h -o -E 'git\+https://[^@[:space:]]+' -- 'modules/*/requirements.txt' | sed 's/^git+//' | sort -u
}

# Repositories the go.mod files mention, read as text so that go and jq are
# needed only to bump one of them.
go_repos() {
    git grep -h -o -E 'github\.com/[^/[:space:]"@]+/[^/[:space:]"@]+' -- 'modules/*/*/go.mod' | cut -d/ -f3
}

# For each go.mod, one line per commit-pinned direct dependency:
#   <go.mod> <repo> replace <old[@version]> <new path> <pinned commit>
#   <go.mod> <repo> require <path> - <pinned commit>
go_pins() {
    local mod
    for mod in modules/*/*/go.mod; do
        go mod edit -json "$mod" | jq -r --arg mod "$mod" '
            def repo: split("/") | if .[0] == "github.com" then .[2] else empty end;
            def pseudo: test("[.-][0-9]{14}-[0-9a-f]{12}(\\+incompatible)?$");
            def commit: capture("-(?<c>[0-9a-f]{12})(\\+incompatible)?$").c;
            (.Replace // []) as $rep
            | ($rep[]
               | select(.New.Version != null and (.New.Version | pseudo))
               | "\($mod) \(.New.Path | repo) replace \(.Old.Path)\(if .Old.Version then "@" + .Old.Version else "" end) \(.New.Path) \(.New.Version | commit)"),
              ((.Require // [])[]
               | select((.Indirect | not) and (.Version | pseudo))
               | select(.Path | IN($rep[].Old.Path) | not)
               | "\($mod) \(.Path | repo) require \(.Path) - \(.Version | commit)")'
    done
}

if [ -z "$name" ]; then
    {
        submodule_paths | xargs -n1 basename
        cargo_urls | xargs -n1 basename | sed 's/\.git$//'
        pip_urls | xargs -n1 basename | sed 's/\.git$//'
        if have go && have jq; then
            go_pins | awk '{print $2}'
        else
            echo "warning: go or jq not found, so Go pins are not listed" >&2
        fi
    } | sort -u
    exit 0
fi

# Check every pin and resolve every target before changing anything, so a
# failed check leaves the tree as it was.

sub=
path=external/$name
if submodule_paths | grep -xF -- "$path" >/dev/null; then
    assert_clean "$path"
    branch=$(git config -f .gitmodules --get "submodule.$path.branch" || echo HEAD)
    [ -e "$path/.git" ] || git submodule update --init -- "$path"
    git -C "$path" fetch -q origin "${ref:-$branch}"
    sha=$(git -C "$path" rev-parse 'FETCH_HEAD^{commit}')
    assert_forward "$path" "$(git rev-parse "HEAD:$path")"
    sub=$path
    sub_sha=$sha
fi

# <Cargo.toml> <url> <new rev>
cargo_edits=()
declare -A touched
for url in $(cargo_urls); do
    [ "$(basename "$url" .git)" = "$name" ] || continue
    need cargo
    resolve "$url"
    for toml in $(git grep -l -F "\"$url\"" -- 'modules/*/Cargo.toml'); do
        [ -n "${touched[$toml]:-}" ] || assert_clean "$toml" "$(dirname "$toml")/Cargo.lock"
        touched[$toml]=1
        old=$(grep -F "\"$url\"" "$toml" | sed -n -E 's/.*rev *= *"([0-9a-f]+)".*/\1/p' | head -1)
        [ -n "$old" ] || die "$toml: $url is not pinned with rev"
        assert_forward "$upstream" "$old"
        cargo_edits+=("$toml $url $sha")
    done
done

# <requirements.txt> <url> <new rev>
pip_edits=()
declare -A pip_touched
for url in $(pip_urls); do
    [ "$(basename "$url" .git)" = "$name" ] || continue
    resolve "$url"
    for req in $(git grep -l -F "git+$url@" -- 'modules/*/requirements.txt'); do
        [ -n "${pip_touched[$req]:-}" ] || assert_clean "$req"
        pip_touched[$req]=1
        old=$(grep -F "git+$url@" "$req" | sed -n -E 's/.*@([0-9a-f]{40})[[:space:]]*$/\1/p' | head -1)
        [ -n "$old" ] || die "$req: $url is not pinned to a full SHA"
        assert_forward "$upstream" "$old"
        pip_edits+=("$req $url $sha")
    done
done

# <go.mod> <kind> <old> <new> <new version> <new commit>
go_edits=()
declare -A tidy
if go_repos | grep -xF -- "$name" >/dev/null; then
    need go
    need jq
    pins=$(go_pins)
    while read -r mod repo kind old new pinned; do
        [ "$repo" = "$name" ] || continue
        moddir=$(dirname "$mod")
        [ -n "${tidy[$moddir]:-}" ] || assert_clean "$mod" "$moddir/go.sum"
        tidy[$moddir]=1
        # The module that supplies the code: the replacement if there is one.
        source=$old
        [ "$kind" = require ] || source=$new
        resolve "https://$(echo "$source" | cut -d/ -f1-3)"
        assert_forward "$upstream" "$pinned"
        version=$(cd "$moddir" && go list -m -f '{{.Version}}' "$source@$sha")
        go_edits+=("$mod $kind $old $new $version $sha")
    done <<<"$pins"
fi

[ -n "$sub" ] || [ ${#cargo_edits[@]} -gt 0 ] || [ ${#pip_edits[@]} -gt 0 ] || [ ${#go_edits[@]} -gt 0 ] ||
    die "nothing pinned from a repository named '$name'; run $0 to list them"

if [ -n "$sub" ]; then
    changed+=("$sub")
    git -C "$sub" checkout -q --detach "$sub_sha"
    git -C "$sub" submodule update -q --init --recursive
    echo "$sub -> $sub_sha"
fi

for edit in "${cargo_edits[@]}"; do
    read -r toml url rev <<<"$edit"
    changed+=("$toml" "$(dirname "$toml")/Cargo.lock")
    url_re=$(printf '%s' "$url" | sed 's/[.]/\\./g')
    sed -i -E "\\|\"$url_re\"| s/(rev *= *\")[0-9a-f]+\"/\\1$rev\"/" "$toml"
    (cd "$(dirname "$toml")" && cargo update -q --workspace)
    echo "$toml -> $rev"
done

for edit in "${pip_edits[@]}"; do
    read -r req url rev <<<"$edit"
    changed+=("$req")
    url_re=$(printf '%s' "$url" | sed 's/[.]/\\./g')
    sed -i -E "s|(git\\+$url_re@)[0-9a-f]{40}|\\1$rev|" "$req"
    echo "$req -> $rev"
done

for moddir in "${!tidy[@]}"; do
    changed+=("$moddir/go.mod" "$moddir/go.sum")
done
for edit in "${go_edits[@]}"; do
    read -r mod kind old new version rev <<<"$edit"
    if [ "$kind" = replace ]; then
        go mod edit -replace="$old=$new@$version" "$mod"
        echo "$mod: $old => $new $version"
        source=$new
    else
        go mod edit -require="$old@$version" "$mod"
        echo "$mod: $old $version"
        source=$old
    fi
    # go list names a tagged commit by its release, which go_pins skips.
    case $version in
    *-"${rev:0:12}" | *-"${rev:0:12}+incompatible") ;;
    *) echo "note: $version is a release, so $0 will not bump $source again; do it by hand" >&2 ;;
    esac
done
for moddir in "${!tidy[@]}"; do
    (cd "$moddir" && go mod tidy)
done

git add -- "${changed[@]}"
if git diff --cached --quiet -- "${changed[@]}"; then
    echo "$name is already at $sha"
    exit 0
fi
echo
echo "Staged. Build the affected modules, adapt the wrappers if needed, then:"
echo "  git commit -m \"$name: bump to $sha\""
