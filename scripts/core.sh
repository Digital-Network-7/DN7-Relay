#!/bin/sh
# prepare checks upstream. check uses only the local checkout.
set -eu
cd "$(dirname "$0")/.."

fail() {
    printf 'Core: %s\n' "$*" >&2
    exit 1
}

case "$*" in
    prepare|check|path) ;;
    *) echo "usage: sh scripts/core.sh prepare|check|path" >&2; exit 2 ;;
esac

# The lock is data. Accept exactly these six fields, with full SHA-256 IDs.
repo=https://github.com/Digital-Network-7/DN7-Core.git
tag=v0.1.0-rc.1
ref=refs/tags/$tag
# Use Cargo's actual workspace dependency so handlers and fixtures cannot
# silently read a different checkout. Never evaluate manifest contents.
core=$(sed -n 's@^dn7-protocol = { path = "\(\.deps/DN7-Core-[a-f0-9]*\)/crates/dn7-protocol" }$@\1@p' Cargo.toml)
[ "${#core}" -eq 27 ] || fail "expected a single versioned Core workspace dependency"
[ -f core.lock ] && [ ! -L core.lock ] || fail "missing or invalid core.lock"
base=$(sed -n 's/^commit=//p' core.lock)
commit=$(sed -n 's/^transfer_commit=//p' core.lock)
case "$base$commit" in
    *[!0-9a-f]*) fail "invalid commit in core.lock" ;;
esac
[ "${#base}" -eq 64 ] && [ "${#commit}" -eq 64 ] || fail "expected full SHA-256 commit in core.lock"
printf 'repository=%s\ntag=%s\ncommit=%s\nprotocol=V1\ntransfer_commit=%s\ntransfer_protocol=V1\n' "$repo" "$tag" "$base" "$commit" |
    cmp -s - core.lock || fail "invalid core.lock (expected DN7-Core $tag, protocol V1)"

unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR
export GIT_NO_REPLACE_OBJECTS=1 GIT_OPTIONAL_LOCKS=0 GIT_NO_LAZY_FETCH=1
[ ! -L .deps ] && [ ! -L "$core" ] || fail "unexpected symlink in $core"

check_tag() {
    git -C "$1" rev-parse --verify --quiet "$ref^{tag}" >/dev/null ||
        fail "missing annotated tag $tag"
    [ "$(git -C "$1" rev-parse --verify "$ref^{commit}")" = "$base" ] ||
        fail "$tag does not point at the locked terminal baseline"
    git -C "$1" merge-base --is-ancestor "$base" "$commit" ||
        fail "Transfer revision must descend from the terminal baseline"
    git -C "$1" merge-base --is-ancestor "$commit" refs/remotes/origin/main ||
        fail "Transfer revision is absent from fetched main history"
    git -C "$1" diff --quiet --no-ext-diff "$base" "$commit" -- \
        contracts/v1 crates/dn7-protocol/src/v1 crates/dn7-types ||
        fail "terminal V1 or shared type definitions diverge from baseline"
    git -C "$1" cat-file -e "$commit:crates/dn7-protocol/src/transfer/v1/mod.rs" ||
        fail "missing Transfer V1"
    git -C "$1" cat-file -e "$commit:crates/dn7-protocol/src/transfer/enrollment.rs" ||
        fail "missing file enrollment"
}

check_tree() (
    export GIT_ALLOW_PROTOCOL=''
    [ -d "$1" ] && [ -e "$1/.git" ] || fail "missing Core checkout, run sh scripts/core.sh prepare"
    check_tag "$1"
    [ "$(git -C "$1" rev-parse --verify HEAD)" = "$commit" ] ||
        fail "HEAD differs from the locked commit"
    changes=$(git -C "$1" -c core.fsmonitor=false status --porcelain=v1 --untracked-files=all --ignored)
    [ -z "$changes" ] || fail "dirty Core checkout (including untracked or ignored files)"
    # Status alone can miss paths marked assume-unchanged or skip-worktree.
    entries=$(git -C "$1" ls-files -v)
    if printf '%s\n' "$entries" | grep -qv '^H '; then
        fail "Core checkout contains hidden or incomplete index entries"
    fi
)

if [ "$1" = prepare ]; then
    if [ -e "$core" ]; then
        check_tree "$core"
    fi
    remote=$(git ls-remote --exit-code --tags "$repo" "$ref^{}") ||
        fail "cannot resolve remote annotated tag $tag"
    [ "$remote" = "$(printf '%s\t%s^{}' "$base" "$ref")" ] ||
        fail "remote $tag does not point at the locked commit"

    if [ ! -e "$core" ]; then
        mkdir -p .deps
        work=$(mktemp -d .deps/.prepare.XXXXXXXX)
        trap 'rm -rf "$work"' EXIT
        candidate=$work/${core##*/}
        git init --quiet --object-format=sha256 "$candidate"
        git -C "$candidate" remote add origin "$repo"
        git -C "$candidate" fetch --quiet --no-tags origin "$ref:$ref" refs/heads/main:refs/remotes/origin/main
        check_tag "$candidate"
        git -C "$candidate" checkout --quiet --detach "$commit"
        check_tree "$candidate"
        # Publish only a verified checkout. Never replace another process's work.
        mv -n "$candidate" .deps/
        [ ! -e "$candidate" ] || fail "$core appeared while preparing"
    fi
fi
check_tree "$core"
if [ "$1" = path ]; then
    (cd "$core" && pwd -P)
    exit 0
fi
printf 'Core %s terminal baseline and Transfer V1 verified at %s\n' "$tag" "$commit"
