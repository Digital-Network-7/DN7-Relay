#!/bin/sh
# prepare checks upstream. check uses only the local checkout.
set -eu
cd "$(dirname "$0")/.."

fail() {
    printf 'Core: %s\n' "$*" >&2
    exit 1
}

case "$*" in
    prepare|check) ;;
    *) echo "usage: sh scripts/core.sh prepare|check" >&2; exit 2 ;;
esac

# The lock is data. Accept exactly these four fields, with a full SHA-256 ID.
repo=https://github.com/Digital-Network-7/DN7-Core.git
tag=v0.1.0-rc.1
ref=refs/tags/$tag
core=.deps/DN7-Core
[ -f core.lock ] && [ ! -L core.lock ] || fail "missing or invalid core.lock"
commit=$(sed -n 's/^commit=//p' core.lock)
case "$commit" in
    *[!0-9a-f]*) fail "invalid commit in core.lock" ;;
esac
[ "${#commit}" -eq 64 ] || fail "expected full SHA-256 commit in core.lock"
printf 'repository=%s\ntag=%s\ncommit=%s\nprotocol=V1\n' "$repo" "$tag" "$commit" |
    cmp -s - core.lock || fail "invalid core.lock (expected DN7-Core $tag, protocol V1)"

unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR
export GIT_NO_REPLACE_OBJECTS=1 GIT_OPTIONAL_LOCKS=0 GIT_NO_LAZY_FETCH=1
[ ! -L .deps ] && [ ! -L "$core" ] || fail "unexpected symlink in $core"

check_tag() {
    git -C "$1" rev-parse --verify --quiet "$ref^{tag}" >/dev/null ||
        fail "missing annotated tag $tag"
    [ "$(git -C "$1" rev-parse --verify "$ref^{commit}")" = "$commit" ] ||
        fail "$tag does not point at the locked commit"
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
    [ "$remote" = "$(printf '%s\t%s^{}' "$commit" "$ref")" ] ||
        fail "remote $tag does not point at the locked commit"

    if [ ! -e "$core" ]; then
        mkdir -p .deps
        work=$(mktemp -d .deps/.prepare.XXXXXXXX)
        trap 'rm -rf "$work"' EXIT
        candidate=$work/DN7-Core
        git init --quiet --object-format=sha256 "$candidate"
        git -C "$candidate" remote add origin "$repo"
        git -C "$candidate" fetch --quiet --depth=1 --no-tags origin "$ref:$ref"
        check_tag "$candidate"
        git -C "$candidate" checkout --quiet --detach "$commit"
        check_tree "$candidate"
        # Publish only a verified checkout. Never replace another process's work.
        mv -n "$candidate" .deps/
        [ ! -e "$candidate" ] || fail "$core appeared while preparing"
    fi
fi
check_tree "$core"
printf 'Core %s (V1) verified at %s\n' "$tag" "$commit"
