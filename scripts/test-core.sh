#!/bin/sh
# Simulate GitHub with a disposable file:// mirror of all locked revisions.
set -eu
cd "$(dirname "$0")/.."
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR GIT_OBJECT_DIRECTORY
export GIT_ALLOW_PROTOCOL=file GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
sh scripts/core.sh check
source_dir=$PWD
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/scripts"
cp scripts/core.sh "$work/scripts/"
cp core.lock Cargo.toml "$work/"
cd "$work"

repo=$(sed -n 's/^repository=//p' core.lock)
tag=$(sed -n 's/^tag=//p' core.lock)
ref=refs/tags/$tag
core=$(sed -n 's@^dn7-protocol = { path = "\(\.deps/DN7-Core-[a-f0-9]*\)/crates/dn7-protocol" }$@\1@p' Cargo.toml)
base=$(sed -n 's/^commit=//p' core.lock)
transfer=$(sed -n 's/^transfer_commit=//p' core.lock)
route=$(sed -n 's/^route_commit=//p' core.lock)
meter=$(sed -n 's/^metering_commit=//p' core.lock)
policy=$(sed -n 's/^policy_commit=//p' core.lock)
git init --quiet --bare --object-format=sha256 mirror
git -C mirror fetch --quiet --no-tags "file://$source_dir/$core" "$ref:$ref" refs/remotes/origin/main:refs/heads/main
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0="url.file://$PWD/mirror.insteadOf" GIT_CONFIG_VALUE_0="$repo"

reject() {
    if sh scripts/core.sh "$1" >output 2>&1 || ! grep -Fq "$2" output; then
        cat output >&2
        echo "expected $1 to reject $2" >&2
        exit 1
    fi
}

reject check 'missing Core checkout'
mkdir -p "$core"
touch "$core/keep"
reject prepare 'missing Core checkout'
[ -f "$core/keep" ] && [ ! -e "$core/.git" ] || exit 1
mv "$core" untouched
sh scripts/core.sh prepare
sh scripts/core.sh prepare
sh scripts/core.sh check
[ "$(sh scripts/core.sh path)" = "$(cd "$core" && pwd -P)" ]
sed 's@\.deps/DN7-Core-@../changed/@g' "$source_dir/Cargo.toml" > Cargo.toml
reject check 'versioned Core workspace'
sed '/^exclude/s@DN7-Core-@Other-@' "$source_dir/Cargo.toml" > Cargo.toml
reject check 'workspace exclusion'
cp "$source_dir/Cargo.toml" .
cp Cargo.toml initial.toml
sed '/^dn7-policy =/s/DN7-Core-[a-f0-9]*/DN7-Core-000000000001/' initial.toml >Cargo.toml
reject check 'dn7-policy path'
for feature in 's/, "accept"//' 's/"identity", //'; do
    sed "/^dn7-policy =/$feature" initial.toml >Cargo.toml
    reject check 'dn7-policy path'
done
cp initial.toml Cargo.toml
mv core.lock missing
reject check core.lock
for change in 's/protocol=V1/protocol=V2/' 's/DN7-Core.git/other.git/' 's/tag=.*/tag=main/' 's/commit=.*/commit=deadbeef/'; do
    sed "$change" "$source_dir/core.lock" >core.lock
    reject check core.lock
done
cp "$source_dir/core.lock" .
echo 'protocol=$(touch executed)' >>core.lock
reject prepare core.lock
[ ! -e executed ]
tag_object=$(git -C "$core" rev-parse "$ref")
sed "s/^commit=.*/commit=$tag_object/" "$source_dir/core.lock" >core.lock
reject check 'locked terminal baseline'
sed "s/^transfer_commit=.*/transfer_commit=$base/" "$source_dir/core.lock" >core.lock
reject check 'missing Transfer V1'
sed "s/^route_commit=.*/route_commit=$transfer/" "$source_dir/core.lock" >core.lock
reject check 'missing Route V1'
sed "s/^metering_commit=.*/metering_commit=$route/" "$source_dir/core.lock" >core.lock
reject check 'missing Metering V1'
sed 's/^metering_protocol=.*/metering_protocol=V2/' "$source_dir/core.lock" >core.lock
reject check core.lock
cp "$source_dir/core.lock" .

sed "s/^policy_commit=.*/policy_commit=$meter/" "$source_dir/core.lock" >core.lock
reject check 'missing policy library'
cp "$source_dir/core.lock" .
printf 'local edits\n' >>"$core/README.md"
reject check 'dirty Core'
reject prepare 'dirty Core'
grep -q 'local edits' "$core/README.md"
git -C "$core" add README.md
reject check 'dirty Core'
git -C "$core" restore --source=HEAD --staged --worktree README.md
git -C "$core" update-index --assume-unchanged README.md
reject check 'hidden'
git -C "$core" update-index --no-assume-unchanged README.md
touch "$core/extra"
reject check 'dirty Core'
mv "$core/extra" "$core/.env"
reject check 'dirty Core'
mv "$core/.env" saved

# A new commit with identical bytes must still fail. Only write test objects.
wrong=$(git -C "$core" -c user.name=test -c user.email=test@example.invalid commit-tree 'HEAD^{tree}' -m fixture)
git -C "$core" checkout --quiet --detach "$wrong"
reject prepare 'HEAD differs'
[ "$(git -C "$core" rev-parse HEAD)" = "$wrong" ]
git -C mirror fetch --quiet --no-tags "file://$PWD/$core" HEAD
git -C "$core" checkout --quiet --detach "$policy"
sed "s/^metering_commit=.*/metering_commit=$wrong/" "$source_dir/core.lock" >core.lock
reject check 'descend from the route baseline'
sed "s/^route_commit=.*/route_commit=$wrong/" "$source_dir/core.lock" >core.lock
reject check 'descend from the transfer baseline'
sed "s/^transfer_commit=.*/transfer_commit=$wrong/" "$source_dir/core.lock" >core.lock
reject check 'descend from the terminal baseline'
cp "$source_dir/core.lock" .
git -C mirror -c user.name=test -c user.email=test@example.invalid tag -fa "$tag" -m moved FETCH_HEAD >/dev/null
reject prepare 'remote'
sh scripts/core.sh check
git -C "$core" tag -d "$tag" >/dev/null
reject check 'missing annotated tag'
echo 'Core lock tests passed'
