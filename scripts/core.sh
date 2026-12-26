#!/bin/sh
# prepare checks upstream. check uses only the local checkout.
set -eu
cd "$(dirname "$0")/.."

fail() {
    printf 'Core: %s\n' "$*" >&2
    exit 1
}

case "$*" in
    prepare|check|verified-path) ;;
    *) echo "usage: sh scripts/core.sh prepare|check|verified-path" >&2; exit 2 ;;
esac

# The lock is data. Accept only the pinned fields, with full SHA-256 IDs.
repo=https://github.com/Digital-Network-7/DN7-Core.git
tag=v0.1.0-rc.1
ref=refs/tags/$tag
core=$(sed -n 's@^dn7-protocol = { path = "\(\.deps/DN7-Core-[a-f0-9]*\)/crates/dn7-protocol" }$@\1@p' Cargo.toml)
[ "${#core}" -eq 27 ] || fail "expected a single versioned Core workspace dependency"
[ -f core.lock ] && [ ! -L core.lock ] || fail "missing or invalid core.lock"
base=$(sed -n 's/^commit=//p' core.lock)
agent=$(sed -n 's/^agent_commit=//p' core.lock)
transfer=$(sed -n 's/^transfer_commit=//p' core.lock)
enrollment=$(sed -n 's/^enrollment_commit=//p' core.lock)
route=$(sed -n 's/^route_commit=//p' core.lock)
metering=$(sed -n 's/^metering_commit=//p' core.lock)
commit=$(sed -n 's/^host_keys_commit=//p' core.lock)
policy=$(sed -n 's/^policy_commit=//p' core.lock)
case "$base$agent$transfer$enrollment$route$metering$commit$policy" in
    *[!0-9a-f]*) fail "invalid commit in core.lock" ;;
esac
[ "${#base}" -eq 64 ] && [ "${#agent}" -eq 64 ] && [ "${#transfer}" -eq 64 ] && [ "${#enrollment}" -eq 64 ] && [ "${#route}" -eq 64 ] && [ "${#metering}" -eq 64 ] && [ "${#commit}" -eq 64 ] && [ "${#policy}" -eq 64 ] || fail "expected full SHA-256 commit in core.lock"
printf 'repository=%s\ntag=%s\ncommit=%s\nprotocol=V1\nagent_commit=%s\nagent_protocol=V1\ntransfer_commit=%s\ntransfer_protocol=V1\nenrollment_commit=%s\nroute_commit=%s\nroute_protocol=V1\nmetering_commit=%s\nmetering_protocol=V1\nhost_keys_commit=%s\nhost_keys_protocol=V1\npolicy_commit=%s\n' "$repo" "$tag" "$base" "$agent" "$transfer" "$enrollment" "$route" "$metering" "$commit" "$policy" |
    cmp -s - core.lock || fail "invalid core.lock (expected DN7-Core $tag, protocol V1)"

unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR
export GIT_NO_REPLACE_OBJECTS=1 GIT_OPTIONAL_LOCKS=0 GIT_NO_LAZY_FETCH=1
[ ! -L .deps ] && [ ! -L "$core" ] || fail "unexpected symlink in $core"

check_tag() {
    git -C "$1" rev-parse --verify --quiet "$ref^{tag}" >/dev/null ||
        fail "missing annotated tag $tag"
    [ "$(git -C "$1" rev-parse --verify "$ref^{commit}")" = "$base" ] ||
        fail "$tag does not point at the locked terminal baseline"
    git -C "$1" merge-base --is-ancestor "$base" "$agent" ||
        fail "Agent revision must descend from the terminal baseline"
    git -C "$1" merge-base --is-ancestor "$agent" "$transfer" ||
        fail "Transfer revision must descend from Agent V1"
    git -C "$1" merge-base --is-ancestor "$transfer" "$enrollment" ||
        fail "enrollment must descend from Transfer V1"
    git -C "$1" merge-base --is-ancestor "$enrollment" "$route" ||
        fail "route must descend from file enrollment"
    git -C "$1" merge-base --is-ancestor "$route" "$metering" ||
        fail "metering must descend from Route V1"
    git -C "$1" merge-base --is-ancestor "$metering" "$commit" ||
        fail "host keys must descend from Metering V1"
    git -C "$1" merge-base --is-ancestor "$commit" refs/remotes/origin/main ||
        fail "host keys revision is absent from fetched main history"
    git -C "$1" diff --quiet --no-ext-diff "$base" "$commit" -- \
        contracts/v1 crates/dn7-protocol/src/v1 crates/dn7-types ||
        fail "terminal V1 or shared type definitions diverge from baseline"
    git -C "$1" cat-file -e "$agent:crates/dn7-protocol/src/agent/v1/mod.rs" ||
        fail "missing Agent V1"
    git -C "$1" cat-file -e "$transfer:crates/dn7-protocol/src/transfer/v1/mod.rs" ||
        fail "missing Transfer V1"
    git -C "$1" cat-file -e "$enrollment:crates/dn7-protocol/src/transfer/enrollment.rs" ||
        fail "missing file enrollment"
    git -C "$1" cat-file -e "$route:crates/dn7-protocol/src/route/v1/mod.rs" ||
        fail "missing Route V1"
    git -C "$1" cat-file -e "$metering:crates/dn7-protocol/src/metering/v1/mod.rs" ||
        fail "missing Metering V1"
    git -C "$1" cat-file -e "$commit:crates/dn7-protocol/src/host_keys/v1/mod.rs" ||
        fail "missing host keys V1"
    git -C "$1" diff --quiet --no-ext-diff "$metering" "$commit" -- \
        contracts/metering/v1 crates/dn7-protocol/src/metering ||
        fail "Metering V1 definitions diverge from baseline"
    git -C "$1" diff --quiet --no-ext-diff "$route" "$commit" -- \
        contracts/route/v1 crates/dn7-protocol/src/route ||
        fail "Route V1 definitions diverge from baseline"
    git -C "$1" diff --quiet --no-ext-diff "$enrollment" "$commit" -- \
        contracts/transfer/v1 crates/dn7-protocol/src/transfer ||
        fail "file enrollment definitions diverge from baseline"
    git -C "$1" diff --quiet --no-ext-diff "$transfer" "$commit" -- \
        crates/dn7-protocol/src/transfer/v1 ||
        fail "Transfer V1 definitions diverge from baseline"
    git -C "$1" diff --quiet --no-ext-diff "$agent" "$commit" -- \
        contracts/agent/v1 crates/dn7-protocol/src/agent ||
        fail "Agent V1 definitions diverge from baseline"
    git -C "$1" merge-base --is-ancestor "$commit" "$policy" ||
        fail "policy must descend from the verified transport revision"
    git -C "$1" merge-base --is-ancestor "$policy" refs/remotes/origin/main ||
        fail "policy revision is absent from fetched main history"
    git -C "$1" cat-file -e "$policy:crates/dn7-policy/src/lib.rs" ||
        fail "missing policy library"
    git -C "$1" cat-file -e "$policy:crates/dn7-protocol/src/admission/v1.rs" ||
        fail "missing business admission V1"
    git -C "$1" cat-file -e "$policy:crates/dn7-policy/src/accept.rs" ||
        fail "missing listener policy"
    git -C "$1" cat-file -e "$policy:crates/dn7-policy/src/ssh.rs" ||
        fail "missing managed username policy"
    git -C "$1" cat-file -e "$policy:scripts/audit.py" ||
        fail "missing dependency audit policy"
    git -C "$1" cat-file -e "$policy:crates/dn7-protocol/src/network/v1.rs" ||
        fail "missing network control V1"
    git -C "$1" cat-file -e "$policy:scripts/check-consumer.sh" ||
        fail "missing manifest check"
    git -C "$1" cat-file -e "$policy:crates/dn7-protocol/src/placement/v1.rs" ||
        fail "missing placement protocol"
    git -C "$1" diff --quiet --no-ext-diff "$commit" "$policy" -- \
        crates/dn7-types crates/dn7-protocol/src/v1 crates/dn7-protocol/src/agent \
        crates/dn7-protocol/src/transfer crates/dn7-protocol/src/route \
        contracts/v1 contracts/agent contracts/transfer contracts/route ||
        fail "transport definitions diverge from the verified baseline"
    git -C "$1" diff --quiet --no-ext-diff "$commit" "$policy" -- \
        crates/dn7-protocol/src/metering contracts/metering \
        ':(exclude)contracts/metering/v1/README.md' ':(exclude)contracts/metering/v1/README.zh-CN.md' ||
        fail "metering definitions diverge from the verified baseline"
    git -C "$1" diff --quiet --no-ext-diff "$commit" "$policy" -- \
        crates/dn7-protocol/src/host_keys contracts/host-keys ||
        fail "host key definitions diverge from the verified baseline"
}

check_tree() (
    export GIT_ALLOW_PROTOCOL=''
    [ -d "$1" ] && [ -e "$1/.git" ] || fail "missing Core checkout, run sh scripts/core.sh prepare"
    check_tag "$1"
    [ "$(git -C "$1" rev-parse --verify HEAD)" = "$policy" ] ||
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
        git -C "$candidate" checkout --quiet --detach "$policy"
        check_tree "$candidate"
        # Publish only a verified checkout. Never replace another process's work.
        mv -n "$candidate" .deps/
        [ ! -e "$candidate" ] || fail "$core appeared while preparing"
    fi
fi
check_tree "$core"
sh "$core/scripts/check-consumer.sh" "$policy" "$core" Cargo.toml dependencies dn7-protocol dn7-policy+identity+accept
if [ "$1" = verified-path ]; then
    printf '%s\n' "$core"
    exit 0
fi
printf 'Core %s terminal baseline, Agent V1, Transfer V1, file enrollment, Route V1, Metering V1 and host keys V1 and policy verified at %s\n' "$tag" "$policy"
