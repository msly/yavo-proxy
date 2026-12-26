#!/usr/bin/env bash
# Offline owner-managed Linux prefix. No sudo, automatic route changes,
# network access, PATH edits or mutation of any running release.
set -euo pipefail
umask 077
die(){ printf 'install: %s\n' "$*" >&2; exit 2; }
usage(){ printf 'usage: install.sh install|rollback|status [--prefix ABSOLUTE_PATH]\n'; }
action=${1:-}
case "$action" in install|rollback|status) shift;; --help|-h) usage; exit 0;; *) usage >&2; exit 2;; esac
prefix=${HOME:?}/.yavo-proxy
if (( $# )); then [[ $# == 2 && $1 == --prefix ]] || die 'unknown option'; prefix=$2; fi
[[ $prefix == /* && $prefix != / && $prefix != */ && $prefix != *$'\n'* ]] || die 'absolute private prefix required'
parent=${prefix%/*}; [[ -n $parent ]] || parent=/
base=${prefix##*/}
[[ $base != . && $base != .. && $(realpath -e -- "$parent") == "$parent" ]] || die 'prefix parent must already exist and be canonical'
source_dir=$(dirname -- "$(realpath -e -- "$0")")
marker='YAVO-PROXY-PRODUCT/1'
hash_ok(){ [[ $1 =~ ^[0-9a-f]{64}$ ]]; }
private_dir(){ [[ -d $1 && ! -L $1 && $(stat -c '%u:%a' -- "$1") == "$(id -u):700" ]]; }
verify_release(){
    local directory=$1 expected=${2:-} line hash path count=0 actual names
    [[ -d $directory && ! -L $directory && -f $directory/MANIFEST.sha256 && ! -L $directory/MANIFEST.sha256 ]] || return 1
    [[ -z $(find "$directory" -mindepth 1 ! -type d ! -type f -print -quit) ]] || return 1
    local previous=''
    while IFS= read -r line; do
        [[ $line =~ ^([0-9a-f]{64})[[:space:]][[:space:]]([A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*)$ ]] || return 1
        hash=${BASH_REMATCH[1]}; path=${BASH_REMATCH[2]}
        [[ /$path/ != */../* && /$path/ != */./* && $path != MANIFEST.sha256 &&
           -f $directory/$path && ! -L $directory/$path && $path > $previous ]] || return 1
        previous=$path
        ((count+=1)); ((count<=256)) || return 1
    done < "$directory/MANIFEST.sha256"
    actual=$(find "$directory" -type f -printf x | wc -c)
    [[ $actual == $((count+1)) && $count -gt 0 ]] || return 1
    (cd "$directory"; sha256sum --strict -c MANIFEST.sha256 >/dev/null) || return 1
    for path in bin/yavo-proxy bin/yavo-proxy-tun bin/yavo-proxy-tun-launch bin/yavo-proxy-tun-manager bin/yavo-proxy-tun-run install.sh; do
        [[ -f $directory/$path && $(stat -c %a -- "$directory/$path") == 755 ]] || return 1
    done
    if [[ -e $directory/bin/yavo-proxy-tls ]]; then
        [[ -f $directory/bin/yavo-proxy-tls && $(stat -c %a -- "$directory/bin/yavo-proxy-tls") == 755 ]] || return 1
    fi
    actual=$(sha256sum "$directory/MANIFEST.sha256"); actual=${actual%% *}
    [[ -z $expected || $actual == "$expected" ]] || return 1
    printf '%s\n' "$actual"
}
# Match package builder's deterministic bytewise manifest ordering.
export LC_ALL=C
if [[ $action == install ]]; then
    new=$(verify_release "$source_dir") || die 'package failed exact manifest or mode verification'
fi
if [[ ! -e $prefix && ! -L $prefix ]]; then
    [[ $action == install ]] || die 'not installed'
    mkdir -m700 -- "$prefix" || die 'cannot create prefix'
    mkdir -m700 -- "$prefix/releases" "$prefix/states"
    printf '%s\n' "$marker" > "$prefix/.managed"
fi
private_dir "$prefix" && private_dir "$prefix/releases" && private_dir "$prefix/states" ||
    die 'unknown, linked or non-private installation'
[[ -f $prefix/.managed && ! -L $prefix/.managed && $(cat "$prefix/.managed") == "$marker" ]] ||
    die 'unknown installation (nothing overwritten)'
# Unknown entries in the top-level private prefix are never removed.
while IFS= read -r -d '' name; do
    case ${name##*/} in .managed|.lock|releases|states|current) ;; *) die 'unknown top-level install entry';; esac
done < <(find "$prefix" -mindepth 1 -maxdepth 1 -print0)
[[ ! -L $prefix/.lock && ( ! -e $prefix/.lock || -f $prefix/.lock ) ]] || die 'unsafe lock'
exec 9>>"$prefix/.lock"
flock -n 9 || die 'busy installation'
stage=''
switch=''
cleanup(){
    # Only an exact private staging directory created by this invocation.
    [[ -z $stage ]] || rm -r -- "$stage"
    [[ -z $switch ]] || rm -r -- "$switch"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
current=none; previous=none
read_current(){
    local link id prev slot
    [[ -L $prefix/current ]] || die 'current is not a managed symlink'
    link=$(readlink -- "$prefix/current")
    [[ $link =~ ^states/([0-9a-f]{64})-([0-9a-f]{64}|none)$ ]] || die 'invalid current state'
    id=${BASH_REMATCH[1]}; prev=${BASH_REMATCH[2]}
    slot="$prefix/$link"
    private_dir "$slot" || die 'invalid state directory'
    [[ $(readlink -- "$slot/bin") == "../../releases/$id/bin" &&
       $(readlink -- "$slot/package") == "../../releases/$id" ]] || die 'invalid state links'
    private_dir "$prefix/releases/$id" || die 'invalid current release directory'
    verify_release "$prefix/releases/$id" "$id" >/dev/null || die 'current release damaged'
    if [[ $prev != none ]]; then
        private_dir "$prefix/releases/$prev" || die 'invalid previous release directory'
        verify_release "$prefix/releases/$prev" "$prev" >/dev/null || die 'previous release damaged'
    fi
    current=$id;previous=$prev
}
if [[ -e $prefix/current || -L $prefix/current ]]; then read_current; fi
if [[ $action == status ]]; then
    printf 'current=%s\nprevious=%s\n' "$current" "$previous"; exit 0
fi
if [[ $action == rollback ]]; then
    [[ $current != none && $previous != none ]] || die 'no rollback release'
    new=$previous
fi
if [[ $new == "$current" ]]; then printf 'already current=%s\n' "$current"; exit 0; fi
hash_ok "$new" || die 'invalid package identity'
target="$prefix/releases/$new"
if [[ $action == install && ! -e $target && ! -L $target ]]; then
    stage=$(mktemp -d "$prefix/releases/.stage.XXXXXXXX")
    cp -a -- "$source_dir/." "$stage/"
    chmod 700 "$stage"
    verify_release "$stage" "$new" >/dev/null || die 'copied release failed verification'
    # No replacement. The lock covers every legitimate writer.
    mv -T -- "$stage" "$target"; stage=''
fi
private_dir "$target" || die 'release missing or linked'
verify_release "$target" "$new" >/dev/null || die 'existing release differs'
state="$new-$current"
slot="$prefix/states/$state"
if [[ ! -e $slot && ! -L $slot ]]; then
    stage=$(mktemp -d "$prefix/states/.stage.XXXXXXXX")
    ln -s "../../releases/$new/bin" "$stage/bin"
    ln -s "../../releases/$new" "$stage/package"
    mv -T -- "$stage" "$slot";stage=''
fi
private_dir "$slot" && [[ $(readlink -- "$slot/bin") == "../../releases/$new/bin" &&
                         $(readlink -- "$slot/package") == "../../releases/$new" ]] || die 'conflicting state'
switch=$(mktemp -d "$prefix/.switch.XXXXXXXX")
ln -s "states/$state" "$switch/link"
# The single atomic publication point. Previous/current are both encoded
# in the immutable state name; a failed move cannot partly switch them.
mv -Tf -- "$switch/link" "$prefix/current"
rmdir -- "$switch";switch=''
printf 'current=%s\nprevious=%s\nbin=%s/current/bin\n' "$new" "$current" "$prefix"
