#!/bin/sh
# Test-only wrapper. Separate namespaces are checked before any private route.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH
test "$#" = 3
for file in "$@"; do
    case "$file" in /*) ;; *) exit 2;; esac
    test -f "$file" && test -x "$file" && test ! -L "$file"
done
host_net=$(readlink /proc/self/ns/net);host_user=$(readlink /proc/self/ns/user)
rc=0
timeout -k 5s 60s unshare -Urn -- sh -eu -s -- "$host_net" "$host_user" "$@" <<'INNER' || rc=$?
test "$(readlink /proc/self/ns/net)" != "$1"
test "$(readlink /proc/self/ns/user)" != "$2"
links=$(ip -j link show)
printf '%s\n' "$links" | perl -MJSON::PP -0777 -ne '$a=decode_json($_);die "unexpected interface\n" unless @$a==1 && $a->[0]{ifname} eq "lo"'
for family in -4 -6; do
    routes=$(ip "$family" -j route show table main)
    printf '%s\n' "$routes" | perl -MJSON::PP -0777 -ne '$a=decode_json($_);die "unexpected route\n" unless @$a==0'
done
printf 'verified independent user and outer network namespace, only lo/no main routes\n' >&2
result=0
"$3" "$1" "$2" "$4" "$5" || result=$?
exit "$result"
INNER
test "$(readlink /proc/self/ns/net)" = "$host_net"
test "$(readlink /proc/self/ns/user)" = "$host_user"
printf 'private namespaces exited; parent identities unchanged\n' >&2
exit "$rc"
