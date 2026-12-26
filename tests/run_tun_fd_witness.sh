#!/bin/sh
# Test-only. All interfaces/routes created by the witness belong to a child
# of our temporary user+network namespace. Do not run its internal entry.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
if test "$#" = 1; then mode=normal
elif test "$#" = 2 && test "$2" = --observe-first; then mode=observe
else exit 2; fi
fixture=$1
case "$fixture" in /*) ;; *) exit 2;; esac
test -f "$fixture" && test -x "$fixture" && test ! -L "$fixture"
host_net=$(readlink /proc/self/ns/net)
host_user=$(readlink /proc/self/ns/user)
rc=0
timeout -k 5s 30s unshare -Urn -- sh -eu -s -- "$host_net" "$host_user" "$fixture" "$mode" <<'INNER' || rc=$?
net=$(readlink /proc/self/ns/net)
user=$(readlink /proc/self/ns/user)
test "$net" != "$1" && test "$user" != "$2"
links=$(ip -j link show)
printf '%s\n' "$links" | perl -MJSON::PP -0777 -ne '$a=decode_json($_);die "unexpected interface\n" unless @$a==1 && $a->[0]{ifname} eq "lo"'
for family in -4 -6; do
    routes=$(ip "$family" -j route show table main)
    printf '%s\n' "$routes" | perl -MJSON::PP -0777 -ne '$a=decode_json($_);die "unexpected route\n" unless @$a==0'
done
printf 'verified new private user and outer network spaces; only lo and no main routes\n' >&2
result=0
if test "$4" = observe; then "$3" "$1" "$2" --observe-first || result=$?
else "$3" "$1" "$2" || result=$?; fi
exit "$result"
INNER
test "$(readlink /proc/self/ns/net)" = "$host_net"
test "$(readlink /proc/self/ns/user)" = "$host_user"
printf 'temporary namespaces exited; original parent identities unchanged\n' >&2
exit "$rc"
