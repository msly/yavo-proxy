#!/bin/sh
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin;export PATH
test "$#" = 4
test "$4" = 4 || test "$4" = 6
for file in "$1" "$2" "$3";do case "$file" in /*) ;; *) exit 2;;esac;test -f "$file" && test -x "$file" && test ! -L "$file";done
host_net=$(readlink /proc/self/ns/net);host_user=$(readlink /proc/self/ns/user)
result=0
timeout -k 5s 60s unshare -Urn -- sh -eu -s -- "$host_net" "$host_user" "$@" <<'INNER' || result=$?
test "$(readlink /proc/self/ns/net)" != "$1"
test "$(readlink /proc/self/ns/user)" != "$2"
links=$(ip -j link show)
printf '%s\n' "$links"|perl -MJSON::PP -0777 -ne '$a=decode_json($_);die "unexpected interface" unless @$a==1 && $a->[0]{ifname} eq "lo"'
for family in -4 -6;do
 routes=$(ip "$family" -j route show table main)
 printf '%s\n' "$routes"|perl -MJSON::PP -0777 -ne '$a=decode_json($_);die "unexpected route" unless @$a==0'
done
status=0
"$3" "$1" "$2" "$4" "$5" "$6" || status=$?
exit "$status"
INNER
test "$(readlink /proc/self/ns/net)" = "$host_net"
test "$(readlink /proc/self/ns/user)" = "$host_user"
printf 'private namespaces exited; parent identities unchanged\n' >&2
exit "$result"
