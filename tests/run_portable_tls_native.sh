#!/bin/sh
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin;export PATH
test "$#" = 2 || test "$#" = 3
for p in "$@";do case "$p" in /*) ;; *) exit 2;;esac;test -f "$p" && test ! -L "$p";done
host_net=$(readlink /proc/self/ns/net);host_user=$(readlink /proc/self/ns/user)
status=0
timeout -k 5s 120s unshare -Urn -- sh -eu -s -- "$host_net" "$host_user" "$@" <<'INNER' || status=$?
test "$(readlink /proc/self/ns/net)" != "$1"
test "$(readlink /proc/self/ns/user)" != "$2"
if test "$#" = 5; then perl "$3" "$1" "$2" "$4" "$5"; else perl "$3" "$1" "$2" "$4"; fi
INNER
test "$(readlink /proc/self/ns/net)" = "$host_net"
test "$(readlink /proc/self/ns/user)" = "$host_user"
printf 'private TLS witness exited; parent namespaces unchanged\n' >&2
exit "$status"
