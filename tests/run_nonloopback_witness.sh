#!/bin/sh
# Opt-in test of an already built Linux fixture and proxy. No host interface
# or route changes. The child user+network namespace must be empty except lo.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
if test "$#" -ne 2; then
    echo "usage: run_nonloopback_witness.sh ABSOLUTE_FIXTURE ABSOLUTE_TESTED_PROXY" >&2
    exit 2
fi
fixture=$1
proxy=$2
for file in "$fixture" "$proxy"; do
    case "$file" in /*) ;; *) exit 2;; esac
    test -f "$file" && test -x "$file" && test ! -L "$file"
done
parent=$(readlink /proc/self/ns/net)
result=0
# timeout is only over our own new fixture process group. No sudo, no
# container capabilities, no system configuration or external network.
timeout -k 5s 90s unshare -Urn -- sh -eu -s -- "$parent" "$fixture" "$proxy" <<'INNER' || result=$?
actual=$(readlink /proc/self/ns/net)
test "$actual" != "$1"
links=$(ip -j link show)
printf '%s\n' "$links" | perl -MJSON::PP -0777 -ne '$a=decode_json($_);die "unexpected interface\n" unless @$a==1 && $a->[0]{ifname} eq "lo"'
routes=$(ip -j route show table main)
printf '%s\n' "$routes" | perl -MJSON::PP -0777 -ne '$a=decode_json($_);die "unexpected route\n" unless @$a==0'
routes=$(ip -j -6 route show table main)
printf '%s\n' "$routes" | perl -MJSON::PP -0777 -ne '$a=decode_json($_);die "unexpected IPv6 route\n" unless @$a==0'
ip link set dev lo up
for address in 192.0.2.1/32 192.0.2.2/32 192.0.2.9/32; do
    ip addr add "$address" dev lo
done
for address in 2001:db8::1/128 2001:db8::2/128 2001:db8::9/128; do
    ip -6 addr add "$address" dev lo nodad
done
links=$(ip -j link show)
printf '%s\n' "$links" | perl -MJSON::PP -0777 -ne '$a=decode_json($_);die "unexpected interface\n" unless @$a==1 && $a->[0]{ifname} eq "lo"'
routes=$(ip -j route show table all)
printf '%s\n' "$routes" | perl -MJSON::PP -0777 -ne '$a=decode_json($_);die "default route\n" if grep {($_->{dst}//"") eq "default"} @$a'
routes=$(ip -j -6 route show table all)
printf '%s\n' "$routes" | perl -MJSON::PP -0777 -ne '$a=decode_json($_);die "default IPv6 route\n" if grep {($_->{dst}//"") eq "default"} @$a'
printf 'verified private only-lo namespace and no default routes (documentation addresses)\n' >&2
# Keep this verified inner shell as the fixture's direct parent in this
# same namespace; do not exec across the user namespace and then try to
# read the outer parent's /proc entries.
inner_result=0
"$2" "$3" "$1" || inner_result=$?
exit "$inner_result"
INNER
test "$(readlink /proc/self/ns/net)" = "$parent"
printf 'temporary namespace exited; parent namespace unchanged\n' >&2
exit "$result"
