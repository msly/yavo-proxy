# Explicit Linux TUN TCP helper

The independent helper owns a single explicitly inherited non-persistent
Linux TUN descriptor at fd 3, supplied by a trusted caller that has already
created/configured that device under its own OS permissions. The helper
does not create addresses or routes, run scripts, use a global default
route, accept arbitrary YAML, install anything, or open an external SOCKS
upstream. It connects only to the configured numeric port on 127.0.0.1.

The immutable upstream HevSocks5Tunnel 2.21.0 engine (lwIP) is used rather than
implementing a TCP stack in Yavo. The helper discards unrelated inherited
descriptors, caps both soft and hard nofile, limits concurrent sessions and
timeouts, disables tunnel offloads, and uses a dedicated signal-wait
thread in its own process. The caller owns the route/device policy and
must supervise this process; no promise of arbitrary crash-free return.

The selected Yavo SOCKS ingress must keep UDP ASSOCIATE disabled and retain
its exact destination authorization policy. Hev has no documented UDP-off
mode: attempted UDP associations are rejected by that ingress, so this
is an end-to-end TCP-only feature, not a claim that the engine never tries
UDP. No DNS mapping, no UDP-over-TCP protocol, no ICMP response.

This is not an automatic host TUN installer; the first actual validation
uses completely private user/network namespaces and documentation addresses.
