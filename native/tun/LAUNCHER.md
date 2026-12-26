# Foreground isolated TUN launcher (Linux x86-64)

This is an explicit **preconfigured isolation** interface, not transparent
system-wide routing. The ordinary proxy and the separately built mature
Hev helper run together in the egress network namespace. A trusted manager
must supply an already-open nonpersistent, single-queue raw IP TUN at FD 3,
belonging to a **different** network namespace, and relinquish its own copy
after launch. The launcher checks both actual kernel namespace identities,
not environment variables or supplied names. Kernels or permission profiles
that cannot supply this identity fail closed. No sudo, device creation,
routing, permission change or arbitrary process/descriptor mapping is done.

Put the tested ordinary executable `yavo-proxy`, mature patched helper
`yavo-proxy-tun`, and `yavo-proxy-tun-launch` in the same trusted directory.
The executables must be regular files without set-ID or group/world-write
bits. Use an explicit configuration file:

```sh
# From a trusted manager that has explicitly set up FD 3 as above:
exec /absolute/path/yavo-proxy-tun-launch --tun-fd3 --config /absolute/path/policy.json --tcp-only
# For explicitly authorized v2 nonloopback UDP:
exec /absolute/path/yavo-proxy-tun-launch --tun-fd3 --config /absolute/path/udp-policy.json --udp
```

A name such as `tun0`, `/dev/net/tun` opened but unattached, or an
arbitrary integer is not enough. Shell input redirection opening a new
unattached TUN is insufficient. The separate manager owns guest namespace
setup and routes, the configured egress must not route back through the
guest TUN, and it must not move the TUN device during operation. No host
default route is changed. The launcher is not designed to defend against a
same-UID operator who replaces trusted executables, moves the TUN or rewrites
the egress routing table.

`--tcp-only` requires single IPv4 loopback SOCKS5 ingress with UDP off
and no client credentials. `--udp` additionally requires explicit
`udpExternal` v2 source and targets. Both reject HTTP, named multiple
inbounds, ingress authentication and TLS outbounds. The very same parsed
configuration is used for the actual listener. The ordinary `--config`
interface is unchanged. Only the helper receives FD 3; unrelated
inherited descriptors are closed. The ordinary proxy can't obtain that FD.

The launcher waits for the proxy's exact local ephemeral listener line,
then starts the fixed sibling helper and closes its own FD 3. The emitted
`started=127.0.0.1:PORT` means both child execs succeeded and the proxy
listener is bound, not a guarantee that a particular packet has been
processed. It runs in the foreground. SIGINT/SIGTERM stops the helper
first and then its own proxy process, reaping both; unexpected child exit
or failed startup terminates the sibling. A child missing the three-second
shutdown grace is forcibly terminated, the launcher reports failure, and
Linux uninterruptible kernel I/O cannot be promised a hard upper bound.
There is no public management port or automatic fallback.

Independent actual native acceptance uses the original private-namespace
witness wrappers with the new launcher witness binary (instead of the
original witness binary), the actual launcher as second argument and its
sibling ordinary proxy as third argument; UDP additionally takes 4 or 6.
The wrappers refuse host execution and configure only owned namespaces.
A compiled witness or unavailable runner is not counted as a native pass.

## Optional command entry

The separate yavo-proxy-tun-run wrapper uses unshare -Ur before its fixed
manager, which verifies a private single-identity user namespace and
creates another network namespace before configuring anything. It brings
up only its own lo and nonpersistent TUN, passes the explicitly owned FD
to this actual launcher, and receives a bounded numeric route report
directly from the same parsed and successfully bound Yavo configuration.
No second configuration parser, default route, guessed DNS, or user
supplied ip command is used. An explicit absolute client command plus
argv runs after setting that exact guest host-route list.

This is not a general security sandbox, and a caller-selected command must
not daemonize. It does not modify egress or host interfaces. The manager,
manual launcher, ordinary executable and mature helper can be composed
into one checked product archive only after actual native fixture passes;
see product/README.md and tools/package-linux-product.py.

## Optional TLS TCP mode

Both entries accept `--tls-tcp` only when the exact tested static TLS
sibling is present. The launcher never falls back to the ordinary binary.
The TLS sibling validates the same single loopback SOCKS5 ingress and
exact targets, explicitly refuses UDP, and checks configured CA/SAN before
readiness. `--tls-tcp` is a distinct mode, not an additional flag on `--udp`.
TLS child cleanup uses a finite 15-second grace, then reports failure if
forced cleanup is needed. It does not claim bounded uninterruptible I/O.
