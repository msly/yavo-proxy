# Linux private TUN FD capability gate (P26)

This is an independently replayable **test only**. It establishes no proxy
or TCP data path. The wrapper verifies a new private user and network
namespace containing only loopback and no main routes. The fixture child
creates a second distinct network namespace, checks interface identity
before any mutation, opens a non-persistent TUN, and assigns only its
documented test addresses/host route there. Its parent remains in the
first private namespace, receives one descriptor via a private
SOCK_SEQPACKET and SCM_RIGHTS, and verifies CLOEXEC and TUN identity.

The R1 real first packet did not satisfy the expected IPv4 header guard.
The optional `--observe-first` wrapper argument reproduces the prior
address-generation setup and reports the first actual packet's length,
version and bounded header; this exits as **observed, zero checks**, not as
capability success. In normal mode the fixture sets only its newly created
child TUN's `addrgenmode none` before bringing it up, avoiding unnecessary IPv6
autoconfiguration in this IPv4-only capability test. It still fails on an
unexpected first packet and does not skip unknown traffic. This setting is
not a recommendation for the later actual dual-stack data path.

The child Linux kernel sends a fixed four-byte UDP payload to a documentation
address; the parent sees the real IPv4 packet and injects a bounded synthetic
reply on the same file descriptor. This fixture is not a UDP proxy or
network-stack implementation. The reply must reach the original kernel
socket. Closing the last FD must remove the non-persistent interface, both
children are reaped and the parent namespace identities remain unchanged.
The wrapper uses no sudo, host interface or outside target. If a kernel or
sandbox denies any namespace/device action, the genuine failure is retained;
do not bypass it.

Use only the locked, verified static fixture and its SHA256SUMS:
```sh
sh /private/fixture/run_tun_fd_witness.sh /private/fixture/tun-fd-witness
```

The build runner only validates pure packet construction and rejection
of an invocation in the original namespaces. Actual success requires
`status=passed`, seven checks, exit zero, and the raw wrapper stderr on
a Linux target with the isolated capability. A pass is not TUN TCP data-plane
support: the mature engine and real Yavo SOCKS path are a separate gate.
