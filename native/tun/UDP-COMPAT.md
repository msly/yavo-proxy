# Isolated Linux mature UDP source compatibility

P26 remains the TCP-only helper and its original build entry retains the
same default. P27 builds two separate temporary upstream trees from the
same five pinned commits. The candidate applies an auditable patch only
after the full original source and license manifest has been checked.
It binds the actual concrete local loopback IP of the TCP SOCKS5 connection,
allocates one exclusive UDP source port, advertises that port in UDP ASSOCIATE,
then connects that same UDP descriptor to the validated concrete numeric
loopback relay returned by the peer. Unspecified addresses/ports, different
address family, another relay IP, failed handshakes and allocation errors
fail closed. No source-port learning or arbitrary relay is added.

The candidate also rejects all three nonzero reserved/fragment bytes and
keeps the parsed-address distinction for zero-byte UDP payloads. The
TUN-session zero-length path must separately pass the actual TUN data-plane
witness before being used in a product. This step does not change Yavo's
single-family explicit loopback UDP subset, configure any nonloopback
UDP target, change an existing compiler, enable UDP in the P26 default
helper, or claim a complete TUN data plane.

The fixture uses both the original and patched actual Hev core binaries
and a separately verified exact ordinary Yavo proxy; test targets and
fake relay are created in a new private user/network namespace with only
its loopback device. The ordinary real Yavo loopback relay stays unchanged.
IPv4/IPv6 payloads, empty datagrams, source/header/target boundary,
BND/EOF/low FD failure and repeat recovery are observed independently.
