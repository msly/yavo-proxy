#!/usr/bin/env python3
"""Opt-in SOCKS5 UDP client/server tests; self-owned IPv4 loopback only."""
import argparse
import contextlib
import json
from pathlib import Path
import selectors
import socket
import struct
import sys
import tempfile
import time

from config_loopback import encoded, rejected_args, setup
from loopback import HOST, exact, listener, proxy, socket_to
from pressure_loopback import halfclose, open_tunnel, wait_shape
from socks5_loopback import closed, greet, ipv4, reply

cases = []
metrics = {}
LIMIT = 8192


def checked(label):
    cases.append(label)


@contextlib.contextmanager
def udp(ip=HOST):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((ip, 0))
        s.settimeout(4)
        yield s


def port(s):
    return s.getsockname()[1]


def flags(ports, ms):
    assert len(ports) == 1
    return ['--upstream-port', str(ports[0]), '--listen-port', '0', '--timeout-ms', str(ms),
            '--protocol', 'socks5', '--udp-associate']


def associate(control, client, code=0, ip=HOST, declared=None):
    greet(control)
    control.sendall(ipv4(port(client) if declared is None else declared, ip, cmd=3))
    endpoint = reply(control, code)
    if code:
        closed(control)
    else:
        assert endpoint[0] == HOST and endpoint[1] > 0
    return endpoint


def wire(target, data=b'', ip=HOST, frag=0, rsv=b'\x00\x00'):
    return rsv + bytes([frag, 1]) + socket.inet_aton(ip) + struct.pack('!H', target) + data


def silent(*sockets, delay=.10):
    with selectors.DefaultSelector() as sel:
        for s in sockets:
            sel.register(s, selectors.EVENT_READ)
        assert not sel.select(delay), 'a dropped datagram reached a monitored socket'


def roundtrip(client, relay, backend, payload, response, expected_back=None):
    client.sendto(wire(port(backend), payload), relay)
    raw, source = backend.recvfrom(LIMIT + 100)
    assert raw == payload, (len(raw), len(payload))
    assert source[0] == HOST and source != relay and source != client.getsockname()
    if expected_back is not None:
        assert source == expected_back, (source, expected_back)
    backend.sendto(response, source)
    got, front = client.recvfrom(LIMIT + 100)
    assert front == relay and got == wire(port(backend), response), (front, len(got))
    return source


def rejected_setup(exe):
    with udp() as backend, udp() as client, tempfile.TemporaryDirectory(prefix='udp-policy-') as tmp:
        target = port(backend)
        # Explicit opt-in required; HTTP, duplicate option, malformed config,
        # and mixed invocation must preserve the earlier parse-before-listen gate.
        for args in (['--upstream-port', str(target), '--udp-associate'],
                     ['--upstream-port', str(target), '--protocol', 'http', '--udp-associate'],
                     [*flags([target], 5000), '--udp-associate']):
            rejected_args(exe, args)
        path = Path(tmp) / 'udp policy.json'
        path.write_bytes(encoded({**setup('http', [target]), 'udpAssociate': True}))
        rejected_args(exe, ['--config', str(path)], cause='udp-protocol')
        path.write_bytes(encoded({**setup('socks5', [target]), 'udpAssociate': 1}))
        rejected_args(exe, ['--config', str(path)], cause='expected-bool')
        raw = encoded(setup('socks5', [target]))
        path.write_bytes(raw[:-1] + b',"udpAssociate":true,"udp\\u0041ssociate":false}')
        rejected_args(exe, ['--config', str(path)], cause='duplicate-key')
        path.write_bytes(encoded({**setup('socks5', [target]), 'udpAssociate': False}))
        rejected_args(exe, ['--config', str(path), '--udp-associate'])
        with proxy(exe, target, 5000, flags=['--config', str(path)]) as (tcp_port, p):
            with socket_to(tcp_port) as control:
                associate(control, client, 7)
            wait_shape(p, 4, 3)
        with proxy(exe, target, 5000, flags=flags([target], 5000)) as (tcp_port, p):
            for ip, declared in (('0.0.0.0', 0), (HOST, 0), ('127.0.0.2', port(client)), (HOST, target)):
                with socket_to(tcp_port) as control:
                    associate(control, client, 2, ip=ip, declared=declared)
            for request, code in (
                (b'\x05\x03\x01\x01', 1),
                (b'\x05\x03\x00\x03\x01x\x00\x01', 8),
                (b'\x05\x03\x00\x04' + b'\x00' * 18, 8),
                (b'\x05\x03\x00\x02', 8),
            ):
                with socket_to(tcp_port) as control:
                    greet(control)
                    control.sendall(request)
                    reply(control, code)
                    closed(control)
            with socket_to(tcp_port) as control:
                greet(control)
                control.sendall(ipv4(port(client), cmd=3)[:-1])
                control.shutdown(socket.SHUT_WR)
                reply(control, 1)
                closed(control)
            wait_shape(p, 4, 3)
        silent(backend, client)
    checked('opt-in/config/default rejection; strict source hint, invalid control framing and address types; no UDP forwarding')


def datagrams(exe):
    with udp() as a, udp() as b, udp() as denied, udp() as client, udp() as wrong_port, udp('127.0.0.2') as wrong_ip, tempfile.TemporaryDirectory(prefix='udp-routes-') as tmp:
        path = Path(tmp) / 'routes.json'
        path.write_bytes(encoded({**setup('socks5', [port(a), port(b)], ms=12000), 'udpAssociate': True}))
        with proxy(exe, port(a), 12000, flags=['--config', str(path)]) as (tcp_port, p):
            base = wait_shape(p, 4, 3)
            with socket_to(tcp_port) as control:
                front = associate(control, client)
                live = wait_shape(p, 7, 3)
                back = roundtrip(client, front, a, b'', b'')
                # Neither other known allowed target nor unauthorized source
                # may send unsolicited replies before a matching route was used.
                b.sendto(b'unsolicited-allowed', back)
                denied.sendto(b'unsolicited-denied', back)
                wrong_ip.sendto(b'wrong-source-ip', back)
                silent(client)
                binary = b'first\x00\xff\x00' + bytes(range(256))
                same = roundtrip(client, front, a, binary, b'answer\x00\xff', back)
                assert same == back
                large = bytes(range(256)) * 32
                roundtrip(client, front, b, large, large[::-1], back)

                # A valid packet from a different source port/IP must not be
                # captured as the association's authorized client.
                wrong_port.sendto(wire(port(a), b'wrong-port'), front)
                wrong_ip.sendto(wire(port(a), b'wrong-ip'), front)
                for bad in (
                    b'', b'\x00' * 9, wire(port(a), b'bad', rsv=b'\x00\x01'),
                    wire(port(a), b'bad', rsv=b'\x01\x00'), wire(port(a), b'frag', frag=1),
                    wire(port(a), b'last-frag', frag=128),
                    b'\x00\x00\x00\x03\x01x' + struct.pack('!H', port(a)) + b'bad',
                    b'\x00\x00\x00\x04' + socket.inet_pton(socket.AF_INET6, '::1') + struct.pack('!H', port(a)),
                    wire(port(a), b'wrong-atyp', ip='127.0.0.2'),
                    wire(port(denied), b'not-allowed'), wire(0, b'zero-port'),
                    wire(port(a), b'x' * (LIMIT + 1)),
                ):
                    client.sendto(bad, front)
                # Oversize upstream response and unconfigured sender also drop
                # without prefix publication to the pinned source endpoint.
                a.sendto(b'y' * (LIMIT + 1), back)
                denied.sendto(b'denied-reply', back)
                silent(a, b, denied, client, wrong_port, wrong_ip, delay=.25)
                roundtrip(client, front, b, b'recovered\x00', b'after\x00', back)

                # Control TCP closes; wait for both relay sockets to disappear
                # before testing that later packets cannot be forwarded.
                control.shutdown(socket.SHUT_WR)
                closed(control)
                drained = wait_shape(p, 4, 3)
                client.sendto(wire(port(a), b'after-close'), front)
                silent(a, b, denied)
            assert p.poll() is None
            with socket_to(tcp_port) as control:
                relay = associate(control, client)
                roundtrip(client, relay, a, b'new-association', b'ok\x00')
                control.sendall(b'not-a-control-command')
                closed(control)
            after = wait_shape(p, 4, 3)
            silent(a, b, denied)
    metrics['datagrams'] = {'base': base, 'live': live, 'closed': drained, 'recovered': after,
        'empty_datagram': True, 'binary_bytes': len(binary), 'max_payload_bytes': len(large),
        'front': front, 'separate_back': back, 'two_routed_ports': True}
    checked('empty/NUL/exact-limit and multi-target round trips; independent front/back; malformed/fragment/oversize/source/target/unsolicited drops')
    checked('control EOF and unexpected data close both UDP sockets; later packets do not forward; new association works')


def concurrent(exe):
    with udp() as backend, udp() as one, udp() as two:
        dest = port(backend)
        with proxy(exe, dest, 10000, flags=flags([dest], 10000)) as (tcp_port, p):
            base = wait_shape(p, 4, 3)
            with socket_to(tcp_port) as c1, socket_to(tcp_port) as c2:
                r1, r2 = associate(c1, one), associate(c2, two)
                assert r1 != r2
                two_live = wait_shape(p, 10, 3)
                one.sendto(wire(dest, b'cross-1'), r2)
                two.sendto(wire(dest, b'cross-2'), r1)
                silent(backend, one, two)
                one.sendto(wire(dest, b'one'), r1)
                two.sendto(wire(dest, b'two'), r2)
                fetched = {}
                for _ in range(2):
                    message, source = backend.recvfrom(100)
                    fetched[message] = source
                assert set(fetched) == {b'one', b'two'} and fetched[b'one'] != fetched[b'two']
                for message, source in fetched.items():
                    backend.sendto(b'back:' + message, source)
                assert one.recvfrom(100) == (wire(dest, b'back:one'), r1)
                assert two.recvfrom(100) == (wire(dest, b'back:two'), r2)
                c1.shutdown(socket.SHUT_WR)
                closed(c1)
                one_live = wait_shape(p, 7, 3)
                roundtrip(two, r2, backend, b'still-live', b'yes', fetched[b'two'])
                c2.shutdown(socket.SHUT_WR)
                closed(c2)
            after = wait_shape(p, 4, 3)
            silent(backend)
    metrics['concurrent'] = {'base': base, 'two': two_live, 'one': one_live, 'after': after}
    checked('two simultaneous isolated UDP associations use six extra descriptors, no relay threads; cross-source drops; closing one preserves the other')


def mixed_and_repeated(exe):
    # One enabled listener supports an ordinary TCP CONNECT and one UDP
    # association simultaneously; both use the same explicit target table.
    with listener() as tcp_backend, udp() as datagram_backend, udp() as client, tempfile.TemporaryDirectory(prefix='udp-mixed-') as tmp:
        path = Path(tmp) / 'mixed.json'
        path.write_bytes(encoded({**setup('socks5', [tcp_backend.getsockname()[1], port(datagram_backend)], ms=8000),
                                  'udpAssociate': True, 'maxDispatchMs': 2000}))
        with proxy(exe, tcp_backend.getsockname()[1], 8000, flags=['--config', str(path)]) as (tcp_port, p):
            base = wait_shape(p, 4, 3)
            with contextlib.ExitStack() as stack:
                tcp_client, tcp_peer = open_tunnel(stack, tcp_port, tcp_backend, 'socks5')
                control = stack.enter_context(socket_to(tcp_port))
                relay = associate(control, client)
                both = wait_shape(p, 9, 4)
                roundtrip(client, relay, datagram_backend, b'udp\x00', b'back\x00')
                control.shutdown(socket.SHUT_WR)
                closed(control)
                wait_shape(p, 6, 4)
                tcp_client.sendall(b'tcp-still-live')
                assert exact(tcp_peer, 14) == b'tcp-still-live'
                tcp_peer.sendall(b'tcp-response')
                assert exact(tcp_client, 12) == b'tcp-response'
                halfclose(tcp_client, tcp_peer)
            wait_shape(p, 4, 3)
            for i in range(32):
                with socket_to(tcp_port) as control:
                    relay = associate(control, client)
                    roundtrip(client, relay, datagram_backend, bytes([i, 0, 255]), b'ok')
                    control.shutdown(socket.SHUT_WR)
                    closed(control)
                wait_shape(p, 4, 3)
            after = wait_shape(p, 4, 3)
            silent(datagram_backend)
    metrics['mixed_and_repeated'] = {'base': base, 'tcp_plus_udp': both, 'repeated_udp': 32, 'after': after}
    checked('enabled SOCKS listener handles TCP and UDP concurrently; 32 subsequent associations release to baseline each time')


def absolute_deadline(exe):
    ms = 900
    with udp() as backend, udp() as client:
        dest = port(backend)
        with proxy(exe, dest, ms, flags=flags([dest], ms)) as (tcp_port, p):
            with socket_to(tcp_port) as control:
                start = time.monotonic()
                relay = associate(control, client)
                for i in range(4):
                    roundtrip(client, relay, backend, bytes([i, 0]), b'x\x00')
                    time.sleep(.11)
                closed(control)
                elapsed = (time.monotonic() - start) * 1000
                assert 400 < elapsed < 2500, elapsed
            after = wait_shape(p, 4, 3)
            client.sendto(wire(dest, b'too-late'), relay)
            silent(backend)
            with socket_to(tcp_port) as control:
                new = associate(control, client)
                roundtrip(client, new, backend, b'new', b'yes')
                control.shutdown(socket.SHUT_WR)
                closed(control)
            wait_shape(p, 4, 3)
    metrics['deadline'] = {'session_ms': ms, 'actual_control_close_ms': elapsed, 'after': after}
    checked('absolute control-session deadline despite UDP traffic; no forwarding after observed close; reuse')


def partial_failure(exe):
    # 4 baseline descriptors + first association 3 + second TCP+front 2:
    # at soft limit 9, second upstream socket cannot be created. No extra
    # inbound TCP connection is issued during the partial construction.
    with udp() as backend, udp() as one, udp() as two:
        dest = port(backend)
        with proxy(exe, dest, 6000, flags=flags([dest], 6000), fd_limit=9) as (tcp_port, p):
            base = wait_shape(p, 4, 3)
            with socket_to(tcp_port) as c1:
                r1 = associate(c1, one)
                first = wait_shape(p, 7, 3)
                with socket_to(tcp_port) as c2:
                    associate(c2, two, 1)
                kept = wait_shape(p, 7, 3)
                roundtrip(one, r1, backend, b'first-still-live', b'ok')
                c1.shutdown(socket.SHUT_WR)
                closed(c1)
            drained = wait_shape(p, 4, 3)
            with socket_to(tcp_port) as c2:
                r2 = associate(c2, two)
                roundtrip(two, r2, backend, b'same-process-retry', b'ok')
                c2.shutdown(socket.SHUT_WR)
                closed(c2)
            after = wait_shape(p, 4, 3)
            assert p.poll() is None
    metrics['partial_fd_failure'] = {'fd_limit': 9, 'baseline': base, 'first': first,
        'first_after_failed_second': kept, 'drained': drained, 'same_process_recovery': after}
    checked('real low-FD partial UDP construction returns REP1, keeps first association and reclaims partial resources; same-process retry succeeds')


def main(exe):
    if not sys.platform.startswith('linux'):
        raise RuntimeError('Linux process-resource assertions require /proc')
    rejected_setup(exe)
    datagrams(exe)
    concurrent(exe)
    mixed_and_repeated(exe)
    absolute_deadline(exe)
    partial_failure(exe)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('executable')
    args = parser.parse_args()
    try:
        main(str(Path(args.executable).resolve(strict=True)))
    except BaseException as e:
        print(json.dumps({'status':'failed','cases':cases,'metrics':metrics,'error':str(e)}, indent=2))
        raise
    print(json.dumps({'status':'passed','checks':len(cases),'cases':cases,'metrics':metrics}, indent=2))
