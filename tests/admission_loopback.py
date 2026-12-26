#!/usr/bin/env python3
"""Opt-in dispatch-age/overload and actual SOCKS5 BND proof, self-owned IPv4 loopback."""
import argparse
import contextlib
import json
from pathlib import Path
import socket
import struct
import sys
import tempfile
import time

from config_loopback import encoded, rejected_args, setup
from loopback import HOST, eof, error_request, exact, listener, no_dial, proxy, request, socket_to, status
from pressure_loopback import exchange_once, expect_wait, halfclose, open_tunnel, refuse, wait_shape
from socks5_loopback import closed, ipv4, reject, reply

cases = []
metrics = {}


def checked(label):
    cases.append(label)


def flags(mode, dest, session_ms, dispatch_ms):
    return ['--upstream-port', str(dest), '--listen-port', '0', '--protocol', mode,
            '--timeout-ms', str(session_ms), '--max-dispatch-ms', str(dispatch_ms)]


def start_request(c, mode, target):
    if mode == 'http':
        c.sendall(request(f'{HOST}:{target}'))
    else:
        c.sendall(b'\x05\x01\x00' + ipv4(target))


def finish_request(c, mode):
    if mode == 'http':
        assert status(c) == 200
        return None
    assert exact(c, 2) == b'\x05\x00'
    return reply(c, 0)


def transfer(c, peer, marker):
    outbound = b'out:' + marker + b'\x00\xff'
    inbound = b'in:' + marker + b'\xff\x00'
    c.sendall(outbound)
    peer.sendall(inbound)
    assert exact(peer, len(outbound)) == outbound
    assert exact(c, len(inbound)) == inbound
    halfclose(c, peer)


def bound_endpoint(exe):
    observed = []
    with listener() as backend, proxy(exe, backend.getsockname()[1], 6000, 'socks5') as (port, p):
        base = wait_shape(p, 4, 3)
        with contextlib.ExitStack() as stack:
            peers = []
            for i in range(2):
                client = stack.enter_context(socket_to(port))
                start_request(client, 'socks5', backend.getsockname()[1])
                bound = finish_request(client, 'socks5')
                raw, accepted = backend.accept()
                peer = stack.enter_context(raw)
                assert bound == accepted == peer.getpeername(), (bound, accepted, peer.getpeername())
                assert bound[1] != backend.getsockname()[1], (bound, backend.getsockname())
                observed.append(bound)
                peers.append((client, peer))
            assert observed[0] != observed[1], observed
            for idx, (client, peer) in enumerate(peers):
                transfer(client, peer, bytes([idx, 0, 255]))
        assert wait_shape(p, 4, 3)['fd'] == base['fd']
        no_dial(backend)
    metrics['actual_bnd'] = {'reported_and_accepted': observed, 'independent_simultaneous': True}
    checked('two simultaneous SOCKS BND replies match the backend-observed actual source endpoints; exact bidirectional bytes')


def invalid_options(exe):
    with listener() as target, tempfile.TemporaryDirectory(prefix='admission-config-') as tmp:
        dest = target.getsockname()[1]
        for extra in (['--max-dispatch-ms'], ['--max-dispatch-ms', '0'],
                      ['--max-dispatch-ms', '60001'], ['--max-dispatch-ms', 'x'],
                      ['--max-dispatch-ms', '1', '--max-dispatch-ms', '2']):
            rejected_args(exe, ['--upstream-port', str(dest), *extra])
        path = Path(tmp) / 'policy.json'
        doc = setup('http', [dest])
        for value in (0, -1, 60001, '1', 1.5, True):
            path.write_bytes(encoded({**doc, 'maxDispatchMs': value}))
            rejected_args(exe, ['--config', str(path)], cause='integer-range')
        raw = encoded(doc)
        path.write_bytes(raw[:-1] + b',"maxDispatchMs":1,"max\\u0044ispatchMs":2}')
        rejected_args(exe, ['--config', str(path)], cause='duplicate-key')
        path.write_bytes(raw)
        rejected_args(exe, ['--config', str(path), '--max-dispatch-ms', '10'])
        no_dial(target)
    checked('5 CLI and 6 config invalid values, decoded duplicate, and mixed invocation fail before listening')


def fresh_queued(exe, mode):
    dispatch_age = 4000
    with listener() as backend:
        to = backend.getsockname()[1]
        with proxy(exe, to, 8000, flags=flags(mode, to, 8000, dispatch_age)) as (port, p):
            wait_shape(p, 4, 3)
            with contextlib.ExitStack() as stack:
                active = [open_tunnel(stack, port, backend, mode) for _ in range(2)]
                wait_shape(p, 8, 5)
                queued = stack.enter_context(socket_to(port))
                start = time.monotonic()
                start_request(queued, mode, to)
                wait_shape(p, 9, 5)
                expect_wait(queued)
                c, peer = active[0]
                halfclose(c, peer)
                c.close(); peer.close()
                bound = finish_request(queued, mode)
                peer, accepted = backend.accept()
                peer = stack.enter_context(peer)
                if mode == 'socks5':
                    assert bound == accepted
                elapsed = (time.monotonic() - start) * 1000
                assert elapsed < dispatch_age, elapsed
                transfer(queued, peer, b'queued-in-time')
                c, s = active[1]
                halfclose(c, s)
            after = wait_shape(p, 4, 3)
            no_dial(backend)
    metrics[mode + ':young'] = {'dispatch_age_ms': dispatch_age,
                               'observed_wait_and_handshake_ms': elapsed, 'after': after}
    checked(mode + ': queued but still young connection is admitted and transfers both ways')


def saturated(exe, mode, use_config):
    age = 900
    session = 8000
    with listener() as backend, tempfile.TemporaryDirectory(prefix='admission-saturated-') as tmp:
        to = backend.getsockname()[1]
        options = flags(mode, to, session, age)
        if use_config:
            path = Path(tmp) / 'policy with spaces.json'
            path.write_bytes(encoded({**setup(mode, [to], ms=session), 'maxDispatchMs': age}))
            options = ['--config', str(path)]
        with proxy(exe, to, session, flags=options) as (port, p):
            base = wait_shape(p, 4, 3)
            with contextlib.ExitStack() as stack:
                active = [open_tunnel(stack, port, backend, mode) for _ in range(2)]
                wait_shape(p, 8, 5)
                queued = [stack.enter_context(socket_to(port)) for _ in range(4)]
                for q in queued:
                    start_request(q, mode, to)
                full = wait_shape(p, 12, 5)
                expect_wait(queued[0], .08)
                overflow_times = []
                for i in range(4):
                    with socket_to(port) as extra:
                        start = time.monotonic()
                        extra.settimeout(2)
                        if i % 2:
                            try:
                                start_request(extra, mode, to)
                            except (ConnectionResetError, BrokenPipeError):
                                pass
                        closed(extra)  # no protocol success, error page, or payload
                        overflow_times.append((time.monotonic() - start) * 1000)
                    wait_shape(p, 12, 5)
                assert p.poll() is None
                no_dial(backend)
                # Queue age only checked at dispatch. Stale sockets must NOT
                # be actively timed out/closed while both worker slots are held.
                time.sleep(age / 1000 + .12)
                plateau = wait_shape(p, 12, 5)
                expect_wait(queued[0], .08)
                for c, s in active:
                    halfclose(c, s)
                    c.close(); s.close()
                for q in queued:
                    closed(q)  # stale queued bytes never reached a handler
                    q.close()
            no_dial(backend)
            drained = wait_shape(p, 4, 3)
            exchange_once(port, backend, mode, b'after-stale')
            recovered = wait_shape(p, 4, 3)
    metrics[mode + ':overload'] = {'config': use_config, 'dispatch_age_ms': age,
        'session_ms': session, 'baseline': base, 'full': full, 'expired_still_queued': plateau,
        'overflow_observed_close_ms': overflow_times, 'drained': drained, 'recovered': recovered}
    checked(mode + ': two active/four queued, overflow closed, stale sockets retained until dispatch then dropped without dialing; recovery')


def failure_paths(exe, mode):
    with listener() as backend, listener() as denied, socket.socket() as dead, tempfile.TemporaryDirectory(prefix='admission-failures-') as tmp:
        dead.bind((HOST, 0))
        to, unavailable, forbidden = backend.getsockname()[1], dead.getsockname()[1], denied.getsockname()[1]
        path = Path(tmp) / 'policy.json'
        path.write_bytes(encoded({**setup(mode, [to, unavailable], ms=4000), 'maxDispatchMs': 1000}))
        with proxy(exe, to, 4000, flags=['--config', str(path)]) as (port, p):
            base = wait_shape(p, 4, 3)
            for i in range(8):
                refuse(port, mode, forbidden)
                if mode == 'http':
                    error_request(port, request(f'{HOST}:{unavailable}'), 502)
                else:
                    reject(port, ipv4(unavailable), 1)
                exchange_once(port, backend, mode, bytes([i, 0, 255]))
                wait_shape(p, 4, 3)
            with contextlib.ExitStack() as stack:
                c, peer = open_tunnel(stack, port, backend, mode)
                peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
                peer.close()
                c.shutdown(socket.SHUT_WR)
                closed(c)
            wait_shape(p, 4, 3)
            exchange_once(port, backend, mode, b'after-rst')
            drained = wait_shape(p, 4, 3)
            no_dial(denied)
            no_dial(backend)
    metrics[mode + ':failure'] = {'denied': 8, 'dial_failures': 8, 'successes': 9,
                                 'upstream_reset': 1, 'baseline': base, 'after': drained}
    checked(mode + ': opt-in policy retains bounded failure cleanup, denial/no fallback, reset and same-server recovery')


def low_fd(exe):
    with listener() as backend:
        to = backend.getsockname()[1]
        with proxy(exe, to, 6000, flags=flags('http', to, 6000, 400), fd_limit=10) as (port, p):
            base = wait_shape(p, 4, 3)
            with contextlib.ExitStack() as stack:
                active = [open_tunnel(stack, port, backend, 'http') for _ in range(2)]
                wait_shape(p, 8, 5)
                waiting = [stack.enter_context(socket_to(port)) for _ in range(2)]
                at_limit = wait_shape(p, 10, 5)
                try:
                    waiting.append(stack.enter_context(socket_to(port)))
                except OSError:
                    pass
                time.sleep(.15)
                for q in waiting:
                    q.close()
                for c, peer in active:
                    halfclose(c, peer)
                    c.close(); peer.close()
            rc = p.wait(timeout=8)
            stderr = p.stderr.read()
            assert rc == 1 and stderr == b'serve failed\n', (rc, stderr)
        no_dial(backend)
        with proxy(exe, to, 4000, flags=flags('http', to, 4000, 1000)) as (port, p):
            exchange_once(port, backend, 'http', b'new-process-after-fatal')
            after = wait_shape(p, 4, 3)
    metrics['low_fd'] = {'limit': 10, 'baseline': base, 'at_limit': at_limit,
                        'exit': rc, 'diagnostic': stderr.decode().strip(), 'new_process_after': after}
    checked('10-FD actual fatal accept boundary remains visible under opt-in policy; new 24-FD process succeeds')


def main(exe):
    if not sys.platform.startswith('linux'):
        raise RuntimeError('Linux process-resource assertions require /proc')
    invalid_options(exe)
    bound_endpoint(exe)
    for mode in ('http', 'socks5'):
        fresh_queued(exe, mode)
        saturated(exe, mode, use_config=(mode == 'socks5'))
        failure_paths(exe, mode)
    low_fd(exe)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('executable')
    args = parser.parse_args()
    try:
        main(str(Path(args.executable).resolve(strict=True)))
    except BaseException as e:
        print(json.dumps({'status': 'failed', 'cases': cases, 'metrics': metrics, 'error': str(e)}, indent=2))
        raise
    print(json.dumps({'status': 'passed', 'checks': len(cases), 'cases': cases, 'metrics': metrics}, indent=2))
