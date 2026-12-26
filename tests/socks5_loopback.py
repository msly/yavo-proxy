#!/usr/bin/env python3
"""SOCKS5 CONNECT black-box checks for local-only yavo-proxy; no external hosts."""
import argparse
import concurrent.futures
import hashlib
import json
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import time
import threading
from loopback import (HOST, TIMEOUT, accept, eof, exact, get_fdcount, listener,
                      no_dial, proxy, read_head, socket_to, wait_fd)

cases = []
metrics = {}


def checked(name):
    cases.append(name)


def ipv4(port, ip=HOST, cmd=1):
    return bytes([5, cmd, 0, 1]) + socket.inet_aton(ip) + struct.pack('!H', port)


def greet(sock, methods=b'\x00', expected=b'\x05\x00'):
    sock.sendall(bytes([5, len(methods)]) + methods)
    assert exact(sock, 2) == expected


def reply(sock, code):
    raw = exact(sock, 10)
    if code != 0:
        assert raw == bytes([5, code, 0, 1, 0, 0, 0, 0, 0, 0])
        return None
    assert raw[:4] == bytes([5, 0, 0, 1])
    ip, port = socket.inet_ntoa(raw[4:8]), struct.unpack('!H', raw[8:])[0]
    assert ip == HOST and 1 <= port <= 65535, (ip, port)
    return ip, port


def closed(sock):
    try:
        assert eof(sock) == b''
    except ConnectionResetError:
        # The server can close a refused connection with unread input.
        pass


def reject(port, request, code):
    with socket_to(port) as s:
        greet(s)
        s.sendall(request)
        reply(s, code)
        closed(s)


def tunnel(sock, dest):
    greet(sock)
    sock.sendall(ipv4(dest))
    return reply(sock, 0)


def digest_stream(sock, limit):
    total = 0
    h = hashlib.sha256()
    while True:
        data = sock.recv(4093)
        if not data:
            return total, h.hexdigest()
        total += len(data)
        assert total <= limit
        h.update(data)


def main(exe):
    for flags in [['--protocol'], ['--protocol', 'auto'], ['--protocol', 'socks5', '--protocol', 'http']]:
        bad = subprocess.run([exe, '--upstream-port', '1', *flags], capture_output=True, timeout=TIMEOUT)
        assert bad.returncode == 2 and not bad.stdout and b'usage:' in bad.stderr
    checked('three invalid protocol flags rejected before listen')
    with listener() as backend:
        upstream = backend.getsockname()[1]
        req = ipv4(upstream)
        with proxy(exe, upstream, 12000, 'socks5') as (port, p), concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            base = get_fdcount(p.pid)
            for methods in (b'', b'\x01\x02', b'\xff' * 255):
                with socket_to(port) as c:
                    greet(c, methods, b'\x05\xff')
                    closed(c)
            checked('zero, unsupported and maximum-length unsupported method lists')
            with socket_to(port) as c:
                c.sendall(b'\x04\x01')
                closed(c)
            with socket_to(port) as c:
                c.sendall(b'\x05\x02\x00')
                c.shutdown(socket.SHUT_WR)
                closed(c)
            checked('wrong greeting version and truncated method list')

            name = b'example.invalid'
            domain = bytes([5, 1, 0, 3, len(name)]) + name + req[-2:]
            v6 = b'\x05\x01\x00\x04' + socket.inet_pton(socket.AF_INET6, '::1') + req[-2:]
            for label, raw, code in (
                ('BIND', ipv4(upstream, cmd=2), 7),
                ('UDP ASSOCIATE', ipv4(upstream, cmd=3), 7),
                ('unknown command', ipv4(upstream, cmd=255), 7),
                ('other port', ipv4(upstream % 65535 + 1), 2),
                ('zero port', ipv4(0), 2),
                ('different loopback address', ipv4(upstream, '127.0.0.2'), 2),
                ('other address', ipv4(upstream, '192.0.2.1'), 2),
                ('domain unsupported (not looked up)', domain, 8),
                ('maximum domain length', b'\x05\x01\x00\x03\xff' + b'a' * 255 + req[-2:], 8),
                ('empty domain', b'\x05\x01\x00\x03\x00' + req[-2:], 1),
                ('IPv6 unsupported', v6, 8),
                ('unknown ATYP', b'\x05\x01\x00\x02', 8),
                ('bad request version', b'\x04\x01\x00\x01', 1),
                ('nonzero RSV', b'\x05\x01\x01\x01', 1),
            ):
                reject(port, raw, code)
                checked('reject: ' + label)
            with socket_to(port) as c:
                greet(c)
                c.sendall(req[:-1])
                c.shutdown(socket.SHUT_WR)
                reply(c, 1)
                closed(c)
            with socket_to(port) as c:
                greet(c)
                c.sendall(b'\x05\x01\x00\x03\x09ABC')
                c.shutdown(socket.SHUT_WR)
                reply(c, 1)
                closed(c)
            no_dial(backend)
            checked('truncated IPv4 and domain requests; no rejected input dialed backend')

            # Split both protocol stages down to individual bytes, including
            # the largest valid method list (NO AUTHENTICATION last).
            def server_first(s):
                s.sendall(b'first\x00\xff')
                s.shutdown(socket.SHUT_WR)
                return eof(s)
            future = pool.submit(accept, backend, server_first)
            with socket_to(port) as c:
                for b in b'\x05\xff' + b'\x02' * 254 + b'\x00':
                    c.sendall(bytes([b]))
                assert exact(c, 2) == b'\x05\x00'
                for b in req:
                    c.sendall(bytes([b]))
                    time.sleep(.012)
                reply(c, 0)
                assert eof(c) == b'first\x00\xff'
                c.sendall(b'after-fin\xff\x00')
                c.shutdown(socket.SHUT_WR)
            assert future.result(timeout=TIMEOUT) == b'after-fin\xff\x00'
            checked('255-method greeting, fragmented CONNECT, unsolicited greeting and upstream half-close first')

            data = bytes(range(256)) * 697 + b'\x00\xff'
            back = bytes(reversed(range(256))) * 573 + b'back\x00'
            def client_first(s):
                assert eof(s) == data
                for i in range(0, len(back), 3131): s.sendall(back[i:i + 3131])
                s.shutdown(socket.SHUT_WR)
            future = pool.submit(accept, backend, client_first)
            with socket_to(port) as c:
                # Greeting, request and first tunnel bytes intentionally
                # coalesced in TCP. No handshake read may swallow the suffix.
                c.sendall(b'\x05\x01\x00' + req + data[:257])
                assert exact(c, 2) == b'\x05\x00'
                reply(c, 0)
                c.sendall(data[257:])
                c.shutdown(socket.SHUT_WR)
                assert eof(c) == back
            future.result(timeout=TIMEOUT)
            checked('coalesced greeting/request/binary tail, client half-close first, exact response')
            metrics['binary'] = {k:{'bytes':len(v), 'sha256':hashlib.sha256(v).hexdigest()}
                                 for k,v in [('outbound', data), ('inbound', back)]}

            # Independent send/receive tasks, with readers delayed so large
            # writers face backpressure. No claim about exact kernel syscall
            # partitioning: the end-to-end payload is the assertion.
            large_out = bytes(range(256)) * 16384 + b'out\xff\x00'
            large_in = bytes(reversed(range(256))) * 16384 + b'in\x00\xff'
            def send_all(s, payload):
                s.sendall(payload)
                s.shutdown(socket.SHUT_WR)
            def large_backend(s):
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as tx:
                    sent = tx.submit(send_all, s, large_in)
                    time.sleep(.18)
                    got = digest_stream(s, len(large_out))
                    sent.result(timeout=TIMEOUT)
                return got
            future = pool.submit(accept, backend, large_backend)
            with socket_to(port) as c:
                tunnel(c, upstream)
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as tx:
                    sent = tx.submit(send_all, c, large_out)
                    time.sleep(.18)
                    received = digest_stream(c, len(large_in))
                    sent.result(timeout=TIMEOUT)
            uploaded = future.result(timeout=TIMEOUT)
            assert uploaded == (len(large_out), hashlib.sha256(large_out).hexdigest())
            assert received == (len(large_in), hashlib.sha256(large_in).hexdigest())
            metrics['backpressure'] = {'outbound': {'bytes': uploaded[0], 'sha256':uploaded[1]},
                                       'inbound': {'bytes': received[0], 'sha256':received[1]},
                                       'reader_delay_seconds':0.18}
            checked('both directions 4+ MiB with paused readers and exact streamed hashes')

            def duplex(s):
                first = exact(s, 4)
                s.sendall(first[::-1])
                assert eof(s) == first * 301
                s.sendall(b'end' + first)
            fs = [pool.submit(accept, backend, duplex) for _ in range(2)]
            with socket_to(port) as a, socket_to(port) as b:
                for c in (a,b): tunnel(c, upstream)
                for c, text in ((a,b'ABCD'),(b,b'0123')): c.sendall(text)
                for c, text in ((a,b'ABCD'),(b,b'0123')):
                    assert exact(c, 4) == text[::-1]
                    c.sendall(text * 301)
                    c.shutdown(socket.SHUT_WR)
                    assert eof(c) == b'end' + text
            for f in fs: f.result(timeout=TIMEOUT)
            checked('two simultaneous independent tunnels')

            if sys.platform.startswith('linux'):
                def reset(s): s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii',1,0))
                future = pool.submit(accept, backend, reset)
                with socket_to(port) as c:
                    tunnel(c, upstream)
                    # The other relay direction can wait until its own
                    # deadline; release our write direction as in HTTP.
                    c.shutdown(socket.SHUT_WR)
                    closed(c)
                future.result(timeout=TIMEOUT)
                checked('upstream RST does not create a second SOCKS reply')

            curl = shutil.which('curl')
            if curl:
                def http(s):
                    assert read_head(s).startswith(b'GET /socks HTTP/1.1\r\n')
                    s.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello')
                future = pool.submit(accept, backend, http)
                got = subprocess.run([curl,'-qfsS','--noproxy','','--max-time','5',
                    '--socks5', f'{HOST}:{port}', f'http://{HOST}:{upstream}/socks'],
                    capture_output=True, timeout=TIMEOUT)
                assert (got.returncode, got.stdout) == (0,b'hello'), (got.returncode,got.stderr)
                future.result(timeout=TIMEOUT)
                checked('curl --socks5 against a self-owned loopback backend')
            metrics['curl_available'] = bool(curl)

            for _ in range(96): reject(port, ipv4(upstream % 65535 + 1), 2)
            no_dial(backend)
            metrics['fd'] = {'limit':24 if sys.platform.startswith('linux') else None,
                             'baseline':base, 'after':wait_fd(p.pid,base)}
            future = pool.submit(accept,backend,lambda s: s.sendall(b'reuse-ok'))
            with socket_to(port) as c:
                tunnel(c, upstream)
                c.shutdown(socket.SHUT_WR)
                assert eof(c) == b'reuse-ok'
            future.result(timeout=TIMEOUT)
            assert p.poll() is None
            checked('96 denied sessions under low FD; subsequent real tunnel succeeds')

        with proxy(exe, upstream, 250, 'socks5') as (port,p), concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            with socket_to(port) as c:
                c.sendall(b'\x05\xff')
                start = time.monotonic()
                sent_count = [0]
                stop = threading.Event()
                def trickle():
                    while not stop.is_set() and time.monotonic() - start < 2:
                        try: c.sendall(b'\x01')
                        except OSError: break
                        sent_count[0] += 1
                        time.sleep(.045)
                future = pool.submit(trickle)
                closed(c)
                elapsed = time.monotonic()-start
                stop.set()
                future.result(timeout=TIMEOUT)
                assert sent_count[0] >= 2 and elapsed < 1.5, (sent_count, elapsed)
            no_dial(backend)
            checked('absolute method-negotiation deadline despite trickle of incomplete greeting')
            with socket_to(port) as c:
                greet(c)
                c.sendall(req[:-1])
                start = time.monotonic()
                reply(c, 1)
                closed(c)
                assert time.monotonic() - start < 1.5
            no_dial(backend)
            checked('partial request expires after negotiating, no upstream dial')
            with socket_to(port) as c:
                tunnel(c, upstream)
                s,_ = backend.accept()
                with s:
                    s.settimeout(TIMEOUT)
                    start = time.monotonic()
                    assert eof(c) == b'' and eof(s) == b''
                    assert time.monotonic() - start < 1.5
            future = pool.submit(accept,backend,lambda s: s.sendall(b'ok'))
            with socket_to(port) as c:
                tunnel(c, upstream)
                c.shutdown(socket.SHUT_WR)
                assert eof(c) == b'ok'
            future.result(timeout=TIMEOUT)
            checked('stalled tunnel expires; following connection succeeds')
        with socket.socket() as not_listening:
            not_listening.bind((HOST,0))
            unavailable = not_listening.getsockname()[1]
            with proxy(exe,unavailable,2000,'socks5') as (port,p):
                reject(port,ipv4(unavailable),1)
                checked('unavailable upstream receives general failure, not false success')
        # Explicit HTTP mode must still handle the original complete request.
        with proxy(exe, upstream, 2000, 'http') as (port,p), concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(accept,backend,lambda s: s.sendall(b'http-ok'))
            with socket_to(port) as c:
                authority=f'{HOST}:{upstream}'
                c.sendall(f'CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n'.encode())
                assert read_head(c).startswith(b'HTTP/1.1 200 ')
                c.shutdown(socket.SHUT_WR)
                assert eof(c)==b'http-ok'
            future.result(timeout=TIMEOUT)
            checked('explicit http mode preserves existing CONNECT behavior')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('executable')
    args = parser.parse_args()
    try:
        main(str(Path(args.executable).resolve(strict=True)))
    except BaseException as e:
        print(json.dumps({'status':'failed','passed':cases,'error':str(e)}, indent=2))
        raise
    print(json.dumps({'status':'passed','checks':len(cases),'cases':cases,**metrics}, indent=2))
