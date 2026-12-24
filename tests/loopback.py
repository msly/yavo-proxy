#!/usr/bin/env python3
"""Black-box tests for an already built yavo-proxy. Self-owned IPv4 loopback only."""
import argparse
import concurrent.futures
import contextlib
import hashlib
import json
import os
from pathlib import Path
import selectors
import shutil
import socket
import struct
import subprocess
import sys
import time

HOST = "127.0.0.1"
TIMEOUT = 8
results = []
extra = {}

def proved(name):
    results.append(name)

def socket_to(port):
    return socket.create_connection((HOST, port), timeout=TIMEOUT)

def read_head(sock):
    # Do not lose tunnel data that arrives with the HTTP response.
    out = bytearray()
    while not out.endswith(b"\r\n\r\n"):
        b = sock.recv(1)
        assert b, ("early EOF in response", bytes(out))
        out += b
        assert len(out) <= 1024
    return bytes(out)

def status(sock):
    return int(read_head(sock).split(b" ", 2)[1])

def eof(sock):
    out = bytearray()
    while True:
        block = sock.recv(3179)
        if not block:
            return bytes(out)
        out.extend(block)
        assert len(out) < 2**21

def exact(sock, count):
    out = bytearray()
    while len(out) < count:
        part = sock.recv(count - len(out))
        assert part, (len(out), count)
        out.extend(part)
    return bytes(out)

def request(target, host=None, extra_fields=b""):
    target = target.encode("ascii")
    if host is None:
        host = target
    return b"CONNECT " + target + b" HTTP/1.1\r\nHost: " + host + b"\r\n" + extra_fields + b"\r\n"

def error_request(port, head, code):
    with socket_to(port) as s:
        s.sendall(head)
        response = read_head(s)
        assert response.startswith(f"HTTP/1.1 {code} ".encode()), (code, response)
        assert b"Content-Length: 0\r\n" in response
        if code == 405:
            assert b"Allow: CONNECT\r\n" in response

@contextlib.contextmanager
def listener():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, 0))
        s.listen(12)
        s.settimeout(TIMEOUT)
        yield s

def accept(s, fn):
    c, _ = s.accept()
    with c:
        c.settimeout(TIMEOUT)
        return fn(c)

def no_dial(s):
    with selectors.DefaultSelector() as sel:
        sel.register(s, selectors.EVENT_READ)
        assert not sel.select(0.1), "a refused request reached the configured backend"

@contextlib.contextmanager
def proxy(exe, upstream, ms, protocol=None, flags=None, fd_limit=24):
    if flags is None:
        cmd = [exe, "--upstream-port", str(upstream), "--listen-port", "0", "--timeout-ms", str(ms)]
        if protocol is not None: cmd += ["--protocol", protocol]
    else:
        assert protocol is None
        cmd = [exe, *flags]
    kw = {}
    if sys.platform.startswith("linux"):
        import resource
        def small_fd_limit():
            _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, fd_limit) if hard != resource.RLIM_INFINITY else fd_limit, hard))
        kw["preexec_fn"] = small_fd_limit
    with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, **kw) as p:
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(p.stdout, selectors.EVENT_READ)
                assert sel.select(TIMEOUT), "no listener announced"
            line = p.stdout.readline().decode().strip()
            if not line.startswith("listen=127.0.0.1:"):
                if not line and p.poll() is not None:
                    raise AssertionError((p.returncode, p.stderr.read()))
                raise AssertionError(line)
            port = int(line.split(":")[1])
            assert port != upstream and 0 < port <= 65535
            yield port, p
        finally:
            p.terminate()
            try:
                p.communicate(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                p.kill()
                p.communicate()
                raise

def get_fdcount(pid):
    if not sys.platform.startswith("linux"):
        return None
    try:
        return len(os.listdir(f"/proc/{pid}/fd"))
    except (PermissionError, FileNotFoundError):
        return None

def wait_fd(pid, baseline):
    if baseline is None:
        return None
    end = time.monotonic() + 3
    while True:
        n = get_fdcount(pid)
        if n == baseline:
            return n
        assert time.monotonic() < end, (n, baseline)
        time.sleep(.01)

def main(exe):
    run = subprocess.run([exe, "--help"], capture_output=True, timeout=TIMEOUT)
    assert run.returncode == 0 and b"--upstream-port" in run.stdout and not run.stderr
    for args in ([], ["--upstream-port","0"], ["--upstream-port","65536"], ["--upstream-port","9","--upstream-port","9"], ["--listen-host","0.0.0.0"]):
        bad = subprocess.run([exe, *args], capture_output=True, timeout=TIMEOUT)
        assert bad.returncode == 2 and b"usage:" in bad.stderr and not bad.stdout
    proved("CLI: help and five invalid invocations with no listener")
    with listener() as backend:
        upstream = backend.getsockname()[1]
        authority = f"{HOST}:{upstream}"
        head = request(authority)
        with proxy(exe, upstream, 6000) as (port, p), concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            fd_base = get_fdcount(p.pid)
            for label, raw, expect in [
                ("domain",request("example.invalid:80"),403),
                ("other numeric destination",request("192.0.2.1:80"),403),
                ("different loopback port",request(f"{HOST}:{upstream % 65535 + 1}"),403),
                ("mismatched Host",request(authority, b"localhost:1"),403),
                ("duplicate Host",request(authority,extra_fields=b"Host: x\r\n"),400),
                ("request-body framing",request(authority,extra_fields=b"Content-Length: 0\r\n"),400),
                ("bad field byte",request(authority,extra_fields=b"X: \xff\r\n"),400),
                ("method",b"GET / HTTP/1.1\r\nHost: unused\r\n\r\n",405),
                ("over 4096 bytes",b"A"*4097,431),
            ]:
                error_request(port,raw,expect)
                proved("reject: " + label)
            with socket_to(port) as client:
                client.sendall(b"CONNECT 127")
                client.shutdown(socket.SHUT_WR)
                assert status(client) == 400
            no_dial(backend)
            proved("short EOF rejected; no rejected request dialed backend")

            # A client waits for an unsolicited upstream greeting and for the
            # upstream FIN before writing. Sequential request/reply relays hang.
            def server_first(s):
                s.sendall(b"ready\x00\xff")
                s.shutdown(socket.SHUT_WR)
                return eof(s)
            future = pool.submit(accept,backend,server_first)
            with socket_to(port) as client:
                # Stop before every part of the request delimiter at least once.
                for piece in (head[:-4], b"\r", b"\n", b"\r", b"\n"):
                    client.sendall(piece)
                    time.sleep(.012)
                assert status(client) == 200
                assert eof(client) == b"ready\x00\xff"
                client.sendall(b"after-upstream-fin\x00")
                client.shutdown(socket.SHUT_WR)
            assert future.result(timeout=TIMEOUT) == b"after-upstream-fin\x00"
            proved("fragmented header; unsolicited server greeting; upstream half-close first")

            data = bytes(range(256)) * 697 + b"\x00\xff"
            reply = bytes(reversed(range(256))) * 573 + b"back\x00"
            def after_fin(s):
                arrived = eof(s)
                assert arrived == data
                for pos in range(0,len(reply),3217): s.sendall(reply[pos:pos+3217])
                s.shutdown(socket.SHUT_WR)
                return hashlib.sha256(arrived).hexdigest()
            future = pool.submit(accept,backend,after_fin)
            with socket_to(port) as client:
                client.sendall(head + data[:251])
                assert status(client) == 200
                for pos in range(251,len(data),1171): client.sendall(data[pos:pos+1171])
                client.shutdown(socket.SHUT_WR)
                assert eof(client) == reply
            assert future.result(timeout=TIMEOUT) == hashlib.sha256(data).hexdigest()
            extra["binary"] = {k:{"bytes":len(v), "sha256":hashlib.sha256(v).hexdigest()} for k,v in (("outbound",data),("inbound",reply))}
            proved("binary tail coalesced with header; large exact replies; client half-close first")

            pad = b"X-Pad: " + b"x" * (4096-len(head)-9) + b"\r\n"
            maxhead = request(authority,extra_fields=pad)
            assert len(maxhead) == 4096
            future = pool.submit(accept,backend,lambda s: s.sendall(b"ok"))
            with socket_to(port) as client:
                client.sendall(maxhead)
                assert status(client) == 200
                client.shutdown(socket.SHUT_WR)
                assert eof(client) == b"ok"
            future.result(timeout=TIMEOUT)
            proved("exact 4096-byte head accepted")

            def duplex_backend(s):
                first = exact(s,4)
                s.sendall(first[::-1])
                assert eof(s) == first * 300
                s.sendall(b"end" + first)
            fs = [pool.submit(accept,backend,duplex_backend) for _ in range(2)]
            with socket_to(port) as a, socket_to(port) as b:
                for s in (a,b):
                    s.sendall(head)
                    assert status(s) == 200
                for s,tag in ((a,b"ABCD"),(b,b"0123")):
                    s.sendall(tag)
                for s,tag in ((a,b"ABCD"),(b,b"0123")):
                    assert exact(s,4) == tag[::-1]
                    s.sendall(tag * 300)
                    s.shutdown(socket.SHUT_WR)
                    assert eof(s) == b"end" + tag
            for f in fs: f.result(timeout=TIMEOUT)
            proved("two live tunnels: exact independent bidirectional payloads")

            def reset(s):
                s.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0))
            if sys.platform.startswith("linux"):
                f = pool.submit(accept,backend,reset)
                with socket_to(port) as c:
                    c.sendall(head)
                    assert status(c) == 200
                    c.shutdown(socket.SHUT_WR)
                    try: assert eof(c) == b""
                    except ConnectionResetError: pass
                f.result(timeout=TIMEOUT)
                proved("upstream RST after CONNECT never injects a second HTTP status")

            # A real independent client, when installed, complements the wire tests.
            curl = shutil.which("curl")
            if curl:
                def http_backend(s):
                    h = read_head(s)
                    assert h.startswith(b"GET /probe HTTP/1.1\r\n")
                    s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
                f = pool.submit(accept,backend,http_backend)
                got = subprocess.run([curl,"-qfsS","--noproxy","","--max-time","5",
                    "--proxy",f"http://{HOST}:{port}","--proxytunnel",f"http://{authority}/probe"],
                    capture_output=True, timeout=TIMEOUT)
                assert (got.returncode,got.stdout)==(0,b"hello"),(got.returncode,got.stderr)
                f.result(timeout=TIMEOUT)
                proved("curl --proxytunnel through proxy to self-owned HTTP backend")
            extra["curl_available"] = bool(curl)
            for _ in range(96): error_request(port, request("no.invalid:80"),403)
            no_dial(backend)
            fd_after = wait_fd(p.pid,fd_base)
            extra["fd"] = {"limit":24 if sys.platform.startswith("linux") else None,"baseline":fd_base,"after":fd_after}
            proved("96 denied sessions under bounded resources; listener still alive")
            assert p.poll() is None

        with proxy(exe,upstream,250) as (port,p):
            # If each partial read refreshed the deadline, this continuous
            # trickle would postpone 408 until after the 2 s send window.
            with socket_to(port) as c, concurrent.futures.ThreadPoolExecutor(max_workers=1) as trickles:
                c.sendall(b"CONNECT ")
                start = time.monotonic()
                def trickle():
                    sent = 0
                    while time.monotonic() - start < 2:
                        try:
                            c.sendall(b"x")
                        except OSError:
                            break
                        sent += 1
                        time.sleep(.045)
                    return sent
                sending = trickles.submit(trickle)
                assert status(c) == 408
                elapsed = time.monotonic() - start
                c.close()
                assert sending.result(timeout=TIMEOUT) >= 2 and elapsed < 1.5
            no_dial(backend)
            proved("whole-handshake deadline despite trickle bytes; no upstream dial")
            with socket_to(port) as c:
                c.sendall(head)
                assert status(c) == 200
                peer,_ = backend.accept()
                with peer:
                    peer.settimeout(TIMEOUT)
                    start = time.monotonic()
                    assert eof(c) == b"" and eof(peer) == b""
                    assert time.monotonic()-start < 1.5
            with socket_to(port) as c:
                c.sendall(head)
                assert status(c) == 200
                peer,_ = backend.accept()
                with peer:
                    peer.sendall(b"ok")
                    peer.shutdown(socket.SHUT_WR)
                    assert eof(c) == b"ok"
                    c.shutdown(socket.SHUT_WR)
            proved("stalled tunnel expires; next session succeeds")
        # Reserve an unopened TCP port without listening; deterministic refusal.
        with socket.socket() as not_listening:
            not_listening.bind((HOST,0))
            refused = not_listening.getsockname()[1]
            with proxy(exe,refused,2000) as (port,p):
                error_request(port,request(f"{HOST}:{refused}"),502)
                proved("configured, unavailable upstream: 502 not 200")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable")
    args = parser.parse_args()
    try:
        main(str(Path(args.executable).resolve(strict=True)))
    except BaseException as e:
        print(json.dumps({"status":"failed","passed":results,"error":str(e)}))
        raise
    print(json.dumps({"status":"passed","checks":len(results),"cases":results,**extra},indent=2))
