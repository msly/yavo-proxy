#!/usr/bin/env python3
"""Dedicated ingress parses once and refuses incompatible config before listen."""
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time
from ipv6_loopback import plan
from loopback import HOST, TIMEOUT, listener, exact, no_dial
from socks5_loopback import greet, ipv4, reply

def run(exe):
    cases = []
    with listener() as origin, tempfile.TemporaryDirectory(prefix="tun-ingress-") as tmp:
        p = origin.getsockname()[1]
        doc = plan("socks5", [(HOST, p)])
        path = Path(tmp) / "policy.json"
        env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
        def reject(label, value, mode):
            path.write_text(json.dumps(value))
            r = subprocess.run([exe, "--tun-ingress", str(path), mode], env=env,
                               capture_output=True, timeout=TIMEOUT)
            assert r.returncode == 2 and r.stdout == b"" and r.stderr, (label, r)
            no_dial(origin)
            cases.append(label)
        reject("http", {**doc, "protocol": "http"}, "--tcp-only")
        reject("auth", {**doc, "auth": {"username": "fixture", "password": "synthetic"}}, "--tcp-only")
        reject("listen6", {**doc, "listenIp": "::1"}, "--tcp-only")
        reject("inbounds", {**doc, "inbounds": [{"name": "s", "protocol": "socks5", "listenPort": 0, "workers": 2, "waiting": 4}]}, "--tcp-only")
        reject("udp-mode-required", doc, "--udp")
        reject("no-old-loopback-udp", {**doc, "udpAssociate": True, "udpTargets": [f"{HOST}:{p}"]}, "--udp")
        reject("no-udp-in-tcp-mode", {**doc, "udpAssociate": True, "udpTargets": [f"{HOST}:{p}"]}, "--tcp-only")
        reject("http-forward", {**doc, "protocol": "http", "httpForward": True}, "--tcp-only")
        reject("unknown-mode", doc, "--other")
        path.write_text(json.dumps(doc))
        with subprocess.Popen([exe, "--tun-ingress", str(path), "--tcp-only"], env=env,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                assert select.select([child.stdout], [], [], TIMEOUT)[0]
                line = child.stdout.readline()
                assert line.startswith(b"listen=127.0.0.1:") and line.endswith(b"\n"), line
                port = int(line.rsplit(b":", 1)[1])
                with socket.create_connection((HOST, port), timeout=TIMEOUT) as c:
                    greet(c); c.sendall(ipv4(p)); reply(c, 0)
                    with origin.accept()[0] as backend:
                        backend.settimeout(TIMEOUT)
                        c.sendall(b"tun\0"); assert exact(backend, 4) == b"tun\0"
                        backend.sendall(b"back\xff"); assert exact(c, 5) == b"back\xff"
                cases.append("actual dedicated SOCKS TCP relay")
            finally:
                child.send_signal(signal.SIGTERM)
                child.wait(timeout=TIMEOUT)
        assert child.returncode == -signal.SIGTERM
        # The manager must obtain routes from the SAME checked config,
        # not a second parser or a second open. No connection is made here.
        path.write_text(json.dumps(doc))
        r = subprocess.run([exe, "--tun-ingress", str(path), "--tcp-only", "--report-routes"],
                           env=env, capture_output=True, timeout=TIMEOUT)
        assert r.returncode == 2 and r.stdout == b"" and b"nonloopback" in r.stderr, r
        no_dial(origin)
        cases.append("manager refuses loopback-only targets")
        external = plan("socks5", [("192.0.2.1", 32123), ("2001:db8::1", 32123)])
        path.write_text(json.dumps(external))
        with subprocess.Popen([exe, "--tun-ingress", str(path), "--tcp-only", "--report-routes"],
                              env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as child:
            try:
                chunks = b""
                deadline = time.monotonic() + TIMEOUT
                while chunks.count(b"\n") < 3:
                    assert select.select([child.stdout], [], [], max(0, deadline-time.monotonic()))[0]
                    block = os.read(child.stdout.fileno(), 1024)
                    assert block and len(chunks) + len(block) <= 1024
                    chunks += block
                records = chunks.splitlines(keepends=True)
                assert len(records) == 3
                assert records[:2] == [b"route=192.0.2.1\n", b"route=2001:db8:0:0:0:0:0:1\n"] or (
                    records[0] == b"route=192.0.2.1\n" and
                    records[1].startswith(b"route=") and
                    socket.inet_pton(socket.AF_INET6, records[1][6:].strip().decode()) ==
                    socket.inet_pton(socket.AF_INET6, "2001:db8::1"))
                assert records[2].startswith(b"listen=127.0.0.1:") and records[2].endswith(b"\n")
                cases.append("same parsed authorized numeric host route report")
            finally:
                child.send_signal(signal.SIGTERM); child.wait(timeout=TIMEOUT)
        assert child.returncode == -signal.SIGTERM
    for name,mode,n in (("tun-tcp.json","--tcp-only",2),("tun-udp.json","--udp",1)):
        sample=Path(__file__).resolve().parents[1]/"product"/name
        # No connection to the documentation addresses. Prove that the
        # actual sample loads and reports only its exact configured hosts.
        with subprocess.Popen([exe,"--tun-ingress",str(sample),mode,"--report-routes"],
                              env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as child:
            try:
                chunks=b""; deadline=time.monotonic()+TIMEOUT
                while chunks.count(b"\n")<n+1:
                    assert select.select([child.stdout],[],[],max(0,deadline-time.monotonic()))[0]
                    block=os.read(child.stdout.fileno(),1024)
                    assert block and len(chunks)+len(block)<=1024
                    chunks+=block
                records=chunks.splitlines()
                assert len(records)==n+1 and records[0]==b"route=192.0.2.1"
                if n==2: assert records[1]==b"route=2001:db8::1"
                assert records[-1].startswith(b"listen=127.0.0.1:")
                cases.append("actual bundled "+name+" route policy")
            finally:
                child.send_signal(signal.SIGTERM);child.wait(timeout=TIMEOUT)
        assert child.returncode==-signal.SIGTERM
    print(json.dumps({"status":"passed","checks":len(cases),"cases":cases,"binary_sha256":hashlib.sha256(Path(exe).read_bytes()).hexdigest()}))
if __name__ == "__main__":
    run(str(Path(sys.argv[1]).resolve()))
