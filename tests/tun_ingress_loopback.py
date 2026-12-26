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
    print(json.dumps({"status":"passed","checks":len(cases),"cases":cases,"binary_sha256":hashlib.sha256(Path(exe).read_bytes()).hexdigest()}))
if __name__ == "__main__":
    run(str(Path(sys.argv[1]).resolve()))
