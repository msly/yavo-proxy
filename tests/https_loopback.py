#!/usr/bin/env python3
"""Real curl HTTPS through HTTP CONNECT and SOCKS5, only private loopback."""
import argparse
import contextlib
import hashlib
import http.server
import json
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import threading
import time

from loopback import HOST, TIMEOUT, listener, no_dial, proxy

BODY = b"Yavo HTTPS loopback\x00\xff\r\n" + "雪".encode()
cases = []
metrics = {}


def checked(label):
    cases.append(label)


def certificates(root):
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("local openssl required to create ephemeral test CA")
    def run(*args):
        p = subprocess.run([openssl, *args], cwd=root, capture_output=True, timeout=TIMEOUT)
        assert p.returncode == 0, p.stderr.decode(errors="replace")
        return p.stdout
    for label in ("good", "wrong"):
        run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "1",
            "-subj", "/CN=Yavo private loopback " + label + " CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", label + ".key", "-out", label + ".pem")
    run("req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256", "-subj", "/CN=127.0.0.1",
        "-keyout", "origin.key", "-out", "origin.csr")
    (root / "extensions").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n")
    run("x509", "-req", "-in", "origin.csr", "-CA", "good.pem", "-CAkey", "good.key",
        "-CAcreateserial", "-days", "1", "-sha256", "-extfile", "extensions", "-out", "origin.pem")
    assert b"IP Address:127.0.0.1" in run("x509", "-in", "origin.pem", "-noout", "-ext", "subjectAltName")
    return {k: hashlib.sha256((root / k).read_bytes()).hexdigest()
            for k in ("good.pem", "wrong.pem", "origin.pem")}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        self.server.requests.append({"path": self.path, "peer": self.client_address})
        if not self.path.startswith("/probe/"):
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(BODY)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(BODY)
        self.close_connection = True
    def log_message(self, *_):
        pass


class HTTPSOrigin(http.server.ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, context):
        self.context = context
        self.requests, self.connections, self.handshake_errors = [], [], []
        super().__init__((HOST, 0), Handler)
    def get_request(self):
        sock, peer = super().get_request()
        sock.settimeout(TIMEOUT)
        self.connections.append(peer)
        try:
            return self.context.wrap_socket(sock, server_side=True), peer
        except (ssl.SSLError, TimeoutError, OSError) as e:
            self.handshake_errors.append(type(e).__name__)
            sock.close()
            raise OSError("failed local test handshake") from e


@contextlib.contextmanager
def origin(root):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(root / "origin.pem", root / "origin.key")
    server = HTTPSOrigin(context)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(TIMEOUT)
        assert not thread.is_alive()


def curl_https(root, mode, proxy_port, target_port, path, ca, expected=0):
    curl = shutil.which("curl")
    if not curl:
        raise RuntimeError("actual curl required for HTTPS passthrough")
    dest = root / ("curl-" + path.replace("/", "_") + "-" + ca + ".body")
    proxy_flags = ["--proxy", f"http://{HOST}:{proxy_port}", "--proxytunnel"] if mode == "http" else ["--socks5", f"{HOST}:{proxy_port}"]
    command = [curl, "-qfsS", "--noproxy", "", "--proto", "=https", "--http1.1", "--max-time", "8",
               "--connect-timeout", "4", *proxy_flags, "--cacert", str(root / ca), "--output", str(dest),
               "--write-out", "%{remote_ip}:%{remote_port} %{http_code} %{ssl_verify_result}",
               f"https://{HOST}:{target_port}{path}"]
    start = time.monotonic()
    result = subprocess.run(command, capture_output=True, timeout=TIMEOUT + 2)
    body = dest.read_bytes() if dest.exists() else b""
    if expected == 0:
        assert result.returncode == 0 and not result.stderr and body == BODY, (result.returncode,result.stderr,result.stdout,body)
        assert result.stdout == f"{HOST}:{proxy_port} 200 0".encode(), result.stdout
    elif expected == 60:
        assert result.returncode == 60 and not body, (result.returncode,result.stderr,result.stdout,body)
        assert b"certificate" in result.stderr.lower(), result.stderr
    else:
        assert result.returncode != 0 and not body, (result.returncode,result.stderr,result.stdout)
    return {"command": command, "exit": result.returncode, "metadata": result.stdout.decode(),
            "stderr": result.stderr.decode(errors="replace"), "body_sha256": hashlib.sha256(body).hexdigest(),
            "body_bytes": len(body), "elapsed_ms": (time.monotonic()-start)*1000}


def main(exe):
    with tempfile.TemporaryDirectory(prefix="yavo-https-ca-") as tmp:
        root = Path(tmp)
        metrics["certificates"] = certificates(root)
        with origin(root) as https:
            target = https.server_port
            for mode in ("http", "socks5"):
                paths = [f"/probe/{mode}-correct", f"/probe/{mode}-wrong", f"/probe/{mode}-denied"]
                with proxy(exe, target, 6000, mode) as (port, p):
                    before = len(https.requests)
                    metrics[mode + "-correct"] = curl_https(root, mode, port, target, paths[0], "good.pem")
                    assert len(https.requests) == before + 1 and https.requests[-1]["path"] == paths[0]
                    checked(mode + ": actual curl verified IP SAN / correct CA, exact binary bytes, remote proxy endpoint, origin path")
                    metrics[mode + "-wrong"] = curl_https(root, mode, port, target, paths[1], "wrong.pem", expected=60)
                    assert len(https.requests) == before + 1
                    checked(mode + ": untrusted CA fails TLS, no HTTP request to origin")
                with listener() as other, proxy(exe, other.getsockname()[1], 6000, mode) as (port, p):
                    before_conn = len(https.connections)
                    metrics[mode + "-denied"] = curl_https(root, mode, port, target, paths[2], "good.pem", expected=-1)
                    assert len(https.connections) == before_conn
                    no_dial(other)
                    checked(mode + ": reachable origin denied by target whitelist, no proxy bypass or other dial")
            metrics["origin"] = {"requests": https.requests, "connections": https.connections,
                                 "tls_handshake_failures": https.handshake_errors}
            assert len(https.requests) == 2 and len(https.handshake_errors) == 2


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("executable")
    args = ap.parse_args()
    try:
        main(str(Path(args.executable).resolve(strict=True)))
    except BaseException as e:
        print(json.dumps({"status": "failed", "cases": cases, "metrics": metrics, "error": str(e)}, indent=2))
        raise
    print(json.dumps({"status": "passed", "checks": len(cases), "cases": cases, "metrics": metrics}, indent=2))
