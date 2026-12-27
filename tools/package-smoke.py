#!/usr/bin/env python3
"""Verify/check/extract a candidate tarball and exercise its actual binary, no build."""
import argparse
from contextlib import contextmanager
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import socket
import ssl
import subprocess
import sys
from importlib import import_module
import tarfile
import tempfile
import time
import threading

from portable_elf import parse_needed, require_needed

gate = import_module("verify-receipts")
ROOT = Path(__file__).resolve().parents[1]

FILES = {"yavo-proxy", "README.md", "REFERENCE.md", "LICENSE-YAVO.txt",
         "LICENSE-NOTICE.txt", "config-v1.json", "config-v2.json", "config-inbounds.json", "config-outbounds.json", "config-target-policy.json", "config-http-outbounds.json", "config-resolver-endpoint.json", "config-daily-direct.json", "config-daily-tls-upstream.json", "toolchain.lock",
         "BUILD-INFO.json", "SHA256SUMS"}
OPTIONAL = {"NOTICE-YAVO.txt"}
BODY1 = b"package origin one\0\xff\n"
BODY2 = b"package origin two\0\xfe\n"

def sha(data):
    return hashlib.sha256(data).hexdigest()

def require(ok, message):
    if not ok:
        raise ValueError(message)

def read_archive(data, expected_hash):
    require(len(data) <= 32 * 1024 * 1024 and sha(data) == expected_hash, "archive SHA256 mismatch")
    found, size = {}, 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
        for m in t:
            require(m.isfile() and m.name.startswith("yavo-proxy/"), "archive contains a non-regular or out-of-root entry")
            name = m.name.removeprefix("yavo-proxy/")
            require(name in FILES | OPTIONAL and name not in found, "unexpected, duplicate or unsafe tar path")
            require(m.mode == (0o755 if name == "yavo-proxy" else 0o644), "unexpected archive mode")
            size += m.size
            require(size <= 40 * 1024 * 1024, "archive exceeds unpacking budget")
            found[name] = t.extractfile(m).read()
    require(FILES <= found.keys() <= FILES | OPTIONAL, "incomplete archive")
    expected = "".join(f"{sha(found[n])}  {n}\n" for n in sorted(found.keys() - {"SHA256SUMS"}))
    require(found["SHA256SUMS"].decode() == expected, "package member SHA256 mismatch")
    info = json.loads(found["BUILD-INFO.json"])
    require(info["binary_sha256"] == sha(found["yavo-proxy"])
            and info["binary_bytes"] == len(found["yavo-proxy"]) and info["binary_mode"] == "0755",
            "binary provenance mismatch")
    require(info["profile"] == "release" and info["platform"] == "linux-x86_64-glibc", "wrong package")
    portable = info["portable_release_build"]
    require(portable["status"] == "built" and portable["application_commit"] == info["tested_app_commit"] and
            portable["application_tree"] == info["tested_app_tree"] and portable["compiler_sha256"] == info["compiler_sha256"] and
            portable["zig_sha256"] == info["zig_sha256"] and portable["binary_sha256"] == info["binary_sha256"] and
            portable["binary_bytes"] == info["binary_bytes"] and portable["target"] == "x86_64-linux-gnu" and
            portable["actual_cpu"] and all(row["cpu"] == "x86-64" and row["avx_avx2_avx512_bmi2_disabled"] for row in portable["actual_cpu"]) and
            portable["isa_scan"]["instructions"] > 0 and not portable["isa_scan"]["avx_or_evex_vector_hits"] and
            not portable["isa_scan"]["known_post_sse2_instruction_hits"] and
            portable["glibc_symbol_versions"][-1] == info["highest_observed_glibc_symbol"] and
            portable["elf_needed"] == require_needed(info["elf_needed"]),
            "missing or inconsistent baseline release provenance")
    tests = info["tests"]
    require(tests["status"] == "passed" and tests["native"] == len(gate.NATIVE)
            and tests["profiles"] == {"release": sum(gate.COUNTS.values())}
            and tests["case_inventory_sha256"] == gate.CASE_INVENTORY_SHA256,
            "package does not contain the current complete release gate")
    return found, info

def negative_checks(data, expected, found):
    def failed(blob, digest, text):
        try:
            read_archive(blob, digest)
        except ValueError as e:
            require(text in str(e), f"wrong negative gate: {e}")
        else:
            raise AssertionError("invalid package accepted")
    changed = data[:-1] + bytes([data[-1] ^ 1])
    failed(changed, expected, "archive SHA256 mismatch")
    def repack(name, altered=False):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w:gz") as t:
            for n, value in found.items():
                if n == "yavo-proxy" and altered:
                    value = value[:-1] + bytes([value[-1] ^ 1])
                m = tarfile.TarInfo("yavo-proxy/" + n)
                m.size, m.mode = len(value), 0o755 if n == "yavo-proxy" else 0o644
                t.addfile(m, io.BytesIO(value))
            if name:
                m = tarfile.TarInfo(name)
                m.size, m.mode = 1, 0o644
                t.addfile(m, io.BytesIO(b"x"))
        return stream.getvalue()
    for blob, reason in ((repack(None, True), "member SHA256 mismatch"),
                         (repack("yavo-proxy/../escape"), "unsafe tar path"),
                         (repack("yavo-proxy/README.md"), "duplicate")):
        failed(blob, sha(blob), reason)
    return 4

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        self.server.hits.append(self.path)
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.server.body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(self.server.body)
        self.close_connection = True
    def log_message(self, *_):
        pass

@contextmanager
def origin(ip, port, body, context=None):
    server = http.server.ThreadingHTTPServer((ip, port), Handler)
    server.body, server.hits = body, []
    if context:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(3)
        require(not thread.is_alive(), "origin did not shut down")

@contextmanager
def proxy(exe, path, config, env):
    named = "inbounds" in config
    if named:
        config = {**config, "inbounds": [{**item, "listenPort": 0} for item in config["inbounds"]]}
    else:
        config = {**config, "listenPort": 0}
    path.write_text(json.dumps(config))
    path.chmod(0o600)
    with subprocess.Popen([str(exe), "--config", str(path)], env=env, cwd=exe.parent,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(p.stdout, selectors.EVENT_READ)
                if named:
                    buf = b""
                    count = len(config["inbounds"])
                    end = time.monotonic() + 8
                    while buf.count(b"\n") < count:
                        left = end - time.monotonic()
                        require(left > 0 and sel.select(left), "named readiness incomplete")
                        part = os.read(p.stdout.fileno(), 1024)
                        require(part, "named proxy stopped before readiness")
                        buf += part
                        require(len(buf) <= 1024, "unexpected named readiness")
                    lines = buf.decode().splitlines()
                    require(len(lines) == count, "unexpected named port count")
                    ports = {}
                    for entry, line in zip(config["inbounds"], lines):
                        pattern = r"listen\." + re.escape(entry["name"]) + r"=127\.0\.0\.1:([1-9][0-9]*)"
                        match = re.fullmatch(pattern, line)
                        require(match is not None, "unexpected named readiness address")
                        ports[entry["name"]] = int(match.group(1))
                    require(len(set(ports.values())) == count, "named readiness duplicate endpoint")
                else:
                    require(sel.select(8), "proxy did not announce port")
            if named:
                yield ports
            else:
                line = p.stdout.readline().decode()
                require(re.fullmatch(r"listen=127\.0\.0\.1:[1-9][0-9]*\n", line), "unexpected proxy announcement")
                yield int(line.split(":")[1])
            require(p.poll() is None, "proxy unexpectedly exited")
        finally:
            p.terminate()
            try:
                out, err = p.communicate(timeout=8)
            except subprocess.TimeoutExpired:
                p.kill()
                p.communicate()
                raise
            require(b"fixture-package-" not in out + err, "synthetic credential leaked")

def curl(env, proxy_port, url, body=None, *, mode="http", tunnel=False, ca=None, auth=None, expect=None):
    args = ["curl", "-qfsS", "--noproxy", "", "--connect-timeout", "3", "--max-time", "8"]
    args += (["--proxy", f"http://127.0.0.1:{proxy_port}"] if mode == "http"
             else ["--socks5", f"127.0.0.1:{proxy_port}"])
    if tunnel and mode == "http":
        args += ["--proxytunnel"]
    if auth:
        args += ["--proxy-user", ":".join(auth)]
    if ca:
        args += ["--cacert", str(ca)]
    p = subprocess.run(args + [url], env=env, capture_output=True, timeout=10)
    if body is not None:
        require(p.returncode == 0 and p.stdout == body, f"{mode} curl exit {p.returncode} or wrong body")
    elif expect is None:
        require(p.returncode != 0, "unexpected curl success")
    else:
        require(p.returncode == expect, f"unexpected curl exit {p.returncode}")
    return {"exit": p.returncode, "bytes": len(p.stdout), "sha256": sha(p.stdout)}

def certs(temp, env):
    def run(*args):
        p = subprocess.run(["openssl", *args], cwd=temp, env=env, capture_output=True, timeout=20)
        require(p.returncode == 0, f"openssl {args[0]} failed")
    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=yavo package synthetic test CA", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", "ca.key", "-out", "ca.pem")
    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=yavo package wrong test CA", "-addext", "basicConstraints=critical,CA:TRUE",
        "-keyout", "wrong.key", "-out", "wrong.pem")
    run("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=127.0.0.1",
        "-keyout", "origin.key", "-out", "origin.csr")
    (temp / "ext").write_text("basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n")
    run("x509", "-req", "-in", "origin.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-CAcreateserial", "-days", "1", "-extfile", "ext", "-out", "origin.pem")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(temp / "origin.pem", temp / "origin.key")
    return ctx

def smoke(found, info, temp, evidence=None):
    extract = temp / "extracted"
    extract.mkdir(mode=0o700)
    for name, data in found.items():
        with (extract / name).open("xb") as f:
            f.write(data)
        (extract / name).chmod(0o755 if name == "yavo-proxy" else 0o644)
    require(set(p.name for p in extract.iterdir()) == set(found), "extra extraction files")
    exe = extract / "yavo-proxy"
    require(sha(exe.read_bytes()) == info["binary_sha256"] and exe.stat().st_mode & 0o777 == 0o755,
            "extracted binary identity/mode")
    elf_needed = parse_needed(subprocess.check_output(["readelf", "-d", str(exe)], text=True))
    require(elf_needed == info["elf_needed"] == info["portable_release_build"]["elf_needed"],
            "extracted ELF dependency provenance mismatch")
    # Isolated process environment; not a chroot/container. Nothing from the
    # caller's HOME, proxy variables, credentials, compiler or Zig PATH.
    cleanbin, home = temp / "test-bin", temp / "empty-home"
    cleanbin.mkdir()
    home.mkdir(mode=0o700)
    for tool in ("curl", "openssl"):
        source = shutil.which(tool)
        require(source is not None, tool + " required for smoke testing, not proxy runtime")
        (cleanbin / tool).symlink_to(Path(source).resolve())
    env = {"PATH": str(cleanbin), "HOME": str(home), "CURL_HOME": str(home),
           "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TMPDIR": str(temp), "TZ": "UTC",
           "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"}
    require(all(shutil.which(tool, path=env["PATH"]) is None for tool in ("yavo", "zig", "cc", "gcc")),
            "compiler found in child PATH")
    prev = Path.cwd()
    os.chdir(extract)
    try:
        v1 = json.loads((extract / "config-v1.json").read_text())
        v2 = json.loads((extract / "config-v2.json").read_text())
        require(v1["version"] == 1 and v2["version"] == 2 and "auth" not in v1 and "auth" not in v2,
                "examples not safe defaults")
        named = json.loads((extract / "config-inbounds.json").read_text())
        require(named["version"] == 2 and named["targets"] == ["127.0.0.1:18080"]
                and named["routes"] == {"127.0.0.1:18080": "direct"} and "auth" not in named
                and [x["protocol"] for x in named["inbounds"]] == ["http", "socks5"]
                and all(x.get("listenIp", "127.0.0.1") == "127.0.0.1" for x in named["inbounds"]),
                "named example not safe default")
        multiple = json.loads((extract / "config-outbounds.json").read_text())
        expected_targets = ["127.0.0.1:18080", "127.0.0.1:18086", "127.0.0.1:18087"]
        require(multiple["version"] == 2 and multiple["targets"] == expected_targets and
                multiple["routes"] == dict(zip(expected_targets, ("direct", "alpha", "beta"))) and
                multiple["socks5Upstreams"] == [
                    {"name": "alpha", "ip": "127.0.0.1", "port": 18082},
                    {"name": "beta", "ip": "127.0.0.1", "port": 18083}] and
                "auth" not in multiple and [x["protocol"] for x in multiple["inbounds"]] == ["http", "socks5"] and
                all(x.get("listenIp","127.0.0.1") == "127.0.0.1" for x in multiple["inbounds"]),
                "multiple-outbound example not safe default")
        cfg = temp / "fixture.json"
        result = {}
        # OWNED local peers only. The second address shares the same port.
        with origin("127.0.0.1", 0, BODY1) as a:
            port = a.server_port
            with origin("127.0.0.2", port, BODY2) as b:
                v1["targetPorts"] = [port]
                v2["targets"] = [f"127.0.0.1:{port}", f"127.0.0.2:{port}"]
                v2["routes"] = {target: "direct" for target in v2["targets"]}
                url1, url2 = f"http://127.0.0.1:{port}/package", f"http://127.0.0.2:{port}/package"
                with proxy(exe, cfg, v1, env) as pp:
                    result["v1_http_connect"] = curl(env, pp, url1, BODY1, tunnel=True)
                    result["v1_http_get"] = curl(env, pp, url1, BODY1)
                    before = len(b.hits)
                    result["v1_denies_second_address"] = curl(env, pp, url2, tunnel=True)
                    require(len(b.hits) == before, "unapproved endpoint reached")
                # SOCKS configuration must omit HTTP-only opt-in.
                socks = {k: v for k, v in v1.items() if k != "httpForward"}
                socks["protocol"] = "socks5"
                with proxy(exe, cfg, socks, env) as pp:
                    result["v1_socks5"] = curl(env, pp, url1, BODY1, mode="socks5")
                with proxy(exe, cfg, v2, env) as pp:
                    result["v2_same_port_first"] = curl(env, pp, url1, BODY1)
                    result["v2_same_port_second"] = curl(env, pp, url2, BODY2)
                # Synthetic fixture only; never use real credentials in command-line tests.
                auth = ("fixture-package-user", "fixture-package-password")
                v2["auth"] = {"username": auth[0], "password": auth[1]}
                with proxy(exe, cfg, v2, env) as pp:
                    before = len(a.hits)
                    result["auth_missing_http"] = curl(env, pp, url1)
                    result["auth_wrong_http"] = curl(env, pp, url1, auth=(auth[0], "fixture-package-wrong"))
                    require(len(a.hits) == before, "auth denial reached origin")
                    result["auth_http_ok"] = curl(env, pp, url1, BODY1, auth=auth)
                socks = {k: v for k, v in v2.items() if k != "httpForward"}
                socks["protocol"] = "socks5"
                with proxy(exe, cfg, socks, env) as pp:
                    before = len(b.hits)
                    result["auth_missing_socks"] = curl(env, pp, url2, mode="socks5")
                    result["auth_wrong_socks"] = curl(env, pp, url2, mode="socks5", auth=(auth[0], "fixture-package-wrong"))
                    require(len(b.hits) == before, "auth denial reached origin")
                    result["auth_socks_ok"] = curl(env, pp, url2, BODY2, mode="socks5", auth=auth)
                result["origin_hits"] = {"first": len(a.hits), "second": len(b.hits)}
                require(a.hits == ["/package"] * 5 and b.hits == ["/package"] * 2, "origin path counts changed")
        # The shipped two-inlet sample is also run (replace only ports
        # with owned ephemeral fixtures to avoid host conflicts).
        with origin("127.0.0.1", 0, BODY1) as named_origin:
            authority = f"127.0.0.1:{named_origin.server_port}"
            named["targets"] = [authority]
            named["routes"] = {authority: "direct"}
            url = "http://" + authority + "/named-package"
            with proxy(exe, cfg, named, env) as ports:
                sample_checks = {"web": curl(env, ports["web"], url, BODY1),
                                 "socks": curl(env, ports["socks"], url, BODY1, mode="socks5")}
            require(named_origin.hits == ["/named-package"] * 2, "named sample origin path mismatch")
        # Run the shipped multi-outbound sample on three self-owned origins
        # and two independent ordinary SOCKS5 proxy processes, using ephemeral
        # ports to avoid interfering with other local processes.
        multi_checks = {}
        with origin("127.0.0.1", 0, b"multi-direct") as a, \
             origin("127.0.0.1", 0, b"multi-alpha") as b, \
             origin("127.0.0.1", 0, b"multi-beta") as c:
            direct, left, right = [f"127.0.0.1:{s.server_port}" for s in (a,b,c)]
            def hop_config(port):
                return {"version":1,"protocol":"socks5","listenPort":0,"timeoutMs":5000,
                        "targetIp":"127.0.0.1","targetPorts":[port]}
            with proxy(exe,temp/"alpha.json",hop_config(b.server_port),env) as alpha, \
                 proxy(exe,temp/"beta.json",hop_config(c.server_port),env) as beta:
                multiple["targets"] = [direct,left,right]
                multiple["routes"] = {direct:"direct",left:"alpha",right:"beta"}
                multiple["socks5Upstreams"][0]["port"] = alpha
                multiple["socks5Upstreams"][1]["port"] = beta
                with proxy(exe,cfg,multiple,env) as fronts:
                    for name,authority,body,mode,port in (
                        ("direct",direct,a.body,"http",fronts["web"]),
                        ("alpha",left,b.body,"http",fronts["web"]),
                        ("beta",right,c.body,"socks5",fronts["socks"])):
                        multi_checks[name] = curl(env,port,"http://"+authority+"/multi-"+name,body,
                                                  mode=mode,tunnel=True)
            require(a.hits==["/multi-direct"] and b.hits==["/multi-alpha"] and c.hits==["/multi-beta"],
                    "multiple-outbound sample origin path mismatch")
        ctx = certs(temp, env)
        with origin("127.0.0.1", 0, BODY1, ctx) as tls:
            v1["targetPorts"] = [tls.server_port]
            url = f"https://127.0.0.1:{tls.server_port}/package-tls"
            for mode in ("http", "socks5"):
                doc = dict(v1)
                doc["protocol"] = mode
                if mode == "socks5":
                    doc.pop("httpForward")
                with proxy(exe, cfg, doc, env) as pp:
                    result["https_" + mode] = curl(env, pp, url, BODY1, mode=mode, tunnel=True, ca=temp / "ca.pem")
                    before = len(tls.hits)
                    result["wrong_ca_" + mode] = curl(env, pp, url, mode=mode, tunnel=True,
                                                     ca=temp / "wrong.pem", expect=60)
                    require(len(tls.hits) == before, "wrong CA reached HTTP application")
            require(tls.hits == ["/package-tls"] * 2, "TLS origin path mismatch")
        cfg.write_text('{"version":2,"version":2}')
        p = subprocess.run([str(exe), "--config", str(cfg)], env=env, capture_output=True, timeout=8)
        require(p.returncode == 2 and b"listen=" not in p.stdout, "invalid config did not fail closed")
        result["invalid_config"] = {"exit": p.returncode}
        # In addition to all original smoke observations and integrity
        # controls, run the actual P17/P18/P19 product fixtures on the same
        # verified extraction, with only the test tools on child PATH.
        extracted_cases, additions = {}, {}
        for suite in gate.EXTRACTED_SUITES:
            proc = subprocess.run([sys.executable, "-B", str(ROOT / "tests" / f"{suite}.py"), str(exe)],
                                  cwd=extract, env=env, capture_output=True, timeout=120)
            if evidence is not None:
                (evidence / f"{suite}.stdout").write_bytes(proc.stdout)
                (evidence / f"{suite}.stderr").write_bytes(proc.stderr)
            require(proc.returncode == 0, f"extracted {suite} failed (exit {proc.returncode})")
            actual = json.loads(proc.stdout)
            require(actual["status"] == "passed" and actual["checks"] == len(actual["cases"]) == gate.COUNTS[suite],
                    f"extracted {suite} gate failed")
            if suite == "route_rules_loopback":
                require(actual["binary_sha256"] == info["binary_sha256"], "extracted rule suite ran wrong binary")
            extracted_cases[suite] = actual["cases"]
            additions[suite] = actual["checks"]
        extracted_count = gate.verify_extracted(extracted_cases)
        remote_path = (evidence if evidence is not None else temp) / "upstream_remote_loopback.stdout"
        remote = subprocess.run([sys.executable, "-B", str(ROOT / "tests/upstream_remote_loopback.py"), str(exe)],
                                cwd=extract, env=env, capture_output=True, timeout=120)
        remote_path.write_bytes(remote.stdout)
        (remote_path.parent / "upstream_remote_loopback.stderr").write_bytes(remote.stderr)
        require(remote.returncode == 0, "extracted remote upstream test failed")
        verified = subprocess.run([sys.executable, "-B", str(ROOT / "tools/verify-upstream-remote.py"), str(exe), str(remote_path)],
                                  env=env, capture_output=True, timeout=30)
        require(verified.returncode == 0, "extracted remote upstream receipt failed")
        remote_gate = json.loads(verified.stdout)
        policy_path = remote_path.parent / "target_policy_loopback.stdout"
        policy = subprocess.run([sys.executable, "-B", str(ROOT/"tests/target_policy_loopback.py"), str(exe)],
                                cwd=extract, env=env, capture_output=True, timeout=180)
        policy_path.write_bytes(policy.stdout)
        (policy_path.parent / "target_policy_loopback.stderr").write_bytes(policy.stderr)
        require(policy.returncode == 0, "extracted target policy test failed")
        policy_gate = import_module("verify-target-policy").verify(exe,json.loads(policy.stdout),False)
        require(policy_gate == info["target_policy"], "exact release policy gate differs after extraction")
        sample = subprocess.run([str(exe),"--check-config","config-target-policy.json"],cwd=extract,env=env,capture_output=True,timeout=10)
        require((sample.returncode,sample.stdout,sample.stderr)==(0,b"config=ok\n",b""),"policy example fails offline validation")
        http_path = remote_path.parent / "http_outbound_loopback.stdout"
        http = subprocess.run([sys.executable,"-B",str(ROOT/"tests/http_outbound_loopback.py"),str(exe)],
                              cwd=extract,env=env,capture_output=True,timeout=180)
        http_path.write_bytes(http.stdout)
        (http_path.parent/"http_outbound_loopback.stderr").write_bytes(http.stderr)
        require(http.returncode==0,"extracted HTTP outbound test failed")
        http_gate=import_module("verify-http-outbound").verify(exe,json.loads(http.stdout),False)
        require(http_gate==info["http_outbound"],"extracted HTTP outbound gate differs")
        sample=subprocess.run([str(exe),"--check-config","config-http-outbounds.json"],cwd=extract,env=env,capture_output=True,timeout=10)
        require((sample.returncode,sample.stdout,sample.stderr)==(0,b"config=ok\n",b""),"HTTP outbound example offline validation failed")
        resolver_path=remote_path.parent/"resolver_endpoint_loopback.stdout"
        resolver=subprocess.run([sys.executable,"-B",str(ROOT/"tests/resolver_endpoint_loopback.py"),str(exe)],
                                cwd=extract,env=env,capture_output=True,timeout=120)
        resolver_path.write_bytes(resolver.stdout)
        (resolver_path.parent/"resolver_endpoint_loopback.stderr").write_bytes(resolver.stderr)
        require(resolver.returncode==0,"extracted resolver endpoint test failed")
        resolver_gate=import_module("verify-resolver-endpoint").verify(exe,json.loads(resolver.stdout))
        require(resolver_gate==info["resolver_endpoint"],"extracted resolver gate differs")
        sample=subprocess.run([str(exe),"--check-config","config-resolver-endpoint.json"],cwd=extract,env=env,capture_output=True,timeout=10)
        require((sample.returncode,sample.stdout,sample.stderr)==(0,b"config=ok\n",b""),"resolver endpoint sample offline validation failed")
        bootstrap_path=remote_path.parent/"bootstrap_loopback.stdout"
        boot=subprocess.run([sys.executable,"-B",str(ROOT/"tests/bootstrap_loopback.py"),str(exe)],cwd=extract,env=env,capture_output=True,timeout=180)
        bootstrap_path.write_bytes(boot.stdout);(bootstrap_path.parent/"bootstrap_loopback.stderr").write_bytes(boot.stderr)
        require(boot.returncode==0,"extracted bootstrap test failed")
        bootstrap_gate=import_module("verify-bootstrap").verify(exe,json.loads(boot.stdout))
        require(bootstrap_gate==info["bootstrap"],"extracted bootstrap gate differs")
        sample=subprocess.run([str(exe),"--check-config","config-daily-direct.json"],cwd=extract,env=env,capture_output=True,timeout=10)
        require((sample.returncode,sample.stdout,sample.stderr)==(0,b"config=ok\n",b""),"daily direct example offline validation")
        sample=subprocess.run([str(exe),"--check-config","config-daily-tls-upstream.json"],cwd=extract,env=env,capture_output=True,timeout=10)
        require(sample.returncode==2 and not sample.stdout and b"TLS outbounds require" in sample.stderr,"ordinary entry must reject TLS daily example")
        require(sha(exe.read_bytes()) == info["binary_sha256"], "extracted binary changed during test")
        return {"status": "passed", "binary_sha256": info["binary_sha256"], "mode": "0755",
                "isolation": "fresh extraction; empty HOME; allowlisted child env/PATH; same Linux host, NOT container/chroot",
                "child_path_tools": sorted(p.name for p in cleanbin.iterdir()),
                "no_compiler_on_child_path": True, "source_files_in_archive": False,
                "runtime_glibc": os.confstr("CS_GNU_LIBC_VERSION"), "elf_needed": elf_needed, "checks": result,
                "named_sample_checks": sample_checks, "multi_outbound_sample_checks": multi_checks,
                "remote_upstream_smoke": remote_gate, "target_policy_smoke":policy_gate, "http_outbound_smoke":http_gate, "resolver_endpoint_smoke":resolver_gate,"bootstrap_smoke":bootstrap_gate,
                "integration_smoke": {"profiles": additions, "checks": extracted_count,
                    "case_inventory_sha256": gate.inventory_sha256(extracted_cases)}}
    finally:
        os.chdir(prev)

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive", type=Path)
    p.add_argument("checksum", type=Path)
    p.add_argument("--work-parent", required=True, type=Path)
    p.add_argument("--evidence", type=Path, help="new directory for unmodified integration stdout/stderr")
    a = p.parse_args()
    if a.evidence is not None:
        a.evidence = a.evidence.resolve()
        a.evidence.mkdir(mode=0o700, parents=False, exist_ok=False)
    a.archive, a.checksum, a.work_parent = a.archive.resolve(), a.checksum.resolve(), a.work_parent.resolve()
    expected_line = a.checksum.read_text().strip()
    m = re.fullmatch(r"([0-9a-f]{64})  " + re.escape(a.archive.name), expected_line)
    require(m is not None, "archive checksum file does not name the candidate")
    data = a.archive.read_bytes()
    found, info = read_archive(data, m.group(1))
    negative = negative_checks(data, m.group(1), found)
    with tempfile.TemporaryDirectory(prefix="package-clean-", dir=a.work_parent) as work:
        receipt = smoke(found, info, Path(work), a.evidence)
    print(json.dumps({**receipt, "archive_integrity_negative_checks": negative,
                      "archive_sha256": m.group(1)}, sort_keys=True, indent=2))
