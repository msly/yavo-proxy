#!/usr/bin/env python3
"""P15 opt-in IPv6, exact endpoint identity and real clients. Own loopback only."""
import argparse
import contextlib
from collections import deque
import errno
import hashlib
import http.server
import json
import os
from pathlib import Path
import resource
import select
import selectors
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time

from auth_loopback import header as auth_header, auth_socks, policy, USER
from config_loopback import encoded, rejected_args, setup
from host_aliases_loopback import addr
from endpoints_loopback import resolver
from dns_loopback import seen
from loopback import HOST, TIMEOUT, exact, no_dial, request, status
from pressure_loopback import halfclose, wait_shape
from routes_loopback import transfer, wait_events
from socks5_loopback import closed, greet, ipv4, reply

V6 = "::1"
LONG = "0:0:0:0:0:0:0:1"
BODY = b"IPv6 proxy body\0\xff\n" + "雪".encode()
cases, metrics = [], {}


def checked(label):
    cases.append(label)


def key(ip, port):
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def plan(mode, targets, *, listen=0, listen6=False, ms=4000, hop=0, chained=()):
    keys = [key(*t) for t in targets]
    doc = dict(version=2, protocol=mode, listenPort=listen, timeoutMs=ms, ipv6=True,
               targets=keys, routes={key(*t): "hop" if t in chained else "direct" for t in targets})
    if listen6:
        doc["listenIp"] = V6
    if hop:
        doc["socks5Upstream"] = {"name": "hop", "ip": HOST, "port": hop}
    return doc


@contextlib.contextmanager
def listener(ip=V6, port=0):
    assert ip in (HOST, V6)
    with socket.socket(socket.AF_INET6 if ip == V6 else socket.AF_INET) as s:
        if ip == V6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.bind((ip, port))
        s.listen(12)
        s.settimeout(TIMEOUT)
        yield s


PAIR_ATTEMPTS = 16


@contextlib.contextmanager
def pair(*, listen4=True):
    # An OS-assigned V6ONLY port is not reserved in the IPv4 namespace.
    # Retry only an IPv4 bind collision while creating the two listeners,
    # before exposing either socket to the test. No test body is retried.
    for _ in range(PAIR_ATTEMPTS):
        with listener() as six, socket.socket(socket.AF_INET) as four:
            p = six.getsockname()[1]
            try:
                four.bind((HOST, p))
            except OSError as error:
                if error.errno != errno.EADDRINUSE:
                    raise
                continue
            if listen4:
                four.listen(12)
            four.settimeout(TIMEOUT)
            yield p, six, four
            return
    raise OSError(errno.EADDRINUSE, "could not reserve a loopback IPv4/IPv6 listener pair")


@contextlib.contextmanager
def proxy(exe, doc, limit=24):
    ip = doc.get("listenIp", HOST)
    assert ip in (HOST, V6)
    with tempfile.TemporaryDirectory(prefix="proxy-ipv6-") as tmp:
        path = Path(tmp) / "policy.json"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(encoded(doc))
        def limits():
            _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            resource.setrlimit(resource.RLIMIT_NOFILE,
                              (min(limit, hard) if hard != resource.RLIM_INFINITY else limit, hard))
        with subprocess.Popen([exe, "--config", str(path)], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=limits) as p:
            try:
                with selectors.DefaultSelector() as sel:
                    sel.register(p.stdout, selectors.EVENT_READ)
                    assert sel.select(TIMEOUT), "IPv6 listener did not start"
                line = p.stdout.readline()
                prefix = b"listen=[::1]:" if ip == V6 else b"listen=127.0.0.1:"
                assert line.startswith(prefix), line
                port = int(line[len(prefix):])
                yield (ip, port), p
                assert p.poll() is None, p.returncode
            finally:
                p.terminate()
                try:
                    out, err = p.communicate(timeout=TIMEOUT)
                except subprocess.TimeoutExpired:
                    p.kill()
                    out, err = p.communicate()
                    raise
                assert out == b"" and err == b"", (out, err)


def client(front):
    assert front[0] in (HOST, V6)
    return socket.create_connection(front, timeout=TIMEOUT)


def ipv6(port, ip=V6, cmd=1):
    return bytes([5, cmd, 0, 4]) + socket.inet_pton(socket.AF_INET6, ip) + struct.pack("!H", port)


def response_bound(c):
    h = exact(c, 4)
    assert h[:3] == b"\5\0\0" and h[3] in (1, 4), h
    n = 16 if h[3] == 4 else 4
    addr = exact(c, n + 2)
    ip = socket.inet_ntop(socket.AF_INET6 if n == 16 else socket.AF_INET, addr[:n])
    port = struct.unpack("!H", addr[n:])[0]
    assert port != 0
    return ip, port


def begin(c, mode, ip, port, *, hostname=None, auth=False):
    if mode == "http":
        # Distinct spelling of the same IPv6 address; never a different Host.
        host = f"[{LONG}]:{port}".encode() if ip == V6 and hostname is None else None
        value = f"{hostname}:{port}" if hostname else key(ip, port)
        c.sendall(request(value, host, auth_header() if auth else b""))
        assert status(c) == 200
        return None
    if auth:
        auth_socks(c)
    else:
        greet(c)
    c.sendall(addr(hostname, port) if hostname else
              (ipv6(port) if ip == V6 else ipv4(port)))
    return response_bound(c)


def opened(stack, front, mode, server, *, hostname=None, auth=False):
    c = stack.enter_context(client(front))
    ip, port = server.getsockname()[:2]
    bound = begin(c, mode, ip, port, hostname=hostname, auth=auth)
    peer, actual = server.accept()
    if mode == "socks5":
        assert bound == actual[:2], (bound, actual)
    return c, stack.enter_context(peer), actual[:2]


def exchange(front, mode, server, label, **kw):
    with contextlib.ExitStack() as stack:
        c, peer, actual = opened(stack, front, mode, server, **kw)
        transfer(c, peer, label)
        halfclose(c, peer)
        return actual


def fail_http(front, head, code):
    with client(front) as c:
        c.sendall(head)
        assert status(c) == code
        closed(c)


def fail_socks(front, packet, code):
    with client(front) as c:
        greet(c)
        c.sendall(packet)
        reply(c, code)
        closed(c)


def config_boundaries(exe):
    with pair() as (p, six, four), tempfile.TemporaryDirectory(prefix="ipv6-invalid-") as tmp:
        path = Path(tmp) / "config.json"
        root = plan("socks5", [(V6, p)])
        bad = []
        def add(doc, cause):
            bad.append((encoded(doc), cause))
        add({k: v for k, v in root.items() if k != "ipv6"}, "target-address")
        add({**root, "ipv6": False}, "target-address")
        add({**root, "ipv6": 1}, "expected-bool")
        add({**setup("socks5", [p]), "ipv6": True}, "ipv6-v2-only")
        add({**root, "ipv6": False, "listenIp": V6}, "listen-ipv6-opt-in")
        for v in ("::", "0.0.0.0", LONG, "fe80::1%lo", "localhost", "127.0.0.2"):
            add({**root, "listenIp": v}, "listen-ip")
        add({**root, "listenIp": V6, "listenPort": p}, "listener-target-conflict")
        add({**root, "targets": [key(V6,p)]*2}, "duplicate-target")
        add({**root, "routes": {}}, "missing-route")
        add({**root, "udpAssociate": True}, "udp-v2-unsupported")
        add({**root, "dnsResolver": {"ip": HOST, "port": 53, "timeoutMs": 100},
             "dnsHosts": {key(V6,p):"p15.test:443"}}, "dns-ipv6-unsupported")
        for literal in ("::", LONG, "::ffff:7f00:1", "::ffff:127.0.0.1",
                        "::1%lo", "fe80::1", "ff02::1", "1::2::3", ":::1",
                        "2001:DB8::1", "::1\0", "1:2:3:4:5:6:7:8:9"):
            authority = key(literal, p)
            add({**root, "targets":[authority], "routes":{authority:"direct"}}, "target-address")
        for authority in (f"::1:{p}", f"[::1]0:{p}", f"[::1]:0", f"[::1]:0{p}"):
            add({**root, "targets":[authority], "routes":{authority:"direct"}}, "target-address")
        raw=encoded(root)
        bad.append((raw[:-1]+b',"ip\\u00766":true}', "duplicate-key"))
        for data,cause in bad:
            path.write_bytes(data)
            rejected_args(exe, ["--config",str(path)], cause=cause)
        no_dial(six);no_dial(four)
        metrics["config_rejections"]=len(bad)
    checked("explicit v2 opt-in, canonical route keys, strict malformed/scope/mapped/UDP/AAAA and self-listener rejection")


def identity(exe):
    for mode in ("http", "socks5"):
        with pair() as (p, six, four), listener() as denied, resolver([(HOST,)], ["dynamic.p15.test"]) as ds:
            doc=plan(mode, [(V6,p),(HOST,p)])
            doc["hostAliases"]={key(V6,p):f"p15.test:{p}"}
            doc["dnsResolver"]={"ip":HOST,"port":ds.server_address[1],"timeoutMs":500}
            doc["dnsHosts"]={key(HOST,p):f"dynamic.p15.test:{p}"}
            if mode=="http":doc["httpForward"]=True
            with proxy(exe, doc) as (front,proc):
                actual6=exchange(front,mode,six,b"ipv6")
                no_dial(four)
                actual4=exchange(front,mode,four,b"ipv4")
                no_dial(six)
                named=exchange(front,mode,six,b"alias",hostname="P15.test")
                no_dial(four);assert not ds.events
                dynamic=exchange(front,mode,four,b"A-only",hostname="dynamic.p15.test")
                seen(ds,1);no_dial(six)
                if mode=="http":
                    fail_http(front,request(key(V6,p),key(HOST,p).encode()),403)
                    bad=f"GET http://[::1]:{p}/q HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n".encode()
                    fail_http(front,bad,403)
                    bad=f"GET http://::1:{p}/q HTTP/1.1\r\nHost: [::1]:{p}\r\n\r\n".encode()
                    fail_http(front,bad,400)
                    fail_http(front,request(key(V6,denied.getsockname()[1])),403)
                    for invalid in (f"::1:{p}",f"[::1%25lo]:{p}",key("::ffff:7f00:1",p),
                                    key("::",p),f"[::1]:0{p}"):
                        fail_http(front,request(invalid),403)
                else:
                    fail_socks(front,ipv6(denied.getsockname()[1]),2)
                    fail_socks(front,ipv6(p,"::ffff:7f00:1"),2)
                    fail_socks(front,ipv6(p,"::"),2)
                    fail_socks(front,ipv6(p,cmd=3),7)
                    fail_socks(front,ipv6(0),2)
                no_dial(six);no_dial(four);no_dial(denied)
                recovered=wait_shape(proc,4,3)
                metrics[mode+"_identity"]={"v6":actual6,"v4":actual4,"static_alias":named,"dynamic_A":dynamic,"dns":ds.events,"recovered":recovered}
        checked(mode+": same-port v4/v6 distinct actual peers, numeric/static/A-only identity, SOCKS BND equality, deny/no fallback/FIN/drop")


def ipv6_ingress(exe):
    for mode in ("http","socks5"):
        with pair() as (p,six,four), pair(listen4=False) as (port,reserved6,reserved4):
            # Reserve the same number in both namespaces before choosing an
            # explicit proxy port. IPv4 stays bound but does not listen.
            # A V6ONLY ingress must coexist with that reservation and cannot
            # accept IPv4. No post-start ephemeral cross-family bind race.
            reserved6.close()
            doc=plan(mode,[(V6,p),(HOST,p)],listen=port,listen6=True)
            with proxy(exe,doc) as (front,proc):
                assert front==(V6,port)
                assert reserved4.getsockname()==(HOST,port)
                with socket.socket() as check:
                    check.settimeout(1)
                    assert check.connect_ex((HOST,front[1]))!=0
                exchange(front,mode,six,b"v6-ingress-to-v6")
                exchange(front,mode,four,b"v6-ingress-to-v4")
                wait_shape(proc,4,3)
        with listener(HOST) as four:
            p=four.getsockname()[1]
            with proxy(exe,plan(mode,[(HOST,p)],listen=p,listen6=True)) as (front,proc):
                assert front==(V6,p)
                exchange(front,mode,four,b"same-listen-port-other-family")
                wait_shape(proc,4,3)
        checked(mode+": explicit ::1-only listener connects to both families, same-port other-family target legal, no implicit IPv4 listener")


def authentication(exe):
    for mode in ("http","socks5"):
        with listener() as six:
            p=six.getsockname()[1]
            doc=policy(plan(mode,[(V6,p)],listen6=True))
            with proxy(exe,doc) as (front,proc):
                if mode=="http":
                    fail_http(front,request(key(V6,p)),407)
                    fail_http(front,request(key(V6,p),extra_fields=auth_header(password="fixture-P15-wrong")),407)
                else:
                    with client(front) as c:
                        greet(c,b"\0",b"\5\xff");closed(c)
                    with client(front) as c:
                        greet(c,b"\0\2",b"\5\2")
                        user=USER.encode();wrong=b"fixture-P15-wrong"
                        c.sendall(b"\1"+bytes([len(user)])+user+bytes([len(wrong)])+wrong+ipv6(p))
                        assert exact(c,2)==b"\1\1";closed(c)
                no_dial(six)
                exchange(front,mode,six,b"authorized",auth=True)
                wait_shape(proc,4,3)
        checked(mode+": IPv6 auth wrong/missing/no downgrade denied before dial, correct credentials and FD recovery")


class Hop(socketserver.BaseRequestHandler):
    def handle(self):
        c=self.request;c.settimeout(TIMEOUT);server=self.server
        with server.lock:
            action=server.actions.popleft() if server.actions else "unexpected"
            event={"action":action,"done":False};server.events.append(event)
        try:
            assert exact(c,3)==b"\5\1\0" and action!="unexpected"
            c.sendall(b"\5\0")
            raw=exact(c,22);event["request_hex"]=raw.hex()
            assert raw==ipv6(server.target[1])
            if action=="refuse":
                c.sendall(b"\5\5\0\1"+bytes(6));return
            if action=="invalid-bound":
                c.sendall(b"\5\0\0\4"+socket.inet_pton(socket.AF_INET6,"::ffff:7f00:1")+struct.pack("!H",1234))
                return
            assert action=="success" and server.target[0]==V6
            with socket.socket(socket.AF_INET6) as peer:
                peer.settimeout(TIMEOUT);peer.connect(server.target)
                event["actual_bound"]=peer.getsockname()[:2]
                c.sendall(b"\5\0\0\4"+socket.inet_pton(socket.AF_INET6,V6)+struct.pack("!H",peer.getsockname()[1]))
                pending={c:peer,peer:c};counts=[0,0]
                while pending:
                    ready=select.select(list(pending),[],[],TIMEOUT)[0];assert ready
                    for src in ready:
                        dst=pending[src];data=src.recv(8192)
                        if data:
                            counts[0 if src is c else 1]+=len(data);dst.sendall(data)
                        else:
                            dst.shutdown(socket.SHUT_WR);del pending[src]
                event["bytes"]=counts
        except BaseException as exc:
            event["error"]=repr(exc)
        finally:
            event["done"]=True


@contextlib.contextmanager
def hop(target,actions):
    class Server(socketserver.ThreadingTCPServer):
        daemon_threads=True
    with Server((HOST,0),Hop) as server:
        server.target=target;server.actions=deque(actions);server.events=[];server.lock=threading.Lock()
        t=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.01},daemon=True);t.start()
        try:
            yield server
        finally:
            server.shutdown();t.join(TIMEOUT);assert not t.is_alive()
            end=time.monotonic()+TIMEOUT
            while any(not e["done"] for e in server.events) and time.monotonic()<end:time.sleep(.01)
            assert not server.actions and all(e["done"] and "error" not in e for e in server.events),server.events


def chaining(exe):
    for mode in ("http","socks5"):
        with listener() as six, hop((V6,six.getsockname()[1]),["success","refuse","invalid-bound"]) as upstream:
            p=six.getsockname()[1];u=upstream.server_address[1]
            doc=plan(mode,[(V6,p)],hop=u,chained=[(V6,p)])
            with proxy(exe,doc) as (front,proc):
                actual=exchange(front,mode,six,b"chain")
                wait_events(upstream,1)
                assert tuple(upstream.events[0]["actual_bound"])==actual
                for action in ("refuse","invalid-bound"):
                    if mode=="http":fail_http(front,request(key(V6,p)),502)
                    else:fail_socks(front,ipv6(p),1)
                    no_dial(six)
                wait_events(upstream,3);wait_shape(proc,4,3)
                assert all(e["request_hex"]==ipv6(p).hex() for e in upstream.events)
                metrics[mode+"_chain"]=upstream.events
        checked(mode+": actual IPv4 SOCKS hop uses ATYP4 and validates observed IPv6 BND (SOCKS client receives it); refusal/mapped BND fail closed")


def deadlines(exe):
    with listener() as six:
        dest=six.getsockname()[1]
        doc=plan("socks5",[(V6,dest)],ms=350)
        with proxy(exe,doc) as (front,proc):
            start=time.monotonic()
            with client(front) as c:
                greet(c);c.sendall(ipv6(dest)[:-2])
                reply(c,1);closed(c)
            elapsed=time.monotonic()-start
            assert .25<=elapsed<1.5,elapsed
            no_dial(six);wait_shape(proc,4,3)
            metrics["truncated_timeout_ms"]=elapsed*1000
        doc=plan("socks5",[(V6,dest)],ms=5000)
        with proxy(exe,doc,limit=7) as (front,proc):
            with contextlib.ExitStack() as stack:
                c,s,actual=opened(stack,front,"socks5",six)
                # listener+stdio+one accepted+one outbound = six FDs.
                with client(front) as second:
                    greet(second);second.sendall(ipv6(dest));reply(second,1);closed(second)
                no_dial(six)
                transfer(c,s,b"first-still-live");halfclose(c,s)
            recovered=wait_shape(proc,4,3)
            after=exchange(front,"socks5",six,b"recovery")
            wait_shape(proc,4,3)
            metrics["fd7"]={"first":actual,"recovered":recovered,"next":after}
    checked("fragmented IPv6 request timeout and close, fd7 failed dial does not hurt existing IPv6 relay, same-process recovery")


class OriginHandler(http.server.BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    def do_GET(self):self.respond(True)
    def do_HEAD(self):self.respond(False)
    def respond(self,body):
        self.server.hits.append((self.command,self.path,self.headers["Host"],self.client_address[:2]))
        self.send_response(200);self.send_header("Content-Length",str(len(BODY)))
        self.send_header("Connection","close");self.end_headers()
        if body:self.wfile.write(BODY)
        self.close_connection=True
    def log_message(self,*_):pass


class Origin(http.server.ThreadingHTTPServer):
    address_family=socket.AF_INET6
    daemon_threads=True
    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
        super().server_bind()
    def __init__(self,ctx=None):
        self.ctx=ctx;self.hits=[];self.tls_failures=[]
        super().__init__((V6,0),OriginHandler)
    def get_request(self):
        s,peer=super().get_request();s.settimeout(TIMEOUT)
        if self.ctx:
            try:s=self.ctx.wrap_socket(s,server_side=True)
            except (ssl.SSLError,OSError) as e:
                self.tls_failures.append(type(e).__name__);s.close();raise OSError("TLS fixture closed") from e
        return s,peer


@contextlib.contextmanager
def origin(ctx=None):
    with Origin(ctx) as server:
        t=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.01},daemon=True);t.start()
        try:yield server
        finally:server.shutdown();t.join(TIMEOUT);assert not t.is_alive()


def curl(front,mode,url,*,ca=None,expected=0,head=False):
    exe=shutil.which("curl");assert exe,"curl required"
    scheme="http" if mode=="http" else "socks5h"
    command=[exe,"-qfsS","--noproxy","","--proxy",f"{scheme}://{key(*front)}","--http1.1",
             "--max-time","8","--connect-timeout","4","--proto","=https" if ca else "=http"]
    if ca:command.extend(["--cacert",str(ca)])
    if head:command.append("--head")
    result=subprocess.run([*command,url],capture_output=True,timeout=TIMEOUT+2)
    assert result.returncode==expected,(command,result.returncode,result.stderr)
    if expected==0:
        assert not result.stderr
        if head:assert f"Content-Length: {len(BODY)}".encode().lower() in result.stdout.lower()
        else:assert result.stdout==BODY,result.stdout
    else:assert result.stdout==b""
    return {"exit":result.returncode,"bytes":len(result.stdout),"sha256":hashlib.sha256(result.stdout).hexdigest()}


def real_http(exe):
    for chained in (False,True):
        with contextlib.ExitStack() as stack:
            server=stack.enter_context(origin());p=server.server_port
            upstream=stack.enter_context(hop((V6,p),["success","success"])) if chained else None
            doc=plan("http",[(V6,p)],listen6=chained,hop=upstream.server_address[1] if upstream else 0,chained=[(V6,p)] if chained else [])
            doc["httpForward"]=True
            front,proc=stack.enter_context(proxy(exe,doc))
            url=f"http://[::1]:{p}/ipv6?a=1"
            results=[curl(front,"http",url),curl(front,"http",url,head=True)]
            assert [(m,path,host) for m,path,host,peer in server.hits]==[("GET","/ipv6?a=1",key(V6,p)),("HEAD","/ipv6?a=1",key(V6,p))]
            assert all(peer[0]==V6 for _,_,_,peer in server.hits)
            wait_shape(proc,4,3)
            if upstream:wait_events(upstream,2)
            metrics["http_forward_"+str(chained)]={"curl":results,"origin":server.hits}
    checked("real curl ordinary GET/HEAD IPv6 direct and explicit SOCKS upstream, exact origin-form/Host/body and no compiler")


def certificates(root):
    openssl=shutil.which("openssl");assert openssl,"openssl required"
    def run(*args):
        p=subprocess.run([openssl,*args],cwd=root,capture_output=True,timeout=TIMEOUT)
        assert p.returncode==0,p.stderr
    for label in ("good","wrong"):
        run("req","-x509","-newkey","rsa:2048","-nodes","-sha256","-days","1",
            "-subj","/CN=P15 local fixture "+label,"-addext","basicConstraints=critical,CA:TRUE",
            "-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout",label+".key","-out",label+".pem")
    run("req","-new","-newkey","rsa:2048","-nodes","-sha256","-subj","/CN=P15 origin","-keyout","origin.key","-out","origin.csr")
    (root/"ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:::1\n")
    run("x509","-req","-in","origin.csr","-CA","good.pem","-CAkey","good.key","-CAcreateserial","-days","1","-sha256","-extfile","ext","-out","origin.pem")
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(root/"origin.pem",root/"origin.key")
    return ctx


def real_https(exe):
    with tempfile.TemporaryDirectory(prefix="ipv6-tls-") as tmp:
        root=Path(tmp)
        with origin(certificates(root)) as server:
            p=server.server_port
            for mode in ("http","socks5"):
                for listen6 in (False,True):
                    doc=plan(mode,[(V6,p)],listen6=listen6)
                    with proxy(exe,doc) as (front,proc):
                        url=f"https://[::1]:{p}/ipv6-tls"
                        before=len(server.hits)
                        good=curl(front,mode,url,ca=root/"good.pem")
                        assert len(server.hits)==before+1 and server.hits[-1][:3]==("GET","/ipv6-tls",key(V6,p))
                        wrong=curl(front,mode,url,ca=root/"wrong.pem",expected=60)
                        assert len(server.hits)==before+1
                        wait_shape(proc,4,3)
                        metrics[mode+"_tls_ingress6_"+str(listen6)]={"good":good,"badCA":wrong}
            assert len(server.hits)==4 and len(server.tls_failures)==4
            assert all(peer[0]==V6 for _,_,_,peer in server.hits)
    checked("real curl HTTPS through IPv4/IPv6 ingress HTTP CONNECT and SOCKS5h, IPv6 SAN/CA, exact binary content, wrong CA no HTTP hit")


def main(exe):
    config_boundaries(exe)
    identity(exe)
    ipv6_ingress(exe)
    authentication(exe)
    chaining(exe)
    deadlines(exe)
    real_http(exe)
    real_https(exe)
    print(json.dumps({"status":"passed","checks":len(cases),"cases":cases,"metrics":metrics},sort_keys=True))


if __name__=="__main__":
    p=argparse.ArgumentParser(__doc__);p.add_argument("executable",type=Path)
    main(str(p.parse_args().executable.resolve(strict=True)))
