#!/usr/bin/env python3
"""Actual Linux named upstream endpoint + RFC1929 gate.
Only independently owned 127.0.0.1, 127.0.0.2, ::1 sockets.
No public destination, ambient proxy/DNS or user credentials.
The separate private-netns witness verifies document-address upstreams.
"""
import argparse
import concurrent.futures
import contextlib
import copy
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
from native_portable_loopback import (
    HOST, V6, USER, PASSWORD, AUTH, doc, peer, endpoint, key, client,
    numeric, start, announce, write_policy, auth_socks, http_error, TIMEOUT,
)
from tls_upstream_loopback import NAME, make_certs
from loopback import exact, eof, no_dial, request
from socks5_loopback import closed, reply

# Synthetic credentials exclusively for this fixture. Ingress differs;
# no credentials are passed via argv or exported to the environment.
LOGIN="upstream-fixture-雪".encode()
SECRET="fixture:secret-口".encode()
PAYLOAD=(b"upstream\0\xff"+bytes(range(31)))*409
ANSWER=(b"return\xff\0"+bytes(range(29)))*351
LEFT="127.0.0.2"

def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def credentials(packet=False):
    if packet:return b"\x01"+bytes([len(LOGIN)])+LOGIN+bytes([len(SECRET)])+SECRET
    return dict(username=LOGIN.decode(),password=SECRET.decode())

def policy(mode,target,hop,*,tls=False,ca="good.pem",identity=NAME,auth=True,ms=4000):
    d=doc(mode,[target],ms=ms)
    d["auth"]={"username":USER.decode(),"password":PASSWORD.decode()}
    d["routes"][key(*target)]="chosen"
    entry=dict(name="chosen",ip=hop[0],port=hop[1],remote=True)
    if auth:entry.update(credentials())
    if tls:entry.update(tlsName=identity,tlsCa=ca)
    d["socks5Upstreams"]=[entry]
    return d

@contextlib.contextmanager
def running(exe,root,d):
    with tempfile.TemporaryDirectory(dir=root,prefix="case-") as td:
        path=Path(td)/"private config.json";write_policy(path,d);path.chmod(0o600)
        def limit():
            hard=resource.getrlimit(resource.RLIMIT_NOFILE)[1]
            if hard<24:raise RuntimeError("Linux fixture requires a 24 FD hard ceiling")
            resource.setrlimit(resource.RLIMIT_NOFILE,(24,hard))
        with subprocess.Popen([exe,"--config",path],cwd=root,stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE,preexec_fn=limit) as p:
            try:
                row=announce(p,1)[0]
                assert row.startswith(b"listen=127.0.0.1:"),row
                front=(HOST,int(row.split(b":")[-1]));assert 1<=front[1]<=65535
                yield front,p
                assert p.poll() is None,"owned process exited unexpectedly"
            finally:
                if p.poll() is None:p.terminate()
                try:out,err=p.communicate(timeout=TIMEOUT)
                except subprocess.TimeoutExpired:
                    p.kill();p.communicate();raise AssertionError("owned proxy did not terminate")
                assert not out and not err,(p.returncode,out,err)

def fd_count(p):return len(os.listdir(f"/proc/{p.pid}/fd"))
def returned(p,want):
    end=time.monotonic()+3
    while time.monotonic()<end:
        n=fd_count(p)
        if n==want:return n
        time.sleep(.02)
    raise AssertionError(("FDs did not return",want,fd_count(p)))

def ended(s):
    try:assert s.recv(1)==b"","unexpected further upstream protocol data"
    except ssl.SSLEOFError:pass # abrupt rejected attempt, never a success EOF

def hop_server(listener,target,root,version,action,auth=True):
    event={"action":action,"dialed":False,"authenticated":False,"peer_ip":endpoint(listener)[0]}
    raw,_=listener.accept()
    with raw:
        raw.settimeout(TIMEOUT)
        active=raw
        if version:
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version=ctx.maximum_version=version
            ctx.load_cert_chain(root/"valid.pem",root/"valid.key")
            ctx.set_servername_callback(lambda _,name,__ :event.update(sni=name))
            try:active=ctx.wrap_socket(raw,server_side=True,suppress_ragged_eofs=False)
            except ssl.SSLError as exc:
                assert action=="untrusted-tls",type(exc)
                event["tls_rejected"]=True
                return event
            assert action!="untrusted-tls","untrusted handshake succeeded"
            event["version"]=active.version()
            assert event["sni"]==NAME
        with active:
            method=2 if auth else 0
            assert exact(active,3)==bytes([5,1,method])
            if action=="bad-method":
                active.sendall(bytes([5,0 if auth else 2]));ended(active);return event
            active.sendall(bytes([5,method]))
            if auth:
                assert exact(active,len(credentials(True)))==credentials(True)
                if action=="auth-timeout":ended(active);return event
                response={"bad-status":b"\x01\x01","bad-version":b"\x02\x00"}.get(action,b"\x01\x00")
                active.sendall(response)
                if action in ("bad-status","bad-version"):
                    ended(active);return event
                event["authenticated"]=True
            expected=numeric(*target)
            assert exact(active,len(expected))==expected
            event["target_hex"]=expected.hex()
            with socket.create_connection(target,timeout=TIMEOUT) as backend:
                event["dialed"]=True;event["bound"]=backend.getsockname()[:2]
                active.sendall(numeric(*event["bound"],cmd=0))
                b=exact(active,len(PAYLOAD));assert b==PAYLOAD;backend.sendall(b)
                r=exact(backend,len(ANSWER));assert r==ANSWER;active.sendall(r)
                # For successful TLS the peer must send authenticated EOF.
                assert active.recv(1)==b""
                backend.shutdown(socket.SHUT_WR);assert eof(backend)==b""
                if version:
                    plain=active.unwrap();plain.close();event["close_notify"]=True
                else:active.shutdown(socket.SHUT_WR)
                event["bytes"]=[len(b),len(r)]
    return event

def deny_target(front,mode,unauthorized):
    if mode=="http":http_error(front,request(key(*unauthorized),extra_fields=AUTH),403)
    else:
        with client(front) as c:
            auth_socks(c);c.sendall(numeric(*unauthorized));reply(c,2);closed(c)

def pass_case(exe,root,mode,hop_ip,target_ip,version,auth=True,mixed=False):
    with contextlib.ExitStack() as stack:
        origin=stack.enter_context(peer(target_ip));hop=stack.enter_context(peer(hop_ip))
        denied=stack.enter_context(peer(target_ip))
        d=policy(mode,endpoint(origin),endpoint(hop),tls=bool(version),auth=auth)
        spare=[]
        if mixed:
            spare=[stack.enter_context(peer(HOST)),stack.enter_context(peer(HOST))]
            target=key(*endpoint(spare[0]))
            d["targets"].append(target);d["routes"][target]="spare"
            d["socks5Upstreams"].append(dict(name="spare",ip=HOST,port=endpoint(spare[1])[1],tlsName=NAME,tlsCa="good.pem"))
        with running(exe,root,d) as (front,p),concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            baseline=fd_count(p)
            deny_target(front,mode,endpoint(denied));no_dial(origin);no_dial(hop);no_dial(denied)
            f=pool.submit(hop_server,hop,endpoint(origin),root,version,"success",auth)
            with client(front) as c:
                bound=start(c,mode,endpoint(origin),auth=True)
                backend,observed=origin.accept()
                with backend:
                    backend.settimeout(TIMEOUT)
                    if mode=="socks5":assert bound==observed[:2]
                    c.sendall(PAYLOAD);assert exact(backend,len(PAYLOAD))==PAYLOAD
                    backend.sendall(ANSWER);assert exact(c,len(ANSWER))==ANSWER
                    c.shutdown(socket.SHUT_WR);backend.shutdown(socket.SHUT_WR)
                    assert eof(c)==eof(backend)==b""
            e=f.result(timeout=TIMEOUT)
            assert e["dialed"] and e["authenticated"]==auth
            if version:assert e.get("close_notify")
            e["fd_before"]=baseline;e["fd_after"]=returned(p,baseline)
            no_dial(origin);no_dial(hop);no_dial(denied)
            for peer_socket in spare:no_dial(peer_socket)
            return e

def http_failed(front,target,code):
    http_error(front,request(key(*target),extra_fields=AUTH),code)

def fail_case(exe,root,action,version,*,auth=True,ca="good.pem",identity=NAME):
    with peer(HOST) as origin,peer(LEFT) as hop:
        ms=700 if action=="auth-timeout" else 4000
        d=policy("http",endpoint(origin),endpoint(hop),tls=bool(version),auth=auth,ca=ca,identity=identity,ms=ms)
        with running(exe,root,d) as (front,p),concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            baseline=fd_count(p)
            future=pool.submit(hop_server,hop,endpoint(origin),root,version,action,auth)
            t=time.monotonic()
            http_failed(front,endpoint(origin),504 if action=="auth-timeout" else 502)
            elapsed=time.monotonic()-t
            e=future.result(timeout=TIMEOUT);assert not e["dialed"]
            no_dial(origin);no_dial(hop)
            e["fd_before"]=baseline;e["fd_after"]=returned(p,baseline)
            if action=="auth-timeout":assert .45<=elapsed<4,elapsed
            # No fallback. A genuine later success on the same worker pool
            # follows unless the configured CA is intentionally wrong.
            if action!="untrusted-tls":
                future=pool.submit(hop_server,hop,endpoint(origin),root,version,"success",auth)
                with client(front) as c:
                    start(c,"http",endpoint(origin),auth=True)
                    b,_=origin.accept()
                    with b:
                        b.settimeout(TIMEOUT);c.sendall(PAYLOAD);assert exact(b,len(PAYLOAD))==PAYLOAD
                        b.sendall(ANSWER);assert exact(c,len(ANSWER))==ANSWER
                        c.shutdown(socket.SHUT_WR);b.shutdown(socket.SHUT_WR);assert eof(c)==eof(b)==b""
                assert future.result(timeout=TIMEOUT)["dialed"]
                returned(p,baseline);e["recovered"]=True
            return e

def reject(exe,root,d,marker):
    with tempfile.TemporaryDirectory(dir=root,prefix="reject-") as td:
        p=Path(td)/"policy.json";write_policy(p,d);p.chmod(0o600)
        q=subprocess.run([exe,"--config",p],cwd=root,capture_output=True,timeout=TIMEOUT)
        assert q.returncode==2 and not q.stdout and marker.encode() in q.stderr,(q.returncode,q.stdout,q.stderr)
        assert LOGIN not in q.stderr and SECRET not in q.stderr and b"fixture:secret" not in q.stderr

def config_boundary(exe,root):
    with peer(HOST) as origin,peer(LEFT) as hop:
        base=policy("http",endpoint(origin),endpoint(hop))
        rows=[
          ({"remote":False},"upstream-ip"),({"remote":"true"},"expected-bool"),
          ({"ip":"0.0.0.0"},"upstream-ip"),({"ip":"0177.0.0.2"},"upstream-ip"),
          ({"ip":"upstream.example.test"},"upstream-ip"),({"ip":"224.0.0.1"},"upstream-ip"),
          ({"ip":"::ffff:7f00:2"},"upstream-ip"),({"ip":"fe80::1%lo"},"upstream-ip"),
          ({"username":""},"upstream-auth-user"),({"username":"bad:user"},"upstream-auth-user"),
          ({"password":""},"upstream-auth-password"),({"password":"bad\npass"},"upstream-auth-password"),
          ({"ip":endpoint(origin)[0],"port":endpoint(origin)[1]},"upstream-port-conflict")]
        for update,marker in rows:
            d=copy.deepcopy(base);d["socks5Upstreams"][0].update(update);reject(exe,root,d,marker)
        d=copy.deepcopy(base);del d["socks5Upstreams"][0]["password"];reject(exe,root,d,"upstream-auth-pair")
        d=copy.deepcopy(base);del d["socks5Upstreams"][0]["username"];reject(exe,root,d,"upstream-auth-pair")
        d=copy.deepcopy(base);d["ipv6"]=False;d["socks5Upstreams"][0]["ip"]=V6;reject(exe,root,d,"upstream-ip")
        no_dial(origin);no_dial(hop)
        return len(rows)+3

def offline_preflight(exe,root,tls):
    with peer(HOST) as origin,peer(LEFT) as hop,peer(HOST) as occupied:
        d=policy("http",endpoint(origin),endpoint(hop),tls=tls)
        d["listenPort"]=endpoint(occupied)[1]
        path=root/"preflight.json";write_policy(path,d);path.chmod(0o600)
        r=subprocess.run([exe,"--check-config",path],cwd=root,capture_output=True,timeout=TIMEOUT)
        assert r.returncode==0 and r.stdout==b"config=ok\n" and not r.stderr,(r.returncode,r.stdout,r.stderr)
        no_dial(origin);no_dial(hop);no_dial(occupied)
        # A local parse/trust check is not a bind, upstream handshake or
        # credential test. An invalid config must still fail closed.
        d["socks5Upstreams"][0]["password"]=""
        write_policy(path,d)
        r=subprocess.run([exe,"--check-config",path],cwd=root,capture_output=True,timeout=TIMEOUT)
        assert r.returncode==2 and not r.stdout and b"upstream-auth-password" in r.stderr
        if tls:
            d["socks5Upstreams"][0]["password"]=SECRET.decode()
            d["socks5Upstreams"][0]["tlsCa"]="missing.pem";write_policy(path,d)
            r=subprocess.run([exe,"--check-config",path],cwd=root,capture_output=True,timeout=TIMEOUT)
            assert r.returncode==2 and not r.stdout and b"TLS CA read failed" in r.stderr
        assert LOGIN not in r.stderr and SECRET not in r.stderr
        no_dial(origin);no_dial(hop);no_dial(occupied)

BASE_CASES=[
 "strict named upstream opt-in numeric/auth config, credentials not printed, zero dial",
 "HTTP via explicit IPv4 authenticated upstream, exact target and bytes, unauthorized rejected, FD recovery",
 "SOCKS via explicit IPv6 authenticated upstream, actual BND and exact bytes, unauthorized rejected, FD recovery",
 "configured upstream auth refuses NOAUTH selection without target dial and later recovers",
 "non-authenticated upstream refuses unsolicited USERPASS without credentials or target dial",
 "upstream password rejection and malformed auth version fail closed, later recover",
 "upstream auth response timeout shares original finite handshake budget, later recovers",
 "offline ordinary configuration preflight opens no listener or connection, rejects invalid credentials",
]
TLS_CASES=[
 BASE_CASES[0],
 "mixed TLS product uses explicit clear authenticated upstream without touching unselected TLS route",
 "TLS1.2 explicit IPv4 authenticated upstream with checked SNI, exact target and bytes, authenticated EOF",
 "TLS1.3 explicit IPv6 authenticated upstream with checked SNI, actual BND and bytes, authenticated EOF",
 "TLS upstream refuses NOAUTH and rejected credentials before target dial, remains usable",
 "wrong CA denies authenticated remote TLS upstream before SOCKS authentication or target dial",
 "wrong hostname denies authenticated remote TLS upstream before SOCKS authentication or target dial",
 "offline TLS configuration preflight verifies local trust but never binds or dials",
]

def main(a):
    exe=a.exe.resolve(strict=True);cases=[];metrics={}
    with tempfile.TemporaryDirectory(prefix="p34-remote-auth-") as td:
        root=Path(td)
        metrics["config_rejects"]=config_boundary(exe,root)
        if a.tls:
            openssl=shutil.which("openssl");assert openssl
            metrics["certificates"]=make_certs(root)
            cases.append(TLS_CASES[0])
            metrics["mixed_clear"]=pass_case(exe,root,"http",LEFT,HOST,None,mixed=True);cases.append(TLS_CASES[1])
            metrics["tls4"]=pass_case(exe,root,"http",LEFT,HOST,ssl.TLSVersion.TLSv1_2);cases.append(TLS_CASES[2])
            metrics["tls6"]=pass_case(exe,root,"socks5",V6,V6,ssl.TLSVersion.TLSv1_3);cases.append(TLS_CASES[3])
            metrics["tls_downgrade"]=fail_case(exe,root,"bad-method",ssl.TLSVersion.TLSv1_3)
            metrics["tls_auth_status"]=fail_case(exe,root,"bad-status",ssl.TLSVersion.TLSv1_2);cases.append(TLS_CASES[4])
            metrics["tls_wrong_ca"]=fail_case(exe,root,"untrusted-tls",ssl.TLSVersion.TLSv1_3,ca="wrong.pem");cases.append(TLS_CASES[5])
            metrics["tls_wrong_name"]=fail_case(exe,root,"untrusted-tls",ssl.TLSVersion.TLSv1_3,identity="wrong.p34.test");cases.append(TLS_CASES[6])
            offline_preflight(exe,root,True);cases.append(TLS_CASES[7])
        else:
            cases.append(BASE_CASES[0])
            metrics["plain4"]=pass_case(exe,root,"http",LEFT,HOST,None);cases.append(BASE_CASES[1])
            metrics["plain6"]=pass_case(exe,root,"socks5",V6,V6,None);cases.append(BASE_CASES[2])
            metrics["noauth_downgrade"]=fail_case(exe,root,"bad-method",None);cases.append(BASE_CASES[3])
            metrics["unsolicited_auth"]=fail_case(exe,root,"bad-method",None,auth=False);cases.append(BASE_CASES[4])
            metrics["auth_status"]=fail_case(exe,root,"bad-status",None)
            metrics["auth_version"]=fail_case(exe,root,"bad-version",None);cases.append(BASE_CASES[5])
            metrics["auth_timeout"]=fail_case(exe,root,"auth-timeout",None);cases.append(BASE_CASES[6])
            offline_preflight(exe,root,False);cases.append(BASE_CASES[7])
    assert cases==(TLS_CASES if a.tls else BASE_CASES)
    print(json.dumps(dict(status="passed",checks=len(cases),cases=cases,binary_sha256=sha(exe),metrics=metrics,
                          scope="Linux owned loopback only; no public proxy or user credentials"),sort_keys=True))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("exe",type=Path);p.add_argument("--tls",action="store_true");main(p.parse_args())
