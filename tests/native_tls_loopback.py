#!/usr/bin/env python3
"""Portable native TLS candidate gate. No resource module, /proc, signal
assumptions or anonymous-pipe selectors. Every peer is owned loopback.
The existing Linux TLS tests remain separate and unchanged."""
import argparse
import concurrent.futures
import contextlib
import hashlib
import json
from pathlib import Path
import platform
import socket
import ssl
import subprocess
import tempfile
import time
from native_portable_loopback import (HOST,V6,TIMEOUT,AUTH,USER,PASSWORD,
    doc,peer,endpoint,key,client,numeric,start,running,auth_socks,http_error,
    write_policy)
from loopback import exact,eof,no_dial,request
from socks5_loopback import closed,reply

NAME="tls-native-fixture.test"
DATA=(b"native TLS\0\xff"+bytes(range(127)))*128
ANSWER=(b"reverse TLS\xff\0"+bytes(range(29)))*191

def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()

def certificates(root,openssl):
    def run(*args):
        p=subprocess.run([str(openssl),*args],cwd=root,capture_output=True,timeout=TIMEOUT)
        assert p.returncode==0,p.stderr
    for name in ("good","wrong"):
        run("req","-x509","-newkey","rsa:2048","-nodes","-sha256","-days","1",
            "-subj","/CN=portable native synthetic "+name,"-addext","basicConstraints=critical,CA:TRUE",
            "-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout",name+".key","-out",name+".pem")
    run("req","-new","-newkey","rsa:2048","-nodes","-sha256","-subj","/CN="+NAME,
        "-keyout","server.key","-out","server.csr")
    (root/"extension.txt").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:"+NAME+"\n",encoding="ascii")
    run("x509","-req","-in","server.csr","-CA","good.pem","-CAkey","good.key","-CAcreateserial",
        "-days","1","-sha256","-extfile","extension.txt","-out","server.pem")
    return {n:sha(root/n) for n in ("good.pem","wrong.pem","server.pem")}

def policy(mode,target,hop,ca,*,front=HOST,identity=NAME,auth=True):
    d=doc(mode,[target],front)
    d["routes"][key(*target)]="verified"
    d["socks5Upstreams"]=[dict(name="verified",ip=HOST,port=hop,tlsName=identity,tlsCaPem=ca)]
    if auth:d["auth"]={"username":USER.decode(),"password":PASSWORD.decode()}
    return d

def server(listener,target,root,version,action):
    event={"action":action,"attempted_target":False}
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ctx.maximum_version=version
    ctx.load_cert_chain(str(root/"server.pem"),str(root/"server.key"))
    ctx.set_servername_callback(lambda _,name,__ : event.update(sni=name))
    raw,_=listener.accept()
    with raw:
        raw.settimeout(TIMEOUT)
        if action=="plaintext":
            prefix=exact(raw,5);assert prefix[0]==22
            raw.sendall(b"\5\0\5\0\0\1"+bytes(6));event["received_tls_record"]=True
            return event
        try:
            wire=ctx.wrap_socket(raw,server_side=True,suppress_ragged_eofs=False)
        except ssl.SSLError as e:
            assert action=="deny",e
            event.update(tls_error=type(e).__name__);return event
        with wire:
            assert action=="success",event
            expected="TLSv1.2" if version==ssl.TLSVersion.TLSv1_2 else "TLSv1.3"
            event["version"]=wire.version();assert wire.version()==expected and event.get("sni")==NAME,event
            assert exact(wire,3)==b"\5\1\0";wire.sendall(b"\5\0")
            packet=numeric(*target);assert exact(wire,len(packet))==packet
            event["connect_hex"]=packet.hex()
            with client(target) as backend:
                event["attempted_target"]=True
                event["bound"]=backend.getsockname()[:2]
                wire.sendall(numeric(*event["bound"],cmd=0))
                data=exact(wire,len(DATA));assert data==DATA;backend.sendall(data)
                answer=exact(backend,len(ANSWER));assert answer==ANSWER;wire.sendall(answer)
                # Read a true TLS close_notify, never a suppressed truncated EOF.
                assert wire.recv(1)==b""
                backend.shutdown(socket.SHUT_WR);assert eof(backend)==b""
                plain=wire.unwrap();plain.close()
                event.update(close_notify=True,payload_sha256=hashlib.sha256(data).hexdigest(),
                             reply_sha256=hashlib.sha256(answer).hexdigest(),bytes=[len(data),len(answer)])
    return event

def positive(exe,root,mode,ip,version,ca):
    with peer(ip) as target,peer(HOST) as hop,peer(ip) as denied:
        d=policy(mode,endpoint(target),endpoint(hop)[1],ca,front=ip)
        with running(exe,d) as (front,_),concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            # Before starting TLS, prove both target and hop authorization gate.
            if mode=="http":
                http_error(front,request(key(*endpoint(target))),407,True)
                http_error(front,request(key(*endpoint(denied)),extra_fields=AUTH),403)
            else:
                with client(front) as c:auth_socks(c,wrong=True);closed(c)
                with client(front) as c:
                    auth_socks(c);c.sendall(numeric(*endpoint(denied)));reply(c,2);closed(c)
            no_dial(target);no_dial(hop);no_dial(denied)
            f=pool.submit(server,hop,endpoint(target),root,version,"success")
            with client(front) as c:
                bound=start(c,mode,endpoint(target),auth=True)
                other,actual=target.accept()
                with other:
                    other.settimeout(TIMEOUT)
                    if mode=="socks5":assert bound==actual[:2]
                    c.sendall(DATA);assert exact(other,len(DATA))==DATA
                    other.sendall(ANSWER);assert exact(c,len(ANSWER))==ANSWER
                    c.shutdown(socket.SHUT_WR);other.shutdown(socket.SHUT_WR)
                    assert eof(c)==eof(other)==b""
            e=f.result(timeout=TIMEOUT);assert e["close_notify"] and e["attempted_target"]
            no_dial(target);no_dial(hop);no_dial(denied)
            return e

def negative(exe,root,ca,name,action):
    with peer(HOST) as target,peer(HOST) as hop:
        d=policy("http",endpoint(target),endpoint(hop)[1],ca,identity=name)
        with running(exe,d) as (front,_),concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            f=pool.submit(server,hop,endpoint(target),root,ssl.TLSVersion.TLSv1_3,action)
            http_error(front,request(key(*endpoint(target)),extra_fields=AUTH),502)
            event=f.result(timeout=TIMEOUT)
            assert not event["attempted_target"] and "connect_hex" not in event
            assert "tls_error" in event or event.get("received_tls_record"),event
            no_dial(target);no_dial(hop)
        return event

def reject(exe,root,d,marker,extra=(),expected=2):
    path=root/"reject-config.json";write_policy(path,d)
    q=subprocess.run([str(exe),"--config",str(path),*extra],capture_output=True,timeout=TIMEOUT)
    assert q.returncode==expected and not q.stdout and marker.encode() in q.stderr,(q.returncode,q.stdout,q.stderr)
    assert NAME.encode() not in q.stderr and b"BEGIN CERTIFICATE" not in q.stderr

def main(a):
    cases=[];observations={}
    identity=sha(a.exe);ordinary_sha=sha(a.ordinary)
    with tempfile.TemporaryDirectory(prefix="portable-tls-native-") as temp:
        root=Path(temp);observations["certificates"]=certificates(root,a.openssl)
        good=(root/"good.pem").read_text(encoding="ascii");wrong=(root/"wrong.pem").read_text(encoding="ascii")
        leaf=(root/"server.pem").read_text(encoding="ascii")
        for mode,ip,version in (("http",HOST,ssl.TLSVersion.TLSv1_2),("socks5",V6,ssl.TLSVersion.TLSv1_3)):
            label=mode+" "+version.name
            observations[label]=positive(a.exe,root,mode,ip,version,good)
            cases.append(label+": authorized exact bytes and close_notify, unauthorized/auth zero dial")
        for label,ca,name,action in (("wrong CA",wrong,NAME,"deny"),("wrong SAN",good,"unlisted.invalid","deny"),("plaintext upstream",good,NAME,"plaintext")):
            observations[label]=negative(a.exe,root,ca,name,action)
            cases.append(label+": fails without direct/plaintext fallback")
        with peer(HOST) as target,peer(HOST) as hop:
            for name,changes,reason in (
                ("both trust inputs",{"tlsCa":"good.pem"},"upstream-tls-ca-conflict"),
                ("missing identity",{"tlsName":None},"upstream-tls-pair"),
                ("empty PEM",{"tlsCaPem":""},"upstream-tls-pem"),
                ("embedded NUL",{"tlsCaPem":"\0"},"upstream-tls-pem"),
                ("non-CA certificate",{"tlsCaPem":leaf},"TLS CA or identity invalid"),
                ("second CA",{"tlsCaPem":good+wrong},"TLS CA or identity invalid"),
                ("file name is not memory trust",{"tlsCaPem":"good.pem"},"TLS CA or identity invalid"),
                ("document bound",{"tlsCaPem":"x"*8192},"config-too-large"),
            ):
                d=policy("http",endpoint(target),endpoint(hop)[1],good)
                for k,v in changes.items():
                    if v is None:del d["socks5Upstreams"][0][k]
                    else:d["socks5Upstreams"][0][k]=v
                reject(a.exe,root,d,reason);cases.append(name+": no readiness or dial")
            d=policy("http",endpoint(target),endpoint(hop)[1],good)
            reject(a.ordinary,root,d,"TLS outbounds require yavo-proxy-tls")
            cases.append("ordinary executable never silently enables TLS")
            if platform.system()!="Linux":
                d["socks5Upstreams"][0]["tlsCa"]="good.pem";del d["socks5Upstreams"][0]["tlsCaPem"]
                reject(a.exe,root,d,"TLS CA file capability unavailable")
                d=policy("http",endpoint(target),endpoint(hop)[1],good)
                reject(a.exe,root,d,"shutdown signal ownership unavailable",("--graceful-stop",),1)
                path=root/"reject-config.json";q=subprocess.run([str(a.exe),"--tun-ingress",str(path),"--tcp-only"],capture_output=True,timeout=TIMEOUT)
                assert q.returncode==1 and not q.stdout and b"shutdown signal ownership unavailable" in q.stderr
                cases.extend(("platform file capability explicitly unavailable","platform graceful-stop explicitly unavailable","platform TUN explicitly unavailable"))
            no_dial(target);no_dial(hop)
    assert sha(a.exe)==identity and sha(a.ordinary)==ordinary_sha
    print(json.dumps(dict(status="passed",platform=platform.system(),machine=platform.machine(),
          checks=len(cases),cases=cases,binary_sha256=identity,ordinary_binary_sha256=ordinary_sha,
          fixture_openssl_sha256=sha(a.openssl),fixture_python_ssl=ssl.OPENSSL_VERSION,observations=observations),sort_keys=True))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("exe","ordinary","openssl"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    for n in vars(a):setattr(a,n,getattr(a,n).resolve(strict=True))
    main(a)
