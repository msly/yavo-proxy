#!/usr/bin/env python3
"""Real explicit targetPolicy through HTTP/SOCKS and the optional TLS hop.

Every numeric peer is owned 127/8; no DNS/system/public lookup. The real
nonloopback and IPv6 policy cases are separately verified in a private netns.
"""
import argparse
import concurrent.futures
import copy
import contextlib
import errno
import hashlib
import json
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import tempfile
import time
from loopback import exact, eof, no_dial, request, TIMEOUT
from native_portable_loopback import HOST, peer, endpoint, key, client, numeric, write_policy, http_error
from socks5_loopback import reply, closed
from upstream_remote_loopback import running, fd_count, returned, hop_server, credentials, PAYLOAD, ANSWER, reject
from tls_upstream_loopback import NAME, make_certs
from http_forward_loopback import curl_get, receive_request, response as http_response, check_origin

LEFT="127.0.0.2"
OTHER="127.0.0.3"
DOMAIN="apps.p35.test"
HOSTNAME="www."+DOMAIN
ALIAS="cdn.p35.test"
CANON="canonical.p35.test"

def wire_name(text):
    return b"".join(bytes([len(x)])+x.encode("ascii") for x in text.split("."))+b"\0"

def rr(owner,kind,data):
    return owner+struct.pack("!HHIH",kind,1,42,len(data))+data

def pointer(at):
    assert 12<=at<16384
    return struct.pack("!H",0xc000+at)

def response(q,action):
    ident,flags,qd,an,ns,ar=struct.unpack("!6H",q[:12])
    assert (flags,qd,an,ns,ar)==(0x100,1,0,0,0)
    assert q[12:]==wire_name(HOSTNAME)+b"\0\1\0\1",q
    prefix=struct.pack("!6H",ident,0x8180,1,0,0,0)+q[12:]
    first=pointer(12)
    a=rr(first,1,socket.inet_aton(LEFT))
    if action=="direct": rows=[a]
    elif action=="mixed": rows=[a,rr(first,1,socket.inet_aton(OTHER))]
    elif action=="rebind": rows=[rr(first,1,socket.inet_aton(HOST))]
    elif action=="other-owner": rows=[a,rr(wire_name(ALIAS),1,socket.inet_aton(LEFT))]
    elif action=="cycle":
        rows=[rr(first,5,wire_name(ALIAS)),rr(wire_name(ALIAS),5,first)]
    elif action=="missing-terminal": rows=[rr(first,5,wire_name(ALIAS))]
    elif action=="bad-pointer": rows=[rr(pointer(len(prefix)),1,socket.inet_aton(LEFT))]
    elif action=="too-many": rows=[a]*33
    elif action in ("cname","cname-mixed","cname-conflict"):
        # Real two-link compression: second owner points to prior CNAME
        # RDATA, then final owner to the second RDATA. Both are exact known
        # name boundaries and differ from the original policy suffix.
        n1=wire_name(ALIAS)
        one=rr(first,5,n1)
        p1=len(prefix)+2+10
        n2=wire_name(CANON)
        two=rr(pointer(p1),5,n2)
        p2=len(prefix)+len(one)+2+10
        three=rr(pointer(p2),1,socket.inet_aton(LEFT))
        rows=[one,two,three]
        if action=="cname-mixed": rows.append(rr(pointer(p2),1,socket.inet_aton(OTHER)))
        if action=="cname-conflict": rows.append(a)
    else: raise AssertionError(action)
    return prefix[:6]+struct.pack("!H",len(rows))+prefix[8:]+b"".join(rows)

def dns_once(listener,action):
    s,_=listener.accept()
    with s:
        s.settimeout(TIMEOUT)
        n=struct.unpack("!H",exact(s,2))[0]
        q=exact(s,n)
        assert q[12:]==wire_name(HOSTNAME)+b"\0\1\0\1",q
        if action=="stall":
            assert s.recv(1)==b""
            return {"query":HOSTNAME,"closed":True}
        data=response(q,action)
        packet=struct.pack("!H",len(data))+data
        s.sendall(packet[:1]);s.sendall(packet[1:])
        assert s.recv(1)==b""
        return {"query":HOSTNAME,"closed":True,"answer_bytes":len(data)}

def base(protocol,port,*,resolver=None,hop=None,tls=False,private=True):
    # No exact targets: this must be a genuinely new per-request value.
    d=dict(version=2,protocol=protocol,listenPort=0,timeoutMs=4000,ipv6=True)
    outbound="chosen" if hop else "direct"
    p=dict(cidr=LEFT+"/32",ports=[port],outbound=outbound,privateAddresses=private)
    d["targetPolicy"]=[p]
    if resolver:
        d["dnsResolver"]=dict(ip=HOST,port=endpoint(resolver)[1],timeoutMs=700)
        d["targetPolicy"].append(dict(domainSuffix=DOMAIN,ports=[port],outbound=outbound,
            answerCidrs=[LEFT+"/32"],privateAddresses=private))
    if hop:
        ip,hopport=endpoint(hop)
        spec=dict(name="chosen",ip=ip,port=hopport,remote=True,**credentials())
        if tls:spec.update(tlsName=NAME,tlsCa="good.pem")
        d["socks5Upstreams"]=[spec]
    return d

def connect_request(front,mode,host,port,success=True,code=502):
    c=client(front)
    try:
        if mode=="http":
            auth=f"{host}:{port}"
            c.sendall(request(auth))
            data=b""
            while not data.endswith(b"\r\n\r\n"):
                data+=exact(c,1)
                assert len(data)<2048,data
            assert data.startswith(f"HTTP/1.1 {200 if success else code} ".encode()),data
        else:
            c.sendall(b"\x05\x01\x00");assert exact(c,2)==b"\x05\x00"
            if host==LEFT or host==HOST or host==OTHER:
                c.sendall(numeric(host,port))
            else:
                name=host.encode("ascii");c.sendall(b"\x05\x01\x00\x03"+bytes([len(name)])+name+struct.pack("!H",port))
            reply(c,0 if success else code)
        if not success:closed(c);c.close();return None
        return c
    except BaseException:
        c.close();raise

def transfer(front,origin,mode,host,port):
    with connect_request(front,mode,host,port) as c:
        accepted,_=origin.accept()
        with accepted:
            accepted.settimeout(TIMEOUT)
            c.sendall(PAYLOAD);assert exact(accepted,len(PAYLOAD))==PAYLOAD
            accepted.sendall(ANSWER);assert exact(c,len(ANSWER))==ANSWER
            c.shutdown(socket.SHUT_WR);accepted.shutdown(socket.SHUT_WR)
            assert eof(c)==eof(accepted)==b""

@contextlib.contextmanager
def unique_peer(ip, excluded):
    # Only fixture preparation: never retry a product assertion or bind.
    for _ in range(8):
        with peer(ip) as sock:
            if endpoint(sock)[1] not in excluded:
                yield sock
                return
    raise AssertionError("could not reserve a distinct fixture port")

@contextlib.contextmanager
def paired_targets():
    # Real same-port listeners at all three identities. Only EADDRINUSE
    # while reserving fixture addresses is eligible for bounded reallocation.
    for _ in range(8):
        with contextlib.ExitStack() as stack:
            origin=stack.enter_context(peer(LEFT));port=endpoint(origin)[1]
            try:
                guards=[]
                for ip in (OTHER,HOST):
                    sock=stack.enter_context(socket.socket())
                    sock.bind((ip,port));sock.listen(8);sock.settimeout(TIMEOUT);guards.append(sock)
            except OSError as exc:
                if exc.errno==errno.EADDRINUSE:continue
                raise
            yield origin,guards[0],guards[1]
            return
    raise AssertionError("could not reserve same-port independent loopback targets")

def case(exe,root,mode,action,tls=False,chained=False):
    with paired_targets() as (origin,denied,rebinding),peer(HOST) as resolver,unique_peer(OTHER,{endpoint(resolver)[1]}) as hop:
        port=endpoint(origin)[1]
        d=base(mode,port,resolver=resolver,hop=hop if chained else None,tls=tls)
        if action in ("private-denied","private-dns-denied"):
            for rule in d["targetPolicy"]:rule["privateAddresses"]=False
        if action=="exact-priority":
            # Exact numeric target must remain direct, even when a policy
            # chooses the named outbound for broader numeric/domain input.
            d.update(targets=[key(LEFT,port)],routes={key(LEFT,port):"direct"})
        if action=="exact-conflict":
            d.update(targets=[key(LEFT,port)],routes={key(LEFT,port):"direct"})
        if action=="upstream-self":
            d["targetPolicy"][0].update(cidr=OTHER+"/32",ports=[endpoint(hop)[1]])
        if action=="wildcard":d["targetPolicy"][1]["domainSuffix"]="*"
        if action=="ordered-denial":
            first=copy.deepcopy(d["targetPolicy"][0]);first.update(cidr="127.0.0.0/8",privateAddresses=False)
            d["targetPolicy"].insert(0,first)
        # Prove explicit policy accepts a dynamic matching port but protects
        # the actual loopback listener independently of its configured port.
        if action=="listener-self":
            with unique_peer(HOST,{endpoint(hop)[1]}) as reserve: listen=endpoint(reserve)[1]
            d["listenPort"]=listen
            d["targetPolicy"][0].update(cidr=HOST+"/32",ports=[listen])
        with running(exe,root,d) as (front,p),concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            fd=fd_count(p)
            dns_action=action in ("direct","mixed","rebind","other-owner","cycle","missing-terminal",
                "bad-pointer","too-many","cname","cname-mixed","cname-conflict","stall","exact-conflict","private-dns-denied","wildcard")
            success=action in ("numeric","direct","cname","exact-priority","wildcard")
            use_dns=HOSTNAME if dns_action else LEFT
            if action=="exact-conflict": dns_action=True
            if action=="unknown": use_dns="www.not-p35.test"
            if action=="wrong-port":
                use_dns=HOSTNAME
                port=port+1 if port<65535 else port-1
            if action=="upstream-self":
                use_dns=OTHER;port=endpoint(hop)[1]
            if action=="listener-self":
                use_dns=HOST
                port=front[1]
            dns_event=None
            if dns_action: dns_event=pool.submit(dns_once,resolver,"direct" if action in ("exact-conflict","private-dns-denied","wildcard") else action)
            through=chained and action!="exact-priority"
            worker=None
            if success and through:
                ver=ssl.TLSVersion.TLSv1_3 if tls else None
                worker=pool.submit(hop_server,hop,endpoint(origin),root,ver,"success",True)
            if success: transfer(front,origin,mode,use_dns,port)
            else:
                status=(504 if action=="stall" else 502) if mode=="http" and dns_action else (403 if mode=="http" else (1 if dns_action else 2))
                connect_request(front,mode,use_dns,port,False,status)
            if worker: assert worker.result(timeout=TIMEOUT)["dialed"]
            if dns_event: assert dns_event.result(timeout=TIMEOUT)["closed"]
            no_dial(origin);no_dial(denied);no_dial(rebinding);no_dial(hop);no_dial(resolver)
            assert returned(p,fd)==fd
            recovered=False
            if action in ("stall","cname-mixed"):
                again=pool.submit(dns_once,resolver,"direct")
                retry_hop=None
                if chained:retry_hop=pool.submit(hop_server,hop,endpoint(origin),root,ssl.TLSVersion.TLSv1_3 if tls else None,"success",True)
                transfer(front,origin,mode,HOSTNAME,endpoint(origin)[1])
                assert again.result(timeout=TIMEOUT)["closed"]
                if retry_hop:assert retry_hop.result(timeout=TIMEOUT)["dialed"]
                no_dial(denied);no_dial(rebinding);no_dial(hop);no_dial(resolver)
                assert returned(p,fd)==fd
                recovered=True
            return {"recovered":recovered,"action":action,"protocol":mode,"tls":tls,"chained":through,"dns":dns_action,"fd_before":fd,"fd_after":fd}

def forward_case(exe,root):
    with peer(LEFT) as origin,peer(HOST) as resolver:
        port=endpoint(origin)[1];authority=f"{HOSTNAME}:{port}"
        d=base("http",port,resolver=resolver);d["httpForward"]=True
        body=b"policy daily GET\0\xff"
        with running(exe,root,d) as (front,p),concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            fd=fd_count(p)
            for method in ("GET","HEAD"):
                dns=pool.submit(dns_once,resolver,"cname")
                origin_result=pool.submit(receive_request,origin,http_response(body,head=method=="HEAD"))
                curl_get(root,front[1],f"http://{authority}/policy?x=1",body,head_only=method=="HEAD",label="policy-"+method)
                assert dns.result(timeout=TIMEOUT)["closed"]
                check_origin(origin_result.result(timeout=TIMEOUT)["request"],method,"/policy?x=1",authority)
                assert returned(p,fd)==fd
            no_dial(origin);no_dial(resolver)
        return {"action":"curl-http-forward-get-head","protocol":"http","tls":False,"chained":False,"dns":True,"fd_before":fd,"fd_after":fd}

def configuration(exe,root,tls):
    with peer(LEFT) as origin,peer(HOST) as resolver,unique_peer(OTHER,{endpoint(resolver)[1]}) as hop:
        d=base("http",endpoint(origin)[1],resolver=resolver,hop=hop if tls else None,tls=tls)
        path=root/"preflight.json";write_policy(path,d)
        r=subprocess.run([exe,"--check-config",path],cwd=root,capture_output=True,timeout=TIMEOUT)
        assert (r.returncode,r.stdout,r.stderr)==(0,b"config=ok\n",b""),(r.returncode,r.stdout,r.stderr)
        # Same exact selector may intentionally use disjoint ports.
        good=copy.deepcopy(d);extra=copy.deepcopy(good["targetPolicy"][0])
        extra["ports"]=[80 if endpoint(origin)[1]!=80 else 81]
        good["targetPolicy"].append(extra);write_policy(path,good)
        r=subprocess.run([exe,"--check-config",path],cwd=root,capture_output=True,timeout=TIMEOUT)
        assert (r.returncode,r.stdout,r.stderr)==(0,b"config=ok\n",b"")
        tests=[]
        def invalid(update,marker):
            e=copy.deepcopy(d);update(e);tests.append((e,marker))
        invalid(lambda x:x.update(version=1),"policy-v2-named-only")
        invalid(lambda x:x.update(targetPolicy=[]),"policy-empty")
        invalid(lambda x:x["targetPolicy"][0].update(cidr="127.0.0.3/24"),"policy-cidr")
        invalid(lambda x:x["targetPolicy"][0].update(outbound="missing"),"route-outbound")
        invalid(lambda x:x["targetPolicy"][0].update(ports=[0]),"integer-range")
        invalid(lambda x:x["targetPolicy"][0].update(unknown=True),"unknown-key")
        invalid(lambda x:x["targetPolicy"][1].update(domainSuffix="*example.test"),"policy-domain")
        invalid(lambda x:x["targetPolicy"][1].update(answerCidrs=[LEFT+"/32","2001:db8::/32"]),"policy-answer-family")
        invalid(lambda x:x["targetPolicy"].append(copy.deepcopy(x["targetPolicy"][0])),"policy-duplicate")
        invalid(lambda x:x.pop("dnsResolver"),"dns-config-pair")
        for bad,marker in tests:reject(exe,root,bad,marker)
        no_dial(origin);no_dial(resolver);no_dial(hop)
        return len(tests)

def main():
    ap=argparse.ArgumentParser();ap.add_argument("binary",type=Path);ap.add_argument("--tls",action="store_true");a=ap.parse_args()
    binary=a.binary.resolve();assert binary.is_file()
    with tempfile.TemporaryDirectory(prefix="p35-policy-") as td:
        root=Path(td)
        if a.tls:make_certs(root)
        config_checks=configuration(binary,root,a.tls)
        scenarios=[
            ("http","numeric",False),("socks5","direct",False),("http","cname",True),
            ("http","mixed",False),("http","rebind",False),("http","other-owner",False),
            ("http","cycle",False),("socks5","missing-terminal",False),("http","bad-pointer",False),
            ("http","too-many",False),("socks5","cname-mixed",False),("http","cname-conflict",False),
            ("http","stall",False),("http","private-denied",False),("http","unknown",False),
            ("socks5","wrong-port",False),("http","listener-self",False),
            ("http","upstream-self",True),("socks5","exact-priority",True),("http","exact-conflict",True),
            ("http","private-dns-denied",False),("http","wildcard",False),("http","ordered-denial",False)]
        rows=[]
        for mode,action,chained in scenarios:
            # TLS entry requires at least one named TLS outbound; use a
            # TLS hop for all policies but the denied cases cannot dial it.
            rows.append(case(binary,root,mode,action,a.tls,chained or a.tls))
        if not a.tls:rows.append(forward_case(binary,root))
        print(json.dumps({"status":"passed","binary_sha256":hashlib.sha256(binary.read_bytes()).hexdigest(),
            "checks":len(rows),"config_rejects":config_checks,"tls":a.tls,"cases":rows},sort_keys=True))
if __name__=="__main__":main()
