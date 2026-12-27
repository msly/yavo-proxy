#!/usr/bin/env python3
"""Actual numeric HTTP CONNECT outbound (clear or verified TLS), private peers only."""
import argparse
import base64
import concurrent.futures
import contextlib
import copy
import hashlib
import json
from pathlib import Path
import select
import socket
import ssl
import subprocess
import tempfile
import time
from loopback import exact, eof, no_dial, request, read_head, TIMEOUT
from native_portable_loopback import HOST, V6, peer, endpoint, key, client, numeric, write_policy, http_error
from socks5_loopback import reply, closed
from upstream_remote_loopback import running, fd_count, returned, credentials, LOGIN, SECRET, PAYLOAD, ANSWER, ended, reject, hop_server
from tls_upstream_loopback import NAME, make_certs
from https_loopback import certificates, origin as https_origin, curl_https
from http_forward_loopback import curl_get, receive_request, response as http_response, check_origin, req, read_to_fin
from target_policy_loopback import LEFT, OTHER, DOMAIN, HOSTNAME, dns_once, unique_peer

GREETING=b"target-first\0\xff"
BASIC=b"Proxy-Authorization: Basic "+base64.b64encode(LOGIN+b":"+SECRET)+b"\r\n"
OK=b"HTTP/1.1 200 Connection Established\r\n\r\n"

def config(mode,target,hop,*,tls=False,auth=True,ms=4000,ca="good.pem",name=NAME):
    target_name=key(*target)
    entry=dict(name="chosen",type="http",ip=hop[0],port=hop[1],remote=True)
    if auth:entry.update(credentials())
    if tls:entry.update(tlsName=name,tlsCa=ca)
    return dict(version=2,protocol=mode,listenPort=0,timeoutMs=ms,ipv6=True,
                targets=[target_name],routes={target_name:"chosen"},outbounds=[entry])

@contextlib.contextmanager
def upstream(listener,root,version,untrusted=False):
    raw,_=listener.accept()
    with raw:
        raw.settimeout(TIMEOUT)
        if version:
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version=ctx.maximum_version=version
            ctx.load_cert_chain(root/"valid.pem",root/"valid.key")
            seen=[]
            ctx.set_servername_callback(lambda _,host,__ :seen.append(host))
            try:active=ctx.wrap_socket(raw,server_side=True,suppress_ragged_eofs=False)
            except ssl.SSLError:
                assert untrusted
                assert seen
                yield None
                return
            assert not untrusted and seen==[NAME],seen
            with active:yield active
        else:yield raw

def exact_connect(active,target,auth):
    name=key(*target).encode("ascii")
    expected=b"CONNECT "+name+b" HTTP/1.1\r\nHost: "+name+b"\r\n"+(BASIC if auth else b"")+b"\r\n"
    got=read_head(active)
    assert got==expected,(got,expected)
    return hashlib.sha256(got).hexdigest()

def success_peer(hop,target,root,version,auth,nonstandard=False):
    with upstream(hop,root,version) as active:
        h=exact_connect(active,target,auth)
        with socket.create_connection(target,timeout=TIMEOUT) as back:
            # Independent actual target speaks before the downstream client.
            greeting=exact(back,len(GREETING));assert greeting==GREETING
            # RFC9110/9112: on successful CONNECT these fields must not
            # determine response-body length or hide coalesced tunnel data.
            head=(b"HTTP/1.0 201 Tunnel\r\nContent-Length: 999999\r\nTransfer-Encoding: chunked\r\n\r\n"
                  if nonstandard else OK)
            active.sendall(head+greeting)
            data=exact(active,len(PAYLOAD));assert data==PAYLOAD;back.sendall(data)
            answer=exact(back,len(ANSWER));assert answer==ANSWER;active.sendall(answer)
            assert active.recv(1)==b""
            back.shutdown(socket.SHUT_WR);assert eof(back)==b""
            if version:
                plain=active.unwrap();plain.close()
            else:active.shutdown(socket.SHUT_WR)
    return {"request_sha256":h,"bytes":[len(data),len(answer)],"actual_tls":bool(version),"close_notify":bool(version)}

def raw_exchange(front,origin,authority,*,early=True):
    with client(front) as c:
        c.sendall(request(authority)+(PAYLOAD if early else b""))
        backend,_=origin.accept()
        with backend:
            backend.settimeout(TIMEOUT);backend.sendall(GREETING)
            assert read_head(c).startswith(b"HTTP/1.1 200 ")
            assert exact(c,len(GREETING))==GREETING
            if not early:c.sendall(PAYLOAD)
            assert exact(backend,len(PAYLOAD))==PAYLOAD
            backend.sendall(ANSWER);assert exact(c,len(ANSWER))==ANSWER
            c.shutdown(socket.SHUT_WR);backend.shutdown(socket.SHUT_WR)
            assert eof(c)==eof(backend)==b""

def raw_case(exe,root,version,target_ip=LEFT,auth=True,dynamic=False):
    with peer(target_ip) as origin,unique_peer(OTHER,{endpoint(origin)[1]}) as hop,unique_peer(HOST,{endpoint(hop)[1],endpoint(origin)[1]}) as resolver:
        target=endpoint(origin);d=config("http",target,endpoint(hop),tls=bool(version),auth=auth)
        authority=key(*target)
        if dynamic:
            assert target_ip==LEFT
            del d["targets"];del d["routes"]
            d["targetPolicy"]=[dict(domainSuffix=DOMAIN,ports=[target[1]],answerCidrs=[LEFT+"/32"],outbound="chosen",privateAddresses=True)]
            d["dnsResolver"]=dict(ip=HOST,port=endpoint(resolver)[1],timeoutMs=1000)
            authority=f"{HOSTNAME}:{target[1]}"
        with running(exe,root,d) as (front,p),concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            fd=fd_count(p);resolver_work=None
            if dynamic:resolver_work=pool.submit(dns_once,resolver,"cname")
            work=pool.submit(success_peer,hop,target,root,version,auth,target_ip==V6)
            raw_exchange(front,origin,authority)
            result=work.result(timeout=TIMEOUT)
            if resolver_work:assert resolver_work.result(timeout=TIMEOUT)["closed"]
            no_dial(origin);no_dial(hop);no_dial(resolver);assert returned(p,fd)==fd
            return {"fd_before":fd,"fd_after":fd,"dynamic":dynamic,**result}

def fail_peer(hop,target,root,version,action,auth=True):
    with upstream(hop,root,version,untrusted=action=="tls-untrusted") as active:
        if active is None:return {"zero_http":True}
        h=exact_connect(active,target,auth)
        if action=="stall":
            ended(active);return {"request_sha256":h}
        frames={"auth407":b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=fixture\r\n\r\n",
            "redirect302":b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/never\r\n\r\n",
            "interim100":b"HTTP/1.1 100 Continue\r\n\r\n"+OK,
            "malformed":b"HTTP/1.1 200 OK\r\nno-colon\r\n\r\n",
            "too-long":b"HTTP/1.1 200 OK\r\nX: "+b"a"*16384,
            "truncated":b"HTTP/1.1 200 OK\r\nX: incomplete"}
        try:active.sendall(frames[action])
        except (BrokenPipeError,ConnectionResetError,ssl.SSLError):
            assert action=="too-long"
        if action=="truncated":
            if version:
                # Deliberately truncated TLS tunnel; never interpreted as
                # successful CONNECT or fabricated EOF.
                return {"request_sha256":h}
            active.shutdown(socket.SHUT_WR)
        try:ended(active)
        except ConnectionResetError:
            # A refused overlong head/extra interim suffix can leave unread
            # input; Linux then legitimately resets that rejected socket.
            # Do not accept resets on successful or other denied cases.
            assert action in ("too-long","interim100"),action
        return {"request_sha256":h}

def failure(exe,root,version,action,*,ca="good.pem",name=NAME):
    with peer(LEFT) as origin,unique_peer(OTHER,{endpoint(origin)[1]}) as hop:
        target=endpoint(origin);d=config("http",target,endpoint(hop),tls=bool(version),ms=700 if action=="stall" else 4000,ca=ca,name=name)
        with running(exe,root,d) as (front,p),concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            fd=fd_count(p);task=pool.submit(fail_peer,hop,target,root,version,"tls-untrusted" if action.startswith("tls-") else action)
            t=time.monotonic();http_error(front,request(key(*target)),504 if action=="stall" else 502)
            elapsed=time.monotonic()-t
            result=task.result(timeout=TIMEOUT);no_dial(origin);no_dial(hop);assert returned(p,fd)==fd
            if action=="stall":assert .45<=elapsed<4
            if action in ("auth407","stall"):
                worker=pool.submit(success_peer,hop,target,root,version,True)
                raw_exchange(front,origin,key(*target))
                worker.result(timeout=TIMEOUT);assert returned(p,fd)==fd
                result["recovered"]=True
            return {"fd_before":fd,"fd_after":fd,"no_fallback":True,**result}

def bridge(active,back,tls):
    # Both SSL operations are on this one fixture thread.
    wait=time.monotonic()+10
    readers=[active,back]
    while readers:
        assert time.monotonic()<wait
        ready=[active] if active in readers and tls and active.pending() else select.select(readers,[],[],.1)[0]
        for src in ready:
            dst=back if src is active else active
            try:part=src.recv(16384)
            except (ConnectionResetError,ssl.SSLEOFError):part=b""
            if part:
                try:dst.sendall(part)
                except (BrokenPipeError,ConnectionResetError,ssl.SSLError):return
            else:
                readers.remove(src)
                if dst is active and tls:
                    # Real close_notify after target FIN; handshake waits for
                    # the proxy's corresponding shutdown.
                    try:plain=active.unwrap();plain.close()
                    except (ssl.SSLError,OSError):pass
                    return
                try:dst.shutdown(socket.SHUT_WR)
                except OSError:pass

def curl_hop(hop,target,root,version):
    with upstream(hop,root,version) as active:
        exact_connect(active,target,True)
        with socket.create_connection(target,timeout=TIMEOUT) as back:
            active.sendall(OK);bridge(active,back,bool(version))
    return True

def real_https(exe,root,version):
    trust=root/"origin-ca";trust.mkdir();certificates(trust)
    with https_origin(trust) as origin,unique_peer(OTHER,{origin.server_port}) as hop:
        target=(HOST,origin.server_port)
        d=config("http",target,endpoint(hop),tls=bool(version))
        with running(exe,root,d) as (front,p),concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            fd=fd_count(p);rows=[]
            for ca,code in (("good.pem",0),("wrong.pem",60)):
                worker=pool.submit(curl_hop,hop,target,root,version)
                rows.append(curl_https(trust,"http",front[1],target[1],"/probe/http-hop-"+str(code),ca,expected=code))
                assert worker.result(timeout=TIMEOUT);assert returned(p,fd)==fd
            assert len(origin.requests)==1 and origin.requests[0]["path"]=="/probe/http-hop-0"
            assert len(origin.connections)==2 and len(origin.handshake_errors)==1
            no_dial(hop)
            return {"fd_before":fd,"fd_after":fd,"actual_curl":[row["exit"] for row in rows],"verified_origin_requests":1}

def forward_hop(hop,target,root):
    with upstream(hop,root,None) as active:
        exact_connect(active,target,True)
        with socket.create_connection(target,timeout=TIMEOUT) as back:
            active.sendall(OK)
            raw=read_to_fin(active);back.sendall(raw);back.shutdown(socket.SHUT_WR)
            while True:
                part=back.recv(16384)
                if not part:break
                active.sendall(part)
            active.shutdown(socket.SHUT_WR)
    return True

def real_forward(exe,root,version):
    with peer(LEFT) as origin,unique_peer(OTHER,{endpoint(origin)[1]}) as hop:
        target=endpoint(origin);authority=key(*target)
        d=config("http",target,endpoint(hop),tls=bool(version));d["httpForward"]=True
        with running(exe,root,d) as (front,p),concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            fd=fd_count(p)
            if version:
                http_error(front,req("GET",f"http://{authority}/probe",authority),405)
                no_dial(origin);no_dial(hop);return {"fd_before":fd,"fd_after":returned(p,fd),"tls_forward_explicitly_rejected":True}
            data=b"actual ordinary forward\0\xff"
            for method in ("GET","HEAD"):
                hop_work=pool.submit(forward_hop,hop,target,root)
                origin_work=pool.submit(receive_request,origin,http_response(data,head=method=="HEAD"))
                curl_get(root,front[1],f"http://{authority}/probe?x=1",data,head_only=method=="HEAD",label="http-hop-"+method)
                assert hop_work.result(timeout=TIMEOUT)
                check_origin(origin_work.result(timeout=TIMEOUT)["request"],method,"/probe?x=1",authority)
                assert returned(p,fd)==fd
            no_dial(origin);no_dial(hop)
            return {"fd_before":fd,"fd_after":fd,"curl_get_head":True}

def socks_tun_refusal(exe,root,version):
    with peer(LEFT) as origin,unique_peer(OTHER,{endpoint(origin)[1]}) as hop:
        target=endpoint(origin);d=config("socks5",target,endpoint(hop),tls=bool(version))
        with running(exe,root,d) as (front,p):
            fd=fd_count(p)
            with client(front) as c:
                c.sendall(b"\x05\x01\0");assert exact(c,2)==b"\x05\0"
                c.sendall(numeric(*target));reply(c,7);closed(c)
            no_dial(origin);no_dial(hop);assert returned(p,fd)==fd
        path=root/"tun-http-refusal.json";write_policy(path,d)
        r=subprocess.run([exe,"--tun-ingress",path,"--tcp-only"],cwd=root,capture_output=True,timeout=TIMEOUT)
        assert r.returncode==2 and not r.stdout and b"HTTP CONNECT outbounds" in r.stderr,(r.returncode,r.stdout,r.stderr)
        no_dial(origin);no_dial(hop)
        return {"fd_before":fd,"fd_after":fd,"socks_rep7":True,"no_hop_or_target_dial":True,"tun_refused":True}

def typed_socks_compat(exe,root,version):
    # One typed SOCKS hop plus one HTTP hop in the same normalized plan.
    with peer(LEFT) as origin,peer(LEFT) as other,unique_peer(OTHER,{endpoint(origin)[1],endpoint(other)[1]}) as hop,unique_peer(OTHER,{endpoint(hop)[1],endpoint(origin)[1],endpoint(other)[1]}) as s5:
        target=endpoint(origin);d=config("http",target,endpoint(hop),tls=bool(version))
        o=key(*endpoint(other));d["targets"].append(o);d["routes"][o]="second"
        d["outbounds"].append(dict(name="second",type="socks5",ip=OTHER,port=endpoint(s5)[1],remote=True,**credentials()))
        with running(exe,root,d) as (front,p),concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            fd=fd_count(p)
            work=pool.submit(hop_server,s5,endpoint(other),root,None,"success",True)
            with client(front) as c:
                c.sendall(request(o));assert read_head(c).startswith(b"HTTP/1.1 200 ")
                b,_=other.accept()
                with b:
                    b.settimeout(TIMEOUT);c.sendall(PAYLOAD);assert exact(b,len(PAYLOAD))==PAYLOAD
                    b.sendall(ANSWER);assert exact(c,len(ANSWER))==ANSWER
                    c.shutdown(socket.SHUT_WR);b.shutdown(socket.SHUT_WR);assert eof(c)==eof(b)==b""
            assert work.result(timeout=TIMEOUT)["dialed"];no_dial(hop);no_dial(origin)
            assert returned(p,fd)==fd
            return {"fd_before":fd,"fd_after":fd,"typed_socks_actual":True}

def config_tests(exe,root,version):
    with peer(LEFT) as origin,unique_peer(OTHER,{endpoint(origin)[1]}) as hop:
        d=config("http",endpoint(origin),endpoint(hop),tls=bool(version))
        path=root/"preflight.json";write_policy(path,d)
        q=subprocess.run([exe,"--check-config",path],cwd=root,capture_output=True,timeout=TIMEOUT)
        assert (q.returncode,q.stdout,q.stderr)==(0,b"config=ok\n",b""),(q.returncode,q.stderr)
        rows=[]
        def invalid(fn,marker):
            e=copy.deepcopy(d);fn(e);rows.append((e,marker))
        invalid(lambda x:x.update(socks5Upstreams=x["outbounds"]),"outbounds-exclusive-v2")
        invalid(lambda x:x["outbounds"][0].pop("type"),"outbound-type")
        invalid(lambda x:x["outbounds"][0].update(type="shadowsocks"),"outbound-type")
        invalid(lambda x:x["outbounds"][0].update(remote=False),"upstream-ip")
        invalid(lambda x:x["outbounds"][0].pop("password"),"upstream-auth-pair")
        invalid(lambda x:x["outbounds"][0].update(type="http",headers={"Host":"not allowed"}),"depth")
        invalid(lambda x:x["outbounds"][0].update(path="/not-allowed"),"unknown-key")
        invalid(lambda x:x["outbounds"].append(copy.deepcopy(x["outbounds"][0])),"duplicate-upstream-name")
        invalid(lambda x:x["outbounds"][0].update(ip="upstream.example.test"),"upstream-ip")
        if version:invalid(lambda x:x["outbounds"][0].pop("tlsName"),"upstream-tls-pair")
        for bad,marker in rows:reject(exe,root,bad,marker)
        no_dial(origin);no_dial(hop);return len(rows)

def main():
    ap=argparse.ArgumentParser();ap.add_argument("binary",type=Path);ap.add_argument("--tls",action="store_true");a=ap.parse_args()
    binary=a.binary.resolve()
    with tempfile.TemporaryDirectory(prefix="p36-http-outbound-") as td:
        root=Path(td)
        if a.tls:make_certs(root)
        version=ssl.TLSVersion.TLSv1_3 if a.tls else None
        configs=config_tests(binary,root,version)
        rows=[]
        def add(label,fn,*args,**kwargs):
            result=fn(binary,root,*args,**kwargs);rows.append({"label":label,**result})
        add("raw-ipv4-auth-early",raw_case,version)
        add("raw-ipv6-noauth-cl-te",raw_case,ssl.TLSVersion.TLSv1_2 if a.tls else None,V6,False)
        add("dynamic-cname-numeric-wire",raw_case,version,LEFT,True,True)
        add("real-https-curl-ca",real_https,version)
        add("ordinary-get-head",real_forward,version)
        for action in ("auth407","redirect302","interim100","malformed","too-long","truncated","stall"):
            add(action,failure,version,action)
        if a.tls:
            add("tls-wrong-ca",failure,version,"tls-wrong-ca",ca="wrong.pem")
            add("tls-wrong-san",failure,version,"tls-wrong-san",name="wrong.p36.test")
        add("socks-and-tun-refusal",socks_tun_refusal,version)
        add("typed-socks-compatible",typed_socks_compat,version)
        print(json.dumps({"status":"passed","tls":a.tls,"binary_sha256":hashlib.sha256(binary.read_bytes()).hexdigest(),
            "checks":len(rows),"config_rejects":configs,"cases":rows},sort_keys=True))
if __name__=="__main__":main()
