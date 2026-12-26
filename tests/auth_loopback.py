#!/usr/bin/env python3
"""Synthetic fixture credentials only. Every peer is an owned local loopback socket."""
import argparse
import base64
import concurrent.futures
import contextlib
import http.server
import json
import os
from pathlib import Path
import resource
import selectors
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time

from config_loopback import encoded, rejected_args, setup
from endpoints_loopback import IP2, IP3, BoundHTTPS, hop, resolver, same_port, v2, dns_policy
from dns_loopback import seen
from host_aliases_loopback import addr, dns_certificates, head
from http_forward_loopback import headers_of, receive_request, response, req
from https_loopback import BODY, Handler, HTTPSOrigin
from loopback import HOST, TIMEOUT, exact, listener, no_dial, read_head, socket_to, status
from pressure_loopback import halfclose, wait_shape
from routes_loopback import transfer, wait_events
from socks5_loopback import closed, greet, ipv4, reply
from udp_loopback import roundtrip, silent, udp

# SYNTHETIC FIXTURE ONLY; never put real credentials in these tests or receipts.
USER="fixture-P13-name"
PASSWORD="fixture-P13:fake-password!"
WRONG="fixture-P13-wrong"
CHALLENGE=b'Proxy-Authenticate: Basic realm="yavo-proxy", charset="UTF-8"\r\n'
cases,metrics=[],{}


def checked(label):cases.append(label)


def policy(doc,user=USER,password=PASSWORD):
    return {**doc,"auth":{"username":user,"password":password}}


def header(user=USER,password=PASSWORD):
    return b"Proxy-Authorization: Basic "+base64.b64encode((user+":"+password).encode("utf-8"))+b"\r\n"


def token(raw):
    return b"Proxy-Authorization: Basic "+base64.b64encode(raw)+b"\r\n"


@contextlib.contextmanager
def private_proxy(exe,doc,fd_limit=8):
    with tempfile.TemporaryDirectory(prefix="synthetic-auth-") as tmp:
        path=Path(tmp)/"config.json"
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"wb") as f:f.write(encoded(doc))
        assert path.stat().st_mode&0o777==0o600
        def limits():
            _,hard=resource.getrlimit(resource.RLIMIT_NOFILE)
            resource.setrlimit(resource.RLIMIT_NOFILE,(min(fd_limit,hard) if hard!=resource.RLIM_INFINITY else fd_limit,hard))
        with subprocess.Popen([exe,"--config",str(path)],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE,preexec_fn=limits) as p:
            try:
                with selectors.DefaultSelector() as sel:
                    sel.register(p.stdout,selectors.EVENT_READ);assert sel.select(TIMEOUT)
                line=p.stdout.readline()
                assert line.startswith(b"listen=127.0.0.1:"),line
                port=int(line.split(b":")[1]);yield port,p
                assert p.poll() is None
            finally:
                p.terminate()
                try:out,err=p.communicate(timeout=TIMEOUT)
                except subprocess.TimeoutExpired:p.kill();out,err=p.communicate();raise
                # No request/config credential, even synthetic, is logged.
                assert out==b"" and err==b"",("unexpected runtime logging",len(out),len(err))


def http_denial(port,raw,code):
    with socket_to(port) as c:
        c.sendall(raw)
        response=read_head(c)
        assert response.startswith(f"HTTP/1.1 {code} ".encode()),(code,response)
        assert b"Content-Length: 0\r\n" in response and b"Connection: close\r\n" in response
        if code==407:assert CHALLENGE in response
        else:assert CHALLENGE not in response
        # No credential contents or Basic token echoed in the response.
        assert USER.encode() not in response and PASSWORD.encode() not in response
        closed(c)


def socks_frame(user=USER,password=PASSWORD):
    if isinstance(user,str):user=user.encode("utf-8")
    if isinstance(password,str):password=password.encode("utf-8")
    assert len(user)<=255 and len(password)<=255
    return b"\x01"+bytes([len(user)])+user+bytes([len(password)])+password


def send_fragments(sock,data):
    for b in data:sock.sendall(bytes([b]))


def auth_socks(sock,user=USER,password=PASSWORD,fragmented=False,request=b""):
    greeting=b"\x05\x02\x00\x02"
    if fragmented:send_fragments(sock,greeting)
    else:sock.sendall(greeting)
    assert exact(sock,2)==b"\x05\x02"
    frame=socks_frame(user,password)+request
    if fragmented:send_fragments(sock,frame)
    else:sock.sendall(frame)
    assert exact(sock,2)==b"\x01\x00"


def reject_socks(port,frame,*,half=False,extra=b""):
    with socket_to(port) as c:
        greet(c,b"\x00\x02",b"\x05\x02")
        c.sendall(frame+extra)
        if half:c.shutdown(socket.SHUT_WR)
        assert exact(c,2)==b"\x01\x01"
        closed(c)


def config_denials(exe):
    with listener() as backend,tempfile.TemporaryDirectory(prefix="auth-invalid-") as tmp:
        p=backend.getsockname()[1];root=setup("socks5",[p]);path=Path(tmp)/"config.json"
        invalid=[]
        for value,cause in ((None,"object"),([],"object"),({},"missing-auth-key"),
            ({"username":USER},"missing-auth-key"),({"password":PASSWORD},"missing-auth-key"),
            ({"username":1,"password":PASSWORD},"expected-string"),
            ({"username":USER,"password":False},"expected-string"),
            ({"username":USER,"password":PASSWORD,"extra":1},"unknown-key")):
            invalid.append(({**root,"auth":value},cause))
        for u in ("",USER+":bad","x"*256,"雪"*86,"name\x00","name\n","name\x7f","name\u0085"):
            invalid.append((policy(root,user=u),"auth-username"))
        for pw in ("","x"*256,"雪"*86,"secret\x00","secret\t","secret\x7f","secret\u009f"):
            invalid.append((policy(root,password=pw),"auth-password"))
        for doc,cause in invalid:
            path.write_bytes(encoded(doc));err=rejected_args(exe,["--config",str(path)],cause=cause)
            assert USER not in err and PASSWORD not in err
        good=encoded(policy(root))
        for data in (good[:-1]+b',"\\u0061uth":{}}',
                     good.replace(b'"username":',b'"\\u0075sername":"synthetic-duplicate","username":'),
                     good.replace(b'"password":',b'"pass\\u0077ord":"synthetic-duplicate","password":')):
            assert data!=good;path.write_bytes(data)
            err=rejected_args(exe,["--config",str(path)],cause="duplicate-key")
            assert USER not in err and PASSWORD not in err
        rejected_args(exe,["--upstream-port",str(p),"--password","synthetic-do-not-use"])
        no_dial(backend);metrics["config_denials"]=len(invalid)+3
    checked("strict auth config and decoded duplicates, 1..255 UTF8 bytes/colon/CTL policy, no credential logging or password CLI parameter")


def http_denials(exe):
    with same_port() as (p,a,b,c),hop((IP2,p),[]) as upstream,resolver([],["chain.p9.test"]) as ds:
        doc=policy(dns_policy(v2("http",[(HOST,p),(IP2,p)],hop_port=upstream.server_address[1],chained=[(IP2,p)]),
            ds.server_address[1],{(IP2,p):"chain.p9.test:443"}));doc["httpForward"]=True
        with private_proxy(exe,doc) as (port,proc):
            target="chain.p9.test:443";correct=header()
            rejects=[b"",header(password=WRONG),header(user=WRONG),
                b"Authorization: Basic "+base64.b64encode((USER+":"+PASSWORD).encode())+b"\r\n",
                b"Proxy-Authorization: Bearer invalid\r\n",b"Proxy-Authorization: Basic\r\n",
                b"Proxy-Authorization: Basic ==== \r\n",b"Proxy-Authorization: Basic Zg\r\n",
                b"Proxy-Authorization: Basic Zg===\r\n",b"Proxy-Authorization: Basic Zh==\r\n",
                b"Proxy-Authorization: Basic Zg==AAAA\r\n",b"Proxy-Authorization: Basic Zg==,x\r\n",
                b"Proxy-Authorization: Basic\t"+base64.b64encode((USER+":"+PASSWORD).encode())+b"\r\n",
                b"Proxy-Authorization: Basic -_8=\r\n",token(b"\xff:"+PASSWORD.encode()),
                token(USER.encode()+b":\xff"),token(b"no-colon"),token(b":"+PASSWORD.encode()),
                token(USER.encode()+b":"),token(USER.encode()+b":\0"+PASSWORD.encode()),
                token(b"x"*256+b":"+b"y"*255),b"Proxy-Authorization: Basic "+b"A"*688+b"\r\n",
                correct+header(password=WRONG),correct+correct.lower()]
            for extra in rejects:http_denial(port,head(target,extra=extra),407)
            http_denial(port,head(target,extra=b"Proxy-Authorization: Basic x\x00\r\n"),400)
            http_denial(port,head(target,extra=b"X-Long: "+b"a"*4200+b"\r\n"),431)
            http_denial(port,head("unknown.p13.test:443"),407)
            http_denial(port,head("unknown.p13.test:443",extra=correct),403)
            http_denial(port,head(target,host="other.p13.test:443",extra=correct),403)
            http_denial(port,req("GET","http://chain.p9.test:443/p13","chain.p9.test:443"),407)
            http_denial(port,req("GET","http://chain.p9.test:443/p13","chain.p9.test:443",correct+b"Content-Length: 1\r\n"),400)
            http_denial(port,req("GET","http://chain.p9.test:443/p13","chain.p9.test:443",correct,b"pipeline"),400)
            assert not ds.events and not upstream.events
            for peer in (a,b,c):no_dial(peer)
            wait_shape(proc,4,3)
            metrics["http_denials"]=len(rejects)+8
    checked("HTTP CONNECT and GET authentication/strict Base64/header/Host/method-framing failures before DNS/target/hop, exact407 challenge and no leakage")


def socks_denials(exe):
    with same_port() as (p,a,b,c),hop((IP2,p),[]) as upstream,resolver([],["chain.p9.test"]) as ds:
        doc=policy(dns_policy(v2("socks5",[(HOST,p),(IP2,p)],hop_port=upstream.server_address[1],chained=[(IP2,p)]),
            ds.server_address[1],{(IP2,p):"chain.p9.test:443"}))
        with private_proxy(exe,doc) as (port,proc):
            for methods in (b"\0",b"\x01",b""):
                with socket_to(port) as client:greet(client,methods,b"\5\xff");closed(client)
            pending=addr("chain.p9.test",443)
            frames=[socks_frame(password=WRONG),socks_frame(user=WRONG),socks_frame(user=b"\xff"),
                socks_frame(password=b"\xff"),socks_frame(user=b""),socks_frame(password=b""),
                b"\x02\x01x\x01y",socks_frame(user=b"fixture\0"),socks_frame(password=b"\0")]
            for frame in frames:reject_socks(port,frame,extra=pending)
            for partial in (b"\x01",b"\x01\x04x",b"\x01\x01x",b"\x01\x01x\x04y"):
                reject_socks(port,partial,half=True)
            with socket_to(port) as client:
                auth_socks(client,request=addr("unknown.p13.test",443));reply(client,2);closed(client)
            with socket_to(port) as client:
                auth_socks(client,request=ipv4(p,IP3));reply(client,2);closed(client)
            assert not ds.events and not upstream.events
            for peer in (a,b,c):no_dial(peer)
            wait_shape(proc,4,3)
            metrics["socks_denials"]=3+len(frames)+4+2
    checked("SOCKS5 no-auth downgrade refused, malformed/truncated/wrong RFC1929 frames and coalesced target rejected before DNS/hop, correct auth cannot bypass target whitelist")


def finish_success(c,mode):
    if mode=="http":
        assert status(c)==200
        return None
    raw=exact(c,10)
    assert raw[:4]==b"\x05\0\0\1",raw
    return socket.inet_ntoa(raw[4:8]),struct.unpack("!H",raw[8:])[0]


def tunnel(port,mode,backend,target,*,fragment=False,user=USER,password=PASSWORD,label=b"auth"):
    with socket_to(port) as c:
        if mode=="http":
            data=head(target,extra=header(user,password))
            if fragment:send_fragments(c,data)
            else:c.sendall(data)
        else:
            host,virt=target.rsplit(":",1)
            request=addr(host,int(virt))
            auth_socks(c,user,password,fragmented=fragment,request=request)
        bound=finish_success(c,mode)
        peer,actual=backend.accept()
        with peer:
            if mode=="socks5":assert bound==actual
            transfer(c,peer,label);halfclose(c,peer)
        return {"bound":bound,"actual":actual}


def fragmented_limits(exe):
    # UTF-8 bytes 255 each = RFC1929 maximum, Basic token 684 with padding.
    u="雪"*85
    p="码"*84+":AB"
    assert len(u.encode())==len(p.encode())==255
    assert len(base64.b64encode((u+":"+p).encode()))==684
    for mode in ("http","socks5"):
        with listener() as backend:
            dest=backend.getsockname()[1]
            doc=policy({**setup(mode,[dest]),"hostAliases":{str(dest):"direct.p9.test:443"}},u,p)
            with private_proxy(exe,doc) as (port,proc):
                if mode=="http":
                    http_denial(port,head("direct.p9.test:443",extra=header(u,p+"x")),407)
                with socket_to(port) as client:
                    if mode=="http":
                        # Credential bytes split across actual TCP writes.
                        send_fragments(client,head("direct.p9.test:443",extra=header(u,p)))
                    else:
                        auth_socks(client,u,p,fragmented=True,request=addr("direct.p9.test",443))
                    bound=finish_success(client,mode)
                    peer,actual=backend.accept()
                    with peer:
                        if mode=="socks5":assert bound==actual
                        transfer(client,peer,b"eightbit-UTF8-255");halfclose(client,peer)
                wait_shape(proc,4,3)
                metrics[mode+"_max_bytes"]={"user":255,"password":255,"basic_token":684}
    # Exact bytes, no Unicode normalization; canonically related wrong input fails.
    with listener() as backend:
        dest=backend.getsockname()[1]
        doc=policy({**setup("socks5",[dest]),"hostAliases":{str(dest):"direct.p9.test:443"}},"é","fixture")
        with private_proxy(exe,doc) as (port,proc):
            reject_socks(port,socks_frame("e\u0301","fixture"))
            tunnel(port,"socks5",backend,"direct.p9.test:443",user="é",password="fixture",label=b"exact-utf8")
            wait_shape(proc,4,3)
    checked("both protocols actual fragmented maximum 255+255 UTF8 bytes, Basic 684; exact UTF8 normalization contract, no prefix acceptance")


def lowfd(exe):
    with listener() as backend:
        p=backend.getsockname()[1]
        doc=policy(setup("socks5",[p],ms=1500))
        with private_proxy(exe,doc,fd_limit=7) as (port,proc):
            with socket_to(port) as one:
                auth_socks(one,request=ipv4(p));bound=reply(one,0)
                peer,actual=backend.accept()
                with peer:
                    assert bound==actual;live=wait_shape(proc,6,4)
                    # The second inbound fits, the second outbound does not;
                    # failure releases only the rejected session.
                    with socket_to(port) as two:
                        auth_socks(two,request=ipv4(p));reply(two,1);closed(two)
                    wait_shape(proc,6,4);transfer(one,peer,b"first-still-works")
                    halfclose(one,peer)
            wait_shape(proc,4,3);no_dial(backend)
            with socket_to(port) as client:
                auth_socks(client,request=ipv4(p));bound=reply(client,0)
                peer,actual=backend.accept()
                with peer:assert bound==actual;transfer(client,peer,b"same-process-recovery");halfclose(client,peer)
            after=wait_shape(proc,4,3)
            metrics["lowfd"]={"live":live,"after":after}
    # Partial credential handshake shares original absolute deadline,
    # does not renew on trickled data, and does not dial.
    with listener() as backend:
        p=backend.getsockname()[1];doc=policy(setup("socks5",[p],ms=250))
        with private_proxy(exe,doc,fd_limit=8) as (port,proc):
            start=time.monotonic()
            with socket_to(port) as stalled:
                greet(stalled,b"\x00\x02",b"\x05\x02");stalled.sendall(b"\1\x05a")
                closed(stalled)
            elapsed=(time.monotonic()-start)*1000
            assert 180<=elapsed<=850,elapsed
            no_dial(backend);wait_shape(proc,4,3)
            reject_socks(port,socks_frame(password=WRONG))
            wait_shape(proc,4,3)
            metrics["credential_timeout_ms"]=elapsed
    checked("7 FD authenticated concurrent dial failure recovers without disturbing existing tunnel; partial auth timeout bounded and rejected session reclaimed")


class InspectHandler(Handler):
    def do_GET(self):
        self.server.proxy_header_seen.append(bool(self.headers.get_all("Proxy-Authorization")))
        super().do_GET()


class AuthHTTPS(HTTPSOrigin):
    def __init__(self,ctx,ip,p):
        self.context=ctx;self.requests=[];self.connections=[];self.handshake_errors=[];self.proxy_header_seen=[]
        assert ip in (HOST,IP2)
        http.server.ThreadingHTTPServer.__init__(self,(ip,p),InspectHandler)


@contextlib.contextmanager
def https_pair(root):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(root/"origin.pem",root/"origin.key")
    with AuthHTTPS(ctx,HOST,0) as a,AuthHTTPS(ctx,IP2,a.server_port) as b:
        threads=[threading.Thread(target=s.serve_forever,kwargs={"poll_interval":.01},daemon=True) for s in (a,b)]
        for t in threads:t.start()
        try:yield a.server_port,a,b
        finally:
            for s in (a,b):s.shutdown()
            for t in threads:t.join(TIMEOUT);assert not t.is_alive()


def curl_request(root,mode,port,url,*,credentials=True,bad=False,ca=None,body=None,expected=0,label=""):
    """Fixture credentials passed only to this test client, not proxy CLI; not included in receipt."""
    curl=shutil.which("curl");assert curl
    dest=root/(label+".body");headers=root/(label+".headers")
    link=f"http://{HOST}:{port}" if mode=="http" else f"socks5h://{HOST}:{port}"
    cmd=[curl,"-qfsS","--noproxy","","--proxy",link,"--http1.1","--max-time","8","--connect-timeout","4",
         "--dump-header",str(headers),"--output",str(dest),"--write-out","%{remote_ip}:%{remote_port} %{http_code}",url]
    if ca:
        cmd.extend(["--proto","=https","--cacert",str(root/ca)])
        if mode=="http":cmd.append("--proxytunnel")
    else:cmd.extend(["--proto","=http","-H","Authorization: fixture-origin-only", "-H","X-End: preserved"])
    if credentials:
        cmd.extend(["--proxy-user",USER+":"+(WRONG if bad else PASSWORD)])
        if mode=="http":cmd.append("--proxy-basic")
    result=subprocess.run(cmd,capture_output=True,timeout=TIMEOUT+2)
    received=dest.read_bytes() if dest.exists() else b""
    response_headers=headers.read_bytes() if headers.exists() else b""
    if expected==0:
        assert result.returncode==0 and result.stderr==b"" and received==body
        assert result.stdout==f"{HOST}:{port} 200".encode(),result.stdout
    elif expected==60:
        assert result.returncode==60 and not received and b"certificate" in result.stderr.lower()
    elif mode=="socks5":
        assert result.returncode==97 and not received,result.returncode
    else:
        assert result.returncode in (22,56) and not received,result.returncode
        assert b"407" in result.stderr or b"407" in response_headers
        assert CHALLENGE in response_headers,response_headers
    # Never include actual header tokens or user-pass in a receipt.
    assert USER.encode() not in result.stderr and PASSWORD.encode() not in result.stderr
    import hashlib
    return {"client":mode,"synthetic_fixture":True,"credentials_supplied":credentials,"wrong_fixture":bad,
            "exit":result.returncode,"body_bytes":len(received),"body_sha256":hashlib.sha256(received).hexdigest(),
            "http_status_metadata":result.stdout.decode(),"challenge_seen":CHALLENGE in response_headers}


def real_clients(exe):
    with tempfile.TemporaryDirectory(prefix="p13-synthetic-ca-") as tmp:
        root=Path(tmp);metrics["certificate"]=dns_certificates(root)
        with https_pair(root) as (p,a,b):
            for mode in ("http","socks5"):
                with hop((IP2,p),["success","success"]) as upstream,resolver([(HOST,),(IP2,),(IP2,)],["direct.p9.test","chain.p9.test"]) as ds:
                    doc=policy(dns_policy(v2(mode,[(HOST,p),(IP2,p)],hop_port=upstream.server_address[1],chained=[(IP2,p)]),
                        ds.server_address[1],{(HOST,p):"direct.p9.test:443",(IP2,p):"chain.p9.test:443"}))
                    with private_proxy(exe,doc) as (port,proc):
                        outcomes={}
                        for label,supply,bad in (("missing",False,False),("wrong",True,True)):
                            outcomes[label]=curl_request(root,mode,port,"https://chain.p9.test:443/probe/deny",credentials=supply,bad=bad,ca="good.pem",expected=407,label=f"{mode}-{label}")
                        assert not ds.events and not upstream.events
                        before=(len(a.requests),len(b.requests))
                        for server,name,label in ((a,"direct.p9.test","direct"),(b,"chain.p9.test","chain")):
                            path=f"/probe/p13-{mode}-{label}"
                            outcomes[label]=curl_request(root,mode,port,f"https://{name}:443{path}",ca="good.pem",body=BODY,label=f"{mode}-{label}")
                            assert server.requests[-1]["path"]==path and not server.proxy_header_seen[-1]
                            wait_shape(proc,4,3)
                        outcomes["bad_ca"]=curl_request(root,mode,port,"https://chain.p9.test:443/probe/p13badca",ca="wrong.pem",expected=60,label=f"{mode}-badca")
                        seen(ds,3);wait_events(upstream,2)
                        assert all(e["request_hex"]==ipv4(p,IP2).hex() for e in upstream.events)
                        assert (len(a.requests),len(b.requests))==(before[0]+1,before[1]+1)
                        assert not any(a.proxy_header_seen) and not any(b.proxy_header_seen)
                        wait_shape(proc,4,3)
                        metrics[mode+"_tls"]={"curl":outcomes,"dns":ds.events,"hop":upstream.events,"origin_proxy_header_seen":False}
        with same_port() as (p,a,b,c),hop((IP2,p),["success"]) as upstream,resolver([(HOST,),(IP2,)],["direct.p9.test","chain.p9.test"]) as ds:
            doc=policy(dns_policy(v2("http",[(HOST,p),(IP2,p)],hop_port=upstream.server_address[1],chained=[(IP2,p)]),
                ds.server_address[1],{(HOST,p):"direct.p9.test:80",(IP2,p):"chain.p9.test:80"}));doc["httpForward"]=True
            with private_proxy(exe,doc) as (port,proc),concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                results={}
                for label,supply,bad in (("missing",False,False),("wrong",True,True)):
                    results[label]=curl_request(root,"http",port,"http://chain.p9.test/probe",credentials=supply,bad=bad,expected=407,label=f"plain-{label}")
                assert not ds.events and not upstream.events;no_dial(a);no_dial(b)
                for server,name,label in ((a,"direct.p9.test","direct"),(b,"chain.p9.test","chain")):
                    body=(b"auth-"+label.encode()+b"\0\xff")*100
                    future=pool.submit(receive_request,server,response(body))
                    results[label]=curl_request(root,"http",port,f"http://{name}/p13?q=1",body=body,label=f"plain-{label}")
                    obs=future.result(timeout=TIMEOUT)
                    raw=obs["request"].encode("ascii")
                    line,fields=headers_of(raw)
                    assert line==b"GET /p13?q=1 HTTP/1.1" and fields[b"host"]==[name.encode()]
                    assert b"proxy-authorization" not in fields and fields[b"authorization"]==[b"fixture-origin-only"]
                    assert USER.encode() not in raw and PASSWORD.encode() not in raw and base64.b64encode((USER+":"+PASSWORD).encode()) not in raw
                    wait_shape(proc,4,3)
                seen(ds,2);wait_events(upstream,1);assert upstream.events[0]["request_hex"]==ipv4(p,IP2).hex();no_dial(c)
                metrics["ordinary_http"]={"curl":results,"dns":ds.events,"hop":upstream.events,"origin_proxy_header_seen":False}
    checked("actual curl HTTP CONNECT/SOCKS5h and ordinary HTTP direct/chain auth success, missing/wrong pre-DNS denial, wrong CA fails, no ingress credential at origins/hop")


def udp_auth(exe):
    with udp() as backend,udp() as client,udp() as intruder:
        dest=backend.getsockname()[1];source=client.getsockname()[1]
        doc=policy({**setup("socks5",[dest]),"udpAssociate":True})
        with private_proxy(exe,doc,fd_limit=8) as (port,proc):
            with socket_to(port) as rejected:greet(rejected,b"\0",b"\x05\xff");closed(rejected)
            reject_socks(port,socks_frame(password=WRONG),extra=ipv4(source,cmd=3))
            silent(backend,client)
            with socket_to(port) as control:
                auth_socks(control,request=ipv4(source,cmd=3));front=reply(control,0)
                packet=b"\0\0\0\1"+socket.inet_aton(HOST)+struct.pack("!H",dest)+b"intruder"
                intruder.sendto(packet,front);silent(backend,intruder,delay=.25)
                roundtrip(client,front,backend,b"\0abc",b"\xff\0")
                control.shutdown(socket.SHUT_WR);closed(control)
            wait_shape(proc,4,3)
            metrics["udp"]={"tcp_control_authenticated":True,"declared_source_port_only":True}
    checked("v1 UDP ASSOCIATE requires authenticated TCP control and preserves explicit source endpoint filter, real roundtrip and Drop; no claim of per-packet authentication")


def main(exe):
    config_denials(exe)
    http_denials(exe)
    socks_denials(exe)
    fragmented_limits(exe)
    lowfd(exe)
    real_clients(exe)
    udp_auth(exe)
    print(json.dumps({"status":"passed","checks":len(cases),"cases":cases,"metrics":metrics},sort_keys=True))


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("executable",type=Path)
    main(str(parser.parse_args().executable.resolve(strict=True)))
