#!/usr/bin/env python3
"""Opt-in HTTP/1.1 absolute-form GET/HEAD; local raw origins and actual curl."""
import argparse
import concurrent.futures
import contextlib
import hashlib
import json
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import time

from config_loopback import encoded,rejected_args,setup
from host_aliases_loopback import named
from loopback import HOST,TIMEOUT,eof,exact,listener,no_dial,proxy,read_head,request,socket_to,status
from pressure_loopback import wait_shape
from routes_loopback import configured,hop,wait_events
from sessions_loopback import configured_proxy
from socks5_loopback import closed,ipv4

cases=[]
metrics={}
BODY=b"ordinary HTTP forwarding\x00\xff\r\n"+ "雪".encode()
LARGE=hashlib.shake_256(b"P10 exact long body").digest(2*1024*1024+123)


def checked(label): cases.append(label)


def opt(doc): return {**doc,"httpForward":True}


def req(method,uri,host,headers=b"",tail=b""):
    if isinstance(uri,str):uri=uri.encode("ascii")
    if isinstance(host,str):host=host.encode("ascii")
    return method.encode()+b" "+uri+b" HTTP/1.1\r\nHost: "+host+b"\r\n"+headers+b"\r\n"+tail


def read_to_fin(peer):
    peer.settimeout(TIMEOUT)
    got=bytearray()
    while True:
        part=peer.recv(2048)
        if not part:break
        got.extend(part)
        assert len(got)<=8192,("unexpected forwarded request/body",len(got))
    assert bytes(got).endswith(b"\r\n\r\n"),bytes(got)
    assert bytes(got).count(b"\r\n\r\n")==1
    return bytes(got)


def headers_of(raw):
    line,*fields=raw[:-4].split(b"\r\n")
    out={}
    for field in fields:
        k,v=field.split(b":",1);out.setdefault(k.lower(),[]).append(v.strip())
    return line,out


def denied(port,raw,code,enabled=True):
    with socket_to(port) as c:
        c.sendall(raw)
        response=read_head(c)
        assert response.startswith(f"HTTP/1.1 {code} ".encode()),(raw[:120],response,code)
        assert b"Content-Length: 0\r\n" in response and b"Connection: close\r\n" in response
        if code==405:
            assert (b"Allow: CONNECT, GET, HEAD\r\n" if enabled else b"Allow: CONNECT\r\n") in response
        closed(c)


def config_and_default(exe):
    with listener() as a, socket.socket() as busy,tempfile.TemporaryDirectory(prefix="p10-policy-") as tmp:
        target=a.getsockname()[1]
        busy.bind((HOST,0))
        path=Path(tmp)/"config.json"
        base=setup("http",[target],listen=busy.getsockname()[1])
        results={}
        for value in (1,None,"true",[],{}):
            path.write_bytes(encoded({**base,"httpForward":value}))
            results[repr(value)]=rejected_args(exe,["--config",str(path)],cause="expected-bool")
        path.write_bytes(encoded({**base,"protocol":"socks5","httpForward":True}))
        results["SOCKS enabling"]=rejected_args(exe,["--config",str(path)],cause="http-forward-protocol")
        raw=encoded(base)[:-1]+b',"httpForward":true,"http\\u0046orward":false}'
        path.write_bytes(raw);results["escaped duplicate"]=rejected_args(exe,["--config",str(path)],cause="duplicate-key")
        rejected_args(exe,["--upstream-port",str(target),"--http-forward"])
        for doc in (setup("http",[target]),{**setup("http",[target]),"httpForward":False}):
            with configured_proxy(exe,doc) as (port,p):
                for method in ("GET","HEAD"):denied(port,req(method,f"http://{HOST}:{target}/",f"{HOST}:{target}"),405,False)
                wait_shape(p,4,3)
        # Explicit opt-in does not replace or reinterpret CONNECT.
        with configured_proxy(exe,opt(setup("http",[target]))) as (port,p),socket_to(port) as c:
            c.sendall(request(f"{HOST}:{target}"))
            assert status(c)==200
            peer,_=a.accept()
            with peer:
                c.sendall(BODY);assert exact(peer,len(BODY))==BODY
                peer.sendall(b"connect-preserved");assert exact(c,17)==b"connect-preserved"
                c.shutdown(socket.SHUT_WR);peer.shutdown(socket.SHUT_WR)
                closed(c);closed(peer)
            wait_shape(p,4,3)
        no_dial(a);metrics["config"]=results
    checked("7 strict config refusals, unknown CLI, old GET/HEAD default405, opt-in CONNECT unchanged")


def request_rejections(exe):
    with listener() as backend,listener() as forbidden:
        target=backend.getsockname()[1]; denied_port=forbidden.getsockname()[1]
        key="docs.p10.test"
        doc=opt(named(setup("http",[target]),{target:key+":80"}))
        uri=f"http://{key}/x"; host=key
        bad=[]
        def add(label,raw,code=400):bad.append((label,raw,code))
        for method in ("POST","PUT","PATCH","DELETE","OPTIONS","TRACE"):
            add(method,req(method,uri,host,b"Content-Length: 5\r\n",b"hello"),405)
        for label,target_uri in [
            ("origin form","/x"),("https","https://"+key+"/"),("no authority","http:///x"),("userinfo","http://user@"+key+"/"),
            ("fragment",uri+"#frag"),("empty port",f"http://{key}:/x"),("leading zero port",f"http://{key}:080/x"),
            ("zero port",f"http://{key}:0/x"),("overflow port",f"http://{key}:65536/x"),
            ("extra colon",f"http://{key}:80:80/x"),("backslash",uri+"\\evil"),("bad percent",uri+"%GG"),
            ("short percent",uri+"%0"),("encoded CRLF",uri+"%0d%0A"),("encoded NUL",uri+"%00"),
            ("encoded backslash",uri+"%5c"),("network path",f"http://{key}//other.test/path"),
            ("raw control",b"http://docs.p10.test/a\x00b"),("raw newline",b"http://docs.p10.test/a\nb")]:
            add(label,req("GET",target_uri,host))
        for label,target_uri,header in [
            ("unknown host",f"http://unknown.p10.invalid:{target}/",f"unknown.p10.invalid:{target}"),
            ("denied numeric",f"http://{HOST}:{denied_port}/",f"{HOST}:{denied_port}"),
            ("wrong virtual port",f"http://{key}:{target}/",f"{key}:{target}"),
            ("Host another name",uri,"other.p10.test"),("Host numeric same actual",uri,f"{HOST}:{target}"),
            ("Host wrong port",uri,f"{key}:81"),("numeric impostor",f"http://127.1:{target}/",f"127.1:{target}")]:
            add(label,req("GET",target_uri,header),403)
        for label,fields in [
            ("duplicate Host",b"Host: docs.p10.test\r\n"),("folded",b" X: folded\r\n"),
            ("whitespace before colon",b"X : a\r\n"),("bare LF",b"X: a\nY: b\r\n"),
            ("CL nonzero",b"Content-Length: 1\r\n"),("CL comma",b"Content-Length: 0,0\r\n"),
            ("CL noncanonical",b"Content-Length: 00\r\n"),("CL duplicate",b"Content-Length: 0\r\ncontent-length: 0\r\n"),
            ("TE",b"Transfer-Encoding: chunked\r\n"),("CL+TE",b"Content-Length: 0\r\nTransfer-Encoding: chunked\r\n"),
            ("nominated CL",b"Connection: Content-Length\r\nContent-Length: 1\r\n"),
            ("nominated TE",b"Connection: transfer-encoding\r\nTransfer-Encoding: chunked\r\n"),
            ("nominated Host",b"Connection: HOST\r\n"),("nominated Expect",b"Connection: expect\r\n"),
            ("Expect",b"Expect: 100-continue\r\n"),("empty option",b"Connection: close,,keep-alive\r\n"),
            ("bad option",b"Connection: \"X-Hop\"\r\n"),("proxy nomination",b"Proxy-Connection: Content-Length\r\n")]:
            add(label,req("GET",uri,host,fields))
        add("missing Host",f"GET {uri} HTTP/1.1\r\nX: a\r\n\r\n".encode())
        add("coalesced pipeline",req("GET",uri,host,tail=b"GET /second HTTP/1.1\r\n\r\n"))
        add("coalesced body",req("HEAD",uri,host,b"Content-Length: 0\r\n",b"body"))
        add("129 fields",req("GET",uri,host,b"X: a\r\n"*129),431)
        add("oversize head",req("GET",uri,host,b"X: "+b"a"*4096+b"\r\n"),431)
        with configured_proxy(exe,doc) as (port,p):
            for label,raw,code in bad:
                try:denied(port,raw,code)
                except AssertionError as e:raise AssertionError(label,e) from e
            no_dial(backend);no_dial(forbidden)
            wait_shape(p,4,3)
            metrics["request_denials"]={label:code for label,_,code in bad}
    checked(f"{len(bad)} method/absolute URI/Host/header/framing/smuggling denials before numeric dial")


def receive_request(listener_,response, *, pause=0, expected=None):
    peer,remote=listener_.accept()
    with peer:
        got=read_to_fin(peer)
        if expected is not None:assert got==expected,(got,expected)
        # Deliberately split response head and body across several writes.
        for start in range(0,len(response),15001):
            peer.sendall(response[start:start+15001])
            if start==0 and len(response)>15001:time.sleep(.015)
        if pause:time.sleep(pause)
        try:peer.shutdown(socket.SHUT_WR)
        except OSError:pass
    return {"request":got.decode("ascii"),"peer":remote,"response_sha256":hashlib.sha256(response).hexdigest()}


def response(body, *, head=False):
    return (b"HTTP/1.1 200 OK\r\nContent-Length: "+str(len(body)).encode()+b"\r\n"
            b"X-Origin-Hop: drop\r\nConnection: keep-alive, X-Origin-Hop\r\nProxy-Authenticate: Basic realm=test\r\n"
            b"Keep-Alive: timeout=30\r\nX-Origin-End: stay\r\n\r\n"+(b"" if head else body))


def forwarded_head(body):
    return b"HTTP/1.1 200 OK\r\nContent-Length: "+str(len(body)).encode()+b"\r\nX-Origin-End: stay\r\nVia: 1.1 yavo-proxy\r\nConnection: close\r\n\r\n"


def curl_get(root,port,url,body, *, head_only=False,label):
    curl=shutil.which("curl");assert curl
    hdr=root/(label+".headers");out=root/(label+".body")
    args=[curl,"-qfsS","--noproxy","","--proxy",f"http://{HOST}:{port}","--proto","=http","--http1.1","--path-as-is",
          "--max-time","10","--connect-timeout","4",
          "-H","Connection: keep-alive, X-Hide","-H","X-Hide: private-hop",
          "--proxy-header","Proxy-Authorization: Basic fixture-not-a-secret",
          "-H","Proxy-Connection: X-Other","-H","X-Other: hidden","-H","Keep-Alive: timeout=9",
          "-H","TE: trailers","-H","Trailer: X-Trailer","-H","Upgrade: test",
          "-H","X-End: preserved","-H","Authorization: fixture-e2e","-H","Content-Length: 0",
          "--dump-header",str(hdr),"--output","/dev/null" if head_only else str(out),
          "--write-out","%{remote_ip}:%{remote_port} %{http_code}",url]
    if head_only:args.insert(2,"--head")
    start=time.monotonic()
    r=subprocess.run(args,capture_output=True,timeout=12)
    assert r.returncode==0 and r.stderr==b"" and r.stdout==f"{HOST}:{port} 200".encode(),(args,r.returncode,r.stderr,r.stdout)
    assert hdr.read_bytes()==forwarded_head(body),hdr.read_bytes()
    if not head_only:assert out.read_bytes()==body
    return {"command":args,"exit":r.returncode,"metadata":r.stdout.decode(),"body_bytes":0 if head_only else len(body),
            "sha256":hashlib.sha256(b"" if head_only else out.read_bytes()).hexdigest(),"elapsed_ms":(time.monotonic()-start)*1000}


def check_origin(raw,method,path,authority):
    line,fields=headers_of(raw.encode("ascii"))
    assert line==f"{method} {path} HTTP/1.1".encode(),line
    assert fields[b"host"]==[authority.encode()]
    assert fields[b"x-end"]==[b"preserved"] and fields[b"authorization"]==[b"fixture-e2e"]
    assert fields[b"connection"]==[b"close"] and fields[b"via"]==[b"1.1 yavo-proxy"]
    for key in (b"x-hide",b"x-other",b"proxy-authorization",b"proxy-connection",b"keep-alive",b"te",b"trailer",b"upgrade",b"content-length"):
        assert key not in fields,(key,fields)


def actual_curl(exe):
    with tempfile.TemporaryDirectory(prefix="p10-http-curl-") as tmp,listener() as a,listener() as b,hop(b.getsockname()[1],["success","success"]) as upstream:
        root=Path(tmp);pa,pb=a.getsockname()[1],b.getsockname()[1]
        doc=opt(named(configured("http",pa,pb,upstream.server_address[1],ms=9000),{pb:"docs.p10.test:80"}))
        with configured_proxy(exe,doc,fd_limit=8) as (port,p),concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            results={}
            for server,name,path,body,head_only,label in (
                (a,f"{HOST}:{pa}","/direct%2Fcase?q=%20+&v=1",BODY,False,"direct"),
                (b,"docs.p10.test","/long?x=1&x=2",LARGE,False,"chain-long"),
                (a,f"{HOST}:{pa}","/empty",b"",False,"empty"),
                (b,"docs.p10.test","/head?m=n",BODY,True,"head"),
            ):
                future=pool.submit(receive_request,server,response(body,head=head_only))
                result=curl_get(root,port,f"http://{name}{path}",body,head_only=head_only,label=label)
                observed=future.result(timeout=TIMEOUT)
                check_origin(observed["request"],"HEAD" if head_only else "GET",path,name)
                if server is b:
                    wait_events(upstream,1 if label=="chain-long" else 2)
                    event=upstream.events[-1]
                    assert event["request_hex"]==ipv4(pb).hex()
                    assert tuple(event["actual_bound"])==observed["peer"]
                results[label]={"curl":result,"origin":observed}
                wait_shape(p,4,3)
            assert len(upstream.events)==2
            metrics["curl"]={"cases":results,"upstream":upstream.events}
    checked("actual curl plain HTTP GET and HEAD, direct numeric/alias via actual SOCKS hop, path/query/Host and both header filters, empty and >2MiB byte-exact bodies")


def delayed_pipeline(exe):
    with listener() as a,listener() as b,hop(b.getsockname()[1],["success"]) as upstream:
        pa,pb=a.getsockname()[1],b.getsockname()[1]
        doc=opt(named(configured("http",pa,pb,upstream.server_address[1],ms=6000),{pb:"chain.p10.test:80"}))
        with configured_proxy(exe,doc,fd_limit=8) as (port,p),contextlib.ExitStack() as stack:
            base=wait_shape(p,4,3)
            clients=[];peers=[]
            for server,authority in ((a,f"{HOST}:{pa}"),(b,"chain.p10.test")):
                c=stack.enter_context(socket_to(port));c.sendall(req("GET",f"http://{authority}/single",authority))
                peer,remote=server.accept();peer=stack.enter_context(peer);peer.settimeout(TIMEOUT)
                got=read_to_fin(peer)
                assert got==f"GET /single HTTP/1.1\r\nHost: {authority}\r\nVia: 1.1 yavo-proxy\r\nConnection: close\r\n\r\n".encode(),got
                clients.append(c);peers.append((peer,remote,got))
            live=wait_shape(p,8,3)
            # Pipelined content arrives only after the single reconstructed
            # request AND its FIN were independently observed by origins.
            for c in clients:c.sendall(b"GET /second HTTP/1.1\r\nHost: forbidden\r\n\r\nopaque-body")
            for (peer,_,got),c in zip(peers,clients):
                assert peer.recv(1)==b""
                peer.sendall(response(BODY))
                # Even with unread pipeline bytes, the origin receives no
                # second request. A final RST on the client is permissible.
                assert read_head(c)==forwarded_head(BODY)
                assert exact(c,len(BODY))==BODY
                try: assert c.recv(1)==b""
                except ConnectionResetError:pass
                # The client has already received the declared final body;
                # finish the owned origin so the independent hop also joins.
                try:peer.shutdown(socket.SHUT_WR)
                except OSError:pass
            wait_events(upstream,1)
            assert upstream.events[0]["bytes"][0]==len(peers[1][2])
            after=wait_shape(p,4,3)
            metrics["pipeline"]={"base":base,"live":live,"after":after,"origin_requests":[x[2].decode() for x in peers],"upstream":upstream.events}
    checked("two actual ordinary requests at 8FD/3 threads; delayed pipelined/content bytes never reach either origin; exact single-request FIN and response")


def raw_response(exe):
    with listener() as backend:
        dest=backend.getsockname()[1]
        auth=f"{HOST}:{dest}"; raw=req("GET",f"http://{auth}/",auth)
        doc=opt(setup("http",[dest],ms=1200))
        with configured_proxy(exe,doc) as (port,p),concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            fail=[
                ("empty EOF",b""),("incomplete head",b"HTTP/1.1 200 OK\r\nX: partial"),
                ("wrong status",b"HTTP/1.1 000 Bad\r\n\r\n"),
                ("interim",b"HTTP/1.1 103 Early Hints\r\n\r\n"),
                ("switch",b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"),
                ("chunked",b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
                ("CL+TE",b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n"),
                ("duplicate lengths",b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n"),
                ("conflict lengths",b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"),
                ("invalid length",b"HTTP/1.1 200 OK\r\nContent-Length: 9999999999999999999\r\n\r\n"),
                ("nominated length",b"HTTP/1.1 200 OK\r\nConnection: content-length\r\nContent-Length: 0\r\n\r\n"),
                ("invalid field",b"HTTP/1.1 200 OK\r\nX : bad\r\n\r\n"),
                ("over limit",b"HTTP/1.1 200 OK\r\nX: "+b"a"*16384+b"\r\n\r\n"),
                ("204 illegal framing",b"HTTP/1.1 204 No Content\r\nContent-Length: 1\r\n\r\n")]
            for label,origin_response in fail:
                def serve():
                    s,_=backend.accept()
                    with s:
                        read_to_fin(s)
                        try:s.sendall(origin_response);s.shutdown(socket.SHUT_WR)
                        except (BrokenPipeError,ConnectionResetError):pass
                future=pool.submit(serve)
                try:denied(port,raw,502)
                except AssertionError as e:raise AssertionError(label,e) from e
                future.result(timeout=TIMEOUT)
                wait_shape(p,4,3)
            checked(f"{len(fail)} actual unsupported/malformed origin response heads fail502 before any origin status leaks")

            successful=[
                ("close-delimited",b"HTTP/1.0 200 OK\r\nConnection: Keep-Alive, X-R\r\nX-R: no\r\nX-End: yes\r\n\r\n"+BODY,
                 b"HTTP/1.0 200 OK\r\nX-End: yes\r\nVia: 1.0 yavo-proxy\r\nConnection: close\r\n\r\n"+BODY),
                ("204",b"HTTP/1.1 204 No Content\r\n\r\n",b"HTTP/1.1 204 No Content\r\nVia: 1.1 yavo-proxy\r\nConnection: close\r\n\r\n"),
                ("304",b"HTTP/1.1 304 Not Modified\r\nContent-Length: 900\r\n\r\n",b"HTTP/1.1 304 Not Modified\r\nContent-Length: 900\r\nVia: 1.1 yavo-proxy\r\nConnection: close\r\n\r\n"),
                ("404",b"HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\n\r\nbad",b"HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\nVia: 1.1 yavo-proxy\r\nConnection: close\r\n\r\nbad"),
                ("CL truncated after header",b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc",b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nVia: 1.1 yavo-proxy\r\nConnection: close\r\n\r\nabc")]
            for label,origin_response,expected in successful:
                future=pool.submit(receive_request,backend,origin_response)
                with socket_to(port) as c:c.sendall(raw); assert eof(c)==expected,label
                future.result(timeout=TIMEOUT);wait_shape(p,4,3)
            checked("close-delimited HTTP/1.0, 204/304/status forwarding and short declared body preserve exact output; no second synthetic status")
            # The origin sends an extra response later, after the first
            # completed length. This must not be relayed to the client.
            gate=threading.Event()
            def extra():
                s,_=backend.accept()
                with s:
                    read_to_fin(s)
                    s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    assert gate.wait(4)
                    try:s.sendall(b"HTTP/1.1 200 OTHER\r\n\r\nNOT-ANOTHER-RESPONSE")
                    except OSError:pass
            future=pool.submit(extra)
            with socket_to(port) as c:
                c.sendall(raw)
                assert eof(c)==b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nVia: 1.1 yavo-proxy\r\nConnection: close\r\n\r\nok"
                gate.set()
            future.result(timeout=TIMEOUT);wait_shape(p,4,3)
            checked("known response length ends client session before later extra bytes, no forwarding second origin response")
            metrics["origin_responses"]={"refused":[x[0] for x in fail],"successful":[x[0] for x in successful]}


def failure_and_timeout(exe):
    with listener() as direct,listener() as backend,hop(backend.getsockname()[1],["refuse","success"]) as upstream:
        a,b=direct.getsockname()[1],backend.getsockname()[1]
        doc=opt(named(configured("http",a,b,upstream.server_address[1],ms=1000),{b:"up.p10.test:80"}))
        raw=req("GET","http://up.p10.test/","up.p10.test")
        with configured_proxy(exe,doc) as (port,p),concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            denied(port,raw,502);wait_events(upstream,1)
            assert upstream.events[0]["request_hex"]==ipv4(b).hex()
            no_dial(direct);no_dial(backend);wait_shape(p,4,3)
            f=pool.submit(receive_request,backend,response(BODY))
            with socket_to(port) as c:c.sendall(raw);assert eof(c)==forwarded_head(BODY)+BODY
            f.result(timeout=TIMEOUT);wait_events(upstream,2);wait_shape(p,4,3)
            metrics["upstream_failure"]=upstream.events
    checked("configured ordinary HTTP upstream refusal returns502, no direct fallback, successful same-process retry")

    with listener() as backend:
        dest=backend.getsockname()[1];auth=f"{HOST}:{dest}";raw=req("GET",f"http://{auth}/",auth)
        # Long CONNECT policy is explicit but must not replace forward
        # request/response's original absolute timeout.
        doc=opt({**setup("http",[dest],ms=450),"tcpSession":{"idleMs":1000,"maxSessionMs":5000}})
        with configured_proxy(exe,doc) as (port,p),concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            def stall():
                s,_=backend.accept()
                with s:
                    read_to_fin(s);time.sleep(.9)
            f=pool.submit(stall);t=time.monotonic()
            denied(port,raw,504)
            wall=time.monotonic()-t;assert .32<=wall<1.3,wall
            f.result(timeout=TIMEOUT);wait_shape(p,4,3)
            def partial():
                s,_=backend.accept()
                with s:
                    read_to_fin(s);s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\npart")
                    time.sleep(.9)
            f=pool.submit(partial);start=time.monotonic()
            with socket_to(port) as c:
                c.sendall(raw)
                assert eof(c)==b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nVia: 1.1 yavo-proxy\r\nConnection: close\r\n\r\npart"
            duration=time.monotonic()-start;assert .32<=duration<1.3,duration
            f.result(timeout=TIMEOUT);wait_shape(p,4,3)
            f=pool.submit(receive_request,backend,response(BODY))
            with socket_to(port) as c:c.sendall(raw);assert eof(c)==forwarded_head(BODY)+BODY
            f.result(timeout=TIMEOUT);wait_shape(p,4,3)
            metrics["timeout"]={"before_response_ms":wall*1000,"after_partial_ms":duration*1000}
    checked("original absolute450ms forward budget even with opt-in P8 CONNECT clocks, timeout before head504/after partial close, FD reuse")


def main(exe):
    config_and_default(exe)
    request_rejections(exe)
    actual_curl(exe)
    delayed_pipeline(exe)
    raw_response(exe)
    failure_and_timeout(exe)
    print(json.dumps({"status":"passed","checks":len(cases),"cases":cases,"metrics":metrics},sort_keys=True))


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("executable",type=Path)
    args=parser.parse_args()
    main(str(args.executable.resolve(strict=True)))
