#!/usr/bin/env python3
"""P16 independent TLS SOCKS5 upstream, real self-owned loopback connections.

Only synthetic certificates/credentials and numeric ::1 / 127.0.0.1 are used.
The fixture's SSL sockets have one I/O owner; it does not call the Yavo shim.
"""
import argparse
import concurrent.futures
import contextlib
from collections import deque
import hashlib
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

from auth_loopback import header, auth_socks, policy, USER
from config_loopback import encoded
from https_loopback import certificates as origin_certificates, origin, curl_https
from ipv6_loopback import listener, plan, client, key, ipv6, response_bound
from loopback import HOST, TIMEOUT, exact, no_dial, request, status
from pressure_loopback import wait_shape
from routes_loopback import transfer, wait_events
from socks5_loopback import closed, greet, ipv4, reply

V6="::1"
NAME="hop.p16.test"
cases,metrics=[],{}


def checked(label):cases.append(label)


def make_certs(root):
    exe=shutil.which("openssl");assert exe
    def run(*args):
        p=subprocess.run([exe,*args],cwd=root,capture_output=True,timeout=TIMEOUT)
        assert p.returncode==0,p.stderr
    for label in ("good","wrong"):
        run("req","-x509","-newkey","rsa:2048","-nodes","-sha256","-days","1",
            "-subj","/CN=P16 private fixture "+label,"-addext","basicConstraints=critical,CA:TRUE",
            "-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout",label+".key","-out",label+".pem")
    for label,san in (("valid",NAME),("wrong-san","other.p16.test"),("cn-only",None)):
        run("req","-new","-newkey","rsa:2048","-nodes","-sha256","-subj","/CN="+NAME,
            "-keyout",label+".key","-out",label+".csr")
        ext="basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
        if san:ext+=f"subjectAltName=DNS:{san}\n"
        (root/"ext").write_text(ext)
        run("x509","-req","-in",label+".csr","-CA","good.pem","-CAkey","good.key","-CAcreateserial",
            "-days","1","-sha256","-extfile","ext","-out",label+".pem")
    return {k:hashlib.sha256((root/k).read_bytes()).hexdigest() for k in ("good.pem","wrong.pem","valid.pem","wrong-san.pem","cn-only.pem")}


def context(root,version,cert="valid"):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ctx.maximum_version=version
    ctx.load_cert_chain(root/(cert+".pem"),root/(cert+".key"))
    return ctx


def destination_packet(target):
    return ipv6(target[1]) if target[0]==V6 else ipv4(target[1],target[0])


def bound_packet(addr):
    ip,port=addr[:2]
    return b"\5\0\0"+(b"\4"+socket.inet_pton(socket.AF_INET6,ip) if ":" in ip else b"\1"+socket.inet_aton(ip))+struct.pack("!H",port)


class TlsHop(socketserver.BaseRequestHandler):
    def handle(self):
        raw=self.request;raw.settimeout(TIMEOUT);server=self.server
        with server.lock:
            action=server.actions.popleft() if server.actions else "unexpected"
            event={"action":action,"done":False,"attempted_target":False};server.events.append(event)
        tls=None
        try:
            assert action!="unexpected"
            if action in ("stall","plaintext"):
                first=raw.recv(128);event["first_record_hex"]=first[:5].hex()
                assert first and first[0]==22,first[:8]
                if action=="plaintext":
                    raw.sendall(b"\5\0\5\0\0\1"+bytes(6))
                    return
                while raw.recv(8192):pass
                event["closed"]=True
                return
            if action=="backpressure":
                raw.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4096)
            try:
                tls=server.ctx.wrap_socket(raw,server_side=True,suppress_ragged_eofs=False)
            except (ssl.SSLError,ConnectionResetError,TimeoutError) as e:
                event["tls_error"]=type(e).__name__
                assert action=="deny",event
                return
            assert action!="deny"
            event["tls_version"]=tls.version()
            assert tls.version()==server.version
            assert exact(tls,3)==b"\5\1\0"
            tls.sendall(b"\5\0")
            packet=exact(tls,len(destination_packet(server.target)))
            event["connect_hex"]=packet.hex()
            assert packet==destination_packet(server.target),packet
            if action=="refuse":
                tls.sendall(b"\5\5\0\1"+bytes(6))
                return
            if action=="bad-bound":
                tls.sendall(b"\5\0\0\4"+socket.inet_pton(socket.AF_INET6,"::ffff:7f00:1")+struct.pack("!H",443))
                return
            assert server.target[0] in (HOST,V6)
            event["attempted_target"]=True
            with socket.create_connection(server.target,timeout=TIMEOUT) as peer:
                event["bound"]=peer.getsockname()[:2]
                tls.sendall(bound_packet(peer.getsockname()))
                if action=="backpressure":
                    # Actual authenticated upstream deliberately does not
                    # consume TLS records while a client floods the tunnel.
                    event["stall_start"]=time.monotonic()
                    time.sleep(1.0)
                    event["blocked"]=True
                    return
                if action in ("raw-eof","rst"):
                    data=exact(tls,1);peer.sendall(data)
                    # TCP close without TLS close_notify, including RST.
                    with socket.socket(fileno=tls.detach()) as abrupt:
                        if action=="rst":abrupt.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack("ii",1,0))
                    event["abrupt"]=True
                    return
                pending=[tls,peer];up=0;down=0;originEof=False
                while pending:
                    ready=select.select(pending,[],[],TIMEOUT)[0]
                    if tls in pending and tls.pending()>0 and tls not in ready:ready.append(tls)
                    assert ready,"fixture stalled"
                    for src in ready:
                        if src not in pending:continue
                        if src is tls:
                            try:data=tls.recv(8192)
                            except (ssl.SSLEOFError,ConnectionResetError,BrokenPipeError) as e:
                                if action in ("idle","backpressure"):
                                    event["aborted"]=type(e).__name__;return
                                raise
                            if data:
                                try:
                                    peer.sendall(data);up+=len(data)
                                except (BrokenPipeError,ConnectionResetError) as e:
                                    # Nested TLS may still send its final inner
                                    # alert after its own origin closed TCP.
                                    # Record undeliverable bytes, never call them
                                    # delivered; outer TLS remains orderly.
                                    if not (action=="nested" and originEof):raise
                                    event["late_origin_bytes"]=event.get("late_origin_bytes",0)+len(data)
                            else:
                                event["client_close_notify"]=True
                                try:peer.shutdown(socket.SHUT_WR)
                                except OSError:
                                    if not (action=="nested" and originEof):raise
                                pending.remove(tls)
                        else:
                            data=peer.recv(8192)
                            if data:
                                tls.sendall(data);down+=len(data)
                            else:
                                originEof=True;pending.remove(peer)
                                if action=="peer-close":break
                                # With nested HTTPS, origin EOF can race the
                                # client's in-flight inner close alert. Do not
                                # call blocking SSL_shutdown before draining
                                # the outer TLS read direction.
                    if action=="peer-close" and originEof:break
                if action!="peer-close":assert originEof and event.get("client_close_notify")
                plain=tls.unwrap()
                plain.close()
                event["close_notify"]=True
                event["bytes"]=[up,down]
        except (ssl.SSLError,ConnectionResetError,BrokenPipeError,TimeoutError,OSError) as e:
            if action in ("idle","backpressure"):
                event["aborted"]=type(e).__name__
            else:event["error"]=repr(e)
        except BaseException as e:
            event["error"]=repr(e)
        finally:
            if tls is not None:tls.close()
            event["done"]=True


@contextlib.contextmanager
def hop(root,version,target,actions,cert="valid"):
    assert target[0] in (HOST,V6)
    class Server(socketserver.ThreadingTCPServer):daemon_threads=True
    with Server((HOST,0),TlsHop) as server:
        server.ctx=context(root,version,cert);server.target=target
        server.version="TLSv1.2" if version==ssl.TLSVersion.TLSv1_2 else "TLSv1.3"
        server.actions=deque(actions);server.events=[];server.lock=threading.Lock()
        server.snis=[]
        def sni(sock,name,ctx):
            server.snis.append(name)
        server.ctx.set_servername_callback(sni)
        thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.01},daemon=True);thread.start()
        try:yield server
        finally:
            server.shutdown();thread.join(TIMEOUT);assert not thread.is_alive()
            end=time.monotonic()+TIMEOUT
            while any(not e["done"] for e in server.events) and time.monotonic()<end:time.sleep(.01)
            assert not server.actions and all(e["done"] and "error" not in e for e in server.events),server.events


def routed(mode,target,upstream,*,listen6=False,ms=6000):
    return plan(mode,[target],listen6=listen6,ms=ms,hop=upstream.server_address[1],chained=[target])


@contextlib.contextmanager
def proxy(exe,root,doc,*,ca="good.pem",name=NAME,limit=24):
    fd, path=tempfile.mkstemp(prefix="tls-proxy-config-",suffix=".json",dir=root)
    with os.fdopen(fd,"wb") as f:f.write(encoded(doc))
    def limits():
        _,hard=resource.getrlimit(resource.RLIMIT_NOFILE)
        resource.setrlimit(resource.RLIMIT_NOFILE,(min(limit,hard) if hard!=resource.RLIM_INFINITY else limit,hard))
    args=[exe,"--config",path,"--tls-name",name,"--tls-ca",ca]
    with subprocess.Popen(args,cwd=root,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          preexec_fn=limits) as p:
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(p.stdout,selectors.EVENT_READ);assert sel.select(TIMEOUT),"TLS proxy did not start"
            line=p.stdout.readline();ip=doc.get("listenIp",HOST)
            prefix=b"listen=[::1]:" if ip==V6 else b"listen=127.0.0.1:"
            assert line.startswith(prefix),line
            front=(ip,int(line[len(prefix):]))
            yield front,p
            assert p.poll() is None,p.returncode
        finally:
            p.terminate()
            try:out,err=p.communicate(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:p.kill();out,err=p.communicate();raise
            assert out==b"" and err==b"",("proxy stderr or extra banner",out,err)


def begin(c,mode,target,auth=False):
    if mode=="http":
        c.sendall(request(key(*target),extra_fields=header() if auth else b""))
        assert status(c)==200
        return None
    if auth:auth_socks(c)
    else:greet(c)
    c.sendall(destination_packet(target))
    return response_bound(c)


def fail_request(front,mode,target,code):
    with client(front) as c:
        if mode=="http":
            c.sendall(request(key(*target)))
            assert status(c)==code
        else:
            greet(c);c.sendall(destination_packet(target));reply(c,code)
        closed(c)


def open_pair(stack,front,mode,backend,*,auth=False):
    c=stack.enter_context(client(front));target=backend.getsockname()[:2]
    bound=begin(c,mode,target,auth)
    peer,actual=backend.accept()
    if mode=="socks5":assert bound==actual[:2],(bound,actual)
    return c,stack.enter_context(peer),actual[:2]


def clean(c,peer):
    # Both complete application data first. Either direction may send the
    # first FIN; the independent TLS hop must observe authenticated shutdown.
    c.shutdown(socket.SHUT_WR);peer.shutdown(socket.SHUT_WR)
    closed(c);closed(peer)


def exchange(front,mode,backend,label,*,auth=False,bulk=False):
    with contextlib.ExitStack() as stack:
        c,peer,actual=open_pair(stack,front,mode,backend,auth=auth)
        if bulk:
            a=(b"client\0\xff"+label)*20000
            b=(b"origin\xff\0"+label)*18000
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                jobs=[pool.submit(c.sendall,a),pool.submit(peer.sendall,b),
                      pool.submit(exact,peer,len(a)),pool.submit(exact,c,len(b))]
                assert jobs[2].result(timeout=TIMEOUT)==a
                assert jobs[3].result(timeout=TIMEOUT)==b
                assert jobs[0].result(timeout=TIMEOUT) is None and jobs[1].result(timeout=TIMEOUT) is None
            observed=[len(a),len(b)]
        else:
            transfer(c,peer,label);observed=None
        clean(c,peer)
        return {"bound":actual,"bulk":observed}


def good_paths(exe,root):
    for version in (ssl.TLSVersion.TLSv1_2,ssl.TLSVersion.TLSv1_3):
        for mode,ip in (("http",HOST),("socks5",V6)):
            with listener(ip) as backend, hop(root,version,backend.getsockname()[:2],["success"]) as upstream:
                doc=routed(mode,backend.getsockname()[:2],upstream,listen6=ip==V6)
                with proxy(exe,root,doc) as (front,proc):
                    base=wait_shape(proc,4,3)
                    actual=exchange(front,mode,backend,b"p16",bulk=True)
                    wait_events(upstream,1)
                    event=upstream.events[0]
                    assert tuple(event["bound"])==actual["bound"] and event["bytes"]==actual["bulk"]
                    assert event["close_notify"] and upstream.snis==[NAME]
                    after=wait_shape(proc,4,3)
                    metrics[f"{version.name}-{mode}"]={"transfer":actual,"hop":event,"baseline":base,"after":after}
            checked(f"{version.name} {mode}: actual encrypted SOCKS5 hop to own {ip}, sustained simultaneous bidirectional binary bytes, exact BND, SNI/verified TLS and close_notify")


def denied_tls(exe,root):
    for label,cert,ca,name in (("wrong-ca","valid","wrong.pem",NAME),("wrong-name","valid","good.pem","wrong.p16.test"),
                              ("wrong-san","wrong-san","good.pem",NAME),("cn-only","cn-only","good.pem",NAME)):
        with listener(HOST) as backend,hop(root,ssl.TLSVersion.TLSv1_3,backend.getsockname()[:2],["deny"],cert) as upstream:
            doc=routed("http",backend.getsockname()[:2],upstream)
            with proxy(exe,root,doc,ca=ca,name=name) as (front,proc):
                fail_request(front,"http",backend.getsockname()[:2],502)
                wait_events(upstream,1);wait_shape(proc,4,3);no_dial(backend)
                event=upstream.events[0]
                assert "tls_error" in event and not event["attempted_target"] and "connect_hex" not in event
                metrics[label]=event
        checked(label+": peer TLS verification fails before any SOCKS CONNECT or backend dial")


def fail_closed(exe,root):
    with listener(HOST) as backend,hop(root,ssl.TLSVersion.TLSv1_3,backend.getsockname()[:2],
                                     ["plaintext","stall","refuse","bad-bound","success"]) as upstream:
        target=backend.getsockname()[:2]
        doc=routed("http",target,upstream,ms=450)
        with proxy(exe,root,doc) as (front,proc):
            for i,code in enumerate((502,504,502,502)):
                start=time.monotonic();fail_request(front,"http",target,code)
                if i==1:
                    elapsed=time.monotonic()-start;assert .35<=elapsed<1.8,elapsed
                    metrics["handshake_timeout_ms"]=elapsed*1000
                wait_events(upstream,i+1);no_dial(backend);wait_shape(proc,4,3)
            exchange(front,"http",backend,b"recover")
            wait_events(upstream,5);wait_shape(proc,4,3)
            assert all(not e["attempted_target"] for e in upstream.events[:4])
            assert upstream.events[0]["first_record_hex"].startswith("16")
            assert upstream.events[1]["first_record_hex"].startswith("16")
            metrics["no_fallback"]=upstream.events
    checked("plaintext hop rejected (actual TLS ClientHello), stalled handshake deadline, TLS-authenticated SOCKS refusal/invalid BND never falls back; same process recovers")


def configuration(exe,root):
    (root/"malformed.pem").write_bytes(b"not a certificate")
    (root/"extra.pem").write_bytes((root/"good.pem").read_bytes()+b"garbage")
    (root/"two.pem").write_bytes((root/"good.pem").read_bytes()+(root/"wrong.pem").read_bytes())
    with listener(HOST) as backend,listener(HOST) as unused:
        target=backend.getsockname()[:2]
        doc=plan("http",[target],hop=unused.getsockname()[1],chained=[target])
        cfg=root/"invalid.json"
        bad=[(doc,"malformed.pem",NAME),(doc,"extra.pem",NAME),(doc,"two.pem",NAME),
             (doc,"missing.pem",NAME),(doc,"/etc/ssl/cert.pem",NAME),(doc,"../good.pem",NAME),
             (doc,"good.pem","localhost"),({**doc,"httpForward":True},"good.pem",NAME),
             ({**doc,"routes":{key(*target):"direct"}},"good.pem",NAME)]
        for d,ca,name in bad:
            cfg.write_bytes(encoded(d))
            result=subprocess.run([exe,"--config",str(cfg),"--tls-name",name,"--tls-ca",ca],cwd=root,capture_output=True,timeout=TIMEOUT)
            assert result.returncode==2 and result.stdout==b"", (result.returncode,result.stdout,result.stderr)
            assert not result.stderr.endswith(b"good.pem\n")
        no_dial(backend);no_dial(unused)
        metrics["config_reject"]=len(bad)
    checked("explicit single CA, malformed/extra/absent/unsafe path/name and unsupported forward/direct policy rejected before listener/dial")


def peer_first_close(exe,root):
    for version in (ssl.TLSVersion.TLSv1_2,ssl.TLSVersion.TLSv1_3):
        with listener(HOST) as backend,hop(root,version,backend.getsockname()[:2],["peer-close"]) as upstream:
            doc=routed("http",backend.getsockname()[:2],upstream)
            with proxy(exe,root,doc) as (front,proc):
                with contextlib.ExitStack() as stack:
                    c,peer,_=open_pair(stack,front,"http",backend)
                    peer.sendall(b"final-origin-bytes");assert exact(c,18)==b"final-origin-bytes"
                    peer.shutdown(socket.SHUT_WR)
                    closed(c);closed(peer)
                wait_events(upstream,1);wait_shape(proc,4,3)
                assert upstream.events[0]["close_notify"]
    checked("TLS1.2 and TLS1.3 peer-first authenticated close_notify, final plaintext preserved and reciprocal closure")


def trailing_after_fin(exe,root):
    with listener(HOST) as backend,hop(root,ssl.TLSVersion.TLSv1_3,backend.getsockname()[:2],["success"]) as upstream:
        doc=routed("http",backend.getsockname()[:2],upstream)
        with proxy(exe,root,doc) as (front,proc):
            with contextlib.ExitStack() as stack:
                c,peer,_=open_pair(stack,front,"http",backend)
                c.sendall(b"request");assert exact(peer,7)==b"request"
                c.shutdown(socket.SHUT_WR);closed(peer)
                # Authenticated TLS1.3 close_notify ends one direction;
                # pending origin plaintext is still received by the client.
                peer.sendall(b"reply-after-fin");assert exact(c,15)==b"reply-after-fin"
                peer.shutdown(socket.SHUT_WR);closed(c)
            wait_events(upstream,1);wait_shape(proc,4,3)
            assert upstream.events[0]["client_close_notify"] and upstream.events[0]["close_notify"]
    checked("TLS1.3 client-first close_notify allows trailing opposite plaintext, then reciprocal close")


def session_limits(exe,root):
    with listener(HOST) as backend,hop(root,ssl.TLSVersion.TLSv1_3,backend.getsockname()[:2],
                                     ["idle","idle","backpressure","success"]) as upstream:
        target=backend.getsockname()[:2]
        doc=routed("http",target,upstream,ms=400)
        doc["tcpSession"]={"idleMs":250,"maxSessionMs":1400}
        with proxy(exe,root,doc) as (front,proc):
            with contextlib.ExitStack() as stack:
                c,peer,_=open_pair(stack,front,"http",backend)
                start=time.monotonic()
                for k in range(6):
                    transfer(c,peer,b"progress");time.sleep(.10)
                assert time.monotonic()-start>.55
                idleStart=time.monotonic()
                closed(c);closed(peer)
                elapsed=time.monotonic()-idleStart
                assert .10<=elapsed<.9,elapsed
            wait_events(upstream,1);wait_shape(proc,4,3)
            metrics["idle_after_active_ms"]=elapsed*1000
        doc=routed("http",target,upstream,ms=400)
        doc["tcpSession"]={"idleMs":250,"maxSessionMs":850}
        with proxy(exe,root,doc) as (front,proc):
            with contextlib.ExitStack() as stack:
                c,peer,_=open_pair(stack,front,"http",backend)
                start=time.monotonic();ticks=0;ended=False
                while time.monotonic()-start<1.5:
                    try:
                        c.sendall(b"x");peer.sendall(b"y")
                        from_c=exact(peer,1);from_peer=exact(c,1)
                    except (OSError,AssertionError):
                        ended=True;break
                    assert from_c==b"x" and from_peer==b"y"
                    ticks+=1;time.sleep(.08)
                elapsed=time.monotonic()-start
                assert ended and .65<=elapsed<1.5 and ticks>=6,(ended,elapsed,ticks)
                closed(c);closed(peer)
            wait_events(upstream,2);wait_shape(proc,4,3)
            metrics["active_hard_ms"]={"elapsed_ms":elapsed*1000,"ticks":ticks}
        # Configured default absolute budget. The hop does not consume
        # ciphertext; send until the socket blocks or closes. Record bytes
        # accepted into local TCP, not bytes delivered to the origin.
        doc=routed("http",target,upstream,ms=550)
        with proxy(exe,root,doc) as (front,proc):
            with contextlib.ExitStack() as stack:
                c,peer,_=open_pair(stack,front,"http",backend)
                c.setblocking(False)
                accepted=0;blocked=0;start=time.monotonic()
                blob=b"x"*65536;deadline=start+1.5
                while time.monotonic()<deadline:
                    try:
                        data=c.recv(1)
                        assert not data
                        break
                    except BlockingIOError:pass
                    except ConnectionResetError:break
                    if accepted<16*1024*1024:
                        try:accepted+=c.send(blob)
                        except BlockingIOError:
                            blocked+=1
                            select.select([c],[c],[],.005)
                        except (ConnectionResetError,BrokenPipeError):break
                    else:select.select([c],[],[],.01)
                elapsed=time.monotonic()-start
                assert elapsed<1.3 and accepted>0 and blocked>0,(elapsed,accepted,blocked)
                closed(peer)
            wait_shape(proc,4,3);wait_events(upstream,3)
            assert upstream.events[2]["blocked"]
            metrics["backpressure"]={"local_accepted_bytes":accepted,"blocked_sends":blocked,"elapsed_ms":elapsed*1000}
            exchange(front,"http",backend,b"after-stall")
            wait_events(upstream,4);wait_shape(proc,4,3)
    checked("active TLS session beyond handshake budget then finite idle and hard close; actual non-consuming TLS hop causes backpressure, absolute deadline and same-process recovery")


def abrupt(exe,root):
    with listener(HOST) as backend,hop(root,ssl.TLSVersion.TLSv1_3,backend.getsockname()[:2],["raw-eof","rst","success"]) as upstream:
        doc=routed("socks5",backend.getsockname()[:2],upstream)
        with proxy(exe,root,doc) as (front,proc):
            for i in (1,2):
                with contextlib.ExitStack() as stack:
                    c,peer,actual=open_pair(stack,front,"socks5",backend)
                    c.sendall(b"Z");assert exact(peer,1)==b"Z";closed(c);closed(peer)
                wait_events(upstream,i);wait_shape(proc,4,3)
                assert upstream.events[i-1]["abrupt"] and "close_notify" not in upstream.events[i-1]
            exchange(front,"socks5",backend,b"after-abrupt")
            wait_events(upstream,3);wait_shape(proc,4,3)
            metrics["abrupt"]=upstream.events
    checked("raw TLS transport EOF and RST after established tunnel close without synthetic protocol success or retry; later TLS tunnel works")


def auth_lowfd(exe,root):
    with listener(HOST) as backend,hop(root,ssl.TLSVersion.TLSv1_3,backend.getsockname()[:2],["success","success"]) as upstream:
        doc=policy(routed("socks5",backend.getsockname()[:2],upstream))
        with proxy(exe,root,doc,limit=7) as (front,proc):
            with client(front) as c:greet(c,b"\0",b"\5\xff");closed(c)
            assert not upstream.events;no_dial(backend)
            with contextlib.ExitStack() as stack:
                c,peer,actual=open_pair(stack,front,"socks5",backend,auth=True)
                with client(front) as second:
                    auth_socks(second);second.sendall(destination_packet(backend.getsockname()[:2]));reply(second,1);closed(second)
                no_dial(backend);assert len(upstream.events)==1
                transfer(c,peer,b"first-still-working");clean(c,peer)
            wait_events(upstream,1);after=wait_shape(proc,4,3)
            exchange(front,"socks5",backend,b"fd-recovery",auth=True)
            wait_events(upstream,2);wait_shape(proc,4,3)
            metrics["fd7"]={"first":actual,"recovered":after}
    checked("authenticated ingress refuses downgrade before TLS; FD7 second TLS socket acquisition fails without harming first, resources reclaimed and retry")


def two_workers(exe,root):
    with listener(HOST) as backend,hop(root,ssl.TLSVersion.TLSv1_3,backend.getsockname()[:2],["success","success"]) as upstream:
        doc=routed("http",backend.getsockname()[:2],upstream)
        with proxy(exe,root,doc) as (front,proc):
            with contextlib.ExitStack() as stack:
                first=open_pair(stack,front,"http",backend)
                second=open_pair(stack,front,"http",backend)
                live=wait_shape(proc,8,3)
                transfer(first[0],first[1],b"first");transfer(second[0],second[1],b"second")
                transfer(first[0],first[1],b"first-again")
                clean(first[0],first[1]);clean(second[0],second[1])
            wait_events(upstream,2);after=wait_shape(proc,4,3)
            assert all(e["close_notify"] for e in upstream.events)
            metrics["two_workers"]={"live":live,"after":after,"hops":upstream.events}
    checked("two simultaneously live TLS resources in distinct workers, no extra relay threads, interleaved exact bytes and Drop")


def real_nested_https(exe,root):
    with tempfile.TemporaryDirectory(prefix="p16-inner-origin-",dir=root) as tmp:
        inner=Path(tmp);origin_certificates(inner)
        with origin(inner) as backend:
            target=(HOST,backend.server_port)
            for mode in ("http","socks5"):
                # Wrong inner CA legitimately aborts the tunneled TLS
                # application; the outer TLS channel is independently verified.
                with hop(root,ssl.TLSVersion.TLSv1_3,target,["nested","idle"]) as upstream:
                    doc=routed(mode,target,upstream)
                    with proxy(exe,root,doc) as (front,proc):
                        before=len(backend.requests)
                        good=curl_https(inner,mode,front[1],target[1],"/probe/p16-"+mode,"good.pem")
                        assert len(backend.requests)==before+1
                        wrong=curl_https(inner,mode,front[1],target[1],"/probe/p16-wrong-"+mode,"wrong.pem",expected=60)
                        assert len(backend.requests)==before+1
                        wait_events(upstream,2);wait_shape(proc,4,3)
                        metrics["nested-"+mode]={"good":good,"wrong":wrong,"outer":upstream.events}
    checked("actual curl HTTP CONNECT/SOCKS5 HTTPS through verified outer TLS SOCKS hop, independent inner CA success/failure, precise binary response")


def main(exe):
    binary = Path(exe)
    identity = hashlib.sha256(binary.read_bytes()).hexdigest()
    size = binary.stat().st_size
    with tempfile.TemporaryDirectory(prefix="p16-local-ca-") as tmp:
        root=Path(tmp);metrics["certificates"]=make_certs(root)
        good_paths(exe,root)
        denied_tls(exe,root)
        fail_closed(exe,root)
        configuration(exe,root)
        peer_first_close(exe,root)
        trailing_after_fin(exe,root)
        session_limits(exe,root)
        abrupt(exe,root)
        auth_lowfd(exe,root)
        two_workers(exe,root)
        real_nested_https(exe,root)
    assert hashlib.sha256(binary.read_bytes()).hexdigest() == identity
    print(json.dumps({"status":"passed","checks":len(cases),"cases":cases,"metrics":metrics,
                      "binary_sha256":identity,"binary_bytes":size},sort_keys=True))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("executable",type=Path)
    try:
        main(str(p.parse_args().executable.resolve(strict=True)))
    except BaseException:
        print(json.dumps({"status":"failed","checks":len(cases),"cases":cases,"metrics":metrics},sort_keys=True))
        raise
