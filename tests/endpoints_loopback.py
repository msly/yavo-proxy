#!/usr/bin/env python3
"""Explicit v2 endpoint identity: own TCP sockets on 127.0.0.1, .2, .3 only."""
import argparse
import concurrent.futures
import contextlib
import errno
from collections import deque
import http.server
import json
from pathlib import Path
import select
import socket
import socketserver
import ssl
import struct
import tempfile
import threading
import time

from config_loopback import encoded, rejected_args, setup
from dns_loopback import answer, decode_question, seen
from host_aliases_loopback import addr, begin_name, curl_name, dns_certificates, fail_http, fail_socks, head
from http_forward_loopback import curl_get, check_origin, receive_request, response
from https_loopback import Handler, HTTPSOrigin
from loopback import HOST, TIMEOUT, exact, no_dial, socket_to, status
from pressure_loopback import halfclose, wait_shape
from routes_loopback import transfer, wait_events
from sessions_loopback import configured_proxy
from socks5_loopback import closed, greet, ipv4, reply

IP2="127.0.0.2"
IP3="127.0.0.3"
cases, metrics = [], {}


def checked(label): cases.append(label)


def key(ip, port): return f"{ip}:{port}"


def v2(mode, targets, *, listen=0, ms=4000, hop_port=0, chained=()):
    routes={key(*target):("hop" if target in chained else "direct") for target in targets}
    doc={"version":2,"protocol":mode,"listenPort":listen,"timeoutMs":ms,
         "targets":[key(*target) for target in targets],"routes":routes}
    if hop_port:
        doc["socks5Upstream"]={"name":"hop","ip":HOST,"port":hop_port}
    return doc


def dns_policy(doc,resolver_port,aliases,ms=700):
    return {**doc,"dnsResolver":{"ip":HOST,"port":resolver_port,"timeoutMs":ms},
            "dnsHosts":{key(*k):v for k,v in aliases.items()}}


@contextlib.contextmanager
def listener(ip=HOST,port=0):
    assert ip in (HOST,IP2,IP3)
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        s.bind((ip,port));s.listen(12);s.settimeout(TIMEOUT)
        yield s


@contextlib.contextmanager
def same_port():
    with listener() as a:
        p=a.getsockname()[1]
        with listener(IP2,p) as b, listener(IP3,p) as c:
            yield p,a,b,c


PROXY_PAIR_ATTEMPTS = 16


@contextlib.contextmanager
def reserve_proxy_pair():
    """Prepare .1 and .2 at one port before starting the actual proxy once."""
    for _ in range(PROXY_PAIR_ATTEMPTS):
        with contextlib.ExitStack() as resources:
            reservation=resources.enter_context(socket.socket(socket.AF_INET,socket.SOCK_STREAM))
            try:
                # The .1 socket is never a listener or connected. Selecting
                # .2 alone does not establish that .1 is free.
                reservation.bind((HOST,0))
                port=reservation.getsockname()[1]
                backend=resources.enter_context(listener(IP2,port))
            except OSError as error:
                if error.errno != errno.EADDRINUSE:
                    raise
                continue
            # Release only the unconnected reservation before the single
            # normal proxy start; no SO_REUSE*, and no retry after yield.
            reservation.close()
            yield port,backend
            return
    raise OSError(errno.EADDRINUSE,"could not reserve the exact IPv4 endpoint pair")


def begin(c,mode,ip,port):
    if mode=="http":c.sendall(head(key(ip,port)))
    else:greet(c);c.sendall(ipv4(port,ip))


def finish(c,mode):
    if mode=="http":
        assert status(c)==200
        return None
    raw=exact(c,10)
    assert raw[:4]==b"\5\0\0\1",raw
    ip=socket.inet_ntoa(raw[4:8]);port=struct.unpack("!H",raw[8:])[0]
    assert ip in (HOST,IP2) and port>0,raw
    return ip,port


def transfer_to(c,mode,server,label):
    bound=finish(c,mode)
    peer,actual=server.accept()
    with peer:
        if mode=="socks5":assert bound==actual,(bound,actual)
        transfer(c,peer,label);halfclose(c,peer)
    return {"actual":actual,"bound":bound}


def numeric(port,mode,server,label):
    with socket_to(port) as c:
        begin(c,mode,*server.getsockname())
        return transfer_to(c,mode,server,label)


def name(port,mode,server,hostname,virtual,label):
    with socket_to(port) as c:
        begin_name(c,mode,hostname,virtual)
        return transfer_to(c,mode,server,label)


def denied(port,mode,ip,requested,code,hostname=False):
    if mode=="http":fail_http(port,head(key(ip,requested)),code)
    else:fail_socks(port,addr(ip,requested) if hostname else ipv4(requested,ip),code)


class EndpointHop(socketserver.BaseRequestHandler):
    """Independent trusted SOCKS hop, only ever dials the one owned endpoint."""
    def handle(self):
        client=self.request;client.settimeout(TIMEOUT)
        server=self.server
        with server.lock:
            action=server.actions.popleft() if server.actions else "unexpected"
            event={"mode":action,"done":False};server.events.append(event)
        try:
            assert exact(client,3)==b"\5\1\0" and action!="unexpected"
            client.sendall(b"\5\0")
            packet=exact(client,10);event["request_hex"]=packet.hex()
            assert packet==ipv4(server.target[1],server.target[0]),packet
            assert server.target[0]==IP2
            if action=="refuse":
                client.sendall(b"\5\5\0\1"+bytes(6));return
            assert action=="success"
            with socket.socket() as peer:
                peer.settimeout(TIMEOUT)
                # Actual BND IP is .2, not a made-up 127.0.0.1.
                peer.bind((IP2,0));peer.connect(server.target)
                event["actual_bound"]=peer.getsockname()
                client.sendall(b"\5\0\0\1"+socket.inet_aton(IP2)+struct.pack("!H",peer.getsockname()[1]))
                active={client:peer,peer:client}
                counts=[0,0]
                while active:
                    ready=select.select(list(active),[],[],TIMEOUT)[0];assert ready
                    for src in ready:
                        dst=active[src];data=src.recv(8192)
                        if data:
                            counts[0 if src is client else 1]+=len(data);dst.sendall(data)
                        else:
                            try:dst.shutdown(socket.SHUT_WR)
                            except OSError:pass
                            del active[src]
                event["bytes"]=counts
        except (ConnectionResetError,BrokenPipeError) as exc:
            if action=="success":event["peer_abort"]=type(exc).__name__
            else:event["error"]=repr(exc)
        except BaseException as exc:event["error"]=repr(exc)
        finally:event["done"]=True


@contextlib.contextmanager
def hop(target,actions):
    assert target[0]==IP2
    class Server(socketserver.ThreadingTCPServer): daemon_threads=True
    with Server((HOST,0),EndpointHop) as server:
        server.target=target;server.actions=deque(actions);server.events=[];server.lock=threading.Lock()
        thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.01},daemon=True);thread.start()
        try:yield server
        finally:
            server.shutdown();thread.join(TIMEOUT);assert not thread.is_alive()
            end=time.monotonic()+TIMEOUT
            while any(not e["done"] for e in server.events) and time.monotonic()<end:time.sleep(.005)
            assert not server.actions and all(e["done"] and "error" not in e for e in server.events),server.events


class DnsHandler(socketserver.BaseRequestHandler):
    """Fixture uses the previously independent wire encoder; never dials answers."""
    def handle(self):
        server=self.server;c=self.request;c.settimeout(TIMEOUT)
        with server.lock:
            action=server.actions.popleft() if server.actions else "unexpected"
            event={"action":action,"done":False};server.events.append(event)
        try:
            size=struct.unpack("!H",exact(c,2))[0]
            q=exact(c,size);ident,host,_=decode_question(q)
            event.update(host=host,query_hex=q.hex(),id=ident)
            assert host in server.names and action!="unexpected"
            if action=="stall":
                assert c.recv(1)==b"";event["closed"]=True;return
            data=answer(q,addresses=tuple(action))
            frame=struct.pack("!H",len(data))+data
            c.sendall(frame[:1]);c.sendall(frame[1:])
            assert c.recv(1)==b"";event["closed"]=True
        except BaseException as exc:event["error"]=repr(exc)
        finally:event["done"]=True


@contextlib.contextmanager
def resolver(actions,names):
    class Server(socketserver.ThreadingTCPServer):daemon_threads=True
    with Server((HOST,0),DnsHandler) as server:
        server.actions=deque(actions);server.names=set(names);server.events=[];server.lock=threading.Lock()
        thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.01},daemon=True);thread.start()
        try:yield server
        finally:
            server.shutdown();thread.join(TIMEOUT);assert not thread.is_alive()
            assert not server.actions and all(e["done"] and "error" not in e for e in server.events),server.events


def config_boundaries(exe):
    with same_port() as (p,a,b,c),listener() as dns,tempfile.TemporaryDirectory(prefix="v2-policy-") as tmp:
        targets=[(HOST,p),(IP2,p)]
        good=v2("socks5",targets)
        d=dns.getsockname()[1];path=Path(tmp)/"policy.json"
        bad=[]
        def item(doc,cause):bad.append((doc,cause))
        item({**good,"version":1},"missing-key")
        item({**good,"targetIp":HOST,"targetPorts":[p]},"version")
        item({k:v for k,v in good.items() if k!="targets"},"missing-key")
        item({k:v for k,v in good.items() if k!="routes"},"missing-routes")
        item({**good,"targets":[],"routes":{}},"no-targets")
        item({**good,"targets":[key(HOST,p)]*2},"duplicate-target")
        item({**good,"targets":[key(HOST,p)]*17},"duplicate-target")
        item({**good,"targets":[f"127.0.0.{i}:{p}" for i in range(1,18)]},"too-many-targets")
        item({**good,"targets":p},"expected-target-array")
        item({**good,"targets":[p]},"expected-string")
        for authority in ("",f"localhost:{p}",f"0.0.0.0:{p}",f"0.1.2.3:{p}",f"224.0.0.1:{p}",
                          f"239.255.255.254:{p}",f"240.0.0.1:{p}",f"255.255.255.255:{p}",
                          f"192.0.2.255:{p}",f"127.0.0.02:{p}",f"127.1:{p}",f"2130706433:{p}",
                          f"0x7f.0.0.1:{p}",f"127.0.0.256:{p}",f"127.0.0.1:+{p}",f"127.0.0.1:0",
                          f"127.0.0.1:65536",f"127.0.0.1:0{p}",f"127.0.0.1:{p}/",
                          f"127.0.0.1:{p},127.0.0.2:{p}",f"[::1]:{p}",f"127.0.0.1:{p}\x00"):
            # A comma in the string is rejected by the narrow array scanner's
            # strict string decoder; it cannot form two allowed endpoints.
            item({**good,"targets":[authority]},"closing-quote" if "," in authority else "target-address")
        item({**good,"listenPort":p},"listener-target-conflict")
        item({**good,"udpAssociate":True},"udp-v2-unsupported")
        item({**good,"routes":{key(HOST,p):"direct"}},"missing-route")
        item({**good,"routes":{**good["routes"],key(IP3,p):"direct"}},"unknown-key")
        item({**good,"routes":{**good["routes"],key(IP2,p):"undefined"}},"route-outbound")
        item({**good,"socks5Upstream":{"name":"hop","ip":HOST,"port":p}},"upstream-port-conflict")
        item(dns_policy(good,p,{(HOST,p):"direct.p9.test:443"}),"dns-port-conflict")
        item({**good,"hostAliases":{key(HOST,p):"same.test:443",key(IP2,p):"SAME.TEST:443"}},"duplicate-host-alias")
        item({**dns_policy(good,d,{(HOST,p):"same.test:443"}),"hostAliases":{key(IP2,p):"SAME.TEST:443"}},"duplicate-host-alias")
        other=v2("socks5",[(HOST,p),(IP2,p-1)])
        item(dns_policy(other,d,{(HOST,p):"same.test:443",(IP2,p-1):"SAME.TEST:443"}),"duplicate-host-alias")
        for doc,cause in bad:
            path.write_bytes(encoded(doc))
            rejected_args(exe,["--config",str(path)],cause=cause)
        # Canonically decoded numeric keys cannot hide duplicates.
        quoted='"'+key(HOST,p)+'"'
        duplicate=encoded(good).replace((quoted+":\"direct\"").encode(),(quoted+":\"direct\",\"\\u0031"+key(HOST,p)[1:]+"\":\"direct\"").encode())
        assert duplicate!=encoded(good)
        path.write_bytes(duplicate);rejected_args(exe,["--config",str(path)],cause="duplicate-key")
        for s in (a,b,c,dns):no_dial(s)
        # Real external config ACCEPTANCE at startup only, never requested or dialed.
        explicit=v2("http",[(HOST,p),("192.0.2.1",443)])
        with configured_proxy(exe,explicit) as (port,proc):
            denied(port,"http",IP2,p,403)
            numeric(port,"http",a,b"external-config-local-path")
            wait_shape(proc,4,3);no_dial(b);no_dial(c)
        # V1 old config still cannot authorize a second IP at the same port.
        with configured_proxy(exe,setup("http",[p])) as (port,proc):
            denied(port,"http",IP2,p,403);no_dial(b);wait_shape(proc,4,3)
        metrics["config_denials"]=len(bad)+1
    checked("strict v2 schema/IP/endpoint/route and alias-denials, decoded duplicate, no v1 expansion; explicit non-loopback config accepted startup only")


def identity_paths(exe,mode):
    with same_port() as (p,a,b,c),hop((IP2,p),["success","success","success"]) as upstream:
        doc=v2(mode,[(HOST,p),(IP2,p)],hop_port=upstream.server_address[1],chained=[(IP2,p)])
        doc["hostAliases"]={key(HOST,p):"same.test:443",key(IP2,p):"same.test:8443"}
        with configured_proxy(exe,doc,fd_limit=8) as (port,proc):
            denied(port,mode,IP3,p,403 if mode=="http" else 2)
            denied(port,mode,"same.test",p,403 if mode=="http" else 2,hostname=True)
            if mode=="http":fail_http(port,head(key(IP2,p),key(HOST,p)),403)
            assert not upstream.events;no_dial(a);no_dial(b);no_dial(c)
            direct=numeric(port,mode,a,b"direct-same-port")
            assert not upstream.events
            chain=numeric(port,mode,b,b"chained-same-port")
            wait_events(upstream,1);assert upstream.events[0]["request_hex"]==ipv4(p,IP2).hex()
            one=name(port,mode,a,"SAME.test",443,b"static-first")
            two=name(port,mode,b,"same.TEST",8443,b"static-second")
            wait_events(upstream,2)
            with contextlib.ExitStack() as stack:
                c1=stack.enter_context(socket_to(port));begin(c1,mode,HOST,p);bound1=finish(c1,mode)
                s1,actual1=a.accept();stack.enter_context(s1)
                c2=stack.enter_context(socket_to(port));begin(c2,mode,IP2,p);bound2=finish(c2,mode)
                s2,actual2=b.accept();stack.enter_context(s2)
                if mode=="socks5":assert bound1==actual1 and bound2==actual2 and bound2[0]==IP2
                live=wait_shape(proc,8,5)
                transfer(c1,s1,b"simultaneous-one");transfer(c2,s2,b"simultaneous-two")
                halfclose(c1,s1);halfclose(c2,s2)
            wait_events(upstream,3);after=wait_shape(proc,4,3)
            assert all(e["request_hex"]==ipv4(p,IP2).hex() for e in upstream.events)
            no_dial(a);no_dial(b);no_dial(c)
            metrics[mode+"_identity"]={"direct":direct,"chain":chain,"static":[one,two],"live":live,"after":after,"hop":upstream.events}
    checked(mode+": two IPv4 endpoints same port use distinct exact routes; static same hostname different authority, real BND, 8FD two tunnels, no unauthorized dial")


def dns_groups(exe,mode):
    with same_port() as (p,a,b,c),hop((IP2,p),["success","refuse","success"]) as upstream, \
         resolver([(IP2,HOST),(HOST,IP2),(HOST,IP3),("192.0.2.1",),(IP2,HOST),(HOST,IP2),(IP2,)],["direct.p9.test"]) as ds:
        doc=dns_policy(v2(mode,[(HOST,p),(IP2,p),(IP3,p)],hop_port=upstream.server_address[1],chained=[(IP2,p)]),
            ds.server_address[1],{(HOST,p):"direct.p9.test:443",(IP2,p):"DIRECT.P9.TEST:443",(IP3,p):"other.p12.test:443"})
        with configured_proxy(exe,doc,fd_limit=8) as (port,proc):
            for host,virt in (("unknown.p12.test",443),("direct.p9.test",8443)):
                denied(port,mode,host,virt,403 if mode=="http" else 2,hostname=True)
            assert not ds.events and not upstream.events
            # DNS answer order, not configured array order, selects route.
            first=name(port,mode,b,"direct.p9.test",443,b"first-wire-ip2")
            seen(ds,1);wait_events(upstream,1)
            second=name(port,mode,a,"DIRECT.P9.TEST",443,b"new-wire-ip1")
            seen(ds,2);assert len(upstream.events)==1
            # Even though .3 is globally authorized, it is not authorized
            # for this exact authority. A mixed set and an outside address
            # must each fail before any downstream connection.
            for n in (3,4):
                denied(port,mode,"direct.p9.test",443,502 if mode=="http" else 1,hostname=True)
                seen(ds,n);assert len(upstream.events)==1
                for s in (a,b,c):no_dial(s)
            # First permitted answer goes to selected refusing hop; do not
            # try the secondary direct address in the same DNS answer.
            denied(port,mode,"direct.p9.test",443,502 if mode=="http" else 1,hostname=True)
            seen(ds,5);wait_events(upstream,2)
            for s in (a,b,c):no_dial(s)
            name(port,mode,a,"direct.p9.test",443,b"fresh-direct")
            seen(ds,6)
            name(port,mode,b,"direct.p9.test",443,b"fresh-chain")
            seen(ds,7);wait_events(upstream,3)
            assert all(e["request_hex"]==ipv4(p,IP2).hex() for e in upstream.events)
            wait_shape(proc,4,3);no_dial(c)
            metrics[mode+"_dns_group"]={"first":first,"second":second,"answers":ds.events,"hop":upstream.events}
    checked(mode+": exact-authority two-IP DNS pool selects first wire identity and route; other-authority IP and outside A fail, refusal no alternative dial, fresh replies not cached")


def collision_and_lowfd(exe):
    # Same port on different local IP is not listener self-loop. Only .2 is
    # the authorized target; .1 at this exact port is the proxy itself.
    with reserve_proxy_pair() as (p,b):
        with configured_proxy(exe,v2("http",[(IP2,p)],listen=p)) as (port,proc):
            assert port==p
            denied(port,"http",HOST,p,403)
            numeric(port,"http",b,b"same-listener-port-different-ip")
            wait_shape(proc,4,3)
    with same_port() as (p,a,b,c),resolver(["stall",(HOST,IP2)],["direct.p9.test"]) as ds:
        doc=dns_policy(v2("http",[(HOST,p),(IP2,p)],ms=1600),ds.server_address[1],{(HOST,p):"direct.p9.test:443",(IP2,p):"direct.p9.test:443"},ms=850)
        with configured_proxy(exe,doc,fd_limit=7) as (port,proc):
            with socket_to(port) as slow:
                slow.sendall(head("direct.p9.test:443"));seen(ds,1,done=False);wait_shape(proc,6,3)
                denied(port,"http","direct.p9.test",443,502,hostname=True)
                assert len(ds.events)==1;assert status(slow)==504;closed(slow)
            seen(ds,1);wait_shape(proc,4,3)
            for s in (a,b,c):no_dial(s)
            name(port,"http",a,"direct.p9.test",443,b"recover")
            seen(ds,2);after=wait_shape(proc,4,3)
            metrics["lowfd"]={"after":after,"dns":ds.events}
    checked("exact listener self-loop refusal but same port on another IP legal; 7FD concurrent DNS acquisition failure and same-process recovery")


class BoundHTTPS(HTTPSOrigin):
    def __init__(self,ctx,ip,p):
        self.context=ctx;self.requests=[];self.connections=[];self.handshake_errors=[]
        assert ip in (HOST,IP2)
        http.server.ThreadingHTTPServer.__init__(self,(ip,p),Handler)


@contextlib.contextmanager
def https_pair(root):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(root/"origin.pem",root/"origin.key")
    with BoundHTTPS(ctx,HOST,0) as a,BoundHTTPS(ctx,IP2,a.server_port) as b:
        threads=[threading.Thread(target=s.serve_forever,kwargs={"poll_interval":.01},daemon=True) for s in (a,b)]
        for t in threads:t.start()
        try:yield a.server_port,a,b
        finally:
            for s in (a,b):s.shutdown()
            for t in threads:t.join(TIMEOUT);assert not t.is_alive()


def real_clients(exe):
    with tempfile.TemporaryDirectory(prefix="p12-ca-") as tmp:
        root=Path(tmp);metrics["cert"]=dns_certificates(root)
        with https_pair(root) as (p,a,b):
            for mode in ("http","socks5"):
                with hop((IP2,p),["success","success"]) as upstream,resolver([(HOST,IP2),(IP2,HOST),(IP2,)],["direct.p9.test"]) as ds:
                    doc=dns_policy(v2(mode,[(HOST,p),(IP2,p)],hop_port=upstream.server_address[1],chained=[(IP2,p)]),
                        ds.server_address[1],{(HOST,p):"direct.p9.test:443",(IP2,p):"direct.p9.test:443"})
                    with configured_proxy(exe,doc,fd_limit=8) as (port,proc):
                        results={}
                        for server,label in ((a,"one"),(b,"two")):
                            path=f"/probe/p12-{mode}-{label}"
                            results[label]=curl_name(root,mode,port,"direct.p9.test",path,"good.pem",0)
                            assert server.requests[-1]["path"]==path
                            wait_shape(proc,4,3)
                        before=len(b.requests)
                        results["wrong_ca"]=curl_name(root,mode,port,"direct.p9.test",f"/probe/p12-{mode}-bad","wrong.pem",60)
                        assert len(b.requests)==before
                        seen(ds,3);wait_events(upstream,2)
                        assert all(e["request_hex"]==ipv4(p,IP2).hex() for e in upstream.events)
                        metrics[mode+"_tls"]={"curl":results,"dns":ds.events,"hop":upstream.events}
                        wait_shape(proc,4,3)
        with same_port() as (p,a,b,c),hop((IP2,p),["success"]) as upstream,resolver([(HOST,IP2),(IP2,HOST)],["direct.p9.test"]) as ds:
            doc=dns_policy(v2("http",[(HOST,p),(IP2,p)],hop_port=upstream.server_address[1],chained=[(IP2,p)]),
                ds.server_address[1],{(HOST,p):"direct.p9.test:80",(IP2,p):"direct.p9.test:80"})
            doc["httpForward"]=True
            with configured_proxy(exe,doc,fd_limit=8) as (port,proc),concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                results={}
                for server,label,body in ((a,"one",b"ip-one\0\xff"),(b,"two",b"ip-two\xff\0"*2000)):
                    future=pool.submit(receive_request,server,response(body))
                    got=curl_get(root,port,"http://direct.p9.test/p12?q=one",body,label=label)
                    obs=future.result(timeout=TIMEOUT);check_origin(obs["request"],"GET","/p12?q=one","direct.p9.test")
                    results[label]={"curl":got,"origin":obs};wait_shape(proc,4,3)
                seen(ds,2);wait_events(upstream,1);no_dial(c)
                metrics["ordinary_http"]={"results":results,"dns":ds.events,"hop":upstream.events}
    checked("real curl same hostname and same target port two TLS origins (HTTP CONNECT/SOCKS5h), wrong CA rejects; ordinary HTTP distinct bodies by DNS-selected IP/route")


def main(exe):
    config_boundaries(exe)
    for mode in ("http","socks5"):
        identity_paths(exe,mode)
        dns_groups(exe,mode)
    collision_and_lowfd(exe)
    real_clients(exe)
    print(json.dumps({"status":"passed","checks":len(cases),"cases":cases,"metrics":metrics},sort_keys=True))


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("executable",type=Path)
    main(str(parser.parse_args().executable.resolve(strict=True)))
