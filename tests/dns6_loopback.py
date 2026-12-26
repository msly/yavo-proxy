#!/usr/bin/env python3
"""Explicit AAAA DNS over TCP: all live targets, resolvers and hops are owned loopback."""
import argparse
import contextlib
from collections import deque
import json
from pathlib import Path
import socket
import socketserver
import ssl
import struct
import tempfile
import threading
import time
from auth_loopback import policy, header
from config_loopback import encoded, rejected_args, setup
from dns_loopback import seen, alter
from host_aliases_loopback import addr, head, begin_name, dns_certificates
from ipv6_loopback import V6, key, plan, pair, listener, proxy, client, response_bound, fail_http, fail_socks, hop, ipv6, origin, curl
from loopback import HOST, TIMEOUT, exact, no_dial, status
from pressure_loopback import halfclose, wait_shape
from routes_loopback import transfer, wait_events
cases,metrics=[],{}
NAME="direct.p9.test"
DOC="2001:db8::1"


def checked(label):cases.append(label)


def policy6(doc, resolver, names, a_names=None, ms=400):
    out={**doc,"dnsResolver":{"ip":HOST,"port":resolver,"timeoutMs":ms},
         "dnsHosts6":{key(*target):authority for target,authority in names.items()}}
    if a_names is not None:
        out["dnsHosts"]={key(*target):authority for target,authority in a_names.items()}
    return out


def question(q):
    ident,flags,qd,an,ns,ar=struct.unpack("!6H",q[:12])
    assert ident==1 and flags==0x0100 and (qd,an,ns,ar)==(1,0,0,0)
    labels=[];at=12
    while True:
        n=q[at];at+=1
        if not n:break
        assert 1<=n<=63 and at+n<=len(q)
        labels.append(q[at:at+n].decode("ascii"));at+=n
    assert len(q)==at+4
    kind,cls=struct.unpack("!HH",q[at:])
    assert kind in (1,28) and cls==1
    return ident,".".join(labels),q[12:at],kind


def answer(q,addresses,*,kind=None,owner_pointer=True):
    ident,_,owner,question_kind=question(q)
    kind=question_kind if kind is None else kind
    body=struct.pack("!6H",ident,0x8180,1,len(addresses),0,0)+q[12:]
    for ip in addresses:
        data=socket.inet_pton(socket.AF_INET6 if kind==28 else socket.AF_INET,ip)
        body+=(b"\xc0\x0c" if owner_pointer else owner)+struct.pack("!HHIH",kind,1,42,len(data))+data
    return body


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        c,server=self.request,self.server;c.settimeout(TIMEOUT)
        with server.lock:
            action=server.actions.popleft() if server.actions else "unexpected"
            event={"action":action,"done":False};server.events.append(event)
        try:
            n=struct.unpack("!H",exact(c,2))[0]
            assert 18<=n<=271 and action!="unexpected"
            q=exact(c,n);ident,host,owner,kind=question(q)
            assert host==host.lower() and server.names[host]==kind
            event.update(host=host,kind=kind,query_hex=q.hex())
            ordinary=V6 if kind==28 else HOST
            if action=="stall":
                assert c.recv(1)==b"";event["closed"]=True;return
            data=answer(q,(ordinary,))
            if action=="two":
                data=answer(q,(ordinary,ordinary),owner_pointer=False)
            elif action=="cross-type":
                data=answer(q,(HOST,),kind=1)
            elif action=="mapped":
                data=answer(q,("::ffff:127.0.0.1",))
            elif action=="mixed-mapped":
                data=answer(q,(V6,"::ffff:127.0.0.2"))
            elif action=="zero":
                data=answer(q,("::",))
            elif action=="id":
                data=alter(data,1,b"\2")
            elif action=="qtype":
                data=alter(data,len(q)-3,b"\1")
            elif action=="owner":
                data=alter(data,len(q),b"\xc0\x0d")
            elif action=="rdlength":
                data=alter(data,len(q)+10,b"\0\4")
            elif action=="class":
                data=alter(data,len(q)+4,b"\0\3")
            elif action=="tc":
                data=alter(data,2,b"\x83")
            elif action=="tail":
                data+=b"\0"
            elif action=="empty":
                data=answer(q,())
            elif action=="many":
                data=answer(q,(V6,)*17)
            elif action=="truncated":
                c.sendall(struct.pack("!H",len(data))+data[:-1]);c.shutdown(socket.SHUT_WR)
                assert c.recv(1)==b"";event["closed"]=True;return
            elif action=="oversize":
                c.sendall(b"\2\1")
                assert c.recv(1)==b"";event["closed"]=True;return
            else:
                assert action in ("ok","split","case"),action
                if action=="case":
                    data=data[:12]+data[12:len(q)].upper()+data[len(q):]
            frame=struct.pack("!H",len(data))+data
            if action=="split":
                for part in (frame[:1],frame[1:5],frame[5:-1],frame[-1:]):
                    c.sendall(part);time.sleep(.006)
            else:
                c.sendall(frame)
            assert c.recv(1)==b"";event["closed"]=True
        except BaseException as e:event["error"]=repr(e)
        finally:event["done"]=True


@contextlib.contextmanager
def resolver(actions,names):
    class Server(socketserver.ThreadingTCPServer):
        daemon_threads=True
    with Server((HOST,0),Handler) as s:
        s.actions=deque(actions);s.names=names;s.events=[];s.lock=threading.Lock()
        t=threading.Thread(target=s.serve_forever,kwargs={"poll_interval":.01},daemon=True);t.start()
        try:yield s
        finally:
            s.shutdown();t.join(TIMEOUT);assert not t.is_alive()
            assert not s.actions and all(e["done"] and e.get("closed") and "error" not in e for e in s.events),(s.actions,s.events)


def tunnel(front,mode,server,host,virtual,label):
    with client(front) as c:
        begin_name(c,mode,host,virtual)
        bound=response_bound(c) if mode=="socks5" else None
        if mode=="http":assert status(c)==200
        peer,actual=server.accept()
        with peer:
            assert actual[0]==server.getsockname()[0]
            if bound is not None:assert bound==actual[:2],(bound,actual)
            transfer(c,peer,label);halfclose(c,peer)
        return actual[:2]


def refused(front,mode,host,virt,code):
    if mode=="http":fail_http(front,head(f"{host}:{virt}"),code)
    else:fail_socks(front,addr(host,virt),code)


def config_boundaries(exe):
    with pair() as (p,six,four), listener(HOST) as dns, tempfile.TemporaryDirectory(prefix="dns6-config-") as tmp:
        path=Path(tmp)/"config.json";rp=dns.getsockname()[1];base=plan("http",[(V6,p),(HOST,p)])
        good=policy6(base,rp,{(V6,p):NAME+":443"})
        bad=[
          ({**base,"dnsHosts6":good["dnsHosts6"]},"dns-config-pair"),
          ({**base,"dnsResolver":good["dnsResolver"]},"dns-config-pair"),
          ({**good,"dnsHosts6":{key(HOST,p):NAME+":443"}},"dns-ipv4-in-aaaa"),
          ({**good,"dnsHosts":{key(HOST,p):NAME.upper()+":443"}},"dns-family-conflict"),
          ({**good,"hostAliases":{key(HOST,p):NAME+":443"}},"duplicate-host-alias"),
          ({**good,"dnsHosts6":{}},"no-host-aliases"),
          ({**good,"dnsHosts6":{key(V6,p):"localhost:443"}},"host-alias-authority"),
          ({**good,"dnsHosts6":{key(V6,p):NAME+":0443"}},"host-alias-authority"),
          ({**good,"dnsHosts6":{key(DOC,p):NAME+":443"}},"unknown-key"),
          ({k:v for k,v in good.items() if k!="ipv6"},"target-address"),
          ({**setup("http",[p]),"dnsResolver":good["dnsResolver"],"dnsHosts6":{str(p):NAME+":443"}},"dns6-ipv6-opt-in"),
          ({**plan("http",[(HOST,p)]),"ipv6":False,"dnsResolver":good["dnsResolver"],"dnsHosts6":{key(HOST,p):NAME+":443"}},"dns6-ipv6-opt-in"),
          ({**base,"dnsResolver":good["dnsResolver"],"dnsHosts":{key(V6,p):NAME+":443"}},"dns-ipv6-unsupported")]
        other_port=p+1 if p<65535 else p-1
        other=policy6(plan("http",[(V6,p),(DOC,other_port)]),rp,{(V6,p):NAME+":443",(DOC,other_port):NAME+":443"})
        bad.append((other,"duplicate-host-alias"))
        for doc,cause in bad:
            path.write_bytes(encoded(doc));rejected_args(exe,["--config",str(path)],cause=cause)
        for s in (six,four,dns):no_dial(s)
        metrics["config"]={"rejects":len(bad)}
    checked("explicit v2+ipv6 dnsHosts6; 14 family, authority, schema and pairing refusals, legacy A-only refusal unchanged")


def identity(exe,mode):
    with pair() as (p,six,four), resolver(["split","two","case"],{NAME:28,"a.p17.test":1}) as ds:
        doc=policy6(plan(mode,[(V6,p),(HOST,p)],listen6=mode=="socks5"),ds.server_address[1],
                    {(V6,p):NAME+":443"},{(HOST,p):"a.p17.test:8443"})
        with proxy(exe,doc,limit=8) as (front,proc):
            refused(front,mode,"unknown.p17.test",443,403 if mode=="http" else 2)
            refused(front,mode,NAME,444,403 if mode=="http" else 2)
            assert not ds.events;no_dial(six);no_dial(four)
            first=tunnel(front,mode,six,NAME.upper(),443,b"AAAA-first");seen(ds,1);no_dial(four)
            duplicate=tunnel(front,mode,six,NAME,443,b"AAAA-double");seen(ds,2);no_dial(four)
            v4=tunnel(front,mode,four,"a.p17.test",8443,b"A-only");seen(ds,3);no_dial(six)
            assert [e["kind"] for e in ds.events]==[28,28,1]
            recovered=wait_shape(proc,4,3)
            metrics[mode+"_identity"]={"dns":ds.events,"v6":first,"duplicate":duplicate,"v4":v4,"recovered":recovered}
    checked(mode+": AAAA only for exact authority, A only for separate authority; split and duplicate answers, same-port identity, real BND/drop")


def chained(exe,mode):
    with pair() as (p,six,four), hop((V6,p),["refuse","success"]) as upstream, resolver(["cross-type","ok","ok"],{NAME:28}) as ds:
        doc=policy6(plan(mode,[(V6,p),(HOST,p)],hop=upstream.server_address[1],chained=[(V6,p)]),ds.server_address[1],{(V6,p):NAME+":443"})
        with proxy(exe,doc,limit=8) as (front,proc):
            refused(front,mode,NAME,443,502 if mode=="http" else 1)
            seen(ds,1);assert not upstream.events;no_dial(six);no_dial(four)
            refused(front,mode,NAME,443,502 if mode=="http" else 1)
            seen(ds,2);wait_events(upstream,1);no_dial(six);no_dial(four)
            actual=tunnel(front,mode,six,NAME,443,b"chain");seen(ds,3);wait_events(upstream,2)
            assert all(e["request_hex"]==ipv6(p).hex() for e in upstream.events)
            assert tuple(upstream.events[1]["actual_bound"])==actual
            no_dial(four);wait_shape(proc,4,3)
            metrics[mode+"_chain"]={"dns":ds.events,"hop":upstream.events}
    checked(mode+": failed AAAA never reaches hop; real ATYP04 selected hop, refusal no direct/IPv4 fallback and correct BND")


def malformed(exe):
    actions=["cross-type","mapped","mixed-mapped","zero","id","qtype","owner","rdlength","class","tc","tail","empty","many","truncated","oversize","stall"]
    with pair() as (p,six,four), resolver([*actions,"ok","cross-type","ok"],{NAME:28}) as ds:
        doc=policy6(plan("http",[(V6,p),(HOST,p)],ms=2000),ds.server_address[1],{(V6,p):NAME+":443"},ms=180)
        with proxy(exe,doc,limit=8) as (front,proc):
            times={}
            for i,a in enumerate(actions,1):
                t=time.monotonic();refused(front,"http",NAME,443,504 if a=="stall" else 502)
                elapsed=(time.monotonic()-t)*1000
                seen(ds,i);no_dial(six);no_dial(four);wait_shape(proc,4,3)
                if a=="stall":assert 130<=elapsed<1000,elapsed
                times[a]=elapsed
            tunnel(front,"http",six,NAME,443,b"after-failures");seen(ds,len(actions)+1)
            refused(front,"http",NAME,443,502);seen(ds,len(actions)+2);no_dial(six);no_dial(four)
            tunnel(front,"http",six,NAME,443,b"after-drift");seen(ds,len(actions)+3);wait_shape(proc,4,3)
            metrics["malformed"]={"elapsed_ms":times,"dns":ds.events}
    # A documentation address is authorized through an independent local hop
    # only; it is never returned on the wire or dialed. Valid ::1 belongs to
    # a different authority; failure must not reach either actual local peer.
    with listener() as six, hop((V6,six.getsockname()[1]),[]) as upstream, resolver(["ok"],{NAME:28}) as ds:
        p=six.getsockname()[1]
        doc=policy6(plan("http",[(V6,p),(DOC,p)],hop=upstream.server_address[1],chained=[(DOC,p)]),ds.server_address[1],{(DOC,p):NAME+":443"})
        with proxy(exe,doc) as (front,proc):
            refused(front,"http",NAME,443,502);seen(ds,1);no_dial(six);assert not upstream.events;wait_shape(proc,4,3)
    checked("16 malformed, cross-family, mapped, partial and stalled AAAA replies deny all; unapproved valid ::1 under another authority denied; no cache and low-FD recovery")


def real_clients(exe):
    with origin() as server, resolver(["ok","ok"],{NAME:28}) as ds:
        p=server.server_port;doc=policy6(plan("http",[(V6,p)]),ds.server_address[1],{(V6,p):NAME+":80"})
        doc["httpForward"]=True
        with proxy(exe,doc) as (front,proc):
            result=[curl(front,"http",f"http://{NAME}/aaaa?q=1"),curl(front,"http",f"http://{NAME}/aaaa?q=1",head=True)]
            seen(ds,2);wait_shape(proc,4,3)
            assert [(m,path,host) for m,path,host,_ in server.hits]==[("GET","/aaaa?q=1",NAME),("HEAD","/aaaa?q=1",NAME)]
            assert all(peer[0]==V6 for *_,peer in server.hits)
            metrics["http_curl"]={"result":result,"origin":server.hits,"dns":ds.events}
    checked("actual ordinary curl HTTP GET/HEAD through AAAA: origin-form, Host and exact IPv6 response")
    with tempfile.TemporaryDirectory(prefix="p17-dns-san-") as tmp:
        root=Path(tmp);dns_certificates(root)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(root/"origin.pem",root/"origin.key")
        with origin(ctx) as server:
            for mode in ("http","socks5"):
                with resolver(["ok","ok"],{NAME:28}) as ds:
                    p=server.server_port;doc=policy6(plan(mode,[(V6,p)]),ds.server_address[1],{(V6,p):NAME+":443"})
                    with proxy(exe,doc) as (front,proc):
                        before=len(server.hits);url=f"https://{NAME}/aaaa-{mode}"
                        result=curl(front,mode,url,ca=root/"good.pem")
                        assert len(server.hits)==before+1 and server.hits[-1][:3]==("GET","/aaaa-"+mode,NAME)
                        wrong=curl(front,mode,url,ca=root/"wrong.pem",expected=60)
                        assert len(server.hits)==before+1
                        seen(ds,2);wait_shape(proc,4,3)
                        metrics[mode+"_https"]={"good":result,"wrong":wrong,"dns":ds.events}
            assert all(peer[0]==V6 for *_,peer in server.hits)
    checked("real curl CONNECT and SOCKS5h named HTTPS, correct DNS SAN/CA and exact IPv6 content; wrong CA rejected")


def authenticate(exe):
    with listener() as six, resolver(["ok"],{NAME:28}) as ds:
        p=six.getsockname()[1];doc=policy(policy6(plan("http",[(V6,p)]),ds.server_address[1],{(V6,p):NAME+":443"}))
        with proxy(exe,doc) as (front,proc):
            fail_http(front,head(NAME+":443"),407)
            assert not ds.events;no_dial(six)
            with client(front) as c:
                c.sendall(head(NAME+":443",extra=header()))
                assert status(c)==200
                peer,actual=six.accept()
                with peer:transfer(c,peer,b"auth");halfclose(c,peer)
            seen(ds,1);wait_shape(proc,4,3)
    checked("ingress authentication refuses before any AAAA query and successful authorized retry")


def main(exe):
    config_boundaries(exe)
    for mode in ("http","socks5"):
        identity(exe,mode);chained(exe,mode)
    malformed(exe);real_clients(exe);authenticate(exe)
    print(json.dumps({"status":"passed","checks":len(cases),"cases":cases,"metrics":metrics},sort_keys=True))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("executable",type=Path)
    try:main(str(p.parse_args().executable.resolve(strict=True)))
    except BaseException:
        print(json.dumps({"status":"failed","checks":len(cases),"cases":cases,"metrics":metrics},sort_keys=True))
        raise
