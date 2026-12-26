#!/usr/bin/env python3
"""Real two-way direct/SOCKS5-hop routing to self-owned loopback fixtures."""
import argparse
import contextlib
from collections import deque
import json
from pathlib import Path
import re
import select
import socket
import socketserver
import struct
import tempfile
import threading
import time

from config_loopback import encoded, setup, rejected_args
from https_loopback import certificates, curl_https, origin
from loopback import HOST, TIMEOUT, eof, exact, listener, no_dial, proxy, request, socket_to, status
from pressure_loopback import halfclose, snapshot, wait_shape
from socks5_loopback import closed, greet, ipv4, reply

cases = []
metrics = {}
EARLY_IN = b"first client bytes\x00\xff"
EARLY_OUT = b"first origin bytes\xff\x00"


def checked(label):
    cases.append(label)


def configured(mode, direct, routed, hop, *, listen=0, ms=6000):
    ports = [direct, routed]
    doc = setup(mode, ports, listen=listen, ms=ms)
    doc["socks5Upstream"] = {"name": "trusted-Hop_1", "ip": HOST, "port": hop}
    doc["routes"] = {str(direct): "direct", str(routed): "trusted-Hop_1"}
    return doc


def fail_route(port, mode, target, error):
    with socket_to(port) as client:
        if mode == "http":
            client.sendall(request(f"{HOST}:{target}"))
            assert status(client) == error
        else:
            greet(client)
            client.sendall(ipv4(target))
            reply(client, error)
        closed(client)


def begin(client, mode, target, extra=b""):
    if mode == "http":
        client.sendall(request(f"{HOST}:{target}") + extra)
    else:
        greet(client)
        client.sendall(ipv4(target) + extra)


def finish(client, mode):
    if mode == "http":
        assert status(client) == 200
        return None
    return reply(client, 0)


def transfer(client, backend, label):
    left, right = b"out:" + label + b"\x00\xff", b"in:" + label + b"\xff\x00"
    client.sendall(left)
    backend.sendall(right)
    assert exact(backend, len(left)) == left
    assert exact(client, len(right)) == right


class HopHandler(socketserver.BaseRequestHandler):
    """Independent test server, never dials any endpoint except its single own target."""
    def handle(self):
        client = self.request
        client.settimeout(TIMEOUT)
        server = self.server
        with server.lock:
            action = server.actions.popleft() if server.actions else "unexpected"
            event = {"mode": action, "client": self.client_address, "done": False}
            server.events.append(event)
        try:
            assert action != "unexpected", "unauthorized or unexpected dial to test upstream"
            greeting = exact(client, 3)
            event["greeting_hex"] = greeting.hex()
            assert greeting == b"\x05\x01\x00", greeting
            if action == "bad-method":
                client.sendall(b"\x05\x02")
                return
            if action == "short-method":
                client.sendall(b"\x05")
                return
            client.sendall(b"\x05")
            time.sleep(.005)
            client.sendall(b"\x00")
            req = exact(client, 10)
            event["request_hex"] = req.hex()
            target = struct.unpack("!H", req[8:])[0]
            assert req == ipv4(server.target), req
            event["target"] = target
            # The first inbound TCP payload cannot be sent to the hop until
            # after its SOCKS response is fully accepted.
            if action == "early":
                assert not select.select([client], [], [], .025)[0], "application bytes escaped before success"
                event["no_premature_payload"] = True
            if action == "refuse":
                client.sendall(bytes([5,5,0,1,0,0,0,0,0,0]))
                return
            if action == "bad-version":
                client.sendall(bytes([4,0,0,1,127,0,0,1,0,1]))
                return
            if action == "bad-reserved":
                client.sendall(bytes([5,0,1,1,127,0,0,1,0,1]))
                return
            if action == "bad-atyp":
                client.sendall(bytes([5,0,0,3,1,97,0,1]))
                return
            if action == "bad-ip":
                client.sendall(bytes([5,0,0,1,127,0,0,2,0,1]))
                return
            if action == "zero-bound":
                client.sendall(bytes([5,0,0,1,127,0,0,1,0,0]))
                return
            if action == "short-address":
                client.sendall(bytes([5,0,0,1,127,0]))
                return
            if action == "stall":
                client.sendall(b"\x05\x00")
                # Wait for the proxy to close at its single absolute deadline.
                assert client.recv(1) == b""
                event["observed_proxy_close"] = True
                return

            assert action in ("success", "early"), action
            with socket_to(server.target) as peer:
                event["actual_bound"] = peer.getsockname()
                answer = bytes([5,0,0,1]) + socket.inet_aton(HOST) + struct.pack("!H", peer.getsockname()[1])
                client.sendall(answer[:3])
                time.sleep(.005)
                if action == "early":
                    prefix = exact(peer, len(EARLY_OUT))
                    assert prefix == EARLY_OUT
                    # Coalesce the final binding field and actual origin bytes.
                    client.sendall(answer[3:] + prefix)
                else:
                    client.sendall(answer[3:])
                # Full-duplex bridge, one independent thread-free select loop.
                active = {client: peer, peer: client}
                counts = [0, len(EARLY_OUT) if action == "early" else 0]
                while active:
                    ready = select.select(list(active), [], [], TIMEOUT)[0]
                    assert ready, "upstream fixture timed out while relaying"
                    for src in ready:
                        dst = active[src]
                        data = src.recv(4096)
                        if data:
                            counts[0 if src is client else 1] += len(data)
                            dst.sendall(data)
                        else:
                            try:
                                dst.shutdown(socket.SHUT_WR)
                            except OSError:
                                pass
                            del active[src]
                event["bytes"] = counts
        except (ConnectionResetError, BrokenPipeError) as e:
            # A client may abort TLS (wrong CA) after a correct SOCKS success.
            if action != "success":
                event["error"] = repr(e)
            else:
                event["peer_abort"] = type(e).__name__
        except BaseException as e:
            event["error"] = repr(e)
        finally:
            event["done"] = True


class HopServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    def __init__(self, target, actions):
        self.target, self.actions = target, deque(actions)
        self.events, self.lock = [], threading.Lock()
        super().__init__((HOST,0), HopHandler)


@contextlib.contextmanager
def hop(target, actions):
    server = HopServer(target, actions)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(TIMEOUT)
        assert not thread.is_alive()
        end = time.monotonic() + TIMEOUT
        while any(not e["done"] for e in server.events) and time.monotonic() < end:
            time.sleep(.01)
        assert not server.actions and all(e["done"] and "error" not in e for e in server.events), server.events


def wait_events(server, total):
    end = time.monotonic() + TIMEOUT
    while len(server.events) < total or any(not e["done"] for e in server.events):
        assert time.monotonic() < end, server.events
        time.sleep(.01)
    assert len(server.events) == total and all("error" not in e for e in server.events), server.events


def configuration(exe):
    with tempfile.TemporaryDirectory(prefix="route-config-") as tmp, listener() as direct, listener() as routed, listener() as upstream, listener() as denied, socket.socket() as busy:
        file = Path(tmp) / "route.json"
        a,b,u,d = [x.getsockname()[1] for x in (direct,routed,upstream,denied)]
        busy.bind((HOST,0))
        blocked = busy.getsockname()[1]
        doc = configured("socks5",a,b,u,listen=blocked)
        raw = encoded(doc)
        checks = []
        def setfield(label, key, value, cause):
            checks.append((label, encoded({**doc,key:value}),cause))
        def upstream_field(label, key, value, cause):
            setfield(label, "socks5Upstream", {**doc["socks5Upstream"],key:value}, cause)
        setfield("no routes", "routes", None, "object")
        checks.append(("missing routes", encoded({k:v for k,v in doc.items() if k!="routes"}), "missing-routes"))
        checks.append(("unknown route outbound without upstream", encoded({k:v for k,v in doc.items() if k!="socks5Upstream"}), "route-outbound"))
        setfield("missing target", "routes",{str(a):"direct"},"missing-route")
        setfield("unexpected target", "routes",{**doc["routes"],str(d):"direct"},"unknown-key")
        setfield("noncanonical port key", "routes",{"0"+str(a):"direct",str(b):"trusted-Hop_1"},"unknown-key")
        setfield("unknown outbound", "routes",{str(a):"direct",str(b):"other"},"route-outbound")
        setfield("unused upstream", "routes",{str(a):"direct",str(b):"direct"},"unused-upstream")
        setfield("wrong mapping value", "routes",{str(a):"direct",str(b):True},"expected-string")
        setfield("wrong mapping object", "routes",[],"object")
        setfield("missing upstream field", "socks5Upstream",{"name":"local","ip":HOST},"missing-upstream-key")
        upstream_field("unknown upstream key", "extra",1,"unknown-key")
        for name in ("direct","", "雪", "1hop", "x"*33, "with space"):
            upstream_field("invalid upstream name "+repr(name),"name",name,"upstream-name")
        upstream_field("non-string name","name",1,"expected-string")
        for ip in ("127.0.0.2","0.0.0.0","localhost","::1","192.0.2.1"):
            upstream_field("invalid upstream IP "+ip,"ip",ip,"upstream-ip")
        for value in (0,65536,1.5,"1",True):
            upstream_field("invalid upstream port "+repr(value),"port",value,"integer-range")
        upstream_field("listener conflict","port",blocked,"upstream-port-conflict")
        upstream_field("target conflict","port",a,"upstream-port-conflict")
        setfield("UDP cannot chain","udpAssociate",True,"udp-upstream-unsupported")
        # Strict nested escaped duplicate and absolute diagnostic offsets.
        duplicated=raw.replace(b'"name":"trusted-Hop_1"',b'"name":"trusted-Hop_1","\\u006eame":"other"')
        checks.append(("decoded duplicate upstream key",duplicated,"duplicate-key"))
        key=str(b)
        escaped=(f'"\\u{ord(key[0]):04x}{key[1:]}":"direct"').encode()
        duplicated=raw.replace((f'"{key}":"trusted-Hop_1"').encode(),(f'"{key}":"trusted-Hop_1",').encode()+escaped)
        checks.append(("decoded duplicate route key",duplicated,"duplicate-key"))
        checks.append(("duplicate root routes",raw[:-1]+b',"r\\u006futes":{}',"duplicate-key"))
        results={}
        for label,data,cause in checks:
            file.write_bytes(data)
            results[label]=rejected_args(exe,["--config",str(file)],cause=cause)
        # Error offsets refer to the original complete document, not nested slice.
        offset=int(re.search(r"byte (\d+)",results["decoded duplicate route key"])[1])
        assert offset==duplicated.index(escaped.split(b":")[0]), (offset,duplicated)
        no_dial(direct);no_dial(routed);no_dial(upstream);no_dial(denied)
        metrics["invalid_config"]=results
        checked(f"{len(checks)} strict root/nested/route/config denials before occupied listener; exact decoded-key offset and no dial")


def explicit_direct(exe):
    with tempfile.TemporaryDirectory(prefix="direct-routes-") as tmp,listener() as backend:
        file=Path(tmp)/"config.json"
        dest=backend.getsockname()[1]
        doc=setup("http",[dest])
        doc["routes"]={str(dest):"direct"}
        file.write_bytes(encoded(doc))
        with proxy(exe,0,6000,flags=["--config",str(file)]) as (port,p):
            with socket_to(port) as c:
                begin(c,"http",dest)
                assert finish(c,"http") is None
                s,_=backend.accept()
                with s:
                    transfer(c,s,b"explicit-direct")
                    halfclose(c,s)
            wait_shape(p,4,3)
    checked("explicit direct-only mapping works without upstream and retains resource bounds")


def actual_routes(exe, mode):
    with tempfile.TemporaryDirectory(prefix="route-live-") as tmp, listener() as a, listener() as b, listener() as denied, hop(b.getsockname()[1],["early","success"]) as upstream:
        pa,pb=a.getsockname()[1],b.getsockname()[1]
        pu=upstream.server_address[1]
        doc=configured(mode,pa,pb,pu,ms=6000)
        file=Path(tmp)/"config.json";file.write_bytes(encoded(doc))
        with proxy(exe,0,6000,flags=["--config",str(file)],fd_limit=8) as (port,p):
            base=wait_shape(p,4,3)
            fail_route(port,mode,denied.getsockname()[1],403 if mode=="http" else 2)
            no_dial(denied)
            assert not upstream.events
            with contextlib.ExitStack() as stack:
                c1=stack.enter_context(socket_to(port))
                begin(c1,mode,pa)
                bound1=finish(c1,mode)
                raw,actual1=a.accept();s1=stack.enter_context(raw)
                if mode=="socks5":assert bound1==actual1
                assert not upstream.events
                transfer(c1,s1,b"direct")
                c2=stack.enter_context(socket_to(port))
                begin(c2,mode,pb,EARLY_IN)
                raw,actual2=b.accept();s2=stack.enter_context(raw)
                s2.sendall(EARLY_OUT)
                bound2=finish(c2,mode)
                if mode=="socks5":assert bound2==actual2
                assert exact(c2,len(EARLY_OUT))==EARLY_OUT
                assert exact(s2,len(EARLY_IN))==EARLY_IN
                assert upstream.events[0]["actual_bound"]==actual2
                assert upstream.events[0]["no_premature_payload"]
                active=wait_shape(p,8,5)
                transfer(c2,s2,b"routed")
                transfer(c1,s1,b"direct-still-active")
                halfclose(c2,s2);halfclose(c1,s1)
            wait_events(upstream,1)
            drained=wait_shape(p,4,3)
            assert p.poll() is None
            with socket_to(port) as c:
                begin(c,mode,pb);bound=finish(c,mode)
                s,actual=b.accept()
                with s:
                    if mode=="socks5":assert bound==actual
                    transfer(c,s,b"retry")
                    halfclose(c,s)
            wait_events(upstream,2)
            after=wait_shape(p,4,3)
            no_dial(a);no_dial(b);no_dial(denied)
        metrics[mode+"-actual"]={"limit":8,"base":base,"active":active,"drained":drained,"after_retry":after,
            "events":upstream.events,"direct_backend_peer":actual1,"upstream_backend_peer":actual2,
            "reported_direct_bound":bound1,"reported_routed_bound":bound2}
    checked(mode+": independent direct and chained paths active together under 8 FD, no premature payload, coalesced response/tunnel bytes, BND, half-close and same-process retry")


def failure_cases(exe,mode):
    actions=["bad-method","short-method","refuse","bad-version","bad-reserved","bad-atyp","bad-ip","zero-bound","short-address","stall","success"]
    with tempfile.TemporaryDirectory(prefix="route-errors-") as tmp,listener() as a,listener() as b,hop(b.getsockname()[1],actions) as upstream:
        pa,pb=a.getsockname()[1],b.getsockname()[1]
        doc=configured(mode,pa,pb,upstream.server_address[1],ms=700)
        file=Path(tmp)/"config.json";file.write_bytes(encoded(doc))
        elapsed={}
        with proxy(exe,0,700,flags=["--config",str(file)],fd_limit=10) as (port,p):
            base=wait_shape(p,4,3)
            for i,action in enumerate(actions[:-1]):
                start=time.monotonic()
                error=(504 if action=="stall" else 502) if mode=="http" else 1
                fail_route(port,mode,pb,error)
                elapsed[action]=(time.monotonic()-start)*1000
                if action=="stall":
                    assert 550<=elapsed[action]<=1400, elapsed
                wait_events(upstream,i+1)
                no_dial(b);no_dial(a)
                wait_shape(p,4,3)
            # Same process and same configured hop, after all rejects.
            with socket_to(port) as c:
                begin(c,mode,pb);bound=finish(c,mode)
                s,actual=b.accept()
                with s:
                    if mode=="socks5":assert bound==actual
                    transfer(c,s,b"after-failure")
                    halfclose(c,s)
            wait_events(upstream,len(actions))
            after=wait_shape(p,4,3)
            assert p.poll() is None
        metrics[mode+"-faults"]={"base":base,"after":after,"elapsed_ms":elapsed,"events":upstream.events}
    checked(mode+": ten upstream negotiation/protocol/failure/deadline errors close without direct fallback; 10-FD same listener recovery")
    with tempfile.TemporaryDirectory(prefix="route-unavailable-") as tmp,listener() as a,listener() as b,socket.socket() as blocked:
        blocked.bind((HOST,0))
        doc=configured(mode,a.getsockname()[1],b.getsockname()[1],blocked.getsockname()[1])
        file=Path(tmp)/"config.json";file.write_bytes(encoded(doc))
        with proxy(exe,0,6000,flags=["--config",str(file)]) as (port,p):
            fail_route(port,mode,b.getsockname()[1],502 if mode=="http" else 1)
            no_dial(a);no_dial(b)
            wait_shape(p,4,3)
    checked(mode+": real unavailable hop with reachable allowed target never falls back direct")


def chained_https(exe):
    with tempfile.TemporaryDirectory(prefix="route-https-") as tmp:
        root=Path(tmp)
        metrics["tls_certificates"]=certificates(root)
        with origin(root) as a, origin(root) as b:
            for mode in ("http","socks5"):
                with hop(b.server_port,["success","success"]) as upstream:
                    doc=configured(mode,a.server_port,b.server_port,upstream.server_address[1])
                    file=root/(mode+".json");file.write_bytes(encoded(doc))
                    with proxy(exe,0,6000,flags=["--config",str(file)]) as (port,p):
                        directpath=f"/probe/{mode}-direct"
                        viapath=f"/probe/{mode}-via"
                        wrongpath=f"/probe/{mode}-wrong-ca"
                        a0,b0=len(a.requests),len(b.requests)
                        metrics[mode+"-tls-direct"]=curl_https(root,mode,port,a.server_port,directpath,"good.pem")
                        assert len(a.requests)==a0+1 and a.requests[-1]["path"]==directpath and not upstream.events
                        metrics[mode+"-tls-via"]=curl_https(root,mode,port,b.server_port,viapath,"good.pem")
                        assert len(b.requests)==b0+1 and b.requests[-1]["path"]==viapath
                        wait_events(upstream,1)
                        assert b.requests[-1]["peer"]==upstream.events[0]["actual_bound"]
                        metrics[mode+"-tls-wrong"]=curl_https(root,mode,port,b.server_port,wrongpath,"wrong.pem",expected=60)
                        assert len(b.requests)==b0+1
                        wait_events(upstream,2)
                        assert b.connections[-1]==upstream.events[-1]["actual_bound"]
                        wait_shape(p,4,3)
                    metrics[mode+"-tls-hop-events"]=upstream.events
                checked(mode+": actual HTTPS curl direct and chained paths proven at origin/hop; good CA exact payload, wrong CA fails through chained hop")


def main(exe):
    configuration(exe)
    explicit_direct(exe)
    for mode in ("http","socks5"):
        actual_routes(exe,mode)
        failure_cases(exe,mode)
    chained_https(exe)


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("executable")
    a=ap.parse_args()
    try:
        main(str(Path(a.executable).resolve(strict=True)))
    except BaseException as e:
        print(json.dumps({"status":"failed","cases":cases,"metrics":metrics,"error":str(e)},indent=2))
        raise
    print(json.dumps({"status":"passed","checks":len(cases),"cases":cases,"metrics":metrics},indent=2))
