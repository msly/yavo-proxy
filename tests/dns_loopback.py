#!/usr/bin/env python3
"""One explicit DNS-over-TCP A query per authorized connection, all peers owned locally."""
import argparse
import concurrent.futures
import contextlib
from collections import deque
import json
from pathlib import Path
import socket
import socketserver
import struct
import tempfile
import threading
import time

from config_loopback import encoded, rejected_args, setup
from host_aliases_loopback import addr, begin_name, curl_name, dns_certificates, fail_http, fail_socks, head
from http_forward_loopback import curl_get, check_origin, receive_request, response, req
from https_loopback import origin
from loopback import HOST, TIMEOUT, exact, listener, no_dial, socket_to, status
from pressure_loopback import exchange_once, halfclose, wait_shape
from routes_loopback import configured, finish, hop, transfer, wait_events
from sessions_loopback import configured_proxy
from socks5_loopback import closed, ipv4
from udp_loopback import associate, roundtrip, silent, udp

cases, metrics = [], {}


def checked(label):
    cases.append(label)


def dns_policy(doc, resolver, names, ms=600):
    return {**doc, "dnsResolver": {"ip": HOST, "port": resolver, "timeoutMs": ms},
            "dnsHosts": {str(k): v for k, v in names.items()}}


def decode_question(query):
    # Independent fixture for the exact standard wire query, no product code.
    ident, flags, qd, an, ns, ar = struct.unpack("!6H", query[:12])
    assert flags == 0x0100 and (qd, an, ns, ar) == (1, 0, 0, 0)
    labels = []
    pos = 12
    while True:
        n = query[pos]
        pos += 1
        if n == 0:
            break
        assert 1 <= n <= 63 and pos + n <= len(query)
        labels.append(query[pos:pos+n].decode("ascii"))
        pos += n
    assert query[pos:] == b"\0\1\0\1"
    return ident, ".".join(labels), query[12:pos]


def answer(query, *, addresses=(HOST,), uncompressed=False):
    ident, name, owner = decode_question(query)
    data = struct.pack("!6H", ident, 0x8180, 1, len(addresses), 0, 0) + query[12:]
    for ip in addresses:
        data += (owner if uncompressed else b"\xc0\x0c") + struct.pack("!HHIH", 1, 1, 22, 4) + socket.inet_aton(ip)
    return data


def alter(data, at, patch):
    return data[:at] + patch + data[at+len(patch):]


class DnsHandler(socketserver.BaseRequestHandler):
    def handle(self):
        client, server = self.request, self.server
        client.settimeout(TIMEOUT)
        event = {"done": False, "peer": self.client_address}
        with server.lock:
            action = server.actions.popleft() if server.actions else "unexpected"
            event["action"] = action
            server.events.append(event)
        try:
            n = struct.unpack("!H", exact(client, 2))[0]
            assert 12 <= n <= 271
            query = exact(client, n)
            ident, host, owner = decode_question(query)
            event.update(host=host, query_hex=query.hex(), id=ident)
            assert host in server.names, host
            if action == "stall":
                # No reply; the proxy must close this socket by its deadline.
                event["closed"] = client.recv(1) == b""
                assert event["closed"]
                return
            if action == "close":
                return
            data = answer(query)
            if action == "multi":
                data = answer(query, addresses=(HOST, HOST), uncompressed=True)
            elif action == "mixed":
                data = answer(query, addresses=(HOST, "127.0.0.2"))
            elif action == "outside":
                data = answer(query, addresses=("192.0.2.1",))
            elif action == "id":
                data = alter(data, 1, b"\x02")
            elif action == "question":
                data = alter(data, 13, b"z")
            elif action == "tc":
                data = alter(data, 2, b"\x83")
            elif action == "rcode":
                data = alter(data, 3, b"\x83")
            elif action == "noanswer":
                data = answer(query, addresses=())
            elif action == "many":
                data = answer(query, addresses=(HOST,)*17)
            elif action == "pointer":
                data = alter(data, len(query), b"\xc0" + bytes([len(query)]))
            elif action == "owner":
                data = alter(data, len(query), b"\xc0\x0d")
            elif action == "type":
                data = alter(data, len(query)+2, b"\0\x05")
            elif action == "class":
                data = alter(data, len(query)+4, b"\0\x03")
            elif action == "rdlength":
                data = alter(data, len(query)+10, b"\0\x05")
            elif action == "additional":
                data = alter(data, 10, b"\0\x01")
            elif action == "tail":
                data += b"\0"
            elif action == "truncated":
                client.sendall(struct.pack("!H", len(data)) + data[:-1])
                client.shutdown(socket.SHUT_WR)
                return
            elif action in ("slow-prefix","slow-body"):
                frame = struct.pack("!H", len(data)) + data
                client.sendall(frame[:1] if action == "slow-prefix" else frame[:-1])
                event["closed"] = client.recv(1) == b""
                assert event["closed"]
                return
            elif action == "oversize":
                client.sendall(b"\x02\x01") # 513-byte frame length, no body
                assert client.recv(1) == b""
                return
            elif action == "zero":
                client.sendall(b"\0\0")
                assert client.recv(1) == b""
                return
            else:
                assert action in ("ok", "split", "case"), action
                if action == "case":
                    # Case variation in the echoed question/owner labels.
                    data = data[:12] + data[12:len(query)].upper() + data[len(query):]
            frame = struct.pack("!H",len(data)) + data
            if action == "split":
                for frag in (frame[:1],frame[1:5],frame[5:-1],frame[-1:]):
                    client.sendall(frag)
                    time.sleep(.008)
            else:
                client.sendall(frame)
            # Resolver does not need to EOF; this proves proxy closes the
            # dedicated DNS connection before continuing to the target.
            event["closed"] = client.recv(1) == b""
            assert event["closed"]
        except BaseException as exc:
            event["error"] = repr(exc)
        finally:
            event["done"] = True


@contextlib.contextmanager
def resolver(actions, names):
    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True
    with Server((HOST,0), DnsHandler) as server:
        server.actions = deque(actions)
        server.events = []
        server.names = set(names)
        server.lock = threading.Lock()
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval":.01}, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(TIMEOUT)
            assert not thread.is_alive()
            assert all(e["done"] and "error" not in e for e in server.events), server.events
            assert not server.actions, list(server.actions)


def seen(server,n,done=True):
    end=time.monotonic()+TIMEOUT
    while len(server.events) < n or (done and not all(e["done"] for e in server.events[:n])) or (not done and not all("host" in e for e in server.events[:n])):
        assert time.monotonic()<end,server.events
        time.sleep(.005)
    assert len(server.events)==n and all("error" not in e for e in server.events)
    return server.events


def invalid_config(exe):
    with listener() as backend, listener() as dns, tempfile.TemporaryDirectory(prefix="dns-config-") as tmp:
        a, d = backend.getsockname()[1], dns.getsockname()[1]
        base=setup("http",[a])
        good=dns_policy(base,d,{a:"direct.p9.test:443"})
        spec=good["dnsResolver"]
        checks=[({**base,"dnsResolver":spec},"dns-config-pair"),
                ({**base,"dnsHosts":good["dnsHosts"]},"dns-config-pair"),
                ({**good,"dnsResolver":{**spec,"ip":"127.0.0.2"}},"dns-ip"),
                ({**good,"dnsResolver":{**spec,"port":a}},"dns-port-conflict"),
                ({**good,"listenPort":d},"dns-port-conflict"),
                ({**good,"dnsResolver":{**spec,"timeoutMs":0}},"integer-range"),
                ({**good,"dnsResolver":{**spec,"timeoutMs":60001}},"integer-range"),
                ({**good,"dnsResolver":{**spec,"foo":1}},"unknown-key"),
                ({**good,"dnsResolver":{"ip":HOST,"port":d}},"missing-dns-key"),
                ({**good,"dnsHosts":{}},"no-host-aliases"),
                ({**good,"dnsHosts":{"0":"direct.p9.test:443"}},"unknown-key"),
                ({**good,"dnsHosts":{str(a):"host:443"}},"host-alias-authority"),
                ({**good,"hostAliases":{str(a):"DIRECT.P9.TEST:443"}},"duplicate-host-alias")]
        path=Path(tmp)/"config.json"
        for doc, cause in checks:
            path.write_bytes(encoded(doc));rejected_args(exe,["--config",str(path)],cause=cause)
        data=encoded(good).replace(b'"timeoutMs":600}',b'"timeoutMs":600,"timeout\\u004ds":600}')
        assert data!=encoded(good)
        path.write_bytes(data);rejected_args(exe,["--config",str(path)],cause="duplicate-key")
        no_dial(backend);no_dial(dns)
    checked("14 invalid DNS configs including decoded duplicate, non-loopback, collision and static/dynamic authority conflict before bind/dial")


def connected(port,mode,backend,name,virtual,label):
    with socket_to(port) as c:
        begin_name(c,mode,name,virtual)
        bound=finish(c,mode)
        peer,actual=backend.accept()
        with peer:
            if mode=="socks5": assert bound==actual
            transfer(c,peer,label)
            halfclose(c,peer)


def policy_paths(exe,mode):
    with listener() as a, listener() as b, hop(b.getsockname()[1],["success"]) as upstream, resolver(["split","multi","case"],["direct.p9.test","chain.p9.test"]) as ds:
        pa,pb=a.getsockname()[1],b.getsockname()[1]
        doc=dns_policy(configured(mode,pa,pb,upstream.server_address[1]),ds.server_address[1],
            {pa:"DIRECT.P9.TEST:443",pb:"chain.p9.test:8443"})
        doc["hostAliases"]={str(pa):"static.p11.test:443"}
        with configured_proxy(exe,doc,fd_limit=8) as (port,p):
            # Completely unauthorized name/port, Host disagreement and
            # malformed request are checked before the resolver is contacted.
            if mode=="http":
                for raw,code in ((head("unknown.p9.test:443"),403),(head("direct.p9.test:444"),403),
                    (head("direct.p9.test:443","chain.p9.test:8443"),403),
                    (head("direct.p9.test:443",extra=b"Content-Length: 0\r\n"),400)):
                    fail_http(port,raw,code)
            else:
                for raw,code in ((addr("unknown.p9.test",443),2),(addr("direct.p9.test",444),2),
                    (addr("direct.p9.test.",443),8),(addr("direct.p9.test",443,cmd=3),7)):
                    fail_socks(port,raw,code)
            exchange_once(port,a,mode,b"numeric")
            connected(port,mode,a,"static.p11.test",443,b"static")
            assert not ds.events and not upstream.events
            no_dial(a);no_dial(b);wait_shape(p,4,3)
            connected(port,mode,a,"dIrEcT.P9.TEST",443,b"dynamic-split")
            assert seen(ds,1)[0]["host"]=="direct.p9.test"
            assert not upstream.events
            connected(port,mode,b,"chain.p9.test",8443,b"dynamic-multi")
            assert seen(ds,2)[1]["host"]=="chain.p9.test"
            wait_events(upstream,1);assert upstream.events[0]["request_hex"]==ipv4(pb).hex()
            connected(port,mode,a,"direct.p9.test",443,b"fresh-case")
            events=seen(ds,3);assert events[2]["host"]=="direct.p9.test"
            assert all(e["closed"] for e in events)
            wait_shape(p,4,3);no_dial(a);no_dial(b)
            metrics[mode+"_paths"]={"dns":events,"hop":upstream.events}
    checked(mode+": authorized DNS names only, numeric/static zero lookups, exact split/multi/case responses, independent routes, no cache, 8 FD recovery")


def failures(exe):
    actions=["id","question","tc","rcode","noanswer","many","pointer","owner","type","class","rdlength","additional","tail","truncated","oversize","zero","mixed","outside","close","stall","slow-prefix","slow-body"]
    with listener() as a, resolver([*actions,"ok","outside","ok"],["direct.p9.test"]) as ds:
        pa=a.getsockname()[1]
        doc=dns_policy(setup("http",[pa],ms=2000),ds.server_address[1],{pa:"direct.p9.test:443"},ms=160)
        with configured_proxy(exe,doc,fd_limit=8) as (port,p):
            results={}
            for i,action in enumerate(actions,1):
                start=time.monotonic()
                fail_http(port,head("direct.p9.test:443"),504 if action in ("stall","slow-prefix","slow-body") else 502)
                elapsed=(time.monotonic()-start)*1000
                seen(ds,i)
                no_dial(a);wait_shape(p,4,3)
                if action in ("stall","slow-prefix","slow-body"):assert 120<=elapsed<650,elapsed
                results[action]=elapsed
            connected(port,"http",a,"direct.p9.test",443,b"first-good")
            seen(ds,len(actions)+1)
            # Same name changed to non-authorized answer: must query again
            # and reject; a previous successful endpoint is not cached.
            fail_http(port,head("direct.p9.test:443"),502)
            seen(ds,len(actions)+2);no_dial(a)
            connected(port,"http",a,"direct.p9.test",443,b"retry")
            seen(ds,len(actions)+3);wait_shape(p,4,3)
            metrics["failure"]={"elapsed_ms":results,"dns":ds.events}
    checked("22 malformed, oversized, non-authorized, EOF and stalled/partially delivered DNS responses never dial; new answers revalidated after success and failure; deadline and reuse")


def selected_failure(exe):
    with listener() as a, listener() as b, hop(b.getsockname()[1],["refuse","success"]) as upstream, resolver(["outside","ok","ok"],["chain.p9.test"]) as ds:
        pa,pb=a.getsockname()[1],b.getsockname()[1]
        doc=dns_policy(configured("http",pa,pb,upstream.server_address[1]),ds.server_address[1],{pb:"chain.p9.test:443"})
        with configured_proxy(exe,doc,fd_limit=8) as (port,p):
            fail_http(port,head("chain.p9.test:443"),502)
            seen(ds,1);assert not upstream.events;no_dial(a);no_dial(b)
            fail_http(port,head("chain.p9.test:443"),502)
            seen(ds,2);wait_events(upstream,1);no_dial(a);no_dial(b)
            connected(port,"http",b,"chain.p9.test",443,b"chain-retry")
            seen(ds,3);wait_events(upstream,2)
            assert all(e["request_hex"]==ipv4(pb).hex() for e in upstream.events)
            wait_shape(p,4,3)
            metrics["selected_failure"]={"dns":ds.events,"hop":upstream.events}
    # Hold a TCP port bound but not listening so an attempted connection
    # fails without falling back to OS DNS or another destination.
    with listener() as a, socket.socket(socket.AF_INET,socket.SOCK_STREAM) as offline:
        pa=a.getsockname()[1];offline.bind((HOST,0))
        doc=dns_policy(setup("socks5",[pa]),offline.getsockname()[1],{pa:"direct.p9.test:443"})
        with configured_proxy(exe,doc) as (port,p):
            fail_socks(port,addr("direct.p9.test",443),1)
            no_dial(a);wait_shape(p,4,3)
    checked("DNS failure prevents selected upstream dial; hop refusal no direct fallback; resolver TCP refusal fails closed; retry")

def maximum_question(exe):
    host=".".join(["a"*63,"b"*63,"c"*63,"d"*61])
    assert len(host)==253
    with listener() as a, resolver(["ok"],[host]) as ds:
        pa=a.getsockname()[1]
        doc=dns_policy(setup("socks5",[pa]),ds.server_address[1],{pa:host+":65535"})
        with configured_proxy(exe,doc) as (port,p):
            connected(port,"socks5",a,host.upper(),65535,b"long-name")
            events=seen(ds,1);assert len(bytes.fromhex(events[0]["query_hex"]))==271
            wait_shape(p,4,3)
            metrics["maximum_question"]=events
    checked("maximum 253-byte configured name, 271-byte exact TCP DNS query and 65535 virtual port")

def resource_bounds(exe):
    with listener() as a, resolver(["stall","ok"],["direct.p9.test"]) as ds:
        pa=a.getsockname()[1]
        # 6 FD: first client+resolver uses all free FDs. Can't reliably force
        # second accepted client under this limit; use 7 for a second accepted
        # client, but fail its resolver acquisition while the first stalls.
        doc=dns_policy(setup("http",[pa],ms=1600),ds.server_address[1],{pa:"direct.p9.test:443"},ms=850)
        with configured_proxy(exe,doc,fd_limit=7) as (port,p):
            with socket_to(port) as c:
                c.sendall(head("direct.p9.test:443"))
                seen(ds,1,done=False);wait_shape(p,6,3)
                fail_http(port,head("direct.p9.test:443"),502)
                assert len(ds.events)==1
                assert status(c)==504;closed(c)
            seen(ds,1);wait_shape(p,4,3);no_dial(a)
            connected(port,"http",a,"direct.p9.test",443,b"recovered")
            seen(ds,2);after=wait_shape(p,4,3)
            metrics["lowfd"]={"after":after,"dns":ds.events}
    # Two concurrent real resolver connections; independent query identity,
    # no threads added by DNS and no retained resolver socket during tunnels.
    with listener() as a, resolver(["stall","stall","ok"],["direct.p9.test"]) as ds:
        pa=a.getsockname()[1]
        doc=dns_policy(setup("socks5",[pa],ms=1800),ds.server_address[1],{pa:"direct.p9.test:443"},ms=800)
        with configured_proxy(exe,doc,fd_limit=8) as (port,p),contextlib.ExitStack() as stack:
            c1=stack.enter_context(socket_to(port));begin_name(c1,"socks5","direct.p9.test",443)
            seen(ds,1,done=False)
            c2=stack.enter_context(socket_to(port));begin_name(c2,"socks5","direct.p9.test",443)
            seen(ds,2,done=False);live=wait_shape(p,8,3)
            from socks5_loopback import reply
            reply(c1,1);closed(c1);reply(c2,1);closed(c2)
            seen(ds,2);wait_shape(p,4,3);no_dial(a)
            connected(port,"socks5",a,"direct.p9.test",443,b"concurrent-retry")
            seen(ds,3);wait_shape(p,4,3)
            metrics["parallel"]={"live":live,"dns":ds.events}
    checked("7 FD resolver acquisition failure during another lookup and same-process retry; 8 FD concurrent stalled queries close before successful retry")


def udp_unchanged(exe):
    with udp() as backend,udp() as client,resolver([],["direct.p9.test"]) as ds:
        pa=backend.getsockname()[1]
        doc=dns_policy({**setup("socks5",[pa]),"udpAssociate":True},ds.server_address[1],{pa:"direct.p9.test:443"})
        with configured_proxy(exe,doc,fd_limit=8) as (port,p):
            fail_socks(port,addr("direct.p9.test",443,cmd=3),8)
            silent(backend,client)
            with socket_to(port) as control:
                front=associate(control,client)
                packet=b"\0\0\0\3"+addr("direct.p9.test",443)[4:]+b"denied"
                client.sendto(packet,front)
                silent(backend,client,delay=.25)
                roundtrip(client,front,backend,b"\0",b"\xff\0")
                control.shutdown(socket.SHUT_WR)
                closed(control)
            wait_shape(p,4,3)
            assert not ds.events
    checked("UDP ASSOCIATE/domain datagrams never consult the configured DNS TCP server; numeric UDP remains byte-exact")

def deadline(exe):
    with listener() as a, resolver(["stall"],["direct.p9.test"]) as ds:
        pa=a.getsockname()[1]
        doc=dns_policy(setup("http",[pa],ms=220),ds.server_address[1],{pa:"direct.p9.test:443"},ms=2000)
        with configured_proxy(exe,doc) as (port,p):
            start=time.monotonic()
            fail_http(port,head("direct.p9.test:443"),504)
            elapsed=(time.monotonic()-start)*1000
            assert 165<=elapsed<650,elapsed
            seen(ds,1);no_dial(a);wait_shape(p,4,3)
            metrics["handshake_cap_ms"]=elapsed
    checked("resolver-specific deadline cannot extend original handshake budget")


def real_clients(exe):
    with tempfile.TemporaryDirectory(prefix="p11-dns-ca-") as tmp:
        root=Path(tmp)
        metrics["certificate"]=dns_certificates(root)
        with origin(root) as a,origin(root) as b:
            for mode in ("http","socks5"):
                pa,pb=a.server_port,b.server_port
                with hop(pb,["success","success"]) as upstream, resolver(["ok","multi","ok","ok"],["direct.p9.test","chain.p9.test"]) as ds:
                    doc=dns_policy(configured(mode,pa,pb,upstream.server_address[1]),ds.server_address[1],{pa:"direct.p9.test:443",pb:"chain.p9.test:443"})
                    with configured_proxy(exe,doc,fd_limit=8) as (port,p):
                        results={}
                        for server,name,label in ((a,"direct.p9.test","direct"),(b,"chain.p9.test","chain")):
                            path=f"/probe/p11-{mode}-{label}-good"
                            results[label+"_good"]=curl_name(root,mode,port,name,path,"good.pem",0)
                            assert server.requests[-1]["path"]==path
                            req_count=len(server.requests)
                            results[label+"_bad_ca"]=curl_name(root,mode,port,name,f"/probe/p11-{mode}-{label}-bad","wrong.pem",60)
                            assert len(server.requests)==req_count
                            wait_shape(p,4,3)
                        seen(ds,4);wait_events(upstream,2)
                        assert all(e["request_hex"]==ipv4(pb).hex() for e in upstream.events)
                        before=(len(ds.events),len(a.connections),len(b.connections))
                        results["unknown"]=curl_name(root,mode,port,"unknown.p11.invalid","/p11/unknown","good.pem",-1)
                        assert before==(len(ds.events),len(a.connections),len(b.connections))
                        metrics[mode+"_tls"]={"curl":results,"dns":ds.events,"hop":upstream.events}
        with listener() as a, listener() as b, hop(b.getsockname()[1],["success"]) as upstream, resolver(["ok","multi"],["direct.p9.test","chain.p9.test"]) as ds:
            pa,pb=a.getsockname()[1],b.getsockname()[1]
            doc=dns_policy(configured("http",pa,pb,upstream.server_address[1]),ds.server_address[1],{pa:"direct.p9.test:80",pb:"chain.p9.test:80"})
            doc["httpForward"]=True
            body=b"dns forward\0\xff"*200
            with configured_proxy(exe,doc) as (port,p), concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                results={}
                # A body-bearing request is rejected before DNS, not just dial.
                fail_http(port,req("GET","http://direct.p9.test/path","direct.p9.test",b"Content-Length: 1\r\n"),400)
                assert not ds.events;no_dial(a);no_dial(b)
                for server,name in ((a,"direct.p9.test"),(b,"chain.p9.test")):
                    future=pool.submit(receive_request,server,response(body))
                    got=curl_get(root,port,f"http://{name}/p11?q=1",body,label=name)
                    observed=future.result(timeout=TIMEOUT)
                    check_origin(observed["request"],"GET","/p11?q=1",name)
                    results[name]={"curl":got,"origin":observed}
                seen(ds,2);wait_events(upstream,1)
                assert upstream.events[0]["request_hex"]==ipv4(pb).hex()
                wait_shape(p,4,3)
                metrics["ordinary_http"]={"results":results,"dns":ds.events,"hop":upstream.events}
    checked("real curl HTTP CONNECT/SOCKS5h DNS SAN and wrong CA, no unknown-name lookup; actual normal HTTP GET through DNS direct/chained paths and byte-exact origin response")


def main(exe):
    invalid_config(exe)
    for mode in ("http","socks5"):
        policy_paths(exe,mode)
    failures(exe)
    selected_failure(exe)
    maximum_question(exe)
    resource_bounds(exe)
    udp_unchanged(exe)
    deadline(exe)
    real_clients(exe)
    print(json.dumps({"status":"passed","checks":len(cases),"cases":cases,"metrics":metrics},sort_keys=True))


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("executable",type=Path)
    main(str(parser.parse_args().executable.resolve(strict=True)))
