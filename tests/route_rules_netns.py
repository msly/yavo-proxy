#!/usr/bin/env python3
"""Optional Linux user+network namespace fixture. No host route/interface changes.
Only explicitly assigned documentation addresses are used; no internet access.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys

from auth_loopback import auth_socks, header, policy
from inbounds_loopback import configured, inlet, running
from ipv6_loopback import V6, client, fail_http, ipv6, key, listener, opened, response_bound
from loopback import HOST, TIMEOUT, no_dial, request, status
from outbounds_loopback import upstream
from pressure_loopback import halfclose, wait_shape
from routes_loopback import hop, transfer, wait_events
from socks5_loopback import closed, greet, ipv4, reply
from udp_v2_loopback import endpoint

FOUR = ("192.0.2.1", "192.0.2.2", "192.0.2.9")
SIX = "2001:db8::1"


class Unavailable(RuntimeError):
    pass


def denied(message):
    return "operation not permitted" in message.lower() or "permission denied" in message.lower()


@contextlib.contextmanager
def doc_listener(ip, port=0):
    assert ip in (*FOUR, SIX)
    with socket.socket(socket.AF_INET6 if ip == SIX else socket.AF_INET) as s:
        if ip == SIX: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.bind((ip,port));s.listen(8);s.settimeout(TIMEOUT)
        yield s


def ns_conf(parent):
    actual=os.readlink("/proc/self/ns/net")
    try:
        observed_parent=os.readlink(f"/proc/{os.getppid()}/ns/net")
    except PermissionError:
        raise Unavailable("direct parent namespace identity unavailable")
    assert observed_parent == parent and actual != parent, "not an isolated child network namespace"
    ip=shutil.which("ip")
    if ip is None: raise Unavailable("ip tool unavailable")
    def call(*args):
        result=subprocess.run([ip,*args],text=True,capture_output=True,timeout=5)
        if result.returncode:
            if denied(result.stderr):
                raise Unavailable("private namespace setup: "+result.stderr.strip())
            raise RuntimeError("private namespace setup failed: "+result.stderr.strip())
        return result.stdout
    def links():
        return [x["ifname"] for x in json.loads(call("-j","link","show"))]
    assert links()==["lo"], "unexpected interface; refuse any configuration"
    # Check that no routes to another network exist before configuring local
    # test addresses. Never add a default route, veth, forwarding or bridge.
    assert json.loads(call("-j","route","show","table","main"))==[]
    assert json.loads(call("-j","-6","route","show","table","main"))==[]
    call("link","set","dev","lo","up")
    for address in FOUR: call("addr","add",address+"/32","dev","lo")
    call("-6","addr","add",SIX+"/128","dev","lo","nodad")
    assert links()==["lo"]
    assert not any(x.get("dst")=="default" for x in json.loads(call("-j","route","show","table","all")))
    assert not any(x.get("dst")=="default" for x in json.loads(call("-j","-6","route","show","table","all")))
    return {"only_interface":"lo","no_default_route":True,"namespace_different_from_parent":True,
            "documentation_addresses":[*FOUR,SIX]}


def direct_exchange(front, mode, server, label):
    ip,port=endpoint(server)
    with client(front) as c:
        if mode=="http":
            c.sendall(request(key(ip,port),extra_fields=header()))
            assert status(c)==200
            bound=None
        else:
            auth_socks(c)
            c.sendall(ipv6(port,ip) if ":" in ip else ipv4(port,ip))
            bound=response_bound(c)
        peer,actual=server.accept()
        with peer:
            if bound is not None: assert bound==actual[:2],(bound,actual)
            transfer(c,peer,label);halfclose(c,peer)
        return {"target":key(ip,port),"peer":actual[:2],"socks_bound":bound}


def run(exe,parent):
    identity=ns_conf(parent)
    with doc_listener(FOUR[0]) as a, doc_listener(FOUR[1],endpoint(a)[1]) as b, \
         doc_listener(FOUR[2],endpoint(a)[1]) as denied, doc_listener(SIX) as c, \
         listener(HOST) as chain, hop(endpoint(chain)[1],["success"]) as alpha:
        targets=[endpoint(x) for x in (a,b,c,chain)]
        doc=policy(configured(targets,[inlet("web","http"),inlet("socks","socks5",ip=V6)],ms=4000))
        del doc["routes"]
        doc["socks5Upstreams"]=[upstream("alpha",alpha.server_address[1])]
        doc["hostAliases"]={key(*targets[-1]):f"hop.example.test:{targets[-1][1]}"}
        doc["routeRules"]=[{"domainSuffix":"example.test","outbound":"alpha"},
                           {"cidr":"192.0.2.0/24","outbound":"direct"},
                           {"cidr":"2001:db8::/32","outbound":"direct"}]
        with running(exe,doc,limit=12) as (fronts,p):
            base=wait_shape(p,5,5)
            assert not alpha.events
            fail_http(fronts["web"],request(key(*endpoint(denied)),extra_fields=header()),403)
            with client(fronts["socks"]) as sock:
                auth_socks(sock);sock.sendall(ipv4(endpoint(denied)[1],FOUR[2]));reply(sock,2);closed(sock)
            no_dial(denied)
            observations=[
                direct_exchange(fronts["web"],"http",a,b"doc-v4-a"),
                direct_exchange(fronts["socks"],"socks5",b,b"doc-v4-b"),
                direct_exchange(fronts["socks"],"socks5",c,b"doc-v6"),
            ]
            assert not alpha.events
            wait_shape(p,5,5)
            with contextlib.ExitStack() as stack:
                sock,peer,_=opened(stack,fronts["web"],"http",chain,hostname="hop.example.test",auth=True)
                transfer(sock,peer,b"explicit-loopback-hop");halfclose(sock,peer)
            wait_events(alpha,1)
            after=wait_shape(p,5,5)
            no_dial(denied)
        assert endpoint(a)[1]==endpoint(b)[1]==endpoint(denied)[1]
    return {"status":"passed","checks":4,"scope":"only own temporary Linux user+net namespace; assigned documentation addresses, not real external network or TUN",
            "namespace":identity,"observations":observations,"baseline":base,"after":after,"hop":alpha.events,
            "binary_sha256":hashlib.sha256(Path(exe).read_bytes()).hexdigest()}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary",type=Path)
    parser.add_argument("--inside-from",help=argparse.SUPPRESS)
    args=parser.parse_args();exe=str(args.binary.resolve(strict=True))
    if args.inside_from is not None:
        try:
            print(json.dumps(run(exe,args.inside_from),sort_keys=True))
        except Unavailable as e:
            print(json.dumps({"status":"unavailable","checks":0,"reason":str(e),
                              "scope":"failed private namespace setup, no proxy workload started"},sort_keys=True))
            print(str(e),file=sys.stderr)
            sys.exit(77)
    else:
        unshare=shutil.which("unshare")
        if unshare is None:
            print(json.dumps({"status":"unavailable","checks":0,"reason":"unshare tool unavailable"}))
            sys.exit(77)
        parent=os.readlink("/proc/self/ns/net")
        result=subprocess.run([unshare,"-Urn","--",sys.executable,"-B",str(Path(__file__).resolve()),exe,
                               "--inside-from",parent],capture_output=True,timeout=90)
        assert os.readlink("/proc/self/ns/net")==parent
        if result.returncode and not result.stdout and result.stderr.startswith(b"unshare:") and denied(result.stderr.decode(errors="replace")):
            print(json.dumps({"status":"unavailable","checks":0,"reason":result.stderr.decode(errors="replace").strip(),
                              "scope":"private namespace could not start, no proxy workload started"}))
            sys.stderr.buffer.write(result.stderr)
            sys.exit(77)
        sys.stdout.buffer.write(result.stdout);sys.stderr.buffer.write(result.stderr)
        if result.returncode != 0: sys.exit(result.returncode)
