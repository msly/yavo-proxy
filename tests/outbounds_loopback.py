#!/usr/bin/env python3
"""Real P21 exact per-target selection of two separately owned SOCKS5 hops."""
import argparse
import contextlib
import copy
import json
import socket
from pathlib import Path
import tempfile

from auth_loopback import auth_socks, header, policy
from config_loopback import encoded, rejected_args, setup
from dns6_loopback import resolver
from inbounds_loopback import configured, inlet, running
from ipv6_loopback import V6, begin, client, fail_http, fail_socks, hop as hop6, ipv6, key, listener, opened
from loopback import HOST, no_dial, request, status
from pressure_loopback import halfclose, wait_shape
from routes_loopback import hop, transfer, wait_events
from socks5_loopback import closed, greet, ipv4, reply
from udp_v2_loopback import associate, endpoint, roundtrip, silent, udp, wire

cases, metrics = [], {}


def upstream(name, port):
    return {"name": name, "ip": HOST, "port": port}


def settings(targets, entries, alpha, beta, *, ms=5000):
    doc = configured(targets, entries, ms=ms)
    doc["socks5Upstreams"] = [upstream("alpha", alpha), upstream("beta", beta)]
    doc["routes"][key(*targets[1])] = "alpha"
    doc["routes"][key(*targets[2])] = "beta"
    return doc


def config_boundaries(exe):
    with contextlib.ExitStack() as stack:
        direct, a, b, left, right, dns, denied = [stack.enter_context(listener(HOST)) for _ in range(7)]
        targets = [endpoint(s) for s in (direct, a, b)]
        base = settings(targets, [inlet("web", "http"), inlet("socks", "socks5")],
                        endpoint(left)[1], endpoint(right)[1])
        single = {k: copy.deepcopy(v) for k, v in base.items() if k != "inbounds"}
        single.update(protocol="http", listenPort=0)
        raw = encoded(single)
        bad = []

        def add(doc, cause):
            bad.append((encoded(doc), cause))

        def changed_hop(i, **changes):
            doc = copy.deepcopy(single)
            doc["socks5Upstreams"][i].update(changes)
            return doc

        add({**single, "socks5Upstreams": []}, "no-upstreams")
        add({**single, "socks5Upstreams": {}}, "expected-upstreams-array")
        add({**single, "socks5Upstreams": [1]}, "object")
        add(changed_hop(1, name="AlPhA"), "duplicate-upstream-name")
        add(changed_hop(1, port=endpoint(left)[1]), "duplicate-upstream-endpoint")
        add(changed_hop(1, name="Direct"), "upstream-name")
        add(changed_hop(1, name="bad,label"), "upstream-name")
        add(changed_hop(1, ip="127.0.0.2"), "upstream-ip")
        add(changed_hop(1, ip="192.0.2.1"), "upstream-ip")
        add(changed_hop(1, port=targets[0][1]), "upstream-port-conflict")
        add(changed_hop(1, port=0), "integer-range")
        add({**single, "listenPort": endpoint(right)[1]}, "upstream-port-conflict")
        add({**single, "socks5Upstream": upstream("old", endpoint(dns)[1])}, "upstreams-exclusive")
        add({**setup("http", [targets[0][1]]), "socks5Upstreams": single["socks5Upstreams"]}, "upstreams-v2-only")
        add({k:v for k,v in single.items() if k!="routes"}, "missing-routes")
        add({**single, "routes": {**single["routes"], key(*targets[2]): "ALPHA"}}, "route-outbound")
        add({**single, "routes": {**single["routes"], key(*targets[2]): "unlisted"}}, "route-outbound")
        add({**single, "routes": {**single["routes"], key(*targets[2]): "alpha"}}, "unused-upstream")
        add({**single, "routes": {k:v for k,v in single["routes"].items() if k!=key(*targets[0])}}, "missing-route")
        add({**single, "dnsResolver": {"ip": HOST, "port": endpoint(right)[1], "timeoutMs": 200},
             "dnsHosts": {key(*targets[1]): "alpha.p21.test:443"}}, "dns-port-conflict")
        add({**base, "inbounds": [inlet("conflict", "http", port=endpoint(right)[1])]}, "inbound-service-conflict")
        add({**single, "protocol": "socks5", "udpAssociate": True,
             "udpTargets": [key(*targets[1])]}, "udp-upstream-unsupported")
        add({**single, "socks5Upstreams": single["socks5Upstreams"] + [
            upstream("gamma", endpoint(dns)[1]), upstream("delta", endpoint(denied)[1]), upstream("extra", 65534)]},
            "too-many-upstreams")
        add({**single, "socks5Upstreams": [upstream("alpha", endpoint(left)[1]), {"name": "beta", "port": endpoint(right)[1]}]},
            "missing-upstream-key")
        marker = b'"name":"alpha"'
        assert raw.count(marker)==1
        bad.append((raw.replace(marker,marker+b',"na\\u006de":"other"'), "duplicate-key"))
        bad.append((raw[:-1]+b',"socks5Upstream\\u0073":[]}', "duplicate-key"))
        add({**single, "unlisted": 1}, "unknown-key")
        with tempfile.TemporaryDirectory(prefix="proxy-outbounds-config-") as temp:
            config=Path(temp)/"invalid.json"
            for body, cause in bad:
                config.write_bytes(body)
                rejected_args(exe, ["--config",str(config)],cause=cause)
        for server in (direct,a,b,left,right,dns,denied):
            no_dial(server)
        metrics["config_rejections"]=len(bad)
    cases.append("strict multiple outbound configuration, exact labels, duplicate/unknown/unused rejection, local endpoint/listener/DNS/UDP conflicts before dial")


def shared_routes(exe):
    with listener(HOST) as direct, listener(HOST) as a, listener(V6) as b, listener(HOST) as denied, \
         hop(endpoint(a)[1], ["success","success"]) as alpha, hop6(endpoint(b), ["success","success"]) as beta:
        targets=[endpoint(x) for x in (direct,a,b)]
        doc=policy(settings(targets,[inlet("web","http",workers=2,waiting=2),
                                     inlet("socks","socks5",ip=V6,workers=2,waiting=2)],
                            alpha.server_address[1],beta.server_address[1]))
        # The label, not array or target position, chooses the outbound.
        doc["socks5Upstreams"].reverse()
        with running(exe, doc, limit=14) as (fronts,p):
            baseline=wait_shape(p,5,7)
            fail_http(fronts["web"],request(key(*targets[1])),407)
            with client(fronts["socks"]) as c:
                greet(c,b"\0",b"\5\xff");closed(c)
            fail_http(fronts["web"],request(key(*endpoint(denied)),extra_fields=header()),403)
            assert not alpha.events and not beta.events
            for server in (direct,a,b,denied): no_dial(server)
            with contextlib.ExitStack() as stk:
                d,dp,_=opened(stk,fronts["web"],"http",direct,auth=True)
                ac,ap,a_peer=opened(stk,fronts["socks"],"socks5",a,auth=True)
                bc,bp,b_peer=opened(stk,fronts["web"],"http",b,auth=True)
                active=wait_shape(p,11,10)
                assert len(alpha.events)==len(beta.events)==1
                assert tuple(alpha.events[0]["actual_bound"])==a_peer
                assert tuple(beta.events[0]["actual_bound"])==b_peer
                for c,peer,label in ((d,dp,b"direct"),(ac,ap,b"alpha"),(bc,bp,b"beta")): transfer(c,peer,label)
                for c,peer in ((d,dp),(ac,ap),(bc,bp)): halfclose(c,peer)
            wait_events(alpha,1);wait_events(beta,1)
            wait_shape(p,5,7)
            for mode,server,front in (("http",a,fronts["web"]),("socks5",b,fronts["socks"]),("socks5",direct,fronts["socks"])):
                with contextlib.ExitStack() as stk:
                    c,peer,_=opened(stk,front,mode,server,auth=True);transfer(c,peer,b"other-ingress");halfclose(c,peer)
            wait_events(alpha,2);wait_events(beta,2)
            drained=wait_shape(p,5,7)
            no_dial(denied)
        metrics["shared_routes"]={"limit":14,"baseline":baseline,"active":active,"drained":drained,
                                  "alpha":alpha.events,"beta":beta.events}
    cases.append("two actual authenticated IPv4/IPv6 inbounds share direct and distinct IPv4/IPv6 SOCKS5 hops, exact BND, three concurrent tunnels and low-FD recovery")


def no_fallback(exe):
    with listener(HOST) as direct, listener(HOST) as a, listener(V6) as b, \
         hop(endpoint(a)[1],["refuse","bad-method","success"]) as alpha, hop6(endpoint(b),["success"]) as beta:
        targets=[endpoint(x) for x in (direct,a,b)]
        doc=settings(targets,[inlet("both","mixed")],alpha.server_address[1],beta.server_address[1])
        with running(exe,doc,limit=9) as (fronts,p):
            front=fronts["both"];base=wait_shape(p,4,3)
            fail_http(front,request(key(*targets[1])),502)
            wait_events(alpha,1)
            assert not beta.events
            no_dial(a);no_dial(b);no_dial(direct)
            wait_shape(p,4,3)
            fail_socks(front,ipv4(targets[1][1]),1)
            wait_events(alpha,2)
            assert not beta.events
            no_dial(a);no_dial(b);no_dial(direct)
            wait_shape(p,4,3)
            for mode,server in (("socks5",b),("http",a),("socks5",direct)):
                with contextlib.ExitStack() as stk:
                    c,peer,_=opened(stk,front,mode,server);transfer(c,peer,b"remain-independent");halfclose(c,peer)
            wait_events(alpha,3);wait_events(beta,1)
            after=wait_shape(p,4,3)
        metrics["failed_route"]={"limit":9,"base":base,"after":after,"alpha":alpha.events,"beta":beta.events}
    cases.append("refused and malformed selected hop do not dial direct or alternate hop, independent route and same-process retry under nine FDs")


def unavailable_outbound(exe):
    # A bound, deliberately non-listening local socket holds the exact hop
    # port. Connecting to it cannot accidentally hit another service.
    with listener(HOST) as direct, listener(HOST) as a, listener(V6) as b, \
         socket.socket(socket.AF_INET) as absent, hop6(endpoint(b),["success"]) as beta:
        absent.bind((HOST,0))
        targets=[endpoint(x) for x in (direct,a,b)]
        doc=settings(targets,[inlet("both","mixed")],absent.getsockname()[1],beta.server_address[1])
        with running(exe,doc,limit=9) as (fronts,p):
            front=fronts["both"];base=wait_shape(p,4,3)
            fail_http(front,request(key(*targets[1])),502)
            fail_socks(front,ipv4(targets[1][1]),1)
            assert not beta.events
            no_dial(direct);no_dial(a);no_dial(b)
            wait_shape(p,4,3)
            with contextlib.ExitStack() as stk:
                c,peer,_=opened(stk,front,"socks5",b);transfer(c,peer,b"available-hop");halfclose(c,peer)
            wait_events(beta,1)
            after=wait_shape(p,4,3)
        metrics["unavailable_route"]={"base":base,"after":after,"beta":beta.events}
    cases.append("TCP refusal at the selected named hop fails HTTP and SOCKS without trying direct or other hop")


def direct_udp(exe):
    with udp() as direct, udp() as source, listener(HOST) as a, listener(V6) as b, \
         hop(endpoint(a)[1],[]) as alpha, hop6(endpoint(b),[]) as beta:
        targets=[endpoint(x) for x in (direct,a,b)]
        doc=policy(settings(targets,[inlet("both","mixed",udp_targets=[endpoint(direct)])],
                            alpha.server_address[1],beta.server_address[1]))
        with running(exe,doc,limit=9) as (fronts,p):
            base=wait_shape(p,4,3)
            with client(fronts["both"]) as control:
                front=associate(control,source,auth=True)
                live=wait_shape(p,7,3)
                back=roundtrip(source,front,direct,b"direct\0\xff",b"reply")
                source.sendto(wire(a,b"forbidden-chained"),front)
                silent(direct,source)
                roundtrip(source,front,direct,b"still-direct",b"ok",back)
                control.shutdown(1);closed(control)
            drained=wait_shape(p,4,3)
            assert not alpha.events and not beta.events
            no_dial(a);no_dial(b)
        metrics["direct_udp"]={"base":base,"live":live,"drained":drained}
    cases.append("explicit authenticated direct UDP subset stays independent of configured TCP hops and rejects chained target datagrams")


def dns_identity(exe):
    with listener(HOST) as direct, listener(HOST) as a, listener(V6) as b, \
         hop(endpoint(a)[1],["success"]) as alpha, hop6(endpoint(b),["success"]) as beta, \
         resolver(["ok","ok"],{"alpha.p21.test":1,"beta.p21.test":28}) as dns:
        targets=[endpoint(x) for x in (direct,a,b)]
        doc=settings(targets,[inlet("both","mixed")],alpha.server_address[1],beta.server_address[1])
        doc.update(dnsResolver={"ip":HOST,"port":dns.server_address[1],"timeoutMs":500},
                   dnsHosts={key(*targets[1]):"alpha.p21.test:443"},
                   dnsHosts6={key(*targets[2]):"beta.p21.test:443"})
        with running(exe,doc,limit=10) as (fronts,p):
            front=fronts["both"]
            for mode,host,server in (("http","alpha.p21.test",a),("socks5","beta.p21.test",b)):
                with client(front) as c:
                    bound=begin(c,mode,endpoint(server)[0],443,hostname=host)
                    peer,actual=server.accept()
                    with peer:
                        if bound is not None: assert bound==actual[:2]
                        transfer(c,peer,b"dns-exact-hop");halfclose(c,peer)
            wait_events(alpha,1);wait_events(beta,1)
            wait_shape(p,4,3)
            assert [(e["host"],e["kind"]) for e in dns.events]==[("alpha.p21.test",1),("beta.p21.test",28)]
            no_dial(direct)
        metrics["dns_selection"]={"dns":dns.events,"alpha":alpha.events,"beta":beta.events}
    cases.append("once-validated controlled DNS A and AAAA each select exactly its configured numerical target and corresponding independent hop")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable",type=Path)
    exe=str(parser.parse_args().executable.resolve(strict=True))
    try:
        config_boundaries(exe)
        shared_routes(exe)
        no_fallback(exe)
        unavailable_outbound(exe)
        direct_udp(exe)
        dns_identity(exe)
    except BaseException:
        print(json.dumps({"status":"failed","checks":len(cases),"cases":cases,"metrics":metrics},sort_keys=True))
        raise
    print(json.dumps({"status":"passed","checks":len(cases),"cases":cases,"metrics":metrics},sort_keys=True))
