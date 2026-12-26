#!/usr/bin/env python3
"""Ordered routing rules applied only to the exact configured target table."""
import argparse
import contextlib
import copy
import hashlib
import json
import subprocess
from pathlib import Path
import tempfile

from auth_loopback import auth_socks, header, policy
from config_loopback import encoded, rejected_args
from host_aliases_loopback import addr
from inbounds_loopback import configured, inlet, running
from ipv6_loopback import V6, client, fail_http, fail_socks, hop as hop6, ipv6, key, listener, opened
from loopback import HOST, TIMEOUT, no_dial, request
from outbounds_loopback import upstream
from pressure_loopback import halfclose, wait_shape
from routes_loopback import hop, transfer, wait_events
from socks5_loopback import closed, greet, ipv4, reply
from udp_v2_loopback import endpoint

cases, metrics = [], {}


def plan(targets, left, right):
    doc = policy(configured(targets, [inlet("web", "http", workers=2, waiting=2),
                                      inlet("socks", "socks5", ip=V6, workers=2, waiting=2)], ms=5000))
    del doc["routes"]
    doc["socks5Upstreams"] = [upstream("beta", right), upstream("alpha", left)]
    doc["hostAliases"] = {key(*targets[1]): f"chosen.alpha.test:{targets[1][1]}"}
    doc["routeRules"] = [
        {"domainSuffix": "ALPHA.TEST", "outbound": "alpha"},
        {"cidr": "::1/128", "outbound": "beta"},
        {"cidr": "127.0.0.0/8", "outbound": "direct"},
    ]
    return doc


def routes(exe):
    with listener(HOST) as direct, listener(HOST) as a, listener(V6) as b, listener(HOST) as denied, \
         hop(endpoint(a)[1], ["success", "success", "refuse", "success"]) as alpha, \
         hop6(endpoint(b), ["success", "success"]) as beta:
        targets = [endpoint(x) for x in (direct, a, b)]
        doc = plan(targets, alpha.server_address[1], beta.server_address[1])
        with running(exe, doc, limit=14) as (fronts, p):
            base = wait_shape(p, 5, 7)
            for authority in (f"unknown.alpha.test:{targets[1][1]}",
                              key(*endpoint(denied)), f"chosen.alpha.test:{endpoint(denied)[1]}"):
                fail_http(fronts["web"], request(authority, extra_fields=header()), 403)
            with client(fronts["socks"]) as c:
                auth_socks(c); c.sendall(addr("unknown.alpha.test", targets[1][1])); reply(c, 2); closed(c)
            assert not alpha.events and not beta.events
            for x in (direct, a, b, denied): no_dial(x)
            with contextlib.ExitStack() as stk:
                d, dp, _ = opened(stk, fronts["web"], "http", direct, auth=True)
                x, xp, _ = opened(stk, fronts["web"], "http", a, hostname="CHOSEN.Alpha.Test", auth=True)
                y, yp, _ = opened(stk, fronts["socks"], "socks5", b, auth=True)
                live = wait_shape(p, 11, 10)
                assert len(alpha.events) == len(beta.events) == 1
                for c, peer, label in ((d, dp, b"direct"), (x, xp, b"alpha"), (y, yp, b"beta")):
                    transfer(c, peer, label)
                for c, peer in ((d, dp), (x, xp), (y, yp)): halfclose(c, peer)
            wait_events(alpha, 1); wait_events(beta, 1); wait_shape(p, 5, 7)
            # Same actual authorized endpoint selected by numeric spelling;
            # its route cannot change when the alias is bypassed.
            for mode, peer, front in (("socks5", a, fronts["socks"]), ("http", b, fronts["web"])):
                with contextlib.ExitStack() as stk:
                    c, origin, _ = opened(stk, front, mode, peer, auth=True)
                    transfer(c, origin, b"same-endpoint"); halfclose(c, origin)
            wait_events(alpha, 2); wait_events(beta, 2); wait_shape(p, 5, 7)
            # A chosen route failure cannot fall back to direct or another hop.
            fail_http(fronts["web"], request(key(*targets[1]), extra_fields=header()), 502)
            wait_events(alpha, 3); assert len(beta.events) == 2
            for x in (direct, a, b, denied): no_dial(x)
            wait_shape(p, 5, 7)
            with contextlib.ExitStack() as stk:
                c, peer, _ = opened(stk, fronts["socks"], "socks5", a, hostname="chosen.alpha.test", auth=True)
                transfer(c, peer, b"recover"); halfclose(c, peer)
            wait_events(alpha, 4)
            after = wait_shape(p, 5, 7)
        metrics["routes"] = {"fd_limit":14, "base":base, "live":live, "after":after,
                             "alpha":alpha.events, "beta":beta.events}
    cases.extend([
        "unlisted numeric CIDR members, matching unlisted names and wrong ports denied before dial",
        "ordered suffix then IPv6 CIDR then IPv4 prefix select real distinct hops with alias/numeric same endpoint, authenticated dual inbounds and low FD",
        "selected rule hop rejection never falls back; same process recovers",
    ])


def config_boundaries(exe):
    with listener(HOST) as direct, listener(HOST) as a, listener(V6) as b, \
         listener(HOST) as left, listener(HOST) as right, listener(HOST) as dns:
        targets = [endpoint(x) for x in (direct, a, b)]
        base = plan(targets, endpoint(left)[1], endpoint(right)[1])
        rejected = []
        def add(doc, cause): rejected.append((encoded(doc), cause))
        def rules(*entries): return {**copy.deepcopy(base), "routeRules": list(entries)}
        first = base["routeRules"]
        add({**base, "routes": {}}, "route-rules-exclusive")
        add(rules(), "no-route-rules")
        add(rules({"cidr":"127.0.0.1/8", "outbound":"direct"}), "route-rule-cidr")
        add(rules({"cidr":"::1/0", "outbound":"direct"}), "route-rule-cidr")
        add(rules({"cidr":"127.0.0.0/33", "outbound":"direct"}), "route-rule-cidr")
        add(rules({"domainSuffix":"*.alpha.test", "outbound":"alpha"}), "route-rule-domain")
        add(rules({"domainSuffix":"alpha.test.", "outbound":"alpha"}), "route-rule-domain")
        add(rules({"domainSuffix":"notalpha.test", "outbound":"alpha"}, *first[1:]), "unused-upstream")
        add(rules({"cidr":"0.0.0.0/0", "outbound":"nope"}), "route-outbound")
        add(rules({"cidr":"0.0.0.0/0", "domainSuffix":"alpha.test", "outbound":"alpha"}), "route-rule-fields")
        add(rules({"cidr":"0.0.0.0/0", "outbound":"direct", "unknown":True}), "unknown-key")
        add(rules(*first, {"domainSuffix":"alpha.test", "outbound":"alpha"}), "duplicate-route-rule")
        add(rules(*first[:1], {"cidr":"127.0.0.0/8","outbound":"direct"}), "missing-route")
        conflict = rules(first[0], {"domainSuffix":"other.test","outbound":"beta"}, *first[1:])
        conflict["dnsResolver"] = {"ip":HOST, "port":endpoint(dns)[1], "timeoutMs":200}
        conflict["dnsHosts"] = {key(*targets[1]): f"chosen.other.test:{targets[1][1]}"}
        add(conflict, "route-rule-alias-conflict")
        raw = encoded(base)
        mark = b'"outbound":"alpha"'
        assert raw.count(mark)==1
        rejected.append((raw.replace(mark,mark+b',"outbo\\u0075nd":"beta"'),"duplicate-key"))
        with tempfile.TemporaryDirectory(prefix="proxy-rule-config-") as temp:
            cfg = Path(temp)/"invalid.json"
            for raw, cause in rejected:
                cfg.write_bytes(raw)
                rejected_args(exe, ["--config",str(cfg)], cause=cause)
        for server in (direct,a,b,left,right,dns): no_dial(server)
        metrics["config_rejections"] = len(rejected)
    cases.append("strict canonical network and domain suffix, duplicate/unknown/ambiguous aliases, missing routes and exclusivity rejected before any bind/dial")


def ordinary_tls_reject(exe):
    with listener(HOST) as direct, listener(HOST) as a, listener(V6) as b, listener(HOST) as left, listener(HOST) as right:
        targets=[endpoint(x) for x in (direct,a,b)]
        doc=plan(targets,endpoint(left)[1],endpoint(right)[1])
        doc["socks5Upstreams"][1].update(tlsName="rules.alpha.test",tlsCa="private-test-ca.pem")
        with tempfile.TemporaryDirectory(prefix="rules-ordinary-tls-reject-") as tmp:
            config=Path(tmp)/"config.json";config.write_bytes(encoded(doc))
            result=subprocess.run([exe,"--config",str(config)],capture_output=True,timeout=TIMEOUT)
            assert result.returncode==2 and not result.stdout and result.stderr==b"TLS outbounds require yavo-proxy-tls --config FILE\n",result
        for server in (direct,a,b,left,right): no_dial(server)
    cases.append("ordinary executable rejects rule-selected TLS outbounds before readiness or dialing")


if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("binary",type=Path)
    args=parser.parse_args()
    exe=str(args.binary.resolve(strict=True))
    try:
        config_boundaries(exe)
        routes(exe)
        ordinary_tls_reject(exe)
    except BaseException:
        print(json.dumps({"status":"failed","checks":len(cases),"cases":cases,"metrics":metrics},sort_keys=True),flush=True)
        raise
    print(json.dumps({"status":"passed","checks":len(cases),"cases":cases,"metrics":metrics,
                      "binary_sha256":hashlib.sha256(Path(exe).read_bytes()).hexdigest()},sort_keys=True))
