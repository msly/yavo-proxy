#!/usr/bin/env python3
"""The mixed Linux TLS-capable product consumes the same precompiled Target routes."""
import argparse
import contextlib
import copy
import hashlib
import json
from pathlib import Path
import ssl
import tempfile

from auth_loopback import header, policy
from inbounds_loopback import configured, inlet
from ipv6_loopback import V6, fail_http, hop as hop6, key, listener, opened
from loopback import HOST, no_dial, request
from outbounds_loopback import upstream
from pressure_loopback import halfclose, wait_shape
from routes_loopback import transfer, wait_events
from tls_mixed_loopback import running, trust
from udp_v2_loopback import endpoint
import tls_upstream_loopback as tls

cases,metrics=[],{}


def plan(targets,left,right):
    doc=policy(configured(targets,[inlet("web","http",workers=2,waiting=2),inlet("socks","socks5",ip=V6,workers=2,waiting=2)],ms=5000))
    del doc["routes"]
    doc["socks5Upstreams"]=[upstream("clear",left),
        {**upstream("secure",right),"tlsName":"rules.p24.test","tlsCa":"tls/good.pem"}]
    doc["hostAliases"]={key(*targets[2]):f"chosen.tls-rules.test:{targets[2][1]}"}
    doc["routeRules"]=[{"domainSuffix":"tls-rules.test","outbound":"secure"},
        {"cidr":"::1/128","outbound":"clear"},{"cidr":"127.0.0.0/8","outbound":"direct"}]
    return doc


def run(exe,root):
    tlsdir=root/"tls";tlsdir.mkdir()
    metrics["certificates"]=trust(tlsdir,"rules.p24.test")
    with listener(HOST) as direct,listener(V6) as plain,listener(HOST) as secure,listener(HOST) as denied, \
         hop6(endpoint(plain),["success","success"]) as clear, \
         tls.hop(tlsdir,ssl.TLSVersion.TLSv1_3,endpoint(secure),["success","success","deny"]) as encrypted:
        targets=[endpoint(x) for x in (direct,plain,secure)]
        doc=plan(targets,clear.server_address[1],encrypted.server_address[1])
        with running(exe,root,doc,limit=14) as (fronts,p):
            before=wait_shape(p,5,7)
            fail_http(fronts["web"],request(f"unknown.tls-rules.test:{targets[2][1]}",extra_fields=header()),403)
            fail_http(fronts["web"],request(key(*endpoint(denied)),extra_fields=header()),403)
            assert not clear.events and not encrypted.events
            for fixture in (direct,plain,secure,denied):no_dial(fixture)
            with contextlib.ExitStack() as stack:
                d,dp,_=opened(stack,fronts["web"],"http",direct,auth=True)
                a,ap,_=opened(stack,fronts["socks"],"socks5",plain,auth=True)
                b,bp,_=opened(stack,fronts["web"],"http",secure,hostname="chosen.TLS-Rules.Test",auth=True)
                live=wait_shape(p,11,9)
                for sock,peer,label in ((d,dp,b"direct"),(a,ap,b"clear"),(b,bp,b"tls")):transfer(sock,peer,label)
                halfclose(d,dp);halfclose(a,ap);tls.clean(b,bp)
            wait_events(clear,1);wait_events(encrypted,1);wait_shape(p,5,7)
            with contextlib.ExitStack() as stack:
                b,bp,_=opened(stack,fronts["socks"],"socks5",secure,auth=True)
                transfer(b,bp,b"numeric-same-route");tls.clean(b,bp)
            wait_events(encrypted,2)
            after=wait_shape(p,5,7)
        assert encrypted.snis==["rules.p24.test"]*2 and all(e["close_notify"] for e in encrypted.events)
        bad=copy.deepcopy(doc)
        bad["socks5Upstreams"][1]["tlsCa"]="tls/wrong.pem"
        with running(exe,root,bad,limit=12) as (fronts,p):
            fail_http(fronts["web"],request(key(*targets[2]),extra_fields=header()),502)
            wait_events(encrypted,3)
            assert not encrypted.events[-1]["attempted_target"] and len(clear.events)==1
            for fixture in (direct,plain,secure,denied):no_dial(fixture)
            with contextlib.ExitStack() as stack:
                sock,peer,_=opened(stack,fronts["socks"],"socks5",plain,auth=True)
                transfer(sock,peer,b"clear-still-healthy");halfclose(sock,peer)
            wait_events(clear,2)
            wait_shape(p,5,7)
        metrics["routes"]={"before":before,"live":live,"after":after,"clear":clear.events,"tls":encrypted.events,"sni":encrypted.snis}
    cases.extend([
        "same ordered rule table selects actual direct, clear IPv6 hop and authenticated TLS1.3 hop across two inbounds; unlisted names/endpoints denied and alias/numeric same hop",
        "wrong CA on rule-selected TLS hop fails closed without direct/clear retry; independent clear route recovers",
    ])


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("binary",type=Path)
    exe=str(p.parse_args().binary.resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix="rules-tls-") as temp:
        try:run(exe,Path(temp))
        except BaseException:
            print(json.dumps({"status":"failed","checks":len(cases),"cases":cases,"metrics":metrics},sort_keys=True),flush=True)
            raise
    print(json.dumps({"status":"passed","checks":len(cases),"cases":cases,"metrics":metrics,
                      "binary_sha256":hashlib.sha256(Path(exe).read_bytes()).hexdigest()},sort_keys=True))
