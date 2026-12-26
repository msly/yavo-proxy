#!/usr/bin/env python3
"""One actual Linux process, two inbounds and four explicit transport routes."""
import argparse
import contextlib
import copy
import hashlib
import json
import os
from pathlib import Path
import resource
import socket
import selectors
import ssl
import subprocess
import tempfile

from auth_loopback import auth_socks, header, policy
from config_loopback import encoded
from inbounds_loopback import configured, inlet, readiness
from http_forward_loopback import req, receive_request, response, forwarded_head
from ipv6_loopback import V6, client, fail_http, key, listener
from loopback import HOST, TIMEOUT, exact, no_dial, request, status
from outbounds_loopback import upstream
from pressure_loopback import wait_shape, halfclose
from routes_loopback import hop as clear_hop, transfer, wait_events
from socks5_loopback import closed, ipv4, reply
from udp_v2_loopback import endpoint, udp, associate, roundtrip, silent, wire
import tls_upstream_loopback as tls

cases, metrics = [], {}


def trust(root, name):
    old = tls.NAME
    try:
        tls.NAME = name
        return tls.make_certs(root)
    finally:
        tls.NAME = old


def doc_for(targets, hops):
    doc = policy(configured(targets, [inlet("web", "http", workers=2, waiting=2),
                                      inlet("socks", "socks5", ip=V6, workers=2, waiting=2)], ms=5000))
    doc["socks5Upstreams"] = [
        {**upstream("alpha", hops[0]), "tlsName":"alpha.p22.test", "tlsCa":"alpha/good.pem"},
        upstream("clear", hops[1]),
        {**upstream("beta", hops[2]), "tlsName":"beta.p22.test", "tlsCa":"beta/good.pem"},
    ]
    for i, label in enumerate(("direct", "clear", "alpha", "beta")):
        doc["routes"][key(*targets[i])] = label
    # Deliberately different record/target order.
    doc["socks5Upstreams"].reverse()
    return doc


@contextlib.contextmanager
def running(exe, root, doc, limit=18):
    with tempfile.NamedTemporaryFile(dir=root, suffix=".json") as cfg:
        cfg.write(encoded(doc));cfg.flush()
        def limits():
            _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            resource.setrlimit(resource.RLIMIT_NOFILE, (min(limit,hard) if hard!=resource.RLIM_INFINITY else limit,hard))
        with subprocess.Popen([exe,"--config",cfg.name],cwd=root,stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE,preexec_fn=limits) as p:
            try:
                if "inbounds" in doc:
                    fronts = readiness(p, doc)
                else:
                    with selectors.DefaultSelector() as sel:
                        sel.register(p.stdout, selectors.EVENT_READ)
                        assert sel.select(TIMEOUT), "mixed single inlet failed to start"
                    line=p.stdout.readline()
                    assert line.startswith(b"listen=127.0.0.1:"),line
                    fronts={"web":(HOST,int(line.split(b":",1)[1]))}
                yield fronts,p
                assert p.poll() is None
            finally:
                p.terminate()
                try: out,err=p.communicate(timeout=TIMEOUT)
                except subprocess.TimeoutExpired: p.kill();p.communicate();raise
                assert out==b"" and err==b"", (out,err)


def reject_config(exe, root, doc, reason):
    with tempfile.NamedTemporaryFile(dir=root, suffix=".json") as cfg:
        cfg.write(encoded(doc));cfg.flush()
        p=subprocess.run([exe,"--config",cfg.name],cwd=root,capture_output=True,timeout=TIMEOUT)
        assert p.returncode==2 and not p.stdout and reason.encode() in p.stderr,(p.returncode,p.stdout,p.stderr)


def mixed(exe, root):
    alpha, beta = root/"alpha", root/"beta"
    alpha.mkdir();beta.mkdir()
    metrics["certificates"]={"alpha":trust(alpha,"alpha.p22.test"),"beta":trust(beta,"beta.p22.test")}
    with listener(HOST) as direct,listener(HOST) as plain,listener(HOST) as aa,listener(V6) as bb,listener(HOST) as denied, \
         clear_hop(endpoint(plain)[1], ["success","success"]) as clear, \
         tls.hop(alpha, ssl.TLSVersion.TLSv1_2, endpoint(aa), ["success","success","success"]) as left, \
         tls.hop(beta, ssl.TLSVersion.TLSv1_3, endpoint(bb), ["success","success"]) as right:
        targets=[endpoint(s) for s in (direct,plain,aa,bb)]
        doc=doc_for(targets,[left.server_address[1],clear.server_address[1],right.server_address[1]])
        with running(exe,root,doc) as (fronts,p):
            before=wait_shape(p,5,7)
            fail_http(fronts["web"],request(key(*targets[2])),407)
            fail_http(fronts["web"],request(key(*endpoint(denied)),extra_fields=header()),403)
            assert not left.events and not right.events and not clear.events
            with contextlib.ExitStack() as stack:
                pipes=[]
                for i,(mode,backend) in enumerate((("http",direct),("socks5",plain),("http",aa),("socks5",bb))):
                    c,peer,bound=tls.open_pair(stack,fronts["web" if mode=="http" else "socks"],mode,backend,auth=True)
                    pipes.append((c,peer))
                    transfer(c,peer,bytes([i]))
                live=wait_shape(p,13,9)
                assert len(clear.events)==len(left.events)==len(right.events)==1
                # Revisit all active owners before closing, not just serial dial.
                for i,(c,peer) in enumerate(pipes): transfer(c,peer,b"again"+bytes([i]))
                for i,(c,peer) in enumerate(pipes):
                    (tls.clean if i>=2 else halfclose)(c,peer)
            wait_events(left,1);wait_events(right,1);wait_events(clear,1)
            wait_shape(p,5,7)
            for mode,backend in (("http",plain),("socks5",aa),("http",bb),("socks5",direct)):
                with contextlib.ExitStack() as stack:
                    c,peer,_=tls.open_pair(stack,fronts["web" if mode=="http" else "socks"],mode,backend,auth=True)
                    transfer(c,peer,b"other-inlet")
                    (tls.clean if backend in (aa,bb) else halfclose)(c,peer)
            wait_events(left,2);wait_events(right,2);wait_events(clear,2)
            after=wait_shape(p,5,7)
            no_dial(denied)
        single=copy.deepcopy(doc)
        del single["inbounds"]
        single.update(protocol="http",listenPort=0)
        with running(exe,root,single) as (fronts,p):
            one_before=wait_shape(p,4,3)
            for backend in (direct,aa):
                with contextlib.ExitStack() as stack:
                    c,peer,_=tls.open_pair(stack,fronts["web"],"http",backend,auth=True)
                    transfer(c,peer,b"single-mixed")
                    (tls.clean if backend is aa else halfclose)(c,peer)
            wait_events(left,3)
            one_after=wait_shape(p,4,3)
        assert left.snis==["alpha.p22.test"]*3 and right.snis==["beta.p22.test"]*2
        assert all(e.get("close_notify") and e.get("attempted_target") for e in left.events+right.events)
        metrics["routes"]={"limit":18,"before":before,"live":live,"after":after,
                           "single_before":one_before,"single_after":one_after,"alpha":left.events,
                           "beta":right.events,"plain":clear.events,"alpha_sni":left.snis,"beta_sni":right.snis}
    cases.append("four authorized direct/clear/TLS1.2/TLS1.3 routes across two authenticated IPv4/IPv6 inbounds; concurrent actual owners, BND, SNI and exact bytes")


def no_fallback(exe, root):
    with listener(HOST) as direct,listener(HOST) as plain,listener(HOST) as aa,listener(V6) as bb, \
         clear_hop(endpoint(plain)[1], ["success"]) as clear, \
         tls.hop(root/"alpha",ssl.TLSVersion.TLSv1_2,endpoint(aa),["deny"]) as left, \
         tls.hop(root/"beta",ssl.TLSVersion.TLSv1_3,endpoint(bb),["deny"]) as right:
        targets=[endpoint(s) for s in (direct,plain,aa,bb)]
        doc=doc_for(targets,[left.server_address[1],clear.server_address[1],right.server_address[1]])
        # Wrong but valid trust material per selected hop, plus a wrong
        # SAN in the other hop. No automatic system trust or clear fallback.
        doc["socks5Upstreams"][2]["tlsCa"]="beta/good.pem"
        doc["socks5Upstreams"][0]["tlsName"]="wrong.p22.test"
        with running(exe,root,doc,limit=12) as (fronts,p):
            base=wait_shape(p,5,7)
            fail_http(fronts["web"],request(key(*targets[2]),extra_fields=header()),502)
            with client(fronts["socks"]) as c:
                auth_socks(c);c.sendall(tls.destination_packet(targets[3]));reply(c,1);closed(c)
            wait_events(left,1);wait_events(right,1)
            assert not clear.events and not left.events[0]["attempted_target"] and not right.events[0]["attempted_target"]
            for backend in (direct,plain,aa,bb): no_dial(backend)
            wait_shape(p,5,7)
            for mode,backend in (("http",direct),("socks5",plain)):
                with contextlib.ExitStack() as stack:
                    c,peer,_=tls.open_pair(stack,fronts["web" if mode=="http" else "socks"],mode,backend,auth=True)
                    transfer(c,peer,b"still-healthy");halfclose(c,peer)
            wait_events(clear,1)
            after=wait_shape(p,5,7)
        metrics["failed_tls"]={"before":base,"after":after,"alpha":left.events,"beta":right.events,"plain":clear.events}
    cases.append("wrong selected CA and wrong selected SAN reject without plaintext/direct/alternate-hop retry; both ordinary routes recover in same low-FD process")


def permitted_non_tunnel(exe, root):
    # Existing bodyless HTTP and direct UDP stay explicit; TLS cannot be
    # selected as a clear HTTP forward or a SOCKS5 UDP relay.
    with listener(HOST) as direct,listener(HOST) as plain,listener(HOST) as aa,listener(V6) as bb, \
         listener(HOST) as left,listener(HOST) as right,listener(HOST) as clear,udp(HOST) as target,udp(HOST) as source,udp(HOST,endpoint(aa)[1]) as blocked:
        targets=[endpoint(s) for s in (direct,plain,aa,bb)]
        doc=doc_for(targets,[endpoint(left)[1],endpoint(clear)[1],endpoint(right)[1]])
        doc["targets"].append(key(*endpoint(target)))
        doc["routes"][key(*endpoint(target))]="direct"
        doc["inbounds"]=[inlet("web","http",forward=True),inlet("socks","socks5",udp_targets=[endpoint(target)])]
        with running(exe,root,doc) as (fronts,p):
            base=wait_shape(p,5,5)
            for backend in (aa,bb):
                authority=key(*endpoint(backend))
                with client(fronts["web"]) as c:
                    c.sendall(req("GET","http://"+authority+"/not-tunnel",authority,header()))
                    assert status(c)==405;closed(c)
            for s in (aa,bb,left,right,clear): no_dial(s)
            authority=key(*endpoint(direct));body=b"plain-direct\0\xff"
            with client(fronts["web"]) as c:
                c.sendall(req("GET","http://"+authority+"/real?q=1",authority,header()))
                event=receive_request(direct,response(body))
                assert event["request"].startswith("GET /real?q=1 HTTP/1.1\r\n")
                assert "Proxy-Authorization" not in event["request"]
                expected=forwarded_head(body)+body
                assert exact(c,len(expected))==expected;closed(c)
            with client(fronts["socks"]) as c:
                front=associate(c,source,auth=True)
                roundtrip(source,front,target,b"udp\0\xff",b"answer")
                source.sendto(wire(blocked,b"not-authorized-udp"),front)
                silent(source,blocked)
                c.shutdown(socket.SHUT_WR);closed(c)
            after=wait_shape(p,5,5)
            for s in (aa,bb,left,right,clear): no_dial(s)
        metrics["non_tunnel"]={"before":base,"after":after,"http":event}
    cases.append("explicit bodyless direct HTTP and direct UDP remain usable in mixed product; TLS HTTP-forward and unauthorized UDP do not dial")


def config_errors(exe, root):
    with contextlib.ExitStack() as stack:
        listeners=[stack.enter_context(listener(HOST)) for _ in range(7)]
        targets=[endpoint(s) for s in listeners[:4]]
        doc=doc_for(targets,[endpoint(x)[1] for x in listeners[4:]])
        for changes,reason in (({"tlsCa":None},"upstream-tls-pair"),({"tlsName":"127.0.0.1"},"upstream-tls-name"),
                               ({"tlsCa":""},"upstream-tls-ca"),({"tlsCa":"missing.pem"},"TLS CA read failed"),
                               ({"tlsCa":"/etc/invalid.pem"},"TLS CA read failed"),({"tlsCa":"../invalid.pem"},"TLS CA read failed")):
            bad=copy.deepcopy(doc)
            for k,v in changes.items():
                if v is None: del bad["socks5Upstreams"][0][k]
                else: bad["socks5Upstreams"][0][k]=v
            reject_config(exe,root,bad,reason)
        for s in listeners: no_dial(s)
    cases.append("strict paired TLS identity/trust fields and fixed relative CA, all errors before readiness or any outbound dial")


def main(exe):
    identity=hashlib.sha256(Path(exe).read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="proxy-tls-mixed-") as folder:
        root=Path(folder)
        mixed(exe,root);no_fallback(exe,root);permitted_non_tunnel(exe,root);config_errors(exe,root)
    assert hashlib.sha256(Path(exe).read_bytes()).hexdigest()==identity
    print(json.dumps({"status":"passed","checks":len(cases),"cases":cases,"metrics":metrics,
                      "binary_sha256":identity},sort_keys=True))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("executable",type=Path)
    try: main(str(p.parse_args().executable.resolve(strict=True)))
    except BaseException:
        print(json.dumps({"status":"failed","checks":len(cases),"cases":cases,"metrics":metrics},sort_keys=True))
        raise
