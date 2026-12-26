#!/usr/bin/env python3
"""Explicit TLS-capable TCP-only TUN ingress; actual TLS and policy gates
without any host TUN capability. The separate native witness uses TUN."""
import argparse
import contextlib
import hashlib
import json
from pathlib import Path
import selectors
import ssl
import subprocess
import tempfile
from ipv6_loopback import plan, key, listener
from loopback import HOST, TIMEOUT, no_dial
from config_loopback import encoded
from udp_v2_loopback import udp, endpoint
from tls_upstream_loopback import NAME, make_certs, hop, exchange, wait_events

def policy(targets, upstream, chained, ca="good.pem"):
    doc=plan("socks5", targets)
    doc["socks5Upstreams"]=[{"name":"hop","ip":HOST,"port":upstream,"tlsName":NAME,"tlsCa":ca}]
    doc["routes"]={key(*x):"hop" if x in chained else "direct" for x in targets}
    return doc

@contextlib.contextmanager
def running(exe, root, doc, report=False):
    path=root/"tun-policy.json";path.write_bytes(encoded(doc))
    args=[exe,"--tun-ingress",str(path),"--tcp-only"]
    if report:args.append("--report-routes")
    with subprocess.Popen(args,cwd=root,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(p.stdout,selectors.EVENT_READ)
                assert sel.select(TIMEOUT)
            if report:
                assert p.stdout.readline()==b"route=192.0.2.1\n"
            line=p.stdout.readline();assert line.startswith(b"listen=127.0.0.1:"),line
            yield (HOST,int(line.split(b":",1)[1])),p
        finally:
            p.terminate();out,err=p.communicate(timeout=TIMEOUT)
            assert p.returncode==0 and not out and not err,(p.returncode,out,err)

def main(exe):
    cases=[]
    with tempfile.TemporaryDirectory(prefix="tls-tun-ingress-") as tmp:
        root=Path(tmp);make_certs(root)
        for version in (ssl.TLSVersion.TLSv1_2,ssl.TLSVersion.TLSv1_3):
            with listener(HOST) as backend,hop(root,version,endpoint(backend),["success"]) as upstream:
                doc=policy([endpoint(backend)],upstream.server_address[1],[endpoint(backend)])
                with running(exe,root,doc) as (front,proc):
                    exchange(front,"socks5",backend,b"tun-tls-dedicated")
                    wait_events(upstream,1)
                    assert upstream.snis==[NAME] and upstream.events[0]["close_notify"]
                cases.append(version.name+" actual dedicated controlled TLS SOCKS relay")
        with listener(HOST) as upstream,listener(HOST) as target,udp() as dgram:
            u=endpoint(upstream)[1];dest=endpoint(target);ud=endpoint(dgram)
            good=policy([dest],u,[dest],"must-not-open.pem")
            def reject(label,doc,mode="--tcp-only",report=False,reason=None):
                path=root/"reject.json";path.write_bytes(encoded(doc))
                args=[exe,"--tun-ingress",str(path),mode]
                if report:args.append("--report-routes")
                p=subprocess.run(args,cwd=root,capture_output=True,timeout=TIMEOUT)
                assert p.returncode==2 and not p.stdout and reason.encode() in p.stderr,(label,p)
                assert b"TLS CA read failed" not in p.stderr,(label,p)
                no_dial(upstream);no_dial(target);cases.append(label)
            reject("explicit UDP CLI refused",good,"--udp",reason="--tcp-only")
            doc=policy([ud,dest],u,[dest],"must-not-open.pem")
            doc.update(udpAssociate=True,udpTargets=[key(*ud)])
            reject("valid ordinary UDP subset refused before trust",doc,reason="matching explicit UDP policy")
            reject("loopback route report refused before trust",good,report=True,reason="nonloopback")
            reject("authentication refused before trust",{**good,"auth":{"username":"fixture","password":"synthetic"}},reason="matching explicit UDP policy")
            external=policy([("192.0.2.1",12345)],u,[("192.0.2.1",12345)])
            with running(exe,root,external,report=True):
                no_dial(upstream)
            cases.append("same checked config authorized external numeric route report")
    print(json.dumps({"status":"passed","checks":len(cases),"cases":cases,"binary_sha256":hashlib.sha256(Path(exe).read_bytes()).hexdigest()}))
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("executable",type=Path);main(str(p.parse_args().executable.resolve()))
