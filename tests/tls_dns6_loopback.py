#!/usr/bin/env python3
"""Two explicit AAAA lookups through a real certificate-verified TLS SOCKS5 hop."""
import argparse
import hashlib
import json
from pathlib import Path
import ssl
import tempfile
from dns6_loopback import NAME, policy6, resolver, refused
from dns_loopback import seen
from host_aliases_loopback import begin_name
from ipv6_loopback import V6, listener, client, response_bound, ipv6
from loopback import no_dial, status
from pressure_loopback import wait_shape
from routes_loopback import transfer, wait_events
import tls_upstream_loopback as tls


def main(exe):
    checks=[];metrics={};identity=hashlib.sha256(Path(exe).read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="p17-tls-aaaa-") as tmp:
        root=Path(tmp);tls.make_certs(root)
        for mode in ("http","socks5"):
            with listener() as backend, resolver(["cross-type","ok"],{NAME:28}) as ds, \
                 tls.hop(root,ssl.TLSVersion.TLSv1_3,(V6,backend.getsockname()[1]),["success"]) as hop:
                p=backend.getsockname()[1]
                doc=policy6(tls.routed(mode,(V6,p),hop),ds.server_address[1],{(V6,p):NAME+":443"})
                with tls.proxy(exe,root,doc,limit=8) as (front,proc):
                    refused(front,mode,NAME,443,502 if mode=="http" else 1)
                    seen(ds,1);no_dial(backend);assert not hop.events
                    with client(front) as c:
                        begin_name(c,mode,NAME.upper(),443)
                        bound=response_bound(c) if mode=="socks5" else None
                        if mode=="http":assert status(c)==200
                        peer,actual=backend.accept()
                        with peer:
                            if bound is not None:assert bound==actual[:2]
                            transfer(c,peer,b"tls-aaaa");tls.clean(c,peer)
                    seen(ds,2);wait_events(hop,1);wait_shape(proc,4,3)
                    event=hop.events[0]
                    assert event["connect_hex"]==ipv6(p).hex() and tuple(event["bound"])==actual[:2]
                    assert event["tls_version"]=="TLSv1.3" and event["close_notify"] and hop.snis==[tls.NAME]
                    metrics[mode]={"dns":ds.events,"tls_hop":event}
                    checks.append(mode+": AAAA only, denial before TLS hop, real ATYP04, BND, certificate and close_notify")
    assert hashlib.sha256(Path(exe).read_bytes()).hexdigest()==identity
    print(json.dumps({"status":"passed","checks":len(checks),"cases":checks,"metrics":metrics,"binary_sha256":identity},sort_keys=True))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("executable",type=Path)
    main(str(p.parse_args().executable.resolve(strict=True)))
