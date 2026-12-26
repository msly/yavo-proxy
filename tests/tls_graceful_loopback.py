#!/usr/bin/env python3
"""Opt-in actual SIGINT/SIGTERM on the unified Linux proxy only."""
import argparse
import contextlib
import errno
import hashlib
import json
import os
from pathlib import Path
import resource
import select
import signal
import socket
import ssl
import subprocess
import tempfile
import time

from config_loopback import encoded
from inbounds_loopback import configured, inlet, readiness
from ipv6_loopback import V6, client, key, listener
from loopback import HOST, TIMEOUT, no_dial
from pressure_loopback import wait_shape, halfclose
from routes_loopback import transfer, wait_events
from socks5_loopback import closed
from udp_v2_loopback import endpoint
import tls_upstream_loopback as tls

cases, metrics = [], {}
MASK = (1 << (signal.SIGINT-1)) | (1 << (signal.SIGTERM-1))


def plan(targets, upstream, *, single=False, ms=5000):
    doc = configured(targets, [inlet("web","http",workers=1,waiting=2),
                               inlet("socks","socks5",ip=V6,workers=1,waiting=2)],ms=ms)
    doc["socks5Upstreams"]=[{"name":"secure","ip":HOST,"port":upstream,
                            "tlsName":tls.NAME,"tlsCa":"good.pem"}]
    doc["routes"][key(*targets[1])]="secure"
    if single:
        del doc["inbounds"]
        doc.update(protocol="http",listenPort=0)
    return doc


def masked(p):
    for line in Path(f"/proc/{p.pid}/status").read_text().splitlines():
        if line.startswith("SigBlk:"):
            return int(line.split()[1],16)&MASK==MASK
    return False


def connect_status(address):
    with socket.socket(socket.AF_INET6 if ":" in address[0] else socket.AF_INET) as s:
        s.settimeout(.4)
        return s.connect_ex(address)


def closed_queued(s):
    try: assert s.recv(1)==b"", "handler entered after graceful stop"
    except ConnectionResetError: pass


@contextlib.contextmanager
def process(exe, root, doc, limit=24, *, padding=0):
    with tempfile.NamedTemporaryFile(dir=root,suffix=".json") as cfg:
        cfg.write(encoded(doc)+b" "*padding);cfg.flush()
        def limits():
            _,hard=resource.getrlimit(resource.RLIMIT_NOFILE)
            resource.setrlimit(resource.RLIMIT_NOFILE,(min(limit,hard) if hard!=resource.RLIM_INFINITY else limit,hard))
        with subprocess.Popen([exe,"--config",cfg.name,"--graceful-stop"],cwd=root,stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE,preexec_fn=limits) as p:
            try:
                yield p
            finally:
                if p.poll() is None:
                    p.kill();p.communicate(timeout=TIMEOUT)


def fronts(p,doc):
    if "inbounds" in doc:return readiness(p,doc)
    assert select.select([p.stdout],[],[],TIMEOUT)[0]
    line=p.stdout.readline()
    assert line.startswith(b"listen=127.0.0.1:"),line
    return {"web":(HOST,int(line.split(b":",1)[1]))}


def finish(p,rc=0,err=b""):
    out,stderr=p.communicate(timeout=TIMEOUT)
    assert (p.returncode,out,stderr)==(rc,b"",err),(p.returncode,out,stderr)
    return {"exit":p.returncode,"stderr":stderr.decode()}


def real_signals(exe, root):
    summaries={}
    for sig in (signal.SIGINT,signal.SIGTERM):
        with listener(HOST) as direct,listener(V6) as secure, \
             tls.hop(root,ssl.TLSVersion.TLSv1_3,endpoint(secure),["success"]) as upstream:
            doc=plan([endpoint(direct),endpoint(secure)],upstream.server_address[1])
            with process(exe,root,doc,limit=20) as p,contextlib.ExitStack() as stack:
                addresses=fronts(p,doc)
                assert masked(p)
                base=wait_shape(p,6,5)  # std descriptors + signalfd + two listeners
                a,ap,_=tls.open_pair(stack,addresses["web"],"http",direct)
                b,bp,_=tls.open_pair(stack,addresses["socks"],"socks5",secure)
                transfer(a,ap,b"before-direct");transfer(b,bp,b"before-tls")
                # Each inlet has one active worker, two queued and one
                # accept-held stream. They cannot enter a handler.
                queued=[stack.enter_context(client(addresses[name]))
                        for name in ("web","socks") for _ in range(3)]
                saturated=wait_shape(p,16,6)
                p.send_signal(sig)
                # Listener and all unstarted clients are released before
                # the two already-declared active owners finish.
                stopped=wait_shape(p,8,6)
                assert all(connect_status(addr)==errno.ECONNREFUSED for addr in addresses.values())
                for item in queued:closed_queued(item)
                assert p.poll() is None and masked(p)
                p.send_signal(signal.SIGINT);p.send_signal(signal.SIGTERM)
                transfer(a,ap,b"after-direct");transfer(b,bp,b"after-tls")
                halfclose(a,ap);tls.clean(b,bp)
                wait_events(upstream,1)
                assert upstream.events[0]["close_notify"]
                result=finish(p)
                no_dial(direct)
                summaries[signal.Signals(sig).name]={"before":base,"saturated":saturated,
                    "after_stop_while_active":stopped,"pending_connections":len(queued),
                    "new_connect_errno":errno.ECONNREFUSED,"repeated_signals_before_active_finish":True,
                    "tls":upstream.events,"result":result}
    metrics["signals"]=summaries
    cases.append("real SIGINT and SIGTERM across two inbounds, queued/accept-held drop and listener refusal before direct/TLS active finish, repeated signals")


def active_timeout(exe, root):
    with listener(HOST) as direct,listener(HOST) as secure,listener(HOST) as unused:
        doc=plan([endpoint(direct),endpoint(secure)],endpoint(unused)[1],single=True,ms=2000)
        with process(exe,root,doc,limit=12) as p,contextlib.ExitStack() as stack:
            addresses=fronts(p,doc);base=wait_shape(p,5,4)
            c,peer,_=tls.open_pair(stack,addresses["web"],"http",direct)
            transfer(c,peer,b"budget")
            before=wait_shape(p,7,5)
            start=time.monotonic();p.send_signal(signal.SIGTERM)
            stopped=wait_shape(p,6,4)
            assert connect_status(addresses["web"])==errno.ECONNREFUSED
            assert not select.select([c],[],[],.08)[0] and p.poll() is None
            closed(c);closed(peer)
            result=finish(p)
            elapsed=time.monotonic()-start
            assert .1<elapsed<4.0,elapsed
            no_dial(secure);no_dial(unused)
            metrics["single_timeout"]={"before":base,"active":before,"after_stop":stopped,
                                       "elapsed_seconds":elapsed,"result":result}
    cases.append("opt-in single inlet closes the listener while an active direct session naturally reaches its original deadline")


def accept_failure(exe, root):
    with listener(HOST) as direct,listener(HOST) as secure,listener(HOST) as unused:
        doc=plan([endpoint(direct),endpoint(secure)],endpoint(unused)[1])
        with process(exe,root,doc,limit=8) as p,contextlib.ExitStack() as stack:
            addresses=fronts(p,doc);before=wait_shape(p,6,5)
            c,peer,_=tls.open_pair(stack,addresses["web"],"http",direct)
            transfer(c,peer,b"hold")
            full=wait_shape(p,8,6)
            # Another accept has no descriptor available. The error owner
            # closes its listener and the controller stops the sibling.
            extra=stack.enter_context(client(addresses["web"]))
            # First observe both listener owners gone without causing a
            # new accept on the sibling (that could induce another EMFILE).
            # Only then try each new connection exactly once.
            stopped=wait_shape(p,6,4)
            assert all(connect_status(addr)==errno.ECONNREFUSED for addr in addresses.values())
            closed_queued(extra)
            transfer(c,peer,b"still-active");halfclose(c,peer)
            result=finish(p,1,b"inbound web: serve failed (io 24)\n")
            no_dial(secure);no_dial(unused)
            metrics["accept_failure"]={"initial":before,"full":full,"after_stop_while_active":stopped,"result":result}
    cases.append("real low-FD accept error stops sibling, preserves failure exit and existing active flow")


def early_and_config(exe, root):
    with listener(HOST) as direct,listener(HOST) as secure,listener(HOST) as unused:
        doc=plan([endpoint(direct),endpoint(secure)],endpoint(unused)[1])
        observed=None;attempts=[]
        # Establish the actual observation that a signal arrived while the
        # explicit mask was active and readiness was not yet emitted. No
        # protocol assertion is retried after sending a signal.
        for _ in range(8):
            with process(exe,root,doc,padding=7000) as p:
                deadline=time.monotonic()+TIMEOUT
                while time.monotonic()<deadline and p.poll() is None:
                    if select.select([p.stdout],[],[],0)[0]:break
                    if masked(p):
                        p.send_signal(signal.SIGTERM)
                        out,err=p.communicate(timeout=TIMEOUT)
                        assert p.returncode==0 and err==b"", (p.returncode,out,err)
                        assert out==b"" or out.count(b"listen.")==2,out
                        observed={"mask_before_signal":True,"readiness_after_signal":out.decode(),
                                  "exit":p.returncode}
                        break
                if observed is not None:break
                attempts.append("readiness observed first")
                p.send_signal(signal.SIGTERM)
                out,err=p.communicate(timeout=TIMEOUT)
                assert p.returncode==0 and err==b"",(p.returncode,out,err)
        assert observed is not None,("early mask observation unavailable",attempts)
        # An independently invalid config retains its argument/config error,
        # not a synthetic successful stop from the opt-in wrapper.
        bad=dict(doc);bad["socks5Upstreams"]=[]
        with process(exe,root,bad) as p:
            out,err=p.communicate(timeout=TIMEOUT)
            assert p.returncode==2 and out==b"" and b"no-upstreams" in err,(p.returncode,out,err)
        no_dial(direct);no_dial(secure);no_dial(unused)
        metrics["early"]={"observed":observed,"precondition_attempts":attempts,"invalid_config_exit":2}
    cases.append("early signal after explicit mask before readiness; invalid config retains failure")


def main(exe):
    identity=hashlib.sha256(Path(exe).read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="proxy-graceful-") as folder:
        root=Path(folder);metrics["certificates"]=tls.make_certs(root)
        real_signals(exe,root);active_timeout(exe,root);accept_failure(exe,root);early_and_config(exe,root)
    assert hashlib.sha256(Path(exe).read_bytes()).hexdigest()==identity
    print(json.dumps({"status":"passed","checks":len(cases),"cases":cases,
                      "metrics":metrics,"binary_sha256":identity},sort_keys=True))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("executable",type=Path)
    try:main(str(p.parse_args().executable.resolve(strict=True)))
    except BaseException:
        print(json.dumps({"status":"failed","checks":len(cases),"cases":cases,"metrics":metrics},sort_keys=True))
        raise
