#!/usr/bin/env python3
"""Opt-in TCP session clocks; real self-owned IPv4 peers, bounded local runs."""
import argparse
import concurrent.futures
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import select
import socket
import struct
import tempfile
import threading
import time

from config_loopback import encoded, rejected_args, setup
from loopback import HOST, TIMEOUT, exact, listener, no_dial, proxy, request, socket_to, status
from pressure_loopback import exchange_once, halfclose, open_tunnel, snapshot, wait_shape
from routes_loopback import begin, configured, finish, hop, wait_events
from socks5_loopback import closed, greet, ipv4, reply

cases = []
metrics = {}


def checked(name):
    cases.append(name)


def policy(doc, idle=400, hard=5000):
    return {**doc, "tcpSession": {"idleMs": idle, "maxSessionMs": hard}}


@contextlib.contextmanager
def configured_proxy(exe, doc, fd_limit=8):
    with tempfile.TemporaryDirectory(prefix="tcp-session-") as tmp:
        path = Path(tmp) / "config.json"
        path.write_bytes(encoded(doc))
        with proxy(exe, 0, 6000, flags=["--config", str(path)], fd_limit=fd_limit) as result:
            yield result


def cpu_seconds(p):
    # Owned subprocess only; /proc user/system ticks are process CPU, not wall time.
    fields = Path(f"/proc/{p.pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def configuration(exe):
    with listener() as backend, socket.socket() as busy, tempfile.TemporaryDirectory(prefix="session-reject-") as tmp:
        target = backend.getsockname()[1]
        busy.bind((HOST,0))
        path = Path(tmp) / "config.json"
        doc = policy(setup("socks5",[target],listen=busy.getsockname()[1],ms=300),400,5000)
        invalid = []
        def item(label, value, cause):
            invalid.append((label,encoded({**doc,"tcpSession":value}),cause))
        item("non-object", None, "object")
        item("missing idle", {"maxSessionMs":5000}, "missing-tcp-session-key")
        item("missing max", {"idleMs":400}, "missing-tcp-session-key")
        item("unknown nested", {"idleMs":400,"maxSessionMs":5000,"x":1}, "unknown-key")
        for bad in (0,99,60001,True,"100",100.5,10**23):
            item("idle "+repr(bad), {"idleMs":bad,"maxSessionMs":5000}, "integer-range")
        for bad in (0,99,3600001,False,"5000",5000.5,10**23):
            item("max "+repr(bad), {"idleMs":400,"maxSessionMs":bad}, "integer-range")
        item("max shorter than handshake", {"idleMs":100,"maxSessionMs":299}, "tcp-session-range")
        item("max shorter than idle", {"idleMs":401,"maxSessionMs":400}, "tcp-session-range")
        raw = encoded(doc)
        duplicate = raw.replace(b'"idleMs":400',b'"idleMs":400,"\\u0069dleMs":300')
        invalid.append(("decoded nested duplicate",duplicate,"duplicate-key"))
        invalid.append(("decoded root duplicate",raw[:-1]+b',"tcp\\u0053ession":{} }',"duplicate-key"))
        invalid.append(("UDP enabled",encoded({**doc,"udpAssociate":True}),"udp-tcp-session-unsupported"))
        results = {}
        for label,raw,cause in invalid:
            path.write_bytes(raw)
            results[label] = rejected_args(exe,["--config",str(path)],cause=cause)
        offset = int(re.search(r"byte (\d+)",results["decoded nested duplicate"])[1])
        assert offset == duplicate.index(b'"\\u0069dleMs"')
        # Old CLI has not gained an implicit session policy or new flags.
        rejected_args(exe,["--upstream-port",str(target),"--idle-ms","400"])
        no_dial(backend)
        metrics["invalid_config"] = results
    checked(f"{len(invalid)} strict policy refusals, exact duplicate offset, before bind; unknown CLI flag refused")


def bounded_handshake(exe):
    with listener() as backend:
        target = backend.getsockname()[1]
        for mode in ("http","socks5"):
            doc = policy(setup(mode,[target],ms=400),idle=1000,hard=5000)
            with configured_proxy(exe,doc) as (port,p),socket_to(port) as c:
                start=time.monotonic()
                if mode=="http":
                    for b in (b"C",b"O",b"N",b"N"):
                        c.sendall(b)
                        time.sleep(.075)
                    assert status(c)==408
                else:
                    greet(c)
                    c.sendall(b"\x05")
                    time.sleep(.22)
                    c.sendall(b"\x01")
                    reply(c,1)
                closed(c)
                elapsed=time.monotonic()-start
                assert .30<=elapsed<1.5,(mode,elapsed)
                no_dial(backend)
                wait_shape(p,4,3)
                metrics[mode+"_handshake_ms"]=elapsed*1000
    checked("dripped inbound HTTP and SOCKS fields remain bounded by original handshake timeout")

    with listener() as direct,listener() as backend,hop(backend.getsockname()[1],["stall"]) as upstream:
        a,b,u=direct.getsockname()[1],backend.getsockname()[1],upstream.server_address[1]
        doc=policy(configured("http",a,b,u,ms=400),idle=1000,hard=5000)
        with configured_proxy(exe,doc) as (port,p),socket_to(port) as c:
            start=time.monotonic()
            c.sendall(request(f"{HOST}:{b}"))
            assert status(c)==504
            closed(c)
            elapsed=time.monotonic()-start
            assert .30<=elapsed<1.5,elapsed
            wait_shape(p,4,3)
            no_dial(direct); no_dial(backend)
            wait_events(upstream,1)
            assert upstream.events[0]["observed_proxy_close"]
            metrics["routed_handshake"]={"elapsed_ms":elapsed*1000,"event":upstream.events[0]}
    checked("stalled actual selected SOCKS upstream uses handshake deadline, no direct fallback")


def active_until_close(exe, opt_in):
    with listener() as backend:
        target=backend.getsockname()[1]
        doc=setup("http",[target],ms=700 if not opt_in else 400)
        if opt_in: doc=policy(doc,idle=350,hard=1300)
        with configured_proxy(exe,doc) as (port,p):
            before=wait_shape(p,4,3)
            start=time.monotonic()
            n=0
            with contextlib.ExitStack() as stack:
                c,s=open_tunnel(stack,port,backend,"http")
                c.settimeout(2)
                lost=False
                try:
                    while time.monotonic()-start<2.5:
                        block=(n.to_bytes(4,"big")+b"\x00\xff")*256
                        s.sendall(block)
                        # Distinguish EOF (expected deadline) from byte corruption.
                        got=bytearray()
                        while len(got)<len(block):
                            part=c.recv(len(block)-len(got))
                            if not part: break
                            got.extend(part)
                        assert block.startswith(got)
                        if len(got)!=len(block):
                            lost=True
                            break
                        n+=1
                        time.sleep(.055)
                except (ConnectionResetError,BrokenPipeError):
                    lost=True
                elapsed=time.monotonic()-start
                expected=1.3 if opt_in else .7
                assert lost and n>=5 and expected-.15<=elapsed<expected+.75,(n,elapsed,lost)
            after=wait_shape(p,4,3)
            exchange_once(port,backend,"http")
            wait_shape(p,4,3)
            metrics["hard_active" if opt_in else "legacy_active"]={"chunks":n,"elapsed_ms":elapsed*1000,"before":before,"after":after}
    checked("hard maximum terminates continuous active traffic" if opt_in else "legacy absolute deadline still terminates active traffic")


def idle_and_shared(exe, mode):
    with listener() as backend:
        target=backend.getsockname()[1]
        doc=policy(setup(mode,[target],ms=300),idle=400,hard=6000)
        with configured_proxy(exe,doc) as (port,p):
            base=wait_shape(p,4,3)
            with contextlib.ExitStack() as stack:
                c,s=open_tunnel(stack,port,backend,mode)
                active=wait_shape(p,6,4)
                cpu0=cpu_seconds(p)
                start=time.monotonic()
                time.sleep(.18)
                # Only this actual delivered byte refreshes the clock.
                s.sendall(b"\x00")
                assert exact(c,1)==b"\x00"
                refreshed=time.monotonic()
                closed(c)
                elapsed=time.monotonic()-refreshed
                assert .30<=elapsed<1.2,(mode,elapsed)
                closed(s)
                cpu=cpu_seconds(p)-cpu0
                actual=time.monotonic()-start
                assert cpu<actual*.8+.05,(mode,cpu,actual)
            after=wait_shape(p,4,3)
            metrics[mode+"_idle"]={"wall_ms":actual*1000,"after_progress_ms":elapsed*1000,"cpu_seconds":cpu,"base":base,"active":active,"after":after}

            with contextlib.ExitStack() as stack:
                c,s=open_tunnel(stack,port,backend,mode)
                begin_at=time.monotonic()
                for i in range(11):
                    block=bytes([i,255,0])*2048
                    s.sendall(block)
                    assert exact(c,len(block))==block
                    time.sleep(.085)
                # Opposite side has been silent well past both timeoutMs and
                # idleMs. Its read did not tear down the genuinely active side.
                assert time.monotonic()-begin_at>.8
                s.shutdown(socket.SHUT_WR)
                assert c.recv(1)==b""
                for i in range(11):
                    block=bytes([i+16,0,255])*2048
                    c.sendall(block)
                    assert exact(s,len(block))==block
                    time.sleep(.085)
                c.shutdown(socket.SHUT_WR)
                assert s.recv(1)==b""
                elapsed=time.monotonic()-begin_at
                assert elapsed>1.75
            wait_shape(p,4,3)
            exchange_once(port,backend,mode)
            wait_shape(p,4,3)
            metrics[mode+"_halfclose"]={"bytes_each_way":11*6144,"elapsed_ms":elapsed*1000}
    checked(mode+" idle follows last successful write, bounded idle CPU, shared one-way liveness then reverse after FIN")


def blocked_writer(exe):
    # Keep receiver's advertised window small, not merely delay a Python read.
    # Other direction continues real delivered bytes; the blocked whole write
    # must still fail closed, not re-send a prefix or park the session forever.
    with listener() as backend:
        backend.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4096)
        target=backend.getsockname()[1]
        doc=policy(setup("http",[target],ms=400),idle=500,hard=6000)
        with configured_proxy(exe,doc) as (port,p):
            base=wait_shape(p,4,3)
            with contextlib.ExitStack() as stack:
                c,s=open_tunnel(stack,port,backend,"http")
                c.setsockopt(socket.SOL_SOCKET,socket.SO_SNDBUF,16384)
                s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4096)
                c.setblocking(False)
                # A deterministic distinct byte stream; record OS acceptance
                # separately from the peer-observed prefix after the close.
                data=hashlib.shake_256(b"yavo P8 blocked writer").digest(16*1024*1024)
                start=time.monotonic()
                pos=0; blocked=0; ticks=0; reverse=bytearray(); attempted=bytearray()
                next_tick=start
                samples=[]
                while time.monotonic()-start<3.5:
                    if snapshot(p)["fd"]==base["fd"]:
                        break
                    now=time.monotonic()
                    if now>=next_tick:
                        token=bytes([ticks%251])
                        try:
                            s.sendall(token)
                            attempted.extend(token)
                            ticks+=1
                        except (OSError,TimeoutError):
                            pass
                        next_tick=now+.055
                    try:
                        if pos<len(data): pos+=c.send(data[pos:pos+65536])
                    except BlockingIOError:
                        blocked+=1
                    except (BrokenPipeError,ConnectionResetError):
                        pass
                    r,_,_=select.select([c],[],[],.015)
                    if r:
                        try:
                            got=c.recv(4096)
                            if got: reverse.extend(got)
                        except (BlockingIOError,ConnectionResetError):
                            pass
                    if len(samples)<40: samples.append(snapshot(p))
                after=wait_shape(p,4,3,seconds=1.5)
                elapsed=time.monotonic()-start
                assert blocked>0 and pos>0 and 2<=ticks and 2<=len(reverse)<=len(attempted),(blocked,pos,ticks,len(reverse))
                assert attempted.startswith(reverse)
                assert elapsed<4.8,(elapsed,after)
                # Drain only after the proxy has closed: no bytes were consumed
                # by this upstream during the actual blocked-write experiment.
                received=bytearray()
                s.settimeout(3)
                try:
                    while True:
                        part=s.recv(65536)
                        if not part: break
                        received.extend(part)
                        assert len(received)<=pos
                except ConnectionResetError:
                    pass
                assert received and data.startswith(received)
            wait_shape(p,4,3)
            exchange_once(port,backend,"http")
            wait_shape(p,4,3)
            metrics["blocked"]={"elapsed_ms":elapsed*1000,"source_kernel_accepted":pos,
                "peer_drained_after_close":len(received),"peer_prefix_sha256":hashlib.sha256(received).hexdigest(),
                "source_send_eagain":blocked,"opposite_direction_received":len(reverse),"samples":samples,"after":after}
    checked("real nonconsuming destination fills socket, unknown-prefix write stops despite opposite progress; no repeated prefix, recovery")


def reset_recovery(exe):
    with listener() as backend:
        target=backend.getsockname()[1]
        doc=policy(setup("socks5",[target],ms=300),idle=1200,hard=5000)
        with configured_proxy(exe,doc,fd_limit=8) as (port,p):
            with contextlib.ExitStack() as stack:
                c1,s1=open_tunnel(stack,port,backend,"socks5")
                c2,s2=open_tunnel(stack,port,backend,"socks5")
                wait_shape(p,8,5)
                start=time.monotonic()
                # Abort while both owners and both scoped pumps are present.
                s1.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack("ii",1,0))
                s1.close()
                closed(c1)
                elapsed=time.monotonic()-start
                assert elapsed<1.0,elapsed
                wait_shape(p,6,4)
                c2.sendall(b"alive\x00")
                assert exact(s2,6)==b"alive\x00"
                halfclose(c2,s2)
            wait_shape(p,4,3)
            exchange_once(port,backend,"socks5")
            wait_shape(p,4,3)
            metrics["reset"]={"elapsed_ms":elapsed*1000,"limit":8}
    checked("two scoped tunnels at 8FD; one RST stops both pumps, other survives, same-process retry")


def long_active(exe, seconds):
    # Both actual tunnels use the same low-FD proxy. Keep sending one-way
    # deterministic binary records while the other direction remains silent
    # (direct) or has already sent FIN (chain). Independent upstream logs bind
    # the route to its actual accepted origin and exact byte count.
    with listener() as direct,listener() as routed,hop(routed.getsockname()[1],["success"]) as upstream:
        a,b,u=direct.getsockname()[1],routed.getsockname()[1],upstream.server_address[1]
        doc=policy(configured("http",a,b,u,ms=2000),idle=2000,hard=int((seconds+12)*1000))
        with configured_proxy(exe,doc,fd_limit=8) as (port,p),contextlib.ExitStack() as stack:
            base=wait_shape(p,4,3)
            pairs=[]
            for dest,server in ((a,direct),(b,routed)):
                c=stack.enter_context(socket_to(port))
                begin(c,"http",dest)
                finish(c,"http")
                s,remote=server.accept()
                s=stack.enter_context(s)
                s.settimeout(TIMEOUT)
                pairs.append((c,s,remote))
            live=wait_shape(p,8,5)
            # Chain client FIN first; the other one remains completely silent.
            pairs[1][0].shutdown(socket.SHUT_WR)
            assert pairs[1][1].recv(1)==b""
            gate=threading.Barrier(3)
            def download(index,pair):
                c,s,_=pair
                gate.wait(timeout=TIMEOUT)
                start=time.monotonic(); count=0; digest=hashlib.sha256()
                while time.monotonic()-start<seconds:
                    block=hashlib.shake_256(struct.pack(">II",index,count)).digest(32768)
                    s.sendall(block)
                    assert exact(c,len(block))==block,(index,count)
                    digest.update(block)
                    count+=1
                    time.sleep(.20)
                elapsed=time.monotonic()-start
                # Stop deliberately, not via a timeout. Verify both FINs.
                s.shutdown(socket.SHUT_WR)
                assert c.recv(1)==b""
                if index==0:
                    c.shutdown(socket.SHUT_WR)
                    assert s.recv(1)==b""
                assert elapsed>=seconds and count>=int(seconds*3.5),(index,count,elapsed)
                return {"duration_ms":elapsed*1000,"records":count,"bytes":count*32768,"sha256":digest.hexdigest()}
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                tasks=[pool.submit(download,i,pair) for i,pair in enumerate(pairs)]
                cpu0=cpu_seconds(p); t0=time.monotonic()
                gate.wait(timeout=TIMEOUT)
                values=[task.result(timeout=seconds+TIMEOUT+5) for task in tasks]
                elapsed=time.monotonic()-t0
                cpu=cpu_seconds(p)-cpu0
            after=wait_shape(p,4,3)
            wait_events(upstream,1)
            event=upstream.events[0]
            assert tuple(event["actual_bound"])==pairs[1][2]
            assert event["bytes"]==[0,values[1]["bytes"]], (event,values)
            assert event["target"]==b
            metrics["long"]={"requested_seconds":seconds,"direct":values[0],"chain":values[1],
                "upstream_event":event,"wall_ms":elapsed*1000,"cpu_seconds":cpu,"base":base,"live":live,"after":after}
            exchange_once(port,direct,"http")
            wait_shape(p,4,3)
    checked(f"two real {seconds:g}s continuous binary downloads, one direction silent, one FIN; direct and selected upstream, 8FD, no truncation")


def main(exe, seconds):
    configuration(exe)
    bounded_handshake(exe)
    active_until_close(exe, False)
    active_until_close(exe, True)
    for mode in ("http","socks5"): idle_and_shared(exe,mode)
    blocked_writer(exe)
    reset_recovery(exe)
    long_active(exe,seconds)
    print(json.dumps({"status":"passed","checks":len(cases),"cases":cases,"metrics":metrics},ensure_ascii=False,sort_keys=True))


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("executable",type=Path)
    parser.add_argument("--seconds",type=float,default=61.5,
                        help="bounded continuous download duration; default really exceeds old 60-second cap")
    args=parser.parse_args()
    if not 1.0<=args.seconds<=75.0: parser.error("seconds must be in [1,75]")
    main(str(args.executable.resolve()),args.seconds)
