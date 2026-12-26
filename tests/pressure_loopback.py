#!/usr/bin/env python3
"""Linux end-to-end proxy pressure and resource-envelope checks, self-owned loopback only."""
import argparse
import concurrent.futures
import contextlib
import json
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import threading
import time
from loopback import HOST, eof, error_request, exact, listener, no_dial, proxy, request, socket_to, status
from socks5_loopback import closed, greet, ipv4, reject, reply
from config_loopback import encoded, setup

cases = []
metrics = {}


def checked(name):
    cases.append(name)


def snapshot(p):
    # Only inspect the child that this test started. RSS and high-water RSS
    # are process observations (KiB), not allocator bytes or proof of leaks.
    root = Path(f'/proc/{p.pid}')
    vals = {}
    for line in (root/'status').read_text().splitlines():
        key, _, value = line.partition(':')
        if key in ('Threads', 'VmRSS', 'VmHWM'):
            vals[key] = int(value.split()[0])
    assert set(vals) == {'Threads','VmRSS','VmHWM'}, vals
    return {'fd': len(os.listdir(root/'fd')), 'threads': vals['Threads'],
            'rss_kib': vals['VmRSS'], 'hwm_kib': vals['VmHWM']}


def wait_shape(p, fd, threads, seconds=3, samples=None):
    end = time.monotonic() + seconds
    while True:
        assert p.poll() is None, ('proxy stopped', p.returncode)
        observed = snapshot(p)
        if samples is not None: samples.append(observed)
        if observed['fd'] == fd and observed['threads'] == threads:
            return observed
        assert time.monotonic() < end, ('resource shape not reached', fd, threads, observed)
        time.sleep(.01)


def peak(samples):
    return {k:max(s[k] for s in samples) for k in ('fd','threads','rss_kib','hwm_kib')}


def connect_tunnel(c, mode, to):
    if mode=='http':
        c.sendall(request(f'{HOST}:{to}'))
        assert status(c)==200
    else:
        greet(c)
        c.sendall(ipv4(to))
        return reply(c,0)


def open_tunnel(stack, pport, backend, mode):
    c=stack.enter_context(socket_to(pport))
    bound=connect_tunnel(c,mode,backend.getsockname()[1])
    s,remote=backend.accept()
    if mode=='socks5': assert bound==remote, (bound,remote)
    peer=stack.enter_context(s)
    peer.settimeout(8)
    return c,peer


def halfclose(c, peer):
    c.shutdown(socket.SHUT_WR)
    peer.shutdown(socket.SHUT_WR)
    assert eof(c)==b'' and eof(peer)==b''


def exchange_once(port, backend, mode, label=b'recovery'):
    with contextlib.ExitStack() as stack:
        c,peer=open_tunnel(stack,port,backend,mode)
        outbound=b'out:'+label+b'\x00\xff'
        inbound=b'in:'+label+b'\xff\x00'
        c.sendall(outbound)
        peer.sendall(inbound)
        assert exact(peer,len(outbound))==outbound
        assert exact(c,len(inbound))==inbound
        halfclose(c,peer)


def expect_wait(c, delay=.14):
    c.settimeout(delay)
    start=time.monotonic()
    try:
        b=c.recv(1)
        raise AssertionError(('admission produced bytes or EOF while worker pool full',b))
    except TimeoutError:
        return int((time.monotonic()-start)*1000)
    finally:
        c.settimeout(8)


def refuse(port, mode, target):
    if mode=='http': error_request(port,request(f'{HOST}:{target}'),403)
    else: reject(port,ipv4(target),2)


def saturate(exe, mode):
    with listener() as backend, proxy(exe,backend.getsockname()[1],15000,mode) as (port,p):
        samples=[]
        base=wait_shape(p,4,3,samples=samples)
        with contextlib.ExitStack() as stack:
            active=[open_tunnel(stack,port,backend,mode) for _ in range(2)]
            for idx,(c,s) in enumerate(active):
                token=bytes([65+idx,0,255])
                c.sendall(token)
                s.sendall(token[::-1])
                assert exact(s,3)==token and exact(c,3)==token[::-1]
            live=wait_shape(p,8,5,samples=samples)
            queued=[stack.enter_context(socket_to(port)) for _ in range(5)]
            if mode=='http': queued[0].sendall(request(f'{HOST}:0'))
            else: queued[0].sendall(b'\x05\x01\x00')
            full=wait_shape(p,13,5,samples=samples)
            # Two clients in handlers, four in the channel, one held by
            # accept's blocked send. Further completed TCP handshakes belong
            # to the kernel backlog, not additional userspace descriptors.
            backlog=[stack.enter_context(socket_to(port)) for _ in range(3)]
            paused=expect_wait(queued[0])
            abandoned=expect_wait(backlog[0])
            plateau=wait_shape(p,13,5,samples=samples)
            no_dial(backend)
            for s in backlog+queued[1:]: s.close()
            for c,s in active:
                halfclose(c,s)
                c.close(); s.close()
            # A client with complete pre-admission bytes is handled after
            # capacity becomes available, not by an unbounded extra thread.
            if mode=='http': assert status(queued[0])==403
            else:
                assert exact(queued[0],2)==b'\x05\x00'
                queued[0].sendall(ipv4(0))
                reply(queued[0],2)
            closed(queued[0]); queued[0].close()
        no_dial(backend)
        drained=wait_shape(p,4,3,samples=samples)
        exchange_once(port,backend,mode)
        recovered=wait_shape(p,4,3,samples=samples)
        metrics[mode+':saturation']={'fd_limit':24,'baseline':base,'two_active':live,'queue_full':full,
            'extra_kernel_handshakes':3,'backlog_sample':plateau,'queued_client_read_timeout_ms':paused,
            'abandoned_client_read_timeout_ms':abandoned,'drained':drained,'recovered':recovered,
            'sampled_peak':peak(samples)}
        checked(mode+': two active + four queued + one accept-held, extra TCP backlog; timeout/abandon/reject and recovery')


def queue_deadline(exe, mode):
    budget=1200
    with listener() as backend, proxy(exe,backend.getsockname()[1],budget,mode) as (port,p):
        wait_shape(p,4,3)
        with contextlib.ExitStack() as stack:
            active=[open_tunnel(stack,port,backend,mode) for _ in range(2)]
            wait_shape(p,8,5)
            quiet=[stack.enter_context(socket_to(port)) for _ in range(2)]
            ready=stack.enter_context(socket_to(port))
            start=time.monotonic()
            want=backend.getsockname()[1]
            if mode=='http': ready.sendall(request(f'{HOST}:{want}'))
            else: ready.sendall(b'\x05\x01\x00'+ipv4(want))
            waiting=wait_shape(p,11,5)
            no_dial(backend)
            for c,s in active:
                assert eof(c)==b'' and eof(s)==b''
            # These were accepted but silent. Their own handshake budgets
            # start only when workers admit them after the previous tunnel.
            for c in quiet:
                if mode=='http': assert status(c)==408
                else: closed(c)
                c.close()
            if mode=='http': assert status(ready)==200
            else:
                assert exact(ready,2)==b'\x05\x00'
                reply(ready,0)
            elapsed=int((time.monotonic()-start)*1000)
            assert budget < elapsed < budget*5, (budget,elapsed)
            s,_=backend.accept()
            peer=stack.enter_context(s)
            peer.settimeout(8)
            ready.sendall(b'queued-success\xff')
            assert exact(peer,15)==b'queued-success\xff'
            peer.sendall(b'fresh-budget')
            assert exact(ready,12)==b'fresh-budget'
            halfclose(ready,peer)
        after=wait_shape(p,4,3)
        metrics[mode+':queue_deadline']={'session_timeout_ms':budget,'ready_client_wait_and_handshake_ms':elapsed,
                                       'queued':waiting,'after':after}
        checked(mode+': queued request waits beyond its session budget before successful admission; quiet predecessors expire')


def stalled(exe, mode):
    budget=1200
    max_bytes=16*1024*1024
    with listener() as backend:
        backend.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4096)
        with proxy(exe,backend.getsockname()[1],budget,mode) as (port,p):
            base=wait_shape(p,4,3)
            with contextlib.ExitStack() as stack:
                c=stack.enter_context(socket.socket())
                c.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4096)
                c.setsockopt(socket.SOL_SOCKET,socket.SO_SNDBUF,8192)
                c.settimeout(4)
                c.connect((HOST,port))
                connect_tunnel(c,mode,backend.getsockname()[1])
                s,_=backend.accept()
                peer=stack.enter_context(s)
                peer.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4096)
                peer.setsockopt(socket.SOL_SOCKET,socket.SO_SNDBUF,8192)
                peer.settimeout(4)
                samples=[base,wait_shape(p,6,4)]
                barrier=threading.Barrier(3)
                block=bytes(range(256))*32
                def send_without_read(sock):
                    sent=0
                    barrier.wait(timeout=3)
                    try:
                        while sent<max_bytes:
                            n=sock.send(block[:min(len(block),max_bytes-sent)])
                            if n==0: return {'socket_accepted_bytes':sent,'result':'zero-write'}
                            sent+=n
                        return {'socket_accepted_bytes':sent,'result':'entire-offer'}
                    except OSError as e:
                        return {'socket_accepted_bytes':sent,'result':type(e).__name__}
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    a=pool.submit(send_without_read,c)
                    b=pool.submit(send_without_read,peer)
                    barrier.wait(timeout=3)
                    start=time.monotonic()
                    reclaimed=wait_shape(p,4,3,seconds=3,samples=samples)
                    elapsed=int((time.monotonic()-start)*1000)
                    outbound=a.result(timeout=5)
                    inbound=b.result(timeout=5)
                assert min(outbound['socket_accepted_bytes'],inbound['socket_accepted_bytes'])<max_bytes
                assert max(outbound['socket_accepted_bytes'],inbound['socket_accepted_bytes'])>0
            exchange_once(port,backend,mode,b'after-stalled-writes')
            after=wait_shape(p,4,3,samples=samples)
            metrics[mode+':stalled_writes']={'session_timeout_ms':budget,'offered_each_direction_cap_bytes':max_bytes,
                'sender_socket_progress_not_delivery':{'client':outbound,'backend':inbound},
                'reclaimed_after_ms':elapsed,'reclaimed':reclaimed,'after_reuse':after,'sampled_peak':peak(samples)}
            checked(mode+': both peers write without reading, bounded offer and deadline reclaim; subsequent tunnel succeeds')


def repeated(exe, mode):
    rounds=32
    with tempfile.TemporaryDirectory(prefix='yavo-proxy-pressure-') as tmp, listener() as backend, socket.socket() as dead, listener() as denied:
        dead.bind((HOST,0))
        dest=backend.getsockname()[1]
        wrong=denied.getsockname()[1]
        unavailable=dead.getsockname()[1]
        path=Path(tmp)/'pressure.json'
        path.write_bytes(encoded(setup(mode,[dest,unavailable],ms=4000)))
        with proxy(exe,dest,4000,flags=['--config',str(path)]) as (port,p):
            base=wait_shape(p,4,3)
            samples=[base]
            for i in range(rounds):
                refuse(port,mode,wrong)
                if mode=='http': error_request(port,request(f'{HOST}:{unavailable}'),502)
                else: reject(port,ipv4(unavailable),1)
                exchange_once(port,backend,mode,str(i).encode())
                wait_shape(p,4,3,samples=samples)
            # Inject a real upstream RST, then verify success after reclaim.
            with contextlib.ExitStack() as stack:
                c,peer=open_tunnel(stack,port,backend,mode)
                peer.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0))
                peer.close()
                c.shutdown(socket.SHUT_WR)
                closed(c)
            before=wait_shape(p,4,3,samples=samples)
            exchange_once(port,backend,mode,b'after-rst')
            after=wait_shape(p,4,3,samples=samples)
            no_dial(denied)
            no_dial(backend)
            metrics[mode+':repeated']={'fd_limit':24,'successful_tunnels':rounds+1,'connect_failures':rounds,
                'unauthorized_rejects':rounds,'upstream_resets':1,'baseline':base,'after_reset':before,
                'final':after,'sampled_idle_peak':peak(samples)}
            checked(mode+': 32 interleaved real successes/dial failures/denials plus upstream RST and reuse, resource shape restored repeatedly')


def exhausted(exe):
    # A descriptor budget below the measured full envelope is an explicit
    # fatal listener boundary in the frozen netserve implementation, not a
    # promise of auto-restart. This probes its actual exit and reaping behavior.
    with listener() as backend:
        dest=backend.getsockname()[1]
        with proxy(exe,dest,1800,'http',fd_limit=10) as (port,p):
            base=wait_shape(p,4,3)
            with contextlib.ExitStack() as stack:
                active=[open_tunnel(stack,port,backend,'http') for _ in range(2)]
                wait_shape(p,8,5)
                waiting=[stack.enter_context(socket_to(port)) for _ in range(2)]
                at_limit=wait_shape(p,10,5)
                extra_result='connected'
                try: waiting.append(stack.enter_context(socket_to(port)))
                except OSError as e: extra_result=type(e).__name__
                time.sleep(.12)
                for c in waiting: c.close()
                for c,s in active:
                    halfclose(c,s)
                    c.close(); s.close()
            rc=p.wait(timeout=6)
            stderr=p.stderr.read()
            assert rc==1 and stderr==b'serve failed\n',(rc,stderr)
        no_dial(backend)
        # Explicit fresh process with a reasonable limit. There is no
        # automatic reopen/restart path in this application.
        with proxy(exe,dest,4000,'http') as (port,p):
            wait_shape(p,4,3)
            exchange_once(port,backend,'http',b'fresh-process')
            restarted=wait_shape(p,4,3)
        metrics['extreme_fd']={'fd_limit':10,'baseline':base,'at_limit':at_limit,'extra_client':extra_result,
                              'serve_exit':rc,'serve_stderr':stderr.decode().strip(),'new_process_fd_limit':24,'new_process_drained':restarted}
        checked('too-low FD limit hits fatal accept/serve boundary; process exits nonzero and independent restart works')


def main(exe):
    if not sys.platform.startswith('linux'):
        raise RuntimeError('Linux /proc resource-pressure test; no equivalent measurements claimed on other platforms')
    for mode in ('http','socks5'):
        saturate(exe,mode)
        queue_deadline(exe,mode)
        stalled(exe,mode)
        repeated(exe,mode)
    exhausted(exe)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('executable')
    args=parser.parse_args()
    try:
        main(str(Path(args.executable).resolve(strict=True)))
    except BaseException as e:
        print(json.dumps({'status':'failed','cases':cases,'metrics':metrics,'error':str(e)},indent=2))
        raise
    print(json.dumps({'status':'passed','checks':len(cases),'cases':cases,'metrics':metrics},indent=2))
