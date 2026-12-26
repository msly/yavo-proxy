#!/usr/bin/env python3
"""Real v2 UDP subset, two sockets per control, only independently owned loopback."""
import argparse
import contextlib
import json
from pathlib import Path
import socket
import struct
import tempfile
import time

from auth_loopback import auth_socks, policy, socks_frame, WRONG
from config_loopback import encoded, rejected_args, setup
from ipv6_loopback import V6, key, plan, proxy, client, ipv6, response_bound, listener, begin
from loopback import HOST, TIMEOUT, exact, no_dial
from pressure_loopback import wait_shape, halfclose
from socks5_loopback import closed, greet, ipv4, reply
from routes_loopback import transfer
from udp_loopback import silent

cases, metrics = [], {}
LIMIT = 8192
IP2, IP3 = '127.0.0.2', '127.0.0.3'


def checked(name):
    cases.append(name)


@contextlib.contextmanager
def udp(ip=HOST, port=0):
    assert ip in (HOST, IP2, IP3, V6)
    family = socket.AF_INET6 if ip == V6 else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        if ip == V6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.bind((ip, port))
        s.settimeout(TIMEOUT)
        yield s


def endpoint(s):
    return s.getsockname()[:2]


def numeric(ip, port):
    return (ipv6(port, ip, cmd=3) if ':' in ip else ipv4(port, ip, cmd=3))


def packet(ip, port, payload=b'', *, frag=0, reserved=b'\0\0'):
    return reserved + bytes([frag]) + numeric(ip, port)[3:] + payload


def wire(s, payload=b'', **kwargs):
    return packet(*endpoint(s), payload, **kwargs)


def configured(targets, udp_targets, **kw):
    return {**plan('socks5', targets, **kw), 'udpAssociate': True,
            'udpTargets': [key(*target) for target in udp_targets]}


def associate(control, source, result=0, *, auth=False, declared=None):
    if auth:
        auth_socks(control, fragmented=True)
    else:
        greet(control)
    control.sendall(numeric(*(endpoint(source) if declared is None else declared)))
    if result:
        reply(control, result)
        closed(control)
        return None
    bnd = response_bound(control)
    assert bnd[0] == control.getpeername()[0] and bnd[1] > 0
    return bnd


def stop(control, p):
    control.shutdown(socket.SHUT_WR)
    closed(control)
    return wait_shape(p, 4, 3)


def roundtrip(source, front, target, payload, answer, expected_back=None):
    source.sendto(wire(target, payload), front)
    data, back = target.recvfrom(LIMIT + 100)
    back = back[:2]
    assert data == payload and back[0] == (V6 if endpoint(target)[0] == V6 else HOST)
    assert back != front and back != endpoint(source) and back != endpoint(target)
    if expected_back is not None:
        assert back == expected_back
    target.sendto(answer, back)
    data, observed_front = source.recvfrom(LIMIT + 100)
    assert data == wire(target, answer) and observed_front[:2] == front
    return back


def config_boundaries(exe):
    with contextlib.ExitStack() as es:
        a = es.enter_context(udp())
        b = es.enter_context(udp(IP2, endpoint(a)[1]))
        v6 = es.enter_context(udp(V6, endpoint(a)[1]))
        absent = es.enter_context(udp(IP3, endpoint(a)[1]))
        hop = es.enter_context(listener(HOST))
        root = configured([endpoint(a), endpoint(b), endpoint(v6)], [endpoint(a), endpoint(b)])
        port = endpoint(a)[1]
        path = Path(es.enter_context(tempfile.TemporaryDirectory(prefix='udp2-reject-'))) / 'config.json'
        cases_to_run = [
            ({k:v for k,v in root.items() if k != 'udpTargets'}, 'udp-v2-unsupported'),
            ({**root,'udpAssociate':False}, 'udp-targets-opt-in'),
            ({**root,'protocol':'http'},'udp-protocol'),
            ({**root,'udpAssociate':1},'expected-bool'),
            ({**root,'udpTargets':[]},'no-targets'),
            ({**root,'udpTargets':{}},'expected-target-array'),
            ({**root,'udpTargets':[key(*endpoint(a))]*2},'duplicate-target'),
            ({**root,'udpTargets':[key(*endpoint(absent))]},'udp-target-not-authorized'),
            ({**root,'udpTargets':[key(*endpoint(a)),key(*endpoint(v6))]},'udp-target-family'),
            ({**root,'udpTargets':['localhost:53']},'target-address'),
            ({**root,'udpTargets':[f'[::ffff:7f00:1]:{port}']},'target-address'),
            ({**root,'tcpSession':{'idleMs':100,'maxSessionMs':4000}},'udp-tcp-session-unsupported'),
            ({**setup('socks5',[port]),'udpAssociate':True,'udpTargets':[key(*endpoint(a))]},'udp-targets-opt-in'),
            (configured([(HOST,port),('192.0.2.4',port)],[('192.0.2.4',port)]),'udp-target-loopback'),
            (configured([(V6,port),('2001:db8::1',port)],[('2001:db8::1',port)]),'udp-target-loopback'),
            (configured([endpoint(a),endpoint(b)],[endpoint(b)],hop=endpoint(hop)[1],chained=[endpoint(b)]),'udp-upstream-unsupported'),
        ]
        for doc, cause in cases_to_run:
            path.write_bytes(encoded(doc))
            rejected_args(exe,['--config',str(path)],cause=cause)
        raw = encoded(root)
        path.write_bytes(raw[:-1]+b',"udpT\\u0061rgets":[]}')
        rejected_args(exe,['--config',str(path)],cause='duplicate-key')
        # Old unsupported default remains. An explicit false opt-in may
        # have no UDP table, and requesting UDP still gets REP 07.
        disabled = {k:v for k,v in root.items() if k!='udpTargets'}
        disabled['udpAssociate'] = False
        with proxy(exe, disabled) as (tcp,p):
            with client(tcp) as control:
                associate(control, a, 7)
            wait_shape(p,4,3)
        no_dial(hop)
        silent(a,b,v6,absent)
        metrics['config_rejections'] = len(cases_to_run)+1
    checked('17 strict v2 opt-in, subset, direct-only, family, loopback and duplicate-field rejections; default disabled')


def ipv4_exact(exe):
    with contextlib.ExitStack() as es:
        a = es.enter_context(udp())
        b = es.enter_context(udp(IP2, endpoint(a)[1]))
        denied = es.enter_context(udp(IP3, endpoint(a)[1]))
        # This is a valid separate TCP route but deliberately not a UDP target.
        hop = es.enter_context(listener(HOST))
        u = es.enter_context(udp())
        wrong_port = es.enter_context(udp())
        wrong_ip = es.enter_context(udp(IP2,endpoint(u)[1]))
        tcp_only = es.enter_context(udp())
        doc = configured([endpoint(a),endpoint(b),endpoint(tcp_only)],
                         [endpoint(a),endpoint(b)],hop=endpoint(hop)[1],chained=[endpoint(tcp_only)],ms=10000)
        with proxy(exe,doc) as (tcp,p):
            base=wait_shape(p,4,3)
            with client(tcp) as control:
                front=associate(control,u)
                live=wait_shape(p,7,3)
                back=roundtrip(u,front,a,b'',b'')
                # A same-port different IP that has not actually received a
                # request is not yet an eligible reply source.
                b.sendto(b'unsent-allowed',back)
                denied.sendto(b'unapproved-same-port',back)
                silent(u,delay=.15)
                assert roundtrip(u,front,b,b'B\0\xff',b'back-B',back)==back
                roundtrip(u,front,a,b'A\0\xff',b'back-A',back)
                big=bytes(range(256))*32
                roundtrip(u,front,b,big,big[::-1],back)
                wrong_port.sendto(wire(a,b'bad-port'),front)
                wrong_ip.sendto(wire(a,b'bad-ip'),front)
                for bad in (
                    wire(denied,b'not-authorized'),wire(tcp_only,b'not-a-UDP-route'),
                    b'', b'\x00'*9, wire(a,b'',reserved=b'\0\1'),wire(a,b'',frag=1),
                    wire(a,b'',frag=128), b'\0\0\0\3\1x'+struct.pack('!H',endpoint(a)[1]),
                    packet(V6,endpoint(a)[1],b'wrong-family'),packet(HOST,0,b'bad-port'),
                    wire(a,b'x'*(LIMIT+1)),wire(a)[:9],
                ):
                    u.sendto(bad,front)
                a.sendto(b'x'*(LIMIT+1),back)
                denied.sendto(b'wrong-source',back)
                silent(a,b,denied,tcp_only,u,wrong_port,wrong_ip,delay=.25)
                no_dial(hop)
                roundtrip(u,front,b,b'recovered',b'valid',back)
                after=stop(control,p)
                u.sendto(wire(a,b'after-close'),front)
                silent(a,b,denied,tcp_only)
            assert p.poll() is None
        metrics['v4']={'baseline':base,'live':live,'after':after,'same_port':endpoint(a)[1],
                       'distinct_approved_ips':[HOST,IP2],'distinct_front_back':front!=back,'max':len(big)}
    checked('same IPv4 port distinct targets, exact sent-source identity, empty/NUL/8KiB, no DNS/chained/other-route forwarding')


def family_paths(exe):
    outcomes=[]
    # Two socket owners even when TCP/UDP client family differs from
    # upstream family. No implicit conversion or second upstream socket.
    for front_ip, target_ip in ((HOST,V6),(V6,V6),(V6,HOST)):
        with contextlib.ExitStack() as es:
            upstream=es.enter_context(udp(target_ip))
            other=es.enter_context(udp(V6 if target_ip==HOST else HOST,endpoint(upstream)[1]))
            source=es.enter_context(udp(front_ip))
            rogue=es.enter_context(udp(front_ip))
            dns=es.enter_context(listener(HOST))
            doc=configured([endpoint(upstream),endpoint(other)],[endpoint(upstream)],
                           listen6=front_ip==V6,ms=9000)
            if target_ip==V6:
                doc['dnsResolver']={'ip':HOST,'port':endpoint(dns)[1],'timeoutMs':200}
                doc['dnsHosts6']={key(*endpoint(upstream)):'udp.v2.test:53'}
            with proxy(exe,doc) as (tcp,p):
                base=wait_shape(p,4,3)
                with client(tcp) as control:
                    front=associate(control,source)
                    live=wait_shape(p,7,3)
                    back=roundtrip(source,front,upstream,b'\0\xff',b'')
                    data=bytes(range(256))*32
                    roundtrip(source,front,upstream,data,data[::-1],back)
                    rogue.sendto(wire(upstream,b'wrong-client'),front)
                    source.sendto(wire(other,b'wrong-family'),front)
                    source.sendto(b'\0\0\0\3\x0budp.v2.test'+struct.pack('!H',53),front)
                    source.sendto(packet('::ffff:127.0.0.1',endpoint(upstream)[1],b'mapped'),front)
                    source.sendto(wire(upstream,b'',frag=1),front)
                    if target_ip==V6:
                        source.sendto(wire(upstream)[:21],front)
                    source.sendto(wire(upstream,b'x'*(LIMIT+1)),front)
                    upstream.sendto(b'x'*(LIMIT+1),back)
                    silent(source,upstream,other,rogue,delay=.2)
                    no_dial(dns)
                    roundtrip(source,front,upstream,b'after',b'correct',back)
                    after=stop(control,p)
                outcomes.append({'ingress':front_ip,'egress':target_ip,'base':base,'live':live,'after':after})
    metrics['family_paths']=outcomes
    checked('actual AF_INET6 ingress and/or egress, correct ATYP/BND, 8KiB, cross-family/mapped/FRAG/truncated/name rejection, no resolver')


def source_boundaries(exe):
    with udp() as target,udp() as source,udp(V6) as v6:
        for front_ip in (HOST,V6):
            doc=configured([endpoint(target)],[endpoint(target)],listen6=front_ip==V6)
            with proxy(exe,doc) as (tcp,p):
                honest=source if front_ip==HOST else v6
                for declared in ((front_ip,0),('0.0.0.0',endpoint(honest)[1]),
                                 (V6 if front_ip==HOST else HOST,endpoint(honest)[1]),
                                 (IP2,endpoint(honest)[1]),('::ffff:127.0.0.1',endpoint(honest)[1])):
                    with client(tcp) as control:
                        associate(control,honest,2,declared=declared)
                if front_ip==HOST:
                    with client(tcp) as control:associate(control,source,2,declared=endpoint(target))
                for head,body,code in ((b'\5\3\1\1',b'',1),(b'\5\3\0\3',b'\1x\0\1',8),(b'\5\3\0\2',b'',8)):
                    with client(tcp) as control:
                        greet(control)
                        control.sendall(head+body)
                        reply(control,code);closed(control)
                with client(tcp) as control:
                    greet(control)
                    control.sendall(numeric(*endpoint(honest))[:-1])
                    control.shutdown(socket.SHUT_WR)
                    reply(control,1);closed(control)
                wait_shape(p,4,3)
                silent(target,source,v6)
        # V2 allows an exact actual 127.0.0.2 TCP peer and UDP source.
        with udp(IP2) as source2:
            doc=configured([endpoint(target)],[endpoint(target)])
            with proxy(exe,doc) as (tcp,p):
                with socket.create_connection(tcp,timeout=TIMEOUT,source_address=(IP2,0)) as control:
                    wrong=source
                    front=associate(control,source2)
                    wrong.sendto(wire(target,b'wrong-peer'),front)
                    silent(target)
                    roundtrip(source2,front,target,b'actual-peer',b'yes')
                    stop(control,p)
    checked('declared zero, mismatched peer/family, mapped/collision and malformed source rejected; actual second loopback address pinned')


def authentication(exe):
    with udp(V6) as target,udp(V6) as source:
        doc=policy(configured([endpoint(target)],[endpoint(target)],listen6=True))
        with proxy(exe,doc) as (tcp,p):
            with client(tcp) as c:
                greet(c,b'\0',b'\5\xff')
                closed(c)
            with client(tcp) as c:
                greet(c,b'\0\2',b'\5\2')
                c.sendall(socks_frame(password=WRONG)+numeric(*endpoint(source)))
                assert exact(c,2)==b'\1\1'
                closed(c)
            wait_shape(p,4,3)
            silent(target,source)
            with client(tcp) as c:
                front=associate(c,source,auth=True)
                roundtrip(source,front,target,b'authenticated\0',b'valid')
                stop(c,p)
    checked('TCP USER/PASS required before UDP owner creation; no-auth/wrong credentials refusal and retry')


def concurrent(exe):
    with udp(V6) as backend,udp() as one,udp() as two:
        doc=configured([endpoint(backend)],[endpoint(backend)],ms=10000)
        with proxy(exe,doc) as (tcp,p):
            base=wait_shape(p,4,3)
            with client(tcp) as c1,client(tcp) as c2:
                r1,r2=associate(c1,one),associate(c2,two)
                assert r1!=r2
                live=wait_shape(p,10,3)
                one.sendto(wire(backend,b'cross1'),r2)
                two.sendto(wire(backend,b'cross2'),r1)
                silent(backend,one,two)
                b1=roundtrip(one,r1,backend,b'one',b'one-return')
                b2=roundtrip(two,r2,backend,b'two',b'two-return')
                assert b1!=b2
                c1.shutdown(socket.SHUT_WR);closed(c1)
                single=wait_shape(p,7,3)
                roundtrip(two,r2,backend,b'one-closed',b'two-live',b2)
                after=stop(c2,p)
            for i in range(8):
                with client(tcp) as control:
                    relay=associate(control,one)
                    roundtrip(one,relay,backend,bytes([i,0,255]),b'one')
                    stop(control,p)
            wait_shape(p,4,3)
    metrics['concurrent']={'base':base,'live_two':live,'live_one':single,'after':after,'repeated':8}
    checked('two isolated cross-family associations, exact source rejection, repeated owner release, no extra threads')


def mixed_tcp(exe):
    # Same numeric port in the TCP target table, but explicitly only the
    # IPv4 identity is permitted for UDP. TCP CONNECT remains independent.
    with udp(HOST) as backend, listener(V6,endpoint(backend)[1]) as tcp_backend, udp(V6) as source:
        doc=configured([endpoint(backend),endpoint(tcp_backend)],[endpoint(backend)],listen6=True,ms=10000)
        with proxy(exe,doc) as (tcp,p):
            with client(tcp) as tcp_control:
                bnd=begin(tcp_control,'socks5',V6,endpoint(tcp_backend)[1])
                peer,actual=tcp_backend.accept()
                with peer,client(tcp) as udp_control:
                    assert bnd==actual[:2]
                    front=associate(udp_control,source)
                    both=wait_shape(p,9,4)
                    transfer(tcp_control,peer,b'tcp-v6')
                    roundtrip(source,front,backend,b'udp-v4',b'return')
                    source.sendto(wire(tcp_backend,b'not-udp'),front)
                    silent(backend,source)
                    udp_control.shutdown(socket.SHUT_WR);closed(udp_control)
                    wait_shape(p,6,4)
                    transfer(tcp_control,peer,b'tcp-still-live')
                    halfclose(tcp_control,peer)
            after=wait_shape(p,4,3)
    metrics['mixed_tcp']={'both':both,'after':after}
    checked('one v2 listener: simultaneous IPv6 TCP CONNECT and IPv4 UDP; TCP-only same-port identity never accepted as UDP')


def deadline(exe):
    with udp(V6) as backend,udp(V6) as source:
        doc=configured([endpoint(backend)],[endpoint(backend)],listen6=True,ms=900)
        with proxy(exe,doc) as (tcp,p):
            with client(tcp) as control:
                start=time.monotonic()
                r=associate(control,source)
                for i in range(4):
                    roundtrip(source,r,backend,bytes([i,0]),b'x\0')
                    time.sleep(.11)
                closed(control)
                elapsed=(time.monotonic()-start)*1000
                assert 400<elapsed<2500,elapsed
            drained=wait_shape(p,4,3)
            source.sendto(wire(backend,b'after-expiry'),r)
            silent(backend)
            with client(tcp) as control:
                new=associate(control,source)
                roundtrip(source,new,backend,b'retry',b'yes')
                control.sendall(b'extra TCP')
                closed(control)
            after=wait_shape(p,4,3)
    metrics['deadline']={'configured_ms':900,'actual_ms':elapsed,'drained':drained,'after':after}
    checked('IPv6 control absolute deadline despite activity; unexpected TCP bytes stop; same-process reuse')


def low_fd(exe):
    with udp(V6) as backend,udp() as one,udp() as two:
        doc=configured([endpoint(backend)],[endpoint(backend)],ms=8000)
        with proxy(exe,doc,limit=9) as (tcp,p):
            base=wait_shape(p,4,3)
            with client(tcp) as first:
                r1=associate(first,one)
                live=wait_shape(p,7,3)
                with client(tcp) as second:
                    associate(second,two,1)
                kept=wait_shape(p,7,3)
                roundtrip(one,r1,backend,b'still-live',b'ok')
                drained=stop(first,p)
            with client(tcp) as second:
                r2=associate(second,two)
                roundtrip(two,r2,backend,b'retry',b'ok')
                after=stop(second,p)
    metrics['fd9']={'base':base,'live':live,'after_failure':kept,'drained':drained,'retry_closed':after}
    checked('9-FD second association partial construction failure releases front and control; first alive, real same-process retry')


def main(exe):
    config_boundaries(exe)
    ipv4_exact(exe)
    family_paths(exe)
    source_boundaries(exe)
    authentication(exe)
    concurrent(exe)
    mixed_tcp(exe)
    deadline(exe)
    low_fd(exe)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('executable')
    args=parser.parse_args()
    try:
        main(str(Path(args.executable).resolve(strict=True)))
    except BaseException as e:
        print(json.dumps({'status':'failed','checks':len(cases),'cases':cases,'metrics':metrics,'error':repr(e)},indent=2))
        raise
    print(json.dumps({'status':'passed','checks':len(cases),'cases':cases,'metrics':metrics},indent=2))
