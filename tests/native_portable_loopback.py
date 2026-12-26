#!/usr/bin/env python3
"""Native portable product gate. Real owned loopback peers, no /proc, no
POSIX-only preexec/FD or signal claims. The complete Linux gate remains intact.
Reuse existing wire assertions; use an independent bounded pipe reader on all
hosts because Windows selectors cannot wait on anonymous subprocess pipes."""
import argparse
import base64
import concurrent.futures
import contextlib
import hashlib
import json
import os
from pathlib import Path
import platform
import queue
import re
import shutil
import socket
import struct
import sys
import subprocess
import tempfile
import threading
import time
from loopback import HOST, exact, eof, no_dial, read_head, request, status
from socks5_loopback import closed, greet, reply

V6 = '::1'
TIMEOUT = 12
USER, PASSWORD = b'portable-fixture', b'fixture-only-9'
AUTH = b'Proxy-Authorization: Basic ' + base64.b64encode(USER+b':'+PASSWORD)+b'\r\n'
WRONG = b'Proxy-Authorization: Basic ' + base64.b64encode(USER+b':wrong')+b'\r\n'
CASES = [
 'CLI help and five invalid commands', 'native HTTP IPv4 exact bytes and FIN, unauthorized target/mismatched Host',
 'native SOCKS IPv4 BND and exact bytes and FIN, unauthorized target',
 'native HTTP IPv6 exact bytes and FIN, unauthorized target/mismatched Host',
 'native SOCKS IPv6 BND and exact bytes and FIN, unauthorized target',
 'HTTP proxy auth required/wrong, no dial, correct authenticated tunnel',
 'ordinary HTTP curl forwards origin form, exact binary body, removes proxy credentials',
 'SOCKS required auth refuses no-auth and wrong password, correct fragmented auth and BND',
 'explicit static hostname alias, unknown hostname denied before dialing',
 'named SOCKS upstream actual authorized wire target and both byte directions',
 'unavailable named upstream no direct fallback, explicit direct route still works',
 'two named inbounds IPv4 HTTP and IPv6 SOCKS with shared authorization',
 'IPv4 UDP exact binary and zero datagrams, actual relay endpoint',
 'IPv4 UDP rejects wrong source, FRAG, unauthorized destination and unsolicited response',
 'IPv4 UDP control close stops former relay, valid new association works',
 'IPv6 UDP exact binary and zero datagrams, actual relay endpoint',
 'IPv6 UDP rejects wrong source, FRAG, unauthorized destination and unsolicited response',
 'IPv6 UDP control close stops former relay, valid new association works',
 'configuration rejects unknown/duplicate keys, unlisted route, invalid target and implicit public listener',
 'HTTP handshake timeout and repeated denials, subsequent valid tunnel in same process',
]

@contextlib.contextmanager
def peer(ip, udp=False):
    family = socket.AF_INET6 if ip == V6 else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:
        if family == socket.AF_INET6: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.bind((ip, 0))
        if not udp: s.listen(8)
        s.settimeout(TIMEOUT)
        yield s

def endpoint(s): return s.getsockname()[:2]
def key(ip, port): return f'[{ip}]:{port}' if ':' in ip else f'{ip}:{port}'
def doc(mode, targets, front=HOST, ms=6000):
    names = [key(*t) for t in targets]
    d = dict(version=2, protocol=mode, listenPort=0, timeoutMs=ms, ipv6=True, targets=names,
             routes={k:'direct' for k in names})
    if front == V6: d['listenIp']=V6
    return d

def write_policy(path, value):
    path.write_bytes(json.dumps(value,separators=(',', ':'),ensure_ascii=False).encode('utf-8'))

def announce(p, count):
    q=queue.Queue(1)
    def read():
        try:
            lines=[]
            for _ in range(count):
                line=p.stdout.readline(257)
                if not line or len(line)>256 or not line.endswith(b'\n'): raise ValueError(('bad readiness',line))
                lines.append(line.rstrip(b'\r\n'))
            q.put((True,lines))
        except BaseException as e: q.put((False,e))
    t=threading.Thread(target=read, daemon=True);t.start()
    try:
        ok,lines=q.get(timeout=TIMEOUT)
    except queue.Empty:
        p.kill();t.join(TIMEOUT);raise AssertionError('no native listener readiness')
    t.join(TIMEOUT);assert not t.is_alive()
    if not ok: raise lines
    return lines

@contextlib.contextmanager
def running(exe, settings, names=None):
    with tempfile.TemporaryDirectory(prefix='yavo native policy ') as root:
        path=Path(root)/'config with space.json';write_policy(path,settings)
        count=len(names) if names else 1
        with subprocess.Popen([exe,'--config',str(path)],stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
            try:
                out=announce(p,count); front={}
                for row in out:
                    m=re.fullmatch(rb'listen(?:\.([A-Za-z0-9_-]+))?=(127\.0\.0\.1|\[::1\]):([1-9][0-9]*)',row)
                    assert m, row
                    name=m[1].decode() if m[1] else ''
                    assert name not in front and int(m[3])<=65535
                    front[name]=(m[2].decode().strip('[]'),int(m[3]))
                assert set(front)==set(names or ['']),front
                yield front if names else front[''],p
                assert p.poll() is None,'proxy exited mid-test'
            finally:
                if p.poll() is None: p.terminate()
                try: extra,err=p.communicate(timeout=TIMEOUT)
                except subprocess.TimeoutExpired:
                    p.kill();p.communicate();raise AssertionError('owned proxy failed to exit')
                # The product does not log credentials or traffic. Do not claim
                # POSIX graceful shutdown on the ordinary process.
                assert not extra and not err,(p.returncode,extra,err)

def client(front):
    assert front[0] in (HOST,V6)
    return socket.create_connection(front, timeout=TIMEOUT)

def numeric(ip, port, cmd=1):
    f=socket.AF_INET6 if ':' in ip else socket.AF_INET
    return bytes([5,cmd,0,4 if f==socket.AF_INET6 else 1])+socket.inet_pton(f,ip)+struct.pack('!H',port)

def named(host,port):
    raw=host.encode('ascii');assert 1<=len(raw)<=255
    return b'\x05\x01\x00\x03'+bytes([len(raw)])+raw+struct.pack('!H',port)

def bound(c):
    h=exact(c,4);assert h[:3]==b'\x05\x00\x00' and h[3] in (1,4),h
    sz=16 if h[3]==4 else 4;raw=exact(c,sz+2)
    addr=socket.inet_ntop(socket.AF_INET6 if sz==16 else socket.AF_INET,raw[:sz]);port=struct.unpack('!H',raw[sz:])[0]
    assert port>0;return addr,port

def auth_socks(c, wrong=False, fragmented=False):
    greet(c,b'\0\2',b'\5\2');pw=b'wrong' if wrong else PASSWORD
    msg=b'\1'+bytes([len(USER)])+USER+bytes([len(pw)])+pw
    if fragmented:
        for x in msg: c.sendall(bytes([x]))
    else: c.sendall(msg)
    assert exact(c,2)==(b'\1\1' if wrong else b'\1\0')

def start(c, mode, target, auth=False, hostname=None):
    ip,port=target
    if mode=='http':
        c.sendall(request(f'{hostname}:{port}' if hostname else key(ip,port),extra_fields=AUTH if auth else b''))
        assert status(c)==200;return None
    if auth: auth_socks(c,fragmented=True)
    else:greet(c)
    c.sendall(named(hostname,port) if hostname else numeric(ip,port));return bound(c)

def exact_stream(front, mode, target, *, auth=False, hostname=None):
    with client(front) as c:
        observed=start(c,mode,endpoint(target),auth,hostname)
        s,actual=target.accept()
        with s:
            s.settimeout(TIMEOUT)
            if mode=='socks5': assert observed==actual[:2],(observed,actual)
            a=(b'client\0\xff'+bytes(range(31)))*1024;b=(b'origin\xff\0'+bytes(range(29)))*1024
            c.sendall(a);assert exact(s,len(a))==a
            s.sendall(b);assert exact(c,len(b))==b
            c.shutdown(socket.SHUT_WR);assert eof(s)==b''
            s.shutdown(socket.SHUT_WR);assert eof(c)==b''

def http_error(front, raw, code, challenge=False):
    with client(front) as c:
        c.sendall(raw);r=read_head(c)
        assert r.startswith(f'HTTP/1.1 {code} '.encode()),r
        assert b'Content-Length: 0\r\n' in r
        assert (b'Proxy-Authenticate: Basic' in r)==challenge and USER not in r and PASSWORD not in r
        closed(c)

def socks_error(front, raw, code):
    with client(front) as c:
        greet(c);c.sendall(raw);reply(c,code);closed(c)

def record(cases,index):
    assert len(cases)==index;cases.append(CASES[index])

def direct_cases(exe, cases):
    for ip in (HOST,V6):
        for mode in ('http','socks5'):
            with peer(ip) as target, peer(ip) as denied, running(exe,doc(mode,[endpoint(target)],ip)) as (front,p):
                exact_stream(front,mode,target)
                if mode=='http':
                    http_error(front,request(key(*endpoint(denied))),403)
                    http_error(front,request(key(*endpoint(target)),host=key(*endpoint(denied)).encode()),403)
                else:socks_error(front,numeric(*endpoint(denied)),2)
                no_dial(target);no_dial(denied)
            record(cases,len(cases))

def auth_cases(exe,cases):
    auth={'username':USER.decode(),'password':PASSWORD.decode()}
    with peer(HOST) as target:
        with running(exe,{**doc('http',[endpoint(target)]),'auth':auth,'httpForward':True}) as (front,p):
            authority=key(*endpoint(target))
            http_error(front,request(authority),407,True)
            http_error(front,request(authority,extra_fields=WRONG),407,True)
            no_dial(target);exact_stream(front,'http',target,auth=True);record(cases,5)
            curl=shutil.which('curl');assert curl,'native independent curl required'
            payload=b'portable HTTP\0\xff snow:'+ '雪'.encode()
            def origin():
                s,_=target.accept()
                with s:
                    s.settimeout(TIMEOUT);h=read_head(s)
                    assert h.startswith(b'GET /portable?x=1 HTTP/1.1\r\n'),h
                    assert ('host: '+authority+'\r\n').encode() in h.lower()
                    assert b'proxy-authorization:' not in h.lower() and USER not in h and PASSWORD not in h
                    s.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: '+str(len(payload)).encode()+b'\r\nConnection: close\r\n\r\n'+payload)
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                f=pool.submit(origin);q=subprocess.run([curl,'-qfsS','--noproxy','','--max-time','8','--proxy',f'http://{key(*front)}','--proxy-user',USER.decode()+':'+PASSWORD.decode(),f'http://{authority}/portable?x=1'],capture_output=True,timeout=TIMEOUT)
                assert q.returncode==0 and q.stdout==payload,(q.returncode,q.stderr,q.stdout);f.result(timeout=TIMEOUT)
            record(cases,6)
        with running(exe,{**doc('socks5',[endpoint(target)]),'auth':auth}) as (front,p):
            with client(front) as c:greet(c,b'\0',b'\5\xff');closed(c)
            with client(front) as c:auth_socks(c,wrong=True);closed(c)
            no_dial(target);exact_stream(front,'socks5',target,auth=True)
        record(cases,7)
        d=doc('socks5',[endpoint(target)]);d['hostAliases']={key(*endpoint(target)):f'allowed.portable.test:{endpoint(target)[1]}'}
        with running(exe,d) as (front,p):
            socks_error(front,named('unlisted.invalid',endpoint(target)[1]),2);no_dial(target)
            exact_stream(front,'socks5',target,hostname='ALLOWED.PORTABLE.TEST')
        record(cases,8)

def unavailable_os_truth(sock,ms):
    # Keep the same independently owned bound/non-listening socket alive.
    # An OS may refuse an SYN or spend the caller's deadline. Compare actual
    # native outcome with the proxy, not an unconditional 502/504 allowance.
    started=time.monotonic()
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as probe:
        probe.settimeout(ms/1000)
        try:probe.connect(endpoint(sock))
        except ConnectionRefusedError as e:
            return dict(code=502,kind='native-refused',errno=e.errno,elapsed_ms=round((time.monotonic()-started)*1000))
        except socket.timeout as e:
            elapsed=round((time.monotonic()-started)*1000)
            assert e.errno is None and elapsed>=ms*.85,(e.errno,elapsed,ms)
            return dict(code=504,kind='native-budget-timeout',errno=e.errno,elapsed_ms=elapsed)
        raise AssertionError('non-listening owned socket produced a connection')

def route_cases(exe,cases,observations):
    with peer(HOST) as direct,peer(HOST) as target,peer(HOST) as hop:
        p1,p2,ph=[endpoint(s)[1] for s in (direct,target,hop)]
        d=doc('http',[endpoint(direct),endpoint(target)]);d['routes'][key(*endpoint(target))]='hop'
        d['socks5Upstreams']=[{'name':'hop','ip':HOST,'port':ph}]
        left=b'upstream request\0\xff';right=b'upstream response\xff\0'
        def real_hop():
            s,_=hop.accept()
            with s:
                s.settimeout(TIMEOUT);assert exact(s,3)==b'\5\1\0';s.sendall(b'\5\0')
                raw=numeric(HOST,p2);assert exact(s,len(raw))==raw
                with client(endpoint(target)) as out:
                    s.sendall(numeric(*out.getsockname()[:2],cmd=0))
                    got=exact(s,len(left));assert got==left;out.sendall(got)
                    back=exact(out,len(right));assert back==right;s.sendall(back)
                    assert eof(s)==b'';out.shutdown(socket.SHUT_WR);assert eof(out)==b''
                    s.shutdown(socket.SHUT_WR)
        with running(exe,d) as (front,p),concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            task=pool.submit(real_hop)
            with client(front) as c:
                start(c,'http',endpoint(target));s,_=target.accept()
                with s:
                    s.settimeout(TIMEOUT);c.sendall(left);assert exact(s,len(left))==left
                    s.sendall(right);assert exact(c,len(right))==right;c.shutdown(socket.SHUT_WR)
                    assert eof(s)==b'';s.shutdown(socket.SHUT_WR);assert eof(c)==b''
            task.result(timeout=TIMEOUT)
        record(cases,9)
        # An owned bound but non-listening socket is a failed dial, but the
        # native platform can return immediate refusal or consume the deadline.
        # Independently measure both sides of the actual proxy request at the
        # same configured budget. A mismatch is a real networking defect.
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as unavailable:
            unavailable.bind((HOST,0));d['socks5Upstreams'][0]['port']=endpoint(unavailable)[1]
            before=unavailable_os_truth(unavailable,d['timeoutMs'])
            elapsed=None
            try:
                with running(exe,d) as (front,p):
                    started=time.monotonic()
                    try:http_error(front,request(key(*endpoint(target))),before['code'])
                    finally:elapsed=round((time.monotonic()-started)*1000)
                    no_dial(target);exact_stream(front,'http',direct)
            finally:
                after=unavailable_os_truth(unavailable,d['timeoutMs'])
                parity={'before':before,'after':after,'required_http_status':before['code'],'proxy_elapsed_ms':elapsed}
                if sys.exc_info()[0] is not None:print(json.dumps(parity,sort_keys=True),file=sys.stderr)
            assert before['code']==after['code'] and before['kind']==after['kind'],(before,after)
            observations['unavailable_native_parity']={**parity,'actual_http_status':before['code']}
        # Distinct deterministic protocol outcomes in every platform: a real
        # upstream rejects our greeting (502), or accepts but never responds
        # until the original bounded timeout (504). No direct fallback in either.
        for timeout_mode in (False,True):
            with peer(HOST) as bad_hop:
                d['socks5Upstreams'][0]['port']=endpoint(bad_hop)[1]
                d['timeoutMs']=6000
                def unwilling():
                    h,_=bad_hop.accept()
                    with h:
                        h.settimeout(TIMEOUT);assert exact(h,3)==b'\5\1\0'
                        if not timeout_mode:h.sendall(b'\5\xff')
                        assert eof(h)==b''
                with running(exe,d) as (front,p),concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    task=pool.submit(unwilling);started=time.monotonic();expected=504 if timeout_mode else 502
                    http_error(front,request(key(*endpoint(target))),expected);elapsed=round((time.monotonic()-started)*1000)
                    if timeout_mode:assert elapsed>=d['timeoutMs']*.85,(elapsed,d['timeoutMs'])
                    no_dial(target);task.result(timeout=TIMEOUT);exact_stream(front,'http',direct)
                observations['intentional_upstream_timeout' if timeout_mode else 'intentional_upstream_refusal']={'actual_http_status':expected,'elapsed_ms':elapsed,'target_no_dial':True}
        record(cases,10)
        d=doc('http',[endpoint(direct),endpoint(target)]);d.pop('protocol');d.pop('listenPort');d['inbounds']=[
            dict(name='web',protocol='http',listenPort=0,workers=1,waiting=1),
            dict(name='socks',protocol='socks5',listenIp=V6,listenPort=0,workers=1,waiting=1)]
        with running(exe,d,names=['web','socks']) as (fronts,p):
            assert fronts['web'][0]==HOST and fronts['socks'][0]==V6
            exact_stream(fronts['web'],'http',direct);exact_stream(fronts['socks'],'socks5',target)
        record(cases,11)

def wire(target,payload=b'',frag=0): return b'\0\0'+bytes([frag])+numeric(*target,cmd=3)[3:]+payload

def udp_silent(s, delay=.18):
    old=s.gettimeout();s.settimeout(delay)
    try:
        try:raise AssertionError(('unwanted UDP',s.recvfrom(9000)))
        except socket.timeout:pass
    finally:s.settimeout(old)

def assoc(front,source):
    c=client(front)
    try:
        greet(c);c.sendall(numeric(*endpoint(source),cmd=3));relay=bound(c)
        assert relay[0]==front[0] and relay!=endpoint(source);return c,relay
    except BaseException:c.close();raise

def udp_exchange(source,relay,target,data,back):
    source.sendto(wire(endpoint(target),data),relay);got,actual=target.recvfrom(9000)
    assert got==data and actual[:2]!=relay and actual[:2]!=endpoint(source) and actual[:2]!=endpoint(target),actual
    target.sendto(back,actual);got,where=source.recvfrom(9000)
    assert got==wire(endpoint(target),back) and where[:2]==relay,(got,where)
    return actual[:2]

def udp_cases(exe,cases):
    for ip in (HOST,V6):
        with peer(ip,True) as target,peer(ip,True) as denied,peer(ip,True) as source,peer(ip,True) as wrong:
            d=doc('socks5',[endpoint(target)],ip);d.update(udpAssociate=True,udpTargets=[key(*endpoint(target))])
            with running(exe,d) as (front,p):
                c,relay=assoc(front,source)
                with c:
                    actual=udp_exchange(source,relay,target,b'\0\xffudp',b'\xff\0answer')
                    assert udp_exchange(source,relay,target,b'',b'')==actual
                    record(cases,len(cases))
                    wrong.sendto(wire(endpoint(target),b'forged'),relay);udp_silent(target)
                    source.sendto(wire(endpoint(target),b'fragment',frag=1),relay);udp_silent(target)
                    source.sendto(wire(endpoint(denied),b'denied'),relay);udp_silent(denied)
                    wrong.sendto(b'forged response',actual);udp_silent(source)
                    record(cases,len(cases))
                    c.shutdown(socket.SHUT_WR);closed(c)
                # After control EOF the old relay cannot forward any more.
                source.sendto(wire(endpoint(target),b'after control close'),relay);udp_silent(target)
                # Fresh association demonstrates recovery without a FD-count claim.
                with peer(ip,True) as source2:
                    c2,relay2=assoc(front,source2)
                    with c2:
                        # Old source never becomes authorized to an active new association.
                        source.sendto(wire(endpoint(target),b'stale source'),relay2);udp_silent(target)
                        udp_exchange(source2,relay2,target,b'recovery',b'ok');c2.shutdown(socket.SHUT_WR);closed(c2)
                record(cases,len(cases))

def invalid_and_timeout(exe,cases):
    with peer(HOST) as target, peer(HOST) as denied:
        base=doc('http',[endpoint(target)])
        with tempfile.TemporaryDirectory(prefix='native-invalid-') as tmp:
            path=Path(tmp)/'policy.json'
            vectors=[({**base,'unknown':1},b'unknown-key'),({**base,'routes':{key(*endpoint(denied)):'direct'}},None),
                ({**base,'targets':['0.0.0.0:9']},None),({**base,'listenIp':'0.0.0.0'},None)]
            for value,cause in vectors:
                write_policy(path,value);q=subprocess.run([exe,'--config',str(path)],capture_output=True,timeout=TIMEOUT)
                assert q.returncode==2 and not q.stdout and q.stderr.startswith(b'config:'),(value,q)
                if cause: assert cause in q.stderr,q.stderr
            raw=json.dumps(base,separators=(',', ':')).encode();path.write_bytes(raw[:-1]+b',"version":2}')
            q=subprocess.run([exe,'--config',str(path)],capture_output=True,timeout=TIMEOUT)
            assert q.returncode==2 and not q.stdout and b'duplicate-key' in q.stderr,q
        no_dial(target);no_dial(denied);record(cases,18)
        with running(exe,doc('http',[endpoint(target)],ms=600)) as (front,p):
            with client(front) as c:
                c.sendall(b'CONNECT ');assert status(c)==408;closed(c)
            for _ in range(24):http_error(front,request(key(*endpoint(denied))),403)
            no_dial(denied);exact_stream(front,'http',target)
        record(cases,19)

def main(exe):
    cases=[];observations={};q=subprocess.run([exe,'--help'],capture_output=True,timeout=TIMEOUT)
    assert q.returncode==0 and b'--upstream-port' in q.stdout and not q.stderr
    for argv in ([],['--upstream-port','0'],['--upstream-port','65536'],['--upstream-port','9','--upstream-port','9'],['--listen-host','0.0.0.0']):
        q=subprocess.run([exe,*argv],capture_output=True,timeout=TIMEOUT)
        assert q.returncode==2 and b'usage:' in q.stderr and not q.stdout,(argv,q)
    record(cases,0);direct_cases(exe,cases);auth_cases(exe,cases);route_cases(exe,cases,observations);udp_cases(exe,cases);invalid_and_timeout(exe,cases)
    assert cases==CASES
    print(json.dumps(dict(status='passed',checks=len(cases),cases=cases,binary_sha256=hashlib.sha256(Path(exe).read_bytes()).hexdigest(),
        platform=platform.system(),machine=platform.machine(),observations=observations,scope='real independently owned local IPv4/IPv6 sockets, protocol/authorization/finite process cleanup; no Linux-only FD/RSS/signal/TUN/TLS-termination claims'),sort_keys=True))
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('exe',type=Path);main(str(p.parse_args().exe.resolve()))
