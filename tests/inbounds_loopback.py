#!/usr/bin/env python3
"""Explicit bounded multi-inbound service, only independently owned loopback."""
import argparse
import contextlib
import errno
import json
import os
from pathlib import Path
import re
import resource
import selectors
import socket
import subprocess
import tempfile
import time

from auth_loopback import auth_socks, header, policy, socks_frame, WRONG
from config_loopback import encoded, rejected_args, setup
from http_forward_loopback import req, receive_request, response, forwarded_head
from ipv6_loopback import V6, key, plan, listener, begin, opened, client, response_bound, ipv6
from loopback import HOST, TIMEOUT, exact, status, request, no_dial
from pressure_loopback import wait_shape, halfclose
from routes_loopback import transfer
from socks5_loopback import closed, greet, ipv4, reply
from udp_v2_loopback import udp, endpoint, associate, roundtrip, wire, silent

cases, metrics = [], {}


def checked(label):
    cases.append(label)


def inlet(name, mode, *, ip=HOST, port=0, workers=1, waiting=1,
          udp_targets=None, forward=False):
    out={'name':name,'protocol':mode,'listenIp':ip,'listenPort':port,
         'workers':workers,'waiting':waiting}
    if udp_targets is not None:
        out['udpAssociate']=True
        out['udpTargets']=[key(*t) for t in udp_targets]
    if forward:out['httpForward']=True
    return out


def configured(targets, inbounds, *, ms=4000, upstream=0, chained=()):
    out=plan('socks5',targets,ms=ms,hop=upstream,chained=chained)
    del out['protocol'];del out['listenPort']
    out['inbounds']=inbounds
    return out


def start_process(exe, doc, folder, limit=24):
    path=Path(folder)/'config.json'
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as f:f.write(encoded(doc))
    def limits():
        _,hard=resource.getrlimit(resource.RLIMIT_NOFILE)
        resource.setrlimit(resource.RLIMIT_NOFILE,(min(limit,hard) if hard!=resource.RLIM_INFINITY else limit,hard))
    return subprocess.Popen([exe,'--config',str(path)],stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE,stderr=subprocess.PIPE,preexec_fn=limits)


def readiness(proc, doc):
    target=len(doc['inbounds']);buf=b'';end=time.monotonic()+TIMEOUT
    with selectors.DefaultSelector() as sel:
        sel.register(proc.stdout,selectors.EVENT_READ)
        while buf.count(b'\n')<target:
            left=end-time.monotonic()
            assert left>0 and sel.select(left),'readiness incomplete'
            data=os.read(proc.stdout.fileno(),4096)
            assert data,'process stopped before all readiness'
            buf+=data
            assert len(buf)<1024
    lines=buf.decode().splitlines()
    assert len(lines)==target
    out={}
    for entry,line in zip(doc['inbounds'],lines):
        name=entry['name']; ip=entry.get('listenIp',HOST)
        prefix=f'listen.{name}='+(f'[{ip}]:' if ip==V6 else f'{ip}:')
        assert line.startswith(prefix),line
        port=int(line[len(prefix):])
        assert 0<port<65536 and (entry['listenPort']==0 or port==entry['listenPort'])
        out[name]=(ip,port)
    assert len(set(out.values()))==target
    return out


@contextlib.contextmanager
def running(exe, doc, *, limit=24):
    with tempfile.TemporaryDirectory(prefix='proxy-inbounds-') as folder:
        with start_process(exe,doc,folder,limit) as p:
            try:
                fronts=readiness(p,doc)
                yield fronts,p
                assert p.poll() is None,p.returncode
            finally:
                if p.poll() is None:p.terminate()
                try:out,err=p.communicate(timeout=TIMEOUT)
                except subprocess.TimeoutExpired:p.kill();p.communicate();raise
                assert out==b'' and err==b'',(out,err)


def reject_config(exe):
    with listener(HOST) as backend, listener(V6) as backend6, tempfile.TemporaryDirectory(prefix='inbounds-invalid-') as tmp:
        targets=[endpoint(backend),endpoint(backend6)]
        port=targets[0][1]
        a=inlet('web','http'); b=inlet('socks','socks5',ip=V6)
        root=configured(targets,[a,b])
        path=Path(tmp)/'bad.json'
        bad=[]
        def add(doc,cause):bad.append((encoded(doc),cause))
        for field,value in (('protocol','http'),('listenPort',0),('listenIp',HOST),('httpForward',False),
                            ('udpAssociate',False),('udpTargets',[])):
            add({**root,field:value},'inbounds-exclusive')
        add({**setup('socks5',[port]),'inbounds':[a]},'inbounds-v2-only')
        add({**root,'inbounds':[]},'no-inbounds')
        add({**root,'inbounds':{}},'expected-inbounds-array')
        add({**root,'inbounds':[1]},'object')
        add({**root,'inbounds':[a,{**b,'name':'Web'}]},'duplicate-inbound-name')
        add({**root,'inbounds':[{**a,'listenPort':39072},{**b,'listenIp':HOST,'listenPort':39072}]},'duplicate-inbound-endpoint')
        add({**root,'inbounds':[inlet('a','http',workers=3),inlet('b','socks5',workers=2)]},'inbound-budget')
        add({**root,'inbounds':[inlet('a','http',waiting=5),inlet('b','socks5',waiting=4)]},'inbound-budget')
        add({**root,'inbounds':[inlet(x,'http') for x in ('a','b','c','d')]},'too-many-inbounds')
        for key_ in ('name','protocol','listenPort','workers','waiting'):
            add({**root,'inbounds':[{k:v for k,v in a.items() if k!=key_}]},'missing-inbound-key')
        add({**root,'inbounds':[{**a,'name':'bad,}"escape'}]},'inbound-name')
        add({**root,'inbounds':[{**a,'protocol':'auto'}]},'protocol')
        add({**root,'inbounds':[{**a,'listenIp':'0.0.0.0'}]},'listen-ip')
        add({**configured([targets[0]],[b]),'ipv6':False},'listen-ipv6-opt-in')
        add({**root,'inbounds':[{**a,'workers':0}]},'integer-range')
        add({**root,'inbounds':[{**a,'waiting':0}]},'integer-range')
        add({**root,'inbounds':[{**b,'httpForward':True}]},'http-forward-protocol')
        add({**root,'inbounds':[{**a,'udpAssociate':True,'udpTargets':[key(*targets[0])]}]},'udp-protocol')
        add({**root,'inbounds':[{**b,'udpAssociate':True}]},'udp-v2-unsupported')
        add({**root,'inbounds':[{**b,'udpTargets':[key(*targets[1])]}]},'udp-targets-opt-in')
        add({**root,'inbounds':[inlet('s','socks5',udp_targets=targets)]},'udp-target-family')
        add({**root,'inbounds':[inlet('s','socks5',udp_targets=[('127.0.0.2',port)])]},'udp-target-not-authorized')
        add({**root,'inbounds':[inlet('s','socks5',udp_targets=[targets[0]])],
             'tcpSession':{'idleMs':200,'maxSessionMs':4000}},'udp-tcp-session-unsupported')
        add({**root,'inbounds':[inlet('s','socks5',ip=V6,port=targets[1][1])]},'listener-target-conflict')
        add({**root,'inbounds':[{**a,'auth':{}}]},'unknown-key') # shared credentials only, no per-entry policy override
        # Root strict selection still recognizes unknown/duplicate keys
        # after the deeper array; decoded duplicates within it too.
        add({**root,'unlisted':1},'unknown-key')
        raw=encoded(root);bad.append((raw[:-1]+b',"inboun\\u0064s":[]}', 'duplicate-key'))
        raw=encoded({**root,'inbounds':[a]})
        marker=b'"name":"web"'
        assert raw.count(marker)==1
        bad.append((raw.replace(marker,marker+b',"na\\u006de":"other"'), 'duplicate-key'))
        for data,cause in bad:
            path.write_bytes(data)
            rejected_args(exe,['--config',str(path)],cause=cause)
        no_dial(backend);no_dial(backend6)
        metrics['strict_config_rejects']=len(bad)
    checked('strict named-inbound records, duplicate names/endpoints/escaped fields, explicit quotas, root exclusivity, UDP and path-policy rejections')


def free_pair():
    # Reserve/check one exact same port in each OS address family.
    with listener(HOST) as a:
        port=endpoint(a)[1]
        with listener(V6,port):
            return port


def all_or_nothing(exe):
    with listener(HOST) as backend, listener(HOST) as occupied:
        target=endpoint(backend)
        with listener(HOST) as first:
            first_port=endpoint(first)[1]
        second_port=endpoint(occupied)[1]
        doc=configured([target],[inlet('first','http',port=first_port),inlet('busy','socks5',port=second_port)])
        with tempfile.TemporaryDirectory(prefix='inbounds-bind-failed-') as tmp:
            with start_process(exe,doc,tmp) as p:
                out,err=p.communicate(timeout=TIMEOUT)
                assert p.returncode==1 and out==b'' and err==b'listen failed\n',(p.returncode,out,err)
        with listener(HOST,first_port):
            pass
        no_dial(backend)
        shared_port=free_pair()
        doc=configured([target],[inlet('four','http',port=shared_port),inlet('six','socks5',ip=V6,port=shared_port)])
        with running(exe,doc) as (fronts,p):
            shape=wait_shape(p,5,5)
            assert fronts=={'four':(HOST,shared_port),'six':(V6,shared_port)}
            for name,mode in (('four','http'),('six','socks5')):
                with contextlib.ExitStack() as stk:
                    c,peer,_=opened(stk,fronts[name],mode,backend)
                    transfer(c,peer,b'same-numeric-listen-port');halfclose(c,peer)
            wait_shape(p,5,5)
    metrics['startup']={'second_bind_exit':1,'no_partial_readiness':True,'first_rebind':True,'same_port_dual_family':True,'shape':shape}
    checked('all bindings before readiness; second busy bind leaves first reusable; equal port on distinct IPv4/IPv6 listeners works')


def denied_protocol_and_auth(fronts, backend, forbidden):
    for name in ('web','mixed'):
        with client(fronts[name]) as c:
            c.sendall(request(key(*endpoint(backend))))
            assert status(c)==407;closed(c)
        with client(fronts[name]) as c:
            c.sendall(request(key(*endpoint(forbidden)),extra_fields=header()))
            assert status(c)==403;closed(c)
    for name in ('socks','mixed'):
        with client(fronts[name]) as c:
            greet(c,b'\0',b'\5\xff');closed(c)
        with client(fronts[name]) as c:
            greet(c,b'\0\2',b'\5\2')
            c.sendall(socks_frame(password=WRONG));assert exact(c,2)==b'\1\1';closed(c)
        with client(fronts[name]) as c:
            auth_socks(c)
            c.sendall(ipv4(endpoint(forbidden)[1]));reply(c,2);closed(c)
    with client(fronts['web']) as c:
        c.sendall(b'\5\1\0');c.shutdown(socket.SHUT_WR)
        assert status(c)==400;closed(c)
    with client(fronts['socks']) as c:
        c.sendall(request(key(*endpoint(backend)),extra_fields=header()))
        closed(c)
    no_dial(backend);no_dial(forbidden)


def three_inbounds(exe):
    with listener(HOST) as backend4, listener(V6) as backend6, listener(HOST) as forbidden:
        entries=[inlet('web','http',waiting=2),inlet('socks','socks5',ip=V6,waiting=2),
                 inlet('mixed','mixed',workers=2,waiting=4,forward=True)]
        doc=policy(configured([endpoint(backend4),endpoint(backend6)],entries,ms=8000))
        with running(exe,doc) as (fronts,p):
            baseline=wait_shape(p,6,8)
            denied_protocol_and_auth(fronts,backend4,forbidden)
            no_dial(backend6)
            wait_shape(p,6,8)
            with contextlib.ExitStack() as stk:
                h,hpeer,_=opened(stk,fronts['web'],'http',backend4,auth=True)
                s,speer,_=opened(stk,fronts['socks'],'socks5',backend6,auth=True)
                # Mixed parser consumes C only once. Coalesced client bytes
                # remain opaque and exactly once forwarded after success.
                c=stk.enter_context(client(fronts['mixed']))
                head=request(key(*endpoint(backend4)),extra_fields=header())
                c.sendall(head[:1]);time.sleep(.015);c.sendall(head[1:]+b'early\0\xff')
                assert status(c)==200
                cp,_=backend4.accept();cp=stk.enter_context(cp)
                assert exact(cp,7)==b'early\0\xff'
                m=stk.enter_context(client(fronts['mixed']))
                auth_socks(m,fragmented=True)
                m.sendall(ipv6(endpoint(backend6)[1])+b'EARLY')
                bound=response_bound(m)
                mp,actual=backend6.accept();mp=stk.enter_context(mp)
                assert bound==actual[:2] and exact(mp,5)==b'EARLY'
                active=wait_shape(p,14,12)
                for c_,peer,label in ((h,hpeer,b'web'),(s,speer,b'socks'),(c,cp,b'mixed-http'),(m,mp,b'mixed-socks')):
                    transfer(c_,peer,label)
                for c_,peer in ((h,hpeer),(s,speer),(c,cp),(m,mp)):halfclose(c_,peer)
            drained=wait_shape(p,6,8)
            no_dial(forbidden)
    metrics['three_inbounds']={'baseline':baseline,'four_tunnels':active,'drained':drained,
                               'workers':4,'waiting':8,'accept_producers':3}
    checked('three actual listeners, four bounded simultaneous tunnels, mixed fragmented HTTP/SOCKS and exact coalesced bytes, global auth and permission denials')


def mixed_forward(exe):
    with listener(HOST) as backend:
        doc=policy(configured([endpoint(backend)],[inlet('web','http'),inlet('both','mixed',forward=True)]))
        target=key(*endpoint(backend))
        with running(exe,doc) as (fronts,p):
            head=req('GET','http://'+target+'/path?q=1',target,header())
            with client(fronts['web']) as c:
                c.sendall(head);assert status(c)==405;closed(c)
            no_dial(backend)
            with client(fronts['both']) as c:
                c.sendall(head[:1]);time.sleep(.012);c.sendall(head[1:])
                body=b'mixed-forward\0\xff'
                event=receive_request(backend,response(body))
                assert event['request'].startswith('GET /path?q=1 HTTP/1.1\r\n')
                assert 'Proxy-Authorization' not in event['request']
                expected=forwarded_head(body)+body
                assert exact(c,len(expected))==expected;closed(c)
            wait_shape(p,5,5)
    checked('mixed first octet preserves ordinary GET exactly and strips auth; separate CONNECT-only HTTP inlet still rejects GET')


def udp_by_inlet(exe):
    with udp() as four,udp(V6,endpoint(four)[1]) as six,udp() as client4,udp(V6) as client6:
        entries=[inlet('v6','socks5',ip=V6,udp_targets=[endpoint(six)]),
                 inlet('v4','mixed',udp_targets=[endpoint(four)])]
        doc=policy(configured([endpoint(four),endpoint(six)],entries,ms=8000))
        with running(exe,doc) as (fronts,p):
            base=wait_shape(p,5,5)
            with client(fronts['v6']) as c6,client(fronts['v4']) as c4:
                front6=associate(c6,client6,auth=True)
                front4=associate(c4,client4,auth=True)
                live=wait_shape(p,11,5)
                back6=roundtrip(client6,front6,six,b'v6\0\xff',b'answer6')
                back4=roundtrip(client4,front4,four,b'v4\0\xff',b'answer4')
                client6.sendto(wire(four,b'other-subset'),front6)
                client4.sendto(wire(six,b'other-subset'),front4)
                silent(four,six,client4,client6)
                c6.shutdown(socket.SHUT_WR);closed(c6)
                one=wait_shape(p,8,5)
                roundtrip(client4,front4,four,b'v6-closed',b'v4-live',back4)
                c4.shutdown(socket.SHUT_WR);closed(c4)
            drained=wait_shape(p,5,5)
    metrics['udp_by_inlet']={'base':base,'two':live,'one':one,'drained':drained}
    checked('two distinct per-inlet IPv4/IPv6 UDP subsets on the same destination port, mixed/auth, no cross-subset fallback, two-owner cleanup')


def pressure(exe):
    with listener(HOST) as backend:
        entries=[inlet('busy','socks5'),inlet('other','http')]
        doc=configured([endpoint(backend)],entries,ms=3500)
        doc['maxDispatchMs']=150
        with running(exe,doc) as (fronts,p):
            base=wait_shape(p,5,5)
            with client(fronts['busy']) as active:
                active.sendall(b'\5') # one worker held in handshake
                wait_shape(p,6,5)
                with client(fronts['busy']) as queued:
                    queued.sendall(b'\5\1\0')
                    full=wait_shape(p,7,5)
                    t=time.monotonic()
                    with client(fronts['busy']) as extra:
                        closed(extra)
                    refusal=(time.monotonic()-t)*1000
                    assert refusal<1500,refusal
                    wait_shape(p,7,5)
                    with contextlib.ExitStack() as stk:
                        c,peer,_=opened(stk,fronts['other'],'http',backend)
                        both=wait_shape(p,9,6)
                        transfer(c,peer,b'other-independent');halfclose(c,peer)
                    time.sleep(.19)
                    active.shutdown(socket.SHUT_WR);closed(active)
                    closed(queued) # exceeded dispatch age: not even method reply
                wait_shape(p,5,5)
            with contextlib.ExitStack() as stk:
                c,peer,_=opened(stk,fronts['busy'],'socks5',backend)
                transfer(c,peer,b'recovered');halfclose(c,peer)
            final=wait_shape(p,5,5)
    metrics['quotas']={'base':base,'busy_full':full,'other_parallel':both,'new_refusal_ms':refusal,'final':final}
    checked('explicit one-worker/one-waiting quota, immediate overflow refusal, independent second inlet, out-of-date queued stream drop and recovery')


def fatal_accept(exe):
    with listener(HOST) as backend:
        entries=[inlet('first','socks5',waiting=2),inlet('second','http')]
        doc=configured([endpoint(backend)],entries,ms=1100)
        with tempfile.TemporaryDirectory(prefix='proxy-inbounds-emfile-') as tmp:
            with start_process(exe,doc,tmp,limit=8) as p:
                try:
                    fronts=readiness(p,doc)
                    base=wait_shape(p,5,5)
                    with contextlib.ExitStack() as stk:
                        a=stk.enter_context(client(fronts['first']));a.sendall(b'\5')
                        b=stk.enter_context(client(fronts['second']));b.sendall(b'C')
                        q=stk.enter_context(client(fronts['first']));q.sendall(b'\5')
                        full=wait_shape(p,8,5)
                        start=time.monotonic()
                        extra=stk.enter_context(client(fronts['first']))
                        out,err=p.communicate(timeout=6)
                        elapsed=(time.monotonic()-start)*1000
                        assert p.returncode==1 and out==b'' and err==f'inbound first: serve failed (io {errno.EMFILE})\n'.encode(),(p.returncode,out,err)
                        assert elapsed<6000
                    for front in fronts.values():
                        with socket.socket() as s:
                            s.settimeout(.5)
                            assert s.connect_ex(front)!=0,'listener survived failed sibling'
                finally:
                    if p.poll() is None:p.kill();p.communicate()
        # The exact listeners are gone (observed connect refusal and
        # process wait). The frozen runtime deliberately does NOT set
        # SO_REUSEADDR; accepted TCP connections may still leave kernel
        # TIME_WAIT/FIN state. Observe only our exact local endpoints.
        names={"01":"ESTABLISHED","04":"FIN_WAIT1","05":"FIN_WAIT2","06":"TIME_WAIT",
               "07":"CLOSE","08":"CLOSE_WAIT","09":"LAST_ACK","0A":"LISTEN","0B":"CLOSING"}
        states={}
        rebind={}
        for name,front in fronts.items():
            local=socket.inet_aton(front[0])[::-1].hex().upper()+f":{front[1]:04X}"
            own=[row.split()[3] for row in Path('/proc/net/tcp').read_text().splitlines()[1:]
                 if len(row.split())>=4 and row.split()[1]==local]
            assert '0A' not in own, (name,own)
            states[name]=[names.get(state,state) for state in own]
            with socket.socket() as probe:
                try:probe.bind(front);rebind[name]={'bind':'available'}
                except OSError as e:
                    assert e.errno==errno.EADDRINUSE,(name,e)
                    rebind[name]={'bind':'kernel-port-still-unavailable','errno':e.errno}
        # A fresh process is usable without changing the runtime's socket
        # reuse policy. Request new ephemeral ports rather than assuming
        # instant availability of an old numeric port after active TCP.
        with running(exe,doc) as (new,p):
            for name,mode in (('first','socks5'),('second','http')):
                with contextlib.ExitStack() as stk:
                    c,peer,_=opened(stk,new[name],mode,backend)
                    transfer(c,peer,b'new-clean-process');halfclose(c,peer)
            drained=wait_shape(p,5,5)
    metrics['fatal_accept']={'fd_limit':8,'base':base,'full':full,'exit':1,'io_errno':errno.EMFILE,'elapsed_ms':elapsed,
                             'both_closed':True,'own_kernel_tcp_states':states,'old_port_bind_probe':rebind,
                             'new_process_ephemeral_ports_ok':True,'new_process_after':drained}
    checked('actual EMFILE in one accept loop causes finite drain, stops and joins siblings, no LISTEN remains; observe kernel port reuse and fresh process recovery')


def main(exe):
    reject_config(exe)
    all_or_nothing(exe)
    three_inbounds(exe)
    mixed_forward(exe)
    udp_by_inlet(exe)
    pressure(exe)
    fatal_accept(exe)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('executable')
    a=p.parse_args()
    try:main(str(Path(a.executable).resolve(strict=True)))
    except BaseException as e:
        print(json.dumps({'status':'failed','checks':len(cases),'cases':cases,'metrics':metrics,'error':repr(e)},indent=2))
        raise
    print(json.dumps({'status':'passed','checks':len(cases),'cases':cases,'metrics':metrics},indent=2))
