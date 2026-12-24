#!/usr/bin/env python3
"""Explicit v1 config + multi-target routing; all network peers self-owned loopback."""
import argparse
import concurrent.futures
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
from loopback import (HOST, TIMEOUT, accept, eof, error_request, get_fdcount,
                      listener, no_dial, proxy, request, socket_to, status, wait_fd)
from socks5_loopback import greet, ipv4, reject, reply

cases = []
metrics = {}


def checked(label):
    cases.append(label)


def setup(mode, ports, listen=0, ms=6000):
    return dict(version=1, protocol=mode, listenPort=listen, timeoutMs=ms,
                targetIp=HOST, targetPorts=ports)


def encoded(doc):
    return json.dumps(doc, separators=(',', ':')).encode('utf-8')


def rejected_args(exe, flags, *, cause=None, cwd=None):
    result = subprocess.run([exe, *flags], capture_output=True, timeout=TIMEOUT, cwd=cwd)
    assert result.returncode == 2 and result.stdout == b'', (flags, result.returncode, result.stdout, result.stderr)
    if cause is None:
        assert result.stderr.startswith(b'usage:'), result.stderr
    else:
        expected = rb'config: ' + re.escape(cause.encode()) + rb' at byte [0-9]+\n'
        assert re.fullmatch(expected, result.stderr), (cause, result.stderr)
    return result.stderr.decode().strip()


def configured_tunnel(client, mode, target):
    if mode == 'http':
        client.sendall(request(f'{HOST}:{target}'))
        assert status(client) == 200
    else:
        greet(client)
        client.sendall(ipv4(target))
        reply(client, 0)


def main(exe):
    with tempfile.TemporaryDirectory(prefix='yavo-proxy-config-') as tmp:
        root = Path(tmp)
        file = root/'routing config.json'
        with listener() as a, listener() as b, listener() as denied, socket.socket() as busy:
            pa, pb, pc = [s.getsockname()[1] for s in (a,b,denied)]
            # An invalid config's requested listen port is already occupied by
            # our own non-listening socket. Config rejection must still be
            # exit 2 with a config diagnostic, never a bind failure/banner.
            busy.bind((HOST,0))
            blocked = busy.getsockname()[1]
            doc = setup('http',[pa,pb],listen=blocked)
            raw = encoded(doc)
            invalid = []
            def wrong(label, key, value, cause):
                invalid.append((label, encoded({**doc, key:value}), cause))
            wrong('unknown root field', 'extra', 1, 'unknown-key')
            invalid.append(('duplicate key', raw[:-1]+b',"version":1}', 'duplicate-key'))
            invalid.append(('decoded duplicate key', raw[:-1]+b',"\\u0076ersion":1}', 'duplicate-key'))
            invalid.append(('missing required key', encoded({k:v for k,v in doc.items() if k!='targetIp'}), 'missing-key'))
            wrong('unknown version','version',2,'version')
            wrong('version string','version','1','version')
            wrong('version float','version',1.0,'version')
            wrong('unknown protocol','protocol','auto','protocol')
            wrong('wrong protocol type','protocol',True,'expected-string')
            wrong('not exact loopback','targetIp','127.0.0.2','target-ip')
            wrong('wildcard address','targetIp','0.0.0.0','target-ip')
            wrong('non-loopback address','targetIp','192.0.2.1','target-ip')
            wrong('domain name','targetIp','localhost','target-ip')
            wrong('IPv6 address','targetIp','::1','target-ip')
            wrong('negative listener','listenPort',-1,'integer-range')
            wrong('listener overflow','listenPort',65536,'integer-range')
            wrong('timeout below minimum','timeoutMs',49,'integer-range')
            wrong('timeout above maximum','timeoutMs',60001,'integer-range')
            wrong('duplicate target','targetPorts',[pa,pa],'duplicate-target')
            wrong('listener/target conflict','targetPorts',[pa,blocked],'listener-target-conflict')
            wrong('no targets','targetPorts',[],'no-targets')
            wrong('too many targets','targetPorts',list(range(1,18)),'too-many-targets')
            wrong('wrong target collection','targetPorts',pa,'expected-target-array')
            wrong('target port zero','targetPorts',[0],'integer-range')
            wrong('target port negative','targetPorts',[-1],'integer-range')
            wrong('target port overflow','targetPorts',[65536],'integer-range')
            wrong('huge JSON number','targetPorts',[999999999999999999999999999],'integer-range')
            wrong('target decimal','targetPorts',[1.0],'integer-range')
            wrong('target string','targetPorts',['1,2'],'integer-range')
            wrong('target object','targetPorts',[{'port':pa}],'depth')
            invalid.append(('trailing JSON', raw+b' {}','trailing'))
            invalid.append(('not an object', b'[]','object'))
            invalid.append(('oversize by one',raw+b' '*(8193-len(raw)),'config-too-large'))
            invalid.append(('invalid UTF-8',raw+b'\xff','utf8'))
            metrics['invalid_configs']={}
            for label, raw_case, cause in invalid:
                file.write_bytes(raw_case)
                diagnostic = rejected_args(exe,['--config',str(file)],cause=cause)
                metrics['invalid_configs'][label] = diagnostic
                checked('config rejected: '+label)
            file.write_bytes(raw)
            missing=root/'missing.json'
            rejected_args(exe,['--config',str(missing)],cause='config-open')
            rejected_args(exe,['--config',str(root)],cause='config-open')
            checked('missing and directory paths rejected')
            if sys.platform.startswith('linux'):
                link=root/'linked.json'
                link.symlink_to(file.name)
                rejected_args(exe,['--config',str(link)],cause='config-open')
                fifo=root/'config.fifo'
                os.mkfifo(fifo)
                rejected_args(exe,['--config',str(fifo)],cause='config-open')
                checked('final symlink and FIFO rejected without waiting')
            for flags in (['--config'], ['--config','-'], ['--config',str(missing),'--protocol','http'],
                          ['--upstream-port',str(pa),'--config',str(missing)],
                          ['--config',str(missing),'--config',str(file)]):
                rejected_args(exe,flags)
            checked('five missing/mixed/duplicate configuration invocations reject as usage before open')
            (root/'config.json').write_bytes(raw)
            rejected_args(exe,[],cwd=root)
            checked('no implicit config discovery')
            # Invalid config must not connect to any target, including one
            # that is allowed in some otherwise-invalid documents.
            for s in (a,b,denied): no_dial(s)
            busy.close()
            # Reuse exactly the guarded listen port after all rejections.
            # The valid file is exactly 8192 bytes, and its path has spaces.
            for mode in ('http','socks5'):
                listen_port=blocked
                if mode=='socks5':
                    # Do not assume a TCP listener can immediately rebind
                    # the same port after real tunnels (TIME_WAIT). Select a
                    # separate free local port for the independent mode run.
                    with socket.socket() as fresh:
                        fresh.bind((HOST,0))
                        listen_port=fresh.getsockname()[1]
                doc = setup(mode,[pa,pb],listen=listen_port)
                raw = encoded(doc)
                file.write_bytes(raw+b' '*(8192-len(raw)))
                with proxy(exe, pa,6000,flags=['--config',str(file)]) as (port,p), concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                    assert port == listen_port and port not in (pa,pb,pc)
                    base=get_fdcount(p.pid)
                    if base is not None: assert base == 4, base
                    # A complete load owns no config fd by the time it serves;
                    # file changes are not silently reloaded into authorization.
                    file.write_bytes(encoded(setup(mode,[pc],listen=listen_port)))
                    if mode == 'http':
                        error_request(port,request(f'{HOST}:{pc}'),403)
                        error_request(port,request(f'{HOST}:{pa}',f'{HOST}:{pb}'.encode()),403)
                        error_request(port,request(f'{HOST}:0{pa}'),403)
                        error_request(port,request(f'127.0.0.2:{pa}'),403)
                    else:
                        reject(port,ipv4(pc),2)
                        reject(port,ipv4(pa,'127.0.0.2'),2)
                        reject(port,ipv4(pb,'192.0.2.1'),2)
                    for s in (a,b,denied): no_dial(s)
                    checked(mode+': exact 8192-byte config accepted; denied/mismatched/changed-file policy did not dial any backend')

                    def serve_label(label):
                        def serve(s):
                            got=eof(s)
                            s.sendall(label+b':'+got)
                            s.shutdown(socket.SHUT_WR)
                            return got
                        return serve
                    # Two simultaneous routes, both FIFOs contain distinguishable
                    # marker bytes. Neither client may receive the other's result.
                    f1=pool.submit(accept,a,serve_label(b'alpha'))
                    f2=pool.submit(accept,b,serve_label(b'beta'))
                    with socket_to(port) as first, socket_to(port) as second:
                        configured_tunnel(first,mode,pa)
                        configured_tunnel(second,mode,pb)
                        first.sendall(b'first\x00\xff')
                        second.sendall(b'second\xff\x00')
                        first.shutdown(socket.SHUT_WR)
                        second.shutdown(socket.SHUT_WR)
                        assert eof(first)==b'alpha:first\x00\xff'
                        assert eof(second)==b'beta:second\xff\x00'
                    assert f1.result(timeout=TIMEOUT)==b'first\x00\xff'
                    assert f2.result(timeout=TIMEOUT)==b'second\xff\x00'
                    # Reuse the second target, then first, to guard against
                    # cached selection or accidental first-entry fallback.
                    for peer, target, label in ((b,pb,b'beta'),(a,pa,b'alpha')):
                        f=pool.submit(accept,peer,serve_label(label))
                        with socket_to(port) as c:
                            configured_tunnel(c,mode,target)
                            c.sendall(b'again')
                            c.shutdown(socket.SHUT_WR)
                            assert eof(c)==label+b':again'
                        assert f.result(timeout=TIMEOUT)==b'again'
                    assert p.poll() is None
                    after=wait_fd(p.pid,base)
                    metrics[mode]={'fd':{'baseline':base,'after':after},'routes':4,'limit_bytes':8192}
                    checked(mode+': two simultaneous and two reversed sequential routes matched exact bytes, no retained config/session FD')
                # This is a separate valid config; failed dial must not fall
                # back to the other operator-authorized target.
                with socket.socket() as unavailable:
                    unavailable.bind((HOST,0))
                    dead=unavailable.getsockname()[1]
                    file.write_bytes(encoded(setup(mode,[dead,pb])))
                    with proxy(exe,pb,6000,flags=['--config',str(file)]) as (port,p), concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                        if mode=='http': error_request(port,request(f'{HOST}:{dead}'),502)
                        else: reject(port,ipv4(dead),1)
                        no_dial(b)
                        f=pool.submit(accept,b,lambda s:s.sendall(b'correct'))
                        with socket_to(port) as c:
                            configured_tunnel(c,mode,pb)
                            c.shutdown(socket.SHUT_WR)
                            assert eof(c)==b'correct'
                        f.result(timeout=TIMEOUT)
                    checked(mode+': unavailable allowed target fails, no fallback to another target; following route works')
            no_dial(denied)

            # Accepted upper endpoint-list count without connecting to any
            # target: reserve our own additional ports, not unrelated services.
            reserved=[]
            try:
                for _ in range(14):
                    s=socket.socket()
                    reserved.append(s)
                    s.bind((HOST,0))
                ports=[pa,pb]+[s.getsockname()[1] for s in reserved]
                assert len(set(ports))==16
                file.write_bytes(encoded(setup('http',ports)))
                with proxy(exe,pa,6000,flags=['--config',str(file)]) as (port,p):
                    assert port not in ports
                    assert p.poll() is None
                checked('16 explicitly owned targets accepted at upper count limit')
            finally:
                for s in reserved: s.close()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('executable')
    args=parser.parse_args()
    try:
        main(str(Path(args.executable).resolve(strict=True)))
    except BaseException as e:
        print(json.dumps({'status':'failed','cases':cases,'error':str(e)},indent=2))
        raise
    print(json.dumps({'status':'passed','checks':len(cases),'cases':cases,**metrics},indent=2))
