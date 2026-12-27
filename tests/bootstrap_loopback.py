#!/usr/bin/env python3
"""Independent startup bootstrap and application DNS, real local peers only."""
import argparse
import concurrent.futures
import contextlib
import copy
import errno
import hashlib
import json
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import tempfile
import time
from loopback import exact, eof, read_head, request, no_dial, TIMEOUT
from native_portable_loopback import HOST, peer, endpoint, key, client, named, numeric, bound, write_policy
from target_policy_loopback import rr, pointer, wire_name, unique_peer
from upstream_remote_loopback import running, fd_count, returned, hop_server, credentials, PAYLOAD, ANSWER, reject
from tls_upstream_loopback import make_certs, NAME
from http_outbound_loopback import success_peer as http_hop, raw_exchange

BOOT="upstream.p38.test"
APP="application.p38.test"
ALIAS="edge.p38.test"
HOP="127.0.0.2";TARGET="127.0.0.3";ALT="127.0.0.4";BAD="127.0.0.5";STUB="127.0.0.53"

def dns_once(listener,host,addresses,action="cname"):
    c,_=listener.accept()
    with c:
        c.settimeout(TIMEOUT);assert c.getsockname()[:2]==endpoint(listener)
        n=struct.unpack("!H",exact(c,2))[0];q=exact(c,n)
        assert struct.unpack("!6H",q[:12])==(1,0x100,1,0,0,0)
        kind=28 if ":" in addresses[0] else 1
        assert q[12:]==wire_name(host)+struct.pack("!HH",kind,1),(host,q)
        if action=="stall":
            assert c.recv(1)==b""
            return dict(query=host,closed=True)
        prefix=q[:2]+struct.pack("!5H",0x8180,1,0,0,0)+q[12:]
        first=pointer(12);rows=[]
        if action=="cycle":rows=[rr(first,5,wire_name(ALIAS)),rr(wire_name(ALIAS),5,first)]
        else:
            owner=first
            if action!="direct":
                rows.append(rr(first,5,wire_name(ALIAS)));owner=pointer(len(prefix)+12)
            if action!="missing-terminal":
                for address in addresses:
                    data=socket.inet_pton(socket.AF_INET6 if kind==28 else socket.AF_INET,address)
                    rows.append(rr(owner,kind,data))
        data=prefix[:6]+struct.pack("!H",len(rows))+prefix[8:]+b"".join(rows)
        if action=="truncated":data=data[:-1]
        c.sendall(struct.pack("!H",len(data))+data)
        assert c.recv(1)==b""
        return dict(query=host,closed=True)

@contextlib.contextmanager
def hop_pair(excluded):
    for _ in range(8):
        with peer(HOP) as hop,socket.socket(socket.AF_INET,socket.SOCK_STREAM) as other:
            port=endpoint(hop)[1]
            if port in excluded:continue
            try:other.bind((ALT,port))
            except OSError as exc:
                if exc.errno!=errno.EADDRINUSE:raise
                continue
            other.listen(8);other.settimeout(TIMEOUT)
            yield hop,other;return
    raise AssertionError("same-port alternative hop reservation failed")

def resolver(listener,ms=900):
    ip,port=endpoint(listener);d=dict(ip=ip,port=port,timeoutMs=ms)
    if ip!=HOST:d["local"]=True
    return d

def config(origin,hop,dns,mode,tls,kind="socks5",app_dns=None):
    authority=key(*endpoint(origin))
    entry=dict(name="selected",type=kind,hostname=BOOT,port=endpoint(hop)[1],remote=True,
               answerCidrs=[HOP+"/32",ALT+"/32"],privateAddresses=True,**credentials())
    if tls:entry.update(tlsName=NAME,tlsCa="good.pem")
    d=dict(version=2,protocol=mode,listenPort=0,timeoutMs=4000,ipv6=True,targets=[authority],
           routes={authority:"selected"},outbounds=[entry],bootstrapResolver=resolver(dns))
    if app_dns is not None:
        d["dnsResolver"]=resolver(app_dns)
        d["dnsHosts"]={authority:f"{APP}:{endpoint(origin)[1]}"}
    return d

def offline(exe,root,d):
    with tempfile.TemporaryDirectory(dir=root,prefix="offline-") as t:
        path=Path(t)/"policy.json";write_policy(path,d);path.chmod(0o600)
        r=subprocess.run([exe,"--check-config",path],cwd=root,capture_output=True,timeout=TIMEOUT)
        assert (r.returncode,r.stdout,r.stderr)==(0,b"config=ok\n",b""),(r.returncode,r.stdout,r.stderr)

def exchange(front,origin,mode,host):
    with client(front) as c:
        actual_bound=None;port=endpoint(origin)[1]
        if mode=="http":c.sendall(request(f"{host}:{port}"));assert read_head(c).startswith(b"HTTP/1.1 200 ")
        else:
            c.sendall(b"\x05\x01\x00");assert exact(c,2)==b"\x05\x00"
            c.sendall(numeric(host,port) if host==TARGET else named(host,port));actual_bound=bound(c)
        accepted,actual=origin.accept()
        with accepted:
            if actual_bound is not None:assert actual_bound==actual[:2],(actual_bound,actual)
            accepted.settimeout(TIMEOUT)
            c.sendall(PAYLOAD);assert exact(accepted,len(PAYLOAD))==PAYLOAD
            accepted.sendall(ANSWER);assert exact(c,len(ANSWER))==ANSWER
            c.shutdown(socket.SHUT_WR);accepted.shutdown(socket.SHUT_WR)
            assert eof(c)==eof(accepted)==b""
    return actual_bound

def success(exe,root,tls,mode,role,kind="socks5"):
    with contextlib.ExitStack() as st:
        origin=st.enter_context(peer(TARGET));hop,alt=st.enter_context(hop_pair({endpoint(origin)[1]}))
        dns=st.enter_context(unique_peer(HOST,{endpoint(origin)[1],endpoint(hop)[1]}))
        app_dns=dns if role=="same" else st.enter_context(unique_peer(STUB,{endpoint(origin)[1],endpoint(hop)[1],endpoint(dns)[1]})) if role=="separate" else None
        d=config(origin,hop,dns,mode,tls,kind,app_dns)
        offline(exe,root,d);no_dial(dns);no_dial(origin);no_dial(hop);no_dial(alt)
        if app_dns is not None:no_dial(app_dns)
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            boot=pool.submit(dns_once,dns,BOOT,[HOP,ALT])
            with running(exe,root,d) as (front,p):
                fd=fd_count(p);assert boot.result(timeout=TIMEOUT)["closed"]
                no_dial(hop);no_dial(origin);no_dial(alt)
                version=(ssl.TLSVersion.TLSv1_2 if mode=="socks5" else ssl.TLSVersion.TLSv1_3) if tls else None
                for index in range(2):
                    query=None;host=TARGET
                    if index==0 and app_dns is not None:
                        query=pool.submit(dns_once,app_dns,APP,[TARGET],"direct");host=APP
                    if kind=="http":
                        work=pool.submit(http_hop,hop,endpoint(origin),root,version,True)
                        raw_exchange(front,origin,f"{host}:{endpoint(origin)[1]}")
                        event=work.result(timeout=TIMEOUT);assert event["actual_tls"] is tls and event["close_notify"] is tls
                    else:
                        work=pool.submit(hop_server,hop,endpoint(origin),root,version,"success",True)
                        # SOCKS hostname form is used only for configured names.
                        # The default numeric target uses HTTP or an actual
                        # numeric SOCKS request via the numeric helper below.
                        result=exchange(front,origin,mode,host)
                        event=work.result(timeout=TIMEOUT);assert event["dialed"] and event["authenticated"]
                        if mode=="socks5":assert tuple(event["bound"])==result
                        if tls:assert event["sni"]==NAME and event["close_notify"]
                    if query:assert query.result(timeout=TIMEOUT)["closed"]
                    assert returned(p,fd)==fd
                    no_dial(dns);no_dial(hop);no_dial(alt);no_dial(origin)
                return dict(role=role,mode=mode,hop_kind=kind,verified_tls=tls,actual_sessions=2,
                            one_bootstrap=True,offline_zero_dns=True,chosen_numeric=HOP,
                            alternate_zero_dial=True,fd_before=fd,fd_after=fd)

def fail_start(exe,root,tls,action):
    with peer(TARGET) as origin,hop_pair({endpoint(origin)[1]}) as (hop,alt),unique_peer(HOST,{endpoint(origin)[1],endpoint(hop)[1]}) as dns:
        d=config(origin,hop,dns,"http",tls);addresses=[HOP];dns_action=action
        if action=="mixed":addresses=[HOP,BAD];dns_action="cname"
        if action=="private-denied":d["outbounds"][0]["privateAddresses"]=False;dns_action="cname"
        if action=="target-collision":
            d["targets"].append(key(*endpoint(hop)));d["routes"][key(*endpoint(hop))]="direct";dns_action="cname"
        if action=="fixed-loopback":d["outbounds"][0]["answerCidrs"]=["127.0.0.0/8"];addresses=[HOST];dns_action="cname"
        offline(exe,root,d);no_dial(dns);no_dial(hop);no_dial(origin);no_dial(alt)
        with tempfile.TemporaryDirectory(dir=root,prefix="start-fail-") as td,concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            path=Path(td)/"policy.json";write_policy(path,d)
            task=pool.submit(dns_once,dns,BOOT,addresses,dns_action);t=time.monotonic()
            r=subprocess.run([exe,"--config",path],cwd=root,capture_output=True,timeout=TIMEOUT)
            assert (r.returncode,r.stdout,r.stderr)==(1,b"",b"upstream bootstrap failed\n"),(r.returncode,r.stderr)
            assert task.result(timeout=TIMEOUT)["closed"]
            if action=="stall":assert .5<=time.monotonic()-t<4
        no_dial(hop);no_dial(alt);no_dial(origin);no_dial(dns)
        return dict(action=action,exit=1,no_listener=True,no_hop_or_target=True,offline_zero_dns=True)

def atomic_failure(exe,root,tls):
    with contextlib.ExitStack() as st:
        one=st.enter_context(peer(TARGET));two=st.enter_context(unique_peer(TARGET,{endpoint(one)[1]}))
        hop=st.enter_context(unique_peer(HOP,{endpoint(one)[1],endpoint(two)[1]}))
        other=st.enter_context(unique_peer(HOP,{endpoint(one)[1],endpoint(two)[1],endpoint(hop)[1]}))
        dns=st.enter_context(unique_peer(HOST,{endpoint(one)[1],endpoint(two)[1],endpoint(hop)[1],endpoint(other)[1]}))
        d=config(one,hop,dns,"http",tls)
        second=copy.deepcopy(d["outbounds"][0]);second.update(name="second",hostname="another.p38.test",port=endpoint(other)[1])
        authority=key(*endpoint(two));d["targets"].append(authority);d["routes"][authority]="second";d["outbounds"].append(second)
        offline(exe,root,d);no_dial(dns);no_dial(hop);no_dial(other)
        def replies():
            assert dns_once(dns,BOOT,[HOP])["closed"]
            assert dns_once(dns,"another.p38.test",[BAD])["closed"]
        with tempfile.TemporaryDirectory(dir=root,prefix="atomic-") as t,concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            path=Path(t)/"policy.json";write_policy(path,d)
            task=pool.submit(replies)
            result=subprocess.run([exe,"--config",path],cwd=root,capture_output=True,timeout=TIMEOUT)
            assert (result.returncode,result.stdout,result.stderr)==(1,b"",b"upstream bootstrap failed\n")
            task.result(timeout=TIMEOUT)
        for listener in (one,two,hop,other,dns):no_dial(listener)
        return dict(action="later-hop-fails",exit=1,no_listener=True,no_hop_or_target=True,offline_zero_dns=True,two_queries=True)

def config_rejects(exe,root,tls):
    with peer(TARGET) as origin,hop_pair({endpoint(origin)[1]}) as (hop,alt),unique_peer(HOST,{endpoint(origin)[1],endpoint(hop)[1]}) as dns:
        good=config(origin,hop,dns,"http",tls);rows=[]
        def add(change,marker):
            d=copy.deepcopy(good);change(d);rows.append((d,marker))
        add(lambda x:x.pop("bootstrapResolver"),"bootstrap-config-pair")
        add(lambda x:x["outbounds"][0].update(ip=HOP),"upstream-host-exclusive")
        add(lambda x:x["outbounds"][0].update(remote=False),"upstream-bootstrap-opt-in")
        add(lambda x:x["outbounds"][0].update(hostname="127.0.0.2"),"upstream-bootstrap-name")
        add(lambda x:x["outbounds"][0].update(hostname="upstream"),"upstream-bootstrap-name")
        add(lambda x:x["outbounds"][0].update(answerCidrs=["127.0.0.2/32","2001:db8::/32"]),"policy-answer-family")
        add(lambda x:x["outbounds"][0].update(answerCidrs=["127.0.0.2/24"]),"policy-answer-cidr")
        add(lambda x:x["outbounds"][0].pop("answerCidrs"),"upstream-bootstrap-fields")
        add(lambda x:x["outbounds"][0].update(bootstrapFallback="system"),"unknown-key")
        add(lambda x:x["bootstrapResolver"].update(port=endpoint(hop)[1]),"dns-port-conflict")
        add(lambda x:x["bootstrapResolver"].update(ip="resolver.domain.test"),"dns-ip")
        add(lambda x:x["outbounds"][0].pop("hostname"),"depth")
        for bad,marker in rows:reject(exe,root,bad,marker)
        no_dial(origin);no_dial(hop);no_dial(alt);no_dial(dns)
        tun=copy.deepcopy(good);tun["protocol"]="socks5"
        path=root/"tun-bootstrap.json";write_policy(path,tun)
        r=subprocess.run([exe,"--tun-ingress",path,"--tcp-only"],cwd=root,capture_output=True,timeout=TIMEOUT)
        assert r.returncode==2 and not r.stdout and b"hostname bootstrap outbounds" in r.stderr,(r.returncode,r.stderr)
        no_dial(dns);no_dial(hop)
        return len(rows)

def daily_template(exe,root,tls):
    name="daily-tls-upstream.json" if tls else "daily-direct.json"
    d=json.loads((Path(__file__).resolve().parents[1]/"configs"/name).read_text())
    # The real example names a commonly configured stub. In the fixture use
    # an owned loopback server, never consult the runner or system resolver.
    with peer(STUB) as server:
        d["dnsResolver"]=resolver(server)
        if tls:
            d["bootstrapResolver"]=resolver(server)
            d["outbounds"][0]["tlsCa"]="good.pem"
        offline(exe,root,d);no_dial(server)
    return True

def main():
    p=argparse.ArgumentParser();p.add_argument("binary",type=Path);p.add_argument("--tls",action="store_true");a=p.parse_args();exe=a.binary.resolve()
    with tempfile.TemporaryDirectory(prefix="p38-bootstrap-") as td:
        root=Path(td)
        if a.tls:make_certs(root)
        n=config_rejects(exe,root,a.tls);sample=daily_template(exe,root,a.tls);rows=[]
        for label,mode,role,kind in [("socks-fixed","socks5","none","socks5"),("same-resolver-roles","http","same","socks5"),("separate-resolver-roles","http","separate","socks5"),("http-connect-hop","http","none","http")]:
            rows.append(dict(label=label,**success(exe,root,a.tls,mode,role,kind)))
        for label in ("mixed","private-denied","target-collision","fixed-loopback","cycle","truncated","missing-terminal","stall"):
            rows.append(dict(label=label,**fail_start(exe,root,a.tls,label)))
        rows.append(dict(label="atomic-later-hop-failure",**atomic_failure(exe,root,a.tls)))
        print(json.dumps(dict(status="passed",tls=a.tls,binary_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),checks=len(rows),config_rejects=n,tun_refused=True,daily_template_offline=sample,cases=rows),sort_keys=True))
if __name__=="__main__":main()
