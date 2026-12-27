#!/usr/bin/env python3
"""Real explicitly selected local numeric DNS TCP endpoints; no external DNS."""
import argparse
import concurrent.futures
import contextlib
import errno
import copy
import hashlib
import json
from pathlib import Path
import socket
import struct
import tempfile
import time
from loopback import exact, no_dial, TIMEOUT
from native_portable_loopback import HOST, peer, endpoint, key
from target_policy_loopback import (HOSTNAME, DOMAIN, LEFT, OTHER, wire_name, rr,
    pointer, response, transfer, connect_request, unique_peer)
from upstream_remote_loopback import running, fd_count, returned, reject
from dns6_loopback import tunnel as ipv6_tunnel

STUB="127.0.0.53"
V6="::1"

def dns_answer(listener,answer_ip,mode="direct"):
    conn,_=listener.accept()
    with conn:
        conn.settimeout(TIMEOUT)
        assert conn.getsockname()[:2]==endpoint(listener)
        n=struct.unpack("!H",exact(conn,2))[0];q=exact(conn,n)
        kind=28 if ":" in answer_ip else 1
        assert struct.unpack("!6H",q[:12])==(1,0x100,1,0,0,0)
        assert q[12:]==wire_name(HOSTNAME)+struct.pack("!HH",kind,1)
        if mode=="stall":
            assert conn.recv(1)==b""
            return {"closed":True,"query_type":kind}
        if mode=="cname":
            assert kind==1 and answer_ip==LEFT
            data=response(q,"cname")
        else:
            packed=socket.inet_pton(socket.AF_INET6 if kind==28 else socket.AF_INET,answer_ip)
            data=q[:2]+struct.pack("!5H",0x8180,1,1,0,0)+q[12:]+rr(pointer(12),kind,packed)
        if mode=="truncated":data=data[:-1]
        packet=struct.pack("!H",len(data))+data
        conn.sendall(packet[:2]);conn.sendall(packet[2:])
        assert conn.recv(1)==b""
        return {"closed":True,"query_type":kind}

def config(resolver,target,mode,policy):
    r_ip,r_port=endpoint(resolver);t_ip,t_port=endpoint(target)
    d=dict(version=2,protocol=mode,listenPort=0,timeoutMs=3000,ipv6=True)
    d["dnsResolver"]=dict(ip=r_ip,port=r_port,timeoutMs=500)
    if r_ip!=HOST:d["dnsResolver"]["local"]=True
    if policy:
        d["targetPolicy"]=[dict(domainSuffix=DOMAIN,ports=[t_port],answerCidrs=[LEFT+"/32"],outbound="direct",privateAddresses=True)]
    else:
        name=key(t_ip,t_port)
        d.update(targets=[name],routes={name:"direct"})
        d["dnsHosts6" if ":" in t_ip else "dnsHosts"]={name:HOSTNAME+":"+str(t_port)}
    return d

@contextlib.contextmanager
def resolver_pair(ip,excluded):
    # Only fixture setup: observe any silent fallback on an alternative
    # address at exactly the same port.
    fallback=STUB if ip==HOST else HOST
    for attempt in range(8):
        with peer(ip) as primary, socket.socket(socket.AF_INET,socket.SOCK_STREAM) as decoy:
            port=endpoint(primary)[1]
            if port in excluded:continue
            try:decoy.bind((fallback,port))
            except OSError as e:
                if e.errno!=errno.EADDRINUSE:raise
                continue
            decoy.listen(8);decoy.settimeout(TIMEOUT)
            yield primary,decoy
            return
    raise AssertionError("same-port resolver reservation failed")

def case(exe,root,resolver_ip,mode,*,famil6=False,policy=False,action="direct"):
    origin_ip=V6 if famil6 else LEFT
    with peer(origin_ip) as origin,resolver_pair(resolver_ip,{endpoint(origin)[1]}) as (resolver,decoy):
        d=config(resolver,origin,mode,policy);port=endpoint(origin)[1]
        if action=="resolver-answer":
            assert policy and resolver_ip==STUB
            port=endpoint(resolver)[1]
            d["targetPolicy"]=[dict(domainSuffix=DOMAIN,ports=[port],answerCidrs=[STUB+"/32"],outbound="direct",privateAddresses=True),
                               dict(cidr=STUB+"/32",ports=[port],outbound="direct",privateAddresses=True)]
        with running(exe,root,d) as (front,p),concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            fd=fd_count(p);success=action in ("direct","cname")
            if action=="resolver-answer":
                connect_request(front,"http",STUB,port,False,403)
                no_dial(resolver)
            answer_ip=resolver_ip if action=="resolver-answer" else origin_ip
            worker=pool.submit(dns_answer,resolver,answer_ip,action)
            t=time.monotonic()
            actual_bound=None
            if success and famil6 and mode=="socks5":
                actual_bound=ipv6_tunnel(front,mode,origin,HOSTNAME,port,b"p37-v6-resolver-target")
                assert actual_bound[0]==V6 and actual_bound[1]>0
            elif success:transfer(front,origin,mode,HOSTNAME,port)

            else:connect_request(front,mode,HOSTNAME,port,False,504 if action=="stall" else 502)
            elapsed=time.monotonic()-t
            result=worker.result(timeout=TIMEOUT)
            assert returned(p,fd)==fd
            no_dial(resolver);no_dial(origin);no_dial(decoy)
            recovered=False
            if action=="stall":
                assert .3<=elapsed<3
                worker=pool.submit(dns_answer,resolver,origin_ip)
                transfer(front,origin,mode,HOSTNAME,port)
                assert worker.result(timeout=TIMEOUT)["closed"] and returned(p,fd)==fd
                recovered=True
            return dict(resolver_ip=resolver_ip,resolver_port=endpoint(resolver)[1],protocol=mode,
                        exact_or_policy="policy" if policy else "exact",action=action,fd_before=fd,fd_after=fd,
                        zero_unselected_dials=True,recovered=recovered,actual_bound=actual_bound,**result)

def config_rejects(exe,root):
    with peer(LEFT) as origin,unique_peer(STUB,{endpoint(origin)[1]}) as resolver:
        good=config(resolver,origin,"http",False)
        spec=good["dnsResolver"]
        rows=[]
        def add(update,marker):
            bad=copy.deepcopy(good);update(bad);rows.append((bad,marker))
        add(lambda x:x["dnsResolver"].pop("local"),"dns-ip")
        add(lambda x:x["dnsResolver"].update(remote=True),"dns-opt-in-exclusive")
        add(lambda x:x["dnsResolver"].update(local=False,remote=True),"dns-ip")
        add(lambda x:x["dnsResolver"].update(ip="192.0.2.1"),"dns-ip")
        add(lambda x:x["dnsResolver"].update(ip="resolver.example.test"),"dns-ip")
        add(lambda x:x["dnsResolver"].update(ip="0.0.0.0",local=False,remote=True),"dns-ip")
        add(lambda x:x["dnsResolver"].update(ip="127.000.0.53"),"dns-ip")
        add(lambda x:x["dnsResolver"].update(ip="224.0.0.1",local=False,remote=True),"dns-ip")
        add(lambda x:x["dnsResolver"].update(ip="169.254.0.1",local=False,remote=True),"dns-ip")
        add(lambda x:x["dnsResolver"].update(ip="::ffff:127.0.0.1"),"dns-ip")
        add(lambda x:x.update(ipv6=False,dnsResolver=dict(ip=V6,local=True,port=spec["port"],timeoutMs=500)),"dns-ip")
        add(lambda x:x["dnsResolver"].update(ip=LEFT,port=endpoint(origin)[1]),"dns-port-conflict")
        add(lambda x:x.update(listenPort=spec["port"]),"dns-port-conflict")
        for bad,marker in rows:reject(exe,root,bad,marker)
        no_dial(origin);no_dial(resolver)
        return len(rows)

def main():
    p=argparse.ArgumentParser();p.add_argument("binary",type=Path);a=p.parse_args();exe=a.binary.resolve()
    with tempfile.TemporaryDirectory(prefix="p37-resolver-") as td:
        root=Path(td);rejects=config_rejects(exe,root);rows=[]
        def add(label,*args,**kw):rows.append(dict(label=label,**case(exe,root,*args,**kw)))
        add("default-exact",HOST,"http")
        add("stub-exact-http",STUB,"http")
        add("stub-exact-socks",STUB,"socks5")
        add("local-v6-resolver-v4-target",V6,"http")
        add("stub-v4-resolver-v6-target",STUB,"socks5",famil6=True)
        add("stub-policy-cname",STUB,"http",policy=True,action="cname")
        add("v6-resolver-policy-cname",V6,"socks5",policy=True,action="cname")
        add("stub-stall-recovery",STUB,"http",policy=True,action="stall")
        add("resolver-not-application-target",STUB,"http",policy=True,action="resolver-answer")
        add("stub-truncated",STUB,"http",action="truncated")
        print(json.dumps(dict(status="passed",binary_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),checks=len(rows),config_rejects=rejects,cases=rows),sort_keys=True))
if __name__=="__main__":main()
