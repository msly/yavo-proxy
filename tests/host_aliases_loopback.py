#!/usr/bin/env python3
"""Strict static hostname authority aliases through real local TCP/TLS/UDP."""
import argparse
import contextlib
import hashlib
import json
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import time

from config_loopback import encoded, rejected_args, setup
from https_loopback import BODY, certificates, origin
from loopback import HOST, TIMEOUT, exact, listener, no_dial, proxy, socket_to, status
from pressure_loopback import halfclose, wait_shape, exchange_once
from routes_loopback import EARLY_IN, EARLY_OUT, configured, finish, hop, transfer, wait_events
from sessions_loopback import configured_proxy
from socks5_loopback import closed, greet, ipv4, reply
from udp_loopback import associate, roundtrip, silent, udp

cases = []
metrics = {}
MAX_HOST = ".".join(["a"*63, "b"*63, "c"*63, "d"*61])
assert len(MAX_HOST) == 253


def checked(name):
    cases.append(name)


def named(doc, aliases):
    return {**doc,"hostAliases":{str(k):v for k,v in aliases.items()}}


def addr(host, port, cmd=1):
    if isinstance(host,str): host=host.encode("ascii")
    assert len(host)<=255 and 0<=port<=65535
    return bytes([5,cmd,0,3,len(host)])+host+struct.pack("!H",port)


def head(target, host=None, extra=b""):
    if isinstance(target,str): target=target.encode("ascii")
    if host is None: host=target
    if isinstance(host,str): host=host.encode("ascii")
    return b"CONNECT "+target+b" HTTP/1.1\r\nHost: "+host+b"\r\n"+extra+b"\r\n"


def begin_name(c, mode, host, port, early=b""):
    if mode=="http":
        data=head(f"{host}:{port}",f"{host.swapcase()}:{port}")
    else:
        greet(c)
        data=addr(host,port)
    # The name and port can straddle TCP reads. Early data is not a part of
    # the authority; keep it exact and never deliver it before upstream OK.
    for part in (data[:4],data[4:-2],data[-2:]+early):
        if part:
            c.sendall(part)
            time.sleep(.006)


def fail_http(port, raw, code):
    with socket_to(port) as c:
        c.sendall(raw)
        assert status(c)==code
        closed(c)


def fail_socks(port, raw, code, short=False):
    with socket_to(port) as c:
        greet(c)
        c.sendall(raw)
        if short: c.shutdown(socket.SHUT_WR)
        reply(c,code)
        closed(c)


def configuration(exe):
    with listener() as a,listener() as b,listener() as denied,socket.socket() as busy,tempfile.TemporaryDirectory(prefix="host-config-") as tmp:
        pa,pb,pd=[s.getsockname()[1] for s in (a,b,denied)]
        busy.bind((HOST,0))
        root=setup("socks5",[pa,pb],listen=busy.getsockname()[1])
        path=Path(tmp)/"policy.json"
        valid=named(root,{pa:"Docs.P9.Test:443",pb:"docs.p9.test:8443"})
        checks=[]
        def add(label,value,cause):
            checks.append((label,encoded({**root,"hostAliases":value}),cause))
        add("null",None,"object")
        add("array",[],"object")
        add("empty",{},"no-host-aliases")
        add("unknown actual numeric endpoint",{str(pd):"docs.test:443"},"unknown-key")
        add("noncanonical key",{"0"+str(pa):"docs.test:443"},"unknown-key")
        for value in (1,False,None,3.5):
            add("non-string "+repr(value),{str(pa):value},"expected-string")
        for host in ("","single","127.0.0.1","127.1","0x7f.0x0.0x0.0x1",
                     "0x7f000001","2130706433","0177.0.0.1","a.123",
                     ".docs.test","docs.test.","docs..test","-docs.test","docs-.test",
                     "docs_test.test","*.test","%64ocs.test","user@docs.test","docs/test",
                     "docs\\test","docs test","docs\x00.test","雪.test","XN--docs.test","xn--test.example",
                     "a"*64+".test",MAX_HOST+"x"):
            add("invalid host "+repr(host),{str(pa):host+":443"},"host-alias-authority")
        for authority in ("docs.test","docs.test:","docs.test:0","docs.test:0443",
                          "docs.test:+443","docs.test:-1","docs.test:65536","docs.test:443:1",
                          "docs.test:4e2","docs.test:443/path"," docs.test:443"):
            add("invalid authority "+repr(authority),{str(pa):authority},"host-alias-authority")
        # Source-order collision, including ASCII case and escapes after
        # decoding. Reverse the mapping order relative to targetPorts.
        first=f'"{pb}":"DOCS.Test:443"'.encode()
        second=f'"{pa}":"docs.\\u0074est:443"'.encode()
        dup=encoded(root)[:-1]+b',"hostAliases":{'+first+b','+second+b'}}'
        checks.append(("decoded case-folded alias duplicate",dup,"duplicate-host-alias"))
        kd=f'"{pa}"'.encode()
        escaped=('"\\u%04x%s"'%(ord(str(pa)[0]),str(pa)[1:])).encode()
        dup_key=encoded(root)[:-1]+b',"hostAliases":{'+kd+b':"docs.test:443",'+escaped+b':"other.test:443"}}'
        checks.append(("decoded numeric key duplicate",dup_key,"duplicate-key"))
        root_dup=encoded(valid)[:-1]+b',"host\\u0041liases":{}}'
        checks.append(("decoded root key duplicate",root_dup,"duplicate-key"))
        results={}
        for name,data,cause in checks:
            path.write_bytes(data)
            results[name]=rejected_args(exe,["--config",str(path)],cause=cause)
        pos=lambda name:int(re.search(r"byte (\d+)",results[name])[1])
        assert pos("decoded case-folded alias duplicate")==dup.index(b'"docs.\\u0074est:443"')
        assert pos("decoded numeric key duplicate")==dup_key.index(escaped)
        assert pos("decoded root key duplicate")==root_dup.index(b'"host\\u0041liases"')
        rejected_args(exe,["--upstream-port",str(pa),"--host-alias","docs.test:443"])
        no_dial(a);no_dial(b);no_dial(denied)
        metrics["invalid_config"]=results
    checked(f"{len(checks)} strict config denials before occupied bind, exact decoded duplicate/authority offsets, no dial")


def denials_and_routes(exe, mode):
    with listener() as a,listener() as b,listener() as denied,hop(b.getsockname()[1],["early","success"]) as upstream,tempfile.TemporaryDirectory(prefix="host-routes-") as tmp:
        pa,pb,pd=[s.getsockname()[1] for s in (a,b,denied)]
        doc=named(configured(mode,pa,pb,upstream.server_address[1],ms=8000),{pa:"DOCS.P9.TEST:443",pb:"docs.p9.test:8443"})
        path=Path(tmp)/"alias.json";path.write_bytes(encoded(doc))
        with proxy(exe,0,8000,flags=["--config",str(path)],fd_limit=8) as (port,p):
            base=wait_shape(p,4,3)
            # After startup the operator edits the file; the running process
            # retains the owned initial authority table, not a path lookup.
            path.write_bytes(encoded(named(setup(mode,[pd]),{pd:"new.p9.test:443"})))
            if mode=="http":
                bad=[(head("unknown.p9.test:443"),403),(head(f"new.p9.test:{pd}"),403),
                     (head(f"docs.p9.test:{pa}"),403),(head(f"unknown.p9.test:{pb}"),403),
                     (head("docs.p9.test:443",f"{HOST}:{pa}"),403),
                     (head("docs.p9.test:443","docs.p9.test:8443"),403),
                     (head("docs.p9.test:443","DOCS.P9.TEST:0443"),403),
                     (head("docs.p9.test:443","other.p9.test:443"),403),
                     (head("docs.p9.test:443",extra=b"Host: docs.p9.test:443\r\n"),400),
                     (head("docs.p9.test:443",extra=b"Content-Length: 0\r\n"),400),
                     (head("docs.p9.test.:443"),403),(head("docs..p9.test:443"),403),
                     (head("docs.p9.test:0443"),403),(head("docs.p9.test"),403),
                     (head("docs.p9.test:443@127.0.0.1"),403),
                     (head("docs.p9.test:443/path"),403),
                     (head(f"127.1:{pa}"),403),(head(f"0x7f000001:{pa}"),403),
                     (head(b"docs\x00.p9.test:443"),400),(head(b"docs.\xff.test:443"),400),
                     (head("xn--docs.test:443"),403),(head(MAX_HOST+"x:443"),403)]
                for raw,code in bad: fail_http(port,raw,code)
            else:
                bad=[(addr("unknown.p9.test",443),2),(addr("new.p9.test",443),2),
                     (addr("docs.p9.test",pa),2),(addr("unknown.p9.test",pb),2),
                     (addr("docs.p9.test",0),2),(addr("docs.p9.test.",443),8),
                     (addr("docs..p9.test",443),8),(addr("127.0.0.1",pa),8),
                     (addr("127.1",pa),8),(addr("0x7f000001",pa),8),
                     (addr("docs/p9.test",443),8),(addr("docs_p9.test",443),8),
                     (addr(b"docs\x00.p9.test",443),8),(addr(b"docs.\xff.test",443),8),
                     (addr("xn--docs.test",443),8),(addr(MAX_HOST+"x",443),8),
                     (addr("a"*255,443),8),(addr("",443),1),
                     (addr("docs.p9.test",443,cmd=2),7),(addr("docs.p9.test",443,cmd=3),7),
                     (ipv4(pa,"127.0.0.2"),2)]
                for raw,code in bad: fail_socks(port,raw,code)
                fail_socks(port,addr("docs.p9.test",443)[:-1],1,short=True)
                bad.append(("truncated",1))
            assert not upstream.events
            no_dial(a);no_dial(b);no_dial(denied)
            wait_shape(p,4,3)
            checked(mode+f": {len(bad)} name/port/form/Host or protocol denials, loaded policy fixed, no numeric/route fallback")

            with contextlib.ExitStack() as stack:
                c1=stack.enter_context(socket_to(port));begin_name(c1,mode,"dOcS.P9.tEsT",443)
                bound1=finish(c1,mode)
                raw,actual1=a.accept();s1=stack.enter_context(raw)
                if mode=="socks5":assert bound1==actual1
                transfer(c1,s1,b"named-direct")
                assert not upstream.events
                c2=stack.enter_context(socket_to(port));begin_name(c2,mode,"DoCs.p9.TEST",8443,EARLY_IN)
                raw,actual2=b.accept();s2=stack.enter_context(raw);s2.sendall(EARLY_OUT)
                bound2=finish(c2,mode)
                if mode=="socks5":assert bound2==actual2
                assert exact(c2,len(EARLY_OUT))==EARLY_OUT and exact(s2,len(EARLY_IN))==EARLY_IN
                assert tuple(upstream.events[0]["actual_bound"])==actual2
                assert upstream.events[0]["request_hex"]==ipv4(pb).hex() and upstream.events[0]["no_premature_payload"]
                live=wait_shape(p,8,5)
                transfer(c2,s2,b"named-chain");transfer(c1,s1,b"direct-still-active")
                halfclose(c2,s2);halfclose(c1,s1)
            wait_events(upstream,1)
            after=wait_shape(p,4,3)
            # The original explicit numeric target remains supported even
            # when it has an alias; old routes are not silently replaced.
            exchange_once(port,a,mode,b"numeric-legacy")
            wait_shape(p,4,3)
            with socket_to(port) as c:
                begin_name(c,mode,"docs.p9.test",8443);bound=finish(c,mode)
                s,actual=b.accept()
                with s:
                    if mode=="socks5":assert bound==actual
                    transfer(c,s,b"named-retry");halfclose(c,s)
            wait_events(upstream,2);wait_shape(p,4,3)
            no_dial(a);no_dial(b);no_dial(denied)
            metrics[mode+"_routing"]={"base":base,"live":live,"after":after,"events":upstream.events,
                "direct_peer":actual1,"chained_peer":actual2,"reported_direct_bound":bound1,"reported_chain_bound":bound2}
    checked(mode+": case-insensitive full virtual ports routed to two actual ports with 8FD, fragmented/coalesced bytes, exact BND, numeric compatibility and same-process recovery")


def route_failure(exe):
    with listener() as a,listener() as b,hop(b.getsockname()[1],["refuse","success"]) as upstream:
        pa,pb=a.getsockname()[1],b.getsockname()[1]
        doc=named(configured("socks5",pa,pb,upstream.server_address[1]),{pa:"direct.p9.test:443",pb:"chain.p9.test:443"})
        with configured_proxy(exe,doc,fd_limit=8) as (port,p):
            fail_socks(port,addr("CHAIN.p9.TEST",443),1)
            wait_events(upstream,1)
            assert upstream.events[0]["request_hex"]==ipv4(pb).hex()
            no_dial(a);no_dial(b);wait_shape(p,4,3)
            with socket_to(port) as c:
                begin_name(c,"socks5","chain.p9.test",443);bound=finish(c,"socks5")
                s,actual=b.accept()
                with s:
                    assert bound==actual
                    transfer(c,s,b"chain-after-error");halfclose(c,s)
            wait_events(upstream,2);wait_shape(p,4,3)
            metrics["failure_route"]=upstream.events
    checked("named upstream refusal never falls back to direct/other route, successful same-process retry")


def maximum_table(exe):
    with contextlib.ExitStack() as stack:
        backends=[stack.enter_context(listener()) for _ in range(16)]
        ports=[s.getsockname()[1] for s in backends]
        aliases={port:f"host-{i}.p9.test:443" for i,port in enumerate(ports)}
        aliases[ports[-1]]=MAX_HOST+":65535"
        for mode in ("http","socks5"):
            doc=named(setup(mode,ports),aliases)
            with configured_proxy(exe,doc) as (port,p):
                for i,name,virtual in ((0,"HOST-0.P9.TEST",443),(15,MAX_HOST.upper(),65535)):
                    with socket_to(port) as c:
                        begin_name(c,mode,name,virtual);bound=finish(c,mode)
                        s,actual=backends[i].accept()
                        with s:
                            if mode=="socks5": assert bound==actual
                            transfer(c,s,b"boundary");halfclose(c,s)
                    wait_shape(p,4,3)
                for s in backends:no_dial(s)
    checked("both protocols: 16 distinct explicitly owned targets, first/last selection, 253-byte hostname and 65535 requested port")


def udp_is_numeric(exe):
    with udp() as backend,udp() as client:
        actual=backend.getsockname()[1]
        doc=named({**setup("socks5",[actual]),"udpAssociate":True},{actual:"udp.p9.test:443"})
        with configured_proxy(exe,doc,fd_limit=8) as (port,p):
            fail_socks(port,addr("udp.p9.test",443,cmd=3),8)
            silent(backend,client)
            with socket_to(port) as control:
                front=associate(control,client)
                # A correctly formed domain datagram addressed to the explicit
                # TCP alias still drops. The same numeric UDP endpoint works.
                packet=b"\0\0\0\3"+addr("udp.p9.test",443)[4:]+b"denied"
                client.sendto(packet,front)
                silent(backend,client,delay=.25)
                roundtrip(client,front,backend,b"\0",b"\xff\0")
                control.shutdown(socket.SHUT_WR)
                closed(control)
            wait_shape(p,4,3)
    checked("TCP host alias does not authorize UDP domain control or datagrams; IPv4 UDP and cleanup unchanged")


def dns_certificates(root):
    # Reuse the existing exact CA fixture and origin key/CSR, but sign a
    # separate DNS-only SAN leaf. All ephemeral test keys stay in this folder.
    fingerprints=certificates(root)
    openssl=shutil.which("openssl")
    ext=root/"dns-extensions"
    ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:direct.p9.test,DNS:chain.p9.test\n")
    run=subprocess.run([openssl,"x509","-req","-in","origin.csr","-CA","good.pem","-CAkey","good.key",
                        "-CAcreateserial","-days","1","-sha256","-extfile",str(ext),"-out","dns-origin.pem"],
                       cwd=root,capture_output=True,timeout=TIMEOUT)
    assert run.returncode==0,run.stderr
    leaf=root/"dns-origin.pem"
    san=subprocess.check_output([openssl,"x509","-in",str(leaf),"-noout","-ext","subjectAltName"])
    assert b"DNS:direct.p9.test" in san and b"DNS:chain.p9.test" in san and b"IP Address" not in san
    leaf.replace(root/"origin.pem")
    fingerprints["origin.pem"]=hashlib.sha256((root/"origin.pem").read_bytes()).hexdigest()
    return {"fingerprints":fingerprints,"san":san.decode().strip()}


def curl_name(root, mode, port, name, path, ca, expected):
    curl=shutil.which("curl")
    assert curl,"curl required"
    link=f"http://{HOST}:{port}" if mode=="http" else f"socks5h://{HOST}:{port}"
    flags=["--proxytunnel"] if mode=="http" else []
    dest=root/("body-"+path.replace("/","_")+"-"+ca)
    cmd=[curl,"-qfsS","--noproxy","","--proto","=https","--http1.1","--max-time","8",
         "--connect-timeout","4","--proxy",link,*flags,"--cacert",str(root/ca),"--output",str(dest),
         "--write-out","%{remote_ip}:%{remote_port} %{http_code} %{ssl_verify_result}",f"https://{name}:443{path}"]
    t0=time.monotonic()
    r=subprocess.run(cmd,capture_output=True,timeout=TIMEOUT+2)
    body=dest.read_bytes() if dest.exists() else b""
    if expected==0:
        assert r.returncode==0 and r.stderr==b"" and body==BODY,(cmd,r.returncode,r.stderr,r.stdout,body)
        assert r.stdout==f"{HOST}:{port} 200 0".encode(),r.stdout
    elif expected==60:
        assert r.returncode==60 and not body and b"certificate" in r.stderr.lower(),(r.returncode,r.stderr,r.stdout,body)
    else:
        # Curl's HTTP CONNECT and SOCKS errors differ; assert the actual
        # denied protocol, not merely any nonzero status or failed TLS.
        # --fail reports HTTP 403 as 22 on recent curl, while a CONNECT
        # transport rejection can be 56 on other curl versions. Require the
        # exact 403 below in either case; never accept a generic failure.
        assert not body and r.returncode in ((22,56) if mode=="http" else (97,)),(cmd,r.returncode,r.stderr,r.stdout)
        if mode=="http": assert b"403" in r.stderr
        else: assert b"2)" in r.stderr or b"0x02" in r.stderr or b"connection not allowed" in r.stderr.lower(),r.stderr
    return {"command":cmd,"exit":r.returncode,"metadata":r.stdout.decode(),"stderr":r.stderr.decode(errors="replace"),
            "body_bytes":len(body),"sha256":hashlib.sha256(body).hexdigest(),"elapsed_ms":(time.monotonic()-t0)*1000}


def tls_names(exe):
    with tempfile.TemporaryDirectory(prefix="p9-dns-san-") as tmp:
        root=Path(tmp)
        metrics["certificate"]=dns_certificates(root)
        with origin(root) as a,origin(root) as b:
            pa,pb=a.server_port,b.server_port
            for mode in ("http","socks5"):
                with hop(pb,["success","success"]) as upstream:
                    doc=named(configured(mode,pa,pb,upstream.server_address[1]),
                              {pa:"DIRECT.P9.TEST:443",pb:"chain.p9.test:443"})
                    with configured_proxy(exe,doc,fd_limit=8) as (port,p):
                        before=(len(a.requests),len(b.requests))
                        results={}
                        for server,name,label in ((a,"direct.p9.test","direct"),(b,"CHAIN.P9.TEST","chained")):
                            path=f"/probe/{mode}-{label}-good"
                            results[label+"_good"]=curl_name(root,mode,port,name,path,"good.pem",0)
                            assert server.requests[-1]["path"]==path
                            if label=="chained":
                                wait_events(upstream,1)
                                event=upstream.events[0]
                                assert event["request_hex"]==ipv4(pb).hex()
                                assert tuple(event["actual_bound"])==server.requests[-1]["peer"]
                            else: assert not upstream.events
                            req=len(server.requests); conn=len(server.connections)
                            results[label+"_bad_ca"]=curl_name(root,mode,port,name,f"/probe/{mode}-{label}-wrong","wrong.pem",60)
                            assert len(server.requests)==req and len(server.connections)==conn+1
                            if label=="chained":wait_events(upstream,2)
                            else: assert not upstream.events
                            wait_shape(p,4,3)
                        conns=(len(a.connections),len(b.connections))
                        results["unknown"]=curl_name(root,mode,port,"unknown.p9.invalid",f"/probe/{mode}-unknown","good.pem",-1)
                        assert len(upstream.events)==2 and conns==(len(a.connections),len(b.connections))
                        assert (len(a.requests),len(b.requests))==(before[0]+1,before[1]+1)
                        wait_shape(p,4,3)
                        metrics[mode+"_tls"]={"results":results,"upstream":upstream.events}
                # An authorized alias may intentionally differ from the TLS
                # certificate identity. The proxy never changes SNI or makes
                # a wrong DNS SAN pass merely because the numeric target fits.
                doc=named(setup(mode,[pa]),{pa:"not-in-san.p9.test:443"})
                with configured_proxy(exe,doc) as (port,p):
                    req=len(a.requests);conn=len(a.connections)
                    metrics[mode+"_wrong_san"]=curl_name(root,mode,port,"not-in-san.p9.test",f"/probe/{mode}-wrong-san","good.pem",60)
                    assert len(a.requests)==req and len(a.connections)==conn+1
                    wait_shape(p,4,3)
                checked(mode+": real curl DNS SAN verified via direct/selected numeric hop; wrong CA and wrong SAN reject; unknown hostname no connection")
            metrics["origins"]={"direct":{"requests":a.requests,"connections":a.connections,"errors":a.handshake_errors},
                                "chain":{"requests":b.requests,"connections":b.connections,"errors":b.handshake_errors}}
            assert len(a.requests)==len(b.requests)==2
            assert len(a.connections)==6 and len(b.connections)==4
            # A client may reject a mismatched DNS SAN after finishing TLS;
            # the origin then observes a successful TLS handshake but no HTTP
            # request. Wrong-CA alerts still must fail the server handshake.
            assert 2<=len(a.handshake_errors)<=4 and len(b.handshake_errors)==2,metrics["origins"]


def main(exe):
    configuration(exe)
    for mode in ("http","socks5"):denials_and_routes(exe,mode)
    route_failure(exe)
    maximum_table(exe)
    udp_is_numeric(exe)
    tls_names(exe)
    print(json.dumps({"status":"passed","checks":len(cases),"cases":cases,"metrics":metrics},sort_keys=True))


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("executable",type=Path)
    args=parser.parse_args()
    main(str(args.executable.resolve(strict=True)))
