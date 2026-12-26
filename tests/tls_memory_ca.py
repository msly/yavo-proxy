"""Independent local P33: explicit bounded in-config PEM, old CA preserved."""
import argparse,contextlib,copy,hashlib,json,pathlib,ssl,tempfile
from tls_mixed_loopback import doc_for,trust,running,reject_config
from auth_loopback import auth_socks,header
from ipv6_loopback import V6,client,fail_http,key,listener
from loopback import HOST,no_dial,request
from routes_loopback import transfer,wait_events
from socks5_loopback import closed,reply
from udp_v2_loopback import endpoint
import tls_upstream_loopback as tls

def check(tls_exe,ordinary):
    cases=[]
    with tempfile.TemporaryDirectory(prefix="p33-pem-") as td:
        root=pathlib.Path(td)
        alpha,beta=root/"alpha",root/"beta"
        alpha.mkdir();beta.mkdir()
        trust(alpha,"alpha.p22.test");trust(beta,"beta.p22.test")
        with listener(HOST) as direct,listener(HOST) as unused,listener(HOST) as aa,listener(V6) as bb,listener(HOST) as clear, \
             tls.hop(alpha,ssl.TLSVersion.TLSv1_2,endpoint(aa),["success","deny"]) as left, \
             tls.hop(beta,ssl.TLSVersion.TLSv1_3,endpoint(bb),["success","deny"]) as right:
            targets=[endpoint(s) for s in (direct,unused,aa,bb)]
            d=doc_for(targets,[left.server_address[1],endpoint(clear)[1],right.server_address[1]])
            # alpha takes bounded PEM from explicit JSON memory, beta retains
            # original fixed cwd file read. Same maturity/authorization logic.
            a=d["socks5Upstreams"][2]
            a["tlsCaPem"]=(alpha/"good.pem").read_text()
            del a["tlsCa"]
            with running(tls_exe,root,d,limit=12) as (fronts,p):
                for mode,backend in (("http",aa),("socks5",bb)):
                    with contextlib.ExitStack() as stack:
                        c,peer,_=tls.open_pair(stack,fronts["web" if mode=="http" else "socks"],mode,backend,auth=True)
                        transfer(c,peer,b"p33 memory+file\0\xff")
                        tls.clean(c,peer)
                wait_events(left,1);wait_events(right,1)
                assert left.events[0]["tls_version"]=="TLSv1.2"
                assert right.events[0]["tls_version"]=="TLSv1.3"
                assert left.events[0]["close_notify"] and right.events[0]["close_notify"]
                no_dial(clear)
            cases.append("actual authenticated HTTP CONNECT with in-memory CA TLS1.2 and SOCKS5 old file CA TLS1.3, exact binary traffic, close_notify, low FD")
            # Wrong memory signer; beta also selects memory and wrong SAN.
            bad=copy.deepcopy(d)
            bad["socks5Upstreams"][2]["tlsCaPem"]=(beta/"good.pem").read_text()
            b=bad["socks5Upstreams"][0]
            b["tlsCaPem"]=(beta/"good.pem").read_text();del b["tlsCa"];b["tlsName"]="not-beta.test"
            with running(tls_exe,root,bad,limit=12) as (fronts,p):
                fail_http(fronts["web"],request(key(*targets[2]),extra_fields=header()),502)
                with client(fronts["socks"]) as c:
                    auth_socks(c);c.sendall(tls.destination_packet(targets[3]));reply(c,1);closed(c)
                wait_events(left,2);wait_events(right,2)
                assert not left.events[1]["attempted_target"] and not right.events[1]["attempted_target"]
                for s in direct,unused,aa,bb,clear:no_dial(s)
            cases.append("wrong explicit PEM CA/SAN actual handshakes fail without target/direct/clear fallback")
            for changes,reason in [
                ({"tlsCa":"alpha/good.pem"},"upstream-tls-ca-conflict"),
                ({"tlsName":None},"upstream-tls-pair"),
                ({"tlsCaPem":""},"upstream-tls-pem"),
                ({"tlsCaPem":"\0"},"upstream-tls-pem"),
                ({"tlsCaPem":"é"},"upstream-tls-pem"),
                ({"tlsCaPem":"/etc/ssl/certs/ca-certificates.crt"},"TLS CA or identity invalid"),
                ({"tlsCaPem":(alpha/"valid.pem").read_text()},"TLS CA or identity invalid"),
                ({"tlsCaPem":(alpha/"good.pem").read_text()+(beta/"good.pem").read_text()},"TLS CA or identity invalid"),
                ({"tlsCaPem":"x"*8192},"config-too-large"),
            ]:
                bad=copy.deepcopy(d)
                for k,v in changes.items():
                    if v is None:del bad["socks5Upstreams"][2][k]
                    else:bad["socks5Upstreams"][2][k]=v
                reject_config(tls_exe,root,bad,reason)
                cases.append(reason)
            # Plain executable may parse the new field, but it grants no
            # native binding and must not perform the configured TLS dial.
            reject_config(ordinary,root,d,"TLS outbounds require yavo-proxy-tls")
            cases.append("ordinary product rejects explicit TLS config")
            assert len(left.events)==2 and len(right.events)==2
            for s in direct,unused,aa,bb,clear:no_dial(s)
    return {"status":"passed","checks":len(cases),"cases":cases,
            "tls_binary_sha256":hashlib.sha256(pathlib.Path(tls_exe).read_bytes()).hexdigest(),
            "ordinary_binary_sha256":hashlib.sha256(pathlib.Path(ordinary).read_bytes()).hexdigest()}
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("tls",type=pathlib.Path);p.add_argument("ordinary",type=pathlib.Path)
    a=p.parse_args();print(json.dumps(check(str(a.tls.resolve(strict=True)),str(a.ordinary.resolve(strict=True))),sort_keys=True))
