#!/usr/bin/env python3
"""Future actual target-run diagnostic using the same synthetic CA fixture.
No network or product policy change; both probes receive identical bytes."""
import argparse,hashlib,json,subprocess,sys,tempfile
from pathlib import Path

def main(a):
    sys.path.insert(0,str(a.app/"tests"))
    from native_tls_loopback import certificates
    results={}
    with tempfile.TemporaryDirectory(prefix="p33-open-probe-") as td:
        root=Path(td);results["certificates"]=certificates(root,a.openssl)
        good=(root/"good.pem").read_bytes()
        # Keep exactly the normalized Python read_text source used in
        # the failed product fixture, without exposing actual PEM.
        good=good.decode("ascii").replace("\r\n","\n").encode("ascii")
        leaf=(root/"server.pem").read_bytes().decode("ascii").replace("\r\n","\n").encode("ascii")
        for label,pem in (("valid-synthetic-ca",good),("synthetic-non-ca",leaf),("malformed",b"not a certificate\n")):
            rows=[]
            for program,args in ((a.c,["direct"]),(a.yavo,[]),(a.c,["apis"])):
                r=subprocess.run([str(program),*args],input=pem,capture_output=True,timeout=10,cwd=root)
                rows.append({"program":program.name,"args":args,"exit":r.returncode,"stdout":r.stdout.decode(errors="replace"),"stderr":r.stderr.decode(errors="replace")})
            results[label]={"bytes":len(pem),"sha256":hashlib.sha256(pem).hexdigest(),"runs":rows}
    print(json.dumps({"status":"diagnostic-only","observations":results},indent=2,sort_keys=True))
    # Nonzero for a valid CA rejected by either exact shim path. No
    # pretending that an observed failure is a successful product.
    good_c,good_y,good_api=results["valid-synthetic-ca"]["runs"]
    leaf_c,leaf_y,leaf_api=results["synthetic-non-ca"]["runs"]
    bad_c,bad_y,bad_api=results["malformed"]["runs"]
    exact=(
        all(x["exit"]==0 for x in (good_c,good_y,good_api)) and
        "shimStatus=0 hasPartialOrCompleteState=1" in good_c["stdout"] and
        "resourceOpen=0" in good_y["stdout"] and "connectState=1" in good_api["stdout"] and
        all(x["exit"]==1 for x in (leaf_c,leaf_y,leaf_api,bad_c,bad_y,bad_api)) and
        "shimStatus=-43 hasPartialOrCompleteState=1" in leaf_c["stdout"] and
        "resourceExternal=-43" in leaf_y["stdout"] and "checkCA=0 " in leaf_api["stdout"] and
        "shimStatus=-43 hasPartialOrCompleteState=0" in bad_c["stdout"] and
        "resourceExternal=-43" in bad_y["stdout"] and "parseCertificate=0 " in bad_api["stdout"])
    return 0 if exact else 1

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("app","c","yavo","openssl"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    for n in vars(a):setattr(a,n,getattr(a,n).resolve(strict=True))
    sys.exit(main(a))
