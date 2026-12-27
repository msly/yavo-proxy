#!/usr/bin/env python3
"""Verify exact TLS candidate tar and run the independent TLS fixture after extraction."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
from importlib import import_module

tls_gate=import_module("verify-tls-receipts")

ROOT=Path(__file__).resolve().parents[1]
MEMBERS={"yavo-proxy-tls","README.md","tls-upstream.json","tls-mixed.json","LICENSE-NOTICE.txt","LICENSE-YAVO.txt",
         "TLS-LOCK.json","BUILD-INFO.json","TEST-RECEIPT.json","SBOM.json","ELF-DEPENDENCIES.txt","SHA256SUMS",
         "licenses/libssl-dev/copyright","licenses/zlib1g-dev/copyright","licenses/libzstd-dev/copyright",
         "licenses/common/Apache-2.0","licenses/common/Artistic","licenses/common/GPL-1","licenses/common/GPL-2"}
OPTIONAL={"NOTICE-YAVO.txt"}


def sha(b):return hashlib.sha256(b).hexdigest()


def require(ok,message):
    if not ok:raise ValueError(message)


def verified(archive,checksum):
    data=archive.read_bytes()
    require(0<len(data)<=32*1024*1024 and checksum.read_text()==sha(data)+"  "+archive.name+"\n",
            "archive identity mismatch")
    results={};size=0
    with tarfile.open(fileobj=io.BytesIO(data),mode="r:gz") as t:
        for m in t:
            require(m.isfile() and m.name.startswith("yavo-proxy-tls/"),"non-regular or out-of-root tar entry")
            name=m.name.removeprefix("yavo-proxy-tls/")
            require(name in MEMBERS|OPTIONAL and name not in results,"unexpected, duplicate or unsafe archive path")
            require(m.mode==(0o700 if name=="yavo-proxy-tls" else 0o644),"archive mode mismatch")
            size+=m.size
            require(size<=40*1024*1024,"unpacking budget exceeded")
            results[name]=t.extractfile(m).read()
    require(MEMBERS<=results.keys()<=MEMBERS|OPTIONAL,"missing member")
    manifest="".join(f"{sha(results[n])}  {n}\n" for n in sorted(results.keys()-{"SHA256SUMS"}))
    require(results["SHA256SUMS"].decode()==manifest,"member hash mismatch")
    build=json.loads(results["BUILD-INFO.json"]);test=json.loads(results["TEST-RECEIPT.json"])
    sbom=json.loads(results["SBOM.json"])
    binary=results["yavo-proxy-tls"];identity=sha(binary)
    require(build["binary_sha256"]==test["binary_sha256"]==sbom["binary_sha256"]==identity and
            build["binary_bytes"]==test["binary_bytes"]==len(binary) and
            test["build_receipt_sha256"]==sha(results["BUILD-INFO.json"]) and
            build["input_dependency_lock_sha256"]==sha(results["TLS-LOCK.json"]) and
            build["dependency_lock"]==json.loads(results["TLS-LOCK.json"]),"binary or recorded dependency drift")
    tls_gate.validate_gate(test, build)
    return results,build,test,sha(data)


def main(a):
    files,build,test,archive_hash=verified(a.archive,a.checksum)
    a.work.mkdir(mode=0o700,parents=False,exist_ok=False)
    home,tools,tmp,root=(a.work/name for name in ("home","bin","tmp","extracted"))
    for p in (home,tools,tmp,root):p.mkdir(mode=0o700)
    for name in ("curl","openssl"):
        tool=shutil.which(name);require(tool is not None,"missing test tool: "+name)
        (tools/name).symlink_to(Path(tool).resolve(strict=True))
    for name,data in files.items():
        f=root/name;f.parent.mkdir(parents=True,exist_ok=True)
        with f.open("xb") as out:out.write(data)
        f.chmod(0o700 if name=="yavo-proxy-tls" else 0o644)
    binary=root/"yavo-proxy-tls"
    env=dict(PATH=str(tools),HOME=str(home),TMPDIR=str(tmp),PYTHONDONTWRITEBYTECODE="1",LANG="C.UTF-8")
    require(all(shutil.which(name,path=env["PATH"]) is None for name in ("yavo","zig","cc","gcc")),
            "compiler found on extracted child PATH")
    actual_cases={}
    for suite, (_, _, count) in tls_gate.SPECS.items():
        name="smoke" if suite=="tls_upstream_loopback" else "smoke-"+suite
        proc=subprocess.run([sys.executable,"-B",ROOT/"tests"/f"{suite}.py",binary],
                            cwd=root,env=env,capture_output=True,timeout=180)
        (a.work/(name+".stdout")).write_bytes(proc.stdout)
        (a.work/(name+".stderr")).write_bytes(proc.stderr)
        require(proc.returncode==0,"independent extracted TLS suite failed: "+suite)
        rec=json.loads(proc.stdout)
        require(rec["status"]=="passed" and rec["checks"]==count and rec["cases"]==test["suite_cases"][suite] and
                rec["binary_sha256"]==build["binary_sha256"]==sha(binary.read_bytes()),
                "extracted TLS binary or case identity drift: "+suite)
        actual_cases[suite]=rec["cases"]
    tls_gate.validate_cases(actual_cases)
    remote_path=a.work/"upstream-remote.stdout"
    remote=subprocess.run([sys.executable,"-B",ROOT/"tests/upstream_remote_loopback.py",binary,"--tls"],
                          cwd=root,env=env,capture_output=True,timeout=180)
    remote_path.write_bytes(remote.stdout);(a.work/"upstream-remote.stderr").write_bytes(remote.stderr)
    require(remote.returncode==0,"independent extracted remote TLS suite failed")
    remote_checked=subprocess.run([sys.executable,"-B",ROOT/"tools/verify-upstream-remote.py",binary,remote_path,"--tls"],
                            env=env,capture_output=True,timeout=30)
    require(remote_checked.returncode==0,"extracted remote TLS receipt failed")
    remote_gate=json.loads(remote_checked.stdout)
    policy=subprocess.run([sys.executable,"-B",ROOT/"tests/target_policy_loopback.py",binary,"--tls"],
                          cwd=root,env=env,capture_output=True,timeout=180)
    (a.work/"target-policy.stdout").write_bytes(policy.stdout)
    (a.work/"target-policy.stderr").write_bytes(policy.stderr)
    require(policy.returncode==0,"extracted target policy TLS suite failed")
    policy_gate=import_module("verify-target-policy").verify(binary,json.loads(policy.stdout),True)
    http=subprocess.run([sys.executable,"-B",ROOT/"tests/http_outbound_loopback.py",binary,"--tls"],
                        cwd=root,env=env,capture_output=True,timeout=180)
    (a.work/"http-outbound.stdout").write_bytes(http.stdout)
    (a.work/"http-outbound.stderr").write_bytes(http.stderr)
    require(http.returncode==0,"extracted HTTP outbound TLS suite failed")
    http_gate=import_module("verify-http-outbound").verify(binary,json.loads(http.stdout),True)
    resolver=subprocess.run([sys.executable,"-B",ROOT/"tests/resolver_endpoint_loopback.py",binary,"--tls"],
                            cwd=root,env=env,capture_output=True,timeout=120)
    (a.work/"resolver-endpoint.stdout").write_bytes(resolver.stdout)
    (a.work/"resolver-endpoint.stderr").write_bytes(resolver.stderr)
    require(resolver.returncode==0,"extracted resolver endpoint TLS suite failed")
    resolver_gate=import_module("verify-resolver-endpoint").verify(binary,json.loads(resolver.stdout),True)
    boot=subprocess.run([sys.executable,"-B",ROOT/"tests/bootstrap_loopback.py",binary,"--tls"],cwd=root,env=env,capture_output=True,timeout=180)
    (a.work/"bootstrap.stdout").write_bytes(boot.stdout);(a.work/"bootstrap.stderr").write_bytes(boot.stderr)
    require(boot.returncode==0,"extracted bootstrap TLS suite failed")
    bootstrap_gate=import_module("verify-bootstrap").verify(binary,json.loads(boot.stdout),True)
    result={"status":"passed","archive_sha256":archive_hash,"binary_sha256":build["binary_sha256"],
            "checks":sum(len(v) for v in actual_cases.values()),
            "suites":{k:len(v) for k,v in actual_cases.items()},
            "case_inventory_sha256":tls_gate.case_hash(actual_cases),
            "remote_upstream_smoke":remote_gate,"target_policy_smoke":policy_gate,"http_outbound_smoke":http_gate,"resolver_endpoint_smoke":resolver_gate,"bootstrap_smoke":bootstrap_gate,
            "scope":"same Linux host, fresh extraction, empty HOME, only curl/openssl on PATH; not a container or another OS"}
    print(json.dumps(result,sort_keys=True))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive",type=Path);p.add_argument("checksum",type=Path)
    p.add_argument("--work",type=Path,required=True)
    a=p.parse_args()
    for name,v in vars(a).items():setattr(a,name,v.absolute())
    main(a)
