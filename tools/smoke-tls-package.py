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

ROOT=Path(__file__).resolve().parents[1]
MEMBERS={"yavo-proxy-tls","README.md","tls-upstream.json","LICENSE-NOTICE.txt","LICENSE-YAVO.txt",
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
            build["binary_bytes"]==test["binary_bytes"]==len(binary) and test["status"]=="passed" and
            test["checks"]==len(set(test["cases"]))==17 and
            build["input_dependency_lock_sha256"]==sha(results["TLS-LOCK.json"]) and
            build["dependency_lock"]==json.loads(results["TLS-LOCK.json"]),"binary or recorded dependency drift")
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
    proc=subprocess.run([sys.executable,"-B",ROOT/"tests/tls_upstream_loopback.py",binary],
                        cwd=root,env=env,capture_output=True,timeout=180)
    (a.work/"smoke.stdout").write_bytes(proc.stdout);(a.work/"smoke.stderr").write_bytes(proc.stderr)
    require(proc.returncode==0,"independent extracted binary test failed")
    rec=json.loads(proc.stdout)
    require(rec["status"]=="passed" and rec["checks"]==17 and rec["cases"]==test["cases"] and
            rec["binary_sha256"]==build["binary_sha256"]==sha(binary.read_bytes()),"extracted binary or test identity drift")
    result={"status":"passed","archive_sha256":archive_hash,"binary_sha256":rec["binary_sha256"],
            "checks":rec["checks"],"scope":"same Linux host, fresh extraction, empty HOME, only curl/openssl on PATH; not a container or another OS"}
    print(json.dumps(result,sort_keys=True))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive",type=Path);p.add_argument("checksum",type=Path)
    p.add_argument("--work",type=Path,required=True)
    a=p.parse_args()
    for name,v in vars(a).items():setattr(a,name,v.absolute())
    main(a)
