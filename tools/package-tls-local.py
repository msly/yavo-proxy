#!/usr/bin/env python3
"""Package the exact tested local TLS binary; no build, download, or release."""
import argparse
import gzip
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile
from importlib import import_module

builder = import_module("build-tls")
tls_gate = import_module("verify-tls-receipts")
ROOT = builder.ROOT
require, sha, git = builder.require, builder.sha, builder.git


def dump(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def main(a):
    build = json.loads((a.build/"build-receipt.json").read_text())
    LOCK = builder.load_build_dependencies(a.build,build)
    receipt = json.loads(a.receipt.read_text())
    binpath = a.build/"yavo-proxy-tls"
    identity = sha(binpath)
    require(build["status"]=="built" and build["binary_sha256"]==identity and
            build["binary_bytes"]==binpath.stat().st_size and
            receipt["build_receipt_sha256"]==sha(a.build/"build-receipt.json"),
            "tested binary identity or build receipt mismatch")
    tls_gate.validate_gate(receipt, build)
    require(build["application_commit"]==git(ROOT,"rev-parse","HEAD") and
            not build["application_tracked_dirty"] and not git(ROOT,"status","--porcelain") and
            build["dependency_lock"]==LOCK, "source or lock drift")
    require(all(sha(ROOT/k)==v for k,v in build["application_inputs"].items()),
            "application input drift")
    require(git(a.compiler_source,"rev-parse","HEAD")==LOCK["yavo_commit"] and
            git(a.compiler_source,"rev-parse","HEAD^{tree}")==LOCK["yavo_tree"] and
            not git(a.compiler_source,"status","--porcelain","--untracked-files=no"),
            "wrong Yavo source")
    elf=subprocess.check_output(["readelf","-l","-d","--version-info",str(binpath)],text=True)
    libs=sorted(set(re.findall(r"Shared library: \[([^\]]+)\]",elf)))
    interpreter=re.findall(r"Requesting program interpreter: ([^\]]+)\]",elf)
    versions=sorted(set(re.findall(r"GLIBC_[0-9]+(?:\.[0-9]+)+",elf)),
                    key=lambda v:tuple(map(int,v[6:].split("."))))
    data=binpath.read_bytes()
    require(data[:6]==b"\x7fELF\x02\x01" and int.from_bytes(data[18:20],"little")==62 and
            libs and set(libs)<={"libc.so.6","ld-linux-x86-64.so.2"} and
            interpreter==["/lib64/ld-linux-x86-64.so.2"] and versions, "unexpected ELF dependency or architecture")
    components=[]
    for name,v in LOCK["dependency_metadata"].items():
        components.append({"name":name,"version":v["version"],"source":v["source"],
                           "license_summary":v["license_summary"],
                           "notice":v["notice"],
                           "input_archives_sha256":{k:LOCK["archives"][k] for k in v["archives"]},
                           "scope":"static link input; not per-member composition proof"})
    components.append({"name":"trusted local Linux signalfd controller",
                       "source_sha256":build["application_inputs"]["native/shutdown.c"],
                       "object_sha256":build["shutdown_shim_sha256"],
                       "scope":"project-owned shim; not a public FFI or system signal handler"})
    components.append({"name":"Yavo generated runtime and standard library",
                       "source_commit":LOCK["yavo_commit"],"license_summary":"Apache-2.0"})
    components.append({"name":"Zig","version":LOCK["zig_version"],"scope":"build tool, not included",
                       "binary_sha256":LOCK["zig_sha256"]})
    components.append({"name":"system dynamic loader and dependencies","scope":"not bundled",
                       "interpreter":interpreter[0],"needed":libs,"observed_glibc_versions":versions,
                       "highest_observed_glibc":versions[-1],
                       "test_host_glibc":subprocess.check_output(["getconf","GNU_LIBC_VERSION"],text=True).strip()})
    sbom={"schema":"yavo-proxy-local-component-inventory/1","binary_sha256":identity,
          "scope":"direct input/component inventory, not exhaustive transitive/per-file license SBOM",
          "application_commit":build["application_commit"],"components":components,
          "proxy_license":"not specified; owner-use candidate only"}
    files={
      "yavo-proxy-tls":binpath.read_bytes(),
      "README.md":(ROOT/"native/README.md").read_bytes(),
      "tls-upstream.json":(ROOT/"configs/tls-upstream.json").read_bytes(),
      "tls-mixed.json":(ROOT/"configs/tls-mixed.json").read_bytes(),
      "LICENSE-NOTICE.txt":(ROOT/"LICENSE-NOTICE.txt").read_bytes()+b"\nTLS candidate: statically linked OpenSSL/zlib/zstd; local copyright records and referenced common license texts are in licenses/. The original ordinary-package dependency statement does not describe this separate TLS profile.\n",
      "LICENSE-YAVO.txt":(a.compiler_source/"LICENSE").read_bytes(),
      "TLS-LOCK.json":(a.build/"dependency-lock.json").read_bytes(),
      "BUILD-INFO.json":dump(build),"TEST-RECEIPT.json":dump(receipt),
      "SBOM.json":dump(sbom),"ELF-DEPENDENCIES.txt":elf.encode(),
    }
    for notice,expected in LOCK["package_notices_sha256"].items():
        p=a.doc_dir/notice
        require(sha(p)==expected,"package copyright differs: "+notice)
        files["licenses/"+notice]=p.read_bytes()
    for name,expected in LOCK["common_licenses_sha256"].items():
        p=a.common_licenses/name
        require(sha(p)==expected,"common license differs: "+name)
        files["licenses/common/"+name]=p.read_bytes()
    if (a.compiler_source/"NOTICE").is_file():
        files["NOTICE-YAVO.txt"]=(a.compiler_source/"NOTICE").read_bytes()
    import hashlib
    files["SHA256SUMS"]="".join(f"{hashlib.sha256(v).hexdigest()}  {k}\n" for k,v in sorted(files.items())).encode()
    a.output.mkdir(mode=0o700,parents=False,exist_ok=False)
    archive=a.output/("yavo-proxy-tls-linux-x86_64-"+build["application_commit"][:12]+".tar.gz")
    with archive.open("xb") as raw, gzip.GzipFile(filename="",fileobj=raw,mode="wb",mtime=0) as gz, tarfile.open(fileobj=gz,mode="w") as tar:
        for name,data in sorted(files.items()):
            member=tarfile.TarInfo("yavo-proxy-tls/"+name)
            member.mode=0o700 if name=="yavo-proxy-tls" else 0o644
            member.size=len(data);tar.addfile(member,io.BytesIO(data))
    (a.output/"SHA256SUMS").write_text(sha(archive)+"  "+archive.name+"\n")
    out={"status":"packaged","archive":archive.name,"archive_sha256":sha(archive),
         "archive_bytes":archive.stat().st_size,"binary_sha256":identity,
         "binary_bytes":binpath.stat().st_size,"elf":components[-1],
         "tested_profiles":receipt["profiles"],"case_inventory_sha256":receipt["case_inventory_sha256"],
         "scope":"same tested binary; independent extraction test still required"}
    (a.output/"package-receipt.json").write_bytes(dump(out))
    print(json.dumps(out,sort_keys=True))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("build","receipt","compiler-source","doc-dir","common-licenses","output"):
        p.add_argument("--"+name,type=Path,required=True)
    main(p.parse_args())
