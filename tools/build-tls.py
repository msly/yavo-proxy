#!/usr/bin/env python3
"""Offline, explicitly trusted NET11 Linux TLS candidate builder, no downloads."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import copy
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
LOCK_PATH = ROOT / "native/tls-lock.json"
LOCK = json.loads(LOCK_PATH.read_text())
# Static archive dependency order, not JSON object insertion order (GNU ld
# resolves each archive left to right, including the independent sanitizer link).
ARCHIVE_ORDER = ("libssl.a","libcrypto.a","libz.a","libzstd.a")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(path, *args):
    return subprocess.check_output(["git", "-C", str(path), *args], text=True).strip()


def header_tree_info(path):
    root = path / "openssl"
    require(root.is_dir() and not root.is_symlink(), "missing explicit openssl header directory")
    total = 0
    digest = hashlib.sha256()
    for f in sorted(root.rglob("*")):
        require(not f.is_symlink(), "linked OpenSSL header")
        if f.is_file():
            total += 1
            digest.update(f.relative_to(root).as_posix().encode() + b"\0" + bytes.fromhex(sha(f)))
    return {"files": total, "tree_sha256": digest.hexdigest()}


def header_tree(path, locked):
    require(header_tree_info(path)==locked, "OpenSSL header tree differs from selected trusted dependency")


def version_headers(include):
    def macro(path, name, quoted=False):
        source=path.read_text()
        value=r'"([^"]+)"' if quoted else r"([0-9]+)"
        found=re.findall(r"(?m)^\s*#\s*define\s+"+name+r"\s+"+value+r"\s*$",source)
        require(len(found)==1, "version macro missing or ambiguous: "+name)
        return found[0]
    ssl=include/"openssl/opensslv.h"
    versions={"openssl":".".join(macro(ssl,"OPENSSL_VERSION_"+n) for n in ("MAJOR","MINOR","PATCH")),
              "zlib":macro(include/"zlib.h","ZLIB_VERSION",True),
              "zstd":".".join(macro(include/"zstd.h","ZSTD_VERSION_"+n) for n in ("MAJOR","MINOR","RELEASE"))}
    require(versions["openssl"].split(".")[0]=="3","unsupported OpenSSL major")
    return versions,{name:sha(include/name) for name in ("zlib.h","zstd.h")}


def capture_installed(a):
    # The operator explicitly trusts these installed files, not an unreviewed
    # source-controlled lock or downloaded package. The fixed name set is not
    # under application-source control. This records actual bytes, not an
    # upstream source checksum or a claim of cross-machine reproducibility.
    lock=copy.deepcopy(LOCK)
    lock["profile"]="explicit-trusted-installed-openssl3-linux-x86_64"
    lock["headers"]={"include":header_tree_info(a.include),
                     "arch_include":header_tree_info(a.arch_include)}
    versions,lock["version_headers_sha256"]=version_headers(a.include)
    lock["openssl_version"]=versions["openssl"]
    lock["archives"]={}
    for name in LOCK["archives"]:
        f=a.archive_dir/name
        require(f.is_file() and not f.is_symlink(),"missing regular trusted archive: "+name)
        lock["archives"][name]=sha(f)
    for name,v in lock["dependency_metadata"].items():
        v["version"]=versions[name]
        # Preserve the actual installed copyright, not the earlier distribution's
        # license summary for a different package/version.
        v["license_summary"]="See this installation's exact copyright document; upstream component terms are file-specific."
    lock["package_notices_sha256"]={n:sha(a.doc_dir/n) for n in LOCK["package_notices_sha256"]}
    lock["common_licenses_sha256"]={n:sha(a.common_licenses/n) for n in LOCK["common_licenses_sha256"]}
    lock["version_evidence"]="Actual installed public header macros and explicitly trusted archive bytes; not the local exact-installation lock or upstream source hash."
    return lock


def verify_dependency_headers(a, lock):
    for field in ("include","arch_include"):
        header_tree(getattr(a,field),lock["headers"][field])
    versions,extra=version_headers(a.include)
    require(all(versions[name]==v["version"] for name,v in lock["dependency_metadata"].items()) and
            versions["openssl"]==lock["openssl_version"] and extra==lock["version_headers_sha256"],
            "header version or zlib/zstd header identity differs")


def actual_build_lock(a):
    require((a.trusted_installation and a.doc_dir is not None and a.common_licenses is not None) or
            (not a.trusted_installation and a.doc_dir is None and a.common_licenses is None),
            "trusted-installed profile needs both explicit copyright directories; default exact profile needs neither")
    lock=capture_installed(a) if a.trusted_installation else LOCK
    verify_dependency_headers(a,lock)
    return lock


def validate_recorded_lock(lock):
    require(lock["profile"] in (LOCK["profile"],"explicit-trusted-installed-openssl3-linux-x86_64"),
            "wrong dependency profile")
    require(all(lock[k]==LOCK[k] for k in ("yavo_commit","yavo_tree","zig_version","zig_sha256")),
            "recorded compiler/tool identity mismatch")
    require(set(lock["archives"])==set(ARCHIVE_ORDER)==set(LOCK["archives"]) and
            set(lock["dependency_metadata"])==set(LOCK["dependency_metadata"]) and
            set(lock["package_notices_sha256"])==set(LOCK["package_notices_sha256"]) and
            set(lock["common_licenses_sha256"])==set(LOCK["common_licenses_sha256"]),
            "recorded dependency inventory mismatch")
    for name,v in lock["dependency_metadata"].items():
        require(all(v[k]==LOCK["dependency_metadata"][name][k] for k in ("archives","source","notice")),
                "recorded component mapping changed")
    if lock["profile"]==LOCK["profile"]:
        require(lock==LOCK,"exact local lock mismatch")
    return lock


def load_build_dependencies(work, receipt):
    snapshot=work/"dependency-lock.json"
    lock=validate_recorded_lock(json.loads(snapshot.read_text()))
    require(receipt["dependency_lock"]==lock and receipt["input_dependency_lock_sha256"]==sha(snapshot) and
            receipt["lock_sha256"]==sha(LOCK_PATH), "recorded build dependency lock mismatch")
    return lock


def run(args, cwd, env, name, work):
    completed = subprocess.run([str(a) for a in args], cwd=cwd, env=env,
                               capture_output=True, timeout=180)
    (work / (name+".stdout")).write_bytes(completed.stdout)
    (work / (name+".stderr")).write_bytes(completed.stderr)
    require(completed.returncode == 0, f"{name} failed (exit {completed.returncode}); see private receipt")


def main(a):
    require(platform.system()=="Linux" and platform.machine()=="x86_64", "locked Linux x86-64 profile only")
    require(git(a.compiler_source,"rev-parse","HEAD")==LOCK["yavo_commit"] and
            git(a.compiler_source,"rev-parse","HEAD^{tree}")==LOCK["yavo_tree"] and
            not git(a.compiler_source,"status","--porcelain","--untracked-files=no"),
            "wrong or modified NET11 compiler source")
    require(sha(a.zig)==LOCK["zig_sha256"] and
            subprocess.check_output([a.zig,"version"],text=True).strip()==LOCK["zig_version"],
            "wrong pinned Zig")
    require(a.zig.name=="zig" and a.zig.parent.name=="zig-x86_64-linux-"+LOCK["zig_version"] and
            a.zig.parent.parent.name=="toolchains", "wrong Zig installation layout")
    # The caller explicitly trusts the supplied compiler and archive files;
    # the source pin and hashes are recorded, not a binary authenticity proof.
    require(a.compiler.is_file() and not a.compiler.is_symlink(),"compiler must be explicit regular file")
    lock=actual_build_lock(a)
    validate_recorded_lock(lock)
    archives={}
    for name,expected in lock["archives"].items():
        p=a.archive_dir/name
        require(p.is_file() and not p.is_symlink() and sha(p)==expected,"unpinned local archive: "+name)
        archives[name]=p
    # No downloading, invocation of caller-supplied flags/build scripts,
    # overwrite, shared caches or system toolchain installation.
    a.work.mkdir(mode=0o700,parents=False,exist_ok=False)
    for name in ("tmp","zig-local","zig-global","home"):
        (a.work/name).mkdir(mode=0o700)
    # Fixed, minimal process environment; no compiler flags, credential
    # variables, library search overrides or OpenSSL environment policy.
    env=dict(PATH="/usr/bin:/bin",HOME=str(a.work/"home"),LANG="C.UTF-8",
             YAVO_HOME=str(a.zig.parent.parent.parent),YAVO_CACHE_DIR="",
             TMPDIR=str(a.work/"tmp"),TEMP=str(a.work/"tmp"),TMP=str(a.work/"tmp"),
             ZIG_GLOBAL_CACHE_DIR=str(a.work/"zig-global"),ZIG_LOCAL_CACHE_DIR=str(a.work/"zig-local"))
    inputs={}
    for p in sorted((ROOT/"app").rglob("*.yv")):
        require(p.is_file() and not p.is_symlink(),"linked Yavo input")
        dest=a.work/p.relative_to(ROOT)
        dest.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(p,dest)
        inputs[p.relative_to(ROOT).as_posix()]=sha(dest)
    shutil.copyfile(ROOT/"native/tls_client.c",a.work/"tls_client.c")
    inputs["native/tls_client.c"]=sha(a.work/"tls_client.c")
    shutil.copyfile(ROOT/"native/shutdown.c",a.work/"shutdown.c")
    inputs["native/shutdown.c"]=sha(a.work/"shutdown.c")
    for name,p in archives.items():
        shutil.copyfile(p,a.work/name)
        require(sha(a.work/name)==lock["archives"][name],"archive changed during copy")
    run([a.zig,"cc","-std=c17","-O2","-c","tls_client.c","-o","tls.o","-isystem",a.include,
         "-isystem",a.arch_include],a.work,env,"shim",a.work)
    run([a.zig,"cc","-std=c17","-O2","-c","shutdown.c","-o","shutdown.o"],
        a.work,env,"shutdown-shim",a.work)
    args=[a.compiler,"native-build","app/main_tls.yv","-o","yavo-proxy-tls",
          "--resource","yavo_native_proxy_tls","--resource","yavo_native_proxy_shutdown",
          "--object","tls.o","--object","shutdown.o"]
    require(set(lock["archives"])==set(ARCHIVE_ORDER),"wrong archive inventory")
    for name in ARCHIVE_ORDER:
        args.extend(["--object",name])
    run(args,a.work,env,"native-build",a.work)
    out=a.work/"yavo-proxy-tls"
    verify_dependency_headers(a,lock)
    require(all(sha(a.work/name)==h for name,h in lock["archives"].items()),"copied archive drift")
    snapshot=a.work/"dependency-lock.json"
    snapshot.write_text(json.dumps(lock,sort_keys=True,indent=2)+"\n")
    result={
        "status":"built","scope":"trusted local experimental TLS binary; not a release or sandbox",
        "compiler_source":LOCK["yavo_commit"],"compiler_binary_sha256":sha(a.compiler),
        "compiler_version":subprocess.check_output([a.compiler,"--version"],text=True,env=env).strip(),
        "application_commit":git(ROOT,"rev-parse","HEAD"),
        "application_tracked_dirty":bool(git(ROOT,"status","--porcelain")),
        "application_inputs":inputs,"lock_sha256":sha(LOCK_PATH),
        "input_dependency_lock_sha256":sha(snapshot),
        "shim_sha256":sha(a.work/"tls.o"),"shutdown_shim_sha256":sha(a.work/"shutdown.o"),"binary_sha256":sha(out),
        "binary_bytes":out.stat().st_size,"binary_mode":oct(out.stat().st_mode&0o777),
        "dependency_lock":lock,
    }
    (a.work/"build-receipt.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True,indent=2))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("compiler","compiler-source","zig","archive-dir","include","arch-include","work"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--trusted-installation",action="store_true",help="record explicit trusted installed OpenSSL 3.x inputs; never a fallback")
    p.add_argument("--doc-dir",type=Path)
    p.add_argument("--common-licenses",type=Path)
    a=p.parse_args()
    for name,value in vars(a).items():
        if isinstance(value,Path):setattr(a,name,value.absolute())
    main(a)
