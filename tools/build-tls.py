#!/usr/bin/env python3
"""Offline, explicitly trusted NET11 Linux TLS candidate builder, no downloads."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
LOCK = json.loads((ROOT / "native/tls-lock.json").read_text())


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(path, *args):
    return subprocess.check_output(["git", "-C", str(path), *args], text=True).strip()


def header_tree(path, locked):
    root = path / "openssl"
    require(root.is_dir() and not root.is_symlink(), "missing explicit openssl header directory")
    total = 0
    digest = hashlib.sha256()
    for f in sorted(root.rglob("*")):
        require(not f.is_symlink(), "linked OpenSSL header")
        if f.is_file():
            total += 1
            digest.update(f.relative_to(root).as_posix().encode() + b"\0" + bytes.fromhex(sha(f)))
    require({"files": total, "tree_sha256": digest.hexdigest()} == locked,
            "OpenSSL header tree differs from the pinned installed dependency")
    return locked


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
    header_tree(a.include,LOCK["headers"]["include"])
    header_tree(a.arch_include,LOCK["headers"]["arch_include"])
    archives={}
    for name,expected in LOCK["archives"].items():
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
    for name,p in archives.items():
        shutil.copyfile(p,a.work/name)
        require(sha(a.work/name)==LOCK["archives"][name],"archive changed during copy")
    run([a.zig,"cc","-std=c17","-O2","-c","tls_client.c","-o","tls.o","-isystem",a.include,
         "-isystem",a.arch_include],a.work,env,"shim",a.work)
    args=[a.compiler,"native-build","app/main_tls.yv","-o","yavo-proxy-tls",
          "--resource","yavo_native_proxy_tls","--object","tls.o"]
    for name in LOCK["archives"]:
        args.extend(["--object",name])
    run(args,a.work,env,"native-build",a.work)
    out=a.work/"yavo-proxy-tls"
    result={
        "status":"built","scope":"trusted local experimental TLS binary; not a release or sandbox",
        "compiler_source":LOCK["yavo_commit"],"compiler_binary_sha256":sha(a.compiler),
        "compiler_version":subprocess.check_output([a.compiler,"--version"],text=True,env=env).strip(),
        "application_commit":git(ROOT,"rev-parse","HEAD"),
        "application_tracked_dirty":bool(git(ROOT,"status","--porcelain")),
        "application_inputs":inputs,"lock_sha256":sha(ROOT/"native/tls-lock.json"),
        "shim_sha256":sha(a.work/"tls.o"),"binary_sha256":sha(out),
        "binary_bytes":out.stat().st_size,"binary_mode":oct(out.stat().st_mode&0o777),
        "dependency_lock":LOCK,
    }
    (a.work/"build-receipt.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True,indent=2))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("compiler","compiler-source","zig","archive-dir","include","arch-include","work"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    for name in vars(a):
        setattr(a,name,getattr(a,name).absolute())
    main(a)
