#!/usr/bin/env python3
"""Signed official-source OpenSSL, fixed musl baseline and actual checked native
generation. No system library install or modifications to generated C."""
import argparse
import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tarfile

ROOT=Path(__file__).resolve().parents[1]
LOCK_PATH=ROOT/"native/tls-portable-lock.json"
LOCK=json.loads(LOCK_PATH.read_text())

def require(ok,msg):
    if not ok: raise ValueError(msg)
def sha(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):h.update(chunk)
    return h.hexdigest()
def git(path,*args):
    return subprocess.check_output(["git","-C",str(path),*args],text=True).strip()
def file(path):
    require(path.is_file() and not path.is_symlink(),f"not an explicit regular input: {path.name}")
    return path
def run(argv,cwd,env,root,name,timeout=600):
    with (root/(name+".stdout")).open("wb") as out,(root/(name+".stderr")).open("wb") as err:
        r=subprocess.run([str(x) for x in argv],cwd=cwd,env=env,stdout=out,stderr=err,timeout=timeout)
    require(r.returncode==0,f"{name} failed ({r.returncode}); raw stderr retained")
def parse_gpg_status(raw, primary):
    # NOTATION_DATA can legitimately include arbitrary binary octets.
    # Inspect exact machine-record prefixes as bytes and decode ONLY the
    # mandatory ASCII VALIDSIG record. Never reinterpret notation text.
    prefix=b"[GNUPG:] "
    refused={b"BADSIG",b"ERRSIG",b"NO_PUBKEY",b"EXPSIG",b"EXPKEYSIG",b"REVKEYSIG",
             b"KEYEXPIRED",b"SIGEXPIRED",b"KEYREVOKED",b"NODATA",b"BADARMOR",b"FAILURE",b"ERROR"}
    records=[]
    for line in raw.split(b"\n"):
        if not line.startswith(prefix):continue
        field=line[len(prefix):].split(b" ",1)[0]
        require(field not in refused,"GPG rejected/expired/revoked signature: "+repr(field))
        if field==b"VALIDSIG":records.append(line.decode("ascii").split())
    require(len(records)==1,"exactly one valid GPG signature required")
    fields=records[0]
    require(len(fields) in (11,12) and re.fullmatch(r"[0-9A-F]{40}",fields[2]) and
            (fields[2]==primary or (len(fields)==12 and fields[-1]==primary)),
            "source does not have the authorized official signature")
    return fields

def verify_signature(a,env):
    home=a.work/"gnupg";home.mkdir(mode=0o700)
    gpg=["gpg","--homedir",home,"--batch","--no-auto-key-retrieve","--no-auto-check-trustdb"]
    run([*gpg,"--import",file(a.keys)],a.work,env,a.work,"key-import")
    run([*gpg,"--with-colons","--fingerprint",LOCK["primary_signing_fingerprint"]],a.work,env,a.work,"key-fingerprint")
    fingerprints=[x.split(":")[9] for x in (a.work/"key-fingerprint.stdout").read_text().splitlines() if x.startswith("fpr:")]
    require(fingerprints and fingerprints[0]==LOCK["primary_signing_fingerprint"],"official primary fingerprint mismatch")
    run([*gpg,"--status-fd","1","--verify",file(a.signature),file(a.source)],a.work,env,a.work,"source-signature")
    record=parse_gpg_status((a.work/"source-signature.stdout").read_bytes(),LOCK["primary_signing_fingerprint"])
    return {"source_sha256":sha(a.source),"signature_sha256":sha(a.signature),"keys_sha256":sha(a.keys),
            "primary_signing_fingerprint":LOCK["primary_signing_fingerprint"],"validsig":record}
def extract(a):
    name="openssl-"+LOCK["openssl_version"]
    total=0;seen=set()
    with tarfile.open(a.source,"r:gz") as t:
        for m in t:
            p=Path(m.name)
            require(not p.is_absolute() and p.parts and p.parts[0]==name and ".." not in p.parts and m.name not in seen,"invalid source member")
            seen.add(m.name);total+=m.size
            require(m.isfile() or m.isdir() or m.issym() or m.islnk(),"special source member")
            require(len(seen)<50000 and total<1024**3,"source expansion excessive")
        # Python 3.12 data filter checks link targets and extraction path.
        t.extractall(a.work,filter="data")
    return a.work/name
def fixed_tool(path,zig,subcommand,extra=()):
    path.write_text("#!/bin/sh\nexec "+shlex.join([str(zig),subcommand,*extra])+' "$@"\n')
    path.chmod(0o700)
def actual_baseline(log, source):
    rows=[]
    for row in log.splitlines():
        if "-cc1" not in row: continue
        t=shlex.split(row)
        if "-cc1" not in t or str(source) not in t:continue
        require("-target-cpu" in t and "-triple" in t,"actual compiler target absent")
        cpu=t[t.index("-target-cpu")+1];triple=t[t.index("-triple")+1]
        features={t[i+1] for i,x in enumerate(t[:-1]) if x=="-target-feature"}
        require(cpu==LOCK["cpu"] and triple.startswith("x86_64-") and "musl" in triple,"actual baseline policy differs")
        require(all("-"+f in features and "+"+f not in features for f in ("avx","avx2","avx512f","avx512vl","bmi2")),
                "actual unsupported CPU feature policy")
        rows.append({"cpu":cpu,"triple":triple,"features_sha256":hashlib.sha256("\n".join(sorted(features)).encode()).hexdigest(),
                     "avx_avx2_avx512_bmi2_disabled":True})
    require(rows,"actual successful generated-C target not recorded")
    return rows

def probe_baseline(a,env):
    source=a.work/"cpu-probe.c";source.write_text("int yavo_cpu_probe(int x) { return x + 1; }\n")
    output=a.work/"cpu-probe.o"
    run([a.zig,"cc","-v","-target",LOCK["target"],"-march="+LOCK["zig_march"],"-c",source,"-o",output],
        a.work,env,a.work,"cpu-probe",180)
    require(output.is_file() and output.stat().st_size>0,"actual compiler object probe absent")
    return actual_baseline((a.work/"cpu-probe.stderr").read_text(),source)

def build_ssl(a,env,source):
    for name,sub,flags in (("cc","cc",("-target",LOCK["target"],"-march="+LOCK["zig_march"])),
                           ("ar","ar",()),("ranlib","ranlib",())):
        fixed_tool(a.work/name,a.zig,sub,flags)
    ssl_env={**env,"CC":str(a.work/"cc"),"AR":str(a.work/"ar"),"RANLIB":str(a.work/"ranlib")}
    args=["perl","./Configure",*LOCK["openssl_configure"],"--prefix=/yavo-portable-openssl","--openssldir=/yavo-portable-openssl"]
    run(args,source,ssl_env,a.work,"openssl-configure")
    run(["perl","configdata.pm","--dump"],source,ssl_env,a.work,"openssl-configdata")
    run(["make","-j2","build_libs"],source,ssl_env,a.work,"openssl-build",2400)
    header=source/"include/openssl/opensslv.h"
    macros=[]
    for n in ("MAJOR","MINOR","PATCH"):
        found=re.findall(r"(?m)^\s*#\s*define\s+OPENSSL_VERSION_"+n+r"\s+([0-9]+)\s*$",header.read_text())
        require(len(found)==1,"missing generated OpenSSL version macro");macros.append(found[0])
    require(".".join(macros)==LOCK["openssl_version"],"built version differs")
    archives={n:sha(file(source/n)) for n in ("libssl.a","libcrypto.a")}
    return archives
def emit(a,env,source,archives):
    app=a.work/"checked-input";app.mkdir(mode=0o700)
    inputs={}
    for p in sorted((ROOT/"app").rglob("*.yv")):
        rel=p.relative_to(ROOT);dest=app/rel;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(file(p),dest)
        inputs[rel.as_posix()]=sha(dest)
    for name in ("tls_client.c","shutdown.c"):
        p=ROOT/"native"/name;shutil.copyfile(file(p),app/name);inputs["native/"+name]=sha(app/name)
    for name,h in archives.items():
        shutil.copyfile(source/name,app/name);require(sha(app/name)==h,"archive changed during copy")
    cc=[a.zig,"cc","-target",LOCK["target"],"-march="+LOCK["zig_march"],"-std=c17","-O2","-c"]
    run([*cc,"tls_client.c","-o","tls.o","-isystem",source/"include"],app,env,a.work,"tls-shim")
    run([*cc,"shutdown.c","-o","shutdown.o"],app,env,a.work,"shutdown-shim")
    # Use the exact public compiler source and its authoritative bootstrap
    # module list. Preserve actual frontend validation, source graph, native
    # resource checks, explicit object grants and generation.
    module=a.compiler_source/"selfhost"
    code=ast.parse((module/"bootstrap.py").read_text())
    assignment=[n for n in code.body if isinstance(n,ast.Assign) and
                any(isinstance(t,ast.Name) and t.id=="COMPILER_PARTS" for t in n.targets)]
    require(len(assignment)==1,"authoritative compiler parts absent")
    emitter_dir=a.work/"emitter";emitter_dir.mkdir(mode=0o700)
    for name in ast.literal_eval(assignment[0].value):
        require(Path(name).name==name and name.endswith(".yv"),"unexpected compiler part")
        shutil.copyfile(file(module/name),emitter_dir/name)
    main=emitter_dir/"main.yv";original=main.read_text()
    anchor='    let generated = codegen.generateNative(loaded.program, loaded.tokens, args[2], bindings)\n'
    end='    return driver.buildNative(generated, root, parent, output.name, objects)\n'
    require(original.count(anchor)==original.count(end)==1,"actual native emitter anchors drift")
    lo=original.index(anchor)+len(anchor);hi=original.index(end,lo)+len(end)
    # Same isolated output-action modification as check-tls-sanitized.py.
    main.write_text(original[:lo]+'    io.writeAll(generated) catch _ { return 3 }\n    return 0\n'+original[hi:])
    run([a.compiler,"build","main.yv","--release","-o","native-portable-emitter"],
        emitter_dir,env,a.work,"emitter")
    emitter=emitter_dir/"native-portable-emitter"
    args=[emitter,"native-build","app/main_tls.yv","-o","unused-portable-output","--resource","yavo_native_proxy_tls",
          "--resource","yavo_native_proxy_shutdown","--object","tls.o","--object","shutdown.o","--object","libssl.a","--object","libcrypto.a"]
    generated=app/"tls-product.c"
    with generated.open("wb") as out,(a.work/"emit.stderr").open("wb") as err:
        r=subprocess.run([str(x) for x in args],cwd=app,env=env,stdout=out,stderr=err,timeout=90)
    text=generated.read_text()
    require(r.returncode==0 and text.startswith("/* Generated by Yavo selfhost") and "yv_native_resource_apply" in text
            and "yavo_native_proxy_tls_open" in text and "yavo_native_proxy_shutdown_open" in text,"actual native generation failed")
    runtime=a.compiler_source/"compiler/runtime/yavo_rt.h"
    shutil.copyfile(file(runtime),app/"yavo_rt.h")
    before=sha(generated)
    binary=a.work/"yavo-proxy-tls"
    link=[a.zig,"cc","-v","-target",LOCK["target"],"-march="+LOCK["zig_march"],"-std=c17","-fno-strict-aliasing","-O2","-s","-static",
          "-I",app,generated,app/"tls.o",app/"shutdown.o",app/"libssl.a",app/"libcrypto.a","-pthread","-lm","-o",binary]
    run(link,app,env,a.work,"portable-link",600)
    require(sha(generated)==before and sha(app/"yavo_rt.h")==sha(runtime) and
            all(sha(app/n)==h for n,h in archives.items()),"actual generated inputs changed")
    run(["readelf","-h","-l","-d","--version-info",binary],a.work,env,a.work,"elf")
    elf=(a.work/"elf.stdout").read_text()
    require("Advanced Micro Devices X86-64" in elf and "INTERP" not in elf and "(NEEDED)" not in elf and
            "GLIBC_" not in elf,"not an independent static musl ELF")
    cpu=actual_baseline((a.work/"portable-link.stderr").read_text(),generated)
    run(["objdump","-d","-M","intel","--no-show-raw-insn",binary],a.work,env,a.work,"disassembly",240)
    scan_spec=importlib.util.spec_from_file_location("old_isa",ROOT/"tools/build-portable-linux.py")
    old_isa=importlib.util.module_from_spec(scan_spec);scan_spec.loader.exec_module(old_isa)
    # Reuse existing targeted scan rather than claiming exhaustive ISA.
    # Assert baseline actual compiled CPU and reject forbidden instruction
    # forms in the entire statically linked output, including mature library.
    dis=(a.work/"disassembly.stdout").read_text()
    forbidden=[]
    instructions=0
    for row in dis.splitlines():
        m=re.match(r"^\s*[0-9a-f]+:\s+([a-z][a-z0-9.]*)\s*(.*)$",row)
        if not m:continue
        instructions+=1
        op,operands=m.groups()
        if (re.search(r"\b(?:ymm|zmm)[0-9]+\b|\{k[0-7]\}|\bk[0-7]\b",operands) or
            (op.startswith("v") and op not in ("verr","verw")) or op in old_isa.POST_BASELINE or op.startswith(("pmovsx","pmovzx"))):
            forbidden.append(row.strip()[:240])
    require(instructions>10000 and not forbidden,"targeted ISA scan rejected linked output: "+str(forbidden[:8]))
    return {"binary_sha256":sha(binary),"binary_bytes":binary.stat().st_size,"static_musl":True,
            "generated_c_sha256":before,"runtime_header_sha256":sha(runtime),"emitter_sha256":sha(emitter),
            "original_main_sha256":hashlib.sha256(original.encode()).hexdigest(),"temporary_main_sha256":sha(main),
            "input_source_sha256":inputs,"shim_sha256":sha(app/"tls.o"),"shutdown_shim_sha256":sha(app/"shutdown.o"),
            "actual_cpu":cpu,"isa_scan":{"instructions":instructions,"forbidden_hits":forbidden,"scope":"targeted mnemonic/register scan, not exhaustive CPU proof"}}
def main(a):
    require(git(a.compiler_source,"rev-parse","HEAD")==LOCK["compiler_commit"] and
            git(a.compiler_source,"rev-parse","HEAD^{tree}")==LOCK["compiler_tree"] and
            not git(a.compiler_source,"status","--porcelain","--untracked-files=no"),"incorrect compiler source")
    require(sha(file(a.zig))==LOCK["zig_sha256"] and subprocess.check_output([a.zig,"version"],text=True).strip()==LOCK["zig_version"],"incorrect Zig")
    require(sha(file(a.source))==LOCK["openssl_sha256"],"official tar checksum mismatch")
    a.work.mkdir(mode=0o700)
    for n in ("tmp","home","zig-global","zig-local"):(a.work/n).mkdir(mode=0o700)
    env=dict(PATH="/usr/bin:/bin",HOME=str(a.work/"home"),LANG="C.UTF-8",TMPDIR=str(a.work/"tmp"),
             TEMP=str(a.work/"tmp"),TMP=str(a.work/"tmp"),YAVO_HOME=str(a.zig.parent.parent.parent),
             YAVO_CACHE_DIR="",ZIG_GLOBAL_CACHE_DIR=str(a.work/"zig-global"),ZIG_LOCAL_CACHE_DIR=str(a.work/"zig-local"))
    signature=verify_signature(a,env)
    require("-march="+LOCK["zig_march"] in LOCK["openssl_configure"],"configured CPU spelling drift")
    initial_cpu=probe_baseline(a,env)
    source=extract(a);archives=build_ssl(a,env,source);result=emit(a,env,source,archives)
    result["initial_actual_cpu_probe"]=initial_cpu
    shutil.copyfile(file(source/"LICENSE.txt"),a.work/"LICENSE-OPENSSL.txt")
    # Preserve actual notices from the signed source, not guessed text.
    notices={}
    with (a.work/"OPENSSL-SOURCE-NOTICES.txt").open("wb") as out:
        for p in sorted(source.rglob("*")):
            name=p.name.upper()
            if not (name in ("LICENSE","LICENSE.TXT","NOTICE","NOTICE.TXT","COPYING","AUTHORS.MD") or name.startswith("COPYING.")):
                continue
            if not p.is_file() or p.is_symlink():continue
            raw=p.read_bytes();rel=p.relative_to(source).as_posix()
            require(len(raw)<=1024*1024 and len(notices)<128,"unexpected notice inventory")
            notices[rel]=hashlib.sha256(raw).hexdigest()
            out.write(("===== "+rel+" SHA256 "+notices[rel]+" =====\n").encode()+raw+b"\n")
    require("LICENSE.txt" in notices,"OpenSSL license absent from notices")

    result.update({"status":"built","application_commit":git(ROOT,"rev-parse","HEAD"),"compiler_commit":LOCK["compiler_commit"],
                   "compiler_binary_sha256":sha(file(a.compiler)),"source_lock_sha256":sha(LOCK_PATH),"signature":signature,
                   "openssl_version":LOCK["openssl_version"],"archive_sha256":archives,"configure":LOCK["openssl_configure"],
                   "license_sha256":sha(a.work/"LICENSE-OPENSSL.txt"),"source_notice_sha256":notices,"zig_sha256":LOCK["zig_sha256"]})
    (a.work/"portable-tls-build.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for n in ("compiler","compiler-source","zig","source","signature","keys","work"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    for n in vars(a):setattr(a,n,getattr(a,n).absolute())
    main(a)
