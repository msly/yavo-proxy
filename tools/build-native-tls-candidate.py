#!/usr/bin/env python3
"""Unreleased native TLS candidate builder.
Windows libraries are cross-built with signed official source and pinned
Zig on Ubuntu, then genuinely linked and executed on Windows. Mac libraries
are built and executed on the actual arm64 Mac. Never modifies generated C,
old Linux builders, host software or the ordinary CLI. No implicit downloads,
caller linker flags, installation, or fallback to preinstalled OpenSSL."""
import argparse
import hashlib
import gzip
import io
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import shlex
import struct
import stat
import tarfile
import zipfile
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
LOCK_PATH=ROOT/"native/tls-native-lock.json"
LOCK=json.loads(LOCK_PATH.read_text())

def imported(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod
source_tools=imported("signed_source","tools/build-tls-portable.py")
native_tools=imported("native_existing","tools/native-platform-ci.py")
require=source_tools.require
sha=source_tools.sha
file=source_tools.file
write_json=native_tools.write_json
git=source_tools.git

def checked_checkout(a):
    require(git(a.compiler_source,"rev-parse","HEAD")==LOCK["compiler_commit"] and
            git(a.compiler_source,"rev-parse","HEAD^{tree}")==LOCK["compiler_tree"] and
            not git(a.compiler_source,"status","--porcelain","--untracked-files=no"),"compiler pin/source differs")
    require(not git(ROOT,"status","--porcelain","--untracked-files=no"),"modified application inputs")
    require(sha(a.compiler_source/"compiler/toolchain.lock")==LOCK["zig_lock_sha256"],"Zig lock differs")
    require(source_tools.LOCK["openssl_sha256"]==LOCK["openssl_sha256"] and
            source_tools.LOCK["openssl_version"]==LOCK["openssl_version"] and
            source_tools.LOCK["primary_signing_fingerprint"]==LOCK["openssl_primary_signing_fingerprint"],
            "official source identity differs")

def context(a):
    checked_checkout(a)
    s=LOCK["targets"][a.platform]
    actual=platform.system()
    expected=s["build_host"] if a.phase=="deps" else s["execute_host"]
    require(actual==expected and platform.machine().lower() in (("arm64","aarch64") if actual=="Darwin" else ("amd64","x86_64")),"wrong actual host")
    a.work.mkdir(mode=0o700)
    for n in ("home","tmp","zig-global","zig-local","evidence"):(a.work/n).mkdir(mode=0o700)
    env={**os.environ}
    # Inherited user compile/link flags must not widen the fixed profile.
    for k in ("CC","CXX","AR","RANLIB","CFLAGS","CPPFLAGS","CXXFLAGS","LDFLAGS","LIBS","CROSS_COMPILE",
              "OPENSSL_CONF","OPENSSL_MODULES","OPENSSL_ENGINES","CPATH","LIBRARY_PATH","C_INCLUDE_PATH","CPLUS_INCLUDE_PATH"):
        env.pop(k,None)
    env.update(HOME=str(a.work/"home"),TMPDIR=str(a.work/"tmp"),TMP=str(a.work/"tmp"),TEMP=str(a.work/"tmp"),
            YAVO_HOME=str(a.zig.parent.parent.parent),ZIG_GLOBAL_CACHE_DIR=str(a.work/"zig-global"),
            ZIG_LOCAL_CACHE_DIR=str(a.work/"zig-local"),YAVO_CACHE_DIR="",PYTHONUTF8="1",PYTHONDONTWRITEBYTECODE="1")
    run=native_tools.Runner(a.work/"evidence",env)
    require(sha(file(a.zig))==LOCK["zig_executable_sha256"][actual] and
            run.run("zig-version",[a.zig,"version"]).strip()==LOCK["zig_version"].encode(),"wrong exact Zig executable/version")
    # Caller must use seed.py install-zig with the exact committed toolchain
    # lock, plus the exact seed-build receipt for the native phase.
    env_identity=dict(platform=actual,machine=platform.machine(),python=sys.version,app_commit=git(ROOT,"rev-parse","HEAD"),
            compiler_commit=LOCK["compiler_commit"],compiler_tree=LOCK["compiler_tree"],zig_sha256=sha(a.zig),
            zig_lock_sha256=LOCK["zig_lock_sha256"],source_lock_sha256=sha(ROOT/LOCK["openssl_source_lock"]),native_lock_sha256=sha(LOCK_PATH),
            target=s["target"])
    write_json(run.evidence/"host.json",env_identity)
    return s,run,env_identity

def actual_target_probe(log,zig,source,profile):
    # Zig emits the actual executable invocation followed by a separate
    # "clang -cc1 version ..." diagnostic. The latter isn't a compiler
    # invocation and cannot satisfy any target assertion. Only the actual
    # selected Zig executable, exact source and "-cc1" verb qualify.
    norm=lambda p:os.path.normcase(os.path.abspath(str(p)))
    rows=[]
    for row in log.splitlines():
        if "-cc1" not in row:continue
        t=shlex.split(row)
        if t[:3]==["clang","-cc1","version"]:continue
        if len(t)<2 or t[1]!="-cc1":continue
        require(norm(t[0])==norm(zig),"unexpected cc1 executable in actual probe")
        require(any(norm(v)==norm(source) for v in t[2:] if not v.startswith("-")),"actual probe source missing")
        def one(flag):
            values=[t[i+1] for i,v in enumerate(t[:-1]) if v==flag]
            require(values and len(set(values))==1,"actual "+flag+" missing or conflicting")
            return values[0]
        triple=one("-triple");cpu=one("-target-cpu")
        features={t[i+1] for i,v in enumerate(t[:-1]) if v=="-target-feature"}
        if profile=="windows-x86_64":
            require(triple.startswith("x86_64-") and "windows" in triple and "gnu" in triple and cpu=="x86-64" and
                    all("-"+f in features and "+"+f not in features for f in ("avx","avx2","avx512f","avx512vl","bmi2")),
                    "target probe CPU/triple is not explicit Windows baseline")
        else:require(profile=="macos-arm64" and triple.startswith(("arm64-","aarch64-")) and "apple" in triple and "macos" in triple,"target probe is not macOS arm64")
        rows.append(dict(triple=triple,cpu=cpu,feature_sha256=hashlib.sha256("\n".join(sorted(features)).encode()).hexdigest()))
    require(len(rows)==1,"exactly one successful actual cc1 target probe required")
    return rows

def probe(a,s,run):
    src=a.work/"target-probe.c";src.write_text("int native_target_probe(int x) { return x+1; }\n",encoding="ascii")
    obj=a.work/"target-probe.o"
    run.run("target-probe",[a.zig,"cc","-v","-target",s["target"],*s["fixed_c_flags"],"-c",src,"-o",obj],cwd=a.work,timeout=180)
    b=obj.read_bytes()
    if a.platform=="windows-x86_64":require(len(b)>20 and b[:2]==b"\x64\x86","actual object is not AMD64 COFF")
    else:require(len(b)>32 and b[:4]==b"\xcf\xfa\xed\xfe" and struct.unpack_from("<I",b,4)[0]==0x100000c,"actual object is not arm64 Mach-O")
    rows=actual_target_probe((run.evidence/"target-probe.stderr").read_text(encoding="utf-8",errors="strict"),a.zig,src,a.platform)
    write_json(run.evidence/"target-probe.json",dict(object_sha256=sha(obj),observed=rows))
    return sha(obj)

def dependency(a,s,run,identity):
    require(all(x is not None for x in (a.source,a.signature,a.keys)),"explicit source, signature and official keys required")
    require(sha(file(a.source))==LOCK["openssl_sha256"],"official source SHA mismatch")
    proof=source_tools.verify_signature(a,run.env)
    initial=probe(a,s,run)
    source=source_tools.extract(a)
    # The two Configure profiles are fixed: signed mingw64 cross build on
    # Linux and native arm64 Darwin. No installed libssl import.
    configure=[s["configure"],*LOCK["configure_options"],"--prefix=/yavo-native-openssl","--openssldir=/yavo-native-openssl"]
    if a.platform=="windows-x86_64":
        # The upstream mingw64 cross profile never executes a target PE on
        # Ubuntu. Explicit tool prefix, not an ambient GCC/MSVC/CRT mix.
        prefix=str(a.work/"locked-mingw-")
        configure.append("--cross-compile-prefix="+prefix)
        for n,sub,flags in (("gcc","cc",("-target",s["target"],*s["fixed_c_flags"])),("ar","ar",()),("ranlib","ranlib",())):
            source_tools.fixed_tool(Path(prefix+n),a.zig,sub,flags)
        env={**run.env,"CC":"gcc","AR":"ar","RANLIB":"ranlib"}
    else:
        for n,sub,flags in (("cc","cc",("-target",s["target"],*s["fixed_c_flags"])),("ar","ar",()),("ranlib","ranlib",())):
            source_tools.fixed_tool(a.work/n,a.zig,sub,flags)
        env={**run.env,"CC":str(a.work/"cc"),"AR":str(a.work/"ar"),"RANLIB":str(a.work/"ranlib")}
    run.run("configure",["perl","./Configure",*configure],cwd=source,timeout=300,env=env)
    run.run("configdata",["perl","configdata.pm","--dump"],cwd=source,env=env)
    run.run("openssl-libraries",["make","-j2","build_libs"],cwd=source,timeout=3000,env=env)
    header=source/"include/openssl/opensslv.h";m=[]
    for key in ("MAJOR","MINOR","PATCH"):
        found=re.findall(r"(?m)^\s*#\s*define\s+OPENSSL_VERSION_"+key+r"\s+([0-9]+)\s*$",header.read_text())
        require(len(found)==1,"missing built OpenSSL version");m.append(found[0])
    require(".".join(m)==LOCK["openssl_version"],"built OpenSSL version differs")
    dest=a.work/"deps";dest.mkdir();(dest/"include/openssl").mkdir(parents=True)
    for p in sorted((source/"include/openssl").glob("*.h")):
        shutil.copyfile(file(p),dest/"include/openssl"/p.name)
    require(sha(dest/"include/openssl/opensslv.h")==sha(header),"generated header changed")
    for name in ("libssl.a","libcrypto.a"):
        p=file(source/name);require(p.stat().st_size>8 and p.open("rb").read(8)==b"!<arch>\n","not a regular archive")
        shutil.copyfile(p,dest/name)
    shutil.copyfile(file(source/"LICENSE.txt"),dest/"LICENSE-OPENSSL.txt")
    # Preserve actual signed source notices, no inferred license inventory.
    notices={}
    with (dest/"OPENSSL-SOURCE-NOTICES.txt").open("wb") as out:
        for p in sorted(source.rglob("*")):
            n=p.name.upper()
            if not(n in ("LICENSE","LICENSE.TXT","NOTICE","NOTICE.TXT","COPYING","AUTHORS.MD") or n.startswith("COPYING.")):continue
            if not p.is_file() or p.is_symlink():continue
            raw=p.read_bytes();rel=p.relative_to(source).as_posix()
            require(len(raw)<=1024*1024 and len(notices)<128,"unexpected source notice inventory")
            notices[rel]=hashlib.sha256(raw).hexdigest()
            out.write(("===== "+rel+" SHA256 "+notices[rel]+" =====\n").encode()+raw+b"\n")
    require("LICENSE.txt" in notices,"source license missing")
    hashes={p.relative_to(dest).as_posix():sha(p) for p in sorted(dest.rglob("*")) if p.is_file()}
    require(2<len(hashes)<256,"unexpected dependency inventory")
    d=dict(identity,scope="cross libraries only; no Windows execution" if a.platform=="windows-x86_64" else "actual Mac dependency libraries; no application execution",
           status="built",profile=a.platform,configure=configure,target_probe_sha256=initial,signature=proof,notices=notices,files=hashes)
    write_json(dest/"DEPENDENCIES.json",d)
    print(json.dumps(d,sort_keys=True))

def verified_dependencies(a,s):
    # Explicit artifact from the trusted build step of the same CI run.
    # It is not source-supplied or an authority to link arbitrary inputs.
    require(a.deps.is_dir() and not a.deps.is_symlink(),"invalid explicit dependency root")
    d=json.loads(file(a.deps/"DEPENDENCIES.json").read_text())
    require(d["status"]=="built" and d["profile"]==a.platform and d["target"]==s["target"] and
            d["compiler_commit"]==LOCK["compiler_commit"] and d["compiler_tree"]==LOCK["compiler_tree"] and
            d["native_lock_sha256"]==sha(LOCK_PATH) and d["source_lock_sha256"]==sha(ROOT/LOCK["openssl_source_lock"]) and d["app_commit"]==git(ROOT,"rev-parse","HEAD") and
            d["zig_lock_sha256"]==LOCK["zig_lock_sha256"] and d["zig_sha256"]==LOCK["zig_executable_sha256"][s["build_host"]] and
            d["signature"]["source_sha256"]==LOCK["openssl_sha256"] and
            d["signature"]["primary_signing_fingerprint"]==LOCK["openssl_primary_signing_fingerprint"],
            "dependency receipt differs")
    prefix=[s["configure"],*LOCK["configure_options"],"--prefix=/yavo-native-openssl","--openssldir=/yavo-native-openssl"]
    tail=d["configure"][len(prefix):]
    require(d["configure"][:len(prefix)]==prefix and d["platform"]==s["build_host"] and
            (len(tail)==1 and tail[0].startswith("--cross-compile-prefix=/") and tail[0].endswith("/locked-mingw-")
              if a.platform=="windows-x86_64" else not tail) and
            re.fullmatch("[a-f0-9]{64}",d["target_probe_sha256"]),"dependency profile/target receipt differs")
    valid=d["signature"]["validsig"]
    require(source_tools.parse_gpg_status(" ".join(valid).encode("ascii"),LOCK["openssl_primary_signing_fingerprint"])==valid,
            "dependency signing evidence differs")
    allowed={"libssl.a","libcrypto.a","LICENSE-OPENSSL.txt","OPENSSL-SOURCE-NOTICES.txt"}
    actual={}
    for p in sorted(a.deps.rglob("*")):
        require(not p.is_symlink(),"linked dependency member")
        if p.is_dir():continue
        name=p.relative_to(a.deps).as_posix()
        if name=="DEPENDENCIES.json":continue
        require(name in allowed or re.fullmatch(r"include/openssl/[A-Za-z0-9_.-]+\.h",name),"unexpected dependency member")
        actual[name]=sha(file(p))
    require(actual==d["files"] and allowed<=set(actual) and "include/openssl/ssl.h" in actual and "include/openssl/opensslv.h" in actual,"dependency hash inventory mismatch")
    return d

def diagnose_macos_open(a,s,run,verified):
    # Diagnostic-only fresh processes: exact signed archives and trusted
    # shim, no network, no trust changes, no alternate lookup. If the actual
    # valid CA still fails, preserve all narrow numeric status receipts
    # before stopping; never interpret a diagnostic failure as a product pass.
    root=a.work/"open-probe";root.mkdir()
    c=file(ROOT/"tests/native_tls_open_probe.c")
    yv=file(ROOT/"tests/native_tls_open_probe.yv")
    replay=file(ROOT/"tests/native_tls_open_probe.py")
    shim=file(ROOT/"native/tls_client.c")
    runtime=file(a.compiler_source/"compiler/runtime/yavo_rt.h")
    generated=run.evidence/"open-probe-generated.c"
    native_c=root/"open-c";native_yavo=root/"open-yavo"
    args=[a.zig,"cc","-target",s["target"],*s["fixed_c_flags"],"-std=c17",
          "-fno-strict-aliasing","-O0","-g","-I",a.deps/"include"]
    libs=[shim,a.deps/"libssl.a",a.deps/"libcrypto.a",*s["system_link_libraries"]]
    run.run("open-direct-link",[*args,c,*libs,"-o",native_c],timeout=300)
    run.run("open-yavo-emit",[a.compiler,"native-emit-c",yv,"-o",generated,"--resource","yavo_native_proxy_tls"],timeout=120)
    run.run("open-yavo-link",[*args,"-DYV_ALLOC_CHECK","-I",runtime.parent,generated,*libs,"-o",native_yavo],timeout=300)
    class ProbeRun:
        def __init__(self,label):self.label=label
        def run(self,name,argv,**kw):return run.run(self.label+"-"+name,argv,**kw)
    abi={p.name:native_tools.inspect_macho(p,ProbeRun(p.name)) for p in (native_c,native_yavo)}
    require(verified_dependencies(a,s)["files"]==verified["files"],"diagnostic dependency bytes changed")
    write_json(run.evidence/"open-probe-identities.json",dict(
        sources={p.name:sha(p) for p in (c,yv,replay,shim,runtime,generated)},
        input_dependency_sha256=verified["files"],compiler_sha256=sha(a.compiler),
        binary_sha256={p.name:sha(p) for p in (native_c,native_yavo)},abi=abi,
        scope="actual native narrow trust-open diagnostic; no network or product pass"))
    run.run("open-probe",[sys.executable,"-B",replay,"--app",ROOT,"--c",native_c,
        "--yavo",native_yavo,"--openssl",a.fixture_openssl],timeout=120)

def native(a,s,run,identity):
    require(a.deps and a.compiler and a.fixture_openssl,"explicit checked local deps/native compiler/fixture OpenSSL required")
    seed=json.loads(file(a.compiler.parent/"receipt.json").read_text())
    native_settings=native_tools.PLATFORMS[a.platform]
    require(seed["passed"] is True and seed["seed_current"] is True and seed["bootstrapped_from"]=="committed seed" and
            seed["host"]["key"]==native_settings["host"] and seed["zig"]["version"]==LOCK["zig_version"] and
            seed["zig"]["sha256"]==sha(a.zig),"native seed receipt mismatch")
    require(sha(file(a.compiler))==seed["s1_sha256"]==seed["s2_sha256"] and
            seed["seed"]["sha256"]==sha(a.compiler_source/"selfhost/seed/yavo-selfhost.c") and
            seed["c1"]["sha256"]==seed["c2"]["sha256"]==seed["seed"]["sha256"],"compiler/seed fixed-point bytes differ")
    deps=verified_dependencies(a,s)
    before=deps["files"].copy()
    if a.platform=="macos-arm64":diagnose_macos_open(a,s,run,deps)
    out=a.work/"binaries";out.mkdir();suffix=native_settings["exe"]
    # Ordinary frontend and compiler-created output remain the exact old path.
    ordinary=out/("yavo-proxy"+suffix)
    ordinary_check=json.loads(run.run("ordinary-check",[a.compiler,"check","app/main.yv","--json"]))
    require(ordinary_check["schema"]=="yavo-diagnostics/p0" and ordinary_check["diagnostics"]==[],"ordinary diagnostics")
    run.run("ordinary-release",[a.compiler,"build","app/main.yv","--target",s["target"],"--release","-o",ordinary],timeout=900)
    require(native_tools.validate_wire(run.run("ordinary-wire",[sys.executable,"-B",ROOT/"tests/native_portable_loopback.py",ordinary],timeout=360),ordinary,native_settings)["checks"]==20,"ordinary native gate")
    # Plain check cannot grant the native symbols. Only fixed explicit
    # resource names are accepted for native C emission.
    neg=run.run("ordinary-native-denied",[a.compiler,"check","app/main_tls.yv"],expected=1)
    require(b"U0001" in neg or b"U0001" in (run.evidence/"ordinary-native-denied.stderr").read_bytes(),"ordinary unbound check changed")
    generated=out/"tls-product.c"
    args=[a.compiler,"native-emit-c","app/main_tls.yv","-o",generated,"--resource","yavo_native_proxy_tls","--resource","yavo_native_proxy_shutdown"]
    run.run("emit-native",args,timeout=120)
    h=sha(file(generated));runtime=file(a.compiler_source/"compiler/runtime/yavo_rt.h");rt=sha(runtime)
    require(b"yavo_native_proxy_tls_open" in generated.read_bytes() and b"yavo_native_proxy_shutdown_open" in generated.read_bytes(),"generated explicit bindings absent")
    # External C compiler is authorized only for the pinned explicit target,
    # exact runtime, signed libraries and two trusted committed shims.
    cc=[a.zig,"cc","-target",s["target"],*s["fixed_c_flags"],"-std=c17","-fno-strict-aliasing",
        "-I",runtime.parent,"-I",a.deps/"include",generated,ROOT/"native/tls_client.c",ROOT/"native/shutdown.c",
        a.deps/"libssl.a",a.deps/"libcrypto.a",*s["system_link_libraries"]]
    results={}
    for profile,flags in (("debug",["-O0","-g","-DYV_ALLOC_CHECK"]),("release",["-O2","-s"])):
        exe=out/(("yavo-proxy-tls-"+profile if profile=="debug" else "yavo-proxy-tls")+suffix)
        run.run("link-"+profile,[*cc,*flags,"-o",exe],timeout=900)
        require(sha(generated)==h and sha(runtime)==rt and verified_dependencies(a,s)["files"]==before,"link input bytes changed")
        class ProfileRun:
            def run(self,name,argv,**kw):return run.run(profile+"-"+name,argv,**kw)
        # The fixed upstream mingw-common target declares -lgdi32.
        # Other imported non-system TLS/plugin DLLs remain forbidden.
        abi=native_tools.inspect_pe(exe,tls_system_gdi=True) if a.platform=="windows-x86_64" else native_tools.inspect_macho(exe,ProfileRun())
        q=json.loads(run.run("tls-"+profile,[sys.executable,"-B",ROOT/"tests/native_tls_loopback.py","--exe",exe,"--ordinary",ordinary,"--openssl",a.fixture_openssl],timeout=480))
        require(q["status"]=="passed" and q["checks"]==17 and q["binary_sha256"]==sha(exe) and q["ordinary_binary_sha256"]==sha(ordinary) and q["platform"]==s["execute_host"],"native TLS run gate differs")
        results[profile]=dict(binary_sha256=sha(exe),size=exe.stat().st_size,architecture=abi,wire=q)
    require(results["debug"]["wire"]["cases"]==results["release"]["wire"]["cases"],"native variants differ")
    d=dict(identity,status="passed-native-candidate",target_probe_sha256=probe(a,s,run),generated_c_sha256=h,
           runtime_header_sha256=rt,ordinary_binary_sha256=sha(ordinary),compiler_binary_sha256=sha(a.compiler),
           dependencies=deps,results=results,scope="actual host native ordinary/TLS; clean archive replay required before distribution")
    write_json(run.evidence/"native-tls-gate.json",d)
    package(a,s,run,native_settings,ordinary,d)
    print(json.dumps(d,sort_keys=True))

def package(a,s,run,native_settings,ordinary,gate):
    # Both tested binaries are preserved, not rebuilt for the package.
    suffix=native_settings["exe"]
    tls=a.work/"binaries"/("yavo-proxy-tls"+suffix)
    require(sha(tls)==gate["results"]["release"]["binary_sha256"] and sha(ordinary)==gate["ordinary_binary_sha256"],"tested binary changed")
    root=a.work/"package";root.mkdir()
    files={tls.name:(tls.read_bytes(),0o755),ordinary.name:(ordinary.read_bytes(),0o755),
           "BUILD-INFO.json":(json.dumps(gate,sort_keys=True,indent=2).encode()+b"\n",0o644),
           "README.md":((ROOT/"product/NATIVE-TLS-CANDIDATE.md").read_bytes(),0o644),
           "LICENSE-NOTICE.txt":((ROOT/"LICENSE-NOTICE.txt").read_bytes(),0o644),
           "NATIVE-TLS-LOCK.json":(LOCK_PATH.read_bytes(),0o644),
           "DEPENDENCIES.json":((a.deps/"DEPENDENCIES.json").read_bytes(),0o644),
           "toolchain.lock":((a.compiler_source/"compiler/toolchain.lock").read_bytes(),0o644),
           "LICENSE-YAVO.txt":((a.compiler_source/"LICENSE").read_bytes(),0o644),
           "LICENSE-ZIG.txt":((a.zig.parent/"LICENSE").read_bytes(),0o644)}
    for name in ("LICENSE-OPENSSL.txt","OPENSSL-SOURCE-NOTICES.txt"):
        files[name]=((a.deps/name).read_bytes(),0o644)
    if a.platform=="windows-x86_64":files["COPYING-MINGW.txt"]=((a.zig.parent/"lib/libc/mingw/COPYING").read_bytes(),0o644)
    files["SHA256SUMS"]=("".join(f"{hashlib.sha256(files[k][0]).hexdigest()}  {k}\n" for k in sorted(files)).encode(),0o644)
    name="yavo-proxy-tls-native-"+gate["app_commit"][:12]+"-"+a.platform
    if a.platform=="windows-x86_64":
        archive=root/(name+".zip")
        with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
            for k,(data,mode) in sorted(files.items()):
                info=zipfile.ZipInfo("yavo-proxy/"+k,date_time=(1980,1,1,0,0,0));info.external_attr=(stat.S_IFREG|mode)<<16;info.compress_type=zipfile.ZIP_DEFLATED;z.writestr(info,data)
    else:
        archive=root/(name+".tar.gz")
        with archive.open("xb") as raw:
            with gzip.GzipFile(fileobj=raw,mode="wb",filename="",mtime=0) as gz:
                with tarfile.open(fileobj=gz,mode="w|") as t:
                    for k,(data,mode) in sorted(files.items()):
                        info=tarfile.TarInfo("yavo-proxy/"+k);info.size=len(data);info.mode=mode;info.mtime=0;t.addfile(info,io.BytesIO(data))
    observed={}
    def member(n,data,mode):
        require(n.startswith("yavo-proxy/") and n[11:] in files and n[11:] not in observed and mode==files[n[11:]][1],"archive member mismatch")
        observed[n[11:]]=data
    if a.platform=="windows-x86_64":
        with zipfile.ZipFile(archive) as z:
            require(z.testzip() is None,"ZIP CRC failed")
            for f in z.infolist():
                mode=f.external_attr>>16;require(stat.S_ISREG(mode),"special ZIP member")
                member(f.filename,z.read(f),stat.S_IMODE(mode))
    else:
        with tarfile.open(archive,"r:gz") as t:
            for f in t:
                require(f.isfile(),"special TAR member");member(f.name,t.extractfile(f).read(),f.mode)
    require(set(observed)==set(files) and all(data==files[k][0] for k,data in observed.items()),"packaged bytes differ")
    fresh=a.work/"clean-extracted";fresh.mkdir()
    for k,data in observed.items():
        path=fresh/k;path.write_bytes(data)
        if a.platform!="windows-x86_64":path.chmod(files[k][1])
    require(all(sha(fresh/line[66:])==line[:64] for line in (fresh/"SHA256SUMS").read_text().splitlines()),"extracted SHA mismatch")
    env=native_tools.clean_env(a.work,native_settings)
    clean_o=fresh/ordinary.name;clean_t=fresh/tls.name
    require(sha(clean_o)==gate["ordinary_binary_sha256"] and sha(clean_t)==gate["results"]["release"]["binary_sha256"],"extracted executable replacement")
    native_tools.validate_wire(run.run("ordinary-clean-extracted",[sys.executable,"-B",ROOT/"tests/native_portable_loopback.py",clean_o],cwd=fresh,timeout=360,env=env),clean_o,native_settings)
    q=json.loads(run.run("tls-clean-extracted",[sys.executable,"-B",ROOT/"tests/native_tls_loopback.py","--exe",clean_t,"--ordinary",clean_o,"--openssl",a.fixture_openssl],cwd=fresh,timeout=480,env=env))
    require(q["status"]=="passed" and q["checks"]==17 and q["cases"]==gate["results"]["release"]["wire"]["cases"] and
            q["binary_sha256"]==sha(clean_t) and q["ordinary_binary_sha256"]==sha(clean_o),"clean actual TLS replay differed")
    (root/"SHA256SUMS").write_text(f"{sha(archive)}  {archive.name}\n",encoding="ascii")
    d=dict(status="passed",app_commit=gate["app_commit"],archive=archive.name,archive_sha256=sha(archive),archive_bytes=archive.stat().st_size,
           ordinary_checks=20,tls_checks_per_mode=17,clean_TLS_checks=q["checks"],tls_binary_sha256=sha(clean_t),
           ordinary_binary_sha256=sha(clean_o),clean_path=env["PATH"],scope="actual target host only, no non-Linux TUN or controlled stop")
    write_json(run.evidence/"package.json",d);print(json.dumps(d,sort_keys=True))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--phase",choices=("deps","native"),required=True)
    p.add_argument("--platform",choices=LOCK["targets"],required=True)
    for n in ("compiler-source","zig","work"):p.add_argument("--"+n,type=Path,required=True)
    for n in ("source","signature","keys","deps","compiler","fixture-openssl"):p.add_argument("--"+n,type=Path)
    a=p.parse_args()
    for n,v in vars(a).items():
        if isinstance(v,Path):setattr(a,n,v.absolute())
    s,run,identity=context(a)
    if a.phase=="deps":dependency(a,s,run,identity)
    else:native(a,s,run,identity)
