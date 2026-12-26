#!/usr/bin/env python3
"""Build, execute, and package only the selected actual Windows/macOS host.
No Linux-only project mode, no cross-link-as-pass and no external network tests.
The sole download is the existing seed.py locked official Zig mechanism."""
import argparse
import datetime
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import time
import zipfile

ROOT=Path(__file__).resolve().parents[1]
PIN='7e9a4fb86efb61d7fb6811828194ffc446a5a0c9'
TREE='7f77201a141a89456c8147b560cf372330abe573'
CASE_SHA='7f3034ffbe1d181ee438bd48e94b50086608c2c1fa8d9591a845a65f914ffd3e'
TESTS=sorted('protocol socks5 config relay udp_assoc routes session_policy host_alias http_forward dns endpoint auth ip6 dns6 udp_v2 inbounds outbounds route_rules udp_external'.split())
TESTS=sorted(x+'_test.yv' for x in TESTS)
PLATFORMS={
 'windows-x86_64':dict(system='Windows',machine=('amd64','x86_64'),host='x86_64-windows',target='x86_64-windows-gnu',exe='.exe'),
 'macos-arm64':dict(system='Darwin',machine=('arm64','aarch64'),host='aarch64-macos',target='aarch64-macos',exe=''),
}

def require(ok,message):
    if not ok:raise ValueError(message)
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def sha_bytes(data):return hashlib.sha256(data).hexdigest()
def case_hash(cases):return sha_bytes(json.dumps(cases,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode())
def git(path,*args):return subprocess.check_output(['git','-C',str(path),*args],text=True).strip()
def write_json(path,obj):path.write_text(json.dumps(obj,sort_keys=True,indent=2)+'\n',encoding='utf-8')
def cache_shape(roots):
    # Owned explicit Zig cache trees only; byte sums are logical regular-file
    # sizes, not allocated disk usage or a causal explanation of build time.
    state={}
    for root in roots:
        files=dirs=links=size=0
        for here,sub,names in os.walk(root,followlinks=False):
            dirs+=len(sub)
            for n in names:
                st=(Path(here)/n).stat(follow_symlinks=False)
                if stat.S_ISREG(st.st_mode):files+=1;size+=st.st_size
                elif stat.S_ISLNK(st.st_mode):links+=1
        state[root.name]=dict(regular_files=files,directories=dirs,symlinks=links,logical_bytes=size)
    return state

class Runner:
    def __init__(self,evidence,env):self.evidence=evidence;self.env=env;self.records=[]
    def run(self,name,args,cwd=ROOT,expected=0,timeout=240,env=None):
        args=[str(x) for x in args];start=time.monotonic();out=self.evidence/(name+'.stdout');err=self.evidence/(name+'.stderr');code=None
        try:
            with out.open('wb') as a,err.open('wb') as b:
                p=subprocess.run(args,cwd=cwd,env=self.env if env is None else env,stdout=a,stderr=b,timeout=timeout)
            code=p.returncode
        finally:
            self.records.append(dict(name=name,argv=args,cwd=str(cwd),exit_code=code,expected=expected,elapsed_ms=round((time.monotonic()-start)*1000),stdout_sha256=sha(out),stderr_sha256=sha(err)))
            write_json(self.evidence/'commands.json',self.records)
        require(code==expected,f'{name} exit {code}, expected {expected}; stderr: {err.read_bytes()[-1200:]!r}')
        return out.read_bytes()

# Record the actual PE32+ machine and imported DLL identities. Do not guess
# that a binary is portable from its extension. All offsets are bounded.
def inspect_pe(path,*,tls_system_gdi=False):
    b=path.read_bytes();require(64<=len(b)<=32*1024*1024 and b[:2]==b'MZ','expected PE file')
    def u16(i):return struct.unpack_from('<H',b,i)[0]
    def u32(i):return struct.unpack_from('<I',b,i)[0]
    off=u32(60);require(off+24<=len(b) and b[off:off+4]==b'PE\0\0','bad PE signature')
    machine,n=u16(off+4),u16(off+6);optlen=u16(off+20);opt=off+24
    require(machine==0x8664 and 1<=n<=96 and optlen>=128 and opt+optlen+n*40<=len(b) and u16(opt)==0x20b,'not native AMD64 PE32+')
    sections=[]
    for i in range(n):
        s=opt+optlen+i*40;va,rawlen,raw=u32(s+12),u32(s+16),u32(s+20)
        if rawlen: require(raw+rawlen<=len(b),'PE raw section outside file');sections.append((va,rawlen,raw))
    def offset(rva,need):
        rows=[raw+rva-va for va,size,raw in sections if va<=rva and rva+need<=va+size]
        require(len(rows)==1,'ambiguous PE RVA');return rows[0]
    require(u32(opt+108)>=2,'PE import directory absent');rva,sz=u32(opt+120),u32(opt+124)
    names=[]
    if rva:
        require(20<=sz<=65536,'bad import directory')
        for i in range(0,min(sz,256*20),20):
            at=offset(rva+i,20);row=struct.unpack_from('<IIIII',b,at)
            if row==(0,0,0,0,0):break
            pos=offset(row[3],1);stop=b.find(b'\0',pos,min(len(b),pos+128));require(stop>pos,'unterminated imported DLL')
            name=b[pos:stop].decode('ascii').lower();require(re.fullmatch(r'[a-z0-9_.-]+\.dll',name),'unsafe import name');names.append(name)
        else:raise ValueError('unterminated PE import table')
    system={'kernel32.dll','kernelbase.dll','ntdll.dll','msvcrt.dll','ucrtbase.dll','ws2_32.dll','advapi32.dll','bcrypt.dll','crypt32.dll','user32.dll','shell32.dll','iphlpapi.dll','secur32.dll','ole32.dll','psapi.dll','synchronization.dll'}
    if tls_system_gdi:system.add('gdi32.dll') # fixed official OpenSSL mingw-common profile only
    require(names and all(x in system or x.startswith(('api-ms-win-','ext-ms-win-')) for x in names),'unknown non-system DLL import: '+repr(names))
    return dict(format='PE32+',machine='AMD64',imports=sorted(set(names)),scope='actual native execution, static import descriptor scan, not every Windows version or dynamic dependency')

def inspect_macho(path,run):
    b=path.read_bytes();require(len(b)>32 and b[:4]==b'\xcf\xfa\xed\xfe' and int.from_bytes(b[4:8],'little')==0x100000c,'not thin native arm64 Mach-O')
    out=run.run('macho-libraries',['/usr/bin/otool','-L',path]).decode('utf-8')
    libs=[line.strip().split(' (',1)[0] for line in out.splitlines()[1:] if line.strip()]
    require(libs and all(x.startswith(('/usr/lib/','/System/Library/Frameworks/')) for x in libs),'non-system dylib: '+repr(libs))
    run.run('macho-load-commands',['/usr/bin/otool','-l',path])
    return dict(format='Mach-O 64-bit',machine='arm64',dylibs=libs,scope='actual native execution and load commands; no lower OS version claim')

def validate_wire(raw,binary,settings):
    d=json.loads(raw);require(d['status']=='passed' and d['checks']==20 and case_hash(d['cases'])==CASE_SHA and d['binary_sha256']==sha(binary) and d['platform']==settings['system'] and d['machine'].lower() in settings['machine'],'native protocol gate mismatch')
    return d

def clean_env(work,settings):
    h=work/'clean-home';t=work/'clean-temp';h.mkdir();t.mkdir()
    if settings['system']=='Windows':
        root=os.environ['SystemRoot'];system=str(Path(root)/'System32');env={k:os.environ[k] for k in ('SystemRoot','WINDIR','COMSPEC') if k in os.environ}
        env.update(PATH=system,USERPROFILE=str(h))
    else:env={'PATH':'/usr/bin:/bin'}
    env.update(HOME=str(h),TMPDIR=str(t),TMP=str(t),TEMP=str(t),PYTHONUTF8='1',PYTHONDONTWRITEBYTECODE='1')
    require(shutil.which('yavo',path=env['PATH']) is None and shutil.which('zig',path=env['PATH']) is None,'compiler on clean PATH')
    return env

def package(a,settings,run,compiler,zig,receipt,debug,release,gates,abi):
    root=a.work/'package';root.mkdir();name='yavo-proxy-'+receipt['application_commit'][:12]+'-'+a.platform
    files={'yavo-proxy'+settings['exe']:(release.read_bytes(),0o755),'BUILD-INFO.json':(json.dumps(receipt,indent=2,sort_keys=True).encode()+b'\n',0o644)}
    for x in ('v1.json','v2.json','inbounds.json','outbounds.json'):
        files['config-'+x]=((ROOT/'configs'/x).read_bytes(),0o644)
    for rel,name2 in ((a.compiler_source/'LICENSE','LICENSE-YAVO.txt'),(ROOT/'LICENSE-NOTICE.txt','LICENSE-NOTICE.txt'),(ROOT/'README.md','REFERENCE.md'),(ROOT/'product/NATIVE-PLATFORMS.md','README.md'),(a.compiler_source/'compiler/toolchain.lock','toolchain.lock')):
        files[name2]=(rel.read_bytes(),0o644)
    files['LICENSE-ZIG.txt']=((zig.parent/'LICENSE').read_bytes(),0o644)
    if settings['system']=='Windows':files['COPYING-MINGW.txt']=((zig.parent/'lib/libc/mingw/COPYING').read_bytes(),0o644)
    files['SHA256SUMS']=(''.join(f'{sha_bytes(files[x][0])}  {x}\n' for x in sorted(files)).encode(),0o644)
    if settings['system']=='Windows':
        archive=root/(name+'.zip')
        with zipfile.ZipFile(archive,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
            for x,(data,mode) in sorted(files.items()):
                info=zipfile.ZipInfo('yavo-proxy/'+x,date_time=(1980,1,1,0,0,0));info.external_attr=(stat.S_IFREG|mode)<<16;info.compress_type=zipfile.ZIP_DEFLATED;z.writestr(info,data)
    else:
        archive=root/(name+'.tar.gz')
        with archive.open('xb') as raw:
            with gzip.GzipFile(fileobj=raw,mode='wb',filename='',mtime=0) as gz:
                with tarfile.open(fileobj=gz,mode='w|') as t:
                    for x,(data,mode) in sorted(files.items()):
                        info=tarfile.TarInfo('yavo-proxy/'+x);info.size=len(data);info.mode=mode;info.mtime=0;t.addfile(info,io.BytesIO(data))
    # Independently check packaged inventory and bytes before extraction to a
    # new private directory. Do not execute anything except exact tested binary.
    fresh=a.work/'clean-extracted';fresh.mkdir();dest=fresh/'yavo-proxy';dest.mkdir()
    observed={}
    if settings['system']=='Windows':
        with zipfile.ZipFile(archive) as z:
            require(z.testzip() is None,'ZIP CRC failure')
            for info in z.infolist():
                n=info.filename;require(n.startswith('yavo-proxy/') and '/' not in n[11:] and n[11:] not in observed and n[11:] in files,'ZIP member mismatch')
                observed[n[11:]]=z.read(info)
    else:
        with tarfile.open(archive,'r:gz') as t:
            for info in t:
                n=info.name;require(info.isfile() and n.startswith('yavo-proxy/') and '/' not in n[11:] and n[11:] not in observed and n[11:] in files and info.mode==files[n[11:]][1],'tar member mismatch')
                observed[n[11:]]=t.extractfile(info).read()
    require(set(observed)==set(files) and all(observed[x]==data for x,(data,_) in files.items()),'archive inventory/bytes differ')
    for x,data in observed.items():
        f=dest/x;f.write_bytes(data)
        if settings['system']!='Windows':f.chmod(files[x][1])
    manifest=(dest/'SHA256SUMS').read_text().splitlines()
    require(len(manifest)==len(files)-1 and all(sha(dest/line[66:])==line[:64] for line in manifest),'fresh manifest mismatch')
    exe=dest/('yavo-proxy'+settings['exe']);require(sha(exe)==receipt['binary_sha256'],'archive replaced the tested Release')
    env=clean_env(a.work,settings)
    q=run.run('extracted-native-protocols',[sys.executable,'-B',ROOT/'tests/native_portable_loopback.py',exe],cwd=dest,timeout=360,env=env)
    extracted=validate_wire(q,exe,settings)
    require(extracted['cases']==gates['release']['cases'],'extracted profile mismatch')
    (root/'SHA256SUMS').write_text(f'{sha(archive)}  {archive.name}\n',encoding='ascii')
    result=dict(status='passed',application_commit=receipt['application_commit'],archive=archive.name,archive_sha256=sha(archive),archive_bytes=archive.stat().st_size,
                binary_sha256=sha(exe),native_checks=19,debug_checks=20,release_checks=20,extracted_checks=20,clean_PATH=env['PATH'],actual_host=settings['host'],architecture=abi)
    write_json(run.evidence/'package.json',result);print(json.dumps(result,sort_keys=True))

def main(a):
    settings=PLATFORMS[a.platform];require(platform.system()==settings['system'] and platform.machine().lower() in settings['machine'],'incorrect native runner architecture')
    app=git(ROOT,'rev-parse','HEAD');require(app==os.environ['GITHUB_SHA'],'wrong application source')
    require(git(a.compiler_source,'rev-parse','HEAD')==PIN and git(a.compiler_source,'rev-parse','HEAD^{tree}')==TREE,'wrong compiler source')
    require(not git(ROOT,'status','--porcelain','--untracked-files=no') and not git(a.compiler_source,'status','--porcelain','--untracked-files=no'),'modified source checkout')
    a.work.mkdir(mode=0o700);evidence=a.work/'evidence';evidence.mkdir()
    home=a.work/'yavo-home';tmp=a.work/'tmp';global_cache=a.work/'zig-global';local_cache=a.work/'zig-local'
    for d in (home,tmp,global_cache,local_cache):d.mkdir()
    env={**os.environ,'YAVO_HOME':str(home),'ZIG_GLOBAL_CACHE_DIR':str(global_cache),'ZIG_LOCAL_CACHE_DIR':str(local_cache),
         'YAVO_CACHE_DIR':'','PYTHONUTF8':'1','PYTHONDONTWRITEBYTECODE':'1','TMPDIR':str(tmp),'TEMP':str(tmp),'TMP':str(tmp)}
    run=Runner(evidence,env);write_json(evidence/'host.json',dict(system=platform.system(),machine=platform.machine(),platform=platform.platform(),python=sys.version,app=app,compiler=PIN,compiler_tree=TREE,zig_lock_sha256=sha(a.compiler_source/'compiler/toolchain.lock')))
    caches=[global_cache,local_cache];cache_states={'before_seed':cache_shape(caches)};write_json(evidence/'cache-state.json',cache_states)
    seed=a.compiler_source/'tools/seed/seed.py';out=a.work/'compiler';run.run('seed-check',[sys.executable,'-B',seed,'check'],cwd=a.compiler_source,timeout=300)
    run.run('seed-build',[sys.executable,'-B',seed,'build','--require-current','--output',out],cwd=a.compiler_source,timeout=3600)
    sr=json.loads((out/'receipt.json').read_text(encoding='utf-8'));shutil.copyfile(out/'receipt.json',evidence/'seed-receipt.json')
    require(sr['passed'] is True and sr['seed_current'] is True and sr['bootstrapped_from']=='committed seed' and sr['host']['key']==settings['host'] and sr['zig']['version']=='0.17.1','locked native seed receipt differs')
    compiler=out/('yavo'+settings['exe']);zig=home/'toolchains'/('zig-'+settings['host']+'-0.17.1')/('zig'+settings['exe'])
    require(sha(zig)==sr['zig']['sha256'],'locked Zig actual bytes differ');require(run.run('zig-version',[zig,'version']).strip()==b'0.17.1','Zig version')
    run.run('compiler-version',[compiler,'--version']);run.run('format',[compiler,'fmt','--check',*sorted(str(x.relative_to(ROOT)).replace(os.sep,'/') for x in (ROOT/'app').glob('*.yv'))])
    negative=json.loads(run.run('project-mode-explicit-unsupported',[compiler,'check','--project','yavo.json','--entry','proxy','--json'],expected=3))
    require(negative['schema']=='yavo-project-check/p0' and negative['phase']=='manifest' and negative['code']=='E0010' and 'cannot open manifest directory' in negative['message'],'non-Linux project mode did not fail closed')
    check=json.loads(run.run('ordinary-check',[compiler,'check','app/main.yv','--json']))
    require(check['schema']=='yavo-diagnostics/p0' and check['diagnostics']==[],'ordinary front-end diagnostics')
    mf=json.loads((ROOT/'yavo.json').read_text());require(mf['appRoot']=='app' and mf['deps']==[] and sorted(x['path'] for x in mf['tests'])==TESTS,'native test inventory differs')
    # The real ordinary Debug product is the first cold C build. The native
    # test worker inherits the same explicit Zig caches; retain its original
    # 120s compile/run bound and do not retry any case.
    cache_states['before_first_ordinary_debug']=cache_shape(caches);write_json(evidence/'cache-state.json',cache_states)
    b=a.work/'binaries';b.mkdir();debug=b/('proxy-debug'+settings['exe']);release=b/('yavo-proxy'+settings['exe'])
    run.run('ordinary-debug-build',[compiler,'build','app/main.yv','-o',debug],timeout=600)
    cache_states['after_first_ordinary_debug']=cache_shape(caches);write_json(evidence/'cache-state.json',cache_states)
    raw=run.run('native-tests',[compiler,'test','--json','--timeout-ms','120000','--',*TESTS],cwd=ROOT/'app',timeout=3000)
    rows=[json.loads(line) for line in raw.splitlines()];cases=rows[:-1];summary=rows[-1]
    require(len(cases)==19 and sorted(r['path'] for r in cases)==TESTS and all(r['event']=='case' and r['status']=='pass' and r['stage']=='run' and not r['out_truncated'] and not r['err_truncated'] and r['code']==0 for r in cases) and summary['event']=='summary' and summary['total']==summary['passed']==19 and summary['failed']==0,'19 native test gate')
    # Explicit same-host architecture/OS target avoids distributing an
    # accidental highly-tuned runner CPU. Actual local execution is mandatory.
    run.run('ordinary-release-build',[compiler,'build','app/main.yv','--target',settings['target'],'--release','-o',release],timeout=600)
    abi=inspect_pe(release) if settings['system']=='Windows' else inspect_macho(release,run)
    # Actual independent diagnostic before claiming any protocol success.
    # Keep every existing native/product gate unchanged.
    socket_probe=b/('socket-probe'+settings['exe'])
    run.run('native-socket-diagnostic-build',[compiler,'build','tests/native_socket_probe.yv','-o',socket_probe],timeout=600)
    run.run('native-socket-diagnostic',[sys.executable,'-B',ROOT/'tests/native_socket_probe.py',socket_probe],timeout=120)
    gates={}
    for profile,exe in [('debug',debug),('release',release)]:
        before=sha(exe);q=run.run(profile+'-native-protocols',[sys.executable,'-B',ROOT/'tests/native_portable_loopback.py',exe],timeout=360)
        gates[profile]=validate_wire(q,exe,settings);require(sha(exe)==before,'tested binary changed')
    require(gates['debug']['cases']==gates['release']['cases'],'Debug/Release cases differ')
    receipt=dict(status='passed',application_commit=app,application_tree=git(ROOT,'rev-parse','HEAD^{tree}'),compiler_commit=PIN,
                 compiler_tree=TREE,compiler_sha256=sha(compiler),zig_sha256=sha(zig),zig_version='0.17.1',target=settings['target'],
                 host=platform.platform(),architecture=abi,binary_sha256=sha(release),binary_bytes=release.stat().st_size,
                 debug_binary_sha256=sha(debug),native_tests=19,debug_checks=20,release_checks=20,case_inventory_sha256=CASE_SHA,
                 scope='native ordinary proxy only; project manifest, Linux TUN, native TLS binding, Linux-only process resource metrics not claimed')
    write_json(evidence/'tested-release.json',receipt)
    package(a,settings,run,compiler,zig,receipt,debug,release,gates,abi)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--platform',choices=PLATFORMS,required=True);p.add_argument('--compiler-source',type=Path,required=True);p.add_argument('--work',type=Path,required=True)
    a=p.parse_args();a.compiler_source=a.compiler_source.resolve();a.work=a.work.absolute();main(a)
