#!/usr/bin/env python3
"""Installer transaction fixture: synthetic executable contents, real shell
installation. Actual verified binaries are tested later from extracted product."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
NAMES=("yavo-proxy","yavo-proxy-tun","yavo-proxy-tun-launch","yavo-proxy-tun-manager","yavo-proxy-tun-run")
def manifest(root):
    inventory="".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(root).as_posix()}\n"
                      for p in sorted(root.rglob("*")) if p.is_file() and p.name!="MANIFEST.sha256")
    data=inventory.encode();(root/"MANIFEST.sha256").write_bytes(data)
    return hashlib.sha256(data).hexdigest()
def synthetic(root,label):
    root.mkdir(mode=0o700);(root/"bin").mkdir()
    shutil.copy2(ROOT/"product/install.sh",root/"install.sh")
    for name in NAMES:
        p=root/"bin"/name;p.write_text("#!/bin/sh\nprintf '%s\\n' '"+label+"'\n");p.chmod(0o755)
    return manifest(root)
def run(script, prefix, action, code):
    result=subprocess.run([str(script),action,"--prefix",str(prefix)],capture_output=True,timeout=10)
    assert result.returncode==code, (action,result.returncode,result.stdout,result.stderr)
    return result
def verify(prefix, identity, label):
    status=run(prefix/"current/package/install.sh",prefix,"status",0)
    assert f"current={identity}" in status.stdout.decode()
    assert subprocess.check_output([str(prefix/"current/bin/yavo-proxy")],text=True).strip()==label
def main(work):
    work.mkdir(mode=0o700)
    a,b=work/"a",work/"b";ha,hb=synthetic(a,"fixture-A"),synthetic(b,"fixture-B")
    prefix=work/"install"
    run(a/"install.sh",prefix,"install",0);verify(prefix,ha,"fixture-A")
    link=os.readlink(prefix/"current")
    run(a/"install.sh",prefix,"install",0);assert os.readlink(prefix/"current")==link
    (b/"bin/yavo-proxy").write_text("changed bytes");run(b/"install.sh",prefix,"install",2);verify(prefix,ha,"fixture-A")
    (b/"bin/yavo-proxy").write_text("#!/bin/sh\nprintf '%s\\n' 'fixture-B'\n")
    assert manifest(b)==hb
    run(b/"install.sh",prefix,"install",0);verify(prefix,hb,"fixture-B")
    run(b/"install.sh",prefix,"rollback",0);verify(prefix,ha,"fixture-A")
    run(a/"install.sh",prefix,"rollback",0);verify(prefix,hb,"fixture-B")
    unknown=work/"unknown";unknown.mkdir(mode=0o700);(unknown/"owned").write_text("keep")
    run(a/"install.sh",unknown,"install",2);assert (unknown/"owned").read_text()=="keep"
    linked=work/"linked";linked.symlink_to(prefix);run(a/"install.sh",linked,"install",2);verify(prefix,hb,"fixture-B")
    (a/"extra").write_text("unexpected");run(a/"install.sh",prefix,"install",2);verify(prefix,hb,"fixture-B")
    print('{"status":"passed","checks":9,"synthetic":true,"real_installer_transactions":true,"stable_path":true,"rollback":true,"failed_upgrade_preserved":true}')
if __name__=="__main__":
    main(Path(sys.argv[1]).resolve())
