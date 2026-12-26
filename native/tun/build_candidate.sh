#!/usr/bin/env bash
# Explicit checkout and compiler supplied by the caller; no download/install here.
set -euo pipefail
test "$#" = 3 || test "$#" = 4
mode="${4:-tcp}"
case "$mode" in tcp|udp-source-baseline|udp-source-candidate) ;; *) exit 2;; esac
H=$(realpath "$1")
Z=$(realpath "$2")
B=$(realpath "$3")
E="$B/evidence"
P="$B/package/fixture"
mkdir -m700 "$E" "$B/package" "$P"
test "$("$Z" version)" = 0.17.1
printf '%s  %s\n' '58959f01285c05a74276f09327b551d42ed6006bf325a78dc661a024e314987b' "$Z" | sha256sum -c -
python3 -B - "$H" "$P" <<'PY'
from pathlib import Path
import hashlib,json,os,stat,subprocess,sys
root,p=map(Path,sys.argv[1:])
pins={
    ".":("heiher/hev-socks5-tunnel","74a76b9eca60f34b72f333f8664d353a0c9adf20"),
    "src/core":("heiher/hev-socks5-core","d9c3901151692cd890f4a441f84d7c9cdb84540a"),
    "third-part/hev-task-system":("heiher/hev-task-system","9d9ecaeda89b063111def23cce37c4737a5c177d"),
    "third-part/lwip":("heiher/lwip","8115cd6150ab32500db3d4d8bd8ad7ec6648534c"),
    "third-part/yaml":("heiher/yaml","0c82efd10dc67b9e7f159d2c7f5d1dc3c1b5bc11"),
}
def git(d,*a):return subprocess.check_output(["git","-C",str(d),*a])
def sha(b):return hashlib.sha256(b).hexdigest()
records=[]; repos=[]; licenses=[]
for rel,(repo,commit) in pins.items():
    d=root/rel
    assert git(d,"rev-parse","HEAD").decode().strip()==commit
    assert not git(d,"status","--porcelain=v1","--untracked-files=all")
    if rel!=".":
        expect=f"160000 commit {commit}\t{rel}\n".encode()
        assert git(root,"ls-tree","HEAD",rel)==expect
    repos.append({"repository":"https://github.com/"+repo,"checkout_path":rel,"commit":commit,
                  "tree":git(d,"rev-parse","HEAD^{tree}").decode().strip()})
    assert (d/"LICENSE").is_file()
    for row in git(d,"ls-files","-s","-z").split(b"\0"):
        if not row: continue
        meta,name=row.split(b"\t",1);mode,blob,stage=meta.decode().split()
        assert stage=="0"
        name=os.fsdecode(name);f=d/name
        if mode=="160000":
            assert rel=="." and name in pins and pins[name][1]==blob
            continue
        assert mode in ("100644","100755","120000")
        if mode=="120000":
            assert f.is_symlink() and f.resolve().is_relative_to(root)
            data=os.fsencode(os.readlink(f))
        else:
            assert stat.S_ISREG(f.lstat().st_mode)
            data=f.read_bytes()
        assert hashlib.sha1(f"blob {len(data)}\0".encode()+data).hexdigest()==blob
        path=f.relative_to(root).as_posix()
        records.append({"path":path,"mode":mode,"git_blob":blob,"sha256":sha(data),"bytes":len(data)})
        if mode!="120000" and f.name.upper().startswith(("LICENSE","COPYING","COPYRIGHT","NOTICE")):
            dest=p/"licenses"/path
            dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(data)
            licenses.append(path)
    top=(p/"licenses"/rel/"LICENSE").read_bytes()
    expected="90465f592ceafc10f2e8d3374cf52d55a39d6cde" if rel=="third-part/lwip" else "60a7d088b68331ea58ce88f3dacf0876af43765e"
    assert hashlib.sha1(f"blob {len(top)}\0".encode()+top).hexdigest()==expected
(p/"SOURCE-MANIFEST.json").write_text(json.dumps({"upstream_version":"2.21.0","repositories":repos,"files":sorted(records,key=lambda x:x["path"]),"license_files":sorted(licenses)},indent=2,sort_keys=True)+"\n")
PY
if test "$mode" = udp-source-candidate; then
  python3 -B native/tun/patch_udp_source.py "$H" "$P" > "$E/patch.stdout" 2> "$E/patch.stderr"
  cp "$P/UPSTREAM-UDP-PATCH.diff" "$P/UPSTREAM-UDP-PATCH.json" "$E/"
fi
# The actual upstream static target, with a locked baseline compiler for
# every source and all transitive static archives, including assembler.
make -C "$H" -j2 V=1 CC="$Z cc -target x86_64-linux-musl" \
  PP="$Z cc -target x86_64-linux-musl" AR="$Z ar" STRIP=true static \
  > "$E/upstream-build.stdout" 2> "$E/upstream-build.stderr"
libraries=("$H/bin/libhev-socks5-tunnel.a" "$H/third-part/yaml/bin/libyaml.a" "$H/third-part/lwip/bin/liblwip.a" "$H/third-part/hev-task-system/bin/libhev-task-system.a")
for archive in "${libraries[@]}"; do test -s "$archive"; done
"$Z" cc -target x86_64-linux-musl -std=c17 -Wall -Wextra -Werror -O2 -s -static \
  -I "$H/src" native/tun/hev_runner.c -Wl,--start-group "${libraries[@]}" -Wl,--end-group -pthread \
  -o "$P/yavo-proxy-tun" > "$E/helper-build.stdout" 2> "$E/helper-build.stderr"
"$Z" cc -target x86_64-linux-musl -std=c17 -Wall -Wextra -Werror -O2 -s -static \
  tests/tun_tcp_witness.c -o "$P/tun-tcp-witness" > "$E/fixture-build.stdout" 2> "$E/fixture-build.stderr"
binaries=(yavo-proxy-tun tun-tcp-witness)
if test "$mode" != tcp; then
  "$Z" cc -target x86_64-linux-musl -std=c17 -Wall -Wextra -Werror -O2 -s -static \
    -I "$H/src/core/include" -I "$H/third-part/hev-task-system/include" tests/hev_udp_client_witness.c \
    -Wl,--start-group "${libraries[@]}" -Wl,--end-group -pthread -o "$P/hev-udp-client-witness" \
    > "$E/udp-client-build.stdout" 2> "$E/udp-client-build.stderr"
  binaries+=(hev-udp-client-witness)
  cp tests/hev_udp_client_witness.c tests/hev_udp_source_witness.pl tests/run_hev_udp_source.sh \
    native/tun/patch_udp_source.py native/tun/UDP-COMPAT.md "$P/"
  chmod 700 "$P/hev-udp-client-witness" "$P/run_hev_udp_source.sh"
fi
for binary in "${binaries[@]}"; do
  readelf -h -l -d "$P/$binary" > "$E/$binary.elf"
  grep -q 'Advanced Micro Devices X86-64' "$E/$binary.elf"
  if grep -Eq 'INTERP|\(NEEDED\)' "$E/$binary.elf"; then exit 1; fi
  objdump -d -M intel "$P/$binary" > "$E/$binary.disassembly"
done
"$P/yavo-proxy-tun" --selftest | tee "$E/selftest.json"
set +e
"$P/yavo-proxy-tun" --tun-fd3 1080 3<&- > "$E/fd-guard.stdout" 2> "$E/fd-guard.stderr"
guard=$?
"$P/tun-tcp-witness" "$(readlink /proc/self/ns/net)" "$(readlink /proc/self/ns/user)" /bin/false /bin/false > "$E/ns-guard.stdout" 2> "$E/ns-guard.stderr"
ns_guard=$?
set -e
test "$guard" = 2
grep -Fq 'explicit nonpersistent TUN fd3 required' "$E/fd-guard.stderr"
test "$ns_guard" = 1
grep -Fq 'strcmp(outer,argv[1])' "$E/ns-guard.stderr"
cp native/tun/hev_runner.c native/tun/README.md native/tun/build_candidate.sh tests/tun_fd_witness.c tests/tun_tcp_witness.c tests/run_tun_tcp_witness.sh "$P/"
cp "$(dirname "$Z")/LICENSE" "$P/LICENSE-ZIG.txt"
cp "$(dirname "$Z")/lib/libc/musl/COPYRIGHT" "$P/COPYRIGHT-MUSL.txt"
cp "$E/"*.elf "$E/selftest.json" "$E/fd-guard.stdout" "$E/fd-guard.stderr" "$E/ns-guard.stdout" "$E/ns-guard.stderr" "$P/"
chmod 700 "$P/yavo-proxy-tun" "$P/tun-tcp-witness" "$P/run_tun_tcp_witness.sh" "$P/build_candidate.sh"
python3 -B - "$mode" "$P" "$E" "$Z" "${libraries[@]}" <<'PY'
import hashlib,json,os,subprocess,sys
from pathlib import Path
mode=sys.argv[1]
p,e,z,*libs=map(Path,sys.argv[2:])
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
assert json.loads((e/"selftest.json").read_text())["status"]=="passed"
assert json.loads((e/"ns-guard.stdout").read_text())=={"status":"failed","checks":0}
receipt={"status":"built","scope":"static x86-64 baseline musl candidate; argument/FD/namespace guards passed, real TUN TCP and UDP rejection require independently run witness",
         "source_commit":subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip(),
         "toolchain_source":"bd761b564bec48729dc22a3157fea4eb7ac9fa0b","zig_version":"0.17.1",
         "zig_sha256":sha(z),"source_manifest_sha256":sha(p/"SOURCE-MANIFEST.json"),
         "archives":[{"name":l.name,"sha256":sha(l),"bytes":l.stat().st_size} for l in libs],
         "artifacts":{n:{"sha256":sha(p/n),"bytes":(p/n).stat().st_size} for n in ["yavo-proxy-tun","tun-tcp-witness"]},
         "static_no_INTERP_no_NEEDED":True,
         "build_commands":["make -j2 V=1 CC='zig cc -target x86_64-linux-musl' PP='zig cc -target x86_64-linux-musl' AR='zig ar' STRIP=true static","zig cc -target x86_64-linux-musl -std=c17 -Wall -Wextra -Werror -O2 -s -static -I UPSTREAM/src hev_runner.c -Wl,--start-group LOCKED_STATIC_ARCHIVES -Wl,--end-group -pthread","zig cc -target x86_64-linux-musl -std=c17 -Wall -Wextra -Werror -O2 -s -static tun_tcp_witness.c"]}
if mode!="tcp":
 receipt["variant"]=mode
 receipt["scope"]="actual locked static Hev UDP source/relay compatibility fixture; native comparison required, no production TUN UDP claim"
 receipt["artifacts"]["hev-udp-client-witness"]={"sha256":sha(p/"hev-udp-client-witness"),"bytes":(p/"hev-udp-client-witness").stat().st_size}
 receipt["build_commands"].append("zig cc -target x86_64-linux-musl -std=c17 -Wall -Wextra -Werror -O2 -s -static -I CORE/include -I TASK/include hev_udp_client_witness.c -Wl,--start-group LOCKED_STATIC_ARCHIVES -Wl,--end-group -pthread")
 if mode=="udp-source-candidate":
  receipt["source_patch_sha256"]=sha(p/"UPSTREAM-UDP-PATCH.diff")
  receipt["source_patch_manifest_sha256"]=sha(p/"UPSTREAM-UDP-PATCH.json")
(p/"BUILD-INFO.json").write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
(e/"build-receipt.json").write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
with (p/"SHA256SUMS").open("w") as f:
    for member in sorted(p.rglob("*")):
        if member.is_file() and member.name!="SHA256SUMS":f.write(f"{sha(member)}  {member.relative_to(p).as_posix()}\n")
PY
(cd "$P"; sha256sum -c SHA256SUMS > "$E/members.sha256-check")
commit=$(git rev-parse --short=12 HEAD)
name="tun-tcp-candidate-linux-x86_64-$commit.tar.gz"
if test "$mode" != tcp; then name="$mode-linux-x86_64-$commit.tar.gz"; fi
tar -czf "$B/package/$name" -C "$B/package" fixture
(cd "$B/package"; sha256sum "$name" > SHA256SUMS)
cat "$E/build-receipt.json" "$B/package/SHA256SUMS"
