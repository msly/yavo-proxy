#!/usr/bin/env python3
"""Assemble exact *already tested* Linux components; never build or fetch."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile

ROOT = Path(__file__).resolve().parents[1]
PIN = "bd761b564bec48729dc22a3157fea4eb7ac9fa0b"
HEV_COMMIT = "2f95c815d6fbcb4e0ec86700ac0279a679bcb950"
HEV_BINARY = "142b7f6b2cb6f3c92782bc96603c3e1d6a99182143909d6e7ce906d779679100"
ZIG = "58959f01285c05a74276f09327b551d42ed6006bf325a78dc661a024e314987b"
SAFE = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")
HEX = re.compile(r"[0-9a-f]{64}")

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def path_ok(path):
    return bool(SAFE.fullmatch(path)) and not any(x in (".", "..") for x in path.split("/"))

def regular(path, limit=8 * 1024 * 1024):
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= limit, f"bad input: {path.name}")
    return path.read_bytes()

def checked_archive(path, expected, root):
    raw = regular(path)
    require(HEX.fullmatch(expected) and sha(raw) == expected, f"{path.name}: archive SHA256 mismatch")
    files, seen = {}, set()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as f:
        total = 0
        for member in f:
            name = member.name.rstrip("/")
            require(path_ok(name) and name not in seen and (name == root or name.startswith(root+"/")),
                    "unsafe/duplicate archive member")
            seen.add(name)
            require(len(seen) <= 256, "too many archive members")
            if member.isdir():
                continue
            require(member.isfile() and name != root and 0 <= member.size <= 4 * 1024 * 1024, "unexpected archive member type/size")
            total += member.size
            require(total <= 16 * 1024 * 1024, "expanded archive exceeds bound")
            data = f.extractfile(member).read()
            require(len(data) == member.size, "short archive member")
            files[name[len(root)+1:]] = (data, stat.S_IMODE(member.mode))
    checks = files["SHA256SUMS"][0].decode("ascii").splitlines()
    inventory = {}
    for line in checks:
        m = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(m and path_ok(m[2]) and m[2] not in inventory, "bad input manifest")
        inventory[m[2]] = m[1]
    require(set(inventory) == set(files)-{"SHA256SUMS"}, "component manifest inventory mismatch")
    for name, h in inventory.items():
        require(sha(files[name][0]) == h, f"component member mismatch: {name}")
    return files

def json_member(files, key):
    return json.loads(files[key][0])

def add(t, name, data, mode):
    info = tarfile.TarInfo(name)
    info.size, info.mode, info.mtime = len(data), mode, 0
    info.uid = info.gid = 0
    t.addfile(info, io.BytesIO(data))

def build(a):
    ordinary = checked_archive(a.ordinary, a.ordinary_sha, "yavo-proxy")
    helper = checked_archive(a.helper, a.helper_sha, "fixture")
    launch = checked_archive(a.launcher, a.launcher_sha, "launcher")
    oi, hi = json_member(ordinary, "BUILD-INFO.json"), json_member(helper, "BUILD-INFO.json")
    require(re.fullmatch(r"[0-9a-f]{40}", a.app_commit) and oi["tested_app_commit"] == a.app_commit
            and launch["application-commit.txt"][0].decode().strip() == a.app_commit
            and oi["compiler_commit"] == PIN and oi["profile"] == "release"
            and oi["portable_release_build"]["zig_sha256"] == ZIG,
            "incorrect ordinary or launcher source identity")
    require(hi["source_commit"] == HEV_COMMIT and hi["variant"] == "udp-source-candidate"
            and hi["zig_sha256"] == ZIG and hi["static_no_INTERP_no_NEEDED"] is True
            and sha(helper["yavo-proxy-tun"][0]) == HEV_BINARY
            and hi["source_manifest_sha256"] == sha(helper["SOURCE-MANIFEST.json"][0]),
            "incorrect locked mature helper")
    bins = {"yavo-proxy": ordinary["yavo-proxy"], "yavo-proxy-tun": helper["yavo-proxy-tun"],
            "yavo-proxy-tun-launch": launch["yavo-proxy-tun-launch"],
            "yavo-proxy-tun-manager": launch["yavo-proxy-tun-manager"],
            "yavo-proxy-tun-run": launch["yavo-proxy-tun-run"]}
    require(oi["binary_sha256"] == sha(bins["yavo-proxy"][0]), "ordinary receipt mismatch")
    for name, (data, mode) in bins.items():
        require(mode & 0o111 and not mode & 0o6022, f"unsafe executable mode: {name}")
        if name != "yavo-proxy-tun-run":
            require(data[:6] == b"\x7fELF\x02\x01" and int.from_bytes(data[18:20], "little") == 62, "not x86-64 ELF")
    require(bins["yavo-proxy-tun-run"][0] == regular(ROOT/"product/yavo-proxy-tun-run"),
            "tested wrapper differs from package source")
    evidence_bytes = regular(a.native_receipt, 256*1024)
    receipt = json.loads(evidence_bytes)
    identities = {name:sha(data) for name,(data,_) in bins.items()}
    require(receipt["application_commit"] == a.app_commit and receipt["binaries"] == identities
            and receipt["ordinary_archive_sha256"] == a.ordinary_sha
            and receipt["helper_archive_sha256"] == a.helper_sha
            and receipt["launcher_archive_sha256"] == a.launcher_sha,
            "native receipt does not identify these exact components")
    records = receipt["native_tests"]
    require(set(records) == {"launcher_tcp","launcher_udp4","launcher_udp6","namespace_manager"} and
            all(r["status"] == "passed" for r in records.values()) and
            records["launcher_tcp"]["checks"] == 13 and
            records["launcher_udp4"]["checks"] == records["launcher_udp6"]["checks"] == 15 and
            records["namespace_manager"]["checks"] == 8 and
            records["namespace_manager"]["actual_user_namespace_runner"] is True,
            "required real native manager / launcher gate not passed")
    files = {"bin/"+name:(data,0o755) for name,(data,_) in bins.items()}
    for name in ordinary:
        if name != "yavo-proxy":
            files["ordinary/"+name] = (ordinary[name][0], 0o644)
    for name in ("BUILD-INFO.json","SOURCE-MANIFEST.json","UPSTREAM-UDP-PATCH.diff","UPSTREAM-UDP-PATCH.json",
                 "LICENSE-ZIG.txt","COPYRIGHT-MUSL.txt","README.md","UDP-COMPAT.md","hev_runner.c","build_candidate.sh","patch_udp_source.py"):
        files["mature-helper/"+name]=(helper[name][0], 0o644)
    for name, (data, _) in helper.items():
        if name.startswith("licenses/"):files["mature-helper/"+name]=(data,0o644)
    for name in ("application-commit.txt","launcher.c","launch_common.h","namespace_manager.c",
                 "LICENSE-ZIG.txt","COPYRIGHT-MUSL.txt","yavo-proxy-tun-launch.elf.txt",
                 "yavo-proxy-tun-manager.elf.txt"):
        files["launcher/"+name]=(launch[name][0],0o644)
    for name in ("README.md","tun-tcp.json","tun-udp.json","install.sh"):
        files[name]=(regular(ROOT/"product"/name),0o755 if name=="install.sh" else 0o644)
    files["native-verification.json"]=(evidence_bytes,0o644)
    files["BUILD-INFO.json"]=(json.dumps({"schema":1,"kind":"owner-managed tested Linux candidate, not a release",
        "application_commit":a.app_commit,"compiler_commit":PIN,"mature_helper_commit":HEV_COMMIT,
        "binaries":identities,"component_archives":{"ordinary":a.ordinary_sha,"helper":a.helper_sha,"launcher":a.launcher_sha},
        "native_receipt_sha256":sha(evidence_bytes),
        "license_note":"Retains actual Yavo, Hev, lwIP, yaml, task-system, Zig and musl notices; independent proxy license not assigned.",
        "scope":"explicit preconfigured or private command guest TUN; no system routing, native TLS package is separate"},
        sort_keys=True,indent=2).encode()+b"\n",0o644)
    require(all(path_ok(x) for x in files), "unsafe output name")
    files["MANIFEST.sha256"]=("".join(f"{sha(files[x][0])}  {x}\n" for x in sorted(files)).encode(),0o644)
    require(not a.output.exists() and not a.output.is_symlink(),"output already exists")
    with a.output.open("xb") as raw:
        with gzip.GzipFile(fileobj=raw,mode="wb",filename="",mtime=0) as gz:
            with tarfile.open(fileobj=gz,mode="w|") as t:
                for name in sorted(files):
                    data,mode=files[name];add(t,"yavo-proxy-linux/"+name,data,mode)
    print(json.dumps({"status":"assembled","application_commit":a.app_commit,"archive_sha256":sha(regular(a.output)),"bytes":a.output.stat().st_size,
                      "manifest_sha256":sha(files["MANIFEST.sha256"][0]),"binaries":identities},sort_keys=True))

if __name__ == "__main__":
    p=argparse.ArgumentParser()
    for name in ("ordinary","helper","launcher","native-receipt","output"): p.add_argument("--"+name,type=Path,required=True)
    for name in ("ordinary-sha","helper-sha","launcher-sha","app-commit"):p.add_argument("--"+name,required=True)
    build(p.parse_args())
