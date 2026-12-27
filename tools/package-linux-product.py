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

def checked_archive(path, expected, root, archive_limit=8*1024*1024, member_limit=4*1024*1024, total_limit=16*1024*1024):
    raw = regular(path, archive_limit)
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
            require(member.isfile() and name != root and 0 <= member.size <= member_limit, "unexpected archive member type/size")
            total += member.size
            require(total <= total_limit, "expanded archive exceeds bound")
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
    tls_files = {}
    tls_info = {}
    if a.tls is not None:
        require(a.tls_sha is not None and a.native_tls_receipt is not None,"TLS requires actual archive and native receipt")
        tls=checked_archive(a.tls,a.tls_sha,"yavo-proxy-tls-portable",16*1024*1024,16*1024*1024,32*1024*1024)
        expected_lock=regular(ROOT/"native/tls-portable-lock.json")
        require(tls["tls-portable-lock.json"][0]==expected_lock,"TLS source lock differs")
        lock=json.loads(expected_lock);build=json_member(tls,"portable-tls-build.json");gate=json_member(tls,"portable-tls-gate.json")
        data,mode=tls["yavo-proxy-tls"];h=sha(data)
        require(mode & 0o111 and not mode & 0o6022 and data[:6]==b"\x7fELF\x02\x01" and int.from_bytes(data[18:20],"little")==62,"TLS executable type or mode")
        require(build["status"]=="built" and build["application_commit"]==a.app_commit and build["binary_sha256"]==h and build["binary_bytes"]==len(data)
                and build["compiler_commit"]==lock["compiler_commit"] and build["zig_sha256"]==ZIG and build["static_musl"] is True
                and build["openssl_version"]==lock["openssl_version"] and build["source_lock_sha256"]==sha(expected_lock)
                and build["signature"]["source_sha256"]==lock["openssl_sha256"] and build["signature"]["primary_signing_fingerprint"]==lock["primary_signing_fingerprint"]
                and build["license_sha256"]==sha(tls["LICENSE-OPENSSL.txt"][0]) and not build["isa_scan"]["forbidden_hits"]
                and build["initial_actual_cpu_probe"] and build["actual_cpu"],"incorrect portable TLS provenance")
        require(gate["status"]=="passed" and gate["checks"]==34 and gate["application_commit"]==a.app_commit and gate["binary_sha256"]==h,
                "legacy portable TLS gate not passed")
        extra=json_member(tls,"tls-tun-ingress.json")
        require(extra["status"]=="passed" and extra["checks"]==7 and extra["binary_sha256"]==h and len(set(extra["cases"]))==7,
                "dedicated TLS ingress gate not passed")
        require("INTERP" not in tls["elf.stdout"][0].decode("ascii") and "(NEEDED)" not in tls["elf.stdout"][0].decode("ascii")
                and "GLIBC_" not in tls["elf.stdout"][0].decode("ascii"),"TLS ELF is not static")
        evidence=regular(a.native_tls_receipt,256*1024);native=json.loads(evidence)
        identities["yavo-proxy-tls"]=h
        require(native["application_commit"]==a.app_commit and native["tls_archive_sha256"]==a.tls_sha and native["binaries"]==identities,
                "native TLS receipt does not identify every exact packaged binary")
        n,t=native["native_tls"],native["native_tun_tls"]
        require(n["status"]==t["status"]=="passed" and n["checks"]==t["checks"]==5 and n["binary_sha256"]==t["binary_sha256"]==h
                and t["binaries"]==identities and [q["label"] for q in n["results"]]==["tls12","tls13","wrong-ca","wrong-san","recovery"]
                and [q["label"] for q in t["results"]]==["tun-tls12","tun-tls13","tun-wrong-ca","tun-wrong-san","tun-udp-rejected"]
                and all(t["results"][i]["actual_tun"] for i in range(4)) and all(t["results"][i]["verified"] for i in range(2))
                and all(t["results"][i]["no_fallback"] is True for i in (2,3)) and t["results"][4]["before_trust_or_dial"] is True,
                "native independent TLS and actual TUN-TLS gates not passed")
        bins["yavo-proxy-tls"]=(data,mode)
        for name,(contents,_) in tls.items():
            if name!="yavo-proxy-tls":tls_files["portable-tls/"+name]=(contents,0o644)
        tls_files["native-tls-verification.json"]=(evidence,0o644)
        tls_info={"portable_tls_archive_sha256":a.tls_sha,"portable_tls_compiler_commit":lock["compiler_commit"],"native_tls_receipt_sha256":sha(evidence),
                  "portable_tls_scope":"explicit TLS SOCKS upstream; dedicated TUN TCP only; ordinary TUN UDP unchanged"}
    else:require(a.tls_sha is None and a.native_tls_receipt is None,"incomplete optional TLS inputs")
    files = {"bin/"+name:(data,0o755) for name,(data,_) in bins.items()}
    files.update(tls_files)
    if a.tls is not None:files["tun-tls-tcp.json"]=(regular(ROOT/"product/tun-tls-tcp.json"),0o644)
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
    if a.policy_native_receipt is not None:
        raw = regular(a.policy_native_receipt, 256*1024);pr = json.loads(raw)
        labels=["policy-numeric4","policy-numeric6","policy-cname4","policy-cname6","policy-tls12","policy-tls13",
                "policy-wrong-answer4","policy-wrong-answer6"]
        require(a.tls is not None and pr["status"]=="passed" and pr["checks"]==8
                and pr["ordinary_sha256"]==identities["yavo-proxy"] and pr["tls_sha256"]==identities["yavo-proxy-tls"]
                and pr["namespace"]["only_interface"]=="lo" and pr["namespace"]["no_default_route"] is True
                and pr["namespace"]["namespace_different_from_parent"] is True
                and [r["label"] for r in pr["results"]]==labels
                and all(r["fd_after"]==r["fd_expected"] and r["no_fallback"] is True for r in pr["results"])
                and all(r["zero_target"] is True for r in pr["results"][-2:])
                and all(r["close_notify"] is True for r in pr["results"][4:6]),"actual policy native witness mismatch")
        files["native-target-policy-verification.json"]=(raw,0o644)
        tls_info["native_target_policy_receipt_sha256"]=sha(raw)
    if a.http_native_receipt is not None:
        raw=regular(a.http_native_receipt,256*1024);hr=json.loads(raw)
        labels=["http-numeric4","http-numeric6","http-cname4","http-tls12","http-tls13",
                "http-wrong-password","http-tls-wrong-password","http-wrong-ca","http-wrong-name","http-wrong-answer6"]
        rows=hr["results"]
        require(a.tls is not None and hr["status"]=="passed" and hr["checks"]==10
                and hr["ordinary_sha256"]==identities["yavo-proxy"] and hr["tls_sha256"]==identities["yavo-proxy-tls"]
                and hr["namespace"]["only_interface"]=="lo" and hr["namespace"]["no_default_route"] is True
                and hr["namespace"]["namespace_different_from_parent"] is True
                and [r["label"] for r in rows]==labels
                and all(r["fd_after"]==r["fd_expected"] and r["no_fallback"] is True for r in rows)
                and all(r["numeric_http_connect"] is True for r in rows[:7])
                and all(r["application_sha256"] for r in rows[:5])
                and all(r["close_notify"] is True for r in rows[3:5])
                and all(r["zero_target"] is True for r in rows[5:7]+rows[9:])
                and all(r["actual_tls_certificate_exchange"] is True and r["zero_decrypted_http"] is True for r in rows[7:9]),
                "actual HTTP outbound native witness mismatch")
        files["native-http-outbound-verification.json"]=(raw,0o644)
        tls_info["native_http_outbound_receipt_sha256"]=sha(raw)
    if a.resolver_native_receipt is not None:
        raw=regular(a.resolver_native_receipt,256*1024);dr=json.loads(raw);rows=dr["results"]
        labels=["resolver-v4-target-v6","resolver-v6-target-v4","resolver-v4-tls13","resolver-v6-tls12",
                "resolver-v4-wrong-answer","resolver-v6-wrong-answer"]
        expected=["192.0.2.10","2001:db8:1::10"]*3
        require(a.tls is not None and dr["status"]=="passed" and dr["checks"]==6
                and dr["ordinary_sha256"]==identities["yavo-proxy"] and dr["tls_sha256"]==identities["yavo-proxy-tls"]
                and dr["namespace"]["only_interface"]=="lo" and dr["namespace"]["no_default_route"] is True
                and dr["namespace"]["namespace_different_from_parent"] is True
                and [r["label"] for r in rows]==labels and [r["resolver"] for r in rows]==expected
                and all(r["fd_after"]==r["fd_expected"] and r["no_fallback"] is True and
                        r["actual_resolver_identity"] is True and r["no_default_resolver"] is True for r in rows)
                and all(r["application_sha256"] for r in rows[:4])
                and all(r["close_notify"] is True for r in rows[2:4])
                and all(r["zero_target"] is True for r in rows[-2:]),"actual remote resolver native witness mismatch")
        files["native-resolver-endpoint-verification.json"]=(raw,0o644)
        tls_info["native_resolver_endpoint_receipt_sha256"]=sha(raw)
    if a.bootstrap_native_receipt is not None:
        raw=regular(a.bootstrap_native_receipt,256*1024);br=json.loads(raw);rows=br["results"]
        labels=["bootstrap-v4","bootstrap-v6","bootstrap-tls12","bootstrap-tls13","bootstrap-wrong-name","bootstrap-denied-v4","bootstrap-denied-v6"]
        require(a.tls is not None and br["status"]=="passed" and br["checks"]==7
                and br["ordinary_sha256"]==identities["yavo-proxy"] and br["tls_sha256"]==identities["yavo-proxy-tls"]
                and br["namespace"]["only_interface"]=="lo" and br["namespace"]["no_default_route"] is True
                and br["namespace"]["namespace_different_from_parent"] is True
                and [r["label"] for r in rows]==labels
                and [r["bootstrap"] for r in rows]==["2001:db8:1::10","192.0.2.10","2001:db8:1::10","192.0.2.10","2001:db8:1::10","2001:db8:1::10","192.0.2.10"]
                and all(r["actual_bootstrap_identity"] is True and r["no_fallback"] is True for r in rows)
                and all(r["fd_after"]==r["fd_expected"] and r["bootstrap_before_listener"] is True for r in rows[:5])
                and all(r["application_sha256"] for r in rows[:4])
                and all(r["close_notify"] is True for r in rows[2:4])
                and rows[4]["zero_decrypted_http"] is True
                and all(r["zero_listener"] is True and r["zero_target"] is True for r in rows[-2:]),"actual hostname bootstrap native witness mismatch")
        files["native-bootstrap-verification.json"]=(raw,0o644)
        tls_info["native_bootstrap_receipt_sha256"]=sha(raw)
    for name in ("yavo-proxy.service","yavo-proxy-tls.service"):
        files["service/"+name]=(regular(ROOT/"product"/"service"/name),0o644)
    files["native-verification.json"]=(evidence_bytes,0o644)
    files["BUILD-INFO.json"]=(json.dumps({"schema":1,"kind":"owner-managed tested Linux candidate, not a release",
        "application_commit":a.app_commit,"compiler_commit":PIN,"mature_helper_commit":HEV_COMMIT,
        "binaries":identities,"component_archives":{"ordinary":a.ordinary_sha,"helper":a.helper_sha,"launcher":a.launcher_sha},
        "native_receipt_sha256":sha(evidence_bytes),
        "license_note":"Retains actual Yavo, Hev, lwIP, yaml, task-system, Zig and musl notices; independent proxy license not assigned.",
        "scope": "explicit preconfigured or private command guest TUN; no system routing", **tls_info},
        sort_keys=True,indent=2).encode()+b"\n",0o644)
    require(all(path_ok(x) for x in files), "unsafe output name")
    files["MANIFEST.sha256"]=("".join(f"{sha(files[x][0])}  {x}\n" for x in sorted(files)).encode(),0o644)
    require(not a.output.exists() and not a.output.is_symlink(),"output already exists")
    with a.output.open("xb") as raw:
        with gzip.GzipFile(fileobj=raw,mode="wb",filename="",mtime=0) as gz:
            with tarfile.open(fileobj=gz,mode="w|") as t:
                for name in sorted(files):
                    data,mode=files[name];add(t,"yavo-proxy-linux/"+name,data,mode)
    print(json.dumps({"status":"assembled","application_commit":a.app_commit,"archive_sha256":sha(regular(a.output,32*1024*1024)),"bytes":a.output.stat().st_size,
                      "manifest_sha256":sha(files["MANIFEST.sha256"][0]),"binaries":identities},sort_keys=True))

if __name__ == "__main__":
    p=argparse.ArgumentParser()
    for name in ("ordinary","helper","launcher","native-receipt","output"): p.add_argument("--"+name,type=Path,required=True)
    for name in ("ordinary-sha","helper-sha","launcher-sha","app-commit"):p.add_argument("--"+name,required=True)
    p.add_argument("--tls",type=Path);p.add_argument("--tls-sha");p.add_argument("--native-tls-receipt",type=Path);p.add_argument("--policy-native-receipt",type=Path);p.add_argument("--http-native-receipt",type=Path);p.add_argument("--resolver-native-receipt",type=Path);p.add_argument("--bootstrap-native-receipt",type=Path)
    build(p.parse_args())
