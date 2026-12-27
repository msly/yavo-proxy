#!/usr/bin/env python3
"""Package only a successfully tested Linux x86-64 Release binary; never build."""
import argparse
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import tarfile

from portable_elf import parse_needed

PIN = "bd761b564bec48729dc22a3157fea4eb7ac9fa0b"
ROOT = Path(__file__).resolve().parents[1]

def command(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, text=True).strip()

def git(repo, *args):
    return command("git", "-C", str(repo), *args)

def require(condition, message):
    if not condition:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def read_file(path):
    require(path.is_file() and not path.is_symlink(), f"not a regular input: {path.name}")
    return path.read_bytes()

def add_tar(t, name, data, mode):
    entry = tarfile.TarInfo(name)
    entry.size, entry.mode, entry.mtime = len(data), mode, 0
    entry.uid = entry.gid = 0
    t.addfile(entry, io.BytesIO(data))

def build(a):
    require(platform.system() == "Linux" and platform.machine() == "x86_64", "Linux x86-64 only")
    require(git(a.compiler_source, "rev-parse", "HEAD") == PIN, "incorrect compiler source")
    require(not git(a.compiler_source, "status", "--porcelain", "--untracked-files=no"),
            "compiler tracked inputs modified")
    compiler_tree = git(a.compiler_source, "rev-parse", "HEAD^{tree}")
    app_commit = git(ROOT, "rev-parse", a.tested_app_commit + "^{commit}")
    require(app_commit == a.tested_app_commit, "full exact tested commit required")
    require(not git(ROOT, "diff", app_commit, "--", "app", "tests", "yavo.json"),
            "tested app or tests differ")
    require(not git(ROOT, "status", "--porcelain", "--", "app", "tests", "yavo.json"),
            "modified test/source inputs")
    require(not git(ROOT, "status", "--porcelain", "--untracked-files=no"), "commit packaging recipe first")
    spec = importlib.util.spec_from_file_location("gate", ROOT / "tools/verify-receipts.py")
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    result = gate.check(a.evidence, ["release"])
    data = read_file(a.binary)
    require(0 < len(data) <= 32 * 1024 * 1024, "invalid binary size")
    require(stat.S_IMODE(a.binary.stat().st_mode) == 0o755, "unexpected executable mode")
    bin_hash = sha(data)
    require((a.evidence / "tested-release-sha256.txt").read_text().strip() == bin_hash,
            "binary differs from successful test run")
    require(data[:6] == b"\x7fELF\x02\x01" and int.from_bytes(data[18:20], "little") == 62,
            "not little-endian x86-64 ELF")
    headers = command("readelf", "-l", str(a.binary))
    require("[Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]" in headers,
            "unexpected ELF interpreter")
    needed = parse_needed(command("readelf", "-d", str(a.binary)))
    versions = sorted(set(re.findall(r"\bGLIBC_(\d+\.\d+(?:\.\d+)?)\b",
                                    command("readelf", "--version-info", str(a.binary)))),
                      key=lambda x: tuple(map(int, x.split("."))))
    require(versions, "missing GLIBC symbol versions")
    require(sha(read_file(a.binary)) == bin_hash, "binary changed during inspection")
    compiler_sha, zig_sha = sha(read_file(a.compiler)), sha(read_file(a.zig))
    require((a.evidence / "compiler-sha256.txt").read_text().strip() == compiler_sha,
            "compiler receipt mismatch")
    require((a.evidence / "zig-sha256.txt").read_text().strip() == zig_sha,
            "Zig receipt mismatch")
    lock = subprocess.check_output(["git", "-C", str(a.compiler_source), "show", "HEAD:compiler/toolchain.lock"])
    version = re.search(rb"(?m)^zig_version = ([^\r\n ]+)$", lock).group(1).decode()
    require(command(str(a.zig), "version") == version, "wrong Zig version")
    app_tree = git(ROOT, "rev-parse", app_commit + "^{tree}")
    portable = json.loads((a.evidence / "portable-release-build.json").read_text())
    require(portable["status"] == "built" and portable["application_commit"] == app_commit and
            portable["application_tree"] == app_tree and portable["compiler_commit"] == PIN and
            portable["compiler_tree"] == compiler_tree and portable["compiler_sha256"] == compiler_sha and
            portable["zig_sha256"] == zig_sha and portable["zig_version"] == version and
            portable["binary_sha256"] == bin_hash and portable["binary_bytes"] == len(data) and
            portable["runtime_header_sha256"] == sha(read_file(a.compiler_source/"compiler/runtime/yavo_rt.h")) and
            portable["target"] == "x86_64-linux-gnu" and portable["actual_cpu"] and
            all(row["cpu"] == "x86-64" and row["avx_avx2_avx512_bmi2_disabled"] for row in portable["actual_cpu"]) and
            portable["isa_scan"]["instructions"] > 0 and not portable["isa_scan"]["avx_or_evex_vector_hits"] and
            not portable["isa_scan"]["known_post_sse2_instruction_hits"] and portable["glibc_symbol_versions"] == versions and
            portable["elf_needed"] == needed,
            "missing or inconsistent actual portable release build evidence")
    from importlib import import_module
    new_gate = import_module("verify-target-policy").verify(a.binary,json.loads((a.evidence/"release-target-policy.json").read_text()),False)
    require(new_gate == json.loads((a.evidence/"release-target-policy-gate.json").read_text()),"target policy gate mismatch")
    http_gate = import_module("verify-http-outbound").verify(a.binary,json.loads((a.evidence/"release-http-outbound.json").read_text()),False)
    require(http_gate == json.loads((a.evidence/"release-http-outbound-gate.json").read_text()),"HTTP outbound gate mismatch")
    resolver_gate=import_module("verify-resolver-endpoint").verify(a.binary,json.loads((a.evidence/"release-resolver-endpoint.json").read_text()))
    require(resolver_gate==json.loads((a.evidence/"release-resolver-endpoint-gate.json").read_text()),"resolver endpoint gate mismatch")
    bootstrap_gate=import_module("verify-bootstrap").verify(a.binary,json.loads((a.evidence/"release-bootstrap.json").read_text()))
    require(bootstrap_gate==json.loads((a.evidence/"release-bootstrap-gate.json").read_text()),"bootstrap gate mismatch")
    recipe_commit = git(ROOT, "rev-parse", "HEAD")
    manifest = {
        "schema": 1, "kind": "tested candidate, not a formal release",
        "platform": "linux-x86_64-glibc", "profile": "release",
        "tested_app_commit": app_commit, "tested_app_tree": app_tree,
        "packaging_commit": recipe_commit, "packaging_tree": git(ROOT, "rev-parse", "HEAD^{tree}"),
        "compiler_commit": PIN, "compiler_tree": compiler_tree,
        "compiler_sha256": compiler_sha, "compiler_version": command(str(a.compiler), "--version"),
        "zig_version": version, "zig_sha256": zig_sha, "toolchain_lock_sha256": sha(lock),
        "binary_sha256": bin_hash, "binary_bytes": len(data), "binary_mode": "0755",
        "elf_interpreter": "/lib64/ld-linux-x86-64.so.2", "elf_needed": needed,
        "highest_observed_glibc_symbol": versions[-1],
        "packaging_host_glibc": os.confstr("CS_GNU_LIBC_VERSION"),
        "minimum_distribution_tested": False, "tests": result,
        "portable_release_build": portable, "target_policy": new_gate, "http_outbound": http_gate, "resolver_endpoint":resolver_gate,"bootstrap":bootstrap_gate,
        "license_note": "Yavo Apache-2.0 license retained; proxy independent license not specified.",
    }
    files = {
        "yavo-proxy": (data, 0o755),
        "README.md": (read_file(ROOT / "QUICKSTART.md"), 0o644),
        "REFERENCE.md": (read_file(ROOT / "README.md"), 0o644),
        "LICENSE-YAVO.txt": (subprocess.check_output(["git", "-C", str(a.compiler_source), "show", "HEAD:LICENSE"]), 0o644),
        "LICENSE-NOTICE.txt": (read_file(ROOT / "LICENSE-NOTICE.txt"), 0o644),
        "config-v1.json": (read_file(ROOT / "configs/v1.json"), 0o644),
        "config-v2.json": (read_file(ROOT / "configs/v2.json"), 0o644),
        "config-inbounds.json": (read_file(ROOT / "configs/inbounds.json"), 0o644),
        "config-outbounds.json": (read_file(ROOT / "configs/outbounds.json"), 0o644),
        "config-target-policy.json": (read_file(ROOT / "configs/target-policy.json"), 0o644),
        "config-http-outbounds.json": (read_file(ROOT / "configs/http-outbounds.json"), 0o644),
        "config-resolver-endpoint.json": (read_file(ROOT / "configs/resolver-endpoint.json"), 0o644),
        "config-daily-direct.json": (read_file(ROOT / "configs/daily-direct.json"),0o644),
        "config-daily-tls-upstream.json": (read_file(ROOT / "configs/daily-tls-upstream.json"),0o644),
        "toolchain.lock": (lock, 0o644),
        "BUILD-INFO.json": ((json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode(), 0o644),
    }
    if "NOTICE" in git(a.compiler_source, "ls-files", "NOTICE").splitlines():
        files["NOTICE-YAVO.txt"] = (subprocess.check_output(["git", "-C", str(a.compiler_source), "show", "HEAD:NOTICE"]), 0o644)
    files["SHA256SUMS"] = ("".join(f"{sha(files[n][0])}  {n}\n" for n in sorted(files)).encode(), 0o644)
    name = f"yavo-proxy-{recipe_commit[:12]}-linux-x86_64.tar.gz"
    archive = a.output / name
    a.output.mkdir(parents=True, exist_ok=True)
    # Exclusive new outputs: never overwrite an existing candidate file.
    checksum = a.output / "SHA256SUMS"
    require(not archive.exists() and not checksum.exists(), "package output already exists")
    with archive.open("xb") as raw:
        with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0, filename="") as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as t:
                for n in sorted(files):
                    add_tar(t, "yavo-proxy/" + n, *files[n])
    archive_hash = sha(archive.read_bytes())
    with checksum.open("x") as f:
        f.write(f"{archive_hash}  {name}\n")
    print(json.dumps({**manifest, "archive": name, "archive_sha256": archive_hash,
                      "archive_bytes": archive.stat().st_size}, indent=2, sort_keys=True))

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("binary", "compiler", "compiler-source", "zig", "evidence", "output"):
        p.add_argument("--" + arg, required=True, type=lambda s: Path(s).resolve())
    p.add_argument("--tested-app-commit", required=True)
    build(p.parse_args())
