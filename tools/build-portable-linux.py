#!/usr/bin/env python3
"""Build the owner-use GNU/Linux release with a locked baseline CPU.

The ordinary user-facing compiler's native build semantics remain unchanged.
This distribution recipe uses its supported emit-c command, the matching
pinned runtime, and the existing driver flags plus an explicit GNU target.
There is no edit, optimizer rewrite, new dependency, or arbitrary user flag.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess

from portable_elf import parse_needed

ROOT = Path(__file__).resolve().parents[1]
PIN = "bd761b564bec48729dc22a3157fea4eb7ac9fa0b"
ZIG_SHA = "58959f01285c05a74276f09327b551d42ed6006bf325a78dc661a024e314987b"
RUNTIME_SHA = "ca35932c374febb0e5653a0d4bd7ce9a1a5cdd0e2794d481c1116d9b886042c9"
TARGET = "x86_64-linux-gnu"
FLAGS = ["-std=c17", "-fno-strict-aliasing", "-target", TARGET, "-O2", "-s"]


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def command(*args):
    return subprocess.check_output([str(x) for x in args], text=True).strip()


def git(root, *args):
    return command("git", "-C", root, *args)


def run(args, name, evidence, cwd=ROOT):
    p = subprocess.run([str(x) for x in args], cwd=cwd, capture_output=True, timeout=180)
    (evidence / f"{name}.stdout").write_bytes(p.stdout)
    (evidence / f"{name}.stderr").write_bytes(p.stderr)
    require(p.returncode == 0, f"{name} failed (exit {p.returncode}); see original receipt")
    return p


def actual_cpu(log, source):
    """Inspect the actual successful -v clang invocation, not a dry-run."""
    rows = []
    for line in log.splitlines():
        if "-cc1" not in line:
            continue
        t = shlex.split(line)
        if "-cc1" not in t or str(source) not in t:
            continue
        require("-target-cpu" in t and "-triple" in t, "compiler target evidence missing")
        features = {t[i + 1] for i, x in enumerate(t[:-1]) if x == "-target-feature"}
        cpu, triple = t[t.index("-target-cpu") + 1], t[t.index("-triple") + 1]
        require(cpu == "x86-64" and triple.startswith("x86_64-") and "-gnu2.31." in triple,
                "unexpected GNU baseline target")
        require(all("-" + f in features and "+" + f not in features
                    for f in ("avx", "avx2", "avx512f", "avx512vl", "bmi2")),
                "unexpected CPU feature policy in actual backend")
        rows.append({"cpu": cpu, "triple": triple, "features_sha256":
                     hashlib.sha256("\n".join(sorted(features)).encode()).hexdigest(),
                     "avx_avx2_avx512_bmi2_disabled": True})
    require(rows, "no actual generated C compiler invocation in verbose log")
    return rows


# A targeted ISA scan of the linked app's executable disassembly. This
# intentionally does not claim exhaustive machine-code proof or inspect
# whatever dynamic system libc a future user's machine provides.
POST_BASELINE = set("""
addsubps addsubpd haddps haddpd hsubps hsubpd lddqu movddup movshdup movsldup
pshufb palignr phaddw phaddd phaddsw phsubw phsubd phsubsw pmaddubsw pmulhrsw
psignb psignw psignd pabsb pabsw pabsd
blendps blendpd blendvps blendvpd pblendw pblendvb ptest pmuldq pmulld packusdw
pinsrb pinsrd pinsrq pextrb pextrd pextrq extractps insertps roundps roundpd roundss roundsd dpps dppd
mpsadbw phminposuw pminsb pminsd pminuw pminud pmaxsb pmaxsd pmaxuw pmaxud pcmpeqq movntdqa
pcmpgtq pcmpestri pcmpestrm pcmpistri pcmpistrm crc32 popcnt
andn bextr blsi blsmsk blsr bzhi mulx pdep pext rorx sarx shlx shrx
aesenc aesenclast aesdec aesdeclast aesimc aeskeygenassist pclmulqdq rdrand rdseed
adcx adox sha1rnds4 sha1nexte sha1msg1 sha1msg2 sha256rnds2 sha256msg1 sha256msg2
""".split())
# These REP-prefixed aliases retain pre-BMI machine encodings (BSF/BSR);
# record their occurrence separately, never treat a string match as
# proof that unguarded BMI instructions are supported.
ALIASES = {"tzcnt", "lzcnt"}


def inspect_binary(binary, evidence):
    dis = run(["objdump", "-d", "-M", "intel", "--no-show-raw-insn", binary],
              "portable-disassembly", evidence).stdout.decode()
    instructions, vector, extras, aliases = 0, [], [], {}
    for line in dis.splitlines():
        m = re.match(r"^\s*([0-9a-f]+):\s+([a-z][a-z0-9.]*)\s*(.*)$", line)
        if not m:
            continue
        instructions += 1
        position, mnemonic, operands = m.groups()
        if (mnemonic.startswith("v") and mnemonic not in ("verr", "verw") or
                re.search(r"\b(?:ymm|zmm)[0-9]+\b|\{k[0-7]\}|\bk[0-7]\b", operands)):
            vector.append((position, mnemonic))
        if mnemonic in POST_BASELINE or mnemonic.startswith(("pmovsx", "pmovzx")):
            extras.append((position, mnemonic))
        if mnemonic in ALIASES:
            aliases[mnemonic] = aliases.get(mnemonic, 0) + 1
    require(instructions > 0, "no executable disassembly scanned")
    report = {"instructions": instructions, "avx_or_evex_vector_hits": vector,
              "known_post_sse2_instruction_hits": extras, "legacy_encoding_aliases_observed": aliases,
              "scope":"targeted linked executable disassembly scan, not exhaustive ISA or system libc proof"}
    (evidence / "portable-isa-scan.json").write_text(json.dumps(report, sort_keys=True, indent=2)+"\n")
    require(not vector and not extras, "non-baseline instruction candidates; see actual scan")
    elf = run(["readelf", "-h", "-l", "-d", "-S", "--version-info", binary],
              "portable-elf", evidence).stdout.decode()
    require("Advanced Micro Devices X86-64" in elf and
            "[Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]" in elf,
            "unexpected ELF target or interpreter")
    require(" .symtab " not in elf, "expected stripped release")
    needed = parse_needed(elf)
    versions = sorted(set(re.findall(r"\bGLIBC_(\d+\.\d+(?:\.\d+)?)\b", elf)),
                      key=lambda v: tuple(map(int, v.split("."))))
    require(versions and tuple(map(int, versions[-1].split("."))) <= (2,31), "symbol exceeds GNU target baseline")
    return report, versions, needed


def main(a):
    require(git(a.compiler_source, "rev-parse", "HEAD") == PIN and
            not git(a.compiler_source, "status", "--porcelain", "--untracked-files=no"),
            "incorrect pinned compiler source")
    require(sha(a.zig) == ZIG_SHA and command(a.zig, "version") == "0.17.1", "incorrect locked Zig")
    require(not os.environ.get("YAVO_ALLOC_CHECK"), "unexpected allocation instrumentation in distribution release")
    commit = git(ROOT, "rev-parse", "HEAD")
    tree = git(ROOT, "rev-parse", "HEAD^{tree}")
    require(not git(ROOT, "status", "--porcelain", "--untracked-files=no"), "dirty distribution source")
    header_source = a.compiler_source/"compiler/runtime/yavo_rt.h"
    runtime_embedded = (a.compiler_source/"selfhost/runtime_source.yv").read_text()
    m = re.search(r'pub fn runtimeDigest\(\) -> str of static \{ return "([0-9a-f]{64})" \}', runtime_embedded)
    require(m and m.group(1) == sha(header_source) == RUNTIME_SHA, "runtime header and embedded identity differ")
    require(a.output.parent.is_dir() and not a.output.parent.is_symlink() and
            not a.output.exists() and not a.output.is_symlink(), "release output must be new")
    a.work.mkdir(mode=0o700, parents=False, exist_ok=False)
    require(a.evidence.is_dir() and not a.evidence.is_symlink(), "missing private evidence directory")
    c_source = a.work/"program.c"
    header = a.work/"yavo_rt.h"
    # This is the same ordinary input and generator path as the old release
    # command. The original CLI owns source safety and refuses overwrite.
    run([a.compiler, "emit-c", "app/main.yv", "-o", c_source], "portable-emit", a.evidence)
    require(c_source.is_file() and not c_source.is_symlink() and
            c_source.read_bytes().startswith(b"/* Generated by Yavo selfhost") and
            b'#include "yavo_rt.h"' in c_source.read_bytes(), "unexpected actual generated C")
    c_sha = sha(c_source)
    shutil.copyfile(header_source, header)
    require(sha(header) == RUNTIME_SHA, "runtime header drift")
    executable = a.work/"program"
    # The old ordinary Release flags in driver.zigCompileArgs, plus only the
    # explicit GNU target; -v records the actual clang CPU features.
    p = run([a.zig, "cc", "-v", *FLAGS, "-I", a.work, c_source, "-o", executable],
            "portable-release-cc", a.evidence)
    cpu_rows = actual_cpu(p.stderr.decode(errors="strict"), c_source)
    require(sha(c_source) == c_sha and sha(header) == RUNTIME_SHA, "generated input changed during linking")
    require(executable.is_file() and not executable.is_symlink(), "missing release program")
    isa, glibc, needed = inspect_binary(executable, a.evidence)
    result = executable.read_bytes()
    require(0 < len(result) <= 32*1024*1024, "release product size is not bounded")
    created = False
    try:
        with a.output.open("xb") as f:
            created = True
            require(f.write(result) == len(result), "incomplete release output")
        a.output.chmod(0o755)
        require(sha(a.output)==sha(executable), "release output identity mismatch")
    except BaseException:
        if created:
            a.output.unlink()
        raise
    receipt = {"status":"built","application_commit":commit,"application_tree":tree,
               "compiler_commit":PIN,"compiler_tree":git(a.compiler_source,"rev-parse","HEAD^{tree}"),
               "compiler_sha256":sha(a.compiler),"zig_sha256":sha(a.zig),"zig_version":"0.17.1",
               "runtime_header_sha256":RUNTIME_SHA,"generated_c_sha256":c_sha,
               "emit_command":["yavo","emit-c","app/main.yv","-o","$WORK/program.c"],
               "link_command":["zig","cc","-v",*FLAGS,"-I","$WORK","$WORK/program.c","-o","$WORK/program"],
               "target":TARGET,"cpu_policy":"x86-64 baseline (actual successful compiler invocation)",
               "actual_cpu":cpu_rows,"isa_scan":isa,"glibc_symbol_versions":glibc,
               "elf_needed":needed,
               "binary_sha256":sha(a.output),"binary_bytes":a.output.stat().st_size,
               "scope":"distribution release only; ordinary local build and native project Debug unchanged"}
    (a.evidence/"portable-release-build.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
    print(json.dumps(receipt,sort_keys=True))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("compiler","compiler-source","zig","work","evidence","output"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    for name in vars(a):setattr(a,name,getattr(a,name).absolute())
    main(a)
