"""Actual cc1 receipt parser controls; replay original artifact independently."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import zipfile
import hashlib
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("native_builder",ROOT/"tools/build-native-tls-candidate.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
zig="/own/locked/zig";src="/own/target-probe.c";profile="windows-x86_64"
features=" ".join("-target-feature -"+f for f in ("avx","avx2","avx512f","avx512vl","bmi2"))
positive=f'"{zig}" -cc1 -triple x86_64-unknown-windows-gnu -target-cpu x86-64 {features} {src}\nclang -cc1 version 22.1.8 based upon LLVM 22.1.8 default target x86_64-linux-musl\n'
assert m.actual_target_probe(positive,zig,src,profile)[0]["cpu"]=="x86-64"
bad=[
 ("wrong CPU",positive.replace("x86-64","native")),
 ("wrong triple",positive.replace("x86_64-unknown-windows-gnu","x86_64-unknown-linux-gnu")),
 ("missing actual invocation",positive.splitlines()[1]),
 ("missing source",positive.replace(src,"/own/wrong.c")),
 ("wrong executable",positive.replace(zig,"/other/zig")),
 ("conflicting CPU",positive.replace("-target-cpu x86-64","-target-cpu x86-64 -target-cpu native")),
 ("enabled AVX",positive.replace("-target-feature -avx ","-target-feature +avx ")),
 ("two real invocations",positive+positive),
]
for label,text in bad:
    try:m.actual_target_probe(text,zig,src,profile)
    except ValueError:pass
    else:raise AssertionError("incorrectly accepted "+label)
p=argparse.ArgumentParser();p.add_argument("--actual-archive",type=Path);a=p.parse_args()
d={"synthetic_positive":1,"synthetic_negative":len(bad),"actual_replayed":False}
if a.actual_archive:
    # Exact preserved API-digest-verified artifact, no extracted file writes.
    assert hashlib.sha256(a.actual_archive.read_bytes()).hexdigest()=="da6cdbe7fdb5837feb928799117e98cc483d79acfefa5079dbff8748a4b6ca3d"
    with tarfile.open(a.actual_archive,"r:gz") as tar:
        raw=tar.extractfile("coff-failed-evidence.zip").read()
    assert hashlib.sha256(raw).hexdigest()=="68548b5272f165cbdab0878ddaca98f3a712d3b628c29d45fb72eaa842d5b694"
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        log=z.read("evidence/target-probe.stderr");commands=json.loads(z.read("evidence/commands.json"))
    assert hashlib.sha256(log).hexdigest()=="f7c0c9d8dcca54a2f75fa949855df75f092a9a8c49b95328c394bac1228fbfd0"
    record=next(x for x in commands if x["name"]=="target-probe")
    args=record["argv"];assert record["exit_code"]==0
    rows=m.actual_target_probe(log.decode("utf-8"),args[0],args[args.index("-c")+1],profile)
    d.update(actual_replayed=True,original_compiler_exit=record["exit_code"],observed=rows)
print(json.dumps(d,sort_keys=True))
