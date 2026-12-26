#!/usr/bin/env python3
"""Validate exact previously frozen TLS cases on the portable binary only.
The separate installed glibc TLS ASan gate remains independent."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("previous_gate",ROOT/"tools/verify-tls-receipts.py")
gate=importlib.util.module_from_spec(spec);spec.loader.exec_module(gate)
def main(a):
    build=json.loads((a.work/"portable-tls-build.json").read_text())
    binary=a.work/"yavo-proxy-tls"
    h=hashlib.sha256(binary.read_bytes()).hexdigest()
    gate.require(build["status"]=="built" and build["binary_sha256"]==h and build["static_musl"] is True,"build identity mismatch")
    cases={};raw={}
    for suite,(_,_,count) in gate.SPECS.items():
        data=(a.evidence/(suite+".json")).read_bytes();r=json.loads(data)
        gate.require(r["status"]=="passed" and r["checks"]==count and r["binary_sha256"]==h,"suite identity mismatch: "+suite)
        cases[suite]=r["cases"];raw[suite]=hashlib.sha256(data).hexdigest()
    gate.validate_cases(cases)
    extra=(a.evidence/"tls_udp_external_reject.json").read_bytes();r=json.loads(extra)
    gate.require(r["status"]=="passed" and r["checks"]==1 and r["binary_sha256"]==h and
            r["cases"]==["explicit ordinary external UDP rejected before TLS trust read, bind or upstream"],"external UDP rejection drift")
    raw["tls_udp_external_reject"]=hashlib.sha256(extra).hexdigest()
    result={"status":"passed","checks":gate.COUNT+1,"profile":"source-built static musl release only",
            "application_commit":build["application_commit"],"binary_sha256":h,"case_inventory_sha256":gate.CASE_SHA256,
            "raw_receipt_sha256":raw,"sanitizer":"not a musl ASan build; separate ordinary TLS sanitizer gate uses installed compatible OpenSSL"}
    (a.evidence/"portable-tls-gate.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--work",type=Path,required=True);p.add_argument("--evidence",type=Path,required=True);main(p.parse_args())
