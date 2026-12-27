#!/usr/bin/env python3
"""Verify P34 independent actual receipt, without changing earlier inventories."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tests"))
from upstream_remote_loopback import BASE_CASES,TLS_CASES

def verify(receipt,binary,tls):
    expected=TLS_CASES if tls else BASE_CASES
    h=hashlib.sha256(binary.read_bytes()).hexdigest()
    if not (receipt["status"]=="passed" and receipt["binary_sha256"]==h and
            receipt["cases"]==expected and receipt["checks"]==len(expected) and
            receipt["metrics"]["config_rejects"]==16):
        raise ValueError("P34 real upstream gate or binary identity differs")
    positive=("mixed_clear","tls4","tls6") if tls else ("plain4","plain6")
    negative=("tls_downgrade","tls_auth_status","tls_wrong_ca","tls_wrong_name") if tls else ("noauth_downgrade","unsolicited_auth","auth_status","auth_version","auth_timeout")
    for n in positive:
        e=receipt["metrics"][n]
        if not(e["dialed"] and e["authenticated"] and e["fd_after"]==e["fd_before"]):raise ValueError("successful path/FD differs")
        if n.startswith("tls") and not e["close_notify"]:raise ValueError("missing TLS close_notify")
    for n in negative:
        e=receipt["metrics"][n]
        if e["dialed"] or e["authenticated"] or e["fd_after"]!=e["fd_before"]:raise ValueError("rejection or FD differs")
        if n in ("tls_wrong_ca","tls_wrong_name") and not e["tls_rejected"]:raise ValueError("wrong trust was not refused")
        if not n.startswith("tls_wrong_") and not e["recovered"]:raise ValueError("failure recovery absent")
    return {"status":"passed","checks":len(expected),"binary_sha256":h,
            "case_sha256":hashlib.sha256(json.dumps(expected,separators=(",",":")).encode()).hexdigest()}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("binary",type=Path);p.add_argument("receipt",type=Path);p.add_argument("--tls",action="store_true")
    a=p.parse_args();print(json.dumps(verify(json.loads(a.receipt.read_bytes()),a.binary,a.tls),sort_keys=True))
