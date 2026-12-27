#!/usr/bin/env python3
"""Verify the separately added P35 gate without changing old inventories."""
import argparse
import hashlib
import json
from pathlib import Path

ACTIONS=("numeric","direct","cname","mixed","rebind","other-owner","cycle","missing-terminal",
         "bad-pointer","too-many","cname-mixed","cname-conflict","stall","private-denied",
         "unknown","wrong-port","listener-self","upstream-self","exact-priority","exact-conflict",
         "private-dns-denied","wildcard","ordered-denial")

def verify(binary,record,tls):
    expected=list(ACTIONS)+([] if tls else ["curl-http-forward-get-head"])
    identity=hashlib.sha256(Path(binary).read_bytes()).hexdigest()
    assert record["status"]=="passed" and record["binary_sha256"]==identity and record["tls"] is tls
    assert record["checks"]==len(expected) and record["config_rejects"]==10
    assert [row["action"] for row in record["cases"]]==expected
    assert all(row["tls"] is tls and row["fd_before"]==row["fd_after"] for row in record["cases"])
    assert all(row["protocol"] in ("http","socks5") for row in record["cases"])
    assert {r["action"] for r in record["cases"] if r.get("recovered")}=={"stall","cname-mixed"}
    return {"status":"passed","binary_sha256":identity,"tls":tls,"checks":len(expected),"config_rejects":10,
            "case_inventory_sha256":hashlib.sha256(json.dumps(expected,separators=(",",":")).encode()).hexdigest()}

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("binary",type=Path);p.add_argument("receipt",type=Path);p.add_argument("--tls",action="store_true")
    a=p.parse_args();print(json.dumps(verify(a.binary,json.loads(a.receipt.read_text()),a.tls),sort_keys=True))
