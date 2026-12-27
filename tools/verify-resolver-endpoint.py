#!/usr/bin/env python3
"""Exact separate P37 DNS resolver address gate for any tested executable."""
import argparse
import hashlib
import json
from pathlib import Path

INVENTORY=("default-exact","stub-exact-http","stub-exact-socks","local-v6-resolver-v4-target",
           "stub-v4-resolver-v6-target","stub-policy-cname","v6-resolver-policy-cname",
           "stub-stall-recovery","resolver-not-application-target","stub-truncated")

def verify(binary,record):
    identity=hashlib.sha256(Path(binary).read_bytes()).hexdigest()
    assert record["status"]=="passed" and record["binary_sha256"]==identity
    rows=record["cases"]
    assert record["checks"]==len(INVENTORY) and record["config_rejects"]==13
    assert [r["label"] for r in rows]==list(INVENTORY)
    assert [r["resolver_ip"] for r in rows]==["127.0.0.1","127.0.0.53","127.0.0.53","::1","127.0.0.53","127.0.0.53","::1","127.0.0.53","127.0.0.53","127.0.0.53"]
    assert [r["query_type"] for r in rows]==[1,1,1,1,28,1,1,1,1,1]
    assert all(r["closed"] is True and r["zero_unselected_dials"] is True and r["fd_before"]==r["fd_after"] and 1<=r["resolver_port"]<=65535 for r in rows)
    assert [r["label"] for r in rows if r["recovered"]]==["stub-stall-recovery"]
    assert rows[4]["actual_bound"][0]=="::1" and 1<=rows[4]["actual_bound"][1]<=65535
    return dict(status="passed",binary_sha256=identity,checks=len(INVENTORY),config_rejects=13,
        inventory_sha256=hashlib.sha256(json.dumps(INVENTORY,separators=(",",":")).encode()).hexdigest())

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("binary",type=Path);p.add_argument("receipt",type=Path);a=p.parse_args()
    print(json.dumps(verify(a.binary,json.loads(a.receipt.read_text())),sort_keys=True))
