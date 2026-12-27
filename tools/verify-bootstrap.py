#!/usr/bin/env python3
"""Verify exact bootstrap startup and application transfer inventory."""
import argparse
import hashlib
import json
from pathlib import Path
LABELS=("socks-fixed","same-resolver-roles","separate-resolver-roles","http-connect-hop",
        "mixed","private-denied","target-collision","fixed-loopback","cycle","truncated","missing-terminal","stall","atomic-later-hop-failure")
def verify(binary,record,tls=False):
    sha=hashlib.sha256(Path(binary).read_bytes()).hexdigest()
    assert record["status"]=="passed" and record["binary_sha256"]==sha and record["tls"] is tls
    assert record["checks"]==len(LABELS) and record["config_rejects"]==12 and record["tun_refused"] is True and record["daily_template_offline"] is True
    rows=record["cases"];assert [r["label"] for r in rows]==list(LABELS)
    for r in rows[:4]:
        assert r["actual_sessions"]==2 and r["one_bootstrap"] is True and r["offline_zero_dns"] is True and r["chosen_numeric"]=="127.0.0.2" and r["alternate_zero_dial"] is True
        assert r["verified_tls"] is tls and r["fd_before"]==r["fd_after"]
    assert [r["role"] for r in rows[:4]]==["none","same","separate","none"]
    assert all(r["exit"]==1 and r["no_listener"] is True and r["no_hop_or_target"] is True and r["offline_zero_dns"] is True for r in rows[4:])
    assert rows[-1]["two_queries"] is True
    return dict(status="passed",tls=tls,binary_sha256=sha,checks=len(LABELS),config_rejects=12,
        inventory_sha256=hashlib.sha256(json.dumps(LABELS,separators=(",",":")).encode()).hexdigest())
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("binary",type=Path);p.add_argument("receipt",type=Path);p.add_argument("--tls",action="store_true");a=p.parse_args()
    print(json.dumps(verify(a.binary,json.loads(a.receipt.read_text()),a.tls),sort_keys=True))
