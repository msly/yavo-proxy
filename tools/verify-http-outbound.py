#!/usr/bin/env python3
"""Independent gate for HTTP CONNECT outbounds, bound to the tested executable."""
import argparse
import hashlib
import json
from pathlib import Path

BASE=("raw-ipv4-auth-early","raw-ipv6-noauth-cl-te","dynamic-cname-numeric-wire",
      "real-https-curl-ca","ordinary-get-head","auth407","redirect302","interim100",
      "malformed","too-long","truncated","stall")
END=("socks-and-tun-refusal","typed-socks-compatible")

def verify(binary,record,tls):
    labels=list(BASE+(("tls-wrong-ca","tls-wrong-san") if tls else ())+END)
    sha=hashlib.sha256(Path(binary).read_bytes()).hexdigest()
    assert record["status"]=="passed" and record["binary_sha256"]==sha and record["tls"] is tls
    assert record["checks"]==len(labels) and record["config_rejects"]==9+int(tls)
    rows=record["cases"]
    assert [r["label"] for r in rows]==labels and all(r["fd_before"]==r["fd_after"] for r in rows)
    by={r["label"]:r for r in rows}
    assert all(r["actual_tls"] is tls and r["close_notify"] is tls and r["bytes"]==[16769,12987] for r in rows[:3])
    assert rows[2]["dynamic"] is True
    assert by["real-https-curl-ca"]["actual_curl"]==[0,60] and by["real-https-curl-ca"]["verified_origin_requests"]==1
    assert (by["ordinary-get-head"].get("tls_forward_explicitly_rejected") is True if tls else by["ordinary-get-head"]["curl_get_head"] is True)
    assert all(by[k]["no_fallback"] is True for k in labels[5:-2])
    assert {r["label"] for r in rows if r.get("recovered")}=={"auth407","stall"}
    if tls: assert all(by[k]["zero_http"] is True for k in ("tls-wrong-ca","tls-wrong-san"))
    for k in ("socks_rep7","tun_refused","no_hop_or_target_dial"):assert rows[-2][k] is True
    assert rows[-1]["typed_socks_actual"] is True
    return {"status":"passed","binary_sha256":sha,"tls":tls,"checks":len(labels),"config_rejects":9+int(tls),
            "inventory_sha256":hashlib.sha256(json.dumps(labels,separators=(",",":")).encode()).hexdigest()}

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("binary",type=Path);p.add_argument("receipt",type=Path);p.add_argument("--tls",action="store_true")
    a=p.parse_args();print(json.dumps(verify(a.binary,json.loads(a.receipt.read_text()),a.tls),sort_keys=True))
