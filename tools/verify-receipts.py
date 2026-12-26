#!/usr/bin/env python3
"""Gate successful test receipts. Presence alone does not count as passing."""
import argparse
import json
from pathlib import Path

COUNTS = {
    "loopback": 21, "socks5_loopback": 30, "config_loopback": 45,
    "pressure_loopback": 9, "admission_loopback": 9, "udp_loopback": 7,
    "https_loopback": 6, "routes_loopback": 10, "sessions_loopback": 10,
    "host_aliases_loopback": 10, "http_forward_loopback": 9,
    "dns_loopback": 10, "endpoints_loopback": 7, "auth_loopback": 7, "ipv6_loopback": 12, "dns6_loopback": 9, "udp_v2_loopback": 9, "inbounds_loopback": 7,
}
NATIVE = {"app:" + name + "_test.yv" for name in (
    "protocol", "socks5", "config", "relay", "udp_assoc", "routes",
    "session_policy", "host_alias", "http_forward", "dns", "endpoint", "auth", "ip6", "dns6", "udp_v2", "inbounds",
)}

def require(condition, message):
    if not condition:
        raise ValueError(message)

def check(evidence, profiles):
    require(json.loads((evidence / "check.json").read_text())["error_count"] == 0,
            "source check failed")
    native = [json.loads(line) for line in (evidence / "native.jsonl").read_text().splitlines()]
    require(native and native[-1]["event"] == "summary", "native summary absent")
    rows = native[:-1]
    require(len(rows) == len(NATIVE), "native count changed")
    require(all(r["event"] == "case" and r["status"] == "pass" and r["code"] == 0
                and not r["out_truncated"] and not r["err_truncated"] for r in rows),
            "native test failed or truncated")
    require({r["path"] for r in rows} == NATIVE, "native inventory changed")
    require(native[-1]["total"] == native[-1]["passed"] == len(NATIVE)
            and native[-1]["failed"] == 0, "native summary failed")
    result = {}
    for profile in profiles:
        inventory = set()
        total = 0
        for suite, minimum in COUNTS.items():
            r = json.loads((evidence / f"{profile}-{suite}.json").read_text())
            require(r["status"] == "passed" and r["checks"] == len(r["cases"])
                    and r["checks"] >= minimum and len(set(r["cases"])) == r["checks"],
                    f"{profile}/{suite}: incomplete or failed")
            if suite in ("loopback", "socks5_loopback"):
                require(r["curl_available"] is True, f"{profile}/{suite}: curl missing")
            names = {(suite, name) for name in r["cases"]}
            inventory.update(names)
            total += r["checks"]
        require(len(inventory) == total, "duplicate case")
        result[profile] = total
    return {"status": "passed", "native": len(NATIVE), "profiles": result}

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("evidence", type=Path)
    p.add_argument("profiles", nargs="+", choices=("debug", "release"))
    a = p.parse_args()
    print(json.dumps(check(a.evidence, a.profiles), sort_keys=True))
