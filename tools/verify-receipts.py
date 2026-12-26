#!/usr/bin/env python3
"""Gate successful test receipts. Presence alone does not count as passing."""
import argparse
import hashlib
import json
from pathlib import Path

COUNTS = {
    "loopback": 21, "socks5_loopback": 30, "config_loopback": 45,
    "pressure_loopback": 9, "admission_loopback": 9, "udp_loopback": 7,
    "https_loopback": 6, "routes_loopback": 10, "sessions_loopback": 10,
    "host_aliases_loopback": 10, "http_forward_loopback": 9,
    "dns_loopback": 10, "endpoints_loopback": 7, "auth_loopback": 7, "ipv6_loopback": 12, "dns6_loopback": 9, "udp_v2_loopback": 9, "inbounds_loopback": 7, "outbounds_loopback": 6, "tls_config_reject": 1, "route_rules_loopback": 5,
}
# Exact ordered case names, derived from the verified P19 Release
# receipts at a83b22fe8b9f0bec86c959b3f43154e36f8cff1d. Counts alone
# cannot tell whether a previous case was replaced or renamed.
BASE_CASE_INVENTORY_SHA256 = "29887e473bcfb53f1194350a4f9ba1f8f8bf918c6b4ea134f8d06768b78f614b"
NEW_CASE_INVENTORY_SHA256 = "c184d3b5b4dd7e5c8e218ef929e79ea044728cc4f084762e8e4e51b0b635f6be"
P21_CASE_INVENTORY_SHA256 = "f24b7141cd77dbd3439b4390017f041cf0d3b53be5f88daa3efa421bd431d231"
TLS_REJECT_SHA256 = "68f6e949fb2d8a0e22b119d5118708dc595f57af1e9b27f9afc55509c564edd3"
P23_CASE_INVENTORY_SHA256 = "398cf252befa6a34b1fafb52ca9dc94d365c6bc1c2bd050e72730f76fe396c68"
RULE_CASE_SHA256 = "8e790c81dbbf7a7464731e569ea0a4134db3ad58e9d2dcc7bca95f9fd3a7439f"
CASE_INVENTORY_SHA256 = "f731162da0b33d9f6557df4ce43dcaf3da1cd9591b08ca2d13ada6f98c94a2be"
EXTRACTED_BASE_SUITES = ("dns6_loopback", "udp_v2_loopback", "inbounds_loopback")
EXTRACTED_SUITES = (*EXTRACTED_BASE_SUITES, "outbounds_loopback", "tls_config_reject", "route_rules_loopback")
EXTRACTED_BASE_CASE_SHA256 = "e4e52ae88be5ee929d659b7daa0b00714bc7119c713f10f9765bb903ddc95b99"
P21_EXTRACTED_CASE_SHA256 = "f0d151b42693764f7ffd828d55a99687c153584657ab9a379ec83fb592a1c5eb"
P23_EXTRACTED_CASE_SHA256 = "82f1a868b0267daeb25e7335982af805f1cde0ee703e05003a0e21bd95e9ddb5"
EXTRACTED_CASE_SHA256 = "2277276108568aa2127fe50ac25f645905f7a29eb5e3111529a0354a0e967ff0"

def inventory_sha256(cases):
    return hashlib.sha256(json.dumps(cases, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()

def verify_extracted(cases):
    require(set(cases) == set(EXTRACTED_SUITES) and
            all(len(cases[name]) == COUNTS[name] for name in EXTRACTED_SUITES) and
            inventory_sha256({k:cases[k] for k in EXTRACTED_BASE_SUITES}) == EXTRACTED_BASE_CASE_SHA256 and
            inventory_sha256({"outbounds_loopback":cases["outbounds_loopback"]}) == NEW_CASE_INVENTORY_SHA256 and
            inventory_sha256({k:v for k,v in cases.items() if k not in ("tls_config_reject","route_rules_loopback")}) == P21_EXTRACTED_CASE_SHA256 and
            inventory_sha256({"tls_config_reject":cases["tls_config_reject"]}) == TLS_REJECT_SHA256 and
            inventory_sha256({k:v for k,v in cases.items() if k!="route_rules_loopback"}) == P23_EXTRACTED_CASE_SHA256 and
            inventory_sha256({"route_rules_loopback":cases["route_rules_loopback"]}) == RULE_CASE_SHA256 and
            inventory_sha256(cases) == EXTRACTED_CASE_SHA256,
            "extracted integration case inventory drift")
    return sum(len(v) for v in cases.values())

NATIVE = {"app:" + name + "_test.yv" for name in (
    "protocol", "socks5", "config", "relay", "udp_assoc", "routes",
    "session_policy", "host_alias", "http_forward", "dns", "endpoint", "auth", "ip6", "dns6", "udp_v2", "inbounds", "outbounds", "route_rules", "udp_external",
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
        case_lists = {}
        total = 0
        for suite, count in COUNTS.items():
            r = json.loads((evidence / f"{profile}-{suite}.json").read_text())
            require(r["status"] == "passed" and r["checks"] == len(r["cases"])
                    and r["checks"] == count and len(set(r["cases"])) == r["checks"] and all(isinstance(name, str) for name in r["cases"]),
                    f"{profile}/{suite}: incomplete or failed")
            if suite in ("tls_config_reject","route_rules_loopback") and profile == "release":
                require(r["binary_sha256"] == (evidence / "tested-release-sha256.txt").read_text().strip(),
                        "ordinary selected exact gate wrong binary")
            if suite in ("loopback", "socks5_loopback"):
                require(r["curl_available"] is True, f"{profile}/{suite}: curl missing")
            names = {(suite, name) for name in r["cases"]}
            inventory.update(names)
            case_lists[suite] = r["cases"]
            total += r["checks"]
        require(len(inventory) == total and total == sum(COUNTS.values()), "duplicate or incomplete case")
        require(inventory_sha256({k:v for k,v in case_lists.items() if k not in ("outbounds_loopback","tls_config_reject","route_rules_loopback")}) == BASE_CASE_INVENTORY_SHA256 and
                inventory_sha256({"outbounds_loopback":case_lists["outbounds_loopback"]}) == NEW_CASE_INVENTORY_SHA256 and
                inventory_sha256({k:v for k,v in case_lists.items() if k not in ("tls_config_reject","route_rules_loopback")}) == P21_CASE_INVENTORY_SHA256 and
                inventory_sha256({"tls_config_reject":case_lists["tls_config_reject"]}) == TLS_REJECT_SHA256 and
                inventory_sha256({k:v for k,v in case_lists.items() if k!="route_rules_loopback"}) == P23_CASE_INVENTORY_SHA256 and
                inventory_sha256({"route_rules_loopback":case_lists["route_rules_loopback"]}) == RULE_CASE_SHA256 and
                inventory_sha256(case_lists) == CASE_INVENTORY_SHA256, f"{profile}: case names or order drift")
        result[profile] = total
    return {"status": "passed", "native": len(NATIVE), "profiles": result,
            "case_inventory_sha256": CASE_INVENTORY_SHA256}

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("evidence", type=Path)
    p.add_argument("profiles", nargs="+", choices=("debug", "release"))
    a = p.parse_args()
    print(json.dumps(check(a.evidence, a.profiles), sort_keys=True))
