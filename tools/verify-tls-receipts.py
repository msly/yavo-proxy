#!/usr/bin/env python3
"""Bind all current TLS test suites and sanitizer results to one build."""
import argparse
import hashlib
import json
from pathlib import Path
import re

# Ordered cases derived from the actual passed P19 gate, not a replacement
# for the previous raw receipts. The TLS fixture itself remains unchanged.
SPECS = {
    "tls_upstream_loopback": ("release.json", "san.json", 17),
    "tls_dns6_loopback": ("aaaa-release.json", "aaaa-san.json", 2),
    "tls_udp_v2_reject": ("udp2-reject-release.json", "udp2-reject-san.json", 1),
    "tls_inbounds_reject": ("inbounds-reject-release.json", "inbounds-reject-san.json", 1),
    "tls_outbounds_reject": ("outbounds-reject-release.json", "outbounds-reject-san.json", 2),
    "tls_mixed_loopback": ("mixed-release.json", "mixed-san.json", 4),
    "tls_graceful_loopback": ("graceful-release.json", "graceful-san.json", 4),
    "tls_route_rules_loopback": ("rules-release.json", "rules-san.json", 2),
}
BASE_CASE_SHA256 = "db86b171719a043cec721a43834a77f59533f30c6f9019511c9448402736cc9a"
NEW_CASE_SHA256 = "307d62adb5b0a56fefde823913743ff054a362d8136d3b5ed153a96669b7ba8e"
P21_CASE_SHA256 = "c4411c6376d59d34db37918586c8e9406c31d34b6e2ebf1a774eb26358c7a8bd"
MIXED_CASE_SHA256 = "388da4a22ce045d595ce09d18209d1a6be621aad1c049f668514a30712dc7120"
P22_CASE_SHA256 = "a90683f5e998f3b90c0a8d001b30726c018f1e97096c933e317cdc48dfc53f11"
GRACEFUL_CASE_SHA256 = "ca3124486ab58ee3263feb8481e59bd648e504067606b67e403afa56c93ae184"
P23_CASE_SHA256 = "92707f62bd918bab3287be5e22ccf760430749c3a0d620799bae9b170d833c35"
RULE_CASE_SHA256 = "50b47e47bf5822dc6899518df203664b14d568913576d8130d9407d2a41ed213"
CASE_SHA256 = "2fe97720cc6c87f6aebc51f827af9a71b06fc4d1421e82db040e7463ad87cee3"
NATIVE_SIGNAL_EXPECTED = {
    "status":"passed", "cycles":32, "mask_unchanged_after_drop":True,
    "dispositions_unchanged":True, "worker_inherits_mask":True,
    "wrong_thread_rejected":True, "partial_emfile_restored":True,
}
COUNT = sum(v[2] for v in SPECS.values())


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def case_hash(cases):
    return sha(json.dumps(cases, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode())


def hash_value(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def validate_cases(cases):
    require(set(cases) == set(SPECS) and all(
        len(cases[s]) == spec[2] and len(set(cases[s])) == spec[2] and
        all(isinstance(name, str) for name in cases[s])
        for s, spec in SPECS.items()), "incomplete TLS suite inventory")
    require(case_hash({k:v for k,v in cases.items() if k not in ("tls_outbounds_reject","tls_mixed_loopback","tls_graceful_loopback","tls_route_rules_loopback")}) == BASE_CASE_SHA256 and
            case_hash({"tls_outbounds_reject":cases["tls_outbounds_reject"]}) == NEW_CASE_SHA256 and
            case_hash({k:v for k,v in cases.items() if k not in ("tls_mixed_loopback","tls_graceful_loopback","tls_route_rules_loopback")}) == P21_CASE_SHA256 and
            case_hash({"tls_mixed_loopback":cases["tls_mixed_loopback"]}) == MIXED_CASE_SHA256 and
            case_hash({k:v for k,v in cases.items() if k not in ("tls_graceful_loopback","tls_route_rules_loopback")}) == P22_CASE_SHA256 and
            case_hash({"tls_graceful_loopback":cases["tls_graceful_loopback"]}) == GRACEFUL_CASE_SHA256 and
            case_hash({k:v for k,v in cases.items() if k!="tls_route_rules_loopback"}) == P23_CASE_SHA256 and
            case_hash({"tls_route_rules_loopback":cases["tls_route_rules_loopback"]}) == RULE_CASE_SHA256 and
            case_hash(cases) == CASE_SHA256, "TLS case names or order drift")


def validate_gate(gate, build):
    require(gate["schema"] == "yavo-proxy-tls-gate/1" and gate["status"] == "passed" and
            gate["application_commit"] == build["application_commit"] and
            gate["binary_sha256"] == build["binary_sha256"] and
            gate["binary_bytes"] == build["binary_bytes"] and
            gate["dependency_lock_sha256"] == build["input_dependency_lock_sha256"] and
            gate["profiles"] == {"release": COUNT, "san": COUNT} and gate["checks"] == COUNT,
            "complete TLS gate does not match build")
    cases = gate["suite_cases"]
    validate_cases(cases)
    expected_flat = [f"{suite}: {case}" for suite in SPECS for case in cases[suite]]
    require(gate["case_inventory_sha256"] == CASE_SHA256 and gate["cases"] == expected_flat and
            hash_value(gate["build_receipt_sha256"]) and hash_value(gate["sanitizer_receipt_sha256"]) and
            hash_value(gate["sanitized_binary_sha256"]), "invalid TLS identity")
    raw = gate["raw_receipt_sha256"]
    require(set(raw) == set(SPECS) and all(set(r) == {"release","san"} and
            all(hash_value(h) for h in r.values()) for r in raw.values()), "incomplete TLS raw receipt identity")
    signal_native = gate["shutdown_native"]
    require(signal_native["cycles_per_profile"] == 32 and
            set(signal_native["raw_receipt_sha256"]) == {"release","san"} and
            all(hash_value(h) for h in signal_native["raw_receipt_sha256"].values()),
            "missing native shutdown ownership gate")
    return cases


def verify(evidence, build_path, sanitizer_path):
    build_bytes = build_path.read_bytes()
    san_bytes = sanitizer_path.read_bytes()
    build, san = json.loads(build_bytes), json.loads(san_bytes)
    require(build["status"] == "built" and san["status"] == "built" and
            san["source_binary_sha256"] == build["binary_sha256"] and
            san["dependency_lock_sha256"] == build["input_dependency_lock_sha256"],
            "TLS sanitizer/build receipt mismatch")
    cases, raw = {}, {}
    for suite, (release_file, san_file, count) in SPECS.items():
        rel_data, san_data = (evidence / release_file).read_bytes(), (evidence / san_file).read_bytes()
        rel, verified_san = json.loads(rel_data), json.loads(san_data)
        require(rel["status"] == verified_san["status"] == "passed" and
                rel["checks"] == verified_san["checks"] == count and
                rel["cases"] == verified_san["cases"] and
                rel["binary_sha256"] == build["binary_sha256"] and
                verified_san["binary_sha256"] == san["sanitized_binary_sha256"],
                "failed, missing or wrong-binary TLS suite: " + suite)
        if suite == "tls_upstream_loopback":
            require(rel["binary_bytes"] == build["binary_bytes"], "TLS tested binary size mismatch")
        cases[suite] = rel["cases"]
        raw[suite] = {"release": sha(rel_data), "san": sha(san_data)}
    validate_cases(cases)
    signal_raw = {}
    for profile, name in (("release","native-shutdown.json"),("san","native-shutdown-san.json")):
        data = (evidence/name).read_bytes()
        require(json.loads(data)==NATIVE_SIGNAL_EXPECTED, "native shutdown mask/ownership gate failed: "+profile)
        signal_raw[profile] = sha(data)
    gate = {"schema": "yavo-proxy-tls-gate/1", "status": "passed",
            "shutdown_native": {"cycles_per_profile":32,"raw_receipt_sha256":signal_raw},
            "application_commit": build["application_commit"],
            "binary_sha256": build["binary_sha256"], "binary_bytes": build["binary_bytes"],
            "sanitized_binary_sha256": san["sanitized_binary_sha256"],
            "dependency_lock_sha256": build["input_dependency_lock_sha256"],
            "build_receipt_sha256": sha(build_bytes), "sanitizer_receipt_sha256": sha(san_bytes),
            "checks": COUNT, "profiles": {"release": COUNT, "san": COUNT},
            "suite_cases": cases, "case_inventory_sha256": CASE_SHA256,
            "cases": [f"{suite}: {name}" for suite in SPECS for name in cases[suite]],
            "raw_receipt_sha256": raw}
    validate_gate(gate, build)
    return gate


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--evidence", required=True, type=Path)
    p.add_argument("--build", required=True, type=Path)
    p.add_argument("--sanitizer", required=True, type=Path)
    a = p.parse_args()
    print(json.dumps(verify(a.evidence, a.build, a.sanitizer), sort_keys=True, indent=2))
