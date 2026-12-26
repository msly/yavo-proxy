#!/usr/bin/env python3
"""The TLS-only executable cannot silently accept new ordinary named hops."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from config_loopback import encoded
from ipv6_loopback import listener, plan, V6
from loopback import HOST, no_dial
from outbounds_loopback import upstream
from udp_v2_loopback import endpoint

cases = []

def main(exe):
    identity = hashlib.sha256(Path(exe).read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="tls-named-outbound-reject-") as tmp, \
         listener(HOST) as a, listener(V6) as b, listener(HOST) as left, listener(HOST) as right:
        path = Path(tmp)/"config.json"
        for targets, names, hops, label in (
            ([endpoint(a)], ["alpha"], [upstream("alpha", endpoint(left)[1])],
             "valid one-record new outbounds field rejected by TLS-only entry before trust read or dial"),
            ([endpoint(a),endpoint(b)], ["alpha","beta"], [upstream("alpha", endpoint(left)[1]),
             upstream("beta", endpoint(right)[1])], "valid two distinct ordinary outbounds rejected by TLS-only entry with no plaintext fallback"),
        ):
            doc = plan("http", targets)
            doc["socks5Upstreams"] = hops
            doc["routes"] = {old:name for old,name in zip(doc["targets"],names)}
            path.write_bytes(encoded(doc))
            result=subprocess.run([exe,"--config",str(path),"--tls-name","hop.example.test",
                                   "--tls-ca","must-not-open.pem"],cwd=tmp,capture_output=True,timeout=5)
            assert result.returncode==2 and result.stdout==b"",(result.returncode,result.stdout)
            assert result.stderr==b"TLS upstream does not support named multiple outbounds\n",result.stderr
            for server in (a,b,left,right): no_dial(server)
            cases.append(label)
    assert hashlib.sha256(Path(exe).read_bytes()).hexdigest()==identity
    print(json.dumps({"status":"passed","checks":len(cases),"cases":cases,"binary_sha256":identity},sort_keys=True))

if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable",type=Path)
    main(str(parser.parse_args().executable.resolve(strict=True)))
