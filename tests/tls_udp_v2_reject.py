#!/usr/bin/env python3
"""A valid ordinary v2 UDP config is forbidden by the TLS-only executable."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from config_loopback import encoded
from ipv6_loopback import V6, listener
from loopback import HOST, no_dial
from udp_v2_loopback import configured, endpoint, udp, silent


def main(exe):
    identity=hashlib.sha256(Path(exe).read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="tls-forbidden-udp-v2-") as tmp, \
         udp(V6) as backend, listener(HOST) as tcp_target, listener(HOST) as hop:
        doc=configured([endpoint(backend),endpoint(tcp_target)],[endpoint(backend)],
                       hop=endpoint(hop)[1],chained=[endpoint(tcp_target)])
        path=Path(tmp)/"config.json"
        path.write_bytes(encoded(doc))
        result=subprocess.run([exe,"--config",str(path),"--tls-name","hop.example.test",
                               "--tls-ca","must-not-open.pem"],cwd=tmp,capture_output=True,timeout=5)
        assert result.returncode==2 and result.stdout==b""
        assert result.stderr==b"TLS upstream requires CONNECT-only TCP and explicit upstream\n",result.stderr
        no_dial(hop);no_dial(tcp_target);silent(backend)
    assert hashlib.sha256(Path(exe).read_bytes()).hexdigest()==identity
    print(json.dumps({"status":"passed","checks":1,"cases":["valid ordinary v2 UDP config rejected by TLS-only entry before trust read, bind or upstream"],"binary_sha256":identity}))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable",type=Path)
    main(str(parser.parse_args().executable.resolve(strict=True)))
