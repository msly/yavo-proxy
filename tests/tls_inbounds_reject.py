#!/usr/bin/env python3
"""Valid ordinary multi-inbound config must be rejected by TLS-only entry."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from config_loopback import encoded
from ipv6_loopback import listener, V6
from loopback import HOST, no_dial
from udp_v2_loopback import endpoint
from inbounds_loopback import configured, inlet


def main(exe):
    identity=hashlib.sha256(Path(exe).read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="tls-forbidden-inbounds-") as tmp, \
         listener(V6) as backend, listener(HOST) as hop:
        doc=configured([endpoint(backend)],[inlet("web","http"),inlet("socks","socks5",ip=V6)],
                       upstream=endpoint(hop)[1],chained=[endpoint(backend)])
        path=Path(tmp)/"config.json";path.write_bytes(encoded(doc))
        result=subprocess.run([exe,"--config",str(path),"--tls-name","hop.example.test",
                               "--tls-ca","must-not-open.pem"],cwd=tmp,capture_output=True,timeout=5)
        assert result.returncode==2 and result.stdout==b""
        assert result.stderr==b"TLS upstream does not support multiple inbounds\n",result.stderr
        no_dial(hop);no_dial(backend)
    assert hashlib.sha256(Path(exe).read_bytes()).hexdigest()==identity
    print(json.dumps({"status":"passed","checks":1,"cases":["valid ordinary multi-inbound config rejected by TLS-only entry before trust read, bind or upstream"],"binary_sha256":identity}))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable",type=Path)
    main(str(parser.parse_args().executable.resolve(strict=True)))
