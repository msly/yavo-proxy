#!/usr/bin/env python3
"""A valid explicit external UDP policy must fail before TLS trust or bind."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from config_loopback import encoded
from ipv6_loopback import listener, plan
from loopback import HOST, no_dial

def main(exe):
    identity=hashlib.sha256(Path(exe).read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="tls-forbidden-external-udp-") as tmp, listener(HOST) as tcp_target, listener(HOST) as hop:
        target=tcp_target.getsockname()[:2]
        doc=plan("socks5",[("192.0.2.1",6281),target],hop=hop.getsockname()[1],chained=[target])
        doc.update(udpAssociate=True,udpExternal={"sourceIp":"192.0.2.10","targets":["192.0.2.1:6281"]})
        path=Path(tmp)/"config.json"
        path.write_bytes(encoded(doc))
        result=subprocess.run([exe,"--config",str(path),"--tls-name","hop.example.test",
                               "--tls-ca","must-not-open.pem"],cwd=tmp,capture_output=True,timeout=5)
        assert result.returncode==2 and result.stdout==b"",result
        assert result.stderr==b"TLS upstream requires CONNECT-only TCP and explicit upstream\n",result.stderr
        no_dial(hop);no_dial(tcp_target)
    assert hashlib.sha256(Path(exe).read_bytes()).hexdigest()==identity
    print(json.dumps({"status":"passed","checks":1,"cases":["explicit ordinary external UDP rejected before TLS trust read, bind or upstream"],"binary_sha256":identity}))

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable",type=Path)
    main(str(parser.parse_args().executable.resolve(strict=True)))
