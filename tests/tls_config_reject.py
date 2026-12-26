#!/usr/bin/env python3
"""An ordinary non-TLS binary never interprets a TLS route as clear SOCKS."""
import argparse
import contextlib
import hashlib
import json
import subprocess
from pathlib import Path
import tempfile
from config_loopback import encoded
from ipv6_loopback import listener
from loopback import HOST, TIMEOUT, no_dial
from udp_v2_loopback import endpoint
from tls_mixed_loopback import doc_for

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("executable",type=Path)
    exe=p.parse_args().executable.resolve(strict=True)
    with contextlib.ExitStack() as stack:
        fixtures=[stack.enter_context(listener(HOST)) for _ in range(7)]
        doc=doc_for([endpoint(s) for s in fixtures[:4]],[endpoint(s)[1] for s in fixtures[4:]])
        root=Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="proxy-tls-ordinary-reject-")))
        path=root/"config.json";path.write_bytes(encoded(doc))
        result=subprocess.run([str(exe),"--config",str(path)],capture_output=True,timeout=TIMEOUT)
        assert result.returncode==2 and result.stdout==b"" and result.stderr==b"TLS outbounds require yavo-proxy-tls --config FILE\n", (result.returncode,result.stdout,result.stderr)
        # The old ordinary binary has no opt-in signal owner either.
        # The extra flag must not silently turn it into that product.
        opt=subprocess.run([str(exe),"--config",str(path),"--graceful-stop"],capture_output=True,timeout=TIMEOUT)
        assert opt.returncode==2 and opt.stdout==b"" and opt.stderr.startswith(b"usage:"),(opt.returncode,opt.stdout,opt.stderr)
        for s in fixtures:no_dial(s)
    print(json.dumps({"status":"passed","checks":1,"cases":["ordinary binary rejects TLS-marked config before any readiness or dial"],"binary_sha256":hashlib.sha256(exe.read_bytes()).hexdigest()},sort_keys=True))
