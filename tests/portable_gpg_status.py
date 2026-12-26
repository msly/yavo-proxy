#!/usr/bin/env python3
"""GPG status can contain signed opaque binary notations, never reinterpret
them as text. Normal GPG exit and actual source SHA are separate build gates."""
import importlib.util
import json
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("portable",ROOT/"tools/build-tls-portable.py")
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)
primary=p.LOCK["primary_signing_fingerprint"]
record=b"[GNUPG:] VALIDSIG C46ED3F2CBEFDA1FDAADA44264ED7B1DCCE71CB2 2026-12-01 1796135136 0 4 0 1 10 00 "+primary.encode()+b"\n"
other=b"[GNUPG:] NOTATION_DATA !\xc5\xff%0D\x80\x81\n"
assert p.parse_gpg_status(other+record,primary)[2]=="C46ED3F2CBEFDA1FDAADA44264ED7B1DCCE71CB2"
bad=[other,record+record,record.replace(primary.encode(),b"A"*40),record.replace(b"C46E",b"\xff46E")]
bad += [record+b"[GNUPG:] "+n+b" fixture\n" for n in (
    b"BADSIG",b"ERRSIG",b"NO_PUBKEY",b"EXPSIG",b"EXPKEYSIG",b"REVKEYSIG",
    b"KEYEXPIRED",b"SIGEXPIRED",b"KEYREVOKED",b"NODATA",b"BADARMOR",b"FAILURE",b"ERROR")]
for raw in bad:
    try:p.parse_gpg_status(raw,primary)
    except (ValueError,UnicodeError):pass
    else:raise AssertionError("bad status accepted")
actual=False
if len(sys.argv)==2:
    assert p.parse_gpg_status(Path(sys.argv[1]).read_bytes(),primary)==p.parse_gpg_status(record,primary)
    actual=True
print(json.dumps({"status":"passed","positive":1,"negative":len(bad),"actual_public_source_status_replayed":actual}))
