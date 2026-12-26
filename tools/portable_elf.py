"""Exact dynamic dependency contract for the explicit GNU release target."""
import json
import re

# The Zig GNU 2.31 target predates integration of libpthread into libc.
# These three actual NEEDED entries are only the ordinary portable package
# contract. A missing, duplicate or additional dependency is not allowed.
NEEDED = ("ld-linux-x86-64.so.2", "libc.so.6", "libpthread.so.0")


def require_needed(items):
    if not isinstance(items, (list, tuple)) or tuple(sorted(items)) != NEEDED:
        raise ValueError("unexpected GNU baseline ELF dependency")
    return list(NEEDED)


def parse_needed(readelf):
    items = []
    for line in readelf.splitlines():
        if "(NEEDED)" not in line:
            continue
        m = re.fullmatch(r"\s*0x[0-9a-fA-F]+\s+\(NEEDED\)\s+Shared library: \[([^\]\s]+)\]\s*", line)
        if not m:
            raise ValueError("malformed ELF dependency")
        items.append(m.group(1))
    return require_needed(items)


if __name__ == "__main__":
    def row(name):
        return f" 0x0000000000000001 (NEEDED) Shared library: [{name}]"
    actual = [row("libc.so.6"), row("ld-linux-x86-64.so.2"), row("libpthread.so.0")]
    assert parse_needed("\n".join(actual)) == list(NEEDED)
    assert parse_needed("\n".join(reversed(actual))) == list(NEEDED)
    bad = [
        actual[:-1],
        actual + [row("libssl.so.3")],
        actual + [actual[-1]],
        actual[:-1] + [row("libpthread.so.1")],
        actual[:-1] + [" 0x1 (NEEDED) unparsed entry"],
        [],
    ]
    for rows in bad:
        try:
            parse_needed("\n".join(rows))
        except ValueError:
            pass
        else:
            raise AssertionError("invalid ELF dependency inventory accepted")
    print(json.dumps({"status":"passed","positive":2,"negative":len(bad)},sort_keys=True))
