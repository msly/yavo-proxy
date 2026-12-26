# Windows x86_64 / macOS arm64 TLS candidate (not a published release)

The ordinary binary retains its existing HTTP CONNECT, SOCKS5, UDP, static
authorized target, authentication, and routing contracts. The separately
built TLS-capable product selects a verified TLS-wrapped SOCKS5 upstream
for explicitly authorized routes. It does not decrypt a client's HTTPS,
implement an inbound TLS endpoint, establish a system TUN, or install
network routes. No automatic direct/plaintext fallback, system CA search,
or filesystem trust capability on these platforms.

Use only your own local authorized services. A named TLS outbound in the
existing v2 configuration uses exactly one CA input. On these platforms,
use the PEM bytes in an explicit JSON string, not a path or fallback:

    {
      "version": 2,
      "protocol": "http",
      "listenPort": 18081,
      "timeoutMs": 6000,
      "ipv6": true,
      "targets": ["127.0.0.1:18080"],
      "routes": {"127.0.0.1:18080": "verified"},
      "socks5Upstreams": [{
        "name": "verified",
        "ip": "127.0.0.1",
        "port": 18082,
        "tlsName": "hop.example.test",
        "tlsCaPem": "REPLACE_WITH_EXACT_SINGLE_CA_PEM_JSON_STRING"
      }]
    }

This is a template, not an installed service. Supply the real single CA
certificate as PEM (JSON line breaks are escaped); the server certificate
must have the exact DNS SAN hop.example.test. Use a private configuration
file; clients are not automatically authenticated unless the existing
explicit auth setting is enabled. The existing 8192-byte total document
limit applies. The legacy Linux fixed-root CA-file contract stays unchanged.
On non-Linux the file CA, controlled stop and TUN switches fail closed before
listening. The tested plain process has ordinary platform termination, not
a new graceful-stop implementation.

Once the separately identified native package is actually validated, run
its TLS binary with --config PATH. Both binaries in a candidate archive
are the same release binaries executed by the relevant native runner. Check
the outer archive SHA and the internal SHA256SUMS. No installation or
privileged action is performed by this candidate. Project mode on Windows
and macOS and system-wide TUN remain outside this milestone.

## Exact native build gate

The trusted builder consumes signed official OpenSSL 3.5.10 source with
the same pinned SHA and GPG primary fingerprint as the existing Linux
portable candidate. It uses only the exact NET15 compiler revision/tree,
Zig 0.17.1 archive lock and observed per-platform executable hashes.
The caller supplies signed source files and a trusted test-only OpenSSL
executable explicitly; no downloader or system library selection is in
the script. The preinstalled OpenSSL CLI is only used to generate synthetic
independent test certificates, and its actual SHA is recorded.

- Windows: Ubuntu builds only static COFF archives from official
  mingw64 source using the pinned Zig cross profile, no MSVC or MSYS
  CRT mixture. The target object probe must actually compile. The
  Windows job then obtains that explicitly identified same-run artifact,
  verifies its full inventory and hashes and uses its own pinned native
  seed compiler and Zig to emit/link and execute Debug and Release PE.
  Cross compiler or cross-library success is NOT a Windows pass.
- macOS: build signed OpenSSL on actual arm64 Darwin using the same
  pinned toolchain and darwin64-arm64-cc profile, then link and run
  native Mach-O. Any absent Perl/make/GPG or SDK/tool incompatibility is
  a recorded failure, not an instruction to install or change a system.
  This candidate does not start macOS CI while runner capacity is absent.

For both, the existing ordinary 20-case native protocol inventory is
unchanged; the new TLS gate requires the 14 portable cases and all 3
non-Linux explicit capability refusals, twice (Debug and Release). The
same Release binaries must pass the existing ordinary 20 and TLS 17
again after exact archive extraction with no compiler/Zig on executable
PATH. Windows import/Mach-O dependency scan is required. No minimum
Windows/macOS OS version is inferred from this one runner. Failure raw
receipts stay distinct from successful packages. No Linux package,
workflow, trust file mechanism or published ABI is changed.

The Windows-only workflow is intentionally restricted to
proxy-p33-windows-tls-staging. It has only an Ubuntu dependency stage
and Windows actual execution, no Mac job and no main/release triggers.
Mac can use the same script using its platform's acquired exact compiler
and Zig, official tar/signature/keys, and explicit native fixture tool.
Linux's existing product and workflows remain separate.

This is an experimental branch of the Linux-tested ordinary user module,
not a new software license, public release or system network integration.
