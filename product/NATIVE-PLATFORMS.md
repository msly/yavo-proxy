# Yavo Proxy — ordinary native Windows / macOS candidate

This is the exact ordinary executable that passed the attached native-host
Debug and Release protocol gate and fresh extraction gate. See
`BUILD-INFO.json` for architecture, exact application/compiler/toolchain
identity, case inventory, and actual PE imported DLLs or Mach-O system dylibs.
Do not infer that older operating-system versions are tested. The Linux
product and its existing test suite, portable OpenSSL executable, mature TUN
helper, launcher and transactional installation remain separate. This archive
contains no network driver, system extension, global routing, native TLS
termination or TLS-wrapped SOCKS upstream implementation. It is not a full
sing-box replacement or a public Release. Independent proxy redistribution
license is not assigned; the actual included Yavo, Zig and (Windows) MinGW
notices are preserved.

## Verify and run

Obtain the archive and outer `SHA256SUMS` from the repository owner. Compare
its SHA256 before extracting into a new private directory. The archive also
includes the exact manifest of every component. On Windows PowerShell:

    Get-FileHash .\yavo-proxy-<commit>-windows-x86_64.zip -Algorithm SHA256
    Expand-Archive -LiteralPath .\yavo-proxy-<commit>-windows-x86_64.zip -DestinationPath .\proxy-install
    Set-Location .\proxy-install\yavo-proxy
    .\yavo-proxy.exe --config .\config-inbounds.json

On macOS (arm64):

    shasum -a 256 -c SHA256SUMS
    mkdir -m 700 proxy-install
    tar -xzf yavo-proxy-<commit>-macos-arm64.tar.gz -C proxy-install
    cd proxy-install/yavo-proxy
    shasum -a 256 -c SHA256SUMS
    ./yavo-proxy --config config-inbounds.json

Use the actual archive filename provided, not the literal `<commit>` token.
No Yavo compiler, Zig or Python is needed by the executable. The packaged
`config-inbounds.json` listens only on 127.0.0.1 (HTTP 18084, SOCKS5 18085)
and permits only an operator-owned target 127.0.0.1:18080. Ensure the ports
are free. Start your own local HTTP server first and test, for example
(`curl.exe` instead of `curl` in PowerShell):

    curl -qfsS --noproxy "" --proxy http://127.0.0.1:18084 http://127.0.0.1:18080/
    curl -qfsS --noproxy "" --socks5 127.0.0.1:18085 http://127.0.0.1:18080/

This archive is a standalone executable, not an installer, service or
automatic update. The ordinary v1/v2 configuration, explicit authorization,
IPv4/IPv6, clear SOCKS5 upstream, HTTP CONNECT/explicit bodyless HTTP, ingress
credentials and direct UDP subset remain the shared implementation. The
actual native platform gate covers representative authenticated tunnels,
IPv4/IPv6 SOCKS5 BND and TCP FIN, clear named routing failure without fallback,
real curl origin-form HTTP, UDP source identity, zero-length datagrams,
FRAG/denied targets, control close/recovery and precise config rejection.
External public targets, Linux-specific `/proc`/low-FD/pressure metrics,
SIGTERM grace, platform TLS backend, Windows Wintun and macOS Network Extension
are not claimed by this ordinary product gate. No host route changes, no
system service, no firewall modifications, no untrusted code execution.

## Reproduce from source

Use the publicly pinned Yavo compiler and Zig toolchain in `BUILD-INFO.json`.
The native validation compiler includes the verified correction for Windows
Winsock ANSI address conversion symbol lookup; the Linux product remains
independently pinned and unchanged.
Windows/macOS explicitly do not support Yavo's Linux-only `--project`
manifest mode yet; the gate validates that it fails closed, then uses the
normal *explicit* file-based commands. From the source checkout:

    yavo check app/main.yv --json
    yavo build app/main.yv --release -o yavo-proxy

Use `yavo-proxy.exe` for the Windows output. The actual release recipe adds
`--target x86_64-windows-gnu` or `--target aarch64-macos` on its matching
native host to make the CPU choice explicit; the resulting artifact is then
actually executed, not merely cross-linked. `yavo test --json --` with the
same 19 test basenames listed in `yavo.json` and current directory `app/` is
the independent existing file-based test route. No silent project fallback.
The repository's existing Linux test gate remains unchanged.
