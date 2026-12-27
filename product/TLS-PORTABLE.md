# Portable Linux TLS candidate

This separate opt-in executable is an actual checked native Yavo program
with an explicitly selected trusted OpenSSL 3.5 LTS source release.
The signed source's SHA256, official signing primary fingerprint, exact
compiler and toolchain are recorded. No preinstalled distribution
OpenSSL or glibc is linked. The official C implementation is compiled
without handwritten assembler for the first portability profile; OpenSSL
documents this as a troubleshooting option, not a recommended general
production optimization. Performance and exhaustive CPU compatibility
are not claimed, nor is FIPS validation. TLS 1.2/1.3, configured trust
certificate and hostname/SAN checks, existing explicit routing and failure
behavior remain the actual tested application semantics.

The static portable release test is separate from the existing glibc
ASan/UBSan application-and-shim tests; no claim is made that static
musl or the foreign mature library was sanitizer-instrumented.

This is an explicit candidate, not a formal public release. When packaged
with the exact separately tested launcher, the dedicated `--tls-tcp` mode
selects this TLS sibling for isolated TUN TCP only; it rejects every UDP
policy and does not modify host routes. See the combined product README for
actual native verification identities and exact target authorization. Native
compatibility claims require accompanying actual older Linux receipts.

## First portable source build and independent native verification

The exact static product source `f01a3ead803581a133719638e933b00b03a9ad06`
passed [34 static release cases](https://github.com/msly/yavo-proxy/actions/runs/51975408702)
and the [independent previous glibc TLS gate](https://github.com/msly/yavo-proxy/actions/runs/51975408726)
(33 each Release and application/shim ASan/UBSan). The static executable
SHA256 was `9de9975b6301acdc8d6bc976280540032909327eef32fc124e6c1ed8eb131810`.
The actual separate Linux 6.1/glibc 2.36 machine using stock OpenSSL 3.0.20
passed five native private-namespace cases: TLS1.2, TLS1.3, wrong CA, wrong
SAN, and recovery, 24 FD per proxy process. Three valid connections
transferred exactly 10,240/10,310 bytes and observed close_notify; invalid
trust never decrypted SOCKS or dialed the origin. The original witness
returned an integer-range error before listening because Perl sockport
returned a JSON string. The independent witness replay changed only that
port field to `0+$port`, and the same official binary passed; this version
includes that fixture correction. No product JSON contract was relaxed.
The first original failure and corrected raw receipts are preserved
separately. This does not assert that every Linux distribution or ISA is
supported.

P34 具名上游支持显式 `remote:true` + 规范数值 IPv4/IPv6，
以及成对的 `username/password` RFC1929 验证。
这不是任意目标授权：仅现有 targets/route 内的实际端点允许访问。
`yavo-proxy-tls --check-config FILE` 只离线解析且验证本地 CA/SNI
设置格式，不拨号、不绑定、不证明远端身份/密码正确。运行时仍执行
CA/SAN/SNI 和 RFC1929 验证，任何失败不得回退。
普通 SOCKS 上游会明文传输认证口令，即使目标是 HTTPS；TLS 信道验证
完成后才向该指定上游发送认证。详见普通包 QUICKSTART 的脱敏配置，
实际凭据应仅保留在操作者私有文件。
