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

This is a tested candidate, not a formal public release or a general TUN
TLS entry. See the ordinary proxy product documentation for TUN isolation
and exact target authorization. Actual tests on a separate older Linux
machine are required before calling that compatibility demonstrated.
