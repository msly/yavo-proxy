# Yavo Proxy for Linux x86-64

This owner-managed package contains the tested ordinary proxy, mature
locked Hev TUN helper, foreground isolated launcher, and an optional
one-command private guest namespace manager. No compiler, Zig, root
installation, public proxy, system route modification, or background
service is needed for the supported ordinary entry. The proxy's independent
public redistribution license is not assigned; third-party notices and
source identities are included. This is not a formal release.

Verify the separately delivered archive SHA256 before extraction, then
run sha256sum -c MANIFEST.sha256 within the extracted directory.

    ./install.sh install
    ~/.yavo-proxy/current/bin/yavo-proxy --config "$PWD/ordinary/config-v1.json"
    # Upgrade by running the newly verified archive's install.sh install.
    ./install.sh status
    ./install.sh rollback

The installer does not change PATH, delete unknown files or change network
settings. Stable commands are under ~/.yavo-proxy/current/bin. An
explicit --prefix /absolute/private/path works too, with a canonical
existing parent. Internal immutable versions allow atomic current-state
switch and rollback without overwriting a running executable. Previous
files are retained; rollback is explicit and an unknown or busy prefix is
refused. Start/stop processes separately from installation.

## Explicit TUN command isolation

Requires a Linux kernel with unprivileged user and network namespaces
enabled for the caller, /dev/net/tun available under existing permissions,
TUNGETDEVNETNS, and existing iproute2 and unshare system tools. Absent
capability fails closed. No privilege escalation is attempted. Ordinary
mode does not require those TUN capabilities.

    # EXAMPLE ONLY: replace documentation endpoints with the exact
    # operator-authorized numeric service IP/ports; no default host routes.
    APP="$HOME/.yavo-proxy/current/bin"
    "$APP/yavo-proxy-tun-run" --config "$PWD/tun-tcp.json" --tcp-only -- /usr/bin/curl http://192.0.2.1:8080/
    # UDP only with an explicit existing, owned egress source address and
    # authorized direct targets (modify the example to your real policy):
    "$APP/yavo-proxy-tun-run" --config "$PWD/tun-udp.json" --udp -- /absolute/path/your-client arg

The documentation addresses above do not denote public servers; independent
verification creates those services entirely inside an owned private Linux
network namespace. The guest command is explicit, not interpreted by a
shell. The same actually loaded proxy configuration determines the
permitted host route list. Only exact numeric host routes (/32 and /128)
are installed in the new guest namespace, no default route, and no implicit
DNS configuration. The proxy still checks exact ports, outbound policy and
authorization. This command mode rejects loopback targets because they
refer to the guest namespace itself, and rejects a target equal to the
fixed guest IP (198.18.0.1 or fd00:7961:766f::1).
It is NOT a filesystem, identity, process, or application sandbox. The
explicit client command keeps the caller's environment; do not use this
to sandbox untrusted programs or launch an escaping daemon. The trusted
ordinary proxy and TUN helper run outside the guest in the existing
egress network namespace. No other host interfaces are changed.

The manual trusted-manager interface is also available:

    yavo-proxy-tun-launch --tun-fd3 --config FILE --tcp-only|--udp

It requires an already attached, nonpersistent single-queue raw-IP TUN at
FD3 belonging to a different kernel network namespace. It is NOT
equivalent to opening /dev/net/tun by shell input redirection or passing
an arbitrary number. That mode assumes an operator-provided correct
guest topology, guest routes and no egress route back to that TUN.
The independent manager does the simple explicit topology automatically.

Both TUN entries use one plain local SOCKS5 listener; named multiple
inbounds and ingress credentials are incompatible with the fixed Hev
bridge, so are explicitly rejected in this mode. Ordinary mode's existing
multi-inbound, multi-outbound, auth and routing support is unchanged.
UDP through TUN needs v2 udpExternal; it is direct-only, single-family
exact authorized targets with an explicitly bound egress source IP.
No arbitrary UDP relay or automatic DNS. The manager exits with the guest
command result when orderly cleanup succeeds; interrupt stops its owned
launcher and child. The launcher stops the helper first, then its proxy.
A failed child cleanup is a failure; Linux uninterruptible kernel I/O
cannot be guaranteed a hard upper bound.

## Optional portable TLS upstream and TUN TCP mode

If the checked combined package contains `bin/yavo-proxy-tls`, its static
OpenSSL-backed explicit TLS upstream is available without distribution
OpenSSL. The ordinary executable remains unchanged; HTTPS passthrough is
not TLS termination. See `portable-tls/README.md`, source lock, notices,
actual build and verification receipts. Configure a genuine trusted TLS
SOCKS upstream, expected server DNS name and its CA file. CA paths must be relative to the trusted working directory at launch,
within that directory without symlink traversal (the existing bounded
`fs.readDirBytes` contract).
The sample `tun-tls-tcp.json` uses documentation addresses and an illustrative
upstream; edit it to your own explicitly authorized endpoints and CA, not
an arbitrary wildcard. No private CA key is needed or included in the package.

For explicit isolated guest TCP through that TLS upstream:

    yavo-proxy-tun-run --config /absolute/tun-tls-tcp.json --tls-tcp -- /absolute/client arg

Or supply the same explicit mode to the trusted-manager FD3 launcher.
`--tls-tcp` chooses only the fixed sibling `yavo-proxy-tls`; absence/failure
of that binary or its CA/SAN checks is a failure, with no downgrade to a clear
proxy. The dedicated TUN TLS entry requires the same single loopback SOCKS
listener, explicit target/route list, no ingress credentials or multiple
inbounds, and no UDP policy. `--udp` remains the existing *ordinary* TUN UDP
entry; it cannot be combined with TLS TUN. No automatic host routes, DNS,
privilege changes, or global interception are introduced. TLS stop has an
explicit finite 15-second owned-child grace, not a kernel hard bound.

## Scope

See ordinary/README.md and ordinary/REFERENCE.md for the ordinary
proxy configuration. Native TLS-wrapped upstream is a separate executable, included only when
its exact portable and real TUN-TLS native gates passed. HTTPS passthrough
does not mean TLS termination. This package does not configure all-host transparent
routing, TUN policy routing/exclusions, unsupported sing-box protocols,
system DNS, Windows/macOS TUN, or public relay. There is no automatic
firewall, administrator service or default route installation.

BUILD-INFO.json, native-verification.json, ordinary/, mature-helper/
and launcher/ (and portable-tls/ when included) record exact tested component identity, actual native
results and dependency source/licenses. SHA256 is an integrity check,
not an independent code-signing claim.

### 日用显式远端 SOCKS5 和离线配置预检

普通和 TLS 产品支持具名上游规范数值 IP、显式 `remote:true`
（IPv6 另设 `ipv6:true`）及 RFC1929 `username/password`。
每个目的地仍需独立明确授权，失败不自动切换。
`yavo-proxy --check-config FILE` 和 `yavo-proxy-tls --check-config FILE`
会在不打开监听、不连接网络的前提下校验配置（TLS 版本还验证本地 CA
材料）；不保证绑定可用、上游在线或密码正确。明文上游的 RFC1929
口令不加密；HTTPS 目标不会保护代理握手，需保密时选 TLS 上游。
脱敏配置和详细约束见随包 ordinary/README.md。保持配置私有，不存入
命令行/日志。旧 TUN/UDP、授权目标和隔离边界不变。

## 显式日常 TCP 策略（与 TUN 区分）

普通包里的 `ordinary/README.md` 详细说明新的 v2 `targetPolicy` 与旧精确路由的区别，
`ordinary/config-target-policy.json` 是文档网段的可编辑示例。
复制到只供自己的目录，替换明确获授权的网段、域后缀、端口、受信解析器或出口。
先离线预检：

    ~/.yavo-proxy/current/bin/yavo-proxy --check-config /absolute/private/config.json

按配置使用普通入口，或含TLS-SOCKS5时使用安装的 `yavo-proxy-tls --config FILE`。
仅本机监听，不修改宿主网络；动态TCP政策不会被TUN manager用于安装宽泛路由，
旧TUN入口明确拒绝它。没有全量协议或真实公网部署声明。


## Ordinary proxy / optional user service

The default installation provides `~/.yavo-proxy/current/bin` and the
sample configs under `~/.yavo-proxy/current/package/ordinary` (not
`current/ordinary`). Example offline preflight, with no listener or DNS:

    APP="$HOME/.yavo-proxy/current/bin"
    CFG="$HOME/.config/yavo-proxy"
    umask 077
    mkdir -p "$CFG"
    (set -C; cat "$HOME/.yavo-proxy/current/package/ordinary/config-http-outbounds.json" > "$CFG/yavo-proxy.json")
    "$APP/yavo-proxy" --check-config "$CFG/yavo-proxy.json"

Replace documentation endpoints with explicitly authorized real endpoints
before running. For TLS, create a separate private yavo-proxy-tls.json
and put the trusted CA in CFG; use a relative CA path. From that directory
run the absolute installed TLS binary with --check-config first. CA paths
are relative to the process cwd, not the JSON location; absolute or
link-escaping CA paths are rejected. The installer never changes PATH.

Optional systemd **user** service templates are in
current/package/service/. They assume the default prefix, private config
directory and exact filenames above. Inspect and adjust for any other
prefix. To use the ordinary service, after offline validation and actual
operator configuration, explicitly copy the template into the user's
systemd directory, daemon-reload, and start it:

    mkdir -p "$HOME/.config/systemd/user"
    (set -C; cat "$HOME/.yavo-proxy/current/package/service/yavo-proxy.service" > "$HOME/.config/systemd/user/yavo-proxy.service")
    systemctl --user daemon-reload
    systemctl --user start yavo-proxy.service
    systemctl --user status yavo-proxy.service
    # Explicit stop:
    systemctl --user stop yavo-proxy.service

TLS uses the separate yavo-proxy-tls.service template with
--graceful-stop and bounded 3700s systemd stop allowance. Do not start both
with conflicting listeners. User service availability depends on the
host; the installer does not enable or start them, does not grant
privileges or persist sessions, and does not install host routes.

## Upgrading or rolling back a running service

`install.sh install` and `rollback` only switch the managed **current**
state. They do not restart running processes, update an active executable
mapping, or modify/roll back any operator configuration or CA file.
Before switching to an older package, use `install.sh status` to identify
the previous exact manifest hash; explicitly run that installed release's
binary `$HOME/.yavo-proxy/releases/<previous-manifest>/bin/yavo-proxy[-tls]`
with `--check-config` against the intended private configuration, from the
fixed CA working directory for TLS. An older version may reject newer JSON
keys; use the matching previously saved configuration, never disable validation.
After a permitted version switch, explicitly stop the running foreground
process (or `systemctl --user stop <selected-unit>` if you independently set
that up), then start the desired new `current/bin` command with the checked
config. A running process is not automatically upgraded. Do not start both
configurations on conflicting listeners. The installer never enables or
starts systemd. See ordinary/README.md for daily direct and encrypted-upstream
configuration examples and the explicit bootstrap/target DNS distinction.
