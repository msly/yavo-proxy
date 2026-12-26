# yavo-proxy：Linux x86-64 候选包快速开始

这是经过实测的候选，不是正式 Release，也不是完整 sing-box 的替代品。
无需安装 Yavo、Zig、Python 或 OpenSSL 来运行代理本身。支持 Linux x86-64
上的 glibc 动态可执行文件；所需解释器为 /lib64/ld-linux-x86-64.so.2。
以 BUILD-INFO.json 中的实际 ELF 依赖、构建机 glibc 和符号版本为准；
符号版本不是最低发行版实机验证。macOS、Windows、非 glibc Linux 未验收。

## 1. 验证、解包、运行

从仓库所有者可信渠道取得 tar.gz 和同目录外层 SHA256SUMS。
校验值验证传输完整性，不替代发行方身份认证。

```sh
sha256sum -c SHA256SUMS
# 仅解包上面已验证的候选 tar.gz，使用一个新的空目录。
mkdir -m 700 proxy-install
tar -xzf yavo-proxy-<commit>-linux-x86_64.tar.gz -C proxy-install
cd proxy-install/yavo-proxy
sha256sum -c SHA256SUMS
./yavo-proxy --help
```

将文件名中的 <commit> 换成实际下载文件名。无需 sudo、安装脚本、PATH 修改或服务部署。
可执行文件已保留 0755。停止前台代理用 Ctrl-C；未实现信号驱动的优雅会话排空。
配置启动失败退出2，运行服务错误退出1；不能自动重启或接管系统代理设置。

## 2. 自建纯本机演示

确保下面两个端口没有被其它程序占用。后端仅暴露新建演示目录；
Python 与 curl 是此演示的可选工具，不是代理的运行依赖。

```sh
# 终端1：在任意目录新建自己的演示后端。
demo=$(mktemp -d)
printf 'hello through yavo-proxy\n' > "$demo/probe.txt"
python3 -m http.server 18080 --bind 127.0.0.1 --directory "$demo"
```

```sh
# 终端2：在解包目录。
./yavo-proxy --config config-v1.json
# listen=127.0.0.1:18081
```

```sh
# 终端3：强制经过代理，不能被 curl 的回环例外绕开。
curl -qfsS --noproxy '' --proxy http://127.0.0.1:18081 \
  http://127.0.0.1:18080/probe.txt
curl -qfsS --noproxy '' --proxy http://127.0.0.1:18081 --proxytunnel \
  http://127.0.0.1:18080/probe.txt
# 两次都应输出 hello through yavo-proxy
```

停止终端2，再尝试 SOCKS5；不要同时占用相同监听端口。

```sh
./yavo-proxy --upstream-port 18080 --listen-port 18081 --protocol socks5
curl -qfsS --noproxy '' --socks5 127.0.0.1:18081 \
  http://127.0.0.1:18080/probe.txt
```

v2 示例 config-v2.json 授权两个不同的 IPv4 同端口服务。
第二个服务需要操作者另行在 127.0.0.2:18080 启动自有后端；启动代理前先停止旧监听。
Linux 回环实测通过。config-v1.json 和 config-v2.json 均没有默认密码。

### 同一进程使用两个入站（推荐示例）

包内另有独立 `config-inbounds.json`，只授权上文自建
`127.0.0.1:18080`，新开两个本地监听（与旧单入口示例18081不同）。
先确保 18084、18085 空闲，运行：

```sh
./yavo-proxy --config config-inbounds.json
# listen.web=127.0.0.1:18084
# listen.socks=127.0.0.1:18085
```

```sh
curl -qfsS --noproxy '' --proxy http://127.0.0.1:18084 http://127.0.0.1:18080/probe.txt
curl -qfsS --noproxy '' --socks5 127.0.0.1:18085 http://127.0.0.1:18080/probe.txt
```

两次都获得演示正文。这个示例不默认启用 UDP 或认证；要使用自己的授权端点、
UDP 子集或 mixed，仅修改自己的私有配置。完整能力矩阵见随包 REFERENCE.md。

### 自建 IPv6 回环演示（可选）

若系统支持 IPv6，在终端1将上面的自建后端改为 `--bind ::1`。
在解包目录新建自己的私有配置（以下命令勿覆盖已有文件）：

```sh
(umask 077; set -C; cat > local-ipv6.json <<'JSON'
{"version":2,"protocol":"http","listenPort":18081,"listenIp":"::1",
 "timeoutMs":30000,"ipv6":true,"httpForward":true,
 "targets":["[::1]:18080"],"routes":{"[::1]:18080":"direct"}}
JSON
)
./yavo-proxy --config local-ipv6.json
# listen=[::1]:18081
```

另一个终端用真实客户端，不访问公网：

```sh
curl -qfsS --noproxy '' --proxy 'http://[::1]:18081' 'http://[::1]:18080/probe.txt'
```

应得到相同演示正文。可以省略 listenIp，仍用默认 IPv4 入站连接 IPv6 目标。
只接受明确授权的括号数值 IPv6:端口；静态 hostname 别名与显式受控 AAAA（`dnsHosts6`）可选。UDP 需下方单独显式授权；仍不支持地址范围、scope/zone、任意或公共监听。真正非回环连接未验收。

## 3. 使用自己的配置

用 `umask 077` 创建私有配置文件并通过 `--config FILE` 启动；不要混用 CLI 选项。
默认监听 127.0.0.1；显式 v2 IPv6 模式可改为仅 ::1。旧单入口只有一种协议；v2 可选具名多入口或明确的 mixed 模式。
显式 v2 才可授权非回环数值目标（IPv6 还需 ipv6:true），每项精确 endpoint:port，最多16项，逐目标指定 direct 或本机
受信 SOCKS5 上游。v2 未在真实非回环网络拨号验收；实测只连接自建回环，
IPv4 非回环边界用合成连接守卫核对参数；IPv6 非回环仅验证纯配置/选择，均未出网。不允许任意目标或公共代理。

可选 `auth` 包含 `username` / `password` 两个 1..255 UTF-8 字节的私有值。
请在自己的私有文件里设唯一强凭据（文件权限 0600），不把真实密码写进
命令行或提交仓库。使用客户端自己的安全凭据入口。认证握手仍为本机明文
（HTTP Basic 或 SOCKS5 USER/PASS）；不具备加密存储、防暴力破解、恒时比较、
安全擦除或 OS 用户身份保护。不配置 auth 则同机其他能连接端口的进程也能使用
授权目标。UDP 的认证仅限 TCP 控制及已声明源端点。

| 配置 | 用途 |
| --- | --- |
| version、protocol、listenPort、timeoutMs | 严格版本/协议、回环监听端口、握手和默认绝对会话期限 |
| targetIp、targetPorts（v1） | 只允许 127.0.0.1 的明确端口 |
| targets、routes（v2） | 确切 IPv4:port 或 opt-in [IPv6]:port 到 direct 或一个受信本机 SOCKS5 上游 |
| ipv6、listenIp（v2） | 默认关闭/127.0.0.1；ipv6:true 允许 IPv6 TCP，listenIp 可为 ::1（仅 IPv6） |
| socks5Upstream | 明确本机上游，不允许自动直连兜底 |
| hostAliases | 静态完整 hostname:port 别名，不查 DNS |
| dnsResolver、dnsHosts | 显式本机 TCP DNS IN/A，所有答复必须在该名称已授权地址集合 |
| dnsHosts6 | 仅 v2+ipv6:true，显式 IN/AAAA 同族、同 authority 授权；无 A/AAAA 自动回退 |
| httpForward | HTTP 单请求 GET/HEAD 明确 opt-in；CONNECT 不改变 |
| udpAssociate | SOCKS5 显式 opt-in、精确回环 UDP 源及后端；v1 用原端口表，v2 还需 udpTargets |
| udpTargets | 仅 v2 + udpAssociate:true；非空同族 direct 回环数值端点子集，必须已在 targets/routes 授权 |
| inbounds（v2） | 独立具名的 1..3 个回环入口（http/socks5/mixed），显式 workers/waiting 全局合计≤4/8；共享根目标/认证/路由，不能混根监听字段 |
| maxDispatchMs | 满队列新连接关闭、超龄在出队时丢弃；不是硬准入期限 |
| tcpSession | 明确双向进展共享 idleMs 与有限 maxSessionMs；仅 TCP 隧道 |
| auth | 可选单用户本机入口鉴权，不放宽目标白名单 |

例如 SOCKS5 v2 配置 `"udpAssociate":true,"udpTargets":["[::1]:18082"]`，
同时在 `targets`/ `routes` 明确授权 `[::1]:18082` 为 direct 并设置 `"ipv6":true`。
UDP 客户端需先绑定源 socket，在关联请求声明与 TCP 对端相同的回环 IP 和非零 UDP 源端口；
不接受全零提示、不学习首包源。默认仍拒绝，不做 UDP DNS，不透过 SOCKS/TLS 上游。

如果同一进程需要 HTTP 与 SOCKS5 两个端口，v2 使用具名 `inbounds`，
代替根 `protocol`、`listenPort`，例如（仍保留根 `targets/routes/timeoutMs`）：

```json
"inbounds": [
  {"name":"web","protocol":"http","listenPort":18081,"workers":1,"waiting":2},
  {"name":"socks","protocol":"socks5","listenPort":18082,"workers":1,"waiting":2}
]
```

每入口可以明确选择 `mixed` 和自己的 HTTP forward/UDP 子集；完整配置见 REFERENCE.md。
实际输出 `listen.web=127.0.0.1:18081` 与 `listen.socks=127.0.0.1:18082`，
已配置所有端点后才启动线程。仅回环。正常 SIGTERM 并不保证排空，错误退出后旧端口可能受内核 TCP 状态影响暂不可立即复绑。

完整字段范围、拒绝条件、错误分类与实际证据见随包 REFERENCE.md。
v1/v2 旧行为不变；配置严格拒绝未知键、重复键、错类型和尾随数据；
不自动读取用户目录或系统 DNS 配置。旧单入口默认2个 worker、4个用户态排队位置。
持续流量不会改变原先默认绝对期限；显式 TCP 长会话支持有界最长1小时。
HTTPS 是标准 CONNECT/SOCKS 隧道上的不透明 TLS 透传，证书校验仍由客户端完成，
没有原生 TLS 终结。显式 v2 UDP 支持同族回环后端（可与客户端地址族不同），不支持混合家族后端、非回环 UDP、域名 UDP 或经上游/TLS 的 UDP。尚未实现或验收：TUN、其他代理协议、
完整 HTTP 方法/请求体/持久连接/chunked 响应、通用 DNS、信号排空、跨平台实机、
真实非回环连接。不得用此候选冒充完整 sing-box。

## 4. 身份与许可

BUILD-INFO.json 记录实际被验收应用源提交及树、打包提交及树、编译器 pin/tree、
编译器与 Zig 二进制 SHA256、工具链锁及版本、可执行文件字节数/模式/哈希和测试清单。
包外 SHA256SUMS 和包内 SHA256SUMS 分别校验压缩包和成员，不混为一谈。
LICENSE-YAVO.txt 保留 Yavo 原 Apache-2.0 许可；LICENSE-NOTICE.txt 解释独立
proxy 仓库尚未指定许可证。本包为仓库所有者测试自用，未自动创建正式发布或新增许可证。

独立的 Linux x86-64 TLS 上游实验入口不在此普通运行包或既有普通 CI 门内。
如需要实际 TLS 包裹 SOCKS5 上游，查看源码仓库的 native/README.md；不能用普通
yavo-proxy 命令启用它，也不能将 HTTPS 透传当成代理自身 TLS。
