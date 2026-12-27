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
普通 GNU/Linux 可分发包的 Release 使用固定 Yavo emit-c 与匹配 runtime，
锁定 Zig 显式 x86-64 baseline target，不改变本地 native build。旧 P24
native 包在无 AVX512 的服务器实际配置启动曾失败（仅 --help 成功不能证明兼容）；
本包的 BUILD-INFO 记录真实 CPU/ISA 及 GLIBC 版本审计，实际目标机仍须测试。
TLS独立包尚未据此宣称同等 CPU/GLIBC 可移植性。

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

### 同一进程选择两个不同的具名出站（可选）

包内 `config-outbounds.json` 仅授权自建回环端点。先确保示例使用的 18080、18082、
18083、18084、18085、18086、18087 都空闲。分别在三个终端执行下面的
命令（将 label/port 分别替换为 direct/18080、alpha/18086、beta/18087），
每个后端拥有独立临时目录：

```sh
label=direct; port=18080 # 另外两次用 alpha/18086 与 beta/18087
demo=$(mktemp -d)
printf '%s\n' "$label" > "$demo/probe.txt"
python3 -m http.server "$port" --bind 127.0.0.1 --directory "$demo"
```

在另外两个终端，在包解压目录中各启动一个普通的自有受限 SOCKS5 上游：
```sh
./yavo-proxy --protocol socks5 --listen-port 18082 --upstream-port 18086
./yavo-proxy --protocol socks5 --listen-port 18083 --upstream-port 18087
```

第三个代理进程加载样例（如前面的双入口演示还在运行，先停止它）：
```sh
./yavo-proxy --config config-outbounds.json
curl -qfsS --noproxy '' --proxy http://127.0.0.1:18084 --proxytunnel http://127.0.0.1:18080/probe.txt
curl -qfsS --noproxy '' --proxy http://127.0.0.1:18084 --proxytunnel http://127.0.0.1:18086/probe.txt
curl -qfsS --noproxy '' --socks5 127.0.0.1:18085 http://127.0.0.1:18087/probe.txt
# 三次分别输出 direct、alpha、beta。停止 alpha 上游后第二条请求失败，不会绕过上游。
```

仅操作者明确选择、信任的本机上游可用；不自动发现、负载均衡、换线或直连回退。
实际用户应在私有配置内修改授权端点和上游。普通包不会接收 TLS 标记的出站；独立 TLS 包的旧单上游命令仍拒绝多出站字段，新混合模式见 native/README.md。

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
只接受明确授权的括号数值 IPv6:端口；静态 hostname 别名与显式受控 AAAA（`dnsHosts6`）可选。UDP 需下方单独显式授权；仍不支持地址范围、scope/zone、任意或公共监听。私有 Linux 网络命名空间中已实测非回环文档地址；未测试真实互联网服务。

## 3. 使用自己的配置

用 `umask 077` 创建私有配置文件并通过 `--config FILE` 启动；不要混用 CLI 选项。
默认监听 127.0.0.1；显式 v2 IPv6 模式可改为仅 ::1。旧单入口只有一种协议；v2 可选具名多入口或明确的 mixed 模式。
显式 v2 才可授权非回环数值目标（IPv6 还需 ipv6:true），每项精确 endpoint:port，最多16项，逐目标指定 direct 或明确受信的具名上游。默认上游为 127.0.0.1；非默认数值上游需 remote:true。IPv4/IPv6 非回环文档地址已在独立 Linux 私有网络命名空间实测，不代表访问过真实公网。默认拒绝未授权的目标，不提供公共代理。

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
| targets、routes（v2） | 确切 IPv4:port 或 opt-in [IPv6]:port 到 direct 或明确具名受信出站 |
| ipv6、listenIp（v2） | 默认关闭/127.0.0.1；ipv6:true 允许 IPv6 TCP，listenIp 可为 ::1（仅 IPv6） |
| socks5Upstream | 旧单个明确本机上游，不允许自动直连兜底 |
| socks5Upstreams（v2） | 1..4 个具名本机 SOCKS5 上游，逐目标精确选择；与旧单上游字段互斥，无故障回退 |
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
### 可选 v2 有序规则路由

旧 `routes` 配置保持不变。若希望以规则选择已有精确端点，将 `routes` 替换为例如：

```json
"routeRules": [
  {"cidr":"127.0.0.0/8","outbound":"direct"},
  {"cidr":"::1/128","outbound":"direct"}
]
```

每个 `targets` 中的明确授权 IP:port 必须有且仅得到一个路由。可用 `domainSuffix` 规范 ASCII 标签后缀选择已配置的静态/DNS 名称，或用 CIDR 选择规范已掩码网段；第一条匹配生效。具名出站必须存在。不同已授权别名的后缀规则指向不同 hop 则拒绝整个配置；规则绝不添加授权目标，也不改变 DNS 答复白名单。规则模式与旧 `routes`、旧单数 `socks5Upstream` 互斥。普通包只支持 direct/普通 SOCKS5，TLS 标记会失败关闭。回环测试已运行，独立非回环文档地址环境能力需另行核实，未宣称真实外部网络验收。

不自动读取用户目录或系统 DNS 配置。旧单入口默认2个 worker、4个用户态排队位置。
持续流量不会改变原先默认绝对期限；显式 TCP 长会话支持有界最长1小时。
HTTPS 是标准 CONNECT/SOCKS 隧道上的不透明 TLS 透传，证书校验仍由客户端完成，
没有原生 TLS 终结。显式 v2 UDP 支持同族回环后端及明确授权的 udpExternal 单族子集，不支持域名或经上游/TLS 的 UDP。统一 Linux 包另有独立隔离 TUN 入口，见包内 README 与 product/README.md；此普通包自身不改系统路由。普通代理已另做 Windows/macOS 原生验收，TLS 和 TUN 的这两个平台仍有限制。当前不支持完整 HTTP 方法/请求体/持久连接/chunked 响应、通用 DNS、所有 sing-box 协议；真实非回环验收只在自建私有网络内进行。

## 4. 身份与许可

BUILD-INFO.json 记录实际被验收应用源提交及树、打包提交及树、编译器 pin/tree、
编译器与 Zig 二进制 SHA256、工具链锁及版本、可执行文件字节数/模式/哈希和测试清单。
包外 SHA256SUMS 和包内 SHA256SUMS 分别校验压缩包和成员，不混为一谈。
LICENSE-YAVO.txt 保留 Yavo 原 Apache-2.0 许可；LICENSE-NOTICE.txt 解释独立
proxy 仓库尚未指定许可证。本包为仓库所有者测试自用，未自动创建正式发布或新增许可证。

独立的 Linux x86-64 TLS 上游实验入口不在此普通运行包或既有普通 CI 门内。
如需要实际 TLS 包裹 SOCKS5 上游，查看源码仓库的 native/README.md；不能用普通
yavo-proxy 命令启用它，也不能将 HTTPS 透传当成代理自身 TLS。需要显式Linux协作SIGINT/SIGTERM停机时，使用独立的统一TLS-capable包及其 `--graceful-stop` 选项；本普通包保持旧信号行为。

## 明确配置你有权使用的远端 SOCKS5 代理

v2 的 `socks5Upstreams` 具名出站现在可显式配置数值上游地址和
RFC 1929 用户名/密码。以下只是文档示例，两个 IP 属于文档地址，
并非可连接到互联网的服务。必须换成你明确有权访问的服务、目标和凭据；
不要把真实凭据提交到 Git、日志或命令行。

```json
{
  "version":2,
  "protocol":"socks5",
  "listenPort":1080,
  "timeoutMs":15000,
  "tcpSession":{"idleMs":60000,"maxSessionMs":3600000},
  "targets":["198.51.100.20:443"],
  "routes":{"198.51.100.20:443":"authorized-proxy"},
  "socks5Upstreams":[{
    "name":"authorized-proxy",
    "ip":"192.0.2.10","port":1081,"remote":true,
    "username":"REPLACE_WITH_YOUR_UPSTREAM_USER",
    "password":"REPLACE_WITH_YOUR_UPSTREAM_SECRET",
    "tlsName":"proxy.example.test","tlsCa":"trusted-proxy-ca.pem"
  }]
}
```

保存为权限受限的 `proxy.json`（例如 0600），并在可信配置工作目录
放置授权的上游 CA 文件。用对应的实际安装包运行：

```sh
chmod 600 proxy.json
# 安装包默认路径；这里在自己的私有配置/CA目录执行。
APP="$HOME/.yavo-proxy/current/bin"
"$APP/yavo-proxy-tls" --check-config proxy.json
"$APP/yavo-proxy-tls" --config proxy.json
```

`--check-config FILE` 只解析现行配置并验证本地 TLS 信任材料，
成功输出 `config=ok`；不绑定端口、不连接或查询任何 DNS、
不验证远端在线、密码正确或远端证书实际匹配。正式运行才做真实握手。
旧普通入口同样支持 `yavo-proxy --check-config FILE`，
但带 TLS 出站的配置明确拒绝，不能自动降级到明文。

- 非默认上游 IP（包括 `127.0.0.2`、IPv6）必须显式设置
  `"remote":true`。IPv6 还要求根字段 `"ipv6":true`，IP 写规范
  数值地址，不带方括号、zone ID 或主机名。独立的目标精确授权、
  DNS 目标验证和路由规则仍有效；上游本身和目标不是同一个授权表。
  端口冲突继续保守拒绝；不支持不明确的出站自循环。
- `username` 与 `password` 必须同时设定，1..255 UTF-8 字节，
  禁控制字符，用户名也禁冒号。只向这个已选上游提出 USER/PASS 方法，
  不接受 NOAUTH 选择，不把凭据交给目的应用、其他出站或日志。
  未设置则沿用原来只支持 NOAUTH 的出站。
- 普通明文上游的配置删去两个 TLS 字段后用普通 `yavo-proxy`。
  **RFC1929 明文 SOCKS 上游会发送口令，即使目标应用是 HTTPS。**
  对需要上游信道保密的场景，用匹配 CA/SNI 的 `yavo-proxy-tls`；
  TLS 失败不可切回明文或 direct。信任文件相对启动工作目录；
  不自动选择系统 CA、环境变量、主机名 bootstrap DNS 或备用路由。
- 目标必须由精确 endpoint、已授权名称或下文显式 targetPolicy 授权。
  不支持默认任意目标、订阅导入、通用 DNS，
  不改宿主路由。TUN 模式继续使用现有安全隔离方式，未扩大 UDP 授权。

## 日常 TCP 目标政策（显式 v2，P35）

旧 `targets` / `routes` / `routeRules` 仍是精确授权，优先于新政策；
没有 `targetPolicy` 的配置完全保持旧行为。新政策是单独、明确的操作者授权，
最多16条，每条1..16个明确端口，依声明顺序第一条匹配，失败即结束，不尝试后续条目。
相同网络/域后缀的端口交集为冲突，互不相交的端口可选不同出站。网段需规范且已掩码；
域后缀必须完整ASCII多标签（不含前/后导点、Unicode、IDNA），`*` 是**明确**全部规范域名授权。
每个域政策必须给出同一地址族的1..16个 `answerCidrs`；IPv6另需 `ipv6:true`。
DNS A / AAAA 按该族选择，不自动跨族、搜索或回退。配置可不含 `targets` /
`routes`，若有精确目标则仍必须给它们原来的路由。

随普通包附 `config-target-policy.json` 为仅文档网段的示例，不是远端服务。
先复制到私有目录，明确配置自己信任的本机 DNS-over-TCP 服务；
`--check-config` 不拨号。要允许实际日常浏览，可自行选择例如：

    "targetPolicy": [
      {"cidr":"0.0.0.0/0","ports":[80,443],"outbound":"direct"},
      {"domainSuffix":"*","ports":[80,443],"answerCidrs":["0.0.0.0/0"],"outbound":"direct"}
    ]

这意味着显式授权广泛数值/域名的 HTTP/S TCP 目的地址，**不是默认配置**；
可改窄网段、域后缀或具名出口，按需要使用入口认证和私有配置。新政策总是拒绝
固定前端127.0.0.1或::1、IPv4链路本地、非法/未指定/组播及精确已配置上游；
默认另拒绝IPv4 RFC1918、127/8、100.64/10及IPv6 ULA，
需明确 `"privateAddresses":true` 才允许其余符合授权的私有范围。
旧精确授权仍可访问自己明确配置的本机服务。任何 DNS 答复都必须完整验证，
若一个地址不在政策范围、与现有精确端点出口冲突、无效或解析失败，整个请求失败。
一个请求只选择一个不可变数值目的端点，绝不再次解析、改出口或明文回退。

域政策复用显式可信数值 DNS TCP 服务（默认127.0.0.1，其他地址见下节；填写 `dnsResolver` 的
ip/port/timeoutMs），不发现系统DNS、不把用户授权域名用作上游服务器的bootstrap。
每次一个 TCP 查询、共同握手期限，至4096字节、32个回答、至8个完整CNAME链环节，
解析只允许已读名称边界的向后压缩指针。支持同帧完整CNAME→A/AAAA，
拒绝循环、跨族/无终点/无关/混合未授权答案；不发第二个追踪查询，不接受
authority/additional、DNSSEC、EDNS、UDP 或缓存，需受信递归解析器返回完整最终答案。
不是通用解析器。

目前政策仅用于 HTTP CONNECT、SOCKS5 CONNECT，以及已有 opt-in 的单请求
普通HTTP GET/HEAD direct/明文SOCKS 路径。TLS-SOCKS5出站仍不支持非CONNECT HTTP；
TLS上游CA/SNI和认证合同不变。旧UDP仅精确子集；TUN入口明确拒绝 `targetPolicy`，
不生成宽泛系统路由。监听仍只能本机环回；不提供公共中继，不声称所有sing-box协议。


## 具名标准 HTTP CONNECT 出站（显式 v2）

使用新字段 `outbounds`，不得与旧具名或单一出站字段混用。
每项 `name`、`type`（`http` 或 `socks5`）、数值 `ip`、`port` 严格验证。
非默认上游需 `remote:true`；可选成对 username/password（HTTP 使用 Basic），
成对 tlsName/tlsCa 仍使用已有证书和名称验证，仅 TLS-capable 入口支持。
真实口令不得写入命令行/日志。明文 HTTP Basic 会向上游暴露口令。
路由只选择一个已授权出口，无备用/明文/direct fallback。

统一包已安装时，在无关 cwd 开始也可安全准备自己的配置：

```sh
APP="$HOME/.yavo-proxy/current/bin"
CFG="$HOME/.config/yavo-proxy"
umask 077
mkdir -p "$CFG"
(set -C; cat "$HOME/.yavo-proxy/current/package/ordinary/config-http-outbounds.json" > "$CFG/http-example.json")
"$APP/yavo-proxy" --check-config "$CFG/http-example.json"
```

示例是文档地址，不是真服务，需修改授权目标和可信上游后才运行。
检查配置不连接网络。实际运行 `"$APP/yavo-proxy" --config "$CFG/http-example.json"`。
TLS 配置中的 CA 是严格相对**启动工作目录**（不读取环境信任或绝对路径），
例如在私有配置目录放置操作者自己的 CA 文件，`cd "$CFG"` 后运行
`"$APP/yavo-proxy-tls" --check-config yavo-proxy-tls.json` 再启动。
不支持隐式上游 hostname bootstrap 或系统 DNS。

HTTP 入站 CONNECT 可经明文或已验证 TLS 的 HTTP CONNECT 上游，成功仅传递
实际字节；直接用已授权数值 authority 发送握手。普通 GET/HEAD 可经
明文 HTTP CONNECT 上游，TLS 上游的普通非CONNECT HTTP仍明确拒绝。
HTTP 出站不返回 SOCKS5 所要求的已真实绑定端点，故 SOCKS5 CONNECT
到 HTTP 出站返回 REP7，TUN 入口也在启动时拒绝这类配置，不伪造 BND。
保留正常 SOCKS5 出站或 direct 的真实 BND 和原有 UDP 约束。

可选统一包内 `service/yavo-proxy.service` 和 `service/yavo-proxy-tls.service`
为 systemd 用户级模板，默认安装前缀及上述配置目录；手动复制、检查及启动。
普通信号行为不变；TLS 模板显式请求现有有界协作停机。
安装器不会自动创建、启用或重启服务，亦不会修改 PATH/宿主路由。

### 显式数值 DNS-over-TCP 解析器

原默认 `dnsResolver:{"ip":"127.0.0.1","port":5353,"timeoutMs":2500}`
完全不变。这仍要求由操作者配置实际支持标准 DNS-over-TCP 的可信服务。
v2 另支持两个明确且互斥的选择：

* `"local":true`：非默认但本机的环回地址，例如实际启用
  DNS TCP 的 127.0.0.53:53 服务；IPv6 `::1` 另需根字段 ipv6:true。
* `"remote":true`：操作者有权使用的明确非环回数值 IPv4 或 IPv6
  地址/端口。IPv6 同样需要 ipv6:true。不自动发现任何解析器，
  也不使用系统 resolv.conf、搜索后缀或备用服务器。

不把此配置解释成应用目的地授权：同一 exact resolver endpoint
不能出现在应用 targets 中，也不能从 targetPolicy 或 DNS 回复中作为
可拨号应用目标导出；与监听/具名上游端口的既有保守冲突规则仍有效。
每次只连接指定数值 endpoint，核对实际 peer，严格验证全部回复，
不因失败换 resolver 或回退其他地址。同一查询的期限如旧。
这是可信明文 DNS-over-TCP（并非 DoT/DoH/DNSSEC），请勿误用不可信解析器。
上游服务器本身仍需数值 ip；目标 DNS 配置绝不充当上游 bootstrap。

统一安装包另附 `current/package/ordinary/config-resolver-endpoint.json`
为本机 stub 与文档网段示例。先复制到私有目录并以自己的实际授权替换；
`--check-config` 只做离线校验，不会联系 stub。

## 常用配置：直接访问或经过已获授权的加密 SOCKS 上游

统一安装包 `current/package/ordinary/config-daily-direct.json` 和
`config-daily-tls-upstream.json` 是两个明确可选的模板，不是默认自动启用的路由。
前者用本机显式 DNS TCP stub 127.0.0.53:53，HTTP 入站 1080（含单请求 GET/HEAD）
与 SOCKS5 入站 1081；仅 IPv4，广泛授权公有数值/域名的80/443 TCP端口。
配置 broad CIDR 和 `*` 即是操作者主动授权，不等于公共中继：
监听仍为127.0.0.1，私有/固定环回/链路本地等网络按既有条件拒绝。
如本机其他用户也可连接回环，按需设置已有 `auth`（私有配置文件权限0600）。
确保该 DNS stub **实际提供 TCP**，否则换用你的可信数值解析器，勿依赖系统隐式DNS。
单个域政策只选择一个地址族，未启用自动A/AAAA fallback。

加密上游模板使用 TLS 封装 SOCKS5，要求明确可信服务，
`proxy.example.test` 是保留示例域名，不是真实服务。替换 hostname、
tlsName（通常是服务证书的 DNS 名）、端口、CA 和你实际授权的 answerCidrs；
如上游要求 RFC1929 认证，在私有出站记录设成对 username/password。
CA 文件 `upstream-ca.pem` 必须由你从可信来源提供，不能关闭校验。
准备配置：

```sh
APP="$HOME/.yavo-proxy/current/bin"
SAMPLE="$HOME/.yavo-proxy/current/package/ordinary"
CFG="$HOME/.config/yavo-proxy"
umask 077
mkdir -p "$CFG"
(set -C; cat "$SAMPLE/config-daily-direct.json" > "$CFG/yavo-proxy.json")
"$APP/yavo-proxy" --check-config "$CFG/yavo-proxy.json"
# 选择直接模式，前台运行；停止用当前进程的 Ctrl-C：
"$APP/yavo-proxy" --config "$CFG/yavo-proxy.json"
```

另一终端的应用可使用 `http://127.0.0.1:1080` HTTP 代理或
`socks5h://127.0.0.1:1081` SOCKS5 代理；不要连接未授权服务。
加密模式需你先私下修改模板和CA，固定工作目录：

```sh
(set -C; cat "$SAMPLE/config-daily-tls-upstream.json" > "$CFG/yavo-proxy-tls.json")
# 编辑私有配置、提供相对CA文件后：
cd "$CFG"
"$APP/yavo-proxy-tls" --check-config yavo-proxy-tls.json
"$APP/yavo-proxy-tls" --config yavo-proxy-tls.json --graceful-stop
```

两份模板的监听端口相同，一次只启动一个。
经TLS上游的普通非CONNECT HTTP未支持；需应用使用HTTP CONNECT或 SOCKS5。
不要把本机明文入口和上游已加密信道混淆。

### 独立上游 hostname bootstrap

新 typed v2 outbounds 可用 `hostname` 替代数值 `ip`，不可同时给两者。
必须 remote:true、明确单族 `answerCidrs` 及根字段 `bootstrapResolver`。
默认拒绝私有/固定环回/链路本地/无效地址；个别私有网络需额外
privateAddresses:true 且明确CIDR，固定入口127.0.0.1和::1仍不可作答案。
bootstrapResolver 使用前节相同的严格数值端点语法；与目标dnsResolver
是独立角色。可明确让二者使用同一可信服务，但不默认为彼此的备用。
所有最终地址都按对应名称自身的答案CIDR与控制面冲突检查验证，
拒绝混合未授权答案、CNAME循环/断链、目标表/解析器/其他上游冲突。
整个启动共享一个有界bootstrapResolver.timeoutMs；全部成功才选定每个
唯一数值上游端点、绑定监听和开始处理请求。不会自动刷新、再次解析、
访问系统DNS或更换上游。需要更新端点时显式重启。
TLS名称继续由独立tlsName与CA验证，不由bootstrap DNS结果替换。
`--check-config` 只验证结构和本地信任材料，无DNS或拨号，不能证明实际服务可连。
TUN入口明确拒绝hostname bootstrap和宽泛targetPolicy：仍为显式隔离、精确数值目标，
普通TUN可选严格UDP，TLS TUN仅TCP。没有自动改写系统路由，也未支持所有sing-box协议。
