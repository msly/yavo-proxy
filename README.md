# yavo-proxy

一个用普通 Yavo 模块实现的本地 HTTP/1.1 CONNECT、SOCKS5 CONNECT、显式可选普通 HTTP GET/HEAD 和 UDP ASSOCIATE 代理。它只连接**操作者明确授权的数值端点**，或显式新 v2 独立目标政策允许的请求级数值端点。旧 CLI 与 v1 配置仍仅允许 `127.0.0.1`；显式 v2 可选择有限的完整数值 TCP 端点（默认 IPv4:port；另需 `ipv6:true` 才允许 `[IPv6]:port`，包括操作者明确许可的非回环端点），逐端点选择 direct 或明确配置的受信 SOCKS5 上游（远端数值地址需额外 opt-in）。监听默认 `127.0.0.1`，显式 IPv6 模式可选仅 `::1`，没有默认任意目标、通配监听或默认外连；广泛目标政策必须明确配置。支持显式入站用户名/密码认证（HTTP Basic 或 SOCKS5 USER/PASS），默认关闭。静态名称别名不查 DNS；可选择受信本机 DNS-over-TCP 解析器，在该名称的预授权数值地址集合内确认并选择目标。Linux 私有网络命名空间中已验证显式文档地址的实际 TCP 连接；真实外部网络部署没有验证，见下文。

普通入口固定 Yavo 网络基础库 `bd761b564bec48729dc22a3157fea4eb7ac9fa0b`（NET07/08，已合入该主仓）；独立 TLS 入口固定实验 native/owned-service 编译器 `b7e01db6b9073e357d2748c4cd9adc7e1e8b2912`（NET13R1，非正式发行 API）。已发布的 `v0.7.0-rc.3` 不含这些新接口。实际验收环境为 Linux x86-64；Python、curl 与 OpenSSL 开发依赖是构建/测试工具，并非普通代理运行所需。

## Linux x86-64 候选包（无需编译器）

### 可分发普通 Linux GNU 版本的 CPU 合同

早期 native CI 普通包（包括 P24 `4ce6413`）在 CI 主机的 AVX512 CPU
上全部回环门通过，然而实测在仅有 AVX2 的 Linux x86-64 / glibc 2.36
服务器上，`--help` 虽成功，完整规则配置启动却返回132 / Illegal instruction，
没有 readiness 或连接。原 ELF 的确含 AVX512 指令。不能把同主机通过、
ELF machine 或 glibc 符号版本等同于任意 x86-64 CPU 兼容。

为避免要求用户更换编译器或系统依赖，普通可分发 Release 使用
[独立可复验的构建脚本](tools/build-portable-linux.py)：固定现有 Yavo
`emit-c app/main.yv` 的原样 C、匹配已嵌入 runtime 头、当前驱动的
`-std=c17 -fno-strict-aliasing -O2 -s`，仅由锁定 Zig 显式选择
`-target x86_64-linux-gnu`（当前实际预期 x86-64 baseline）。
记录成功的实际 compiler CPU/features/target、源码/头/工具链 SHA、
生成 C、ELF 指令审计和 glibc 符号版本。该 GNU 2.31 目标的实际动态
依赖严格为 libc、ld-linux 和 libpthread（三项系统库，较新 glibc 已将
pthread 实现并入 libc）；构建、打包、解包均核对，不允许其他依赖。
只有旧门完整通过且同一包
独立解包再次通过才上传。项目本地 native build、native Debug 和
原有编译器 CLI 不改变；此脚本专用于普通可分发 GNU Release，不是假称
编译器添加了一个新目标。目标机真实程序运行仍需独立实测；该修正不
代表每个Linux发行版、TLS依赖或TUN已兼容。


仓库所有者获得的已测试二进制 tar.gz 可直接解包运行；源码树 QUICKSTART.md 也是随包 README.md。包外及包内 SHA256SUMS、BUILD-INFO.json 分别记录归档/二进制、源树、编译器和 Zig 身份。示例默认仅授权明确自有回环目标。本阶段没有创建 Release，也没有为 proxy 选定独立许可证；随包保留 Yavo 原许可及归属说明。

## 当前能力与边界

这是具有实际协议和资源验收的开发候选，并非 sing-box 的完整替代品。两种可执行文件分开构建与验证，不允许 TLS 失败后隐式切到普通明文入口。

| 能力 | 普通 `yavo-proxy` | 独立 `yavo-proxy-tls` |
| --- | --- | --- |
| HTTP CONNECT / SOCKS5 CONNECT、HTTPS 透传 | 支持 | 支持，经 direct、普通 SOCKS5 或实际验证的 TLS-SOCKS5 上游 |
| HTTP 普通代理 | 显式 GET/HEAD、单请求、有限流式响应 | 混合入口支持 direct/普通 SOCKS5 路由；TLS 上游拒绝 |
| 入站 | 单入口或显式 v2 1..3 个具名、http/socks5/mixed，本机 IPv4/IPv6 | 混合入口同左；旧 TLS 单上游命令仅单入口 |
| 数值目标及路由 | IPv4/IPv6 精确白名单、direct 或显式 v2 的 1..4 个具名受信 SOCKS5 上游（逐目标唯一选择） | 混合入口另支持各自 CA/名称的 TLS-SOCKS5 出站；旧单上游命令保持原合同 |
| 名称授权 | 静态完整 authority；受控本机 DNS-over-TCP A/AAAA 分别显式选择、全答复白名单；新独立目标政策支持有界同帧CNAME | 同一授权与 DNS 逻辑，无隐式回退 |
| 入站认证 | 可选 HTTP Basic/SOCKS5 USER/PASS，本机明文 | 同 |
| SOCKS5 UDP | v1 IPv4；v2 显式同族 direct 回环子集；独立 SOCKS5 入口另有严格 `udpExternal` 非回环数值直连子集，需指定实际本机源地址 | 混合入口仍只支持原回环子集；TLS 上游及旧单上游命令拒绝 |
| TLS | 不透明 HTTPS 透传，代理不做 TLS 终结 | OpenSSL 3 验证 CA/DNS SAN，外层 TLS1.2/1.3；不做 MITM 或客户端入站 TLS |
| 资源控制 | 明确队列、worker、握手/session 期限；多入口合计最多4 worker/8等待 | 混合入口同左；可选 Linux SIGINT/SIGTERM 关闭监听/丢弃未派发任务，活跃会话按原期限结束 |
| 独立 Linux TUN 助手 | 固定成熟 Hev/lwIP、由可信调用方交付既有 TUN FD，不自动更改宿主网络；见 [native/tun](native/tun/README.md) | 非默认发行二进制、不是系统自动透明代理 |
| 其余协议、自动系统/透明代理、任意广域 UDP、通用 DNS、任意公网代理 | 尚未实现 | 尚未实现 |

上一阶段已独立实测普通16项原生、227组 Debug/Release、TLS21组 Release 和21组 ASan/UBSan。当前门保留原有序名称摘要并增加多出站6组和1项原生、TLS合法新格式拒绝2组。**当前集成工作流保留全部旧门，另外要求普通防TLS降级1组、混合TLS4组和真实停机4组：精确提交普通 Debug/Release 各239、18项原生（含规则路由5组），独立TLS33+33（含规则路由2组）及独立信号宿主32轮/版，且必须实测同一归档解包的可执行文件后才允许上传。** 只有相应 Actions 的真实成功回执才是此精确版本的远端证明，不能拿旧版本回执代替。所有运行测试仅为 Linux x86-64 自建本机回环，未验真实非回环连接、跨平台实机或正式部署。不自动建 Release，不为独立代理项目选择许可证。

## 三分钟源码试用

在项目根目录、已配置 Yavo 与锁定 Zig 的 Linux 环境：

```sh
yavo check --project yavo.json --entry proxy
mkdir -p out
yavo build --project yavo.json --entry proxy -o out/yavo-proxy
```

`build --project` 不覆盖已有文件；重建请选择新的输出文件名。下面用三个终端，确认示例端口空闲。后端只提供一个新建临时目录中的文件，不暴露当前工作目录。

```sh
# 终端 1：准备仅供本机访问的演示后端（实际使用时换成自己的服务）。
demo=$(mktemp -d)
printf 'hello through yavo-proxy\n' > "$demo/probe.txt"
python3 -m http.server 18080 --bind 127.0.0.1 --directory "$demo"
```

```sh
# 终端 2：启动代理。省略 --listen-port 时使用系统分配的空闲端口。
./out/yavo-proxy --upstream-port 18080 --listen-port 18081
# listen=127.0.0.1:18081
```

```sh
# 终端 3：--noproxy '' 防止 curl 自带的 localhost 例外绕过代理。
curl -qfsS --noproxy '' --proxy http://127.0.0.1:18081 --proxytunnel \
  http://127.0.0.1:18080/probe.txt
# hello through yavo-proxy
```

在 SOCKS5 模式下，不需修改演示后端：先停止上面的代理，再启动独立的监听器（旧 CLI 单入口只有一种协议；显式 v2 named/mixed 见下文）。

```sh
./out/yavo-proxy --upstream-port 18080 --listen-port 18081 --protocol socks5
```

```sh
curl -qfsS --noproxy '' --socks5 127.0.0.1:18081 http://127.0.0.1:18080/probe.txt
# hello through yavo-proxy
```

省略 `--protocol` 仍是原 HTTP CONNECT；也可明确指定 `--protocol http`。重复或未知值拒绝，不自动嗅探或退回其他协议。

## 显式 v1 配置与多目标路由

如需让同一个监听器服务两个自有回环服务，确认两项端口均为自有服务；在独立文件（例如 `proxy.json`）中写：

```json
{
  "version": 1,
  "protocol": "http",
  "listenPort": 18081,
  "timeoutMs": 30000,
  "targetIp": "127.0.0.1",
  "targetPorts": [18080, 18082]
}
```

```sh
./out/yavo-proxy --config proxy.json
```

原六个字段仍全部必填；显式可选键为 `maxDispatchMs`、`udpAssociate`、`socks5Upstream`、`routes`、`tcpSession`、`hostAliases`、`httpForward`、`dnsResolver`、`dnsHosts` 和 `auth`。严格拒绝未知字段、重复字段（包括解码后重名）、不支持的版本、错误类型及尾随数据。规则如下：

- `protocol`: `http` 或 `socks5`；每个监听器仍只使用一种握手协议。
- `listenPort`: 整数 `0..65535`；`0` 为系统分配端口。v1 监听地址始终为 `127.0.0.1`；v2 可显式选择 `::1`，两者均不支持通配监听。
- `timeoutMs`: 整数 `50..60000`，默认是每个已开始处理会话的绝对期限；显式使用 `tcpSession` 时仍限制完整入站/出站握手。
- `udpAssociate`（可选）: JSON 布尔值，省略为 false。只有 `protocol` 为 `socks5` 时允许 true，对应 CLI 显式 `--udp-associate`，不得与 HTTP 模式混用。该选项仅开启下述受限 UDP 关联，不改变 TCP/UDP 回环目标授权。
- `tcpSession`（可选，**仅显式 JSON 配置**）: 严格对象 `{"idleMs": 30000, "maxSessionMs": 3600000}`。仅 TCP 隧道；不能和 `udpAssociate: true` 同时开启。详见下文。
- `maxDispatchMs`（可选）: 整数 `1..60000`；存在时启用过载拒绝与出队年龄检查。省略仍沿用原阻塞策略，不把 0 或其他非法值当作默认。对应旧 CLI 的新可选项 `--max-dispatch-ms N`。
- `targetIp`: 必须精确为 `127.0.0.1`（JSON 字符串解码后比较）。实际目的地不能是域名、IPv6、其他 `127/8` 地址或任意外连。
- `httpForward`（可选，仅 JSON）: 布尔值，默认 false；仅 HTTP 监听可启用 true，将受限的普通 HTTP/1.1 GET/HEAD 转为一条本地 origin 请求。CONNECT 原行为不变，详见下文。
- `hostAliases`（可选，仅 JSON）: 已授权实际端口到明确请求 `hostname:port` 的严格映射，例如 `{"18080":"docs.test:443"}`；详见下文。
- `dnsResolver` 与 `dnsHosts`（可选，仅 JSON，必须同时存在）: 预授权完整域名/端口后才向明确配置的本机 TCP 解析器发起有限 IN/A 查询，详见下文。
- `auth`（可选，仅 v1/v2 JSON）: 严格单用户 `username/password` 对象；设置后要求入站认证，默认不变。详见下文。
- `targetPorts`: 1 至 16 个互不相同的整数 `1..65535`，不允许与显式监听端口冲突。所有数字采用整数拼写，不接受浮点/指数/字符串。
- 配置文件上限 8192 字节，单次显式打开并读取至 EOF，验证 UTF-8；拒绝目录、末段软链和特殊文件。使用 `std/input` 原有文件边界，不声称固定父目录、抵抗操作者修改配置文件的原子快照。读完后即关闭文件，常驻进程不重新读取配置。
- `--config FILE` 必须独占：不与任何旧选项合并或自动覆盖，不自动扫描工作目录或用户目录；旧 CLI 仍要求 `--upstream-port` 并保持原默认值。配置/参数错误退出 2、不启动服务，文件错误输出分类与 0 基字节位置。绑定失败仍退出 1。若系统选出的监听端口恰好与允许目标重复，则关闭监听并拒绝启动。

发往 `127.0.0.1:18080` 或 `127.0.0.1:18082` 的合法 CONNECT 会分别连接对应服务，不会选第一个端口兜底。HTTP 的请求目标与 `Host` 必须一致（仅允许已授权名称的 ASCII 大小写不同），即使两个端口均在授权表中；SOCKS5 核对二进制 IPv4/端口或显式名称。共同的路由函数只返回授权表中的端口。一个目标拨号失败时，不回退到另一个。以上目标配置是操作者授权；如果未另设 `auth`，不会验证客户端身份。



### 显式入站用户名/密码（保持本机监听）

在 v1 或 v2 配置中可选添加（以下不是可用的缺省密码，务必换成自己的唯一强密码，不要提交到 Git）：

```json
"auth": {"username": "<your-username>", "password": "<your-strong-password>"}
```

- 只允许这两个必填字段；拒绝未知、重复、解码后重名、缺项、非字符串。每个值为有效 UTF-8 字符串，**1..255 字节**（不是 Unicode 字符数）；拒绝 ASCII/C1 控制字符、DEL、空值，用户名不得包含冒号，密码可以包含冒号。字节精确匹配，不做大小写折叠、Unicode 规范化或隐式编码转换；为与客户端 NFC 转换兼容，建议配置 NFC 形式。无该对象仍是原不认证行为；旧 CLI 不提供传密码的参数，也不隐式读取环境或用户目录中的密码。
- SOCKS5 入站采用 [RFC 1929](https://www.rfc-editor.org/rfc/rfc1929.html) 的 USER/PASS（方法 `0x02`），设置后只选择该方法，即使客户端同时提供 NO AUTH 也不能降级；不支持/未提供返回 `05 ff` 后关闭。读取版本1、1字节用户名长度及内容、1字节密码长度及内容；使用原有限握手时钟（短读不续期）。正确返回 `01 00` 后才读取/验证下一请求，错误返回 `01 01` 后关闭，无法在期限内完成则关闭，绝不请求解析器或拨目标。允许合法报文跨任意 TCP 读边界及与后续请求合并；不会提前透传凭据。UDP ASSOCIATION 若启用，则同样先认证 TCP 控制会话，并继续按当前声明的本机 UDP 源端点限制。UDP 每个报文本身**没有密码或密码学认证**。
- HTTP CONNECT 和普通 GET/HEAD 共享同一个头部解析与认证检查。依据 [RFC 7617](https://www.rfc-editor.org/rfc/rfc7617.html) 与 [RFC 9110 §15.5.8](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.8)，要求唯一 `Proxy-Authorization: Basic ...`，按标准 Base64 严格解码（不接受缺失所需填充、非标准字母表、非零尾部位、非法尾部数据、空值或内嵌空白；最多684个编码字符）。首冒号分隔用户名与密码。缺失、错误、语法可解析但不合法的认证字段或重复认证字段返回 `407 Proxy Authentication Required`，带 `Proxy-Authenticate: Basic realm="yavo-proxy", charset="UTF-8"`，关闭连接。非法 HTTP 头、超长头、方法或请求体仍遵守原语法/期限拒绝条件（如400/405/431）；这些错误可能先于认证判定，均不拨号。正确认证后**仍必须通过原目标/Host/route 及 DNS 响应授权**，不能扩展目标。
- 凭据只用于入站认证，普通 HTTP 的代理凭据字段始终剥离（未设认证时也剥离，保持旧合同）；origin 自己的 `Authorization` 是不同字段，按原转发规则保留。CONNECT 完成后只透传应用流，不把入站认证头传给对端，也不解析隧道内部应用协议。具名 SOCKS5 上游仍只 NO AUTH，**不会复用或发送入站用户名和密码**。运行时不记录请求头或用户名/密码/认证token；错误采用通用状态/配置字节位置而不是凭据内容。
- **安全边界：** 这是共享本机用户名/密码门，不是 TLS 或操作系统身份、密码哈希存储、权限管理、恒定时间、防暴力破解或安全擦除。Base64不是加密，SOCKS USER/PASS是明文；即使隧道中的 HTTPS 受到保护，入站客户端到本机代理的握手凭据仍可能被能监听该通道或读取进程内存的主体看到。仅回环监听，不能对外开放。操作者须用私有目录、`umask 077` / `chmod 600` 等保护自己的配置（本程序未校验 POSIX 文件权限），不把真实密码写入命令行、仓库、CI、截图、日志或附件；客户端使用自己的安全设置入口保存认证凭据。无全局凭据表、无外部认证服务或自动改配置。不要以此代替系统隔离。
- `tests/auth_loopback.py` 全部使用明确标注的合成测试凭据，真实 HTTP/SOCKS5/HTTPS透传/普通HTTP/UDP 控制、认证拒绝前不见 DNS/目标/上游、8/7 FD、上限、短读、错误CA、目标授权保持及原生回归；运行日志不含凭据，测试客户端参数只适用于合成值。

### 显式 v2 多 IPv4 端点（TCP，默认不启用 IPv6）

需要处理两个主机的相同端口时，必须显式改用 v2 配置。例子（全部为自己的本机服务，且确认端口未被占用）：

```json
{
  "version": 2,
  "protocol": "http",
  "listenPort": 18081,
  "timeoutMs": 30000,
  "targets": ["127.0.0.1:18080", "127.0.0.2:18080"],
  "socks5Upstream": {"name": "local-hop", "ip": "127.0.0.1", "port": 1080},
  "routes": {
    "127.0.0.1:18080": "direct",
    "127.0.0.2:18080": "local-hop"
  },
  "hostAliases": {
    "127.0.0.1:18080": "docs.test:443",
    "127.0.0.2:18080": "docs.test:8443"
  }
}
```

- v2 用 `targets` 替换 v1 的 `targetIp` 和 `targetPorts`（不能混用）；`routes` 必填，且精确覆盖每个端点。保留 `version`、`protocol`、`listenPort`、`timeoutMs` 及其余 TCP 可选配置的严格 JSON 约定。每个配置最多16个唯一规范数值端点；未开启 IPv6 时仅 IPv4:port。端口相同不等于同一端点。JSON转义解码后比较完整身份，拒绝重复、未知路线、缺失路线、别名冲突及 v1/v2 混写。CLI/v1 默认及旧字段保持原仅回环策略（未授权其它地址拒绝）。
- 数字地址必须规范四段十进制，各段0..255、无前导零和替代表示；拒绝0/8、224..255首段（多播/保留）、末段255（保守拒绝广播拼写）、任意范围/子网/通配；未开启下节策略时拒绝 IPv6。具体子网广播/本机路由由 OS 网络配置决定，不宣称识别每个网络的定向广播；TCP不启广播。非回环地址也只允许操作者明确逐项列入，无自动网络发现、无默认放行。IPv4 默认监听、受信上游和 DNS 解析器仍固定为 `127.0.0.1`；冲突检查基于完整 IP:port，包括系统分配监听端口，不能连接自己的监听端点。与另一个 IP 使用相同端口合法。受信上游的实际网络行为不受本程序控制。
- `routes`、`hostAliases`、`dnsHosts` 的键改为完整规范数字 authority，静态名称仍唯一映射一个数字端点。HTTP CONNECT、普通 GET/HEAD、SOCKS5 CONNECT 共用一个归一后的 TCP 目标表与选择/拨号路径；无按 port 单独回退，无选择同端口另一目标。v2 UDP ASSOCIATE 需额外显式提供同地址族、direct 回环的 `udpTargets` 数值端点子集，或独立 SOCKS5 入口的明示非回环 `udpExternal`；仅 `udpAssociate:true` 仍在启动前拒绝。旧 v1 的独立回环 UDP 合同不变。详见下方 UDP 说明。
- v2 的 A-only 可选 DNS 配置沿用 `dnsResolver`（本机 TCP DNS 服务）和 `dnsHosts`；显式 AAAA 配置独立见下节。同一个完整虚拟 hostname:port 可以在 v2 明确关联多个不同 IP、但相同**实际目标端口**的记录。例如：

```json
"dnsResolver": {"ip": "127.0.0.1", "port": 1053, "timeoutMs": 500},
"dnsHosts": {
  "127.0.0.1:18080": "docs.test:443",
  "127.0.0.2:18080": "docs.test:443"
}
```

  只对已授权完整虚拟 authority 查询；按此 authority 的集合校验整帧每一条 A/IN 与结果边界。即使另一地址属于全局其它目标，只要未属于此次名称+虚拟端口的集合，亦整帧拒绝。完全合法后选择 DNS 回复顺序的首个地址，并从已归一的目标表确定其实际端口和 route。没有重新解析、缓存/TTL 利用、失败时切换任何其他 A 或改为直连。不允许 DNS 暗改端口；同名不同虚拟端口独立，静态与动态同一完整虚拟 authority 冲突拒绝。v1 仍只允许单个名称对应一个回环端点。
- v2 默认受信上游收到已授权的实际数字 IPv4:port；成功 SOCKS BND 校验规范的 IPv4/非零端口（显式 IPv6 扩展见下节），报告上游的声明值（不是目的地授权），v1 的上游 BND 仍严格要求 `127.0.0.1`。直连返回实际 socket 本地数值端点。代理不变更 TLS SNI 或证书身份。

`tests/endpoints_loopback.py` 使用自建 `127.0.0.1/.2/.3` 同端口服务、独立上游和 DNS fixture，实跑不同端点、动态结果身份、拒绝、无回退、低FD、普通 HTTP 及真实 curl CONNECT/SOCKS5h HTTPS 与错误 CA。测试不连接外部地址。非回环数值目标仅验证严格配置接受及独立拦截的拨号参数，不宣称实际非回环网络传输、开放代理或生产公网验证。

### 显式 IPv6 TCP（仅 v2）

默认 CLI、未启用策略的 v1/v2 保留原行为。需在 v2 增加 `"ipv6":true`。
以下例子授权自己启动的两个不同地址同端口后端，共用一张端点表。仅需 IPv6
目标而仍使用 IPv4 入站时省略 `listenIp`；选择 `"listenIp":"::1"` 时，服务
只监听 IPv6 回环，不同时监听 IPv4，也不是通配监听。

```json
{
  "version": 2,
  "protocol": "http",
  "listenPort": 18081,
  "listenIp": "::1",
  "timeoutMs": 30000,
  "ipv6": true,
  "httpForward": true,
  "targets": ["127.0.0.1:18080", "[::1]:18080"],
  "routes": {"127.0.0.1:18080": "direct", "[::1]:18080": "direct"}
}
```

- 目标/route/alias 键使用方括号加规范十进制端口；IPv6 配置采用
  [RFC 5952](https://www.rfc-editor.org/rfc/rfc5952.html) 式小写 hextet、压缩最长且
  至少两个零组（并列取第一个），如 `[2001:db8::1]:443`。解析并比较完整
  128 位数值身份及端口，拒绝 CIDR、通配和仅按端口推断。请求可使用等价全展开、
  大小写不同的 hextet。HTTP CONNECT 必须有 bracket 和端口，唯一 Host 与数值
  目标一致；普通 HTTP bracket authority 可省略80，保留合法原始 Host 拼写。
- 拒绝无效/零地址、IPv4-mapped、废弃 IPv4-compatible（`::1` 除外）、点分 IPv4
  尾部、组播、链路本地、zone ID、百分号/控制字符和主机名伪装。
  `listenIp` 只接受 `::1` 或 `127.0.0.1` 且要求该模式开启。实际监听端点
  （包括动态端口）不得成为目标；受信 IPv4 上游/DNS 仍保留原监听端口冲突限制。
- SOCKS5 CONNECT ATYP04 精确消费16个网络序地址字节和2个端口字节；未开启返回08，
  已开启但非法或未授权返回02。直连 BND 由 `net.localEndpoint` 返回实际本地端点
  并编码 ATYP。受信 `127.0.0.1` SOCKS5 上游可接收 ATYP04；仅成功完整且合法数值
  BND 后确认。上游报告不代表能认证其远端行为，失败或异常 BND 不回退直连。
- 静态 `hostAliases` 可选择 IPv6 端点；旧 `dnsHosts` 仍仅 A/IN，若引用
  IPv6 在启动前按原合同拒绝。需要显式 AAAA 时使用下文独立的 `dnsHosts6`。
  P15 当时仍拒绝 v2 UDP；P18 仅增加下述明确 opt-in，不修改旧拒绝用例。v1 UDP、认证、握手/会话、半关闭、HTTP 请求边界不变。
- `tests/ipv6_loopback.py` 自建 `::1` / `127.0.0.1` 服务，验证双栈同端口身份、
  ATYP04/BND、IPv6-only 入站、认证、拒绝、上游无回退、低 FD、超时，以及实际
  curl 普通 HTTP、HTTPS 正确/错误 CA。P15 当时未连接真正非回环 IPv6、未支持 IPv6 UDP，也未验证其他平台；P18 的 UDP 实测仅限回环。

### 显式受控 AAAA 名称（仅 v2 + IPv6）

使用新字段 `dnsHosts6`，不把既有 `dnsHosts` 的 IPv4/IN/A 合同暗改为双栈查询。
下例请求 `files.example.test:80` 时，向操作者自行部署的本机 127.0.0.1:53530 TCP
DNS 解析服务发起一次 IN/AAAA；只授权实际由操作者运行的 `[::1]:18080`，
不会因 DNS 回答而增加目标或改变端口：

```json
{
  "version": 2, "protocol": "http", "listenPort": 18081,
  "timeoutMs": 30000, "ipv6": true, "httpForward": true,
  "targets": ["[::1]:18080"],
  "routes": {"[::1]:18080": "direct"},
  "dnsResolver": {"ip": "127.0.0.1", "port": 53530, "timeoutMs": 800},
  "dnsHosts6": {"[::1]:18080": "files.example.test:80"}
}
```

- `dnsHosts6` 键必须是目标表中已启用且明确授权的规范 IPv6 数值 endpoint；
  `dnsHosts` 同一配置仍可授权不同虚拟 authority 的 IPv4。一个完整的大小写无关
  hostname:port 不允许属于两个族、静态和动态，或映射到不同实际端口。没有
  Happy Eyeballs、A/AAAA 自动合并、回退、二次查询、候选地址重试、TTL 缓存或 DNSSEC。
- 按 RFC 1035 TCP 帧及 RFC 3596 的 IN/AAAA 类型28、16字节地址，沿用原解析器的
  512字节帧、1..16个同名答案、完整问题回显、受限 owner 指针和原始握手/解析期限。
  每条记录均验证完整128位地址在该 authority 的同族目标集合；IPv4-mapped、零地址、
  组播、链路本地、跨族、未授权（即使另一条授权了）、畸形或尾随均整帧拒绝。
  完整验证后按服务器线序首个地址选择既有目标与既有 route，绝不重新解析或按端口兜底。
- 真实回归涵盖 HTTP CONNECT、SOCKS5 域名 CONNECT、普通 curl GET/HEAD、两个入口
  的 HTTPS DNS SAN/正确或错误 CA、同端口 IPv4/IPv6 目标、真实 SOCKS IPv6 BND、
  选定本机上游 ATYP04、低 FD、拒绝和恢复。未测试实际非回环 IPv6。TLS 包裹 SOCKS
  上游入口使用同一选择逻辑，仍要求所有配置目标走显式上游且只支持 CONNECT。

### 显式名称别名（静态，本机，不进行 DNS）

在原 v1 配置中，例如：

```json
{
  "version": 1,
  "protocol": "http",
  "listenPort": 18081,
  "timeoutMs": 30000,
  "targetIp": "127.0.0.1",
  "targetPorts": [18080, 18082],
  "hostAliases": {
    "18080": "docs.test:443",
    "18082": "docs.test:8443"
  }
}
```

含义是请求 `docs.test:443` 只能连接已明确授权的 `127.0.0.1:18080`；请求 `docs.test:8443` 只能连接已授权的 `127.0.0.1:18082`。请求虚拟端口可以不同于实际数值端口。键沿用 `targetPorts` 的规范十进制端口，**每个实际端点最多一个别名、总计最多16个**；省略某个键不授权新的名称，整个对象省略保留旧行为，显式空对象、未知键、解码后重键及相同 ASCII 大小写等价的完整名称/端口重名拒绝。相同名称、不同明确请求端口可映射到两个不同端点。对象仍用原严格 JSON 选择器，不改深度、大小或旧字段合同。

- 接受严格 ASCII 多标签完整主机名，每个标签 1..63 字节、全名最多253字节；标签字母/数字/连字符且不能以连字符开始或结束，末标签以字母开头。仅 ASCII A-Z 大小写折叠。拒绝单标签、空标签、尾点、通配符、IP 字面及非规范数字别名、百分号、用户信息、路径、空格、下划线、Unicode、IDNA（包括 `xn--` 标签）及非规范端口。此为有意受限的本地授权名称语法，不是完整 DNS 名称或通用域名解析器。参照 [RFC 4343 §2](https://www.rfc-editor.org/rfc/rfc4343.html#section-2) 的 ASCII 大小写规则及 [RFC 1123 §2.1](https://www.rfc-editor.org/rfc/rfc1123.html#section-2.1)，不声明实现其全部 DNS 能力。
- HTTP CONNECT 仍要求完整 authority 格式和明确端口（[RFC 9110 §9.3.6](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6)）。请求目标和唯一 `Host` 的完整名称与端口必须匹配；不会把不同别名/数值地址视作等价，即使其最终服务相同。未授权/不一致返回403，非法头部仍400。
- SOCKS5 CONNECT 的 ATYP 03 按 [RFC 1928 §5](https://www.rfc-editor.org/rfc/rfc1928.html#section-5) 消费一个长度字节、完整名称字节和两个网络序端口字节；0 长度、截断返回01，无别名表或不支持的名称形态返回08；已开启别名表、合法形态但未授权的完整名称/端口返回02。旧 ATYP 01 精确回环地址/端口仍独立可用。UDP ASSOCIATE 和 UDP 数据报仍只接受 IPv4，名称别名不参与任何 UDP 授权、也不做 UDP DNS。
- 选出的结果仍是原已授权数值端口；现有 `routes` 只按该端口选择 direct 或显式受信 SOCKS5 上游。上游只收到实际数字 IPv4/端口的 CONNECT，不收到未经信任的域名；不按请求端口单独兜底，不搜索主机、不访问 hosts、不查询 DNS、不改写 TLS SNI/证书身份，也不失败后直连。
- 配置仍一次读取，运行期间不自动重载。真实 curl 可通过 `--proxy http://127.0.0.1:18081 --proxytunnel` 或 SOCKS 模式的 `--proxy socks5h://127.0.0.1:18081` 使用该已明确映射的名字；确保 `--noproxy ''`，以及本机服务和 TLS 证书正确。不能使用会自行解析域名的客户端模式来验证这个静态表。真实 HTTPS 仍由客户端至终点端到端 TLS，**不是代理原生 TLS**。

`tests/host_aliases_loopback.py` 真实本机验证 16 个端点/253 字节边界、严格授权及无回退、8 FD 双路径、UDP 原合同、两个独立 DNS SAN 本机 TLS 终点，以及实际 curl HTTP CONNECT / SOCKS5 hostname 请求、证书/错误 CA/错误 SAN拒绝与未知名不拨号。不接触外部 DNS 或公网。


### 显式受信本机 DNS-over-TCP 查询（仅 TCP 名称目标）

在同一份 v1 配置中添加下面**两个**字段（示例假定操作者确实有自己的 TCP DNS 服务监听 1053，并将 `docs.test` 的 A 记录配置为 `127.0.0.1`；不是随包启动或自动查找 DNS 服务）：

```json
"dnsResolver": {"ip": "127.0.0.1", "port": 1053, "timeoutMs": 500},
"dnsHosts": {"18080": "docs.test:443"}
```

- 必须先有 `targetIp: "127.0.0.1"` 与包含 18080 的 `targetPorts`。两字段均须存在；解析器 IP 必须严格为回环字面值，TCP 端口不得与监听、授权目标或上游冲突。`timeoutMs` 为 1..60000ms，不能延长原会话握手期限。不读取系统 DNS、hosts、搜索后缀或环境变量；未开启这两个字段时无 DNS 网络行为。
- `dnsHosts` 与原静态 `hostAliases` 共用规范化授权和同样严格的字段解码：各最多16个（每个授权实际端口至多一个静态名、一个待解析名），任何两条完整虚拟 host:port 不能 ASCII 大小写等价。不同名称可以指向同一个已授权实际端口。客户端发来的名称只作为选择条件；实际查询的是启动时持有的匹配配置名称，转为 ASCII 小写。完整协议头、Host、类型、目标和请求体等校验均先于查询。数字/静态名称路径不查询 DNS，UDP 仍只允许数字 IPv4。无需提示或隐式解析其他名称。
- 此为 [RFC 1035 §4.1、§4.2.2](https://www.rfc-editor.org/rfc/rfc1035.html#section-4.2.2) 的明示受限子集：每条动态名称连接最多新建一个到固定 TCP 解析器的连接，确认实际对端；单个标准 IN/A 问题和一个 2 字节长度前缀的回复帧（最多512字节）。只接受成功且非截断、匹配事务 ID、完整问题和值、1..16 个同名 A/IN/4B 记录，无额外/权威 section；owner 必须是完整匹配名或直接指向问题名的 `C00C` 压缩指针。旧 `dnsHosts` 不支持 AAAA（新 `dnsHosts6` 的明示分支见上节）；不遍历任意指针、不追 CNAME/别名、不支持 EDNS/UDP/fallback/重试；不处理任意多条消息。专用 TCP 单事务 ID 为1，不是密码随机性或 DNSSEC；操作者必须信任此本机服务，防伪造/认证不是本实现的保证。
- **v1 的授权结果集合只有 127.0.0.1；v2 可选择当前完整名称绑定的多个已授权数字 IPv4。** 多条合法重复 A 记录可接受；任意未知或未属于本完整 authority 的授权地址（即使同组包含允许地址）整组失败。这样解析名称并不能扩展原数值 IP 或端口授权。DNS 连接先 Drop，再以该确认过的固定数值端点拨号（direct 或通过原明确 SOCKS5 上游），不重新解析、不回退、不缓存 TTL。此能力不是更广公网域名转发。v2 精确多地址策略见上文；非回环实际网络拨号仍未实测。
- 解析器异常、EOF、畸形/超限帧、无记录、未授权结果、网络失败，在 HTTP 为502（超时504），SOCKS5 为01；拒绝前不拨目标或上游。未知名称/端口按原403/02等拒绝、不发查询。短读不续期。使用现有 TCP 期限限定连接、读写和资源寿命；不启子进程，也不声称能取消 OS 的任意 `getaddrinfo`。对端在截止后可能继续运行，本端不再保留 DNS socket。
- TLS 仍是不解析载荷/SNI/证书的透传；客户端应使用原主机名校验证书。普通 HTTP GET/HEAD 也走同一授权和确认结果路径，其原单次请求/响应期限不变。

`tests/dns_loopback.py` 使用独立本机 TCP DNS 服务器，以字节级实际请求核对问题身份，并测试恶意/不支持的回复、时限、低 FD、并发、重新解析、真实 curl HTTP CONNECT/SOCKS5h TLS 和普通 HTTP。测试不访问系统或公网 DNS。


### 具名本机上游（明确可选）

只有通过 `--config FILE` 显式添加以下两个字段，才能将某个授权端口交给指定的本机 SOCKS5 上游；它不是 sing-box 的配置兼容层。没有新 CLI 标志，也不会发现系统代理或读取环境代理配置。

```json
{
  "version": 1,
  "protocol": "http",
  "listenPort": 18081,
  "timeoutMs": 30000,
  "targetIp": "127.0.0.1",
  "targetPorts": [18080, 18082],
  "socks5Upstream": {"name": "local-hop", "ip": "127.0.0.1", "port": 1080},
  "routes": {"18080": "direct", "18082": "local-hop"}
}
```

- 例中两个目标仍都需由操作者明确授权。18080 直连，18082 只连接已明确指定的本机 SOCKS5 代理 1080，由它 CONNECT 到 18082；**没有回退到 direct 或其他目标**。只使用自己信任、能为指定目标服务的代理；本程序不能约束其他进程的实际行为。
- `socks5Upstream` 是严格三键对象，名称 1..32 ASCII 字节、以字母开始、后续字母数字下划线或连字符，不能命名为 `direct`。IP 只能是字面 `127.0.0.1`，端口 1..65535，不能等于任一目标或实际监听端口。
- `routes` 是严格对象，键是 `targetPorts` 的规范十进制字符串，每个授权端口恰好一个键，解码后重名、缺项、额外端口、前导零、未知出站名称都拒绝；值为字符串 `direct` 或该上游的精确名称。上游必须至少被一条路由引用，否则拒绝。允许不提供上游而显式将所有端口映射为 `direct`。省略两个字段是原直接连接合同。
- 单个入站监听选择 HTTP（默认 CONNECT，可显式开启单请求普通 GET/HEAD）或 SOCKS5。转给上游时只协商 SOCKS5 NO AUTH，并按长度完整读取响应，不将客户端载荷提前发送给上游。上游连接及协商使用 `timeoutMs` 的剩余绝对握手期限；v1 完整成功响应要求 IPv4 BND 为精确回环和非零端口；v2 默认校验后的 IPv4/非零端口；IPv6 opt-in 可接受经过边界验证的 ATYP04 BND。方法拒绝、非零 REP、坏版本、保留字段、地址类型、截断及超时都关闭上游 socket，并向原客户端返回错误。HTTP 502/504 或 SOCKS5 REP 01，不伪造上游错误原因。
- SOCKS5 UDP ASSOCIATE **不支持**经此上游转发：存在上游路由并同时启用 UDP 的配置在监听前拒绝，而不是让 UDP 绕行 direct。旧 UDP 与纯直连映射不受影响。

### v2 多个独立具名出站

新版普通入口可显式使用 `socks5Upstreams`（数组，1..4 个严格三键对象），
和旧 `socks5Upstream` 互斥，仅 v2 支持。示例见 [configs/outbounds.json](configs/outbounds.json)。
名称按 ASCII 大小写不允许重名（含任何拼写的保留名 direct），路由值必须为
字面 direct 或一个配置名称的**精确拼写**；所有配置出站必须至少被一个授权目标引用。
每个上游 IP 仍严格为字面 127.0.0.1，端口互异，不能与授权目标、所有监听或
显式 DNS 解析器冲突，系统分配的实际监听端口也会再次验证。

每个完整数值目标键选择唯一出站，两入口共享此路由。不接受出站数组之外的标签、
自动选优、负载均衡、链式代理、上游自动发现或失败回退。先完成目标、认证和
（如果明确启用）DNS 全答案白名单验证，再按选定的实际数值目标索引拨一次对应出站；
连接失败、SOCKS 协商错误、拒绝或超时只返回当前请求的失败，不直连也不换另一出站。
旧单上游与旧直连行为不变，现有 v2 UDP 仍只能使用明确授权的同族 direct 回环子集。
独立 TLS 入口拒绝整个新字段（即使只含一个普通出站），不允许降级或混合明文。
普通上游只使用 SOCKS5 NO AUTH；不声称约束另一个受信代理进程的任意行为。

随包配置使用三个自有回环后端端口 18080、18086、18087，两个自有 SOCKS5 上游
18082、18083，以及具名 HTTP/SOCKS5 入站 18084/18085。上游可用同一个普通代理二进制
分别启动旧 CLI 作为端口受限的独立代理。具体运行和真实 curl 命令见 [QUICKSTART.md](QUICKSTART.md)。

### 显式普通 HTTP GET/HEAD（不是 CONNECT）

既有 CLI 和省略 `httpForward` 的配置仍只处理 HTTP CONNECT（GET/HEAD 返回405）。使用原六键 v1 配置并显式增加 `"httpForward": true`，例如：

```json
{
  "version": 1,
  "protocol": "http",
  "listenPort": 18081,
  "timeoutMs": 30000,
  "targetIp": "127.0.0.1",
  "targetPorts": [18080],
  "httpForward": true
}
```

操作者需已经在本机 18080 启动自己的 HTTP 服务。直接使用普通代理请求（不使用 `--proxytunnel`）：

```sh
curl -qfsS --noproxy '' --proxy http://127.0.0.1:18081 http://127.0.0.1:18080/probe.txt
curl -qfsSI --noproxy '' --proxy http://127.0.0.1:18081 http://127.0.0.1:18080/probe.txt
```

如配置 `"hostAliases":{"18080":"docs.test:80"}`，普通代理 URL 也可写作 `http://docs.test/probe.txt`，静态映射选择同一个实际数值端口，不在本机或代理内查询 DNS。具名 SOCKS5 上游仍由实际数值端口的原 `routes` 决定，失败无直连回退。

- 仅单个 HTTP/1.1 absolute-form 的 GET/HEAD（参照 [RFC 9112 §3.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2.2) 与 [RFC 9110 §9.3.1–2](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.1)）。接受 `http://`、明确规范端口，普通 HTTP 省略端口则按80授权；目标 authority 和唯一 Host 规范化比较（ASCII 名称大小写、默认80、显式 IPv6 数值等价），实际向终点发送由 URI 重建的 Host 和 origin-form 路径/query。空路径变为 `/`，有效百分号编码不解码、不重写；拒绝 userinfo/fragment、非法端口、反斜线、原始/编码控制字节、非法百分号及以双斜线起始的路径。HTTPS 继续使用 CONNECT，其他方法返回405（Allow: CONNECT, GET, HEAD）。
- 头上限4096字节，普通模式最多128个头字段/连接选项；所有头先完整验证，禁止折行/非法字段、重复 Host、请求 `Transfer-Encoding`、`Expect`、非零/重复/非规范 Content-Length；仅一条规范 Content-Length: 0 可接受并删除。拒绝任何 Connection 或 Proxy-Connection 对 Host/Content-Length/Transfer-Encoding/Expect 的危险提名。按 [RFC 9110 §7.6.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-7.6.1) 删除 hop-by-hop、Proxy-Authorization/Proxy-Authenticate，以及所有 Connection/Proxy-Connection 指定字段（不论它们的顺序），添加自身 Via 和 Connection: close。合法普通 end-to-end 字段原样保留。已读头后额外字节在拨号前400；若发送方之后加发 body/流水线请求，代理不再读取、不转送这些字节，只关闭会话。
- 选定 numeric direct/上游完全成功后，只向 origin 写入这一条重建请求并半关闭写方向。不会建立双向通道或将其变成任意 TCP tunnel；不自动追随重定向、不会重试或改选目标。
- 响应支持 **单个最终 HTTP/1.0 / HTTP/1.1** 文本头（至多16384字节、128个字段/连接选项），同样验证并剔除非分帧 hop-by-hop/连接提名、添加 Via/Connection: close。合法 body 以每块最多8192字节流式传递：严格单一 Content-Length（1..18个规范十进制数字，含0）或由关闭连接界定；HEAD、204、205、304 不发送 body（HEAD/304 可保留 Content-Length 元数据）。不扭曲实际响应状态/内容；已声明长度结束立即停止，超长已读尾部、重复/冲突长度、非法头、**响应 chunked、其他 Transfer-Encoding、1xx（含101协议切换）** 都是本批不支持的 framing、转发前502；普通最终响应中的 Upgrade 头按 hop-by-hop 剔除，不切换协议。此限制有意为单请求窄子集，不冒称完整 RFC HTTP 代理。连接关闭分帧须依靠受信 origin 的 EOF；其提前断线无法独立判断为截断。
- 普通转发仅使用原 `timeoutMs` 的 worker 起始绝对期限，包括客户端头、上游、重建请求、响应和数据写入。P8 `tcpSession` 的空闲续期只对 TCP CONNECT 隧道有效。若在首个响应头输出前超时返回504/错误502；已尝试写出响应头后发生失败、短 body 或超时，只关闭，不追加伪造的第二条 HTTP 响应。无持久连接、无请求体、无代理缓存、无完整 chunk 编解码、无不受限的动态 DNS、无公网。
- 每条普通转发仍占一个原 worker，不增加额外双向 pump 线程。独立原生及 `tests/http_forward_loopback.py` 验证真正 curl 普通 GET/HEAD、direct/实际上游、本机 2MiB+123 字节精确响应、空/HEAD/HTTP1.0 close-delimited、hop 字段剔除、请求/响应分帧拒绝、延后流水线不入 origin、选定上游拒绝不回退、超时与8 FD下回收。默认 CONNECT/SOCKS5/UDP 和原长隧道回归保留。

### HTTPS 透传（不是原生 TLS）

HTTP CONNECT 和 SOCKS5 的负载本来就是不透明的二进制 TCP，因此可透传客户端到授权 HTTPS 服务的 TLS 握手和加密内容，包括上述显式上游路由。客户端独立执行证书校验；本程序不解密、不代替 CA 验证、不持有站点密钥、不终结 TLS。测试用真实 curl、临时自签测试 CA、带 `127.0.0.1` IP SAN 的自建 HTTPS origin 和独立本机 SOCKS5 上游：正确 CA 成功，错误 CA 仍失败，且校验实际代理端点、origin 路径、上游实际连接与精确二进制内容。没有访问任何外部 HTTPS 站点。


## 模块与协议

- `app/config.yv` 使用 `std/json.selectObjectStrict` 和有界 `std/input` 解析显式配置（根对象深度仍为 2，嵌套选择也严格）；`app/route.yv` 负责两个协议共同使用的精确授权及显式出站选择，不对外部地址提供兜底路径。
- 无 `inbounds` 的原 `app/main.yv` 校验参数或读取完整配置后才用 `std/netserve` 监听：2 个处理连接的 worker、4 个等待位置。默认为 `create`，队列满时 accept 生产者最多再持有 1 个已接入等待发送的连接；显式派发年龄选项改用 `createRejecting`，不在满队列上阻塞发送。不计 OS 的监听队列。
- `app/protocol.yv` 是不访问网络的判定器：接受 `CONNECT 127.0.0.1:<授权端口> HTTP/1.1` 或显式配置的完整名称 authority，要求恰有一个相同的 `Host`。头上限 4096 字节，含末尾 `CRLFCRLF`；ASCII 字段名、无折行、CONNECT 无请求体，拒绝 `Content-Length` 和 `Transfer-Encoding`，其他合法 CONNECT 头字段不转发。显式普通 GET/HEAD 与响应共用字段语法，遵循上述严格重建及单响应分帧限制。
- `app/session.yv` 增量读取请求。只对获准的目标选择出站，CONNECT 在 direct 成功或 SOCKS5 上游完整接受后才回复200；普通 HTTP 仅转发经过校验的真实最终响应状态；CONNECT 终止符后的已读字节属于隧道载荷，不丢弃、不再次解释；普通 GET/HEAD 已读后缀拒绝，后续字节不读取或转送。
- `app/socks5.yv` 实现独立 SOCKS5 握手：按长度增量读取（greeting/methods/request/address，不含额外认证的原合法字段结构上限519字节；RFC1929 子协商额外最多513字节），不预读隧道载荷；默认 NO AUTHENTICATION (`0x00`)，显式 `auth` 则仅 USER/PASS (`0x02`)，完成认证后执行 CONNECT (`0x01`)，IPv4 或显式启用的 IPv6 目标必须精确匹配启动授权表；域名型 CONNECT 仅完整匹配显式 TCP 名称别名后选择数值端点。对已知但不支持的地址类型解析完整有界长度后拒绝；仅命中显式动态名称并完成协议校验时，出站模块调用独立 `app/dns.yv` 的有界本机 TCP 查询。两种入站协议共享 `relay.exchangeSession`；默认使用原有绝对期限转发循环，显式选择长会话策略才使用共享进展时钟。
- `app/outbound.yv` 是两个入站协议共用的 direct / SOCKS5 出站路径；配置上游预先验证，失败直接返回错误并析构流，不隐式重试。
- `app/relay.yv` 共享逐字段精确读取和绝对期限，并建立两个方向独立的字节流，每向一块 8192 字节复用缓冲。每个活跃 CONNECT 隧道由当前 worker 和一个作用域线程处理；EOF 仅半关闭对端写方向，另一方向可继续传输。成功响应之后的传输错误不会伪装成第二条 HTTP 或 SOCKS5 响应。

在默认模式（旧 CLI 或未配置 `tcpSession`）下，`--timeout-ms` 是每个**开始处理**的连接共用的绝对时间预算，默认 30000，支持 50 到 60000 毫秒。它不是空闲超时，持续流量也不能刷新期限。写拒绝响应最多另试 100 毫秒。一向 I/O 失败时另一向最多等到相同截止；不承诺立即强制取消或队列等待有同样期限。运行时错误导致的写入可能只完成前缀，不重复整块发送。

### 显式 TCP 长会话 / 空闲截止策略

在已有严格 v1 配置中可新增：

```json
"tcpSession": {"idleMs": 30000, "maxSessionMs": 3600000}
```

- 只适用于 TCP CONNECT（HTTP 或 SOCKS5，direct 或具名上游）。不改旧 CLI，也不为 UDP 含糊地采用其他期限。对象的两键均必填，未知/重复/转义后重复键、非规范整数及范围外数值拒绝；`idleMs` 为 100..60000 毫秒，`maxSessionMs` 为 100..3600000 毫秒且不得小于 `timeoutMs` 或 `idleMs`。
- **握手仍用原 `timeoutMs`（50..60000ms）**，含入站协议、拨号、配置的 SOCKS5 上游协商、成功回复，以及 HTTP 握手时已读的第一段隧道载荷转发。硬上限 `maxSessionMs` 从 worker 开始处理起计，含握手，绝不因活跃而刷新；不含排队。即使流量源源不断，也不会一直占据 worker。
- 握手完成后，一个局部互斥时钟共享两个转发方向的单调进展。**仅成功写出非空整块**才刷新空闲时间，读到数据、轮询超时、握手字节和 FIN 均不续期。这里“写出”是成功交给本机 TCP 栈而非证明远端应用已消费/ACK；积压缓冲真正堵住后不再续期。单方向真实流量足以保持另一方向静默时的隧道。EOF 仍只半关闭对端写方向，另一方向可继续。
- 使用现有 `net.readInto` 对无数据的超时做最多 100ms 的阻塞等待后重查共享时钟，非忙等；两个方向各有一个 8192B 缓冲，互斥区不执行阻塞 I/O。每次整块写开始时冻结当时剩余 idle/hard 时间；它失败可能已有前缀被发送，**不复送**，任一方向出错后不再启动新传输。其他方向的后续进展不能延长已阻塞的写入，这可能导致保守提前结束，不能当成精确的部分发送超时。已进入运行时的读写不得不等其原有限预算结束，作用域结束前不强行关借出的 socket、杀线程或保证硬实时取消；观察停止前已经在途的字节可能到达。无网络 I/O 持锁。
- 默认模式仍走原循环，无共享会话时钟或周期性探测开销；队列/FD/路由授权维持原安全边界。显式策略以两个现有线程和一个局部互斥对象换取共享进展判断，不宣称零成本或吞吐提升。原单监听长会话仍限制在两个 worker 内；建议按负载考虑已有过载拒绝方案。

`tests/sessions_loopback.py` 独立验收此前 60 秒以内的绝对期限、握手阶段截断、新策略的空闲和硬截止、单方向活跃、半关闭、写阻塞与错误释放、8 FD 下同进程恢复，并以同一产物的独立回环直连和具名 SOCKS 上游两个下载各持续 61.5 秒以上，校验完整二进制内容和路径。记录 Linux 进程 CPU、RSS/FD 与时间，不把这些观测当成分配量或跨平台证明。

### 资源边界与过载策略

无 `inbounds` 时继续固定 worker/队列容量。以下是原单监听默认阻塞模式的既有 P4 资源边界（未开启新选项）：

| 层级 | 策略与本机证据 |
|---|---|
| 活跃会话 | 2 个 worker；每个已建立 CONNECT 隧道额外启动 1 个作用域线程，普通 GET/HEAD 单向响应不增加线程，最多两条连接并行处理。 |
| 用户态等待 | `std/netserve` 的有界 channel 可等待 4 条连接；满时 accept 生产者阻塞在发送，最多再持有 1 条已 accept 连接。 |
| 内核监听队列 | 独立的 TCP 队列（冻结运行时向 OS 请求 backlog 32，实际由 OS 决定）；完成 TCP 握手不表示代理已接纳或已开始握手。 |
| 描述符/线程 | 24 FD 上限的 Linux 压力测试观察到：空闲 4 FD/3 线程，两隧道 8/5，用户态队列饱和 13/5，另有 3 条 TCP 连接仍只在内核队列。释放后回到 4/3。这里是所测进程的形状，不是所有环境的 FD 估算。 |
| 缓冲 | 每个转发方向重复使用 8192 字节缓冲；握手上限单独生效。内核 socket 缓冲、线程栈和分配器也消耗资源，不能把这些容量或 RSS 当成实际分配量。 |
| 满载 | 不新增线程、不继续无限 accept，也**不会主动发送 429/503 或 SOCKS5 忙回复**。等待者可能本地读超时、放弃连接或在内核队列满后连接失败；一旦 worker 空出，按原协议处理已排队请求。 |
| 期限 | `timeoutMs` 从 worker 开始处理起计算，包含握手、拨号、两个转发方向；等待者没有独立 admission deadline。实测预算 1200ms，排队者等待约 2.4s 后仍可正常成功。两端只写不读的试验中，在会话期限附近释放两套流和临时线程。不是承诺 TCP 从 connect 起的硬时限。 |
| 极低 FD | 单独在 Linux 软上限 10 FD 的压力中，进程达到 10 FD，随后 `serve failed` 非零退出 1。冻结 `netserve` 对非超时 accept 错误关闭队列并退出；本程序不自动重开/重启监听器，不把此错误当成普通拒绝。改用有足够 FD 的独立新进程后可正常工作。该实验未捕获原生 errno 或系统调用。 |

**可选拒绝模式。** 例如 `--max-dispatch-ms 1000`，或者在六键配置中新增 `"maxDispatchMs": 1000`。

- 使用普通 `netserve.createRejecting(2, 4, N)`；已 accept 但无保守队列配额的连接被关闭，不产生协议层 429/503 或 SOCKS5 忙回复，不再持有第 5 个阻塞发送的已接入等待者。OS backlog 独立，TCP 握手成功仍不代表被代理接纳。
- 已入队连接按 accept 后单调时间计龄，worker 取出时若年龄达到 N 就关闭，不执行握手或拨号。**不是主动定时关闭或硬准入截止**：两个 worker 均忙时，已经超龄的连接可继续占用四个有界等待位置，直到被取出。
- 默认仍以 worker 开始处理后的 `timeoutMs` 限制握手、拨号和双向转发；启用 `tcpSession` 时使用上述明确的握手、空闲及硬上限。均不与派发年龄合并，不改变旧模式默认行为或监听/目标授权。FD 耗尽等非普通 accept 错误仍会传播退出，不能依靠该策略自动恢复。

连续压力测试每模式交错 32 次成功隧道、32 次允许运行时拨号失败、32 次未授权拒绝，另有上游 RST 和之后的成功复用；每轮核对 FD 和线程恢复。双端暂停读取/持续写入只对实际期限和回收作断言，不把 `send()` 接受的字节误写为对端已收到的字节。正常字节准确性由现有 HTTP、SOCKS5 和配置回归独立验证。压力 JSON 保留各阶段 `/proc` 的 FD、线程、RSS 和 VmHWM 样本及实际时间，不声称长期无泄漏、所有平台等价或吞吐收益。

| 结果 | 含义 |
|---|---|
| 200 | 直连成功或配置的 SOCKS5 上游已完整确认该目标，切换为二进制传输 |
| 400 / 405 / 431 | 非法请求 / 不支持的方法 / 请求头超限 |
| 403 | CONNECT 目标未授权，或 Host 与请求目标不一致，不拨号 |
| 407 | 已启用 HTTP 入站认证但凭据缺失、不正确或认证字段重复/畸形，不查询或拨号 |
| 408 | 请求头未在期限内到齐 |
| 502 / 504 | 后端连接或上游协商失败 / 该阶段超时 |

SOCKS5 回应：协商阶段无支持的方法时 `05 ff` 后关闭；错误版本、遇到 EOF 或超时而尚未收齐的方法列表直接关闭，不宣称协商成功。显式 USER/PASS 子协商必须先成功（`01 00`），失败 `01 01` 后关闭、超时关闭。请求阶段使用标准 REP 字节：`00` 成功，`01` 一般失败（包括畸形请求、请求超时和底层连接失败，不伪造具体 OS 错误），`02` 目标不在授权范围，`07` 不支持命令，`08` 不支持地址类型。BIND 不支持；默认不支持 IPv6，只有显式 v2 IPv6 模式接受 ATYP04；SOCKS5 域名型 CONNECT 仅在明确配置静态别名或受控 DNS 名称时支持，其余按上述拒绝规则。UDP ASSOCIATE 默认拒绝，只有显式开启时才进入下面的受限关联。CONNECT 只有直连成功或受信配置上游完整应答成功后才回成功；UDP 只有两只关联 socket 都创建并验证后才回成功。之后传输错误不会生成第二条协议回复。默认全程同一个绝对时限；显式 TCP 策略例外，UDP 仍保持原绝对时限。

**绑定端点：** direct 成功 CONNECT 后借用已连接 Stream 调用 `net.localEndpoint`，编码实际本地地址/端口；具名 SOCKS5 上游路径则传递上游报告且经过相应模式 IPv4/IPv6 地址和非零端口检查的 BND（v1 必须 IPv4 回环），而不是到该代理本身的中间连接端点。上游是显式信任的进程，无法由本程序认证它报告的真实绑定；测试独立比较自建上游实际拨号端点、后端 accept 观察值及入站 BND，三者相等。失败回复仍保留全零绑定字段。不会使用目标端口或占位值伪装成功，也不宣称完整 RFC 1928 实现。

### 显式 SOCKS5 UDP ASSOCIATE

```sh
./out/yavo-proxy --upstream-port 18082 --protocol socks5 --udp-associate
```

或在 SOCKS5 的 v1 JSON 配置中添加 `"udpAssociate": true`。使用原 `targetPorts` 明确授权本机 UDP 后端端口；不会因 UDP 请求而增加目标、扩展监听地址或解析域名。参照 [RFC 1928 §6–7](https://www.rfc-editor.org/rfc/rfc1928.html#section-6) 的关联控制和报文格式，v1 子集使用以下更严格的本地政策：

- 客户端先把 UDP socket 绑定到 `127.0.0.1` 的非零源端口，再在 SOCKS5 UDP ASSOCIATE 请求中声明该端点。代理核对 TCP 对端同为 `127.0.0.1`，拒绝全零未知端点、其他 IP、零端口及与授权目标端口冲突的声明（REP 02）。**不以首包抢占方式学习端口**；使用 RFC 全零提示的客户端需改为显式绑定。本政策不是身份认证。
- 成功 TCP 回复的 BND 是对应关联的真实 UDP 前端端口。每个关联拥有两只独立回环 UDP socket（客户端侧、后端侧），客户端数据必须来自已声明的精确 IP/端口，后端回复只接受实际成功发送过的授权目标 IP/端口。目标和源端口列表不能由客户端扩展。同一端口不能充当自己的转发目标；无请求的上游回包直接丢弃，不做请求内容级关联或可靠交付保证。
- UDP 请求/回复格式为 2 字节 RSV=0、FRAG=0、ATYP=IPv4、4 字节地址、2 字节网络序端口、二进制载荷（包括空载荷和 NUL）。数据上限 8192 字节，前端整包上限 8202 字节；拒绝畸形、非零 FRAG（不重组）、不支持地址、超限整包以及未授权目标/来源，静默丢弃，不转发截断前缀。回复封装实际已验证的后端源端点。
- 一个关联占原有一个 worker，不创建额外转发线程。每轮顺序以最多 5ms 的有限读取等待轮询控制 TCP 和两个 UDP socket，并在实际转发前再检查 TCP。会话共用原绝对 `timeoutMs`，持续 UDP 也不会续期。控制 EOF、额外 TCP 字节或错误以及期限耗尽终止关联、Drop 两只 socket；已经观察到关闭后不再转发。这不是原子的跨 socket 取消或硬实时保证，观察关闭前仍可能有正在发送的报文。
- Linux 24-FD 实测空闲 4 FD/3 线程，一个 UDP 关联 7/3、两个 10/3，结束回到 4/3；TCP CONNECT 和 UDP 可共享同一个启用的监听器。9-FD 现场测试中第二关联的部分构造失败返回 REP 01，第一个仍有效，资源回收后同进程重试成功。没有宣称所有平台的 FD 数或吞吐表现。

#### v2 显式 UDP 目标子集

例如，将以下内容保存为私有 `udp-v2.json`，对应自建回环 UDP 后端 `[::1]:18082`。TCP 仍可选原完整目标表；UDP 只有下面明确授权的直接目标。

```json
{
  "version": 2,
  "protocol": "socks5",
  "listenPort": 18081,
  "timeoutMs": 30000,
  "ipv6": true,
  "targets": ["127.0.0.1:18082", "[::1]:18082"],
  "routes": {
    "127.0.0.1:18082": "direct",
    "[::1]:18082": "direct"
  },
  "udpAssociate": true,
  "udpTargets": ["[::1]:18082"]
}
```

```sh
./out/yavo-proxy --config udp-v2.json
```

- `udpTargets` 必须是 v2 SOCKS5 启用 `udpAssociate:true` 后的非空规范数值端点数组（最多16个）。每项必须已包含于 `targets` 且其 `routes` 为 `direct`，不得重复。只有 IPv4 的 127/8 回环地址（沿原有效数值地址规则）或启用 IPv6 后的 `::1`，不能是非回环地址、通配、多播、映射地址、名称或上游 route。其它 TCP 目标可以独立走上游，但永远不会被 UDP 选取；UDP 不会请求 DNS 或以 TCP/明文回退绕过路由。旧 v2 不配置该子集或下述独立 `udpExternal` 时仍拒绝 UDP。
- 单个后端 socket 只使用 `udpTargets` 指定的一种地址族；混合 IPv4/IPv6 的 UDP 目标子集启动前拒绝。前端家族由实际 TCP 控制监听地址决定（默认 IPv4；可选 `listenIp:"::1"`），可以与后端家族不同，因而支持 IPv4→IPv6、IPv6→IPv4 及同族，不需要额外的第三个 socket。
- 客户端显式绑定其回环 UDP 源、在控制请求中声明完整数值地址和非零源端口。地址必须精确等于 TCP 对端（包括其它实际 127/8 对端），不得与授权 UDP 目标身份冲突。只接受该精确 UDP 源；按数值 IP+port+family 查已成功发送的目标索引，不因端口相同接受其它地址。IPv6 前端 BND 报实际 ATYP04/UDP 端口；响应头是实际后端来源，IPv4 10字节，IPv6 22字节，载荷至多8192字节（IPv6 整包最多8214字节）。不接受 ATYP03 或 FRAG。
- 仍由两只独立拥有型 socket、有限已发送目标标记、同一绝对控制期限和原 worker 池维护。任一构造失败均不发布成功；控制结束或超时后资源释放，认证与 TCP 会话策略限制不变。每个报文本身没有密码学鉴权；该政策防止普通未授权源、目标和公开网络反射路径，并不抵抗具有本机原始 socket 特权的伪造，亦不保证受信 UDP 服务的请求/回复比例。没有通用速率限制、逐请求事务匹配、分片重组、任意 UDP 代理、真实公网 UDP 验证或 TLS/上游 UDP。

#### v2 独立入口明示非回环 UDP

仅独立 `protocol:"socks5"` 的 v2 配置，使用 `udpAssociate:true` 和单一新字段 `udpExternal`，与旧 `udpTargets` 互斥：

```json
{
  "version": 2, "protocol": "socks5", "listenPort": 18081, "timeoutMs": 10000,
  "targets": ["192.0.2.1:18082"], "routes": {"192.0.2.1:18082": "direct"},
  "udpAssociate": true,
  "udpExternal": {"sourceIp": "192.0.2.10", "targets": ["192.0.2.1:18082"]}
}
```

上述是测试用文档地址示例，需在操作者自己的隔离网络中预先存在，不能直接用于真实外部服务器。实际 `sourceIp` 必须是本机明确已配置的非回环数值地址（IPv6 需 `ipv6:true`）；不能使用通配、名称、映射、组播或不受支持的地址。每项目标必须同族、非回环、已在原始精确授权表内且实际 direct，不新增 DNS 或上游 UDP。前端监听及声明的客户端源始终为原回环安全边界。只有明确绑定源成功后才发 SOCKS 成功，绑定失败即关闭已有资源，绝不回退到通配或回环。响应仅从实际已发送的精确允许端点转发；报文本身无密码学鉴权，这不是开放公网转发代理。

成熟 TUN 候选使用独立验证的补丁助手与此明确配置联动；必须由可信调用者配置既有 TUN/权限和路由，默认普通代理不打开 TUN。真实隔离验证由独立原生夹具完成，不将 CI 的静态编译或配置检查当作实际外部网络验证。

`tests/udp_loopback.py` 与 `tests/udp_v2_loopback.py` 是可直接运行的自建客户端和真实回环后端，不需要外部服务器。v2 覆盖同端口不同 IPv4 地址、双族四种组合、真实 BND、绝对期限、空/NUL/8192字节、错误源与未授权响应、9-FD 部分构造及同进程重试；旧 v1 断言原样保留。TLS 独立入口仍明确拒绝任何 UDP。

### 显式一个进程多个具名入站（v2）

只需运行一个普通代理进程，即可分别让 HTTP、SOCKS5 客户端和明确启用
mixed 的客户端连接自己的入口。例如，已准备好自有回环 TCP/UDP 后端
`127.0.0.1:18080` 和 `[::1]:18080`，将以下保存为 `inbounds.json`：

```json
{
  "version": 2,
  "timeoutMs": 30000,
  "ipv6": true,
  "targets": ["127.0.0.1:18080", "[::1]:18080"],
  "routes": {"127.0.0.1:18080":"direct","[::1]:18080":"direct"},
  "maxDispatchMs": 2000,
  "inbounds": [
    {"name":"web","protocol":"http","listenPort":18081,"workers":1,"waiting":2,"httpForward":true},
    {"name":"socks6","protocol":"socks5","listenIp":"::1","listenPort":18082,"workers":1,"waiting":2,
     "udpAssociate":true,"udpTargets":["[::1]:18080"]},
    {"name":"both","protocol":"mixed","listenPort":18083,"workers":2,"waiting":4,
     "httpForward":true,"udpAssociate":true,"udpTargets":["127.0.0.1:18080"]}
  ]
}
```

```sh
./out/yavo-proxy --config inbounds.json
# 分别输出 listen.web=127.0.0.1:18081、listen.socks6=[::1]:18082、
# listen.both=127.0.0.1:18083。也可配置 listenPort:0 获取各自实际端口。
```

- `inbounds` 是仅 v2 的 1..3 个具名记录。每条必填 `name`（1..32 ASCII 字符，首字母，后续字母/数字/_/-；大小写折叠去重）、`protocol`（`http` / `socks5` / `mixed`）、`listenPort`（0..65535）、`workers`（1..4）、`waiting`（1..8）。每条可选 `listenIp`，默认 127.0.0.1，仅另在根指定 `ipv6:true` 才可用 ::1；不允许通配或非回环监听。确切非零监听 IP+port 不重复；不同地址族可明确使用相同端口。
- 根部 `protocol`、`listenPort`、`listenIp`、`httpForward`、`udpAssociate`、`udpTargets` 与 `inbounds` 互斥，避免模糊继承。所有入口共享一份根级 `targets/routes/hostAliases/dnsResolver/dnsHosts/dnsHosts6/auth/timeoutMs/maxDispatchMs/tcpSession`，不能在入口内另设授权、凭据或偷偷引入其它目标。根级认证可选但适用于所有入口。入口的 `httpForward` 和 `udpAssociate/udpTargets` 明确决定可用协议子集；任何启用 UDP 的入口仍与根级 TCP 长会话策略互斥、必须有 P18 同族 direct 回环子集。不同入口可分别选择 IPv4 或 IPv6 UDP 子集。
- **混合入口是显式策略，不是回退。** 在既有握手预算内读取一次首字节；0x05 选择 SOCKS5，其余交给完整 HTTP 解析。首字节交回所选原解析器，不重读、不吞掉后续字节、不在拒绝或认证失败后尝试其它协议。纯 HTTP/SOCKS5 入口不会自动识别其它协议。原 CLI 和未指定 `inbounds` 的 JSON 保留原单监听、原输出及 2 worker/4 waiting。
- 总量强制 `sum(workers) <= 4`、`sum(waiting) <= 8`。每入口独立 accept 生产者和所分配 worker/队列，最多3个生产者，最多额外4个活动 TCP 转发线程（最大发现12个进程线程：1+3+4+4），不因增加入口乘原整池额度、不偷其它队列份额。原阻塞策略每入口最多再持有一个已 accept 待入队连接；`maxDispatchMs` 仍只拒新满队列和在出队时丢超龄，不能称硬准入时限。不计内核监听队列。
- 所有配置、每个监听实际端点冲突检查、两种有界 Server 和协调状态都在任何线程前完成。配置/绑定失败不输出 readiness，局部已绑定所有者自动 Drop；若 stdout 本身写失败则不开始服务。不要把部分输出当成运行成功。运行中任一入口出现非超时 accept 错误，现有 `std/netserve` 先按其合同排空该入口自己的有限工作、等待其 worker 后报告错误；随后设置共享停止状态、关闭其它 Server 队列并 join，未开始的排队工作直接释放。已开始连接不会强杀，只按原有限会话预算自然结束；因此最坏等待受活动及有限排队会话预算约束，**不是即时故障广播或硬实时全局停止**。错误退出1并报告发生失败的入口和可用 OS I/O 错误码。不实现 SIGTERM 优雅排空、重载配置、admin 监听或特殊进程控制。
- Linux 实测三个入口四并行隧道 FD6→14→6、线程8→12→8；两入口分别 IPv4/IPv6 UDP 同端口正反例通过。绑定第二端口失败时首个未接收过连接的端口可立即复绑；运行中真实 8-FD 的首入口 EMFILE 导致整个进程退出且两监听关闭。已接收连接的旧端口可能仍有内核 TIME_WAIT 等 TCP 状态；既有 socket 绑定不启用地址复用，不保证立即原端口重启，不能把这种内核端口暂不可用当作监听 FD 泄漏。新端口重启已实际验收。全部是本机回环测试。
- 独立实验 TLS 的旧单上游命令仅支持原单入口配置，遇到 `inbounds` 明确拒绝；新混合模式支持多入口，绝不以普通明文入口回退。

回环不是身份认证：未设 `auth` 时，同机能连接该端口的进程均可访问授权目标；启用认证后仍应保护明文入站凭据。不要把它指向不应被本机其他用户访问的服务。普通入口没有 TLS 终止或原生 TLS、密码学认证或多用户权限模型、TUN、通用 DNS、通配地址、公共代理、完整普通 HTTP 方法/请求体/持久连接/响应 chunked，也没有启用信号驱动的停机；统一TLS-capable Linux入口可显式选择 `--graceful-stop`。未声称完整替代 sing-box。

## 独立 TLS 上游候选（Linux x86-64）

普通入口仍使用原有网络标准库和明文连接，不链接 OpenSSL。另一个实验入口
`yavo-proxy-tls` 使用已显式授权的 TLS 包裹 SOCKS5 上游，验证上游证书/名称后
才发出 SOCKS5 请求。它不是 TLS 终止、通用 HTTPS 代理协议或正式发布；
旧单上游命令保留；新的 `yavo-proxy-tls --config FILE` 明示混合出站模式支持同进程 direct、普通 SOCKS5 和多个独立 TLS-SOCKS5 上游及已有多入口。普通 binary 对 TLS 配置失败关闭，TLS HTTP forward 和上游 UDP 不支持。统一入口另支持显式 `--graceful-stop`：真实 SIGINT/SIGTERM 或服务错误停止所有入口，拥有 listener 先关闭，未派发任务丢弃，活跃会话按原有界期限自然结束；不硬取消、不开放管理端口。具体构建、依赖、配置、边界和可执行本机验收见 [TLS 上游指南](native/README.md)。

## v2 可选有序路由规则（不扩大目标授权）

保留原有 `targets` 精确数值 IP:port 白名单、静态 `hostAliases` 和受控 DNS 授权组。旧 `routes` 写法不变。若授权目标较多，可显式使用最多16条 `routeRules`；与 `routes` 及旧单数 `socks5Upstream` 互斥。定义具名 `socks5Upstreams` 后，规则的 `outbound` 必须精确引用其标签或小写 `direct`。例如（各端口只指向操作者自己启动的回环测试服务）：

```json
{
  "version": 2,
  "protocol": "http",
  "listenPort": 18080,
  "timeoutMs": 5000,
  "ipv6": true,
  "targets": ["127.0.0.1:18081", "127.0.0.1:18082", "[::1]:18083"],
  "hostAliases": {"127.0.0.1:18082": "chosen.alpha.test:18082"},
  "socks5Upstreams": [
    {"name": "alpha", "ip": "127.0.0.1", "port": 18084},
    {"name": "beta", "ip": "127.0.0.1", "port": 18085}
  ],
  "routeRules": [
    {"domainSuffix": "alpha.test", "outbound": "alpha"},
    {"cidr": "::1/128", "outbound": "beta"},
    {"cidr": "127.0.0.0/8", "outbound": "direct"}
  ]
}
```

- 每条记录仅允许一个 `cidr` 或 `domainSuffix` 加 `outbound`。CIDR 仅规范数值网络前缀，主机位必须为零，IPv4 前缀 0..32，IPv6 0..128 且需 `ipv6:true`；IPv6 规范压缩小写，无括号、zone、映射语义。名称后缀遵循同一多标签 ASCII 主机名语法，大小写折叠、按完整标签边界匹配，拒绝星号、尾点、IDNA 和模糊匹配。
- 在读取配置时，按声明顺序选择匹配每个已授权端点的地址前缀或该端点**已配置**的静态/DNS 名称的后缀。第一条匹配生效；同一端点的不同别名若各自第一条后缀规则指定不同出站，则配置被拒绝，即使地址规则更早。重复选择条件、缺失匹配、未知或未使用的出站也拒绝。一个真实端点只有一个确定路由；同一端点以数值地址或任何已授权名称请求都走同一个出站。这不是运行时按请求域名切换同一 IP:port 出站的机制。
- **CIDR/名称后缀绝不是授权。** 请求必须先匹配精确目标或已配置名称/端口。DNS 每个答复仍须通过原有明确地址组授权，选到的实际数值端点只有其预编译路由；不会为匹配某个 CIDR 额外拨号、重新解析、自动添加地址或回退其他出站。旧 UDP 明确 direct 子集的限制照旧适用。
- 统一 TLS-capable 入口使用同一预编译规则，可由标签选择经过严格 CA/SAN 验证的 TLS-SOCKS5 上游；普通入口遇到 TLS 标记拒绝，不做明文回退。所有必跑测试使用 127/::1 回环；另有独立 user+net namespace 的文档地址回放，只有实际能力和四项验证成功才可声称该专用非回环夹具已验证。若只读 netlink 或 namespace 被禁止，明确记录 unavailable，不修改宿主或绕行；这不代表真实外部网络或 TUN 可用。

独立 namespace 回放（不需要 sudo；要求执行环境允许在新 user+net namespace 配置自身 lo）：

```sh
python3 -B tests/route_rules_netns.py ./out/yavo-proxy-release
```

## 验收

```sh
yavo fmt --check app/*.yv
yavo test --project yavo.json --json
python3 -B tests/loopback.py ./out/yavo-proxy
python3 -B tests/socks5_loopback.py ./out/yavo-proxy
python3 -B tests/config_loopback.py ./out/yavo-proxy
# Linux 专用：需要 /proc 读取本测试启动的进程，实测有界压力。
python3 -B tests/pressure_loopback.py ./out/yavo-proxy
python3 -B tests/admission_loopback.py ./out/yavo-proxy
python3 -B tests/udp_loopback.py ./out/yavo-proxy
python3 -B tests/udp_v2_loopback.py ./out/yavo-proxy
python3 -B tests/inbounds_loopback.py ./out/yavo-proxy
python3 -B tests/outbounds_loopback.py ./out/yavo-proxy
# HTTPS 测试还需要本机已安装 curl、openssl；不属于产品依赖。
python3 -B tests/https_loopback.py ./out/yavo-proxy
python3 -B tests/routes_loopback.py ./out/yavo-proxy
# 需要 Linux /proc；默认两条真实 61.5 秒以上隧道。
python3 -B tests/sessions_loopback.py ./out/yavo-proxy
python3 -B tests/host_aliases_loopback.py ./out/yavo-proxy
python3 -B tests/http_forward_loopback.py ./out/yavo-proxy
python3 -B tests/dns_loopback.py ./out/yavo-proxy
python3 -B tests/endpoints_loopback.py ./out/yavo-proxy
python3 -B tests/auth_loopback.py ./out/yavo-proxy
python3 -B tests/ipv6_loopback.py ./out/yavo-proxy
python3 -B tests/dns6_loopback.py ./out/yavo-proxy
```

这些 Python 夹具启动自己的代理与 IPv4/IPv6 回环后端，所有测试数据在本机产生；若系统装有 curl，再用真实客户端跑一轮。输出 JSON 包含每个结果、双向数据摘要及 Linux 可观测的 FD 前后数。测试进程退出，不留后台服务。上述普通入口源码无需网络、额外注册表或新编译器能力；仅依赖既有内嵌标准库。独立 TLS 入口的可信外部依赖和候选编译器要求见单独指南。

这一阶段保留固定连接配额、旧默认阻塞策略、v1 六个必填配置键和原回环授权限制。v2 使用明确端点与逐端点路由。新增路由回放在 8 FD 下两条 direct/chain 隧道同时活动，结束后回到 4 FD/3 线程；各模式在 10 FD 下验证上游失败、拒绝与绝对超时后同进程复用，均没有 direct fallback。可选派发年龄只约束出队，不等于主动超时；静态名称表与受控 DNS 是不同能力；统一入口已实现显式Linux协作停机，后续仍需其他入口及跨平台停机、实际非回环及更多一体化协议验收、原生 TLS（不是当前透传）、更多协议/路由和跨平台验收。在这些边界确定前不扩大监听地址或引入任意目标、宽泛路由和公网开放代理。

## 持续集成（CI）

`.github/workflows/ci.yml` 的 pin 保持
`msly/yavo@bd761b564bec48729dc22a3157fea4eb7ac9fa0b`（NET07/08 已验收合入）。Linux x86-64 从精确提交的公开 C 种子
及锁定 Zig 构建实际编译器、验证种子固定点，保留格式、check、17 项原生项目测试（原16项保留）
及项目默认构建，并将最终 Release 实际构建一次。默认/Release 两产物分别跑
上文全部19个回环脚本（原233组）及 `tests/tls_config_reject.py`（1组），强制核对测试清单、状态、curl 和实际 Release
哈希，并核对全部有序用例名称的冻结摘要。成功门后打包这一份实际测试过的 Release，绝不重新编译替代产物。
`tools/package-smoke.py` 在同一 Linux runner 的新解包目录里使用空 HOME、
明确 PATH 与子进程环境，保留原18项观察及4项完整性反例，实际运行随包双入口样例的 HTTP/SOCKS5 两次请求，并实际运行新增的
AAAA 9、v2 UDP 9、多入口7、多出站6、防TLS降级1、规则路由5 共37组，并运行随包多出站样例的3次实际请求；不声称是另一台机器、容器或跨平台验证。
独立 TLS 工作流保留此前31组，追加2组真实规则出站路由，共33组 Release 和33组 ASan/UBSan，并单独验证信号资源32轮/版，汇总绑定二进制。
再对同一解包后二进制跑完整33组。旧有序名称摘要分别单独核验。
普通 main/PR 的现有触发保留；`proxy-p24-rules-staging` 的一次明确推送
同步运行普通和独立 TLS 两个 gate，不触发其它主仓流程。只有实际门通过才上传
各自候选 tar.gz 及 SHA256SUMS，独立于 always 保留的编译和测试回执。不建 tag、
Release 或部署，不接触外部代理目标。

### P34：明确授权的远端 SOCKS5 上游

具名 v2 出站可显式指定规范数值地址（`remote:true`；IPv6
需 `ipv6:true`），可选成对 `username/password` RFC1929 认证；
旧 localhost/no-auth 合同不变。路由只能选现有授权目标；
目标与出站端点分离，无隐式 DNS、明文/直连降级。带 TLS 信道
使用原独立成熟 OpenSSL 产品与 CA/SNI。普通明文 SOCKS 握手会暴露
RFC1929 口令，即使目的应用使用 HTTPS。见
[脱敏配置](configs/remote-upstream.example.json) 和
[日用步骤](QUICKSTART.md)，`--check-config FILE` 只离线检查
（TLS 产品额外检查 CA 文件），不会访问任何服务。

### 显式日用目标政策
P35 的 `targetPolicy` 是与仅路由既有授权目标的 `routeRules` 分离的
版本2新许可。见 [实际配置与限制](QUICKSTART.md#日常-tcp-目标政策显式-v2p35)
和 [离线预检示例](configs/target-policy.json)。请求级DNS支持完整有界CNAME链，
所有最终地址按用户指定CIDR和端口校验后仅选择一次。旧精确白名单、
静态/DNS别名和TUN/UDP合同不扩大。


### Explicit typed outbound configuration (Linux)

The optional v2 `outbounds` list provides direct routing to a named
standard SOCKS5 or HTTP CONNECT upstream; direct remains a built-in
outbound. No implicit fallback, no source-based privilege expansion.
HTTP CONNECT ingress works through a clear or CA/name-verified TLS HTTP
upstream; single-request GET/HEAD works through the clear HTTP hop.
SOCKS and TUN cannot use the HTTP hop because they cannot derive the
actual SOCKS BND endpoint. See QUICKSTART and the HTTP sample.
The P36 gate is a separate named inventory; old tests retain their original
assertions. Combined product assembly additionally checks the independent
native witness and includes optional user-service templates.
