# yavo-proxy

一个用普通 Yavo 模块实现的本地 HTTP/1.1 CONNECT 和 SOCKS5 CONNECT 代理。它只连接**操作者在启动时明确授权的回环目标**。旧 CLI 为 `127.0.0.1:<upstream-port>` 单目标，显式配置可授权多个端口。客户端不能选择授权表之外的目的地；本版不会查询 DNS，也不支持监听公网。适用于调试自己电脑上的 TCP 服务。

需要 Yavo 网络基础库提交 `332f6e0803b8c661f7970fb2fd0311b48e9740b0` 或提供相同 API 的编译器。已发布的 `v0.7.0-rc.3` 不含这些接口。Linux x86-64 的项目模式已实跑；其他系统未实跑。Python 和 curl 都不是运行代理的依赖。

## 三分钟试用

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

在 SOCKS5 模式下，不需修改演示后端：先停止上面的代理，再启动独立的监听器（一个监听端口只有一种协议）。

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

六个字段全部必填，严格拒绝未知字段、重复字段（包括解码后重名）、不支持的版本、错误类型及尾随数据。规则如下：

- `protocol`: `http` 或 `socks5`；每个监听器仍只使用一种握手协议。
- `listenPort`: 整数 `0..65535`；`0` 为系统分配端口。监听地址始终为 `127.0.0.1`，没有配置通配监听或其他地址的入口。
- `timeoutMs`: 整数 `50..60000`，为每个已开始处理会话的绝对期限。
- `targetIp`: 必须精确为 `127.0.0.1`（JSON 字符串解码后比较）。无域名、IPv6、其他 `127/8` 地址或任意外连。
- `targetPorts`: 1 至 16 个互不相同的整数 `1..65535`，不允许与显式监听端口冲突。所有数字采用整数拼写，不接受浮点/指数/字符串。
- 配置文件上限 8192 字节，单次显式打开并读取至 EOF，验证 UTF-8；拒绝目录、末段软链和特殊文件。使用 `std/input` 原有文件边界，不声称固定父目录、抵抗操作者修改配置文件的原子快照。读完后即关闭文件，常驻进程不重新读取配置。
- `--config FILE` 必须独占：不与任何旧选项合并或自动覆盖，不自动扫描工作目录或用户目录；旧 CLI 仍要求 `--upstream-port` 并保持原默认值。配置/参数错误退出 2、不启动服务，文件错误输出分类与 0 基字节位置。绑定失败仍退出 1。若系统选出的监听端口恰好与允许目标重复，则关闭监听并拒绝启动。

发往 `127.0.0.1:18080` 或 `127.0.0.1:18082` 的合法 CONNECT 会分别连接对应服务，不会选第一个端口兜底。HTTP 的请求目标与 `Host` 必须精确一致，即使这两个端口均在授权表中；SOCKS5 核对二进制 IPv4/端口。共同的路由函数只返回授权表中的端口。一个目标拨号失败时，不回退到另一个。以上配置是操作者授权，不是客户端身份认证。

## 模块与协议

- `app/config.yv` 使用 `std/json.selectObjectStrict` 和有界 `std/input` 解析显式配置；`app/route.yv` 负责两个协议共同使用的精确授权查询，不对外部地址提供兜底路径。
- `app/main.yv` 校验参数或读取完整配置后才用 `std/netserve` 监听：2 个处理连接的 worker、4 个等待位置；队列满时 accept 生产者最多再持有 1 个已接入连接。不计 OS 的监听队列。
- `app/protocol.yv` 是不访问网络的判定器：只接受 `CONNECT 127.0.0.1:<授权端口> HTTP/1.1`，要求恰有一个相同的 `Host`。头上限 4096 字节，含末尾 `CRLFCRLF`；ASCII 字段名、无折行、无请求体，拒绝 `Content-Length` 和 `Transfer-Encoding`。其他合法头字段不转发。
- `app/session.yv` 增量读取请求。只对获准的目标拨号，拨号成功才回复 200；终止符后的已读字节属于隧道载荷，不丢弃、不再次解释。
- `app/socks5.yv` 实现独立 SOCKS5 握手：按长度增量读取（greeting/methods/request/address，合法字段结构最长 519 字节），不预读隧道载荷；仅 NO AUTHENTICATION (`0x00`) 与 CONNECT (`0x01`)，IPv4 目标必须精确匹配启动授权表。对已知但不支持的地址类型解析完整有界长度后拒绝，不进行 DNS 查询。两种模式共享原 `relay.exchange`，不会复制转发逻辑。
- `app/relay.yv` 建立两个方向独立的字节流，每向一块 8192 字节复用缓冲。每个活跃会话由当前 worker 和一个作用域线程处理；EOF 仅半关闭对端写方向，另一方向可继续传输。成功响应之后的传输错误不会伪装成第二条 HTTP 或 SOCKS5 响应。

`--timeout-ms` 是每个**开始处理**的连接共用的绝对时间预算，默认 30000，支持 50 到 60000 毫秒。它不是空闲超时，持续流量也不能刷新期限。写拒绝响应最多另试 100 毫秒。一向 I/O 失败时另一向最多等到相同截止；不承诺立即强制取消或队列等待有同样期限。运行时错误导致的写入可能只完成前缀，不重复整块发送。

| 结果 | 含义 |
|---|---|
| 200 | 已连上指定的回环服务，切换为二进制传输 |
| 400 / 405 / 431 | 非法请求 / 不支持的方法 / 请求头超限 |
| 403 | CONNECT 目标未授权，或 Host 与请求目标不一致，不拨号 |
| 408 | 请求头未在期限内到齐 |
| 502 / 504 | 后端连接失败 / 连接阶段超时 |

SOCKS5 回应：协商阶段无支持的方法时 `05 ff` 后关闭；错误版本、遇到 EOF 或超时而尚未收齐的方法列表直接关闭，不宣称协商成功。请求阶段使用标准 REP 字节：`00` 成功，`01` 一般失败（包括畸形请求、请求超时和底层连接失败，不伪造具体 OS 错误），`02` 目标不在授权范围，`07` 不支持命令，`08` 不支持地址类型。BIND、UDP ASSOCIATE、域名和 IPv6 地址均不支持。只有与配置目标建立连接后才回成功；之后传输错误不会生成第二条协议回复。全程同一个绝对时限。

**兼容边界：** 冻结网络 API 可以取得监听器端口，但不能查询已连接 Stream 的本地绑定地址/端口。因此 SOCKS5 CONNECT 的 BND.ADDR/BND.PORT 字段返回常见的未指定值 `0.0.0.0:0`，不能依赖此值获取实际源地址/源端口。这与 RFC 1928 对真实绑定端点的描述有差别；本项目用实际 curl 验证了 CONNECT 互通，但不宣称完整 RFC 1928 实现。不会把目标端口伪装成绑定端口。

回环不是身份认证：同一台机器上能连到这个监听端口的进程都可以访问授权目标。不要把它指向不应被本机其他用户访问的服务。没有 TLS 终止、认证（含 SOCKS5 用户名密码）、UDP、TUN、DNS、通配地址、公共代理或信号驱动的优雅停机；也不是 sing-box 的替代品。

## 验收

```sh
yavo fmt --check app/*.yv
yavo test --project yavo.json --json
python3 -B tests/loopback.py ./out/yavo-proxy
python3 -B tests/socks5_loopback.py ./out/yavo-proxy
python3 -B tests/config_loopback.py ./out/yavo-proxy
```

后三项启动自己的代理与 IPv4 回环后端，所有测试数据在本机产生；若系统装有 curl，再用真实客户端跑一轮。输出 JSON 包含每个结果、双向数据摘要及 Linux 可观测的 FD 前后数。测试进程退出，不留后台服务。源码无需网络、额外注册表或编译器改动；仅依赖编译器内嵌的标准库，没有外部依赖和自创锁文件。

下一步聚焦可解释的连接配额、队列和过载行为以及压力验收；不扩大协议、目的地址或监听边界。
