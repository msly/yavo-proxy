# Yavo Proxy：独立 TLS 上游候选

这个实验入口是普通 Yavo 用户模块加一个显式受信 OpenSSL C shim 的实际应用。仅支持 Linux x86-64；普通入口、原配置、原验证门、UDP/明文 SOCKS5/普通 HTTP 转发单独保留，普通入口仍用原编译器 pin。这里用 TLS 包装操作者指定的本机 SOCKS5 上游，不解密客户端 HTTPS、不做 MITM、不提供入站 TLS 或任意代理目标。它没有正式发布或公共分发许可。

## 本机运行

需要自己拥有的 TLS SOCKS5 服务和目标服务，下面三行配置不启动或提供这些服务。包内的示例要求本机 127.0.0.1:18082 为真实 TLS SOCKS5 上游、127.0.0.1:18080 为明确授权的目标。替换其中端口、协议或明确目标，勿配置第三方未知服务。将自己受信的单个 CA PEM 保存为当前目录下的 ca.pem，上游须提供包含 hop.example.test 的明确 DNS SAN 的证书，再运行：

```sh
./yavo-proxy-tls --config tls-upstream.json --tls-name hop.example.test --tls-ca ca.pem
# 在另一个终端，只访问上文自己启动的目标：
curl --noproxy '' --proxytunnel -x http://127.0.0.1:18081 http://127.0.0.1:18080/
```

将示例 protocol 改成 socks5 时，使用 curl --noproxy '' --socks5-hostname 127.0.0.1:18081 http://127.0.0.1:18080/。名称用于 TLS SNI/证书验证，而不是 DNS 搜索。CA 路径必须在固定工作目录内，不跟随链接；仅一个 CA PEM、有大小上限，禁止隐式系统信任和明文/直连回退。允许 TLS 1.2/1.3，要求明确 DNS SAN（不接受仅 CN 或通配匹配）。同机入站授权、目标白名单、命名目标、受控 DNS、IPv6 目标及入站认证仍由既有规则处理；这个入口要求所有目标走一个明确配置的 IPv4 回环上游，拒绝 direct、UDP、普通 HTTP forward 、普通多入口 `inbounds` 及新 `socks5Upstreams` 格式（即使一个记录也拒绝）。上游 SOCKS5 使用 NO AUTH，未实现客户端证书或上游口令认证。

## 实现和验收边界

- 每个 worker 拥有独立 native.Resource、OpenSSL SSL 会话和 BIO pair；SSL 状态不跨线程、不暴露裸指针。预先验证单 CA，TLS 握手成功之前没有 SOCKS 请求。TLS 错误、错误证书或上游拒绝均 fail closed，无明文 fallback。
- 两个 BIO 各 64 KiB，应用缓冲 8/16 KiB；限制证书列表大小。不是无限缓冲或硬实时系统。单 owner 顺序 pump，短 I/O、WANT、握手和空闲/绝对期限按真实操作推进；不冒称能中断 OpenSSL 内部计算。阻塞写可能等待当前会话剩余预算，未知部分写不得重试。TLS close_notify 和裸传输 EOF/RST 分开，验证了两版本 peer-first close 和 TLS 1.3 客户端 FIN 后剩余反向数据；未保证每种 TLS 1.2 双向半关闭及所有对端实现。
- 初始本机自建 17 组真实测试，包括 TLS 1.2/1.3 × HTTP CONNECT/SOCKS5 和 IPv4/IPv6、220000/198000 双向字节、真实 BND、嵌套 HTTPS curl 正确/错误 CA、错误 SAN/CN、无明文回退、低 FD 恢复、两 worker、空闲/绝对期限及真实 backpressure。只使用 127.0.0.1 和 ::1。现行普通入口17项原生和233组回归没有被TLS取代。TLS 另增 P17 的受控 AAAA 两组真实 TLS 路径、P18 的合法普通 UDP v2 配置拒绝、P19 的合法普通具名多入口拒绝，以及 P21 的新普通出站一/两记录拒绝2组：合计23组，保留原21组。ASan/UBSan 独立检查实际生成 C 和 shim；预编译外部库未插桩，不宣称 LSan。
- 未验：非回环实际传输、macOS/Windows/arm64、最低 glibc/发行版、通用代理协议、TUN、多用户和正式部署。软件未正式发布。

## 离线构建

`native/tls-lock.json` 固定 Linux x86-64、Yavo NET12 源码/树、锁定 Zig 0.17.1、安装物 OpenSSL 3.5.10、zlib 1.3.1、zstd 1.5.7 的头/归档哈希与安装版权文档哈希；版本依据实际安装头和 pkg-config。没有引入生产 Python（以下脚本是构建、测试和打包工具）。从明确受信来源获得同一编译器和安装物，不从源码注入命令、任意 flags 或下载脚本。脚本在指定新的私有目录一次完成并记录实际输入与产物：

```sh
python3 -B tools/build-tls.py --compiler /trusted/path/yavo \
  --compiler-source /trusted/path/yavo-source \
  --zig /trusted/path/toolchains/zig-x86_64-linux-0.17.1/zig \
  --archive-dir /trusted/path/lib --include /trusted/path/include \
  --arch-include /trusted/path/arch-include --work /private/new-build
for suite in tls_upstream_loopback tls_dns6_loopback tls_udp_v2_reject tls_inbounds_reject tls_outbounds_reject; do
  python3 -B "tests/$suite.py" /private/new-build/yavo-proxy-tls
done
```

该循环用于本地运行检查；可交付的归档还必须经过独立 ASan/UBSan
（`tools/check-tls-sanitized.py`）和 `tools/verify-tls-receipts.py`
绑定完整 Release/消毒原始回执、实际二进制哈希、安装物锁及确切提交。
具体原始回执文件名和命令见独立 CI 工作流。

目标 runner 与本机字节一致不是跨机器复现的必要条件，但不能伪造一致。默认固定 profile 仍拒绝不同安装物，shim 限 OpenSSL 3，运行时检查头与实际静态库精确版本相同。独立显式 `--trusted-installation --doc-dir /usr/share/doc --common-licenses /usr/share/common-licenses` 选项记录当前受信安装物的真实头、归档、版权文件哈希及版本，不自动回退到它。构建完成再次校验头和已复制归档；这不是对恶意并发修改的沙箱。锁仅代表已安装产物，不是官方源码 tarball 或完整工具链镜像。独立 opt-in workflow `.github/workflows/tls-candidate.yml` 只在明确 staging 分支推送或显式手动运行，使用固定 NET12 源码、项目锁定 Zig；核对 runner 预装的 Debian/Ubuntu 包和实际归档，无依赖下载/安装兜底。现行实际TLS23组、消毒23组及同一 Release 包提取23组全部成功才上传候选包；先前仅21组回执不能通过现行打包门。普通入口独立执行自身17项原生及233组 Debug/Release。若没有相应开发依赖、版本不一致或结果失败，workflow 明确失败。此精确集成候选需真实 CI 通过才能宣称支持其目标安装物；后续可固定官方源码及其验证签名/完整性或经过审核的依赖镜像。

## 产物和许可

`tools/package-tls-local.py` 仅包入同一真实通过的二进制（不重新构建）、实际 build 回执和完整23+23 TEST-RECEIPT 聚合（五个原始 suite 回执哈希和两产物身份）、SBOM（直接依赖与输入归档的范围记录，不是逐链接对象的法律结论）、原 Yavo Apache-2.0 LICENSE、外部库实际版权文件及其引用的共同许可文本、此指南和示例。输入库为静态归档，不打包其原始文件；动态系统 glibc/loader 另需。查看产物内 SHA256SUMS 与外部归档 SHA256，并按实际构建记录查看 GLIBC 符号版本，不将最高符号版本写成已实测最低系统要求。独立代理代码库尚无明确许可；此包仅供仓库所有者验证，不选择新许可或授权公共再分发。上游组件许可摘要不代表逐文件法律审查。
