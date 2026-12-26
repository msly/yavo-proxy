# 独立 Linux 非回环文档地址验收（仅测试）

此前 P24 的普通和 TLS Linux 门均已通过，但 GitHub hosted runner 的
独立 namespace 创建因 uid_map 权限失败，回执为 unavailable / 0；
不能把该结果当作非回环通过。此独立夹具不改生产代理。

`nonloopback_witness.c` 使用锁定 Zig 0.17.1 在专用
`proxy-p25-nonloopback-staging` workflow 生成静态 Linux x86-64/musl
可执行文件。CI 只证明真实构建、纯地址辅助函数和拒绝处于父 namespace
的入口，实际网络负例和正例必须在目标机另行执行。工具、源、wrapper、
二进制和 tar 的 SHA256 各自保留，不把静态构建当网络实际验证。

获得已通过同一精确 P24 Linux CI 的普通代理包，核对其归档与二进制 SHA；
另核对本夹具的 tar SHA 和内部 SHA256SUMS。在自己的受控、独占临时目录
解开，使用绝对路径运行：

```sh
sh /private/extracted/fixture/run_nonloopback_witness.sh \
  /private/extracted/fixture/nonloopback-witness \
  /private/tested-package/yavo-proxy/yavo-proxy
```

wrapper 必须在新的无 sudo user+net namespace 里通过仅 lo、没有
默认路由的验证。只在该空间配置 RFC5737 与 IPv6 文档地址；验证后的内层 shell 保持为夹具的同 namespace 直接父进程，C 在绑定前独立确认 parent/self 归属及 getifaddrs 仅 lo 和全部八个预期 IP（含127/::1）。不读取跨 user namespace 的外层父进程 /proc 项。首次跨 user namespace 父链接验证返回 errno13、0项，原失败回执保留；R1 不重试该禁止读取。任何能力
失败停止，退出后 namespace 销毁，父 namespace 不变。不要直接运行夹具
的内部入口，不在宿主网卡或公网服务执行此测试。要求 `unshare`、`ip`、
`timeout`、Perl core JSON::PP；不要求服务器上的编译器或 Python。
不启动主机代理或系统路由，不操作 TUN。

实测目标：同端口的两个 IPv4、两个 IPv6 目标，HTTP/SOCKS5 CONNECT
双向精确字节/EOF，独立明确 alpha/beta SOCKS5 路由、BND 实际源端口、
alias 与 numeric 同一真实 endpoint、选中上游拒绝无回退和同进程恢复、
CIDR 内无授权地址/错端口/错名称拒绝，原 v2 exact routes 与 v1
回环限制。所有数据均为固定测试字节。仅成功的实际运行 JSON
`status=passed`、15 checks、退出0，且保留真实 stderr 与包 SHA，
才构成此专用机器上的非回环文档地址证据；不代表真实外网、TLS 主机
兼容性或 TUN 数据面完成。夹具仅供仓库所有者验收，不是正式 Release。
