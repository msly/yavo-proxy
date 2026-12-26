#!/usr/bin/env python3
"""Opt-in, Linux/local-only compatibility patch to immutable Hev sources.

Does not change the upstream repositories, Yavo relay or non-experimental
P26 build. All input and output bytes are recorded before any native build.
"""
import difflib
import hashlib
import json
import sys
from pathlib import Path

root,out=map(Path,sys.argv[1:])
pins={
 "src/core/src/hev-socks5-client-udp.c":"f28a2c385cd1e9d450aef4d9ac181745877f037828ffb065a0622c39705356d1",
 "src/core/src/hev-socks5-client.c":"ae82ff2da0384b4d9bef051cce9b227eb8950ee88d6d6ee22e677ff5afc47d5c",
 "src/core/src/hev-socks5-udp.c":"67413d673eeccc6894620464f333778ad52fd35bea78a1cbfba130d003115009",
 "src/hev-socks5-session-udp.c":"7b078da94a62d99744f11156301b7a2b18bc84e40c65a0d3b8f13c128a2b51f2",
}
def sha(data):return hashlib.sha256(data).hexdigest()
original={p:(root/p).read_bytes() for p in pins}
for p,digest in pins.items():
    assert len(digest)==64 and sha(original[p])==digest,(p,digest,sha(original[p]))
changed={p:v.decode("utf-8") for p,v in original.items()}
def edit(p,old,new):
    assert changed[p].count(old)==1,(p,old)
    changed[p]=changed[p].replace(old,new)
client="src/core/src/hev-socks5-client-udp.c"
# Linux-only opt-in companion: the core already uses dual-family AF_INET6
# sockets. Match the actual, concrete TCP source; never an ANY address.
source_helper=r'''static int
local_loopback (const struct sockaddr_in6 *a)
{
    return a->sin6_family == AF_INET6 && !a->sin6_scope_id &&
        (IN6_IS_ADDR_LOOPBACK (&a->sin6_addr) ||
         (IN6_IS_ADDR_V4MAPPED (&a->sin6_addr) &&
          a->sin6_addr.s6_addr[12] == 127 &&
          a->sin6_addr.s6_addr[13] == 0 &&
          a->sin6_addr.s6_addr[14] == 0 &&
          a->sin6_addr.s6_addr[15] == 1));
}

static HevSocks5Addr *
local_udp_source (HevSocks5Client *base)
{
    HevSocks5ClientUDP *self = HEV_SOCKS5_CLIENT_UDP (base);
    struct sockaddr_in6 local = { 0 }, actual = { 0 }, peer = { 0 };
    socklen_t len = sizeof local;
    int control = HEV_SOCKS5 (base)->fd;
    int fd;
    HevSocks5Addr *addr;
    if (self->fd >= 0 || getsockname (control, (struct sockaddr *)&local, &len) ||
        len != sizeof local || !local_loopback (&local) || !local.sin6_port)
        return NULL;
    len = sizeof peer;
    if (getpeername (control, (struct sockaddr *)&peer, &len) ||
        len != sizeof peer || !local_loopback (&peer) || !peer.sin6_port)
        return NULL;
    local.sin6_port = 0;
    local.sin6_flowinfo = 0;
    fd = hev_socks5_socket (SOCK_DGRAM);
    if (fd < 0)
        return NULL;
    len = sizeof actual;
    int flags = fcntl (fd, F_GETFD);
    if (flags < 0 || fcntl (fd, F_SETFD, flags | FD_CLOEXEC) ||
        bind (fd, (struct sockaddr *)&local, sizeof local) ||
        getsockname (fd, (struct sockaddr *)&actual, &len) ||
        len != sizeof actual || !actual.sin6_port ||
        !local_loopback (&actual) ||
        memcmp (&actual.sin6_addr, &local.sin6_addr, sizeof local.sin6_addr))
        goto fail;
    addr = hev_malloc0 (19);
    if (!addr)
        goto fail;
    hev_socks5_addr_from_sockaddr6 (addr, &actual);
    self->fd = fd; /* object destructor now owns the prebound descriptor */
    return addr;
fail:
    hev_task_del_fd (hev_task_self (), fd);
    hev_task_io_close (fd);
    return NULL;
}

static int
local_udp_relay (HevSocks5Client *base, const struct sockaddr_in6 *relay)
{
    struct sockaddr_in6 peer = { 0 };
    socklen_t len = sizeof peer;
    return local_loopback (relay) && relay->sin6_port &&
        !getpeername (HEV_SOCKS5 (base)->fd, (struct sockaddr *)&peer, &len) &&
        len == sizeof peer && local_loopback (&peer) &&
        !memcmp (&relay->sin6_addr, &peer.sin6_addr, sizeof peer.sin6_addr);
}

'''
edit(client,"#include <string.h>","#include <string.h>\n#include <fcntl.h>")
edit(client,"static HevSocks5Addr *\nhev_socks5_client_udp_get_upstream_addr",source_helper+"static HevSocks5Addr *\nhev_socks5_client_udp_get_upstream_addr")
edit(client,"    family = hev_socks5_get_addr_family (HEV_SOCKS5 (base));","    if (HEV_SOCKS5 (base)->type == HEV_SOCKS5_TYPE_UDP_IN_UDP)\n        return local_udp_source (base);\n    family = hev_socks5_get_addr_family (HEV_SOCKS5 (base));")
# Never resolve a returned address name and never use a wildcard relay.
edit(client,"    memset (&saddr, 0, sizeof (saddr));","    if (addr->atype != HEV_SOCKS5_ADDR_TYPE_IPV4 &&\n        addr->atype != HEV_SOCKS5_ADDR_TYPE_IPV6)\n        return -1;\n    memset (&saddr, 0, sizeof (saddr));")
edit(client,"    fd = hev_socks5_socket (SOCK_DGRAM);\n    if (fd < 0) {","    if (addr_family != hev_socks5_get_addr_family (HEV_SOCKS5 (self)) ||\n        !local_udp_relay (base, &saddr) || self->fd < 0)\n        return -1;\n    fd = self->fd;\n    self->fd = -1; /* local ownership until original success/failure path */\n    if (fd < 0) {")
# The original failure branches delete and close fd before returning.
# The final assignment below transfers the same successfully connected fd.
# Strict standard UDP BND reserved byte; preserve TCP/nonstandard modes.
edit("src/core/src/hev-socks5-client.c","    switch (res.addr.atype) {","    if (HEV_SOCKS5 (self)->type == HEV_SOCKS5_TYPE_UDP_IN_UDP && res.rsv)\n        return -1;\n    switch (res.addr.atype) {")
udp="src/core/src/hev-socks5-udp.c"
edit(udp,"        int addrlen = hev_socks5_addr_len (&udp->addr);","        int addrlen;")
edit(udp,"        if (udp->rsv[2]) {","        if (udp->rsv[0] || udp->rsv[1] || udp->rsv[2]) {")
# Read the numeric address only after its minimum wire length is present.
edit(udp,"        if (addrlen <= 0) {\n            LOG_D (\"%p socks5 udp addr\", self);\n            msgv[i].addr = NULL;","        addrlen = (udp->addr.atype == HEV_SOCKS5_ADDR_TYPE_IPV4 ||\n                   udp->addr.atype == HEV_SOCKS5_ADDR_TYPE_IPV6) ?\n                  hev_socks5_addr_len (&udp->addr) : -1;\n        if (addrlen <= 0) {\n            LOG_D (\"%p socks5 udp addr\", self);\n            msgv[i].addr = NULL;")
session="src/hev-socks5-session-udp.c"
# A valid zero-byte packet has a nonnull parsed address. Do not feed it
# into segmentation, including if a future caller enables offloads.
edit(session,"        if (!msgv[i].addr || msgv[i].len == 0)","        if (!msgv[i].addr)")
edit(session,"        if (gso)\n            n = hev_socks5_session_udp_gso_count","        if (gso && msgv[i].len > 0)\n            n = hev_socks5_session_udp_gso_count")
manifest=[];delta=[]
for p,b in original.items():
    now=changed[p].encode("utf-8")
    assert now!=b
    manifest.append({"path":p,"before_sha256":sha(b),"after_sha256":sha(now)})
    delta.extend(difflib.unified_diff(b.decode().splitlines(keepends=True),changed[p].splitlines(keepends=True),fromfile="a/"+p,tofile="b/"+p))
    (root/p).write_bytes(now)
(out/"UPSTREAM-UDP-PATCH.diff").write_text("".join(delta))
(out/"UPSTREAM-UDP-PATCH.json").write_text(json.dumps({"scope":"Linux explicit local UDP companion only","files":manifest},indent=2,sort_keys=True)+"\n")
