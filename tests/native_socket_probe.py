#!/usr/bin/env python3
"""Independent native socket diagnosis: no public target, no retries, no ABI
patch or dynamic-symbol assumption. Record failures before rejecting the gate."""
import argparse
import ctypes
import errno
import json
import os
from pathlib import Path
import platform
import re
import socket
import subprocess
import time

IPS = ('127.0.0.1', '::1')
EXPORTS = ('WSAStartup WSACleanup WSAGetLastError WSASocketW ioctlsocket '
           'closesocket accept bind listen connect getsockname getpeername '
           'getsockopt select recv send htonl htons ntohs InetPtonA setsockopt '
           'shutdown InetNtopA sendto recvfrom getaddrinfo freeaddrinfo '
           'inet_pton inet_ntop').split()


def windows_exports():
    if platform.system() != 'Windows':
        return None
    # Only the actual Windows system DLL, not a user-supplied path or DLL.
    dll = ctypes.WinDLL(str(Path(os.environ['SystemRoot']) / 'System32' /
                             'ws2_32.dll'), use_last_error=True, winmode=0x800)
    present = {}
    for name in EXPORTS:
        try:
            getattr(dll, name)
            present[name] = True
        except AttributeError:
            present[name] = False
    return present


def open_owned(ip):
    s = socket.socket(socket.AF_INET6 if ip == '::1' else socket.AF_INET,
                      socket.SOCK_STREAM)
    try:
        if ip == '::1':
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        if platform.system() == 'Windows':
            # Hold our own reserved endpoint exclusively; don't permit a
            # second bind to hide occupation. No reuse or firewall change.
            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        return s
    except BaseException:
        s.close()
        raise


def native_attempt(ip, port):
    stage = 'socket'
    begin = time.monotonic()
    try:
        with open_owned(ip) as s:
            stage = 'bind'
            s.bind((ip, port))
            stage = 'listen'
            s.listen(1)
            actual = s.getsockname()[:2]
        return dict(status='OK', endpoint=actual, closed=True,
                    elapsed_ms=round((time.monotonic()-begin)*1000))
    except OSError as e:
        return dict(status='Io', stage=stage, errno=e.errno,
                    winerror=getattr(e, 'winerror', None), elapsed_ms=round((time.monotonic()-begin)*1000))


def yavo_attempt(exe, *args):
    begin = time.monotonic()
    q = subprocess.run([exe, *map(str,args)], capture_output=True, timeout=15)
    text = q.stdout.decode('ascii', 'strict').strip()
    row = dict(args=args, code=q.returncode, stdout=text, stderr=q.stderr.decode('utf-8','backslashreplace'),
               elapsed_ms=round((time.monotonic()-begin)*1000))
    m = re.fullmatch(r'OK (legacy|typed) ([1-9][0-9]*) closed', text)
    if q.returncode == 0 and m and int(m[2]) <= 65535 and not q.stderr:
        row.update(status='OK', port=int(m[2]), closed=True, mode=m[1])
    else:
        m = re.fullmatch(r'([a-z-]+) Io ([0-9]+)', text)
        row.update(status='Io' if m and q.returncode == 1 and not q.stderr else 'unexpected')
        if m: row.update(stage=m[1], io=int(m[2]))
    return row


def require(conditions, value, message):
    conditions.append(dict(passed=bool(value), assertion=message))


def main(exe):
    rows = []
    checks = []
    exports = windows_exports()
    legacy = yavo_attempt(exe, 'legacy')
    require(checks, legacy['status']=='OK' and legacy.get('mode')=='legacy', 'legacy tcp.listen/port/close')
    for ip in IPS:
        zero = native_attempt(ip,0)
        yzero = yavo_attempt(exe, ip, 0, 'free')
        with open_owned(ip) as held:
            held.bind((ip,0));held.listen(1);fixed = held.getsockname()[1]
            occupied = native_attempt(ip,fixed)
            yoccupied = yavo_attempt(exe, ip, fixed, 'occupied')
            # The held socket remains ours and listening throughout.
            require(checks, held.getsockname()[:2]==(ip,fixed), ip+' same held reservation')
        # No traffic to the held port, so after release this is a true free
        # fixed-port observation. The unavoidable inter-process bind window
        # remains fail-closed, not a reason to retry a failed product.
        before = native_attempt(ip,fixed)
        yfree = yavo_attempt(exe, ip, fixed, 'free')
        after = native_attempt(ip,fixed)
        rows.append(dict(ip=ip, zero_native=zero, zero_yavo=yzero, held_port=fixed,
                         occupied_native=occupied,occupied_yavo=yoccupied,
                         released_native_before=before,released_yavo=yfree,released_native_after=after))
        require(checks, zero['status']=='OK' and zero['endpoint'][1]>0, ip+' native bind port 0')
        require(checks, yzero['status']=='OK' and yzero.get('mode')=='typed', ip+' typed bind port 0 and real self-loopback')
        conflict = {errno.EADDRINUSE, errno.EACCES, 10048, 10013}
        require(checks, occupied['status']=='Io' and occupied.get('stage')=='bind' and
                (occupied.get('errno') in conflict or occupied.get('winerror') in conflict), ip+' native occupied refusal')
        require(checks, yoccupied['status']=='Io' and yoccupied.get('stage')=='bind' and
                yoccupied.get('io') in conflict, ip+' typed occupied refusal without successful owner')
        require(checks, before['status']=='OK' and before['endpoint']==(ip,fixed), ip+' native released fixed-port bind')
        require(checks, yfree['status']=='OK' and yfree.get('mode')=='typed' and yfree.get('port')==fixed,
                ip+' typed released fixed-port and real self-loopback')
        # The Yavo self-loopback may leave a legitimate TIME_WAIT; retain
        # the exact after observation but do not assert immediate rebind.
    result = dict(platform=platform.system(),machine=platform.machine(),legacy=legacy,windows_exports=exports,
                  endpoint_probes=rows, assertions=checks,
                  status='passed' if all(x['passed'] for x in checks) else 'failed')
    print(json.dumps(result,sort_keys=True),flush=True)
    if result['status'] != 'passed':
        raise SystemExit(1)


if __name__ == '__main__':
    p=argparse.ArgumentParser();p.add_argument('exe',type=Path);main(str(p.parse_args().exe.resolve()))
