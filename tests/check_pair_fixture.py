#!/usr/bin/env python3
"""Deterministic controls for dual-family loopback listener establishment only."""
import contextlib
import errno
import json
import socket
from unittest.mock import patch

import ipv6_loopback as fixture

real_socket = socket.socket
real_listener = fixture.listener
cases = []


def assert_closed(sockets):
    assert sockets and all(s.fileno() == -1 for s in sockets)


def collision_controls():
    # Hold one actual IPv4 listener; release its independent IPv6 peer.
    # No packet leaves loopback. Force the first V6ONLY allocation to reuse
    # the known occupied number rather than waiting for a random OS collision.
    with fixture.pair() as (busy_port, old_six, busy_four):
        old_six.close()
        selected = []
        created = []

        @contextlib.contextmanager
        def choose(*, always=False):
            port = busy_port if not selected or always else 0
            with real_listener(fixture.V6, port) as sock:
                selected.append(sock)
                yield sock

        def track(*args, **kwargs):
            sock = real_socket(*args, **kwargs)
            created.append(sock)
            return sock

        with patch.object(fixture, "listener", choose), patch.object(socket, "socket", side_effect=track):
            with fixture.pair() as (p, six, four):
                assert p != busy_port and len(selected) >= 2
                assert six.getsockname()[1] == four.getsockname()[1] == p
                assert_closed(created[:-2])
                assert busy_four.fileno() >= 0
                for family, addr, server in ((socket.AF_INET6, fixture.V6, six),
                                              (socket.AF_INET, fixture.HOST, four)):
                    with real_socket(family) as client:
                        client.settimeout(fixture.TIMEOUT)
                        client.connect((addr, p))
                        with server.accept()[0] as peer:
                            peer.settimeout(fixture.TIMEOUT)
                            client.sendall(b"ok")
                            assert fixture.exact(peer, 2) == b"ok"
            assert_closed(created)
        cases.append("real occupied IPv4 port forces a fresh pair; both listeners usable and all released")

        selected.clear()
        created.clear()
        with patch.object(fixture, "listener", lambda: choose(always=True)), patch.object(socket, "socket", side_effect=track):
            try:
                with fixture.pair():
                    raise AssertionError("collision-only fixture unexpectedly yielded")
            except OSError as error:
                assert error.errno == errno.EADDRINUSE
            assert len(selected) == fixture.PAIR_ATTEMPTS
            assert len(created) == 2 * fixture.PAIR_ATTEMPTS
            assert_closed(created)
        cases.append("bounded persistent real collisions fail without leaked sockets")


def body_error_control():
    selected = []

    @contextlib.contextmanager
    def track():
        with real_listener() as sock:
            selected.append(sock)
            yield sock

    error = OSError(errno.EADDRINUSE, "intentional test-body error")
    with patch.object(fixture, "listener", track):
        try:
            with fixture.pair() as (_, six, four):
                attempts_at_yield = len(selected)
                raise error
        except OSError as actual:
            assert actual is error
        else:
            raise AssertionError("test-body error was swallowed")
        assert attempts_at_yield == len(selected)
        assert_closed([six, four, *selected])
    cases.append("EADDRINUSE from the test body propagates unchanged, with no retry")


def other_bind_error_control():
    created = []
    error = OSError(errno.EACCES, "intentional non-collision bind failure")

    class RejectBind(real_socket):
        def bind(self, address):
            raise error

    def track(family, *args, **kwargs):
        cls = RejectBind if family == socket.AF_INET else real_socket
        sock = cls(family, *args, **kwargs)
        created.append(sock)
        return sock

    with patch.object(socket, "socket", side_effect=track):
        try:
            with fixture.pair():
                raise AssertionError("non-collision error unexpectedly yielded")
        except OSError as actual:
            assert actual is error
        else:
            raise AssertionError("EACCES was swallowed")
    assert len(created) == 2
    assert_closed(created)
    cases.append("non-EADDRINUSE bind error propagates with immediate cleanup")


def nonlistening_reservation_control():
    # Releasing only IPv6 enables the product to bind that exact port while
    # the independent IPv4 reservation stays bound but never listens.
    with fixture.pair(listen4=False) as (port, six, four):
        six.close()
        assert four.getsockname() == (fixture.HOST, port)
        with real_socket(socket.AF_INET) as client:
            client.settimeout(fixture.TIMEOUT)
            assert client.connect_ex((fixture.HOST, port)) != 0
        with fixture.listener(fixture.V6, port) as replacement:
            with real_socket(socket.AF_INET6) as client:
                client.settimeout(fixture.TIMEOUT)
                client.connect((fixture.V6, port))
                with replacement.accept()[0] as peer:
                    peer.settimeout(fixture.TIMEOUT)
                    client.sendall(b"ok")
                    assert fixture.exact(peer, 2) == b"ok"
        assert_closed([six, replacement])
    assert_closed([four])
    cases.append("reserved non-listening IPv4 socket coexists with explicit replacement V6ONLY listener, then releases")


if __name__ == "__main__":
    collision_controls()
    body_error_control()
    other_bind_error_control()
    nonlistening_reservation_control()
    print(json.dumps({"status": "passed", "checks": len(cases), "cases": cases}, sort_keys=True))
