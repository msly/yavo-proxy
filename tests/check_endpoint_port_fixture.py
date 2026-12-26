#!/usr/bin/env python3
"""Deterministic real-loopback preparation controls; never retry a proxy test."""
import errno
import json
import socket
from unittest.mock import patch

import endpoints_loopback as fixture

REAL_SOCKET = socket.socket
cases = []


def assert_closed(created):
    assert created and all(sock.fileno() == -1 for sock in created)


def forced_selection(busy_port, *, always=False, failure=None):
    """Force only .1:0 allocation, retaining the actual OS bind operation."""
    created, selections = [], []

    class Tracked(REAL_SOCKET):
        def bind(self, endpoint):
            if endpoint == (fixture.HOST,0):
                selections.append(endpoint)
                if failure is not None:
                    raise failure
                if always or len(selections)==1:
                    endpoint=(fixture.HOST,busy_port)
            return super().bind(endpoint)

    def factory(*args,**kwargs):
        result=Tracked(*args,**kwargs)
        created.append(result)
        return result
    return factory,created,selections


def usable_pair(port,backend):
    assert backend.getsockname()==(fixture.IP2,port)
    # The unconnected .1 reservation must already be closed. The replacement
    # socket binds without any reuse option while .2 remains listening.
    with REAL_SOCKET(socket.AF_INET,socket.SOCK_STREAM) as replacement:
        replacement.bind((fixture.HOST,port))
        replacement.listen(1)
        for ip,server in ((fixture.HOST,replacement),(fixture.IP2,backend)):
            with REAL_SOCKET(socket.AF_INET,socket.SOCK_STREAM) as client:
                client.settimeout(2)
                client.connect((ip,port))
                with server.accept()[0] as peer:
                    peer.settimeout(2)
                    client.sendall(b"ok")
                    assert peer.recv(2, socket.MSG_WAITALL)==b"ok"


def occupied_first():
    # Prove the old selection's implication false: a real .1 listener
    # makes a separate .1 bind fail even while .2 at the same port succeeds.
    with fixture.reserve_proxy_pair() as (port,other):
        with fixture.listener(fixture.HOST,port) as busy:
            assert other.getsockname()==(fixture.IP2,port)
            with REAL_SOCKET(socket.AF_INET,socket.SOCK_STREAM) as denied:
                try:
                    denied.bind((fixture.HOST,port))
                except OSError as error:
                    assert error.errno==errno.EADDRINUSE
                else:
                    raise AssertionError("occupied .1 unexpectedly reusable")
            factory,created,selections=forced_selection(port)
            with patch.object(socket,"socket",side_effect=factory):
                with fixture.reserve_proxy_pair() as (p,backend):
                    assert p!=port and len(selections)>=2
                    assert_closed(created[:-1])
                    usable_pair(p,backend)
                    assert busy.fileno()>=0 and other.fileno()>=0
            assert_closed(created)
    cases.append("actual occupied .1 while .2 can bind; retry only preparation and verify both sockets")


def occupied_second():
    with fixture.reserve_proxy_pair() as (port,busy):
        with REAL_SOCKET(socket.AF_INET,socket.SOCK_STREAM) as proof:
            proof.bind((fixture.HOST,port))
        factory,created,selections=forced_selection(port)
        with patch.object(socket,"socket",side_effect=factory):
            with fixture.reserve_proxy_pair() as (p,backend):
                assert p!=port and len(selections)>=2
                assert_closed(created[:-1])
                usable_pair(p,backend)
        assert_closed(created)
    cases.append("real second-side collision releases both preparation sockets before reselecting")


def bounded():
    with fixture.listener(fixture.HOST) as busy:
        factory,created,selections=forced_selection(busy.getsockname()[1],always=True)
        with patch.object(socket,"socket",side_effect=factory):
            try:
                with fixture.reserve_proxy_pair():
                    raise AssertionError("persistent occupied port yielded")
            except OSError as error:
                assert error.errno==errno.EADDRINUSE
        assert len(selections)==len(created)==fixture.PROXY_PAIR_ATTEMPTS
        assert_closed(created)
    cases.append("real persistent collision has finite attempts and closes all sockets")


def other_error():
    error=OSError(errno.EACCES,"intentional preparation error")
    factory,created,selections=forced_selection(0,failure=error)
    with patch.object(socket,"socket",side_effect=factory):
        try:
            with fixture.reserve_proxy_pair():
                raise AssertionError("noncollision error yielded")
        except OSError as actual:
            assert actual is error
    assert len(created)==len(selections)==1
    assert_closed(created)
    cases.append("non-EADDRINUSE preparation error immediately propagates")


def body_error():
    error=OSError(errno.EADDRINUSE,"intentional body error")
    # No forced first port; allow a real fresh reservation.
    factory,created,selections=forced_selection(0)
    with patch.object(socket,"socket",side_effect=factory):
        try:
            with fixture.reserve_proxy_pair():
                count=(len(created),len(selections))
                raise error
        except OSError as actual:
            assert actual is error
        else:
            raise AssertionError("test body error swallowed")
        assert count==(len(created),len(selections))
    assert_closed(created)
    cases.append("EADDRINUSE from actual test body propagates unchanged, no retry")


if __name__=="__main__":
    occupied_first()
    occupied_second()
    bounded()
    other_error()
    body_error()
    print(json.dumps({"status":"passed","checks":len(cases),"cases":cases},sort_keys=True))
