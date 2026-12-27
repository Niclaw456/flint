"""Tests for the C5 slave's continuous-deauth support: RealWifiHAL's
c5_start_deauth()/c5_deauth_count()/c5_stop_deauth() and the C5Link-level
routing that makes it possible.

The slave firmware's DEAUTH command, given a count of exactly 0, runs
continuously and reports a running total ("DEAUTH <n>") roughly once a
second instead of blocking until a fixed number of frames is sent (see
cmd_deauth()'s "count 0" handling in c5-slave/src/main.cpp). Those
heartbeat lines arrive unsolicited, with no command behind them — a real
regression risk is a later, unrelated command (e.g. STOP) reading a stale
heartbeat back instead of its own reply, so these tests cover that
specifically.
"""
import os

os.environ["FLINT_MOCK_HAL"] = "1"

import pytest

from flint.core.errors import FlintHWUnavailableError
from flint.hal.real.wifi import RealWifiHAL
import flint.hal.real.wifi as wifi_module


class _FakeLink:
    def __init__(self, deauth_reply: str = "OK DEAUTH START", stop_reply: str = "OK STOP"):
        self.commands: list[str] = []
        self.closed = False
        self._deauth_reply = deauth_reply
        self._stop_reply = stop_reply
        self._deauth_count: "int | None" = None

    def command(self, line, timeout=None):
        self.commands.append(line)
        if line == "PING":
            return "PONG C5SLAVE v3"
        if line.startswith("SNIFF"):
            return "OK SNIFF 1" if line.endswith("1") else "OK SNIFF 0"
        if line.startswith("DEAUTH"):
            return self._deauth_reply
        if line == "STOP":
            return self._stop_reply
        return "OK"

    def reset_deauth_count(self) -> None:
        self._deauth_count = None

    def latest_deauth_count(self) -> "int | None":
        return self._deauth_count

    def close(self):
        self.closed = True


def _patch_open(monkeypatch, link: _FakeLink):
    monkeypatch.setattr(wifi_module.C5Link, "open", staticmethod(lambda *a, **k: link))


def _connected_hal(monkeypatch, link: "_FakeLink | None" = None) -> RealWifiHAL:
    link = link or _FakeLink()
    _patch_open(monkeypatch, link)
    hal = RealWifiHAL(exec_fn=lambda _argv: (0, ""))
    hal.c5_connect()
    return hal


def test_c5_start_deauth_sends_count_zero_and_resets_heartbeat(monkeypatch):
    link = _FakeLink()
    hal = _connected_hal(monkeypatch, link)
    link._deauth_count = 999  # stale value from a previous run

    hal.c5_start_deauth("AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66")

    assert "DEAUTH AA:BB:CC:DD:EE:FF 11:22:33:44:55:66 0" in link.commands
    assert link.latest_deauth_count() is None  # reset, not left at the stale 999


def test_c5_start_deauth_raises_if_rejected(monkeypatch):
    link = _FakeLink(deauth_reply="ERR refusing to transmit on DFS channel 100")
    hal = _connected_hal(monkeypatch, link)

    with pytest.raises(FlintHWUnavailableError):
        hal.c5_start_deauth("AA:BB:CC:DD:EE:FF", "FF:FF:FF:FF:FF:FF")


def test_c5_deauth_count_reads_through_to_link(monkeypatch):
    link = _FakeLink()
    hal = _connected_hal(monkeypatch, link)
    hal.c5_start_deauth("AA:BB:CC:DD:EE:FF", "FF:FF:FF:FF:FF:FF")

    assert hal.c5_deauth_count() is None  # no heartbeat yet
    link._deauth_count = 42  # simulates the reader thread having parsed one
    assert hal.c5_deauth_count() == 42


def test_c5_stop_deauth_sends_stop(monkeypatch):
    link = _FakeLink()
    hal = _connected_hal(monkeypatch, link)
    hal.c5_start_deauth("AA:BB:CC:DD:EE:FF", "FF:FF:FF:FF:FF:FF")

    hal.c5_stop_deauth()

    assert link.commands[-1] == "STOP"


def test_c5_stop_deauth_raises_if_rejected(monkeypatch):
    link = _FakeLink(stop_reply="ERR unknown command: STOP")
    hal = _connected_hal(monkeypatch, link)

    with pytest.raises(FlintHWUnavailableError):
        hal.c5_stop_deauth()


# ---------------------------------------------------------------------------
# C5Link-level: "DEAUTH <n>" heartbeat routing (real reader-thread behavior,
# not the RealWifiHAL fake above)
# ---------------------------------------------------------------------------

class _FakeSerial:
    """A pyserial-alike that lets the test hand the reader thread a
    scripted sequence of lines, one read() call at a time."""

    def __init__(self, lines: list[bytes]):
        self._chunks = iter(lines)

    def read(self, _n):
        try:
            return next(self._chunks)
        except StopIteration:
            return b""

    def write(self, _data):
        return None

    def close(self):
        pass


def test_deauth_heartbeat_does_not_land_in_command_replies(monkeypatch):
    """A "DEAUTH <n>" heartbeat arriving between commands must never be
    returned by a later, unrelated command() call — it has to go to
    latest_deauth_count() instead. This is the exact bug shape a naive
    "every non-PKT line is a reply" router would have."""
    import time as time_module

    from flint.hal.real._c5_link import C5Link

    serial = _FakeSerial([
        b"OK DEAUTH START\n",
        b"DEAUTH 7\n",
        b"DEAUTH 14\n",
        b"OK STOP\n",
    ])
    link = C5Link(serial, "/dev/fake0")
    try:
        # Let the reader thread drain the scripted lines.
        for _ in range(50):
            if link.latest_deauth_count() == 14:
                break
            time_module.sleep(0.01)

        assert link.latest_deauth_count() == 14
        # The two heartbeats must NOT have been queued as replies — the one
        # real reply (to the STOP the test is about to send) must be exactly
        # "OK STOP", not a stale "DEAUTH 7"/"DEAUTH 14".
        reply = link._replies.get(timeout=1.0)
        assert reply == "OK DEAUTH START"
        reply2 = link._replies.get(timeout=1.0)
        assert reply2 == "OK STOP"
    finally:
        link.close()


def test_reset_deauth_count_clears_stale_value():
    from flint.hal.real._c5_link import C5Link

    link = C5Link(_FakeSerial([]), "/dev/fake0")
    try:
        link._deauth_count = 123
        link.reset_deauth_count()
        assert link.latest_deauth_count() is None
    finally:
        link.close()
