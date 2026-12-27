"""Regression tests for a real bug: c5_connect()/c5_disconnect() never told
the C5 slave firmware to actually start/stop sniffing.

The slave firmware only calls esp_wifi_set_promiscuous(true) — i.e. only
starts reporting captured packets at all — once it receives an explicit
"SNIFF 1" command (see c5-slave/src/main.cpp's cmd_sniff() and
docs/c5-slave-protocol.md). Every sniff_*/beacon_capture_session() path in
RealWifiHAL just drains the slave's packet queue; none of them sent SNIFF
themselves. Before this fix, c5_connect() opened the serial link and
handshook with PING, but never sent SNIFF 1 — so the firmware's promiscuous
callback stayed permanently gated off and the queue stayed empty forever,
however long any tool "scanned". These tests pin the fix in place: SNIFF 1
on connect, SNIFF 0 on disconnect.
"""
import os

os.environ["FLINT_MOCK_HAL"] = "1"

import pytest

from flint.core.errors import FlintHWUnavailableError
from flint.hal.real.wifi import RealWifiHAL
import flint.hal.real.wifi as wifi_module


class _FakeLink:
    def __init__(self, sniff_reply: str = "OK SNIFF 1"):
        self.commands: list[str] = []
        self.closed = False
        self._sniff_reply = sniff_reply

    def command(self, line, timeout=None):
        self.commands.append(line)
        if line == "PING":
            return "PONG C5SLAVE v2"
        if line.startswith("SNIFF"):
            return self._sniff_reply
        return "OK"

    def close(self):
        self.closed = True


def _patch_open(monkeypatch, link: _FakeLink):
    monkeypatch.setattr(wifi_module.C5Link, "open", staticmethod(lambda *a, **k: link))


def test_c5_connect_sends_sniff_1(monkeypatch):
    link = _FakeLink()
    _patch_open(monkeypatch, link)

    hal = RealWifiHAL(exec_fn=lambda _argv: (0, ""))
    hal.c5_connect()

    assert "SNIFF 1" in link.commands
    assert hal._c5 is link


def test_c5_disconnect_sends_sniff_0_then_stop_then_closes(monkeypatch):
    link = _FakeLink()
    _patch_open(monkeypatch, link)

    hal = RealWifiHAL(exec_fn=lambda _argv: (0, ""))
    hal.c5_connect()
    hal.c5_disconnect()

    # STOP too (not just SNIFF 0): a continuous DEAUTH (c5_start_deauth)
    # runs entirely on the slave's own chip, independent of this serial
    # link, so closing the link alone would NOT stop one left running —
    # see the comment in RealWifiHAL.c5_disconnect().
    assert link.commands[-2:] == ["SNIFF 0", "STOP"]
    assert link.closed is True
    assert hal._c5 is None


def test_c5_connect_closes_link_and_raises_if_sniff_1_rejected(monkeypatch):
    link = _FakeLink(sniff_reply="ERR unknown command")
    _patch_open(monkeypatch, link)

    hal = RealWifiHAL(exec_fn=lambda _argv: (0, ""))
    with pytest.raises(FlintHWUnavailableError):
        hal.c5_connect()

    assert link.closed is True
    assert hal._c5 is None


def test_c5_disconnect_still_closes_link_if_sniff_0_raises(monkeypatch):
    link = _FakeLink()
    _patch_open(monkeypatch, link)

    hal = RealWifiHAL(exec_fn=lambda _argv: (0, ""))
    hal.c5_connect()

    def _raise(line, timeout=None):
        raise FlintHWUnavailableError("device unplugged mid-command")

    link.command = _raise  # type: ignore[assignment]
    hal.c5_disconnect()

    assert link.closed is True
    assert hal._c5 is None


def test_c5_connect_is_idempotent_and_sends_sniff_1_once(monkeypatch):
    link = _FakeLink()
    _patch_open(monkeypatch, link)

    hal = RealWifiHAL(exec_fn=lambda _argv: (0, ""))
    hal.c5_connect()
    hal.c5_connect()  # already connected — must be a no-op, not a second SNIFF 1

    assert link.commands.count("SNIFF 1") == 1


def test_c5_ready_and_connect_never_open_the_port_concurrently(monkeypatch):
    """The single serial port must not be opened by two callers at once.

    A capture tool starts its readiness probe (c5_ready) and its capture
    worker (c5_connect) in separate threads at nearly the same time
    (e.g. beacon_monitor.init()). Both open /dev/ttyACM0; on real hardware two
    concurrent opens interleave the PING/PONG handshake and one fails with
    "no C5 slave answered" (confirmed 2026-12-27). c5_ready() must hold
    _c5_lock for its whole probe (c5_connect() already does) so the two opens
    take turns.
    """
    import threading
    import time

    state = {"now": 0, "max": 0}
    counter_lock = threading.Lock()

    def fake_open(*_a, **_k):
        with counter_lock:
            state["now"] += 1
            state["max"] = max(state["max"], state["now"])
        time.sleep(0.05)  # hold the "open" open long enough to overlap if unserialized
        with counter_lock:
            state["now"] -= 1
        return _FakeLink()

    monkeypatch.setattr(wifi_module.C5Link, "open", staticmethod(fake_open))

    hal = RealWifiHAL(exec_fn=lambda _argv: (0, ""))
    threads = [
        threading.Thread(target=hal.c5_ready),
        threading.Thread(target=hal.c5_connect),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert state["max"] == 1, "c5_ready() and c5_connect() opened the port concurrently"
