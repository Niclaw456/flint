"""ESP32-C5 slave beacon spam (BSPAM): link protocol + mock HAL.

The slave crafts and transmits the beacons in its own firmware (cmd_bspam() in
c5-slave/src/main.cpp). The host just streams the SSID list and reads the
"OK BSPAM GO <n>" confirmation, then polls the "BEACON <n>" heartbeat.
"""
import os
os.environ["FLINT_MOCK_HAL"] = "1"

import threading
import time

import pytest

from flint.core.errors import FlintHWUnavailableError
from flint.hal.real._c5_link import C5Link, _is_beacon_heartbeat, _clean_bspam_names


class _BspamFakeSerial:
    """Fake pyserial that speaks the BSPAM handshake: "OK BSPAM READY" after
    the BSPAM command, then "OK BSPAM GO <n>" once all <n> SSID lines arrive.
    inject() pushes an unsolicited line (e.g. a BEACON heartbeat)."""

    def __init__(self):
        self._pending = b""
        self._expected = None
        self._names_seen = 0
        self._closed = False
        self._lock = threading.Lock()

    def write(self, data):
        with self._lock:
            text = data.decode("ascii", errors="replace").strip()
            if text.startswith("BSPAM"):
                self._expected = int(text.split()[1])
                self._names_seen = 0
                self._pending += b"OK BSPAM READY\r\n"
            elif self._expected is not None and self._names_seen < self._expected:
                self._names_seen += 1
                if self._names_seen >= self._expected:
                    self._pending += f"OK BSPAM GO {self._expected}\r\n".encode()
        return len(data)

    def read(self, _n):
        for _ in range(40):
            with self._lock:
                if self._pending:
                    out, self._pending = self._pending, b""
                    return out
                if self._closed:
                    return b""
            time.sleep(0.005)
        return b""

    def inject(self, line):
        with self._lock:
            self._pending += (line + "\r\n").encode()

    def close(self):
        with self._lock:
            self._closed = True


def test_is_beacon_heartbeat():
    assert _is_beacon_heartbeat("BEACON 42")
    assert _is_beacon_heartbeat("BEACON 0")
    assert not _is_beacon_heartbeat("OK BSPAM GO 3")   # a reply, not a heartbeat
    assert not _is_beacon_heartbeat("BEACON xyz")
    assert not _is_beacon_heartbeat("DEAUTH 5")


def test_clean_bspam_names_strips_and_caps():
    names = _clean_bspam_names(["  Free WiFi ", "", "x" * 50, "a\nb"])
    assert "Free WiFi" in names
    assert "" not in names
    assert all(len(n) <= 32 for n in names)       # truncated to the SSID limit
    assert all("\n" not in n for n in names)        # newline stripped (line protocol)


def test_start_beacon_spam_streams_names_and_confirms():
    ser = _BspamFakeSerial()
    link = C5Link(ser, "ttyTEST")
    try:
        link.start_beacon_spam(["HomeNet", "Free WiFi", "Loading..."])
        # A BEACON heartbeat is routed to the latest-value slot, not replies.
        assert link.latest_beacon_count() is None
        ser.inject("BEACON 123")
        for _ in range(50):
            if link.latest_beacon_count() == 123:
                break
            time.sleep(0.01)
        assert link.latest_beacon_count() == 123
        link.reset_beacon_count()
        assert link.latest_beacon_count() is None
    finally:
        link.close()


def test_start_beacon_spam_empty_list_raises():
    ser = _BspamFakeSerial()
    link = C5Link(ser, "ttyTEST")
    try:
        with pytest.raises(FlintHWUnavailableError):
            link.start_beacon_spam(["", "   "])
    finally:
        link.close()


# --- mock HAL ---------------------------------------------------------------

def _mock_wifi():
    from flint.hal.mock.wifi import MockWifiHAL
    return MockWifiHAL()


def test_mock_beacon_spam_requires_connect():
    w = _mock_wifi()
    with pytest.raises(FlintHWUnavailableError):
        w.c5_start_beacon_spam(["A"])


def test_mock_beacon_spam_count_climbs_then_stops():
    w = _mock_wifi()
    w.c5_connect()
    assert w.c5_beacon_count() is None     # not started yet
    w.c5_start_beacon_spam(["A", "B"])
    w._c5_beacon_started_at -= 2.0          # pretend 2s elapsed
    assert w.c5_beacon_count() > 0
    w.c5_stop_beacon_spam()
    assert w.c5_beacon_count() is None
