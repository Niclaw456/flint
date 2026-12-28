"""C5 Slave raw console: C5Link raw-mode routing + mock CardLab HAL.

The C5 Slave tool drives the CardLab c5_slave firmware with its own command
set (PING / SCAN5 / SNIFF5 / DEAUTH5 ...). In raw-console mode the link funnels
every line the slave emits into one queue the tool drains verbatim; the mock
HAL simulates the slave so the tool, emulator and tests see realistic output.
"""
import os
os.environ["FLINT_MOCK_HAL"] = "1"

import threading
import time

from flint.hal.factory import get_hal
from flint.hal.real._c5_link import C5Link


class _RawFakeSerial:
    """Minimal pyserial stand-in: write() is recorded, inject() queues bytes
    that read() hands back one chunk at a time."""

    def __init__(self):
        self._rx = b""
        self._tx = b""
        self._closed = False
        self._lock = threading.Lock()

    def inject(self, text: str) -> None:
        with self._lock:
            self._rx += text.encode()

    def read(self, n: int = 1) -> bytes:
        time.sleep(0.005)
        with self._lock:
            chunk, self._rx = self._rx[:n], self._rx[n:]
        return chunk

    def write(self, b: bytes) -> int:
        with self._lock:
            self._tx += b
        return len(b)

    @property
    def written(self) -> str:
        with self._lock:
            return self._tx.decode()

    def close(self) -> None:
        self._closed = True


def test_raw_console_routes_every_line_to_console_queue():
    fake = _RawFakeSerial()
    link = C5Link(fake, "/dev/fake")
    link._raw_console = True
    try:
        # CardLab SCAN5 output: AP lines then END — none are PKT/heartbeat, yet
        # in raw mode they all reach console_read (not the _replies queue).
        fake.inject("AP AA:BB:CC:00:11:22 36 -58 HomeNet\n")
        fake.inject("END\n")
        got = link.console_read(timeout=1.0)
        assert "AP AA:BB:CC:00:11:22 36 -58 HomeNet" in got
        assert "END" in got
    finally:
        link.close()


def test_raw_console_write_sends_command():
    fake = _RawFakeSerial()
    link = C5Link(fake, "/dev/fake")
    link._raw_console = True
    try:
        link.console_write("DEAUTH5 AA:BB:CC:00:11:22 36")
        assert "DEAUTH5 AA:BB:CC:00:11:22 36\n" == fake.written
    finally:
        link.close()


def test_raw_console_read_times_out_empty():
    fake = _RawFakeSerial()
    link = C5Link(fake, "/dev/fake")
    link._raw_console = True
    try:
        assert link.console_read(timeout=0.1) == []
    finally:
        link.close()


# -- mock HAL (simulated CardLab slave) -----------------------------------

def test_mock_console_scan_returns_ap_lines():
    hal = get_hal()
    assert hal.wifi_c5_console_open("usb") is True
    hal.wifi_c5_console_send("SCAN5")
    lines = hal.wifi_c5_console_read(0.2)
    assert any(line.startswith("AP ") for line in lines)
    assert "END" in lines
    hal.wifi_c5_console_close()


def test_mock_console_ping_pong():
    hal = get_hal()
    hal.wifi_c5_console_open("usb")
    hal.wifi_c5_console_send("PING")
    assert "PONG" in hal.wifi_c5_console_read(0.2)
    hal.wifi_c5_console_close()


def test_mock_console_sniff_streams():
    hal = get_hal()
    hal.wifi_c5_console_open("usb")
    hal.wifi_c5_console_send("SNIFF5")
    assert "OK SNIFF5" in hal.wifi_c5_console_read(0.2)
    # Continuous mode keeps emitting DEV lines on later reads.
    assert any(line.startswith("DEV ") for line in hal.wifi_c5_console_read(0.2))
    hal.wifi_c5_console_close()


def test_mock_console_bspam_load_protocol():
    hal = get_hal()
    hal.wifi_c5_console_open("usb")
    hal.wifi_c5_console_send("BSPAM5 2")
    assert any(line.startswith("OK BSPAM READY") for line in hal.wifi_c5_console_read(0.2))
    hal.wifi_c5_console_send("FreeWiFi")
    hal.wifi_c5_console_send("Guest")
    assert any(line.startswith("OK BSPAM GO") for line in hal.wifi_c5_console_read(0.2))
    hal.wifi_c5_console_close()


def test_mock_console_closed_reads_empty():
    hal = get_hal()
    hal.wifi_c5_console_open("usb")
    hal.wifi_c5_console_close()
    assert hal.wifi_c5_console_read(0.1) == []
