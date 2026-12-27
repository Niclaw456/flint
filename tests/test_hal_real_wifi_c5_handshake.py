"""C5Link handshake is retried, not one-shot.

On the ESP32-C5's USB-Serial/JTAG CDC, the first PING right after the port is
(re)opened can be dropped — which happened in practice during rapid tool-to-
tool handoff on the single serial link (one tool closes the port in deinit,
the next reopens it a moment later), making c5-capable Wi-Fi tools
intermittently report "no C5 slave answered" or fall back to the "needs a
dongle" screen until a manual Retry. C5Link._handshake() now re-sends PING a
few times with a short settle so the open is robust (hardware-confirmed
2026-12-27).
"""
import os
os.environ["FLINT_MOCK_HAL"] = "1"

import threading
import time

import pytest

from flint.core.errors import FlintHWUnavailableError
from flint.hal.real import _c5_link
from flint.hal.real._c5_link import C5Link


class _FakeSerial:
    """Minimal pyserial stand-in for the reader thread.

    Answers PING with PONG only once `pong_from_write` PINGs have been written,
    so a test can simulate the first N PINGs being dropped right after open.
    `pong_from_write=None` never answers (simulates no slave).
    """

    def __init__(self, pong_from_write):
        self._pong_from_write = pong_from_write
        self._ping_writes = 0
        self._pending = b""
        self._closed = False
        self._lock = threading.Lock()

    def write(self, data):
        with self._lock:
            if b"PING" in data:
                self._ping_writes += 1
                if (
                    self._pong_from_write is not None
                    and self._ping_writes >= self._pong_from_write
                ):
                    self._pending += b"PONG C5SLAVE v3\r\n"
        return len(data)

    def read(self, _n):
        # Mirror pyserial's blocking-with-timeout read: hand back any pending
        # bytes, otherwise idle briefly so the reader thread doesn't busy-spin.
        for _ in range(20):
            with self._lock:
                if self._pending:
                    out, self._pending = self._pending, b""
                    return out
                if self._closed:
                    return b""
            time.sleep(0.005)
        return b""

    def close(self):
        with self._lock:
            self._closed = True

    @property
    def ping_writes(self):
        with self._lock:
            return self._ping_writes


@pytest.fixture(autouse=True)
def _fast_handshake(monkeypatch):
    # Keep the test quick: short per-attempt timeout and settle.
    monkeypatch.setattr(_c5_link, "_HANDSHAKE_PING_TIMEOUT_S", 0.2)
    monkeypatch.setattr(_c5_link, "_HANDSHAKE_RETRY_DELAY_S", 0.01)
    monkeypatch.setattr(_c5_link, "_POST_OPEN_SETTLE_S", 0.0)


class _FakeSerialObj:
    """Records the DTR/RTS state set before open() (for the no-reset test)."""

    def __init__(self):
        self.dtr = True   # pyserial's default — the thing we must flip off
        self.rts = True
        self.opened = False
        self.port = None
        self.baudrate = None
        self.timeout = None

    def open(self):
        self.opened = True


class _FakeSerialModule:
    def __init__(self):
        self.last = None

    def Serial(self, *args, **kwargs):
        self.last = _FakeSerialObj()
        return self.last


def test_open_port_does_not_assert_dtr_rts():
    # Opening the C5's port must not reset the chip: DTR/RTS stay de-asserted,
    # and they are set before open() so no reset pulse is sent.
    mod = _FakeSerialModule()
    ser = _c5_link._open_port(mod, "/dev/ttyACM0")
    assert ser.dtr is False
    assert ser.rts is False
    assert ser.opened is True
    assert ser.port == "/dev/ttyACM0"
    assert ser.baudrate == _c5_link._BAUD


def test_handshake_succeeds_when_first_ping_is_dropped():
    fake = _FakeSerial(pong_from_write=2)  # first PING dropped, second answered
    link = C5Link(fake, "/dev/ttyACM0")
    try:
        link._handshake()  # must not raise despite the dropped first PING
        assert fake.ping_writes >= 2  # proves it actually retried
    finally:
        link.close()


def test_handshake_raises_after_exhausting_retries_when_no_slave():
    fake = _FakeSerial(pong_from_write=None)  # never answers
    link = C5Link(fake, "/dev/ttyACM0")
    try:
        with pytest.raises(FlintHWUnavailableError):
            link._handshake()
        assert fake.ping_writes == _c5_link._HANDSHAKE_ATTEMPTS  # tried every attempt
    finally:
        link.close()


def test_handshake_succeeds_on_first_try_when_slave_answers_immediately():
    fake = _FakeSerial(pong_from_write=1)
    link = C5Link(fake, "/dev/ttyACM0")
    try:
        link._handshake()
        assert fake.ping_writes == 1  # no needless retries
    finally:
        link.close()
