"""Tests for reaching the C5 slave over the Grove port instead of USB
(ADR-0043's Grove amendment, Prefs.c5_link == "grove").

RealWifiHAL.c5_connect(link="grove")/c5_ready(link="grove") must drive the
Grove port's two GPIO lines (mode_select_gpio LOW for UART, enable_gpio HIGH
to power the rail) before opening the configured uart_port, and must always
leave the rail powered back off on any failure path and on a transient
c5_ready() probe — these tests pin that behavior down with a fake
LinuxGpioPort double, independent of the real libgpiod-backed one.
"""
import os

os.environ["FLINT_MOCK_HAL"] = "1"

import pytest

from flint.core.errors import FlintHWUnavailableError
from flint.hal.boards.profile import GrovePins
from flint.hal.real.wifi import RealWifiHAL
import flint.hal.real.wifi as wifi_module

_GROVE_PINS = GrovePins(mode_select_gpio=4, enable_gpio=17, uart_port="/dev/ttyS0")


class _FakeGpio:
    """Records every call so tests can assert both state and ordering.

    Pass a shared `order` list to also log each call there (prefixed
    "gpio:"), so a test can interleave it with other fakes' own entries
    (e.g. C5Link.open's `port=`) to check relative ordering.
    """

    def __init__(self, order: list[str] | None = None) -> None:
        self.calls: list[tuple] = []
        self._values: dict[int, bool] = {}
        self._order = order

    def _log(self, call: tuple) -> None:
        self.calls.append(call)
        if self._order is not None:
            self._order.append(f"gpio:{call}")

    def request_output(self, offset: int, value: bool) -> None:
        self._log(("request_output", offset, value))
        self._values[offset] = value

    def set_value(self, offset: int, value: bool) -> None:
        self._log(("set_value", offset, value))
        self._values[offset] = value

    def release(self, offset: int) -> None:
        self._log(("release", offset))

    def value(self, offset: int) -> bool:
        return self._values.get(offset, False)


class _FakeLink:
    def __init__(self, sniff_reply: str = "OK SNIFF 1", fail_open: bool = False):
        self.commands: list[str] = []
        self.closed = False
        self._sniff_reply = sniff_reply
        self.fail_open = fail_open

    def command(self, line, timeout=None):
        self.commands.append(line)
        if line == "PING":
            return "PONG C5SLAVE v3"
        if line.startswith("SNIFF"):
            return self._sniff_reply
        return "OK"

    def close(self):
        self.closed = True


def _patch_open(monkeypatch, link_or_factory):
    """Patch C5Link.open to return link_or_factory (a _FakeLink) or call it
    (if callable with no args) and record the `port` kwarg it was given."""
    opened_ports: list[str | None] = []

    def _fake_open(*args, **kwargs):
        opened_ports.append(kwargs.get("port"))
        if link_or_factory.fail_open:
            raise FlintHWUnavailableError("no C5 slave answered on ['/dev/ttyS0']")
        return link_or_factory

    monkeypatch.setattr(wifi_module.C5Link, "open", staticmethod(_fake_open))
    return opened_ports


def test_grove_connect_refuses_when_no_grove_pins_configured(monkeypatch):
    link = _FakeLink()
    _patch_open(monkeypatch, link)
    gpio = _FakeGpio()

    hal = RealWifiHAL(exec_fn=lambda _argv: (0, ""), gpio=gpio, grove_pins=None)
    with pytest.raises(FlintHWUnavailableError):
        hal.c5_connect(link="grove")
    assert gpio.calls == []


def test_grove_connect_refuses_when_no_gpio_configured(monkeypatch):
    link = _FakeLink()
    _patch_open(monkeypatch, link)

    hal = RealWifiHAL(exec_fn=lambda _argv: (0, ""), gpio=None, grove_pins=_GROVE_PINS)
    with pytest.raises(FlintHWUnavailableError):
        hal.c5_connect(link="grove")


def test_grove_connect_sets_mode_select_low_and_enable_high_before_opening(monkeypatch):
    link = _FakeLink()
    order: list[str] = []
    gpio = _FakeGpio(order=order)

    def _fake_open(*args, **kwargs):
        order.append(f"open:{kwargs.get('port')}")
        return link

    monkeypatch.setattr(wifi_module.C5Link, "open", staticmethod(_fake_open))

    hal = RealWifiHAL(exec_fn=lambda _argv: (0, ""), gpio=gpio, grove_pins=_GROVE_PINS)
    hal.c5_connect(link="grove")

    assert ("request_output", 4, False) in gpio.calls   # G4 LOW = UART mode
    assert ("request_output", 17, True) in gpio.calls    # G17 HIGH = rail on
    # GPIO setup happened before the serial port was opened, not after.
    assert order == [
        "gpio:('request_output', 4, False)",
        "gpio:('request_output', 17, True)",
        "open:/dev/ttyS0",
    ]
    assert hal._c5 is link
    assert hal._c5_link_mode == "grove"


def test_grove_disconnect_powers_rail_back_off(monkeypatch):
    link = _FakeLink()
    _patch_open(monkeypatch, link)
    gpio = _FakeGpio()

    hal = RealWifiHAL(exec_fn=lambda _argv: (0, ""), gpio=gpio, grove_pins=_GROVE_PINS)
    hal.c5_connect(link="grove")
    gpio.calls.clear()
    hal.c5_disconnect()

    assert ("set_value", 17, False) in gpio.calls
    assert ("release", 17) in gpio.calls
    assert ("release", 4) in gpio.calls
    assert hal._c5 is None
    assert hal._c5_link_mode == "usb"


def test_usb_connect_never_touches_grove_gpio(monkeypatch):
    link = _FakeLink()
    _patch_open(monkeypatch, link)
    gpio = _FakeGpio()

    hal = RealWifiHAL(exec_fn=lambda _argv: (0, ""), gpio=gpio, grove_pins=_GROVE_PINS)
    hal.c5_connect()  # default link="usb"
    hal.c5_disconnect()

    assert gpio.calls == []


def test_grove_connect_disables_rail_if_sniff_rejected(monkeypatch):
    link = _FakeLink(sniff_reply="ERR unknown command")
    _patch_open(monkeypatch, link)
    gpio = _FakeGpio()

    hal = RealWifiHAL(exec_fn=lambda _argv: (0, ""), gpio=gpio, grove_pins=_GROVE_PINS)
    with pytest.raises(FlintHWUnavailableError):
        hal.c5_connect(link="grove")

    assert gpio.value(17) is False
    assert hal._c5 is None


def test_grove_connect_disables_rail_if_port_never_answers(monkeypatch):
    link = _FakeLink(fail_open=True)
    _patch_open(monkeypatch, link)
    gpio = _FakeGpio()

    hal = RealWifiHAL(exec_fn=lambda _argv: (0, ""), gpio=gpio, grove_pins=_GROVE_PINS)
    with pytest.raises(FlintHWUnavailableError):
        hal.c5_connect(link="grove")

    assert gpio.value(17) is False
    assert hal._c5 is None


def test_grove_ready_powers_rail_down_again_after_a_successful_probe(monkeypatch):
    link = _FakeLink()
    _patch_open(monkeypatch, link)
    gpio = _FakeGpio()

    hal = RealWifiHAL(exec_fn=lambda _argv: (0, ""), gpio=gpio, grove_pins=_GROVE_PINS)
    assert hal.c5_ready(link="grove") is True

    # A ready-check is transient (see wifi_c5_ready's base.py docstring) —
    # it must not leave the slave connected or the rail powered.
    assert hal._c5 is None
    assert gpio.value(17) is False
    assert link.closed is True


def test_grove_ready_powers_rail_down_again_after_a_failed_probe(monkeypatch):
    link = _FakeLink(fail_open=True)
    _patch_open(monkeypatch, link)
    gpio = _FakeGpio()

    hal = RealWifiHAL(exec_fn=lambda _argv: (0, ""), gpio=gpio, grove_pins=_GROVE_PINS)
    assert hal.c5_ready(link="grove") is False
    assert gpio.value(17) is False


def test_grove_ready_returns_false_without_gpio_configured(monkeypatch):
    link = _FakeLink()
    _patch_open(monkeypatch, link)

    hal = RealWifiHAL(exec_fn=lambda _argv: (0, ""), gpio=None, grove_pins=_GROVE_PINS)
    assert hal.c5_ready(link="grove") is False


def test_ready_does_not_reopen_an_already_connected_grove_link(monkeypatch):
    link = _FakeLink()
    opened_ports = _patch_open(monkeypatch, link)
    gpio = _FakeGpio()

    hal = RealWifiHAL(exec_fn=lambda _argv: (0, ""), gpio=gpio, grove_pins=_GROVE_PINS)
    hal.c5_connect(link="grove")
    opened_ports.clear()
    gpio.calls.clear()

    assert hal.c5_ready(link="grove") is True
    assert opened_ports == []  # didn't probe a second connection
    assert gpio.calls == []    # didn't touch the rail — still connected
