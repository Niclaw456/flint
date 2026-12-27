from __future__ import annotations

from contextlib import contextmanager

import pytest

from flint.core.errors import FlintHWUnavailableError
from flint.core.prefs import Prefs, PrefsStore


class _FakeHal:
    def __init__(self, monitor_iface=None, nexmon_fw_active=False, c5_ready=True):
        self._monitor_iface = monitor_iface
        self._nexmon_fw_active = nexmon_fw_active
        self._c5_ready = c5_ready
        self.swapped_on = False
        self.disabled_iface = None
        self.monitor_mode_calls = []
        self.channel_calls = []
        self.capture_events = []
        self.c5_connected = False
        self.c5_connect_links: list[str] = []
        self.c5_ready_links: list[str] = []
        self.c5_disconnect_calls = 0

    def wifi_monitor_iface(self):
        return self._monitor_iface

    def wifi_monitor_mode(self, iface):
        self.monitor_mode_calls.append(iface)
        return f"{iface}mon"

    def wifi_disable_monitor_mode(self, iface):
        self.disabled_iface = iface

    def wifi_nexmon_fw_active(self):
        return self._nexmon_fw_active

    def wifi_nexmon_swap(self, enable):
        if enable and not self._nexmon_fw_active:
            raise FlintHWUnavailableError("nexmon firmware not active")
        self.swapped_on = enable

    def wifi_c5_connect(self, link="usb"):
        self.c5_connect_links.append(link)
        self.c5_connected = True

    def wifi_c5_ready(self, link="usb"):
        self.c5_ready_links.append(link)
        return self._c5_ready

    def wifi_c5_disconnect(self):
        self.c5_disconnect_calls += 1
        self.c5_connected = False

    def wifi_nexmon_set_channel(self, channel):
        self.channel_calls.append(channel)

    @contextmanager
    def wifi_beacon_capture_session(self, interface, on_beacon, stop_flag):
        self.capture_events.append(("open", interface))

        def capture(timeout):
            self.capture_events.append(("sniff", timeout))
            on_beacon({"ssid": "Test", "bssid": "aa:bb:cc:dd:ee:ff", "channel": 1, "rssi": -40})

        try:
            yield capture
        finally:
            self.capture_events.append(("close", interface))


class _FakeCtx:
    def __init__(self, **kw):
        self.hal = _FakeHal(**kw)
        self.ui_fps_cap = None


def test_enter_monitor_mode_dongle_path(tmp_path, monkeypatch):
    monkeypatch.setattr(PrefsStore, "_path", lambda: tmp_path / "prefs.json")
    PrefsStore.save(Prefs(monitor_source="dongle"))
    from tools.wifi._iface import enter_monitor_mode

    ctx = _FakeCtx(monitor_iface="wlan1")
    iface = enter_monitor_mode(ctx, "wlan0")
    assert iface == "wlan1mon"
    assert ctx.hal.monitor_mode_calls == ["wlan1"]


def test_enter_monitor_mode_dongle_path_falls_back_without_hal_pick(tmp_path, monkeypatch):
    monkeypatch.setattr(PrefsStore, "_path", lambda: tmp_path / "prefs.json")
    PrefsStore.save(Prefs(monitor_source="dongle"))
    from tools.wifi._iface import enter_monitor_mode

    ctx = _FakeCtx(monitor_iface=None)
    iface = enter_monitor_mode(ctx, "wlan0")
    assert iface == "wlan0mon"
    assert ctx.hal.monitor_mode_calls == ["wlan0"]


def test_enter_monitor_mode_onboard_path(tmp_path, monkeypatch):
    monkeypatch.setattr(PrefsStore, "_path", lambda: tmp_path / "prefs.json")
    PrefsStore.save(Prefs(monitor_source="onboard"))
    from tools.wifi._iface import enter_monitor_mode

    ctx = _FakeCtx(nexmon_fw_active=True)
    iface = enter_monitor_mode(ctx, "wlan0")
    assert iface == "wlan0"
    assert ctx.hal.swapped_on is True


def test_enter_monitor_mode_onboard_path_raises_when_firmware_not_active(tmp_path, monkeypatch):
    monkeypatch.setattr(PrefsStore, "_path", lambda: tmp_path / "prefs.json")
    PrefsStore.save(Prefs(monitor_source="onboard"))
    from tools.wifi._iface import enter_monitor_mode

    ctx = _FakeCtx(nexmon_fw_active=False)
    with pytest.raises(FlintHWUnavailableError):
        enter_monitor_mode(ctx, "wlan0")
    assert ctx.hal.swapped_on is False


def test_exit_monitor_mode_dongle_path(tmp_path, monkeypatch):
    monkeypatch.setattr(PrefsStore, "_path", lambda: tmp_path / "prefs.json")
    PrefsStore.save(Prefs(monitor_source="dongle"))
    from tools.wifi._iface import exit_monitor_mode

    ctx = _FakeCtx()
    exit_monitor_mode(ctx, "wlan1mon")
    assert ctx.hal.disabled_iface == "wlan1mon"


def test_monitor_source_ready_dongle_path(tmp_path, monkeypatch):
    monkeypatch.setattr(PrefsStore, "_path", lambda: tmp_path / "prefs.json")
    PrefsStore.save(Prefs(monitor_source="dongle"))
    from tools.wifi._iface import monitor_source_ready

    assert monitor_source_ready(_FakeCtx(monitor_iface="wlan1")) is True
    assert monitor_source_ready(_FakeCtx(monitor_iface=None)) is False


def test_monitor_source_ready_onboard_path(tmp_path, monkeypatch):
    monkeypatch.setattr(PrefsStore, "_path", lambda: tmp_path / "prefs.json")
    PrefsStore.save(Prefs(monitor_source="onboard"))
    from tools.wifi._iface import monitor_source_ready

    assert monitor_source_ready(_FakeCtx(nexmon_fw_active=True)) is True
    assert monitor_source_ready(_FakeCtx(nexmon_fw_active=False)) is False


def test_exit_monitor_mode_onboard_path(tmp_path, monkeypatch):
    monkeypatch.setattr(PrefsStore, "_path", lambda: tmp_path / "prefs.json")
    PrefsStore.save(Prefs(monitor_source="onboard"))
    from tools.wifi._iface import exit_monitor_mode

    ctx = _FakeCtx(nexmon_fw_active=True)
    ctx.hal.swapped_on = True
    exit_monitor_mode(ctx, "wlan0")
    assert ctx.hal.swapped_on is False
    assert ctx.hal.disabled_iface is None


def test_windowed_sweep_closes_capture_session_before_each_channel_hop(tmp_path, monkeypatch):
    monkeypatch.setattr(PrefsStore, "_path", lambda: tmp_path / "prefs.json")
    PrefsStore.save(Prefs(monitor_source="onboard"))
    import tools.wifi._iface as iface_mod

    monkeypatch.setattr(iface_mod, "_POST_CAPTURE_SETTLE_S", 0.0, raising=False)
    ctx = _FakeCtx(nexmon_fw_active=True)
    events = []
    ctx.hal.capture_events = events
    stopped = [False]
    beacons_seen = [0]

    def on_beacon(_beacon):
        beacons_seen[0] += 1
        if beacons_seen[0] >= 3:
            stopped[0] = True

    original_set_channel = ctx.hal.wifi_nexmon_set_channel

    def set_channel(channel):
        original_set_channel(channel)
        events.append(("channel", channel))

    ctx.hal.wifi_nexmon_set_channel = set_channel
    iface_mod.run_onboard_channel_sweep(
        ctx,
        "wlan0",
        on_beacon,
        lambda: stopped[0],
        lambda _exc: None,
    )

    assert events == [
        ("channel", 1), ("open", "wlan0"), ("sniff", 2.0), ("close", "wlan0"),
        ("channel", 6), ("open", "wlan0"), ("sniff", 2.0), ("close", "wlan0"),
        ("channel", 11), ("open", "wlan0"), ("sniff", 2.0), ("close", "wlan0"),
    ]


def test_windowed_sweep_reports_channel_failure_and_stops(tmp_path, monkeypatch):
    monkeypatch.setattr(PrefsStore, "_path", lambda: tmp_path / "prefs.json")
    PrefsStore.save(Prefs(monitor_source="onboard"))
    import tools.wifi._iface as iface_mod

    monkeypatch.setattr(iface_mod, "_POST_CAPTURE_SETTLE_S", 0.0, raising=False)
    ctx = _FakeCtx(nexmon_fw_active=True)
    errors = []
    events = []
    ctx.hal.capture_events = events

    def set_channel(channel):
        ctx.hal.channel_calls.append(channel)
        events.append(("channel", channel))
        if channel == 6:
            raise FlintHWUnavailableError("nexutil channel timed out")

    ctx.hal.wifi_nexmon_set_channel = set_channel
    iface_mod.run_onboard_channel_sweep(
        ctx,
        "wlan0",
        lambda _beacon: None,
        lambda: False,
        errors.append,
    )

    assert ctx.hal.channel_calls == [1, 6]
    assert events == [
        ("channel", 1),
        ("open", "wlan0"),
        ("sniff", 2.0),
        ("close", "wlan0"),
        ("channel", 6),
    ]
    assert [str(error) for error in errors] == ["nexutil channel timed out"]


def test_enter_monitor_mode_c5_path_passes_configured_link(tmp_path, monkeypatch):
    monkeypatch.setattr(PrefsStore, "_path", lambda: tmp_path / "prefs.json")
    PrefsStore.save(Prefs(monitor_source="c5", c5_link="grove"))
    from tools.wifi._iface import enter_monitor_mode

    ctx = _FakeCtx()
    iface = enter_monitor_mode(ctx, "wlan0")
    assert iface == "c5"
    assert ctx.hal.c5_connect_links == ["grove"]


def test_enter_monitor_mode_c5_path_defaults_to_usb_link(tmp_path, monkeypatch):
    monkeypatch.setattr(PrefsStore, "_path", lambda: tmp_path / "prefs.json")
    PrefsStore.save(Prefs(monitor_source="c5"))  # c5_link left at its "usb" default
    from tools.wifi._iface import enter_monitor_mode

    ctx = _FakeCtx()
    enter_monitor_mode(ctx, "wlan0")
    assert ctx.hal.c5_connect_links == ["usb"]


def test_monitor_source_ready_c5_path_passes_configured_link(tmp_path, monkeypatch):
    monkeypatch.setattr(PrefsStore, "_path", lambda: tmp_path / "prefs.json")
    PrefsStore.save(Prefs(monitor_source="c5", c5_link="grove"))
    from tools.wifi._iface import monitor_source_ready

    assert monitor_source_ready(_FakeCtx(c5_ready=True)) is True
    assert monitor_source_ready(_FakeCtx(c5_ready=False)) is False
    # Both calls above must have probed the configured link, not the default.
    PrefsStore.save(Prefs(monitor_source="c5", c5_link="grove"))
    ctx = _FakeCtx(c5_ready=True)
    monitor_source_ready(ctx)
    assert ctx.hal.c5_ready_links == ["grove"]


def test_exit_monitor_mode_c5_path(tmp_path, monkeypatch):
    monkeypatch.setattr(PrefsStore, "_path", lambda: tmp_path / "prefs.json")
    PrefsStore.save(Prefs(monitor_source="c5", c5_link="grove"))
    from tools.wifi._iface import exit_monitor_mode

    ctx = _FakeCtx()
    ctx.hal.c5_connected = True
    exit_monitor_mode(ctx, "c5")
    # exit_monitor_mode() takes no link argument — c5_disconnect() itself
    # (RealWifiHAL) is what remembers and reverses whichever link opened the
    # connection (see test_hal_real_wifi_c5_grove.py), not this caller.
    assert ctx.hal.c5_disconnect_calls == 1
    assert ctx.hal.c5_connected is False


def test_windowed_sweep_finishes_settle_then_stops_before_next_channel(tmp_path, monkeypatch):
    monkeypatch.setattr(PrefsStore, "_path", lambda: tmp_path / "prefs.json")
    PrefsStore.save(Prefs(monitor_source="onboard"))
    import tools.wifi._iface as iface_mod

    monkeypatch.setattr(iface_mod, "_POST_CAPTURE_SETTLE_S", 1.0, raising=False)
    ctx = _FakeCtx(nexmon_fw_active=True)
    events = []
    ctx.hal.capture_events = events
    stopped = [False]
    sleeps = []
    original_set_channel = ctx.hal.wifi_nexmon_set_channel

    def set_channel(channel):
        original_set_channel(channel)
        events.append(("channel", channel))

    ctx.hal.wifi_nexmon_set_channel = set_channel

    def stop_after_first_settle_sleep(seconds):
        sleeps.append(seconds)
        stopped[0] = True

    monkeypatch.setattr(iface_mod.time, "sleep", stop_after_first_settle_sleep)
    iface_mod.run_onboard_channel_sweep(
        ctx,
        "wlan0",
        lambda _beacon: None,
        lambda: stopped[0],
        lambda _exc: None,
    )

    assert ctx.hal.channel_calls == [1]
    assert sleeps == [1.0]
    assert events == [
        ("channel", 1),
        ("open", "wlan0"),
        ("sniff", 2.0),
        ("close", "wlan0"),
    ]


# ----------------------------------------------------------------------
# Prefs.c5_link cycle helpers (ADR-0043's Grove amendment) — mirrors the
# MONITOR_SOURCE_CYCLE/monitor_source_label/next_monitor_source coverage
# style above, just with no dedicated tests of its own yet for those three
# either (they're only exercised indirectly through the tool-level tests
# in test_wifi_manager_monitor_source.py); add these alongside as the
# direct unit coverage for the C5_LINK_CYCLE equivalents.
# ----------------------------------------------------------------------

def test_c5_link_cycle_is_usb_then_grove():
    from tools.wifi._iface import C5_LINK_CYCLE
    assert C5_LINK_CYCLE == ("usb", "grove")


def test_next_c5_link_cycles_usb_to_grove_and_back():
    from tools.wifi._iface import next_c5_link
    assert next_c5_link("usb") == "grove"
    assert next_c5_link("grove") == "usb"


def test_next_c5_link_falls_back_to_first_entry_for_unrecognized_value():
    from tools.wifi._iface import next_c5_link
    assert next_c5_link("bluetooth") == "usb"


def test_c5_link_label_known_values():
    from tools.wifi._iface import c5_link_label
    assert c5_link_label("usb") == "USB"
    assert c5_link_label("grove") == "Grove port"


def test_c5_link_label_falls_back_to_usb_for_unrecognized_value():
    from tools.wifi._iface import c5_link_label
    assert c5_link_label("bluetooth") == "USB"
