"""C5 Slave tool: visibility, AP parsing, and the scan -> pick -> run flow."""
import os
os.environ["FLINT_MOCK_HAL"] = "1"

import time

import pytest

from flint.core.context import FlintContext
from flint.core.prefs import PrefsStore
from flint.core.registry import Registry
from flint.hal.factory import get_hal
import tools.wifi.c5_slave as m


@pytest.fixture
def source_c5():
    # PrefsStore is process-global; snapshot and restore so this test's source
    # switch can't leak into later Wi-Fi tests that assume the default source.
    before = PrefsStore.load()
    prev_source, prev_link = before.monitor_source, before.c5_link
    before.monitor_source = "c5"
    before.c5_link = "usb"
    PrefsStore.save(before)
    try:
        yield
    finally:
        restore = PrefsStore.load()
        restore.monitor_source = prev_source
        restore.c5_link = prev_link
        PrefsStore.save(restore)


def _tool(ctx):
    t = m.C5SlaveTool()
    t.init(ctx)
    t._warning.acknowledged = True
    return t


def test_registered_in_wifi_category():
    reg = Registry()
    reg.discover("tools")
    tool = reg.get("c5_slave")
    assert tool is not None


def test_hidden_unless_source_is_c5():
    tool = m.C5SlaveTool()
    before = PrefsStore.load()
    prev = before.monitor_source
    try:
        before.monitor_source = "dongle"
        PrefsStore.save(before)
        assert tool.hidden is True
        before.monitor_source = "c5"
        PrefsStore.save(before)
        assert tool.hidden is False
    finally:
        restore = PrefsStore.load()
        restore.monitor_source = prev
        PrefsStore.save(restore)


def test_parse_ap_handles_ssid_with_spaces():
    ap = m._parse_ap("AP AA:BB:CC:00:11:23 36 -58 My Home Net")
    assert ap is not None
    assert ap.bssid == "AA:BB:CC:00:11:23"
    assert ap.channel == "36"
    assert ap.rssi == "-58"
    assert ap.ssid == "My Home Net"


def test_parse_ap_rejects_non_ap_line():
    assert m._parse_ap("END") is None
    assert m._parse_ap("DEV 11:22:33:44:55:66 -60 x") is None


def test_recon_capability_runs_directly(source_c5):
    ctx = FlintContext(hal=get_hal())
    tool = _tool(ctx)
    try:
        scan_idx = next(i for i, c in enumerate(m._CAPS) if c.cap_id == "scan")
        tool._on_menu_select(scan_idx)
        assert tool._state == "run"
        time.sleep(0.6)
        assert tool._output is not None
        assert any(line.startswith("AP ") for line in tool._output.lines)
    finally:
        tool.deinit(ctx)


def test_target_capability_scans_then_picks_then_runs(source_c5):
    ctx = FlintContext(hal=get_hal())
    tool = _tool(ctx)
    try:
        deauth_idx = next(i for i, c in enumerate(m._CAPS) if c.cap_id == "deauth")
        tool._on_menu_select(deauth_idx)
        assert tool._state == "scanning"
        # wait for the scan worker, then drain to build the pick list
        for _ in range(20):
            tool._drain()
            if tool._state == "pick":
                break
            time.sleep(0.1)
        assert tool._state == "pick"
        assert tool._pick is not None
        # pick the first AP -> deauth runs against its BSSID/channel
        tool._on_pick_select(0)
        assert tool._state == "run"
        time.sleep(0.6)
        assert tool._output is not None
        assert any("DEAUTH" in line for line in tool._output.lines)
    finally:
        tool.deinit(ctx)


def test_beacon_spam_loads_names(source_c5):
    ctx = FlintContext(hal=get_hal())
    tool = _tool(ctx)
    try:
        bspam_idx = next(i for i, c in enumerate(m._CAPS) if c.cap_id == "bspam")
        tool._on_menu_select(bspam_idx)
        assert tool._state == "run"
        time.sleep(0.5)
        assert tool._output is not None
        # Beacon spam engaged: either the load acks or the running heartbeat.
        assert any("BSPAM" in line for line in tool._output.lines)
    finally:
        tool.deinit(ctx)


def test_back_from_menu_exits_tool(source_c5):
    ctx = FlintContext(hal=get_hal())
    tool = _tool(ctx)
    try:
        assert tool.on_key(ctx, "BACK") == "BACK"
    finally:
        tool.deinit(ctx)


def test_all_capabilities_listed(source_c5):
    ctx = FlintContext(hal=get_hal())
    tool = _tool(ctx)
    try:
        # every CardLab capability shows in the menu (plus the Exit row)
        assert tool._menu is not None
        labels = [i.label for i in tool._menu._items]
        assert len(labels) >= len(m._CAPS)
    finally:
        tool.deinit(ctx)
