import os
os.environ["FLINT_MOCK_HAL"] = "1"

import time
import unittest.mock
import pytest
from PIL import Image
from flint.display.config import ScaledDraw
from flint.core.context import FlintContext
from flint.core.registry import Registry
from flint.hal.factory import get_hal


@pytest.fixture
def ctx():
    return FlintContext(hal=get_hal())


@pytest.fixture
def tool():
    from tools.wifi.wifi_deauth import WifiDeauth
    return WifiDeauth()


class _ImmediateThread:
    """Runs the target synchronously so worker side effects are observable."""

    def __init__(self, target=None, args=(), daemon=None):
        self._target = target
        self._args = args

    def start(self) -> None:
        if self._target is not None:
            self._target(*self._args)

    def is_alive(self) -> bool:
        return False

    def join(self, timeout=None) -> None:
        pass


# ---------------------------------------------------------------------------
# Registry / contract
# ---------------------------------------------------------------------------

def test_tool_registered():
    reg = Registry()
    reg.discover("tools")
    t = reg.get("wifi_deauth")
    assert t is not None
    assert t.name
    assert t.category


def test_init_returns_under_16ms(tool, ctx):
    start = time.perf_counter()
    tool.init(ctx)
    elapsed = time.perf_counter() - start
    tool.deinit(ctx)
    assert elapsed < 0.016, f"init took {elapsed*1000:.1f}ms, must be < 16ms"


def test_deinit_idempotent(tool, ctx):
    tool.init(ctx)
    tool.deinit(ctx)
    tool.deinit(ctx)


# ---------------------------------------------------------------------------
# Initial state — legality warning screen
# ---------------------------------------------------------------------------

def test_warning_not_acknowledged_after_init(tool, ctx):
    tool.init(ctx)
    assert not tool._warning.acknowledged
    tool.deinit(ctx)


def test_ok_on_warn_acknowledges_and_enters_config(tool, ctx):
    tool.init(ctx)
    assert not tool._warning.acknowledged
    tool.on_key(ctx, "OK")
    assert tool._warning.acknowledged
    assert tool.current_view == "CONFIG"
    tool.deinit(ctx)


def test_back_on_warn_exits_tool(tool, ctx):
    """BACK on the warning screen exits the tool immediately."""
    tool.init(ctx)
    result = tool.on_key(ctx, "BACK")
    assert result == "BACK"
    tool.deinit(ctx)


# ---------------------------------------------------------------------------
# CONFIG screen — ParamScreen navigation
# ---------------------------------------------------------------------------

def test_config_screen_exists_after_warn_dismissed(tool, ctx):
    tool.init(ctx)
    tool.on_key(ctx, "OK")
    assert tool.current_view == "CONFIG"
    assert tool._param_screen is not None
    tool.deinit(ctx)


def test_config_has_bssid_field(tool, ctx):
    tool.init(ctx)
    tool.on_key(ctx, "OK")
    keys = [p.key for p in tool._param_screen._params]
    assert "bssid" in keys
    tool.deinit(ctx)


def test_config_has_client_field(tool, ctx):
    tool.init(ctx)
    tool.on_key(ctx, "OK")
    keys = [p.key for p in tool._param_screen._params]
    assert "client" in keys
    tool.deinit(ctx)


def test_config_has_count_field(tool, ctx):
    tool.init(ctx)
    tool.on_key(ctx, "OK")
    keys = [p.key for p in tool._param_screen._params]
    assert "count" in keys
    tool.deinit(ctx)


def test_config_has_iface_field(tool, ctx):
    tool.init(ctx)
    tool.on_key(ctx, "OK")
    keys = [p.key for p in tool._param_screen._params]
    assert "iface" in keys
    tool.deinit(ctx)


def test_count_default_is_zero(tool, ctx):
    tool.init(ctx)
    tool.on_key(ctx, "OK")
    assert tool._param_screen.values["count"] == 0
    tool.deinit(ctx)


def test_config_down_moves_selection(tool, ctx):
    tool.init(ctx)
    tool.on_key(ctx, "OK")
    initial = tool._param_screen.selected_index
    tool.on_key(ctx, "DOWN")
    assert tool._param_screen.selected_index == initial + 1
    tool.deinit(ctx)


def test_config_run_slot_transitions_to_status(tool, ctx):
    tool.init(ctx)
    tool.on_key(ctx, "OK")   # dismiss warn
    tool.on_key(ctx, "KEY1")  # key 4 = Run (ADR-0022)
    assert tool.current_view == "STATUS"
    tool.deinit(ctx)


# ---------------------------------------------------------------------------
# aireplay-ng argv construction
# ---------------------------------------------------------------------------

def test_attack_argv_broadcast_mode(tool, ctx):
    """count=0, bssid set, no client → broadcast deauth, no -c flag."""
    tool.init(ctx)
    tool.on_key(ctx, "OK")
    tool._param_screen.values["bssid"] = "AA:BB:CC:DD:EE:FF"
    tool._param_screen.values["client"] = ""
    tool._param_screen.values["count"] = 0
    tool._param_screen.values["iface"] = "wlan0mon"
    argv = tool._build_argv()
    assert argv[0] == "aireplay-ng"
    assert "--deauth" in argv
    assert "0" in argv
    assert "-a" in argv
    assert "AA:BB:CC:DD:EE:FF" in argv
    assert "-c" not in argv
    assert argv[-1] == "wlan0mon"


def test_attack_argv_targeted_mode(tool, ctx):
    """client MAC set → -c flag added."""
    tool.init(ctx)
    tool.on_key(ctx, "OK")
    tool._param_screen.values["bssid"] = "AA:BB:CC:DD:EE:FF"
    tool._param_screen.values["client"] = "11:22:33:44:55:66"
    tool._param_screen.values["count"] = 5
    tool._param_screen.values["iface"] = "wlan0mon"
    argv = tool._build_argv()
    assert "-c" in argv
    c_idx = argv.index("-c")
    assert argv[c_idx + 1] == "11:22:33:44:55:66"
    assert "5" in argv


def test_attack_argv_uses_iface_from_params(tool, ctx):
    """Interface from params is used, not hardcoded 'wlan0mon'."""
    tool.init(ctx)
    tool.on_key(ctx, "OK")
    tool._param_screen.values["bssid"] = "00:11:22:33:44:55"
    tool._param_screen.values["client"] = ""
    tool._param_screen.values["count"] = 0
    tool._param_screen.values["iface"] = "wlan1mon"
    argv = tool._build_argv()
    assert argv[-1] == "wlan1mon"


def test_attack_argv_bssid_defaults_to_broadcast(tool, ctx):
    """Empty BSSID → FF:FF:FF:FF:FF:FF broadcast."""
    tool.init(ctx)
    tool.on_key(ctx, "OK")
    tool._param_screen.values["bssid"] = ""
    tool._param_screen.values["client"] = ""
    tool._param_screen.values["count"] = 0
    tool._param_screen.values["iface"] = "wlan0mon"
    argv = tool._build_argv()
    a_idx = argv.index("-a")
    assert argv[a_idx + 1] == "FF:FF:FF:FF:FF:FF"


# ---------------------------------------------------------------------------
# STATUS screen
# ---------------------------------------------------------------------------

def test_ok_in_status_stops_attack(tool, ctx):
    tool.init(ctx)
    tool.on_key(ctx, "OK")   # dismiss warn
    tool.on_key(ctx, "KEY1")  # key 4 = Run → STATUS
    assert tool.current_view == "STATUS"
    tool.on_key(ctx, "OK")   # stop
    assert not tool._running
    tool.deinit(ctx)


# ---------------------------------------------------------------------------
# Render — must never raise in any state
# ---------------------------------------------------------------------------

def _render(tool, img_size=(320, 170)):
    img = Image.new("RGB", img_size)
    draw = ScaledDraw(img)
    tool.render(draw, img)


def test_render_warn_screen_does_not_raise(tool, ctx):
    tool.init(ctx)
    assert not tool._warning.acknowledged
    _render(tool)
    tool.deinit(ctx)


def test_render_config_screen_does_not_raise(tool, ctx):
    tool.init(ctx)
    tool.on_key(ctx, "OK")
    assert tool._warning.acknowledged
    assert tool.current_view == "CONFIG"
    _render(tool)
    tool.deinit(ctx)


def test_render_status_screen_does_not_raise(tool, ctx):
    tool.init(ctx)
    tool.on_key(ctx, "OK")
    tool.on_key(ctx, "KEY1")  # key 4 = Run
    assert tool.current_view == "STATUS"
    _render(tool)
    tool.deinit(ctx)


def test_render_does_not_raise_after_deinit(tool, ctx):
    tool.init(ctx)
    tool.deinit(ctx)
    _render(tool)


# ---------------------------------------------------------------------------
# CLI support (Track 2: cli_params / cli_run)
# ---------------------------------------------------------------------------

def test_cli_params_declared(tool):
    keys = {p.key for p in tool.cli_params}
    assert keys == {"bssid", "client", "count", "iface"}


def test_cli_run_rejects_when_already_running(tool, ctx):
    tool._running = True
    events = []
    with unittest.mock.patch.object(tool, "_attack_worker") as mock_worker:
        tool.cli_run(ctx, {}, events.append, lambda: False)
    mock_worker.assert_not_called()
    assert any("already running" in e["text"] for e in events if e["type"] == "line")


def test_cli_run_starts_attack_with_args(tool, ctx, monkeypatch):
    monkeypatch.setattr("tools.wifi.wifi_deauth.threading.Thread", _ImmediateThread)
    events = []
    with unittest.mock.patch.object(tool, "_attack_worker"):
        tool.cli_run(
            ctx,
            {"bssid": "AA:BB:CC:DD:EE:FF", "client": "11:22:33:44:55:66", "count": 5, "iface": "wlan1mon"},
            events.append,
            lambda: True,
        )
    assert tool._param_screen.values["bssid"] == "AA:BB:CC:DD:EE:FF"
    assert tool._param_screen.values["client"] == "11:22:33:44:55:66"
    assert tool._param_screen.values["count"] == 5
    assert tool._param_screen.values["iface"] == "wlan1mon"
    assert any(e["type"] == "result" for e in events)


def test_cli_run_reports_packet_progress(tool, ctx, monkeypatch):
    monkeypatch.setattr("tools.wifi.wifi_deauth.threading.Thread", _ImmediateThread)
    monkeypatch.setattr("tools.wifi.wifi_deauth.time.sleep", lambda s: None)

    def fake_attack() -> None:
        tool._packets = 3

    call_count = {"n": 0}

    def should_stop() -> bool:
        call_count["n"] += 1
        return call_count["n"] > 1

    events = []
    with unittest.mock.patch.object(tool, "_attack_worker", side_effect=fake_attack):
        tool.cli_run(ctx, {}, events.append, should_stop)

    lines = [e["text"] for e in events if e["type"] == "line"]
    assert any("packets: 3" in line for line in lines)
    result = next(e for e in events if e["type"] == "result")
    assert result["data"]["packets"] == 3


# ---------------------------------------------------------------------------
# Monitor source: uses MonitorSourceGate (dongle + c5), but "onboard"
# (nexmon) still can't send attack frames on this chip — see
# WifiDeauth._source_unsupported in tools/wifi/wifi_deauth.py and
# MonitorSourceGate's own docstring.
# ---------------------------------------------------------------------------

def _set_monitor_source(tmp_path, monkeypatch, source: str) -> None:
    from flint.core.prefs import Prefs, PrefsStore
    monkeypatch.setattr(PrefsStore, "_path", lambda: tmp_path / "prefs.json")
    PrefsStore.save(Prefs(monitor_source=source))


def test_uses_monitor_source_gate_not_plain_monitor_gate(tool):
    from flint.ui.monitor_source_gate import MonitorSourceGate
    assert isinstance(tool._gate, MonitorSourceGate)


def test_onboard_source_shows_unsupported_screen_before_warning(tool, ctx, tmp_path, monkeypatch):
    _set_monitor_source(tmp_path, monkeypatch, "onboard")
    tool.init(ctx)
    assert tool._source == "onboard"
    # The gate itself reports onboard/nexmon as "ready" (firmware is active
    # in the mock) — it's this tool's own extra check that blocks it, not
    # MonitorSourceGate.
    assert not tool._gate.blocked
    _render(tool)  # must not raise
    assert tool.on_key(ctx, "OK") is None  # OK does nothing on this screen
    assert not tool._warning.acknowledged  # never got a chance to advance
    assert tool.on_key(ctx, "BACK") == "BACK"
    tool.deinit(ctx)


def test_onboard_source_worker_refuses_to_run(tool, ctx, tmp_path, monkeypatch):
    """Belt-and-suspenders: even if the worker were started directly, it
    refuses rather than attempting a nexmon swap that would "succeed" and
    then silently send nothing."""
    _set_monitor_source(tmp_path, monkeypatch, "onboard")
    tool.init(ctx)
    tool._ctx = ctx
    tool._enter_config(ctx)
    tool._running = True
    tool._attack_worker()
    assert not tool._running
    assert tool._error is not None and "onboard" in tool._error.lower()
    tool.deinit(ctx)


def test_cli_run_refuses_onboard_source(tool, ctx, tmp_path, monkeypatch):
    _set_monitor_source(tmp_path, monkeypatch, "onboard")
    events = []
    tool.cli_run(ctx, {}, events.append, lambda: False)
    assert any("onboard" in e["text"].lower() for e in events if e["type"] == "line")
    assert not tool._running


def test_c5_source_start_count_stop(tool, ctx, tmp_path, monkeypatch):
    """The c5 path calls the slave's own continuous-deauth HAL methods
    instead of spawning aireplay-ng — see wifi_c5_start_deauth() /
    wifi_c5_deauth_count() / wifi_c5_stop_deauth() in flint/hal/base.py."""
    _set_monitor_source(tmp_path, monkeypatch, "c5")
    monkeypatch.setattr("tools.wifi.wifi_deauth.time.sleep", lambda s: None)

    tool.init(ctx)
    tool.on_key(ctx, "OK")  # dismiss warning -> CONFIG
    tool._param_screen.values["bssid"] = "AA:BB:CC:DD:EE:FF"
    tool._param_screen.values["client"] = ""
    tool._param_screen.values["count"] = 5
    tool._ctx = ctx
    tool._running = True

    with unittest.mock.patch.object(ctx.hal, "wifi_c5_start_deauth") as start_mock, \
         unittest.mock.patch.object(ctx.hal, "wifi_c5_deauth_count", side_effect=[None, 2, 5]), \
         unittest.mock.patch.object(ctx.hal, "wifi_c5_stop_deauth") as stop_mock:
        tool._attack_worker()

    start_mock.assert_called_once_with("AA:BB:CC:DD:EE:FF", "FF:FF:FF:FF:FF:FF")
    assert tool._packets == 5
    stop_mock.assert_called()
    assert not tool._running
    tool.deinit(ctx)


def test_c5_source_stops_on_running_false_without_reaching_count_limit(tool, ctx, tmp_path, monkeypatch):
    """count=0 (continuous) never breaks on its own — only self._running
    going False (the user pressing OK on STATUS) ends the loop."""
    _set_monitor_source(tmp_path, monkeypatch, "c5")
    monkeypatch.setattr("tools.wifi.wifi_deauth.time.sleep", lambda s: None)

    tool.init(ctx)
    tool.on_key(ctx, "OK")
    tool._param_screen.values["bssid"] = "AA:BB:CC:DD:EE:FF"
    tool._param_screen.values["client"] = ""
    tool._param_screen.values["count"] = 0
    tool._ctx = ctx
    tool._running = True

    call_count = {"n": 0}

    def fake_count():
        call_count["n"] += 1
        if call_count["n"] >= 3:
            tool._running = False
        return call_count["n"]

    with unittest.mock.patch.object(ctx.hal, "wifi_c5_start_deauth"), \
         unittest.mock.patch.object(ctx.hal, "wifi_c5_deauth_count", side_effect=fake_count), \
         unittest.mock.patch.object(ctx.hal, "wifi_c5_stop_deauth") as stop_mock:
        tool._attack_worker()

    assert call_count["n"] == 3
    stop_mock.assert_called()
    tool.deinit(ctx)


# ---------------------------------------------------------------------------
# Iface field reflects the monitor source (regression: the C5 config screen
# used to default IFACE to the first system NIC, "eth0", instead of the "c5"
# pseudo-interface — confusing, though the attack still routed to the C5
# because enter_monitor_mode() ignores this name for the c5 source).
# ---------------------------------------------------------------------------

def test_c5_source_iface_field_defaults_to_c5(tool, ctx, tmp_path, monkeypatch):
    _set_monitor_source(tmp_path, monkeypatch, "c5")
    tool.init(ctx)
    tool.on_key(ctx, "OK")  # dismiss warning -> CONFIG builds the param screen
    assert tool._param_screen is not None
    iface = next(p for p in tool._param_screen._params if p.key == "iface")
    assert iface.default == "c5"
    assert iface.choices == ["c5"]
    tool.deinit(ctx)


def test_dongle_source_iface_field_not_forced_to_c5(tool, ctx, tmp_path, monkeypatch):
    _set_monitor_source(tmp_path, monkeypatch, "dongle")
    tool.init(ctx)
    tool.on_key(ctx, "OK")  # dismiss warning -> CONFIG
    assert tool._param_screen is not None
    iface = next(p for p in tool._param_screen._params if p.key == "iface")
    # Dongle path keeps resolving a real monitor-capable interface; it must not
    # be the "c5" pseudo-interface.
    assert iface.default != "c5"
    tool.deinit(ctx)


# ---------------------------------------------------------------------------
# AP picker (SCAN view): pick the target network from a list instead of
# typing its MAC. The scan reuses the beacon-capture path (proven over the C5
# by Device Finder / Beacon Monitor); these tests cover the view wiring and
# the pick -> fills-bssid behaviour without running the capture thread.
# ---------------------------------------------------------------------------

def test_param_screen_exposes_scan_action():
    from tools.wifi.wifi_deauth import _DeauthParamScreen, ParamDef
    scr = _DeauthParamScreen(title="Deauth", params=[ParamDef(key="bssid", label="AP", type="string", default="")])
    labels = scr._action_labels()
    assert labels is not None
    assert any("can" in lbl.lower() or lbl.lower() == "scan" for lbl in labels)


def test_scan_slot_opens_scan_view(tool, ctx, monkeypatch):
    from pixie.keys import KEY2
    monkeypatch.setattr(tool, "_scan_worker", lambda _ctx: None)  # don't run the capture thread
    tool.init(ctx)
    tool.on_key(ctx, "OK")  # dismiss warning -> CONFIG
    assert tool.current_view == "CONFIG"
    tool.on_key(ctx, KEY2)  # Scan slot
    assert tool.current_view == "SCAN"
    tool.deinit(ctx)


def test_scan_pick_fills_bssid_and_returns_to_config(tool, ctx, monkeypatch):
    monkeypatch.setattr(tool, "_scan_worker", lambda _ctx: None)
    tool.init(ctx)
    tool.on_key(ctx, "OK")  # -> CONFIG
    tool.on_key(ctx, "OK")  # select bssid row? no-op; keep param screen
    # Open the scan view and simulate a completed scan.
    tool._start_ap_scan(ctx)
    assert tool.current_view == "SCAN"
    assert tool._scan_phase == "scanning"
    tool._scan_aps = [
        {"bssid": "AA:BB:CC:DD:EE:FF", "ssid": "HomeNet", "channel": 6},
        {"bssid": "11:22:33:44:55:66", "ssid": "Other", "channel": 11},
    ]
    # Finish the scan (deadline reached or Skip pressed) -> frozen results list.
    tool._finish_scan()
    assert tool._scan_phase == "results"
    tool._scan_cursor = 1
    tool.on_key(ctx, "OK")  # pick the selected AP
    assert tool.current_view == "CONFIG"
    assert tool._param_screen.values["bssid"] == "11:22:33:44:55:66"
    tool.deinit(ctx)


def test_scan_ok_while_scanning_finishes_early(tool, ctx, monkeypatch):
    """OK during the scanning animation jumps straight to the results list
    instead of picking — the user shouldn't have to wait out the full window."""
    monkeypatch.setattr(tool, "_scan_worker", lambda _ctx: None)
    tool.init(ctx)
    tool.on_key(ctx, "OK")  # -> CONFIG
    tool._start_ap_scan(ctx)
    assert tool._scan_phase == "scanning"
    tool.on_key(ctx, "OK")  # finish early
    assert tool._scan_phase == "results"
    assert tool.current_view == "SCAN"  # still on the picker, now showing the list
    tool.deinit(ctx)


def test_scan_rescan_from_results_restarts_scan(tool, ctx, monkeypatch):
    from pixie.keys import KEY2
    monkeypatch.setattr(tool, "_scan_worker", lambda _ctx: None)
    tool.init(ctx)
    tool.on_key(ctx, "OK")  # -> CONFIG
    tool._start_ap_scan(ctx)
    tool._finish_scan()
    assert tool._scan_phase == "results"
    tool.on_key(ctx, KEY2)  # Rescan
    assert tool._scan_phase == "scanning"
    tool.deinit(ctx)


def test_finish_scan_sorts_strongest_first(tool, ctx, monkeypatch):
    monkeypatch.setattr(tool, "_scan_worker", lambda _ctx: None)
    tool.init(ctx)
    tool._start_ap_scan(ctx)
    tool._scan_aps = [
        {"bssid": "AA:BB:CC:DD:EE:FF", "ssid": "Weak", "channel": 6, "rssi": -80},
        {"bssid": "11:22:33:44:55:66", "ssid": "Strong", "channel": 11, "rssi": -40},
    ]
    tool._finish_scan()
    assert tool._scan_aps[0]["ssid"] == "Strong"
    tool.deinit(ctx)


def test_scan_render_does_not_raise_in_both_phases(tool, ctx, monkeypatch):
    monkeypatch.setattr(tool, "_scan_worker", lambda _ctx: None)
    tool.init(ctx)
    tool.on_key(ctx, "OK")
    tool._start_ap_scan(ctx)
    _render(tool)  # scanning phase: radar + progress, empty count -> must not raise
    tool._scan_aps = [{"bssid": "AA:BB:CC:DD:EE:FF", "ssid": "HomeNet", "channel": 6}]
    _render(tool)  # scanning phase with a count
    tool._finish_scan()
    _render(tool)  # results phase: frozen table -> must not raise
    tool._scan_aps = []
    _render(tool)  # results phase, empty state -> must not raise
    tool.deinit(ctx)
