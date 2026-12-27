from __future__ import annotations
from flint.core.i18n import N_, tr
import threading
import time
from typing import Any, Callable


from flint.core.prefs import PrefsStore
from flint.core.tool import flint_tool
from flint.display.config import ScaledDraw, _default_font
from flint.display.theme import ERROR, INFO
from flint.ui.key_hints import render_key_hints
from flint.ui.monitor_source_gate import MonitorSourceGate
from flint.ui.primitives import draw_tool_header, HEADER_H
from flint.ui.scan_phase import ScanPhase
from flint.ui.theme import Theme
from pixie.screens.param_screen import ParamDef
from pixie.widgets import ScrollableTable, ROW_H
from tools.wifi._iface import (
    enter_monitor_mode,
    exit_monitor_mode,
    run_c5_channel_sweep,
    run_onboard_channel_sweep,
)

_HEADER_H = HEADER_H  # ADR-0020: tracks the draw_tool_header strip height
_PAD_X = 4
_PAD_Y = 2
_ROW_H = ROW_H  # tracks pixie.widgets.scrollable_table's row height

_COL_HEADERS = [N_('SSID'), N_('BSSID'), N_('CH'), N_('RSSI')]
# BSSID column width derived from the live font instead of a flat pixel
# literal tuned against the old 9px font — at 12px (ADR-0020) a fixed-format
# BSSID ("AA:BB:CC:DD:EE:FF", 17 chars) no longer fit in 110px and bled into
# the CH column.
_BSSID_W = int(_default_font(Theme().font_size_xs).getlength("AA:BB:CC:DD:EE:FF")) + 8
_COL_WIDTHS  = [110,    _BSSID_W, 24,   40]


@flint_tool
class BeaconMonitor:
    id = "beacon_monitor"
    name = N_('BEACON MONITOR')
    category = N_('WiFi')
    icon = chr(0xF1EB)  # fa-wifi
    help_text = N_('Passively monitors 802.11 beacon frames and lists nearby APs.\n\n# Controls\nOK      Start / stop\n▲▼      Scroll\nESC     Exit\n')

    cli_params: list[ParamDef] = []

    def __init__(self) -> None:
        self._gate = MonitorSourceGate()
        self._running = False
        self._error: str | None = None
        self._beacons: list[dict] = []        # live set, filled during the sweep
        self._frozen: list[dict] = []          # snapshot shown in the results list
        self._scroll_offset = 0
        self._ctx: Any = None
        self._iface: str = ""
        self._stop_event = threading.Event()
        self._worker_thread: threading.Thread | None = None
        self._table: ScrollableTable | None = None
        # Two-phase UX: sweep with a radar animation, then a frozen list. The
        # old live table rebuilt every frame while the worker mutated it, which
        # was the lag. See flint/ui/scan_phase.py / ADR-0043.
        self._scan = ScanPhase()

    def cli_run(
        self,
        ctx: Any,
        args: dict,
        emit: Callable[[dict], None],
        should_stop: Callable[[], bool],
    ) -> None:
        if self._running:
            emit({"type": "line", "text": "beacon monitor is already running"})
            return

        self._ctx = ctx
        if not self._iface:
            ifaces = ctx.hal.sys_net_interfaces() or []
            self._iface = next((i for i in ifaces if i.startswith("wlan")), ifaces[0] if ifaces else "wlan0")
        self._error = None
        self._stop_event = threading.Event()
        self._start_scan()
        emit({"type": "line", "text": f"beacon monitor started on {self._iface}"})

        reported = 0
        while self._running and not should_stop():
            beacons = self._beacons
            for ap in beacons[reported:]:
                emit({"type": "line",
                      "text": f"beacon: {ap.get('ssid') or '<hidden>'} "
                              f"{ap.get('bssid')} ch{ap.get('channel')} {ap.get('rssi')}dBm"})
            reported = len(beacons)
            time.sleep(0.5)

        self._stop_event.set()
        self._running = False
        if self._worker_thread and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=8.0)
        self._worker_thread = None
        if self._error:
            emit({"type": "line", "text": f"error: {self._error}"})
        emit({"type": "result", "data": {"beacons": list(self._beacons)}})

    def init(self, ctx: Any) -> None:
        self._gate.check(ctx)
        self._ctx = ctx
        self._running = False
        self._error = None
        self._beacons = []
        self._frozen = []
        self._scroll_offset = 0
        self._stop_event = threading.Event()
        self._table = None
        ifaces = ctx.hal.sys_net_interfaces() or []
        self._iface = next((i for i in ifaces if i.startswith("wlan")), ifaces[0] if ifaces else "wlan0")
        self._start_scan()

    def deinit(self, ctx: Any) -> None:
        self._stop_event.set()
        self._running = False
        if self._worker_thread and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=8.0)
        self._worker_thread = None
        self._ctx = None

    def on_key(self, ctx: Any, key: str) -> str | None:
        if self._gate.blocked:
            return self._gate.on_key(ctx, key)
        if key == "BACK":
            self._stop_event.set()
            self._running = False
            return "BACK"
        if self._scan.scanning:
            # OK ends the sweep early and shows whatever was found so far.
            if key == "OK":
                self._scan.finish_early()
                self._freeze_results()
            return None
        # Results phase: OK rescans, arrows scroll the frozen list.
        if key == "OK":
            if self._worker_thread and self._worker_thread.is_alive():
                return None
            self._error = None
            self._stop_event = threading.Event()
            self._start_scan()
        elif key in ("UP", "DOWN"):
            if self._table:
                self._table.on_key(key)
        return None

    def render(self, c: ScaledDraw, img, theme=None) -> None:
        if self._gate.blocked:
            self._gate.render(c, img, theme or Theme())
            return
        _t = theme or Theme()
        w, h = img.width, img.height
        font_sm = _default_font(_t.font_size_sm)
        font_xs = _default_font(_t.font_size_xs)

        c.rectangle([(0, 0), (w, h)], fill=_t.bg)

        draw_tool_header(c, img, tr('BEACON MONITOR'), title_color=_t.accent, bg_color=_t.status_bg)

        # Flip to the results list the moment the sweep's time is up.
        if self._scan.tick(len(self._beacons)):
            self._freeze_results()

        status_color = INFO if self._scan.scanning else _t.muted
        status_text = tr('SCAN') if self._scan.scanning else tr('DONE')
        c.text((w - 34, 3), status_text, font=font_sm, fill=status_color)

        if self._error:
            c.text((_PAD_X, _HEADER_H + 8), tr('ERR: {value_0}').format(value_0=self._error[:44]), font=font_xs, fill=ERROR)
            render_key_hints(c, img, [("OK", tr('Retry')), ("ESC", tr('Exit'))], text_color=_t.muted)
            return

        content_top = _HEADER_H + _PAD_Y
        content_bottom = h - 14 - _PAD_Y
        content_h = content_bottom - content_top

        if self._scan.scanning:
            self._scan.render_scanning(
                c, img,
                tr('Found {n} networks...').format(n=len(self._beacons)),
                theme=_t, top=content_top + 2,
            )
            render_key_hints(c, img, [("OK", tr('Skip')), ("ESC", tr('Exit'))], text_color=_t.muted)
            return

        if not self._frozen:
            c.text((_PAD_X, content_top + 8), tr('No beacons found.'), font=font_xs, fill=_t.muted)
        else:
            rows = [
                [
                    ap.get("ssid", "")[:14],
                    ap.get("bssid", ""),
                    str(ap.get("channel", "")),
                    str(ap.get("rssi", "")),
                ]
                for ap in self._frozen
            ]
            if self._table is None:
                self._table = ScrollableTable(
                    columns=[tr(column) for column in _COL_HEADERS],
                    col_widths=_COL_WIDTHS,
                    rows=rows,
                )
            else:
                self._table.rows = rows

            table_rect = (_PAD_X, content_top, w - _PAD_X, content_h)
            self._table.render(c, img, table_rect)

        render_key_hints(c, img, [("OK", tr('Rescan')), ("ESC", tr('Exit'))], text_color=_t.muted)

    # ------------------------------------------------------------------

    def _start_scan(self) -> None:
        self._beacons = []
        self._frozen = []
        self._table = None
        self._scan.start()
        self._running = True
        self._worker_thread = threading.Thread(target=self._worker, daemon=True)
        self._worker_thread.start()

    def _freeze_results(self) -> None:
        """End the sweep and snapshot what was heard into the results list,
        strongest signal first. Non-blocking — the worker tears its own monitor
        session down in its finally block."""
        self._stop_event.set()
        self._running = False
        self._frozen = sorted(
            self._beacons, key=lambda ap: ap.get("rssi", -999), reverse=True
        )
        self._table = None

    def _worker(self) -> None:
        ctx = self._ctx
        stop_event = self._stop_event
        mon_iface = None
        seen: dict[str, dict] = {}

        def on_beacon(ap: dict) -> None:
            key = ap.get("bssid", "")
            seen[key] = ap
            self._beacons = list(seen.values())

        try:
            if not self._iface:
                self._error = "No wlan interface"
                return
            mon_iface = enter_monitor_mode(ctx, self._iface)

            def on_hop_error(exc: Exception) -> None:
                self._error = f"Channel hop: {exc}"
                stop_event.set()
                self._running = False

            source = PrefsStore.load().monitor_source
            if source == "onboard":
                run_onboard_channel_sweep(ctx, mon_iface, on_beacon, stop_event.is_set, on_hop_error)
            elif source == "c5":
                # Like onboard, the C5 slave is a single-radio device with
                # no kernel netdev for an external hopper to drive — without
                # this it would just sit on whatever channel it last had,
                # same reasoning as device_finder.py's _worker_c5().
                run_c5_channel_sweep(ctx, mon_iface, on_beacon, stop_event.is_set, on_hop_error)
            else:
                ctx.hal.wifi_sniff_beacons(
                    mon_iface,
                    on_beacon,
                    stop_event.is_set,
                )
        except Exception as e:
            self._error = str(e)
        finally:
            self._running = False
            if mon_iface is not None and ctx is not None:
                try:
                    exit_monitor_mode(ctx, mon_iface)
                except Exception:
                    pass
