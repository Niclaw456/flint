from __future__ import annotations

import threading
from typing import Any

from flint.core.prefs import PrefsStore
from flint.display.config import ScaledDraw
from flint.ui.monitor_unavailable import render_no_monitor
from flint.ui.nexmon_unavailable import render_no_nexmon


class MonitorSourceGate:
    """Live check gated by the user's Monitor Setup preference (dongle,
    onboard, or the ESP32-C5 slave — ADR-0043).

    For the tools that work over any of these three interfaces (see issue
    #299, extended for c5): checks USB-dongle presence when
    Prefs.monitor_source == "dongle" (the default), nexmon firmware
    readiness on the onboard chip when "onboard", or the C5 slave's live
    serial link when "c5" (ctx.hal.wifi_c5_ready() — the same check
    monitor_source_ready() in tools/wifi/_iface.py uses). Mirrors
    MonitorGate/NexmonGate's check/blocked/on_key/render shape so a tool can
    swap one for the other with no other changes.

    Tools that only ever work over a dongle (beacon_spam, eapol_inject,
    evil_twin, wps_attack — nexmon on this chip has no injection) must keep
    using MonitorGate directly, not this gate.

    wifi_deauth is a partial exception: it supports "dongle" and "c5" (the
    C5 slave's firmware can send deauth frames itself — see
    wifi_c5_start_deauth() in flint/hal/base.py) but still can't do
    "onboard", for the same nexmon-has-no-injection reason as the tools
    above. It uses this gate (so "c5" is recognized as ready) but adds its
    own extra check to refuse "onboard" specifically — see
    WifiDeauth._source_unsupported() in tools/wifi/wifi_deauth.py.

    Usage in a tool:
        __init__:  self._gate = MonitorSourceGate()
        init(ctx): self._gate.check(ctx)   # always, unconditionally
        render():  if self._gate.blocked: self._gate.render(c, img, theme); return
        on_key():  if self._gate.blocked: return self._gate.on_key(ctx, key)
    """

    def __init__(self) -> None:
        self._available: bool | None = None  # None = not checked yet / checking
        self._alternate_available = False
        self._checking = False
        self._source = "dongle"

    @property
    def blocked(self) -> bool:
        """True unless the configured monitor source has just been confirmed ready."""
        return self._available is not True

    @property
    def alternate_available(self) -> bool:
        """True when the unselected monitor source is ready to use."""
        return self._alternate_available

    def check(self, ctx: Any) -> None:
        """Kick a background probe if one isn't already in flight."""
        if self._checking:
            return
        self._checking = True
        prefs = PrefsStore.load()
        source = prefs.monitor_source
        link = prefs.c5_link
        self._source = source

        def _probe() -> None:
            try:
                if source == "onboard":
                    available = bool(ctx.hal.wifi_nexmon_fw_active())
                elif source == "c5":
                    available = bool(ctx.hal.wifi_c5_ready(link=link))
                else:
                    available = ctx.hal.wifi_monitor_iface() is not None
            except Exception:
                available = False

            try:
                if source == "onboard":
                    alternate_available = ctx.hal.wifi_monitor_iface() is not None
                else:
                    # For both "dongle" and "c5", onboard nexmon is the most
                    # useful alternate to suggest — the only other
                    # always-built-in option, same as the pre-c5 "dongle"
                    # behavior.
                    alternate_available = bool(ctx.hal.wifi_nexmon_fw_active())
            except Exception:
                alternate_available = False
            self._available = available
            self._alternate_available = alternate_available
            self._checking = False

        threading.Thread(target=_probe, daemon=True).start()

    def on_key(self, ctx: Any, key: str) -> "str | None":
        """Handle input while blocked. Returns 'BACK' to exit, None otherwise."""
        if key == "BACK":
            return "BACK"
        if key == "OK" and not self._checking:
            self._available = None
            self.check(ctx)
        return None

    def render(self, draw: ScaledDraw, img: Any, theme: Any) -> None:
        if self._source == "onboard":
            render_no_nexmon(
                draw,
                img,
                theme,
                checking=self._checking,
                dongle_available=self._alternate_available,
            )
        else:
            render_no_monitor(
                draw,
                img,
                theme,
                checking=self._checking,
                nexmon_available=self._alternate_available,
            )
