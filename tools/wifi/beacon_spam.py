from __future__ import annotations
from flint.core.i18n import N_, tr
import random
import string
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable


from flint.core.dependency import Dependency
from flint.core.nav_mixin import NavigationMixin
from flint.core.prefs import PrefsStore
from flint.core.tool import flint_tool
from flint.display.config import ScaledDraw, _default_font
from flint.display.theme import ERROR, SUCCESS
from flint.ui.key_hints import render_key_hints
from pixie.screens.param_screen import ParamScreen, ParamDef
from pixie.screens.warning_screen import WarningScreen
from flint.ui.theme import Theme
from pixie.layout import text_row_height
from flint.ui.monitor_source_gate import MonitorSourceGate
from tools.wifi._iface import enter_monitor_mode, exit_monitor_mode, resolve_monitor_iface

_ASSETS = Path(__file__).parent / "assets"
# Custom flat header (title text at y=3, no gradient chrome); height derived
# from font metrics instead of a hand-picked literal (ADR-0020). Theme(), not
# pixie.tokens.TEXT_SIZE, is the source here — raw_color_guard bans tools/
# from importing raw tokens directly (Theme.font_size_xs == TEXT_SIZE["xs"]).
_HEADER_H = 3 + text_row_height(Theme().font_size_xs)


@flint_tool
class BeaconSpam(NavigationMixin):
    id = "beacon_spam"
    name = N_('BEACON SPAM')
    category = N_('WiFi')
    icon = chr(0xF519)  # fa-broadcast-tower
    help_text = N_('Broadcasts hundreds of fake Wi-Fi network names.\n\n# Controls\nOK      Start / stop\nTAB     Change mode\nESC     Exit\n')
    dependencies = [Dependency(name="mdk4", required=True)]

    cli_params: list[ParamDef] = [
        ParamDef(key="mode", label=tr('Mode'), type="enum", default="funny",
                 choices=["funny", "rickroll", "random"]),
        ParamDef(key="channel", label=tr('Channel'), type="int", default=6, min=1, max=13),
        ParamDef(key="iface", label=tr('Iface'), type="string", default="wlan0mon"),
    ]

    def __init__(self) -> None:
        self._running = False
        self._beacons = 0
        self._error: str | None = None
        self._param_screen: ParamScreen | None = None
        self._ctx: Any = None
        self._worker_thread: threading.Thread | None = None
        self._tmp_ssid_file: str | None = None
        self._warning = WarningScreen()
        self._mon_iface: str | None = None
        self._gate = MonitorSourceGate()
        # Which monitor source is active. Beacon spam needs to *transmit*, so it
        # has two working paths and one dead one:
        #   • "dongle"  -> mdk4 on the USB dongle's monitor interface
        #   • "c5"      -> the ESP32-C5 slave beacons in its own firmware (BSPAM;
        #                  see cmd_bspam() in c5-slave/src/main.cpp)
        #   • "onboard" -> nexmon on this chip can't inject, so it's unsupported
        #                  (same as wifi_deauth) — the screens below refuse it.
        # Cached (not re-read every frame, since PrefsStore.load() hits disk).
        self._source: str = "dongle"

    def cli_run(
        self,
        ctx: Any,
        args: dict,
        emit: Callable[[dict], None],
        should_stop: Callable[[], bool],
    ) -> None:
        if self._running:
            emit({"type": "line", "text": "beacon spam is already running"})
            return

        self._ctx = ctx
        self._source = PrefsStore.load().monitor_source
        if self._source == "onboard":
            emit({"type": "line", "text": "onboard Wi-Fi can't send beacons — switch monitor source to USB Dongle or ESP32-C5 Slave"})
            return
        self._param_screen = ParamScreen(title=tr('Beacon Spam'), params=self.cli_params)
        for p in self.cli_params:
            self._param_screen.values[p.key] = args.get(p.key, p.default)
        v = self._param_screen.values

        self._running = True
        self._beacons = 0
        self._error = None
        self._worker_thread = threading.Thread(target=self._attack_worker, daemon=True)
        self._worker_thread.start()
        emit({"type": "line", "text": f"beacon spam starting: mode={v['mode']} "
                                       f"iface={v['iface']} channel={v['channel']}"})

        while self._running and not should_stop():
            time.sleep(0.5)

        self._running = False
        if self._worker_thread is not None and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=2.0)
        if self._error:
            emit({"type": "line", "text": f"error: {self._error}"})
        emit({"type": "result", "data": {"beacons": self._beacons}})

    def init(self, ctx: Any) -> None:
        self._ctx = ctx
        self._gate.check(ctx)
        self._source = PrefsStore.load().monitor_source
        self._warning = WarningScreen()
        self._nav_init("CONFIG")
        self._running = False
        self._beacons = 0
        self._error = None
        self._param_screen = None
        self._tmp_ssid_file = None
        self._worker_thread = None
        self._mon_iface = None

    def deinit(self, ctx: Any) -> None:
        self._running = False
        if self._worker_thread is not None and self._worker_thread.is_alive():
            # Give sys_spawn()'s own 50ms stop-flag poll + kill() a moment to land
            # before the tool is torn down, so mdk4 doesn't outlive the screen.
            self._worker_thread.join(timeout=2.0)
        self._worker_thread = None
        self._stop_monitor_mode(ctx)
        self._cleanup_tmp_file()

    def render(self, c: ScaledDraw, img, theme=None) -> None:
        _t = theme or Theme()
        if self._gate.blocked:
            self._gate.render(c, img, _t)
            return
        c.rectangle([0, 0, img.width, img.height], fill=_t.bg)
        if self._source == "onboard":
            self._render_onboard_unsupported(c, img, _t)
            return
        if not self._warning.acknowledged:
            self._warning.render(c, img, _t)
            return
        if self.current_view == "CONFIG":
            self._render_config(c, img, _t)
        else:
            self._render_status(c, img, _t)

    def on_key(self, ctx: Any, key: str) -> str | None:
        if self._gate.blocked:
            return self._gate.on_key(ctx, key)
        if self._source == "onboard":
            return "BACK" if key == "BACK" else None
        if not self._warning.acknowledged:
            result = self._warning.on_key(key)
            if result == "BACK":
                return "BACK"
            if self._warning.acknowledged:
                self._enter_config(ctx)
            return None
        if self.current_view == "CONFIG":
            return self._on_key_config(ctx, key)
        else:
            return self._on_key_status(ctx, key)
        return None

    # ------------------------------------------------------------------
    # State transitions
    # ------------------------------------------------------------------

    def _enter_config(self, ctx: Any) -> None:
        # Iface param depends on the monitor source. For the C5 the attack runs
        # in the slave's firmware (no netdev involved), so the iface is just the
        # "c5" pseudo-interface; for a dongle it's the dongle's real monitor
        # interface, not the first netdev (eth0). onboard never reaches here (it
        # is refused in render()/on_key() above). Mirrors wifi_deauth.py.
        if self._source == "c5":
            iface_default = "c5"
            iface_choices = ["c5"]
        else:
            ifaces = ctx.hal.sys_net_interfaces() or ["wlan0mon"]
            iface_default = resolve_monitor_iface(ctx, ifaces[0] if ifaces else "wlan0mon")
            iface_choices = ifaces

        self._param_screen = ParamScreen(
            title=tr('Beacon Spam'),
            params=[
                ParamDef(
                    key="mode", label=tr('Mode'), type="enum",
                    default="funny",
                    choices=["funny", "rickroll", "random"],
                    description=tr('SSID preset to broadcast'),
                ),
                ParamDef(
                    key="channel", label=tr('Channel'), type="int",
                    default=6, min=1, max=13,
                    description=tr('802.11 channel (1-13)'),
                ),
                ParamDef(
                    key="iface", label=tr('Iface'), type="iface",
                    default=iface_default, choices=iface_choices,
                    description=tr('Monitor-mode interface'),
                ),
            ],
        )

    def _on_key_config(self, ctx: Any, key: str) -> str | None:
        if self._param_screen is None:
            return None
        result = self._param_screen.on_key(key)
        if result == "RUN":
            self._nav_push("STATUS")
            self._running = True
            self._beacons = 0
            self._error = None
            self._worker_thread = threading.Thread(target=self._attack_worker, daemon=True)
            self._worker_thread.start()
        elif result == "BACK" or key == "BACK":
            return "BACK"
        return None

    def _on_key_status(self, ctx: Any, key: str) -> str | None:
        if key == "OK":
            if self._running:
                self._running = False
            else:
                return self._nav_pop()
        elif key == "BACK":
            self._running = False
            return self._nav_pop()
        return None

    # ------------------------------------------------------------------
    # argv construction (testable without running mdk4)
    # ------------------------------------------------------------------

    def _build_argv(self, iface: str, channel: int, ssid_file: str) -> list[str]:
        return ["mdk4", iface, "b", "-f", ssid_file, "-c", str(channel)]

    def _build_ssid_names(self, mode: str) -> list[str]:
        """The list of SSIDs to broadcast for a mode. Shared by both paths:
        the dongle path writes them to a file for mdk4, the C5 path streams
        them to the slave's firmware."""
        if mode == "funny":
            content = (_ASSETS / "beacon_funny.txt").read_text()
        elif mode == "rickroll":
            content = (_ASSETS / "beacon_rickroll.txt").read_text()
        else:
            return [
                "".join(random.choices(string.ascii_letters + string.digits, k=random.randint(6, 16)))
                for _ in range(30)
            ]
        return [ln.strip() for ln in content.splitlines() if ln.strip()]

    def _build_ssid_file(self, mode: str) -> str:
        content = "\n".join(self._build_ssid_names(mode))
        tmp = tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", delete=False, prefix="flint_beacon_"
        )
        tmp.write(content)
        tmp.flush()
        self._tmp_ssid_file = tmp.name
        tmp.close()
        return self._tmp_ssid_file

    # ------------------------------------------------------------------
    # Worker thread
    # ------------------------------------------------------------------

    def _stop_monitor_mode(self, ctx: Any) -> None:
        """Hand the dongle back to managed mode. mdk4 needs an interface
        already in monitor mode — handing it a managed-mode interface races
        NetworkManager for ownership (confirmed on hardware for the identical
        bug in wifi_deauth.py). Mirrors device_finder.py / station_scan.py's
        enter_monitor_mode() use."""
        if self._mon_iface is not None and ctx is not None:
            try:
                exit_monitor_mode(ctx, self._mon_iface)
            except Exception:
                pass
            self._mon_iface = None

    def _attack_worker(self) -> None:
        if self._param_screen is None:
            self._running = False
            return
        if self._source == "onboard":
            # Belt-and-suspenders: the screens already refuse onboard, so
            # reaching here means the source was switched mid-run elsewhere.
            self._error = "onboard Wi-Fi can't send beacons — switch monitor source to USB Dongle or ESP32-C5 Slave"
            self._running = False
            return
        iface = str(self._param_screen.values.get("iface", "wlan0mon"))
        try:
            self._mon_iface = enter_monitor_mode(self._ctx, iface)
        except Exception as e:
            self._error = str(e)
            self._running = False
            return

        if self._mon_iface == "c5":
            self._c5_beacon_worker()
        else:
            self._dongle_beacon_worker()

    def _dongle_beacon_worker(self) -> None:
        """Beacon spam via mdk4 on a USB dongle's monitor interface."""
        last_line = ""
        try:
            v = self._param_screen.values  # type: ignore[union-attr]
            mode = str(v.get("mode", "funny"))
            channel = int(v.get("channel", 6))
            iface = self._mon_iface or "wlan0mon"
            ssid_file = self._build_ssid_file(mode)
            argv = self._build_argv(iface=iface, channel=channel, ssid_file=ssid_file)

            def _on_line(line: str) -> None:
                nonlocal last_line
                stripped = line.strip()
                if not stripped:
                    return
                last_line = stripped
                # mdk4 prefixes fatal problems with "ERROR:" (e.g. missing root
                # privileges, bad interface) — surface that verbatim instead of
                # just the numeric exit code, and don't count it as progress.
                if stripped.upper().startswith("ERROR"):
                    self._error = stripped
                else:
                    self._beacons += 1

            code = self._ctx.hal.sys_spawn(argv, _on_line, lambda: not self._running)
            if code != 0 and not self._error:
                self._error = last_line if last_line else f"mdk4 exit {code}"
        except Exception as e:
            self._error = str(e)
        finally:
            self._running = False
            self._stop_monitor_mode(self._ctx)
            self._cleanup_tmp_file()

    def _c5_beacon_worker(self) -> None:
        """Beacon spam run by the ESP32-C5 slave's own firmware (BSPAM) rather
        than mdk4 — mirrors wifi_deauth.py's _c5_attack_worker. This thread
        hands the slave the SSID list, polls its BEACON running-total heartbeat
        into self._beacons for the STATUS screen, and stops it when the user
        does. The slave does the actual transmitting."""
        try:
            v = self._param_screen.values  # type: ignore[union-attr]
            mode = str(v.get("mode", "funny"))
            names = self._build_ssid_names(mode)
            try:
                self._ctx.hal.wifi_c5_start_beacon_spam(names)
            except Exception as e:
                self._error = str(e)
                return

            while self._running:
                count = self._ctx.hal.wifi_c5_beacon_count()
                if count is not None:
                    self._beacons = count
                time.sleep(0.3)
        except Exception as e:
            self._error = str(e)
        finally:
            try:
                self._ctx.hal.wifi_c5_stop_beacon_spam()
            except Exception:
                pass  # best-effort — _stop_monitor_mode below also sends STOP
            self._running = False
            self._stop_monitor_mode(self._ctx)

    def _cleanup_tmp_file(self) -> None:
        if self._tmp_ssid_file:
            try:
                Path(self._tmp_ssid_file).unlink(missing_ok=True)
            except OSError:
                pass
            self._tmp_ssid_file = None

    # ------------------------------------------------------------------
    # Rendering
    # ------------------------------------------------------------------

    def _render_header(self, c: ScaledDraw, img, title: str, _t: Theme) -> None:
        font = _default_font(_t.font_size_xs)
        c.rectangle([0, 0, img.width, _HEADER_H], fill=_t.status_bg)
        c.text((4, 3), title, fill=_t.accent, font=font)

    def _render_onboard_unsupported(self, c: ScaledDraw, img, _t: Theme) -> None:
        self._render_header(c, img, tr('BEACON SPAM'), _t)
        font_sm = _default_font(_t.font_size_xs)
        warning_lines = [
            tr('Onboard Wi-Fi cannot send'),
            tr('beacon frames on this chip.'),
        ]
        guidance_lines = [
            tr('Switch monitor source to'),
            tr('USB Dongle or ESP32-C5 Slave:'),
            tr('Wi-Fi > Settings > Monitor'),
        ]
        y = _HEADER_H + 10
        for line in warning_lines:
            c.text((4, y), line, fill=ERROR, font=font_sm)
            y += 13
        y += 6
        for line in guidance_lines:
            c.text((4, y), line, fill=_t.fg, font=font_sm)
            y += 13
        render_key_hints(c, img, [("ESC", tr('Back'))], text_color=_t.muted)

    def _render_config(self, c: ScaledDraw, img, _t: Theme) -> None:
        self._render_header(c, img, tr('BEACON SPAM'), _t)
        if self._param_screen is not None:
            self._param_screen.render(c, img, _t)

    def _render_status(self, c: ScaledDraw, img, _t: Theme) -> None:
        font_sm = _default_font(_t.font_size_xs)
        self._render_header(c, img, tr('BEACON SPAM'), _t)

        y = _HEADER_H + 6
        status_color = _t.accent if self._running else _t.muted
        status_text = tr('RUNNING') if self._running else tr('STOPPED')
        c.text((4, y), tr('Status:  {status_text}').format(status_text=status_text), fill=status_color, font=font_sm)
        y += 14

        if self._param_screen:
            v = self._param_screen.values
            mode = str(v.get("mode", "funny"))
            channel = str(v.get("channel", 6))
            iface = str(v.get("iface", ""))
            c.text((4, y), tr('Mode:    {mode}').format(mode=mode), fill=_t.fg, font=font_sm)
            y += 13
            c.text((4, y), tr('Channel: {channel}').format(channel=channel), fill=_t.fg, font=font_sm)
            y += 13
            c.text((4, y), tr('Iface:   {iface}').format(iface=iface), fill=_t.muted, font=font_sm)
            y += 13

        c.text((4, y), tr('Rounds:  {value_0}').format(value_0=self._beacons), fill=SUCCESS, font=font_sm)
        y += 13

        if self._error:
            c.text((4, y), tr('ERR: {value_0}').format(value_0=self._error[:44]), fill=ERROR, font=font_sm)

        hint = [("OK", tr('Stop'))] if self._running else [("OK", tr('Back'))]
        render_key_hints(c, img, hint, text_color=_t.muted)
