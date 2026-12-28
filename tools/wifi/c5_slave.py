"""C5 Slave — drive the CardLab c5_slave firmware directly.

When the Wi-Fi monitor source is set to the ESP32-C5 slave, this tool exposes
the CardLab c5_slave firmware's own capabilities over its serial command set
(PING / SCAN5 / SNIFF5 / DEAUTH5 <bssid> <ch> / BSPAM5 <n> / ...). It is the
counterpart to flashing that firmware with the in-app C5 Flasher: the slave
runs CardLab's proven 5GHz radio code, and this menu talks to it.

Flow:
  * A scrolling menu lists every capability.
  * Recon capabilities with no target (Scan, Sniff, Karma, DHCP Starve, Web UI,
    Host Scan) run straight away and stream their output.
  * Target capabilities (Deauth, Kick, Bad Msg, RSSI, Capture, EAPOL, Evil
    Portal, Join) first run SCAN5, show the networks found, and let the user
    pick one; the command is then built from that AP's BSSID/channel/SSID.
  * Beacon Spam streams a batch of fake SSID names via the BSPAM5 protocol.
  * ESC stops the running command (STOP) and returns to the menu; ESC on the
    menu leaves the tool.

Everything goes through the HAL console port (wifi_c5_console_*), never a
serial driver directly (HAL mandate). All output lines are shown verbatim.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any

from flint.core.i18n import N_, tr
from flint.core.prefs import PrefsStore
from flint.core.tool import flint_tool
from flint.display.config import ScaledDraw
from flint.ui.theme import Theme
from pixie.screens.list_menu_screen import ListItem, ListMenuScreen
from pixie.screens.output_screen import OutputScreen
from pixie.screens.warning_screen import WarningScreen
from flint.ui.key_hints import render_key_hints

# A broadcast client address, used where a capability's command slot wants a
# specific client MAC (KICK5/BADMSG5) but the menu flow only picks an AP — this
# targets every client of that AP rather than one.
_BROADCAST = "FF:FF:FF:FF:FF:FF"

# A small built-in set of decoy SSID names for Beacon Spam. The firmware caps
# the batch itself (MAX_BSPAM5); this just needs enough to look like a crowd.
_BSPAM_NAMES = [
    "Free WiFi", "Starbucks", "xfinitywifi", "Guest", "Hotel WiFi",
    "Airport Free WiFi", "Public", "NETGEAR", "linksys", "ATT-WiFi",
    "Home", "iPhone", "Pretty Fly for a WiFi", "FBI Surveillance Van",
    "Hidden Network", "DIRECT-Printer", "eduroam", "CoffeeShop", "Lobby",
    "Conference", "VM Guest", "TP-Link", "dlink", "setup", "mobile-hotspot",
]


@dataclass
class _Cap:
    """One CardLab capability shown in the menu."""
    cap_id: str
    label: str
    # Command template; {bssid}/{ch}/{ssid}/{client} are filled from the picked
    # AP. None of them means it needs no target and runs immediately.
    template: str
    needs_target: bool = False
    continuous: bool = True  # streams until STOP (False = one-shot, ends itself)
    bspam: bool = False      # special BSPAM5 load protocol


_CAPS: list[_Cap] = [
    _Cap("scan", N_("Scan APs"), "SCAN5", continuous=False),
    _Cap("sniff", N_("Sniff Devices"), "SNIFF5"),
    _Cap("rssi", N_("RSSI Meter"), "RSSI5 {bssid} {ch}", needs_target=True),
    _Cap("deauth", N_("Deauth"), "DEAUTH5 {bssid} {ch}", needs_target=True),
    _Cap("kick", N_("Kick Clients"), "KICK5 {bssid} {client} {ch}", needs_target=True),
    _Cap("badmsg", N_("Bad Msg"), "BADMSG5 {bssid} {client} {ch}", needs_target=True),
    _Cap("karma", N_("Karma"), "KARMA5"),
    _Cap("bspam", N_("Beacon Spam"), "BSPAM5", bspam=True),
    _Cap("cap", N_("Handshake Cap"), "CAP5 {bssid} {ch}", needs_target=True),
    _Cap("eapol", N_("EAPOL Inject"), "EAPOL5 {bssid} {ch}", needs_target=True),
    _Cap("portal", N_("Evil Portal"), "PORTAL5 {ssid}", needs_target=True),
    _Cap("webui", N_("Web UI"), "WEBUI5"),
    _Cap("dhcp", N_("DHCP Starve"), "DHCPSTARVE5"),
    _Cap("join", N_("Join Network"), "JOIN5 {ssid}", needs_target=True, continuous=False),
    _Cap("hostscan", N_("Host Scan"), "HOSTSCAN5"),
]


@dataclass
class _Ap:
    bssid: str
    channel: str
    rssi: str
    ssid: str


@flint_tool
class C5SlaveTool:
    id = "c5_slave"
    name = N_("C5 SLAVE")
    category = N_("WiFi")
    icon = chr(0xF2DB)  # fa-microchip
    help_text = N_(
        "Drives the CardLab c5_slave firmware on the ESP32-C5.\n\n"
        "Pick a capability. Recon tools run right away; attack tools scan "
        "first so you can choose a target network.\n\n"
        "# Controls\nOK   Select / pick\nESC  Stop / back\nUP/DOWN  Move\n"
    )

    def __init__(self) -> None:
        self._ctx: Any = None
        self._state = "menu"  # menu | scanning | pick | run
        self._menu: ListMenuScreen | None = None
        self._pick: ListMenuScreen | None = None
        self._output: OutputScreen | None = None
        self._warning = WarningScreen()
        self._cap: _Cap | None = None
        self._link = "usb"
        # Shared with the worker thread.
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._worker: threading.Thread | None = None
        self._scan_aps: list[_Ap] = []
        self._scan_ready = False
        self._error: str | None = None

    # -- visibility --------------------------------------------------------

    @property
    def hidden(self) -> bool:
        # Only meaningful when the monitor source is the C5 slave, so stay out
        # of the Wi-Fi menu otherwise (the registry/shell re-reads this each
        # time it lists tools, so it tracks a live source change).
        try:
            return PrefsStore.load().monitor_source != "c5"
        except Exception:
            return False

    # -- lifecycle ---------------------------------------------------------

    def init(self, ctx: Any) -> None:
        self._ctx = ctx
        self._state = "menu"
        self._warning = WarningScreen()
        self._menu = ListMenuScreen(
            items=[ListItem(label=tr(c.label)) for c in _CAPS],
            on_select=self._on_menu_select,
            module_name=tr("C5 Slave"),
            show_exit=True,
        )
        self._pick = None
        self._output = None
        self._cap = None
        self._error = None
        self._scan_aps = []
        self._scan_ready = False
        try:
            self._link = PrefsStore.load().c5_link
        except Exception:
            self._link = "usb"

    def deinit(self, ctx: Any) -> None:
        self._stop.set()
        w = self._worker
        if w is not None and w.is_alive():
            w.join(timeout=2.0)
        self._worker = None
        # Close the console link (sends STOP first) so the slave stops any
        # running attack when the user leaves the tool.
        try:
            ctx.hal.wifi_c5_console_close()
        except Exception:
            pass

    # -- render ------------------------------------------------------------

    def render(self, c: ScaledDraw, img, theme=None) -> None:
        _t = theme or Theme()
        self._drain()
        c.rectangle([0, 0, img.width, img.height], fill=_t.bg)
        if not self._warning.acknowledged:
            self._warning.render(c, img, _t)
            return
        if self._state == "menu" and self._menu is not None:
            self._menu.render(c, img, _t)
        elif self._state == "scanning":
            self._render_centered(c, img, _t, tr("Scanning for networks..."))
        elif self._state == "pick" and self._pick is not None:
            self._pick.render(c, img, _t)
        elif self._state == "run" and self._output is not None:
            self._output.render(c, img, _t)
        else:
            self._render_centered(c, img, _t, tr("C5 Slave"))

    def _render_centered(self, c: ScaledDraw, img, _t: Theme, msg: str) -> None:
        from flint.display.config import _default_font
        font = _default_font(_t.font_size_xs)
        y = img.height // 2 - 4
        c.text((_t.padding_x + 2, y), msg, fill=_t.muted, font=font)
        if self._error:
            c.text((_t.padding_x + 2, y + 14), self._error[:48], fill=_t.muted, font=font)
        render_key_hints(c, img, [("ESC", tr("Back"))])

    # -- keys --------------------------------------------------------------

    def on_key(self, ctx: Any, key: str) -> str | None:
        self._drain()
        if not self._warning.acknowledged:
            result = self._warning.on_key(key)
            return "BACK" if result == "BACK" else None

        if self._state == "menu" and self._menu is not None:
            result = self._menu.on_key(key)
            if result in ("BACK", "QUIT"):
                return "BACK"
            return None

        if self._state == "scanning":
            if key == "BACK":
                self._stop_run()
                self._state = "menu"
            return None

        if self._state == "pick" and self._pick is not None:
            result = self._pick.on_key(key)
            if result in ("BACK", "QUIT"):
                self._state = "menu"
            return None

        if self._state == "run" and self._output is not None:
            if key == "BACK":
                self._stop_run()
                self._state = "menu"
                return None
            self._output.on_key(key)
            return None

        if key == "BACK":
            return "BACK"
        return None

    # -- menu selection ----------------------------------------------------

    def _on_menu_select(self, index: int) -> None:
        if index < 0 or index >= len(_CAPS):
            return
        cap = _CAPS[index]
        self._cap = cap
        self._error = None
        if cap.needs_target:
            self._start_scan()
        else:
            self._start_run(cap, cap.template)

    def _on_pick_select(self, index: int) -> None:
        with self._lock:
            aps = list(self._scan_aps)
        if index < 0 or index >= len(aps) or self._cap is None:
            return
        ap = aps[index]
        command = self._cap.template.format(
            bssid=ap.bssid, ch=ap.channel, ssid=ap.ssid or "flint", client=_BROADCAST
        )
        self._start_run(self._cap, command)

    # -- scan (for target pickers) ----------------------------------------

    def _start_scan(self) -> None:
        self._stop_run()
        self._stop = threading.Event()
        with self._lock:
            self._scan_aps = []
            self._scan_ready = False
        self._state = "scanning"
        self._worker = threading.Thread(target=self._scan_worker, daemon=True)
        self._worker.start()

    def _scan_worker(self) -> None:
        ctx = self._ctx
        aps: list[_Ap] = []
        try:
            if not ctx.hal.wifi_c5_console_open(self._link):
                self._post_error(tr("No C5 slave detected"))
                return
            ctx.hal.wifi_c5_console_send("SCAN5")
            while not self._stop.is_set():
                lines = ctx.hal.wifi_c5_console_read(0.4)
                done = False
                for line in lines:
                    if line.startswith("AP "):
                        ap = _parse_ap(line)
                        if ap is not None:
                            aps.append(ap)
                    elif line == "END" or line.startswith("ERR"):
                        done = True
                if done:
                    break
        except Exception as exc:  # pragma: no cover - defensive
            self._post_error(str(exc)[:48])
            return
        with self._lock:
            self._scan_aps = aps
            self._scan_ready = True

    # -- run a command -----------------------------------------------------

    def _start_run(self, cap: _Cap, command: str) -> None:
        self._stop_run()
        self._stop = threading.Event()
        self._output = OutputScreen(title=tr(cap.label))
        self._state = "run"
        self._worker = threading.Thread(
            target=self._run_worker, args=(cap, command), daemon=True
        )
        self._worker.start()

    def _run_worker(self, cap: _Cap, command: str) -> None:
        ctx = self._ctx
        out = self._output
        if out is None:
            return
        try:
            if not ctx.hal.wifi_c5_console_open(self._link):
                out.push_line(tr("ERR: no C5 slave detected"))
                out.finish(1)
                return
            if cap.bspam:
                self._run_bspam(ctx, out)
            else:
                ctx.hal.wifi_c5_console_send(command)
                self._pump(ctx, out, cap.continuous)
        except Exception as exc:  # pragma: no cover - defensive
            out.push_line(f"ERR: {str(exc)[:60]}")
            out.finish(1)

    def _run_bspam(self, ctx: Any, out: OutputScreen) -> None:
        # BSPAM5 <n>  ->  OK BSPAM READY  ->  stream n SSID names  ->
        # OK BSPAM GO <n>  ->  BEACON/BSPAM heartbeats until STOP.
        names = _BSPAM_NAMES
        ctx.hal.wifi_c5_console_send(f"BSPAM5 {len(names)}")
        ready = False
        for _ in range(10):
            if self._stop.is_set():
                return
            for line in ctx.hal.wifi_c5_console_read(0.4):
                out.push_line(line)
                if line.startswith("OK BSPAM READY"):
                    ready = True
            if ready:
                break
        if not ready:
            out.push_line(tr("ERR: slave did not accept beacon spam"))
            out.finish(1)
            return
        for name in names:
            if self._stop.is_set():
                return
            ctx.hal.wifi_c5_console_send(name)
        self._pump(ctx, out, True)

    def _pump(self, ctx: Any, out: OutputScreen, continuous: bool) -> None:
        """Stream reply lines into the output view until STOP (continuous) or
        a terminal line arrives (one-shot)."""
        while not self._stop.is_set():
            lines = ctx.hal.wifi_c5_console_read(0.4)
            terminal = False
            for line in lines:
                out.push_line(line)
                if not continuous and (line == "END" or line.startswith(("OK", "ERR"))):
                    terminal = True
            if terminal:
                out.finish(0)
                return

    def _stop_run(self) -> None:
        self._stop.set()
        w = self._worker
        if w is not None and w.is_alive() and w is not threading.current_thread():
            w.join(timeout=2.0)
        self._worker = None
        try:
            self._ctx.hal.wifi_c5_console_send("STOP")
        except Exception:
            pass

    # -- worker -> main handoff -------------------------------------------

    def _post_error(self, msg: str) -> None:
        with self._lock:
            self._error = msg
            self._scan_ready = True
            self._scan_aps = []

    def _drain(self) -> None:
        """Move finished-scan results into a pick screen on the main thread."""
        if self._state != "scanning":
            return
        with self._lock:
            if not self._scan_ready:
                return
            aps = list(self._scan_aps)
            err = self._error
        if err and not aps:
            self._state = "menu"
            return
        self._pick = ListMenuScreen(
            items=[
                ListItem(label=(ap.ssid or ap.bssid), sublabel=f"ch{ap.channel} {ap.rssi}dBm")
                for ap in aps
            ],
            on_select=self._on_pick_select,
            module_name=tr("Pick target"),
            show_exit=True,
        )
        self._state = "pick"


def _parse_ap(line: str) -> "_Ap | None":
    # CardLab SCAN5 line: "AP <bssid> <ch> <rssi> <ssid...>"
    parts = line.split(" ", 4)
    if len(parts) < 4 or parts[0] != "AP":
        return None
    ssid = parts[4] if len(parts) > 4 else ""
    return _Ap(bssid=parts[1], channel=parts[2], rssi=parts[3], ssid=ssid)
