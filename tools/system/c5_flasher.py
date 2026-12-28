from __future__ import annotations

import importlib.util
import os
import re
import sys
import threading
from typing import Any

import flint
from flint.core.i18n import N_, tr
from flint.core.tool import flint_tool
from flint.display.config import ScaledDraw, _default_font
from flint.display.theme import ERROR, INFO, SUCCESS
from flint.ui.key_hints import render_key_hints
from flint.ui.primitives import HEADER_H, draw_tool_header
from flint.ui.theme import Theme
from pixie.widgets.progress_bar import ProgressBar

_PAD_X = 6
_PCT_RE = re.compile(r"\((\d+)\s*%\)")


def _resource_dirs() -> "list[str]":
    """Directories that may hold the bundled firmware, most reliable first.

    The .deb pip-installs flint non-editable, so flint.__file__ points at the
    venv site-packages copy (where pip does NOT place the .bin unless it's
    declared package data). But dpkg always lays the verbatim source down at
    <install_root>/flint/resources/, where <install_root> is this tool file's
    own grandparent's parent (…/tools/system/c5_flasher.py -> …/). So derive the
    path from __file__ first, then fall back to the flint package's resources."""
    dirs: "list[str]" = []
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    dirs.append(os.path.join(root, "flint", "resources"))
    try:
        dirs.append(os.path.join(os.path.dirname(flint.__file__), "resources"))
    except Exception:
        pass
    return dirs


def _firmware_candidates() -> "list[tuple[str, str]]":
    """Where to look for the C5 firmware image, in priority order. The bundled
    one ships with the app (built by CI); the fallbacks let you flash a .bin you
    dropped on the device while developing."""
    out: "list[tuple[str, str]]" = []
    for d in _resource_dirs():
        out.append((os.path.join(d, "c5-slave.bin"), tr("bundled")))
    out.append((os.path.expanduser("~/c5-slave.bin"), "~/c5-slave.bin"))
    out.append(("/boot/c5-slave.bin", "/boot"))
    return out


def _resolve_firmware() -> "tuple[str | None, str | None]":
    for path, label in _firmware_candidates():
        if path and os.path.isfile(path):
            return path, label
    return None, None


def _firmware_version() -> "str | None":
    for d in _resource_dirs():
        try:
            with open(os.path.join(d, "c5-slave.version")) as fh:
                v = fh.read().strip()
                if v:
                    return v
        except OSError:
            continue
    return None


def _esptool_available() -> bool:
    return importlib.util.find_spec("esptool") is not None


def _wrap(text: str, width: int) -> "list[str]":
    """Greedy word-wrap so a long esptool error reads across several lines."""
    out: "list[str]" = []
    line = ""
    for word in text.split():
        if line and len(line) + 1 + len(word) > width:
            out.append(line)
            line = word
        else:
            line = f"{line} {word}".strip()
    if line:
        out.append(line)
    return out or [""]


@flint_tool
class C5FlasherTool:
    id = "c5_flasher"
    name = N_("C5 Flasher")
    category = N_("System")
    icon = chr(0xF0E7)  # fa-bolt
    help_text = N_("""\
Flashes the ESP32-C5 slave firmware over USB.

Plug the C5 into the Cardputer's USB port, then press OK to flash the
firmware that ships with this app. No PC or PlatformIO needed.

During development you can also flash your own build: drop a file named
c5-slave.bin in your home folder or /boot and it will be used instead.

# Controls
OK      Detect / Flash / Done
ESC     Exit (disabled while flashing)
""")

    def __init__(self) -> None:
        self._ctx: Any = None
        self._state = "idle"           # idle | flashing | done | error
        self._ports: list[str] = []
        self._fw: "str | None" = None
        self._fw_src: "str | None" = None
        self._fw_version: "str | None" = None
        self._pct = 0
        self._last_line = ""
        self._error: "str | None" = None
        self._attempt = 0
        self._worker: "threading.Thread | None" = None

    def init(self, ctx: Any) -> None:
        self._ctx = ctx
        self._state = "idle"
        self._pct = 0
        self._last_line = ""
        self._error = None
        self._worker = None
        self._detect()

    def deinit(self, ctx: Any) -> None:
        # A flash in progress must not be interrupted (it could brick the C5),
        # so we just let the daemon worker finish; nothing to tear down here.
        pass

    def is_text_editing(self, ctx: Any) -> bool:
        return False

    # -- detection --------------------------------------------------------

    def _detect(self) -> None:
        try:
            self._ports = self._ctx.hal.wifi_c5_flash_ports()
        except Exception:
            self._ports = []
        self._fw, self._fw_src = _resolve_firmware()
        self._fw_version = _firmware_version()

    # -- flashing ---------------------------------------------------------

    def _start_flash(self) -> None:
        if not self._ports or not self._fw:
            return
        if not _esptool_available():
            self._error = tr("esptool is not installed on this device")
            self._state = "error"
            return
        # Free the serial port: if flint is currently talking to the C5 as a
        # monitor link, esptool can't open it until we disconnect.
        try:
            self._ctx.hal.wifi_c5_disconnect()
        except Exception:
            pass
        self._pct = 0
        self._last_line = ""
        self._error = None
        self._state = "flashing"
        self._worker = threading.Thread(target=self._flash_worker, args=(self._ports[0], self._fw), daemon=True)
        self._worker.start()

    # Flash attempts, tried in order until one succeeds. "Packet content
    # transfer stopped" on the C5's USB-Serial/JTAG is a transfer-stability
    # issue, so: a conservative baud (the USB link ignores it anyway, but it
    # avoids esptool's baud-change step), explicit reset, extra connect
    # attempts — and a no-stub fallback in case the flasher-stub upload is what
    # drops. The full esptool output of every attempt is written to the log
    # file so a failure can be diagnosed from the exact message.
    _FLASH_ATTEMPTS: "tuple[tuple[str, list[str]], ...]" = (
        ("default", []),
        ("no-stub", ["--no-stub"]),
    )
    _LOG_PATH = os.path.expanduser("~/c5-flash.log")

    def _flash_worker(self, port: str, fw_path: str) -> None:
        full_log: list[str] = []

        def _run(extra: "list[str]") -> int:
            self._pct = 0
            argv = [
                sys.executable, "-m", "esptool",
                "--chip", "esp32c5",
                "--port", port,
                "--baud", "115200",
                "--before", "default_reset",
                "--after", "hard_reset",
                "--connect-attempts", "5",
                *extra,
                "write_flash", "0x0", fw_path,
            ]

            def _on_line(line: str) -> None:
                stripped = line.strip()
                if not stripped:
                    return
                full_log.append(stripped)
                self._last_line = stripped[:46]
                m = _PCT_RE.search(stripped)
                if m:
                    self._pct = max(self._pct, min(100, int(m.group(1))))

            # stop_flag stays False on purpose — never interrupt a write.
            return self._ctx.hal.sys_spawn(argv, _on_line, lambda: False)

        code = -1
        err_line: "str | None" = None
        for i, (label, extra) in enumerate(self._FLASH_ATTEMPTS, start=1):
            self._attempt = i
            self._error = None
            full_log.append(f"=== attempt {i}/{len(self._FLASH_ATTEMPTS)} ({label}) ===")
            try:
                code = _run(extra)
            except Exception as exc:
                full_log.append(f"exception: {exc}")
                err_line = str(exc)
                code = -1
            if code == 0:
                break
            # Remember the first fatal line for the on-screen message.
            err_line = next((ln for ln in reversed(full_log)
                             if "error" in ln.lower() or "fatal" in ln.lower()), err_line)

        try:
            with open(self._LOG_PATH, "w") as fh:
                fh.write("\n".join(full_log) + "\n")
        except OSError:
            pass

        if code == 0:
            self._pct = 100
            self._state = "done"
        else:
            self._error = err_line or tr("esptool exit {code}").format(code=code)
            self._state = "error"

    # -- rendering --------------------------------------------------------

    def render(self, c: ScaledDraw, img, theme=None) -> None:
        _t = theme or Theme()
        c.rectangle([0, 0, img.width, img.height], fill=_t.bg)
        draw_tool_header(c, img, tr("C5 FLASHER"), title_color=_t.accent, bg_color=_t.status_bg)
        font = _default_font(_t.font_size_xs)
        y = HEADER_H + 8

        if self._state == "flashing":
            self._render_flashing(c, img, _t, font, y)
            return
        if self._state == "done":
            c.text((_PAD_X, y), tr("Firmware flashed."), fill=SUCCESS, font=font)
            c.text((_PAD_X, y + 15), tr("The C5 is ready to use."), fill=_t.fg, font=font)
            render_key_hints(c, img, [("OK", tr("Done")), ("ESC", tr("Exit"))], text_color=_t.muted)
            return
        if self._state == "error":
            c.text((_PAD_X, y), tr("Flash failed:"), fill=ERROR, font=font)
            yy = y + 15
            for line in _wrap(self._error or "", 44)[:3]:
                c.text((_PAD_X, yy), line, fill=_t.fg, font=font)
                yy += 13
            c.text((_PAD_X, yy + 2), tr("Full log: {path}").format(path=self._LOG_PATH), fill=_t.muted, font=font)
            render_key_hints(c, img, [("OK", tr("Retry")), ("ESC", tr("Exit"))], text_color=_t.muted)
            return

        # idle
        if not self._ports:
            c.text((_PAD_X, y), tr("No ESP32-C5 detected."), fill=_t.muted, font=font)
            c.text((_PAD_X, y + 15), tr("Plug it into USB, then rescan."), fill=_t.muted, font=font)
            render_key_hints(c, img, [("OK", tr("Rescan")), ("ESC", tr("Exit"))], text_color=_t.muted)
            return
        c.text((_PAD_X, y), tr("C5 found: {port}").format(port=self._ports[0]), fill=INFO, font=font)
        if not self._fw:
            c.text((_PAD_X, y + 15), tr("No firmware bundled."), fill=ERROR, font=font)
            c.text((_PAD_X, y + 30), tr("Drop c5-slave.bin in home or /boot."), fill=_t.muted, font=font)
            render_key_hints(c, img, [("OK", tr("Rescan")), ("ESC", tr("Exit"))], text_color=_t.muted)
            return
        src = self._fw_src or ""
        ver = tr(" v{v}").format(v=self._fw_version) if self._fw_version else ""
        c.text((_PAD_X, y + 15), tr("Firmware: {src}{ver}").format(src=src, ver=ver), fill=_t.fg, font=font)
        c.text((_PAD_X, y + 33), tr("Press OK to flash the C5."), fill=_t.muted, font=font)
        render_key_hints(c, img, [("OK", tr("Flash")), ("ESC", tr("Exit"))], text_color=_t.muted)

    def _render_flashing(self, c: ScaledDraw, img, _t: Theme, font, y: int) -> None:
        label = tr("Flashing... do not unplug.")
        if self._attempt > 1:
            label = tr("Retrying (no-stub)... do not unplug.")
        c.text((_PAD_X, y), label, fill=INFO, font=font)
        ProgressBar(fraction=self._pct / 100.0).render(c, img, (_PAD_X, y + 20, img.width - 2 * _PAD_X, 8))
        c.text((_PAD_X, y + 34), tr("{pct}%").format(pct=self._pct), fill=_t.fg, font=font)
        if self._last_line:
            c.text((_PAD_X, y + 50), self._last_line, fill=_t.muted, font=font)

    # -- input ------------------------------------------------------------

    def on_key(self, ctx: Any, key: str) -> str | None:
        if self._state == "flashing":
            return None  # ignore all keys mid-flash (ESC included)
        if key == "BACK":
            return "BACK"
        if key == "OK":
            if self._state in ("done", "error"):
                self._detect()
                self._state = "idle"
            elif self._ports and self._fw:
                self._start_flash()
            else:
                self._detect()
        return None
