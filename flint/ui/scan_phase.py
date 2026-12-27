"""Shared two-phase scan UX for the Wi-Fi scan tools.

The old live-updating scan screens rebuilt a growing table every frame while
the capture worker kept mutating it — laggy, and the list reshuffled under the
cursor. ScanPhase replaces that with the pattern the Deauth AP picker proved
(ADR-0043): a timed sweep that shows only a radar animation + a live "found N"
count (nothing to churn), then a frozen results list the tool renders itself.

The tool still owns its data and its results table; ScanPhase only tracks which
phase we're in and draws the scanning screen. Typical use::

    # __init__
    self._scan = ScanPhase()
    # when the sweep starts (init / Rescan)
    self._scan.start(); <start worker>
    # render()
    if self._scan.tick():          # fires once, when the timer is up
        self._freeze_results()     # snapshot + stop the worker
    if self._scan.scanning:
        self._scan.render_scanning(c, img, tr('Found {n} networks...').format(n=len(...)))
        return
    <render the frozen table>
    # on_key(): OK/Skip -> self._scan.finish_early(); Rescan -> start() again

Animation phase comes from the clock (time.monotonic), never from sleep in
render(), so it's smooth and deterministic in tests.
"""
from __future__ import annotations

import time
from typing import Any

from flint.display.config import ScaledDraw, _default_font
from flint.ui.theme import Theme
from pixie.widgets.progress_bar import ProgressBar
from pixie.widgets.radar_pulse import RadarPulse

# Default sweep length. Long enough to catch beacons/probes across a channel
# hop or two, short enough not to feel like a hang. Tools may override.
DEFAULT_SCAN_DURATION_S = 8.0

_RADAR_H = 58


class ScanPhase:
    """Phase state machine for a scan tool: idle -> scanning -> results."""

    def __init__(self, duration_s: float = DEFAULT_SCAN_DURATION_S) -> None:
        self._duration = duration_s
        self._phase = "idle"  # "idle" | "scanning" | "results"
        self._deadline = 0.0

    # -- state ------------------------------------------------------------

    def start(self) -> None:
        """Begin (or restart) a sweep."""
        self._phase = "scanning"
        self._deadline = time.monotonic() + self._duration

    def tick(self) -> bool:
        """Advance the clock. Returns True exactly once — on the frame the
        sweep's time runs out — so the caller can freeze its data then."""
        if self._phase == "scanning" and time.monotonic() >= self._deadline:
            self._phase = "results"
            return True
        return False

    def finish_early(self) -> None:
        """End the sweep now (the user pressed OK/Skip)."""
        if self._phase == "scanning":
            self._phase = "results"

    def reset(self) -> None:
        self._phase = "idle"
        self._deadline = 0.0

    @property
    def scanning(self) -> bool:
        return self._phase == "scanning"

    @property
    def results(self) -> bool:
        return self._phase == "results"

    @property
    def idle(self) -> bool:
        return self._phase == "idle"

    def progress(self) -> float:
        """0..1 fraction of the sweep elapsed."""
        if self._duration <= 0:
            return 1.0
        remaining = max(0.0, self._deadline - time.monotonic())
        return 1.0 - remaining / self._duration

    # -- rendering --------------------------------------------------------

    def render_scanning(
        self,
        c: ScaledDraw,
        img: Any,
        label: str,
        theme: "Theme | None" = None,
        top: int = 24,
    ) -> None:
        """Draw the scanning screen below `top`: a radar pulse, a progress bar
        toward the deadline, and the caller's already-translated `label` (e.g.
        "Found 7 networks...")."""
        _t = theme or Theme()
        font = _default_font(_t.font_size_xs)
        RadarPulse(phase=(time.monotonic() * 0.6) % 1.0, outward=True).render(
            c, img, (img.width // 2 - _RADAR_H // 2, top, _RADAR_H, _RADAR_H)
        )
        bar_y = top + _RADAR_H + 4
        ProgressBar(fraction=self.progress()).render(c, img, (20, bar_y, img.width - 40, 6))
        c.text((20, bar_y + 11), label, fill=_t.muted, font=font)
