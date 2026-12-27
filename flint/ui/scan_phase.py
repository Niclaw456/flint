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

# Adaptive sweep tuning. The sweep keeps running while new results keep
# appearing and only ends once it has gone QUIET (no new result for
# `quiet_period_s`), so it collects everything reachable instead of cutting off
# after a fixed window that might end before the channel hop has visited every
# channel. `min_duration_s` keeps it scanning at least one or two full channel
# passes even if the first channel is empty; `max_duration_s` is a safety cap so
# it can never run forever. The quiet period is sized to comfortably exceed one
# full 2.4GHz channel pass, so it won't stop mid-pass just before reaching a
# channel that has a network on it.
DEFAULT_MIN_DURATION_S = 8.0
DEFAULT_QUIET_PERIOD_S = 8.0
DEFAULT_MAX_DURATION_S = 60.0

_RADAR_H = 58


class ScanPhase:
    """Phase state machine for a scan tool: idle -> scanning -> results.

    The sweep ends (tick() returns True once) when either the result count has
    stopped growing for `quiet_period_s` (and at least `min_duration_s` has
    passed), or the `max_duration_s` safety cap is hit — whichever comes first.
    The user can also end it early with finish_early() (OK/Skip)."""

    def __init__(
        self,
        min_duration_s: float = DEFAULT_MIN_DURATION_S,
        quiet_period_s: float = DEFAULT_QUIET_PERIOD_S,
        max_duration_s: float = DEFAULT_MAX_DURATION_S,
    ) -> None:
        self._min = min_duration_s
        self._quiet = quiet_period_s
        self._max = max_duration_s
        self._phase = "idle"  # "idle" | "scanning" | "results"
        self._start = 0.0
        self._last_change = 0.0
        self._last_count = 0

    # -- state ------------------------------------------------------------

    def start(self) -> None:
        """Begin (or restart) a sweep."""
        self._phase = "scanning"
        now = time.monotonic()
        self._start = now
        self._last_change = now
        self._last_count = 0

    def tick(self, found_count: int = 0) -> bool:
        """Advance the clock, told how many results have been found so far.
        Returns True exactly once — on the frame the sweep decides it's done —
        so the caller can freeze its data then. The sweep keeps going as long as
        `found_count` keeps climbing; it ends once that count has been steady for
        the quiet period (past the minimum), or at the hard cap."""
        if self._phase != "scanning":
            return False
        now = time.monotonic()
        if found_count > self._last_count:
            self._last_count = found_count
            self._last_change = now
        elapsed = now - self._start
        quiet = now - self._last_change
        if elapsed >= self._max or (elapsed >= self._min and quiet >= self._quiet):
            self._phase = "results"
            return True
        return False

    def finish_early(self) -> None:
        """End the sweep now (the user pressed OK/Skip)."""
        if self._phase == "scanning":
            self._phase = "results"

    def reset(self) -> None:
        self._phase = "idle"
        self._start = 0.0
        self._last_change = 0.0
        self._last_count = 0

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
        """0..1 indicator for the scanning bar. Fills 0->0.5 during the warm-up
        (minimum) window, then 0.5->1.0 as the sweep goes quiet — and visibly
        drops back toward 0.5 each time a new result arrives (because the quiet
        timer resets), so the bar itself shows "still finding more" vs "settling"."""
        if self._phase != "scanning":
            return 1.0
        now = time.monotonic()
        elapsed = now - self._start
        if elapsed < self._min:
            frac = (elapsed / self._min) * 0.5 if self._min else 0.5
        else:
            quiet = now - self._last_change
            frac = 0.5 + 0.5 * (quiet / self._quiet if self._quiet else 1.0)
        return max(0.0, min(1.0, frac))

    # -- rendering --------------------------------------------------------

    def render_scanning(
        self,
        c: ScaledDraw,
        img: Any,
        label: str,
        theme: "Theme | None" = None,
        top: int = 24,
    ) -> None:
        """Draw the scanning screen below `top`: a radar pulse, the settle bar
        (see progress()), and the caller's already-translated `label` (e.g.
        "Found 7 networks...")."""
        _t = theme or Theme()
        font = _default_font(_t.font_size_xs)
        RadarPulse(phase=(time.monotonic() * 0.6) % 1.0, outward=True).render(
            c, img, (img.width // 2 - _RADAR_H // 2, top, _RADAR_H, _RADAR_H)
        )
        bar_y = top + _RADAR_H + 4
        ProgressBar(fraction=self.progress()).render(c, img, (20, bar_y, img.width - 40, 6))
        c.text((20, bar_y + 11), label, fill=_t.muted, font=font)
