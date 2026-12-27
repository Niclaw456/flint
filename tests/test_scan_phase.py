"""ScanPhase: the shared adaptive scan->animation->results state machine."""
import os
os.environ["FLINT_MOCK_HAL"] = "1"

from PIL import Image

from flint.display.config import ScaledDraw
from flint.ui.scan_phase import ScanPhase


def test_starts_idle():
    sp = ScanPhase()
    assert sp.idle and not sp.scanning and not sp.results


def test_start_enters_scanning():
    sp = ScanPhase(min_duration_s=10, quiet_period_s=10, max_duration_s=30)
    sp.start()
    assert sp.scanning
    assert not sp.tick(0)        # nothing elapsed yet
    assert 0.0 <= sp.progress() <= 1.0


def test_keeps_scanning_while_results_keep_arriving():
    # min already satisfied, but a new result just arrived -> not done yet.
    sp = ScanPhase(min_duration_s=0.0, quiet_period_s=10.0, max_duration_s=100.0)
    sp.start()
    assert sp.tick(5) is False   # count climbed -> quiet timer reset
    assert sp.scanning


def test_ends_after_quiet_period_past_minimum():
    sp = ScanPhase(min_duration_s=0.0, quiet_period_s=0.0, max_duration_s=100.0)
    sp.start()
    # min=0 and quiet=0 -> the first steady tick ends it.
    assert sp.tick(0) is True
    assert sp.results
    assert sp.tick(0) is False   # only fires once


def test_max_duration_caps_even_if_results_still_arriving():
    sp = ScanPhase(min_duration_s=0.0, quiet_period_s=100.0, max_duration_s=0.0)
    sp.start()
    assert sp.tick(99) is True    # over the hard cap regardless of new finds
    assert sp.results


def test_min_duration_holds_scanning_open():
    sp = ScanPhase(min_duration_s=100.0, quiet_period_s=0.0, max_duration_s=1000.0)
    sp.start()
    assert sp.tick(0) is False    # quiet, but still under the minimum
    assert sp.scanning


def test_finish_early_flips_to_results():
    sp = ScanPhase(min_duration_s=100, quiet_period_s=100, max_duration_s=100)
    sp.start()
    sp.finish_early()
    assert sp.results
    sp.finish_early()             # no-op once out of scanning
    assert sp.results


def test_reset_returns_to_idle():
    sp = ScanPhase(min_duration_s=0.0, quiet_period_s=0.0)
    sp.start()
    sp.tick(0)
    sp.reset()
    assert sp.idle


def test_render_scanning_does_not_raise():
    sp = ScanPhase()
    sp.start()
    img = Image.new("RGB", (320, 170))
    c = ScaledDraw(img)
    sp.render_scanning(c, img, "Found 3 networks...")
