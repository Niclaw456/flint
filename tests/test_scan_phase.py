"""ScanPhase: the shared scan->animation->results state machine."""
import os
os.environ["FLINT_MOCK_HAL"] = "1"

from PIL import Image

from flint.display.config import ScaledDraw
from flint.ui.scan_phase import ScanPhase


def test_starts_idle():
    sp = ScanPhase()
    assert sp.idle and not sp.scanning and not sp.results


def test_start_enters_scanning():
    sp = ScanPhase(duration_s=10)
    sp.start()
    assert sp.scanning
    assert not sp.tick()        # deadline not reached
    assert 0.0 <= sp.progress() < 1.0


def test_tick_flips_to_results_once_at_deadline():
    sp = ScanPhase(duration_s=0.0)   # already expired
    sp.start()
    assert sp.tick() is True         # fires exactly once
    assert sp.results
    assert sp.tick() is False        # not again
    assert sp.progress() == 1.0


def test_finish_early_flips_to_results():
    sp = ScanPhase(duration_s=100)
    sp.start()
    sp.finish_early()
    assert sp.results
    # finish_early is a no-op once out of scanning
    sp.finish_early()
    assert sp.results


def test_reset_returns_to_idle():
    sp = ScanPhase(duration_s=0.0)
    sp.start()
    sp.tick()
    sp.reset()
    assert sp.idle


def test_render_scanning_does_not_raise():
    sp = ScanPhase(duration_s=5)
    sp.start()
    img = Image.new("RGB", (320, 170))
    c = ScaledDraw(img)
    sp.render_scanning(c, img, "Found 3 networks...")
