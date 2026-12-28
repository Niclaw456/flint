"""C5 Flasher tool: detect the ESP32-C5 on USB and flash the firmware."""
import os
os.environ["FLINT_MOCK_HAL"] = "1"

import unittest.mock

from PIL import Image

import pytest

from flint.core.context import FlintContext
from flint.display.config import ScaledDraw
from flint.hal.factory import get_hal
from tools.system import c5_flasher
from tools.system.c5_flasher import C5FlasherTool


@pytest.fixture
def ctx():
    return FlintContext(hal=get_hal())


@pytest.fixture
def tool():
    return C5FlasherTool()


def _render(tool):
    img = Image.new("RGB", (320, 170))
    tool.render(ScaledDraw(img), img)


def test_contract_fields(tool):
    assert tool.id == "c5_flasher"
    assert tool.category == "System"


def test_detects_c5_port(tool, ctx):
    tool.init(ctx)  # mock HAL reports /dev/ttyACM0
    assert tool._ports == ["/dev/ttyACM0"]
    assert tool._state == "idle"
    _render(tool)
    tool.deinit(ctx)


def test_no_c5_shows_rescan(tool, ctx):
    tool.init(ctx)
    with unittest.mock.patch.object(ctx.hal, "wifi_c5_flash_ports", return_value=[]):
        tool._detect()
        assert tool._ports == []
        _render(tool)  # "No ESP32-C5 detected" must not raise
        # OK rescans (still none) rather than flashing.
        tool.on_key(ctx, "OK")
        assert tool._state == "idle"
    tool.deinit(ctx)


def test_no_firmware_blocks_flash(tool, ctx, monkeypatch):
    monkeypatch.setattr(c5_flasher, "_resolve_firmware", lambda: (None, None))
    tool.init(ctx)
    assert tool._fw is None
    _render(tool)
    tool.on_key(ctx, "OK")      # can't flash without firmware -> stays idle
    assert tool._state == "idle"
    tool.deinit(ctx)


def test_flash_success_flow(tool, ctx, monkeypatch, tmp_path):
    fw = tmp_path / "c5-slave.bin"
    fw.write_bytes(b"\x00" * 16)
    monkeypatch.setattr(c5_flasher, "_resolve_firmware", lambda: (str(fw), "bundled"))
    monkeypatch.setattr(c5_flasher, "_esptool_available", lambda: True)

    captured = {}

    def fake_spawn(argv, on_line, stop_flag):
        captured["argv"] = argv
        on_line("Writing at 0x00010000... (50 %)")
        on_line("Writing at 0x00020000... (100 %)")
        on_line("Hash of data verified.")
        return 0

    monkeypatch.setattr(ctx.hal, "sys_spawn", fake_spawn)
    tool.init(ctx)
    tool.on_key(ctx, "OK")      # flash
    tool._worker.join(timeout=5)
    assert tool._state == "done"
    assert tool._pct == 100
    # Correct esptool invocation: right chip, port, offset 0x0, our firmware.
    argv = captured["argv"]
    assert "esptool" in argv
    assert "esp32c5" in argv
    assert "/dev/ttyACM0" in argv
    assert "0x0" in argv
    assert str(fw) in argv
    tool.deinit(ctx)


def test_flash_failure_sets_error(tool, ctx, monkeypatch, tmp_path):
    fw = tmp_path / "c5-slave.bin"
    fw.write_bytes(b"\x00" * 16)
    monkeypatch.setattr(c5_flasher, "_resolve_firmware", lambda: (str(fw), "bundled"))
    monkeypatch.setattr(c5_flasher, "_esptool_available", lambda: True)

    def fake_spawn(argv, on_line, stop_flag):
        on_line("A fatal error occurred: Failed to connect")
        return 2

    monkeypatch.setattr(ctx.hal, "sys_spawn", fake_spawn)
    tool.init(ctx)
    tool.on_key(ctx, "OK")
    tool._worker.join(timeout=5)
    assert tool._state == "error"
    assert tool._error
    _render(tool)
    tool.on_key(ctx, "OK")      # retry -> back to idle
    assert tool._state == "idle"
    tool.deinit(ctx)


def test_missing_esptool_reports_error(tool, ctx, monkeypatch, tmp_path):
    fw = tmp_path / "c5-slave.bin"
    fw.write_bytes(b"\x00" * 16)
    monkeypatch.setattr(c5_flasher, "_resolve_firmware", lambda: (str(fw), "bundled"))
    monkeypatch.setattr(c5_flasher, "_esptool_available", lambda: False)
    tool.init(ctx)
    tool.on_key(ctx, "OK")
    assert tool._state == "error"
    assert "esptool" in (tool._error or "")
    tool.deinit(ctx)


def test_keys_ignored_while_flashing(tool, ctx):
    tool.init(ctx)
    tool._state = "flashing"
    assert tool.on_key(ctx, "BACK") is None   # can't bail mid-flash
    assert tool.on_key(ctx, "OK") is None
    tool.deinit(ctx)


def test_disconnects_link_before_flashing(tool, ctx, monkeypatch, tmp_path):
    fw = tmp_path / "c5-slave.bin"
    fw.write_bytes(b"\x00" * 16)
    monkeypatch.setattr(c5_flasher, "_resolve_firmware", lambda: (str(fw), "bundled"))
    monkeypatch.setattr(c5_flasher, "_esptool_available", lambda: True)
    monkeypatch.setattr(ctx.hal, "sys_spawn", lambda *a, **k: 0)
    disc = unittest.mock.Mock()
    monkeypatch.setattr(ctx.hal, "wifi_c5_disconnect", disc)
    tool.init(ctx)
    tool.on_key(ctx, "OK")
    tool._worker.join(timeout=5)
    disc.assert_called_once()   # frees the serial port for esptool
    tool.deinit(ctx)


def test_falls_back_to_no_stub_on_first_failure(tool, ctx, monkeypatch, tmp_path):
    fw = tmp_path / "c5-slave.bin"
    fw.write_bytes(b"\x00" * 16)
    monkeypatch.setattr(c5_flasher, "_resolve_firmware", lambda: (str(fw), "bundled"))
    monkeypatch.setattr(c5_flasher, "_esptool_available", lambda: True)
    monkeypatch.setattr(C5FlasherTool, "_LOG_PATH", str(tmp_path / "flash.log"))

    calls = []

    def fake_spawn(argv, on_line, stop_flag):
        calls.append(argv)
        if len(calls) == 1:
            on_line("A fatal error occurred: Packet content transfer stopped")
            return 2
        on_line("Hash of data verified.")
        return 0

    monkeypatch.setattr(ctx.hal, "sys_spawn", fake_spawn)
    tool.init(ctx)
    tool.on_key(ctx, "OK")
    tool._worker.join(timeout=5)
    assert tool._state == "done"              # second attempt succeeded
    assert len(calls) == 2
    assert "--no-stub" not in calls[0]        # attempt 1: with stub
    assert "--no-stub" in calls[1]            # attempt 2: no-stub fallback
    tool.deinit(ctx)
