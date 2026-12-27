"""BoardProfile — frozen dataclass describing a hardware target's capabilities and pinmap."""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from typing import TYPE_CHECKING

from flint.hal.cap_descriptor import CapOverlay

if TYPE_CHECKING:
    pass


def _readonly_field(default):
    """Marks a descriptor/strategy field as non-editable in the hw-settings form.

    Plain pin fields (GPIO numbers) stay user-editable under "Custom"; these
    carry cap-bus transport facts that only make sense for the "Onboard" cap.
    """
    return dataclasses.field(default=default, metadata={"editable": False})


@dataclass(frozen=True)
class IrPins:
    """GPIO pinmap for IR transmitter/receiver."""
    tx_gpio: int
    rx_gpio: int | None = None


@dataclass(frozen=True)
class GpsPins:
    """UART pinmap for GPS module."""
    uart_port: str
    uart_baud: int = 9600


@dataclass(frozen=True)
class GrovePins:
    """GPIO + UART pinmap for the Grove port — used to reach a C5 slave
    wired there instead of over USB (ADR-0043's Grove amendment).

    mode_select_gpio: the G4_I2C/UART_SW line. Per the schematic, HIGH
    selects I2C1, LOW selects UART — flint always drives it LOW, since the
    C5 slave speaks the same line-based serial protocol either way.
    enable_gpio: the G17_GROVE_EN line that switches the port's 5V rail
    (FSW7227 U22) on. Assumed active-HIGH, matching every other "_EN" line
    on this board (G5_HAT_5VOUT_EN, G16_CAM_EN, GPIO26 Cap POWER_EN) —
    not bench-confirmed for G17 specifically.
    uart_port: the Linux serial device the Grove UART lines (G14 TX / G15
    RX) show up as. Best guess, NOT bench-confirmed: GpsPins.uart_port
    above ("/dev/ttyS0") was confirmed live on 2026-12-05 for the GPS
    module, which the hardware doc's GPIO table says uses the same G15
    line — if that cross-reference holds, Grove's UART is this same
    device node. See docs/cardputer/hardware-cardputerzero.md's Grove Port
    and Cap Expansion Modules sections for the pin-sharing details this is
    based on, and ADR-0043 for why that means Grove and any Cap-Bus
    module (CC1101/NFC/LoRa/GPS) cannot safely be used at the same time.
    """
    mode_select_gpio: int
    enable_gpio: int
    uart_port: str


@dataclass(frozen=True)
class RfPins:
    """SPI pinmap for CC1101 RF module."""
    spi_bus: int
    spi_dev: int
    cs_pin:  int    # -1 = kernel-managed CS (no manual GPIO toggling)
    sw0_pin: int
    g0_pin:  int
    spi_mode:       int = _readonly_field(0)
    spi_speed_hz:   int = _readonly_field(1_000_000)
    power_strategy: str = _readonly_field("ext5v_only")
    overlay: "CapOverlay | None" = _readonly_field(None)
    ext5v:          bool = _readonly_field(True)


@dataclass(frozen=True)
class NfcPins:
    """SPI pinmap for ST25R3916 NFC module."""
    spi_bus: int
    spi_dev: int
    cs_pin:  int    # -1 = kernel-managed CS (no manual GPIO toggling)
    irq_pin: int
    spi_mode:       int = _readonly_field(0)
    spi_speed_hz:   int = _readonly_field(1_000_000)
    power_strategy: str = _readonly_field("ext5v_only")
    overlay: "CapOverlay | None" = _readonly_field(None)
    ext5v:          bool = _readonly_field(True)


@dataclass(frozen=True)
class LoraPins:
    """SPI pinmap for SX1262 LoRa module + PI4IOE antenna switch."""
    spi_bus:  int
    spi_dev:  int
    nss_pin:  int    # -1 = kernel-managed CS (RadioLib Module(cs=NC, ...))
    rst_pin:  int
    irq_pin:  int
    busy_pin: int
    i2c_bus:  int | None    # PI4IOE I/O expander controlling SX1262 antenna switch; None if not wired
    spi_mode:       int = _readonly_field(0)
    spi_speed_hz:   int = _readonly_field(1_000_000)
    power_strategy: str = _readonly_field("lora")
    ext5v:          bool = _readonly_field(True)
    i2c_addr: int | None = _readonly_field(None)


@dataclass(frozen=True)
class BoardProfile:
    """Static description of a hardware board: capabilities and pinmaps.

    *_pins fields are None for boards where the pinmap is not yet known or
    where the hardware is not present. Sub-HAL construction is handled by
    assembly.build_real_subhals(), which falls back to mock HALs with a
    warning when pinmaps are missing.
    """
    from flint.hal.capabilities import DeviceCapabilities  # local to avoid circular

    capabilities: "DeviceCapabilities"
    ir_pins:   "IrPins   | None"
    gps_pins:  "GpsPins  | None"
    rf_pins:   "RfPins   | None"
    nfc_pins:  "NfcPins  | None"
    lora_pins: "LoraPins | None"
    # Defaults to None (unlike the fields above) so boards with no Grove
    # port (rpi3b, rpi3b_eink) don't need a no-op grove_pins=None line.
    grove_pins: "GrovePins | None" = None


