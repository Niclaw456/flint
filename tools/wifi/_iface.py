from __future__ import annotations

import time
from typing import Any, Callable

from flint.core.i18n import N_, tr
from flint.core.prefs import PrefsStore

# The three monitor_source values a user can cycle through in Settings →
# Monitor (KEY1 "Source"), in display/cycle order. Kept here, not in
# wifi_manager.py/_monitor_view.py, so the cycle order and the source →
# label mapping live in exactly one place for both the Settings UI and
# anything else (tools, docs) that needs to name a monitor_source value.
MONITOR_SOURCE_CYCLE: tuple[str, ...] = ("dongle", "onboard", "c5")

_MONITOR_SOURCE_LABELS = {
    "dongle": N_('USB Dongle'),
    "onboard": N_('Onboard (nexmon)'),
    "c5": N_('ESP32-C5 Slave'),
}


def monitor_source_label(source: str) -> str:
    """Human-readable label for a Prefs.monitor_source value — what the
    Settings → Monitor view (and anything else naming a source) shows the
    user. Falls back to the "dongle" label for an unrecognized value."""
    return tr(_MONITOR_SOURCE_LABELS.get(source, _MONITOR_SOURCE_LABELS["dongle"]))


def next_monitor_source(current: str) -> str:
    """What the Settings → Monitor "Source" slot cycles `current` to: the
    next entry in MONITOR_SOURCE_CYCLE, wrapping around. Falls back to the
    cycle's first entry for an unrecognized value, so cycling is always
    well-defined."""
    try:
        idx = MONITOR_SOURCE_CYCLE.index(current)
    except ValueError:
        return MONITOR_SOURCE_CYCLE[0]
    return MONITOR_SOURCE_CYCLE[(idx + 1) % len(MONITOR_SOURCE_CYCLE)]


# Prefs.c5_link: which physical path wifi_c5_connect()/wifi_c5_ready() use to
# reach the C5 slave. Only shown/meaningful in Settings → Monitor when
# source == "c5" (the Settings → Monitor "Link" slot, KEY4). See ADR-0043's
# Grove amendment for the hardware story: the Grove port's data lines share
# physical CM0 pins with the Cap-CC1101/NFC module's control lines (bench-
# confirmed) and very likely with the GPS module on the Cap-LoRa cap too
# (not bench-confirmed for this board) — "grove" must never be assumed safe
# to combine with a Cap-Bus module plugged in at the same time.
C5_LINK_CYCLE: tuple[str, ...] = ("usb", "grove")

_C5_LINK_LABELS = {
    "usb": N_('USB'),
    "grove": N_('Grove port'),
}


def c5_link_label(link: str) -> str:
    """Human-readable label for a Prefs.c5_link value. Falls back to the
    "usb" label for an unrecognized value."""
    return tr(_C5_LINK_LABELS.get(link, _C5_LINK_LABELS["usb"]))


def next_c5_link(current: str) -> str:
    """What the Settings → Monitor "Link" slot cycles `current` to: the next
    entry in C5_LINK_CYCLE, wrapping around. Falls back to the cycle's first
    entry for an unrecognized value, so cycling is always well-defined."""
    try:
        idx = C5_LINK_CYCLE.index(current)
    except ValueError:
        return C5_LINK_CYCLE[0]
    return C5_LINK_CYCLE[(idx + 1) % len(C5_LINK_CYCLE)]

# Non-overlapping 2.4GHz channels — this chip has no 5GHz radio. Dongle
# sources already see every channel via airodump-ng's own hopping; onboard
# nexmon has none of its own and otherwise sits on whatever channel wlan0
# last happened to be tuned to (issue #176/#182).
_ONBOARD_CHANNELS = (1, 6, 11)
# The CYW43439 can wedge SDIO if nexutil changes chanspec during a capture.
# Bound each capture, then keep the documented issue #176 margin before the
# next channel change (and before the final monitor-mode toggle).
_ONBOARD_SNIFF_WINDOW_S = 2.0
# Issue #176 confirmed setting chanspec right after a capture session ends
# on this interface reproducibly hangs the SDIO bus; this is also the margin
# applied before the final nexutil -m0.
# A 2026-12-13 hardware reproduction also wedged during continuous hopping
# while a beacon capture was open, so every channel change now happens between
# bounded capture windows and after this full settle interval (ADR-0040).
#
# Between 2026-12-14 and 2026-12-15, repeated hardware wedges on this exact
# per-window design were blamed on timing (a longer settle, a hard cap on
# chanspec changes per sweep, throttling the UI's own render loop) and none
# of those mitigations reliably prevented the wedge. The actual root cause
# was a nexmon firmware bug: wl_monitor_hook() ran the #180/#181 diagnostic
# chain-walk unconditionally on every received frame, in every monitor
# submode, including the -m1 passive mode flint always uses — a ROM-adjacent
# pointer walk the firmware's own #180 comment already documented as capable
# of hanging the chip on a bad read. Fixed upstream in
# flintdevices/nexmon@0cc66be0 (gated to MONITOR_RADIOTAP, which flint never
# uses) and validated on real hardware: a 7.5-minute headless CLI soak and an
# ~8-minute real on-device-UI run, both clean. See
# flintdevices/issues-internal#184.
#
# With the real cause fixed, the settle reverts to ADR-0040's original
# validated value and the hop-cap/UI-FPS-throttle mitigations are removed —
# they existed only to reduce exposure to a bug that no longer exists.
_POST_CAPTURE_SETTLE_S = 3.0

# ESP32-C5 slave: every 2.4GHz channel, the slave itself has no wedge risk
# (it's a plain serial link, not the onboard SDIO chip — see ADR-0040 above),
# so there's no need to limit this to 3 fixed channels like onboard does.
#
# The C5 is a dual-band (2.4GHz + 5GHz) radio (ADR-0043's 5GHz amendment), so
# the sweep also visits the real 5GHz channel numbers — not every integer up
# to 165, just the ones Wi-Fi actually uses. This includes the 5GHz "DFS"
# channels (52-144): the firmware will happily let this HAL *listen* there
# (which is all a beacon/probe/eapol sweep ever does — passive listening
# isn't what DFS rules restrict), it only refuses to *transmit* on one — see
# the C5 slave's own docs/c5-slave-protocol.md for why.
_C5_2G_CHANNELS = tuple(range(1, 14))
_C5_5G_NON_DFS_CHANNELS = (36, 40, 44, 48, 149, 153, 157, 161, 165)
_C5_5G_DFS_CHANNELS = (52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144)
_C5_CHANNELS = _C5_2G_CHANNELS + _C5_5G_NON_DFS_CHANNELS + _C5_5G_DFS_CHANNELS
_C5_SNIFF_WINDOW_S = 1.0


def enter_monitor_mode(ctx: Any, fallback: str) -> str:
    """Turn monitor mode on for the user's configured source and return the iface to sniff on.

    Branches on Prefs.monitor_source (Wi-Fi > Settings > Monitor Setup):
    "dongle" (default) resolves and enables monitor mode on the USB adapter,
    same as calling resolve_monitor_iface() + ctx.hal.wifi_monitor_mode()
    directly. "onboard" swaps the nexmon-patched onboard chip into monitor
    mode via ctx.hal.wifi_nexmon_swap(True) and always returns "wlan0" — the
    HAL raises FlintHWUnavailableError if the nexmon firmware isn't active
    yet (the NexmonGate/MonitorSourceGate on the tool's own screen should
    have already caught that case, but this guards direct callers too).
    "c5" opens the serial link to the ESP32-C5 slave via
    ctx.hal.wifi_c5_connect() — over USB or the Grove port, per
    Prefs.c5_link (see C5_LINK_CYCLE above) — and always returns the
    pseudo-interface "c5": the sentinel string every wifi_sniff_*/inject_*
    HAL method checks for to take the serial-link path instead of a real
    kernel netdev.
    """
    prefs = PrefsStore.load()
    source = prefs.monitor_source
    if source == "onboard":
        ctx.hal.wifi_nexmon_swap(True)
        return "wlan0"
    if source == "c5":
        ctx.hal.wifi_c5_connect(link=prefs.c5_link)
        return "c5"
    return ctx.hal.wifi_monitor_mode(resolve_monitor_iface(ctx, fallback))


def monitor_source_ready(ctx: Any) -> bool:
    """True if the user's configured monitor source (Prefs.monitor_source) is ready to use.

    For a synchronous pre-flight check (e.g. cli_run) outside of a tool's own
    background-probed gate (MonitorGate / MonitorSourceGate).
    """
    try:
        prefs = PrefsStore.load()
        source = prefs.monitor_source
        if source == "onboard":
            return bool(ctx.hal.wifi_nexmon_fw_active())
        if source == "c5":
            return bool(ctx.hal.wifi_c5_ready(link=prefs.c5_link))
        return ctx.hal.wifi_monitor_iface() is not None
    except Exception:
        return False


def exit_monitor_mode(ctx: Any, iface: str) -> None:
    """Turn monitor mode off for the user's configured source. Mirrors enter_monitor_mode()."""
    source = PrefsStore.load().monitor_source
    if source == "onboard":
        ctx.hal.wifi_nexmon_swap(False)
    elif source == "c5":
        ctx.hal.wifi_c5_disconnect()
    else:
        ctx.hal.wifi_disable_monitor_mode(iface)


def run_c5_channel_sweep(
    ctx: Any,
    interface: str,
    on_beacon: Callable[[dict], None],
    stop_flag: Callable[[], bool],
    on_error: Callable[[Exception], None],
) -> None:
    """Capture every channel in _C5_CHANNELS in turn over the ESP32-C5 slave
    (2.4GHz, then 5GHz non-DFS, then 5GHz DFS — see that constant above).

    Mirrors run_onboard_channel_sweep()'s shape (same capture_window/
    beacon_capture_session pattern) but without any of the SDIO-wedge
    bookkeeping above — the C5 link is a plain serial port, so there's no
    settle delay needed between channel changes and no reason to limit the
    sweep to 3 channels. Each captured beacon already carries its own real
    per-frame RSSI (see docs/c5-slave-protocol.md), unlike onboard's beacons,
    which is why callers of this don't need onboard's separate RSSI-polling
    thread.
    """
    channel_index = 0
    while not stop_flag():
        try:
            ctx.hal.wifi_c5_set_channel(_C5_CHANNELS[channel_index])
        except Exception as exc:
            on_error(exc)
            return
        if stop_flag():
            return

        with ctx.hal.wifi_beacon_capture_session(interface, on_beacon, stop_flag) as capture_window:
            capture_window(_C5_SNIFF_WINDOW_S)

        channel_index = (channel_index + 1) % len(_C5_CHANNELS)


def run_onboard_channel_sweep(
    ctx: Any,
    interface: str,
    on_beacon: Callable[[dict], None],
    stop_flag: Callable[[], bool],
    on_error: Callable[[Exception], None],
) -> None:
    """Capture each onboard channel in a bounded window, never hopping live.

    Each 2-second window owns a non-promiscuous capture socket, which closes
    before the full issue #176 settle interval and next channel change. The
    final settle also completes after stop is requested, so callers may safely
    disable monitor mode immediately after this function returns.
    """
    channel_index = 0
    while not stop_flag():
        try:
            ctx.hal.wifi_nexmon_set_channel(_ONBOARD_CHANNELS[channel_index])
        except Exception as exc:
            on_error(exc)
            return
        if stop_flag():
            return

        with ctx.hal.wifi_beacon_capture_session(interface, on_beacon, stop_flag) as capture_window:
            capture_window(_ONBOARD_SNIFF_WINDOW_S)

        time.sleep(_POST_CAPTURE_SETTLE_S)
        if stop_flag():
            return
        channel_index = (channel_index + 1) % len(_ONBOARD_CHANNELS)


def resolve_monitor_iface(ctx: Any, fallback: str) -> str:
    """Return the HAL's best monitor-capable adapter, or `fallback`.

    `ctx.hal.wifi_monitor_iface()` is the HAL's authoritative pick (it knows
    which adapter's driver actually supports monitor mode — see
    flint/hal/base.py — onboard radios usually don't, USB dongles usually
    do), but it shells out (iw/readlink), so it must only be called from a
    background worker thread or cli_run — never from init() or render().
    `fallback` is whatever cheap heuristic (e.g. the first "wlan*" name from
    ctx.hal.sys_net_interfaces()) picked the interface so far.
    """
    try:
        return ctx.hal.wifi_monitor_iface() or fallback
    except Exception:
        return fallback
