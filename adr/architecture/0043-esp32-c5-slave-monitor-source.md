# ADR-0043

Title: ESP32-C5 "slave" as a third Wi-Fi monitor source, alongside dongle and onboard
Status: Proposed (not yet verified on real hardware)
Category: Architecture
Tags: [wifi, monitor-mode, esp32-c5, serial, hal]
Keywords: C5 slave, monitor_source, nl80211, nexmon, scapy, RadioTap, pyserial
Summary: Adds `monitor_source = "c5"`, a third Wi-Fi capture source alongside the
existing USB-dongle ("dongle") and onboard nexmon ("onboard") sources. An
ESP32-C5 board, flashed with separate companion firmware, does its own Wi-Fi
capture/injection and reports frames to Flint over a plain USB-serial link —
Linux never sees it as an nl80211 adapter, so it cannot use the existing
dongle code path. Captured frames are wrapped as scapy `RadioTap()/Dot11()`
objects and fed into the same dissection handlers the dongle path already
uses, so almost no WiFi tool needed changes. Not yet validated against real
hardware; see "Known gaps" below before relying on this.
Related: ADR-0033 (Nexmon monitor mode), ADR-0040 (onboard windowed scanning),
ADR-0035 (Wi-Fi Settings hub)
Date: 2026-12-27

---

## Context

Flint's existing Wi-Fi monitor-mode capture has two sources: a real USB
monitor-capable dongle (`mt76x2u`/`ath9k_htc`/`rt2800usb`/`rtl8xxxu`), and the
onboard CYW43439 chip patched with nexmon firmware (passive-only, no
injection, three fixed channels — see ADR-0033/0040). Neither covers a user
who wants to add an ESP32-C5-based dongle: the C5 has its own native
dual-band radio and runs its own firmware, so Linux sees it only as a
USB-serial (CDC-ACM) port, never as an `nl80211` WiFi interface. None of
Flint's existing WiFi tooling — which is all built around either a kernel
netdev (dongle) or the one hardcoded onboard sentinel interface — has a way
to talk to a device like this.

A separate companion firmware project (`c5-slave`, not part of this
repository) implements a simple line-based ASCII protocol over serial
(921600 baud): `PING`/`STATUS` for health, `CH <n>` to tune a channel,
`SNIFF <0|1>` to toggle promiscuous capture (reported back as
`PKT <channel> <rssi> <len> <hexbytes>` lines), `DEAUTH <bssid> <client>
[count]` for a built-in deauth attack, and `TX <hexbytes>` to transmit any
other raw frame the host builds. See that project's `docs/PROTOCOL.md` for
the full spec.

## Decision

Add `"c5"` as a third valid value of `Prefs.monitor_source`, alongside the
existing `"dongle"`/`"onboard"`. The pseudo-interface string `"c5"` is used
wherever Flint passes an `interface: str` to a HAL WiFi method — mirroring
how `"onboard"` mode always uses the literal string `"wlan0"` — so most of
Flint's ~12 WiFi tools need zero code changes: they already call
`ctx.hal.wifi_sniff_X(iface, ...)` generically without branching on
`monitor_source` themselves.

**HAL layer** (`flint/hal/base.py`, `ports.py`, `composite.py`,
`real/wifi.py`, `mock/wifi.py`): four new methods — `wifi_c5_ready()`,
`wifi_c5_connect()`, `wifi_c5_disconnect()`, `wifi_c5_set_channel(n)` — plus
an `if interface == "c5":` branch added to the start of every existing
`sniff_*`/`inject_*`/`beacon_capture_session` method on `RealWifiHAL`. Each
such branch calls a new `_c5_sniff_loop()` helper instead of
`scapy.sniff()`'s own engine.

**Why not scapy's own `sniff(opened_socket=...)`:** this was considered, to
let the C5 source reuse `AsyncSniffer` directly by handing it a custom
duck-typed socket. Rejected because `AsyncSniffer._run` calls
`_main_socket.select(sockets, remain)`, requiring a correct `SuperSocket`-style
`.select()` implementation — judged too easy to get subtly wrong without
real hardware to test against, for too little benefit over the simpler
approach below.

**Chosen approach:** each captured `PKT` line is turned into a plain
`RadioTap(dBm_AntSignal=rssi, present="Flags+dBm_AntSignal") / Dot11(raw)`
object — confirmed (see "Verification") to be fully interchangeable with a
real capture for `haslayer(Dot11Beacon)`, `.addr3`, SSID/channel IE walking,
`dBm_AntSignal`, and EAPOL Key-Info-bit derivation — and handed directly to
the *same* handler closures the dongle path already uses
(`_beacon_handler`, `_probe_handler`, `_eapol_handler`), bypassing scapy's
sniff engine entirely. This is the one architectural choice that makes the
rest of the change small: one new low-level transport class
(`flint/hal/real/_c5_link.py`, pyserial-based) plus a handful of
`if interface == "c5":` branches, instead of six-plus parsers reimplemented
from scratch.

Deliberately, the constructed `RadioTap` never sets a `Channel`/
`ChannelFrequency` field, even though the HAL already knows the right
channel from the slave's own protocol. `_beacon_handler` resolves channel by
checking RadioTap first and falling back to the beacon's own DS Parameter
Set IE only if RadioTap didn't supply one — and in the scapy version used to
validate this change, RadioTap's `.Channel` field is actually a *frequency*
in MHz, not a channel number, while the DS Parameter Set IE correctly
reports a plain channel number 1–13 (same fallback the onboard/nexmon path
already relies on, since nexmon frames never carry RadioTap either). Setting
a channel on the synthetic RadioTap would have silently made beacon channel
reporting wrong (e.g. `2437` instead of `6`) wherever that ambiguity holds.
EAPOL capture has no such IE to fall back on, so c5 EAPOL frames report
channel `0` ("unknown") rather than risk the same ambiguity — an accepted,
pre-existing convention (`sniff_packets`'s own docstring already allows
"0 if unknown").

**Bug found and fixed in the shared `_beacon_handler` while doing this:** its
DS Parameter Set IE walk assumed a generic `Dot11Elt` with an `.info` bytes
field; in the scapy version used here, it actually dissects to a distinct
`Dot11EltDSSSet` subclass with a `channel` integer field instead, and reading
`.info` on it raises `AttributeError`. That exception was unguarded (unlike
the adjacent SSID branch, which already wraps `.info` access in
`try/except`), and scapy's own `AsyncSniffer._run` treats *any* exception
from a `prn()` callback as a dead socket and stops sniffing entirely — so,
depending on the deployed scapy version, this could have been silently
killing beacon capture after the very first beacon carrying this IE (nearly
all of them), on the existing dongle/onboard paths too, not just this new
one. Fixed by trying `getattr(elt, "channel", None)` first and falling back
to `elt.info[0]`, both inside the existing guard.

**`_c5_sniff_loop()` additionally** wraps each call into the shared handler
in its own `try/except`, so a single packet that a handler can't process —
whatever the cause, including scapy-version quirks not yet discovered — gets
dropped rather than ending the whole capture session. `scapy_sniff()`'s own
engine still has no equivalent protection for the dongle/onboard paths; this
is a c5-only mitigation, not a backport.

**`sniff_pwnagotchi()`** is the one capture method left *without* a working
`"c5"` branch: it locates the peer's JSON payload by a fixed byte offset
into the whole captured frame (RadioTap header included), calibrated against
whatever RadioTap shape a real USB-dongle capture produces. This HAL's own
synthetic RadioTap header isn't guaranteed to be the same length, and this
hasn't been validated against a real captured pwnagotchi beacon over the C5
link. Rather than guess at the offset and risk silently misparsing it, c5
calls to `sniff_pwnagotchi()` raise `FlintHWUnavailableError` with a clear
message. Pwnagotchi detection over the C5 source is unsupported until this
is revisited with real captures to calibrate against.

**Tools needing their own edits:** three tools do their own
`if monitor_source == "onboard": run_onboard_channel_sweep(...) else:
ctx.hal.wifi_sniff_beacons(...)` branching, because — like onboard — the C5
slave is a single-radio device with no kernel netdev for an external
channel-hopping process to drive, so it needs an explicit sweep rather than
relying on `wifi_sniff_beacons()` alone. All three (`tools/wifi/
device_finder.py`, `beacon_monitor.py`, `evil_twin_detect.py`) gained an
`elif monitor_source == "c5": run_c5_channel_sweep(...)` branch, calling a
new `tools/wifi/_iface.py` function mirroring `run_onboard_channel_sweep()`'s
shape — but sweeping all 13 channels (not onboard's fixed 3), since the C5
link has none of onboard's SDIO-wedge risk (ADR-0040) and so needs none of
its settle delays between channel changes.

`device_finder.py`'s onboard beacon handler (`_on_onboard_beacon`) is reused
unchanged for c5, with one small extension: it now also copies a beacon's
`rssi` into the discovered AP's `power` field when present. Onboard beacons
never carry one (nexmon has no RadioTap, so `rssi` is always absent from its
beacon dicts — this is a no-op there), but c5 beacons always do, since each
`PKT` line already reports its own real per-frame RSSI — so, unlike onboard,
c5 needs no separate RSSI-polling background thread.

**Settings UI.** `tools/wifi/_iface.py` now defines `MONITOR_SOURCE_CYCLE =
("dongle", "onboard", "c5")`, `monitor_source_label()` and
`next_monitor_source()`, as the single place the cycle order and the
source → display-label mapping live. `tools/wifi/wifi_manager.py` (the
Settings → "Monitor Setup" hub) and `tools/wifi/_monitor_view.py` (its
on-screen toggle) were rewritten around these: the previous 2-way
`"onboard"`/else branches became a 3-way `dongle`/`onboard`/`c5` dispatch,
and the key handler now cycles through all three via
`next_monitor_source()` instead of toggling between two. `Prefs.monitor_source`
can now be set to `"c5"` entirely from the device's own Settings screen —
no `prefs.json` editing required (see "Known gaps" for what this still
doesn't close).

**MonitorSourceGate fix.** Found on real hardware: selecting `"c5"` as the
source and confirming it "detected" on the Settings → Monitor screen was
not enough to actually unblock a tool — `flint/ui/monitor_source_gate.py`'s
`MonitorSourceGate` (the shared live-readiness gate used by Device Finder,
Beacon Monitor, Evil Twin Detect, Human Detector, MAC Tracker, Multi-SSID
Tracker, Probe Scan, Packet Monitor and Pwnagotchi) only ever had a 2-way
`"onboard"`/else branch in its background probe — with `"c5"` selected, it
fell into the `else` branch and checked `wifi_monitor_iface()` (a USB
dongle!), so every one of those tools stayed stuck showing "Connect a
dongle" no matter how ready the C5 slave was. `monitor_source_ready()` and
`enter_monitor_mode()`/`exit_monitor_mode()` in `tools/wifi/_iface.py`
already had the correct 3-way logic — only this one gate's probe had been
missed. Fixed by adding the same `elif source == "c5":
ctx.hal.wifi_c5_ready()` branch there.

## Consequences

- A user can run Device Finder, Beacon Monitor, Evil Twin Detect, Human
  Detector, MAC Tracker, Multi-SSID Tracker, Probe Scan and Packet Monitor
  against an ESP32-C5 slave exactly as they would a USB dongle or onboard
  nexmon, once `monitor_source` is set to `"c5"` — now selectable directly
  in Settings → Monitor Setup, cycling `dongle` → `onboard` → `c5` (see
  gaps for what's still missing). These are the tools gated by
  `MonitorSourceGate`/`monitor_source_ready()`, all purely passive
  (listen-only) over scapy/the HAL, with no real binary needing a kernel
  netdev underneath.
- **Correction to an earlier claim in this ADR:** "EAPOL capture/injection"
  does *not* currently work over c5, despite `ctx.hal.sniff_eapol()` itself
  supporting it. `tools/wifi/eapol_inject.py` is gated by `MonitorGate`
  (dongle-only, by original design predating c5 — its deauth-to-trigger-a-
  handshake step needs real packet injection), so the whole tool stays
  gated on a USB dongle even though its *capture* half could use c5 today.
  Splitting capture from injection so c5 can at least do the passive half
  is tracked as a known gap (#9) rather than done here.
- Several other tools are, and will likely remain, dongle-only regardless
  of this ADR: `wifi_deauth.py`, `beacon_spam.py`, the older `evil_twin.py`
  (distinct from Evil Twin *Detect*), `wps_attack.py`, `station_scan.py`
  (wraps `airodump-ng`) and `handshake_capture.py` all spawn a real Linux
  binary that needs an actual kernel monitor-mode network interface —
  something neither onboard nexmon's injection-less chip nor the C5 slave's
  plain USB-serial link can provide. Selecting `"c5"` and opening one of
  these still correctly shows "requires a USB Wi-Fi adapter" — that is not
  a bug.
- Pwnagotchi peer detection is explicitly unsupported over the C5 source.
- A latent bug in beacon channel-IE parsing, which could have been silently
  breaking beacon capture entirely depending on the deployed scapy version,
  is fixed for all three monitor sources, not just c5.
- New runtime dependency: `pyserial` (added to `pyproject.toml`).
- New file: `flint/hal/real/_c5_link.py` (low-level serial transport).

## Known gaps (be upfront about these before relying on this)

1. **No real-hardware verification at all.** Every piece of this — the
   serial protocol handling, the synthetic RadioTap/Dot11 wrapping, the
   channel-sweep timing — has been checked by reasoning and, where possible,
   by constructing frames locally and running them through the actual
   dissection code; none of it has run against a real ESP32-C5 board or a
   real Flint device.
2. ~~`wifi_manager.py` / `_monitor_view.py` (Settings → Monitor Setup) do
   not yet expose `"c5"` as a selectable source.`~~ **Closed.** Both files
   now dispatch on a 3-way `dongle`/`onboard`/`c5` source (via the shared
   `MONITOR_SOURCE_CYCLE`/`next_monitor_source()` helpers in
   `tools/wifi/_iface.py`), and the Settings slot cycles through all three
   instead of toggling between two.
3. **Test coverage is still partial.** `tests/test_hal_real_wifi_c5_band.py`
   covers the real-HAL c5 band/channel/ground-truth-channel behavior, and
   `tests/test_wifi_manager_monitor_source.py` covers the Settings-UI c5
   branch (probing `wifi_c5_ready()`, the unavailable case, and the 3-way
   cycle) — but nothing exercises the mock HAL's c5 code path end to end,
   or `device_finder.py`'s c5-sourced discovery flow.
4. **`sniff_pwnagotchi()` is unsupported for this source** (see "Decision").
5. **No `aireplay-ng`-equivalent deauth tool support.** `tools/wifi/
   wifi_deauth.py` spawns `aireplay-ng` against a real monitor-mode netdev
   and isn't part of the `FlintHAL` abstraction at all — like onboard, c5
   has no such netdev, and this ADR does not add a c5-specific deauth path
   for that tool (the C5 slave firmware's own `DEAUTH`/`TX` commands exist
   and are reachable from HAL code via `_c5_send_raw()`, but no tool wires
   them up yet).
6. **Channel-change failures during a sweep surface as a generic "Channel
   hop: <message>" tool error**, same as onboard — no C5-specific guidance
   is given to the user (e.g. "slave not responding" vs. "bad channel").
7. **No country-code / regulatory-domain enforcement** (added with the 5GHz
   amendment below) beyond refusing to transmit on DFS channels — the user
   is responsible for complying with what's legal in their own country.
8. **5GHz band-switching and channel-set behavior is unverified on real
   hardware** (added with the 5GHz amendment below) — it matches Espressif's
   documented API and examples, but this chip's actual behavior when asked
   to switch bands mid-sweep, or to transmit near a DFS boundary, has not
   been observed.
9. **`eapol_inject.py` still gates on `MonitorGate` (dongle-only)**, so it
   cannot use the C5 slave at all yet, even for its passive capture half —
   see the "Correction" bullet under Consequences. `wifi_deauth.py`,
   `beacon_spam.py`, `evil_twin.py`, `wps_attack.py`, `station_scan.py` and
   `handshake_capture.py` are dongle-only by design (they spawn a real
   injection/capture binary that needs a kernel netdev) and are not
   expected to ever gain a c5 path without much larger work wiring the C5
   firmware's own `DEAUTH`/`TX` serial commands up as a replacement for
   that binary.

## Amendment: 5GHz support

The ESP32-C5 is a dual-band (2.4GHz + 5GHz) radio. The original version of
this ADR only used its 2.4GHz side, matching the existing dongle/onboard
paths. This amendment adds 5GHz.

**Band switching.** The chip cannot use both bands at once — only one at a
time (`esp_wifi_set_band_mode()`, confirmed in Espressif's own ESP32-C5
documentation and workshop materials). Rather than add a separate "switch
band" command to the serial protocol, the firmware's `CH <n>` command now
infers the band from the channel number itself (1–13 → 2.4GHz, a real 5GHz
channel number → 5GHz) and calls `esp_wifi_set_band_mode()` first whenever
the requested channel is in a different band than the one it's currently on
— so driving it from Flint (or by hand) needs no new concept, just a wider
range of numbers to `CH`.

**DFS channels (52–144).** Real Wi-Fi gear must run a radar-avoidance check
("CAC") before transmitting on these, and keep listening for radar
afterward — a legal requirement in most countries, since this spectrum is
shared with weather and military radar. The ESP32-C5 does not implement
this (Espressif's docs: "supports only passive radar detection" / "cannot
operate as a DFS SoftAP"). Rather than silently transmit somewhere this
chip can't do so safely, the firmware **refuses `DEAUTH` and `TX` while
tuned to a DFS channel** (checked against a fixed table, not computed), but
places no such restriction on `CH` or `SNIFF` — plain passive listening
isn't what DFS rules restrict, so a c5 beacon/probe/EAPOL sweep can still
visit DFS channels, it just can't transmit there. This means the default
channel sweep (`tools/wifi/_iface.py`'s `_C5_CHANNELS`) now includes all
three channel groups — 2.4GHz, 5GHz non-DFS, 5GHz DFS — making a full sweep
cycle roughly 3x longer (38 channels vs. 13) but able to discover APs on any
real channel, not just 2.4GHz ones.

**Channel reporting fixed for both bands, not just 5GHz.** While
implementing this, a related gap surfaced: 5GHz beacons carry no DS
Parameter Set IE (that's a 2.4GHz-only convention), so `_beacon_handler`'s
existing channel-detection (RadioTap, falling back to that IE) would have
reported channel 0 ("unknown") for every 5GHz beacon — and
`_eapol_handler`'s RadioTap-only detection never worked for c5 at all
(c5 frames deliberately don't set RadioTap's Channel field — see
`_c5_build_packet`'s docstring). Rather than extend the dissection-based
detection further (which would reintroduce the RadioTap-Channel-is-really-
a-frequency ambiguity documented in the original "Decision" section above —
confirmed again here by scapy itself: constructing a test packet now prints
`DeprecationWarning: Channel has been deprecated in favor of
ChannelFrequency since 2.4.3`), c5 beacon and EAPOL capture now use a
simpler, strictly more reliable source: the channel the C5 slave itself
reports it was tuned to when it heard the frame (`PKT <channel> ...`, the
slave's own ground truth, no guessing). `RealWifiHAL._c5_corrected_channel()`
wraps `on_beacon`/`on_frame` to overwrite the `"channel"` field with this
value right before it reaches the caller. This is a pure improvement for
the 2.4GHz case too (ground truth beats IE-parsing), not just a 5GHz
addition.

**Not done:** no country-code / regulatory-domain enforcement beyond the
DFS-transmit refusal above — this firmware doesn't know what channels or
power levels are legal in the user's actual country, and `esp_wifi_set_
country()` (the real ESP-IDF mechanism for that) isn't wired up. Still no
real ESP32-C5 hardware to verify any of this against; the exact disambiguation
mechanics of a single `esp_wifi_set_channel()` call across both bands, and
whether `esp_wifi_80211_tx()` behaves identically on 5GHz, are taken from
Espressif's documentation and examples but not confirmed on real silicon.

## Amendment: real hardware found the capture path never actually captured

First real-hardware run (Dec 2026): the user flashed the C5 slave firmware,
confirmed it as "detected" in Settings → Monitor Setup, but every gated tool
(Beacon Monitor, etc.) ran forever without finding anything — on 2.4GHz as
much as 5GHz. The slave firmware was genuinely running and genuinely
reachable; it just never captured a single packet, no matter how long a
tool "scanned".

**Root cause.** The slave firmware's `SNIFF <0|1>` command is what actually
calls `esp_wifi_set_promiscuous(true)` and flips the `g_sniffing` flag that
gates its packet callback (see `c5-slave/src/main.cpp`'s `cmd_sniff()`, and
`docs/c5-slave-protocol.md`) — without it, the radio is simply never put
into promiscuous mode at all. `RealWifiHAL.c5_connect()` opened the serial
link and handshook with `PING`, but never sent `SNIFF 1`. Every capture path
in this file (`sniff_probes`, `sniff_packets`, `sniff_beacons`/
`beacon_capture_session`, `sniff_eapol`) just drains the slave's packet
queue via `_c5_sniff_loop()` or a direct `pop_packet()` loop — none of them
sent `SNIFF` themselves, on the assumption (never actually implemented)
that something else had already turned it on. The queue stayed empty
forever, so every one of these tools looked exactly like it was working
(no error, no gate, channel hopping proceeding normally) while silently
capturing nothing — the worst kind of bug, because nothing about it looked
broken.

**Fix.** `c5_connect()` now sends `SNIFF 1` right after the handshake
(raising and closing the link if the firmware rejects it), and
`c5_disconnect()` sends `SNIFF 0` before closing. This is done once per
connect/disconnect — matching `tools/wifi/_iface.py`'s
`enter_monitor_mode()`/`exit_monitor_mode()`, which call these exactly once
per tool session — rather than per capture window, so a channel sweep
(which opens and closes a fresh `beacon_capture_session()` per channel) does
not repeatedly toggle promiscuous mode on and off between channels.
`tests/test_hal_real_wifi_c5_sniff_lifecycle.py` pins this down: `SNIFF 1`
is sent on connect (and only once, even across repeated `c5_connect()`
calls), `SNIFF 0` on disconnect (best-effort — a disconnect still closes the
link even if the command itself fails, e.g. because the device was already
unplugged), and a rejected `SNIFF 1` raises and leaves no connection behind.

**Firmware gaps found by comparing against a sibling, real-hardware-
confirmed implementation.** The user has a separate, already-working C5
slave firmware for a different project ([[cardlab]]'s `c5_slave.ino`, for
the regular M5Cardputer rather than CardputerZero/Flint — a different
serial protocol, but the same chip and the same underlying ESP-IDF Wi-Fi
APIs). Diffing this firmware's `setup()`/radio bring-up against that
confirmed-working one surfaced three real gaps, fixed here even though none
of them were directly reproduced (no on-device run of *this* firmware has
happened yet):

- **No `esp_wifi_set_ps(WIFI_PS_NONE)`.** Station-mode power save (the
  default) periodically powers the receiver down between beacon intervals —
  fine for a phone, but it would make a promiscuous capture genuinely miss
  most traffic rather than fail outright, which is exactly the kind of bug
  that's easy to mistake for "the capture logic is broken" instead of "the
  radio is asleep half the time." The sibling firmware disables power save
  explicitly for this reason; this firmware now does too.
- **No explicit initial `esp_wifi_set_band_mode()` at boot.** `cmd_channel()`
  only calls `esp_wifi_set_band_mode()` when the requested band differs from
  `g_band` (the firmware's own tracked state, initialized to 2.4GHz) — so the
  very first `CH` command on whatever band the chip actually defaults to
  could silently skip setting a band mode at all, if that default isn't
  already 2.4GHz. `setup()` now sets `WIFI_BAND_MODE_2G_ONLY` explicitly,
  matching `g_band`'s initial value, the same way the sibling firmware's
  `radioBegin()` sets its own initial band mode explicitly rather than
  assuming a default.
- **No `ieee80211_raw_frame_sanity_check` override.** Recent ESP-IDF/
  Arduino-ESP32 cores gate `esp_wifi_80211_tx()` (used by both `DEAUTH` and
  `TX`) behind this internal function, which otherwise rejects injected
  management frames outright — the call reports success but nothing is
  actually transmitted. The sibling firmware overrides it to return 0
  ("passes the check"), citing this as the same fix other ESP32 Wi-Fi-attack
  firmware (Bruce, Evil-M5Project, GhostESP) uses; this firmware now
  includes the identical override. Without it, `DEAUTH`/`TX` would very
  likely have been the *next* "nothing happens" report once `SNIFF` itself
  was fixed.

`FW_VERSION` bumped `"1"` → `"2"` so a fresh flash can be confirmed (via
`PING`/`STATUS`'s reply) the same way the Flint app's own version label
confirms a fresh install — this firmware needs a full re-flash via
PlatformIO, not a `.deb` reinstall, to pick up any of these fixes.

**Known gap #1 updated:** this was the first real-hardware feedback on any
of this — it confirmed the slave boots, is detected, and answers commands,
and it caught a real bug this ADR's earlier "checked by reasoning" state
could not have found. What's still unverified: whether the fixes above
actually restore capture on real 2.4GHz and 5GHz traffic, and `DEAUTH`/`TX`
transmission at all (gap #5, the sanity-check override above notwithstanding).

## Amendment: Cardlab-v2 interop — "keep both", not a protocol replacement

After the `SNIFF`/firmware-robustness fixes above, the user asked for this
chip to talk to their *other*, already-working C5 slave firmware
(Cardlab-v2's `c5_slave.ino`, a different Cardputer project of theirs, 1342
lines, read in full for this amendment) — "make it able to talk to the
cardlab c5 slave... the exact copy of cardlab but in flint."

**Investigation finding: the two firmwares are not just differently-worded
versions of the same idea — they're architecturally incompatible at the
wire-protocol level.** This firmware (and every flint HAL method built on
it — `sniff_probes`, `sniff_beacons`, `sniff_eapol`, `beacon_capture_session`,
the device-finder/beacon-monitor/MAC-tracker/multi-SSID-tracker/packet-
monitor/human-detector/evil-twin-detect/pwnagotchi tools and `_c5_build_packet()`'s
RadioTap-wrapping) is built around the slave streaming **raw captured
packets** (`PKT <channel> <rssi> <len> <hexbytes>`) and letting the host
(flint) do all the dissection. Cardlab-v2's C5 slave has **no raw-packet
mode at all** — it does the thinking on the chip itself and reports only
finished, task-specific results: a one-shot active scan (`SCAN5` →
`AP <bssid> <ch> <rssi> <ssid>` lines, no continuous streaming), device
discovery by probe request only (`SNIFF5` → `DEV <mac> <rssi> <ssid>`, no
channel field, no raw frames), a Karma listener (`KARMA5` → `HEARD <ssid>`),
continuous attacks with a running-total heartbeat (`DEAUTH5`/`KICK5`/
`BADMSG5`/`BSPAM5` → `<VERB> <n>` once a second), an on-chip Evil Portal
and status web UI (`PORTAL5`/`PORTAL5HTML`/`WEBUI5`, full softAP + captive
DNS + web server hosted on the C5 itself), join-network attacks
(`JOIN5`/`DHCPSTARVE5`/`HOSTSCAN5`), and single-AP RSSI tracking (`RSSI5`).
Only `CAP5` (EAPOL capture) sends anything resembling a raw frame.

Given this, replacing flint's protocol with Cardlab's outright would silently
break every existing raw-capture tool above (no raw-packet equivalent exists
in Cardlab's protocol to fall back to) — presented to the user as two
options (A: keep both — add Cardlab-style commands for the capabilities
flint doesn't have yet, alongside the existing raw-packet protocol the
working tools depend on; B: full switch — rebuild the raw-capture tools
around Cardlab's snapshot/structured-report model, a real behavior change
for them). **Decision: keep both (A).** This firmware's own command set
grows to cover Cardlab-equivalent capabilities; flint does not attempt to
run Cardlab's own unmodified `c5_slave.ino` or its exact wire format, since
"one firmware, one protocol, superset of both tool sets" is simpler for the
user than choosing which firmware to flash for which task.

**First slice shipped under this decision (`FW_VERSION` "2" → "3"):**
continuous deauth/kick, the first item in the user's own priority list
("fast scan + listen + deauth/kick" first, "build all" eventually, "smaller
pieces, test as we go"). Rather than adding new `DEAUTH5`/`KICK5` verbs,
the existing `DEAUTH <bssid> <client> [n]` command gained a new meaning for
`n == 0` specifically: "run continuously, heartbeat a running total
(`DEAUTH <n>`) about once a second, until a `STOP` command arrives" — this
already matches `wifi_deauth.py`'s own existing UI convention ("Count: 0 =
continuous") and covers both Cardlab's `DEAUTH5` (broadcast: client =
`FF:FF:FF:FF:FF:FF`) and `KICK5` (targeted: a real client MAC) in the one
command, the same way this firmware's finite-count `DEAUTH` already did.
A new `STOP` command cancels it (and is a natural place to cancel future
continuous modes too, e.g. Karma or beacon spam, when those are added).
`wifi_deauth.py` itself switched from the dongle-only `MonitorGate` to
`MonitorSourceGate` (recognizing "c5" as ready) but still refuses "onboard"
specifically — nexmon has no injection capability on this chip, matching
`MonitorSourceGate`'s own docstring for the other dongle-only tools.
`RealWifiHAL.c5_disconnect()` was also hardened to send `STOP` (best-effort,
same spirit as its existing `SNIFF 0`) before closing the link — a
continuous attack runs entirely on the slave's own chip, independent of the
serial link, so closing the link alone would not have stopped one left
running (e.g. by navigating away from the tool without pressing Stop).

**Not yet done** (explicitly out of scope for this slice, tracked for
follow-up slices per "smaller pieces, test as we go"): a fast `SCAN`-style
command for Device Finder, Karma, Evil Portal, beacon spam, EAPOL-capture's
`BADMSG`-style PMF-bypass flood, and the join-network-based attacks
(DHCP-starve, host-scan). `WEBUI5`'s chip-hosted status page is judged
likely unnecessary — flint already has its own web server — pending
confirmation with the user before building it.

## Amendment: Grove-port detection — hardware research (no code yet)

The user separately asked to detect the C5 slave over the CardputerZero's
Grove port (HY2.0-4P), not just USB-serial, and specifically asked for this
to be resolved by research before any code was written. Findings, from
official M5Stack documentation and this repo's own
`docs/cardputer/hardware-cardputerzero.md`:

- The Grove port's mode-select pin (`G4_I2C/UART_SW`) **defaults to UART**
  (LOW) at power-on — no GPIO write is needed for basic UART functionality,
  which meaningfully de-risks the hardware doc's own
  "⚠️ Pending — mode switch G4 not implemented" status note. Grove's 5V
  output, separately, is disabled by default and needs an explicit enable
  (`G17_GROVE_EN`) — official docs confirm the stock OS already has a
  "Settings > ExtPort" pattern for this, which flint's own Settings should
  probably mirror once this is built.
- **The Grove port shares physical CM0 pins with the Cap-Bus expansion
  connector — this is a real, confirmed electrical conflict, not just a
  documentation coincidence.** `hardware-cardputerzero.md`'s own
  cross-reference (its IR-RX row lists both "G13" and "GPIO13" for the same
  signal) confirms flint's "G<n>" pin labels *are* the raw CM0 GPIO numbers,
  not an unrelated sequential scheme. Given that: Grove's G14 (UART TX) is
  the same physical pin as the Cap-Bus SPI bus's MOSI line (GPIO14 — used by
  any Cap module that talks SPI: Cap-LoRa-1262, Cap-CC1101, the ST25R3916
  NFC module), and Grove's G15 (UART RX) is the same physical pin as the
  Cap-Bus GPS module's own UART TX output (GPIO15). **Practical consequence:
  a C5 slave on the Grove port cannot be used at the same time as any
  Cap-Bus module** (the LoRa/CC1101/NFC case this repo already has, or a
  GPS module) — they would be two devices driving/sensing the same CM0 pin.
  This needs stating clearly in whatever UI surfaces Grove detection, not
  just in this ADR.
- Still unconfirmed on real hardware: whether the Grove port's UART actually
  reaches Linux as `/dev/ttyS0` (the same device GPS already uses, per
  ADR-0031 — consistent with the pin-sharing finding above, but not the same
  thing as proving it) or a different device node. No Grove-specific serial
  device has been confirmed by an actual read on hardware; only GPS's own
  use of `/dev/ttyS0` is hardware-confirmed.

**Not yet implemented**: G4/G17 GPIO control (the existing libgpiod-based
`LinuxGpio` adapter, already used for Cap-Bus control pins, is the intended
reuse target — see `flint/hal/boards/cardputer.py`), adding `/dev/ttyS0` as
a candidate port to `_c5_link.py`'s auto-detection, and a Settings UI
toggle/label. Tracked as a follow-up slice; the user has not yet been asked
whether to proceed with it best-effort, given the Cap-Bus conflict above.

## Amendment: Grove-port detection — implemented

Asked how to handle the Cap-Bus conflict the research amendment above
surfaced, the user chose "build it anyway": add Grove as a selectable
connection path for the C5 slave, clearly labeled that it cannot be used at
the same time as a Cap-Bus module, rather than refusing to build it or
gating it behind a live conflict check.

**Shape of the change.** `Prefs` gains one new field, `c5_link: str = "usb"`
("usb" or "grove") — a single top-level toggle, not a dual-probe or a
`HwSettingsBase`-style source-selection form, since the Grove port's wiring
is intrinsic to the board (nothing to "discover"), unlike which USB dongle
happens to be plugged in. It only means anything when `monitor_source ==
"c5"`. `tools/wifi/_iface.py` gets a second cycle alongside the existing
`MONITOR_SOURCE_CYCLE`: `C5_LINK_CYCLE = ("usb", "grove")`, with
`c5_link_label()`/`next_c5_link()` mirroring `monitor_source_label()`/
`next_monitor_source()`. `enter_monitor_mode()`, `monitor_source_ready()`
and the `"c5"` branch of `MonitorSourceGate`'s probe all now read
`Prefs.c5_link` and pass it through as an explicit `link=` argument —
`wifi_c5_ready(link=...)`/`wifi_c5_connect(link=...)` gain this parameter
(default `"usb"`, so every existing call site and test that doesn't know
about Grove keeps working unchanged). The HAL itself never reads
`PrefsStore` — confirmed by grep, zero hits in `flint/hal/real/*.py` — so
`link` has to be threaded through as a plain argument, the same layering
`monitor_source` itself already uses.

**`BoardProfile` gains a new pinmap, `GrovePins`** (`mode_select_gpio`,
`enable_gpio`, `uart_port`), with a default of `None` so `rpi3b.py`/
`rpi3b_eink.py` need no changes. `CARDPUTER_PROFILE` sets
`mode_select_gpio=4`, `enable_gpio=17`, `uart_port="/dev/ttyS0"` — see the
construction comment in `flint/hal/boards/cardputer.py` for exactly which
part of this is schematic-confirmed (the two GPIO numbers, straight off
`docs/cardputer/hardware-cardputerzero.md`) versus inferred and **not**
bench-confirmed (the device node, which assumes Grove's UART rides the same
host peripheral as the GPS module's `/dev/ttyS0` — itself bench-confirmed,
2026-12-05, but only for GPS, not for Grove). The enable line's polarity
(active-HIGH) is an assumption by convention (every other `_EN` line on this
board — `G5_HAT_5VOUT_EN`, `G16_CAM_EN`, the Cap `POWER_EN` — is
active-HIGH), not a confirmed fact about `G17` specifically.

**`RealWifiHAL`** takes two new optional constructor params, `gpio` and
`grove_pins`, and `flint/hal/assembly.py` wires the *same* `shared_gpio =
LinuxGpio()` instance already passed to `rf_hal`/`nfc_hal`/`lora_hal` into
it too — the existing reason for that sharing (two separate `LinuxGpio`
instances requesting the same `gpiochip0` line raises `OSError: Device or
resource busy`, confirmed on real hardware 2026-09-25) applies here exactly
as it does to those three. Two private helpers, `_grove_enable()`/
`_grove_disable()`, drive the mode-select line LOW and the enable line HIGH
(or back off, best-effort, swallowing every exception on the teardown
path), separated by a settle delay — `_GROVE_POWER_SETTLE_S = 0.1`, an
**unconfirmed guess**, unlike `cap_power.py`'s own bench-measured settle
constants, since nothing about this rail has been measured yet.
`c5_connect(link="grove")` calls `_grove_enable()` then opens the
configured `uart_port`, disabling the rail again on any failure (a
rejected `SNIFF 1`, the port never answering, or no `grove_pins`/`gpio`
configured at all — each raises `FlintHWUnavailableError` rather than
leaving the rail powered with nothing connected). `c5_ready(link="grove")`
is explicitly transient: it powers the rail, probes, and always powers it
back down before returning, successful or not, since a readiness check must
never leave hardware energized behind a probe that only asked "is it
there?". `c5_disconnect()` only touches the rail if the connection that's
being closed was itself opened over Grove (tracked via `_c5_link_mode`),
so a USB-side disconnect never touches these two GPIO lines at all.

**No software conflict detection exists, and none is planned for this
slice.** The Grove/Cap-Bus conflict is electrical — two physical modules
driving the same CM0 pin — not something `LinuxGpio`'s own `_requests`
bookkeeping (which tracks libgpiod chardev line requests, a different layer
entirely) can see or prevent; a Cap-CC1101 module and a Grove-wired C5
slave can both successfully `request_output()`/read their respective lines
in software while fighting each other in hardware. Building a check here
would have given false confidence rather than real protection. Instead,
the mitigation is a **permanent, non-probed warning** on the Settings →
Monitor screen: whenever `c5_link == "grove"`, two lines ("⚠ Grove shares
pins with" / "Cap-Bus (LoRa/CC1101/NFC/GPS)") are shown unconditionally,
regardless of whether a slave currently answers or whether a Cap-Bus
module is even installed — the user is expected to know their own physical
configuration; flint cannot.

**Settings UI.** A fourth action-bar slot, "Link" (`KEY4`), appears in
`MonitorView` only when `source_pref == "c5"` (mirrors how the Cap-Bus-only
"Link" row itself only renders for that source) and cycles
`Prefs.c5_link` via `next_c5_link()`. The existing "ready"/"not detected"
detail line now branches on the configured link too, with Grove-specific
wording ("ready — wired to Grove port" / "not detected — check Grove
wiring") instead of always assuming USB phrasing.

**Test coverage.** `tests/test_hal_real_wifi_c5_grove.py` (new) covers the
real-HAL Grove path end to end against a fake `LinuxGpioPort`-shaped
double: the mode-select/enable GPIO calls happen in the right order and
before the serial port opens; USB connects never touch Grove's GPIO lines
at all; the rail comes back down on every failure path (rejected `SNIFF`,
the port never answering, no `grove_pins`/`gpio` configured) and after a
successful or failed `c5_ready()` probe alike; and an already-open Grove
connection isn't re-probed or re-touched by a later `c5_ready()` call.
`tests/test_board_profile.py` gained the `GrovePins` dataclass test plus
per-board presence/absence checks (`cardputer` has it, `rpi3b`/`emulator`
don't), mirroring the existing `IrPins`/`GpsPins` coverage pattern.
`tests/test_wifi_iface_monitor_source.py` and
`tests/test_wifi_manager_monitor_source.py` gained passthrough coverage for
`enter_monitor_mode()`/`monitor_source_ready()`/`exit_monitor_mode()` and
the Settings-UI `KEY4` toggle/snapshot/render path respectively, plus
direct unit tests for `C5_LINK_CYCLE`/`next_c5_link()`/`c5_link_label()`.
Two pre-existing tests in `tests/test_monitor_source_gate.py` and five in
`tests/test_wifi_manager_monitor_source.py` had fake-HAL `wifi_c5_ready`
stubs with no `link` parameter, which the now-keyword-argument call site
would have broken with a `TypeError` — fixed alongside this change.

**Not confirmed, same caveat as the rest of this ADR:** no real Grove-port
hardware run has happened. The GPIO line numbers and polarity assumptions,
the settle delay, and above all the `uart_port` device-node guess are all
still exactly as uncertain as the research amendment above described them
— this amendment adds real, tested code paths, not real-hardware proof.
`FW_VERSION` is unaffected: the C5 slave firmware's own serial protocol is
identical regardless of which physical path (USB or Grove) carries its
bytes, so this is a flint-only change.

## Alternatives considered

1. **Have the C5 slave firmware speak nl80211 itself (e.g. a kernel driver
   for it).** Rejected as far out of scope — nothing like this exists for
   the ESP32-C5's companion-MCU role today, and writing one is an entirely
   different (and much larger) project than a serial-protocol slave.
2. **Drive scapy's own `AsyncSniffer` via `opened_socket=`.** Rejected (see
   "Decision") — the needed `SuperSocket.select()` semantics were judged
   too risky to get right without hardware to test against.
3. **Give C5 its own parallel set of dissection functions instead of
   reusing `_beacon_handler`/`_probe_handler`/`_eapol_handler`.** Rejected —
   would duplicate and risk drifting from the dongle path's logic (SSID/
   channel IE parsing, EAPOL message-number derivation) for no benefit, since
   the packets are dissection-compatible once wrapped.

## Verification

Checked, without real hardware:

- Confirmed locally (pip-installed scapy) that `RadioTap(dBm_AntSignal=rssi,
  present="Flags+dBm_AntSignal") / Dot11(raw_beacon_bytes)` dissects
  correctly through `_beacon_handler`'s own logic end to end: SSID, BSSID,
  RSSI, and (via the DS Parameter Set IE fallback, after the fix above) the
  correct channel number — not a frequency.
- Confirmed, by inspecting `scapy.sendrecv.AsyncSniffer._run`'s source, that
  an exception raised from a `prn()` callback is caught there but causes
  scapy to drop the whole capture socket and stop sniffing — the reasoning
  behind `_c5_sniff_loop()`'s own per-packet `try/except`.
- Syntax-checked (`ast.parse`) every edited Python file and the new
  `_c5_link.py` module.
- Brace/paren-balance-checked the companion firmware's `main.cpp` (no C++
  compiler available in this environment); not compiled or flashed.

For the 5GHz amendment, additionally:

- Confirmed via Espressif's own ESP-IDF v5.5.6/v6.x ESP32-C5 Wi-Fi driver
  docs and workshop materials that: the chip cannot do simultaneous
  dual-band operation; `esp_wifi_set_band_mode()` takes `WIFI_BAND_MODE_
  2G_ONLY` / `WIFI_BAND_MODE_5G_ONLY` / `WIFI_BAND_MODE_AUTO`; 5GHz channel
  numbers (36, 40, 44, ... 165) are passed to `esp_wifi_set_channel()` the
  same plain way as 2.4GHz ones (a workshop example notes a connected
  station's "reported channel should drop below 36" when it falls back to
  2.4GHz — confirming 5GHz channel numbers are always ≥36, not re-encoded);
  and DFS channels (52–144) require radar avoidance this chip doesn't
  implement.
- Added `tests/test_hal_real_wifi_c5_band.py`: verifies the sweep channel
  table's three groups don't overlap and concatenate in the expected order,
  that a 5GHz-style beacon frame (built with scapy, no DS Parameter Set IE)
  drives `sniff_beacons("c5", ...)` and `beacon_capture_session("c5", ...)`
  to report the slave's ground-truth channel rather than 0, and that
  `c5_set_channel()` sends the right `CH <n>` command for a 2.4GHz, a
  non-DFS 5GHz, and a DFS 5GHz channel alike. Run and passing
  (`FLINT_MOCK_HAL=1 pytest tests/test_hal_real_wifi_c5_band.py`).
- Did **not** verify: that Arduino-ESP32's bundled ESP-IDF version for the
  C5 actually exposes `esp_wifi_set_band_mode()`/`wifi_band_mode_t` (no
  compiler available to check this); the real behavior of `esp_wifi_80211_
  tx()` on 5GHz channels specifically (Espressif's docs describe its frame-
  type/precondition rules without calling out 5GHz behavior one way or the
  other).

For the Cardlab-v2 interop (continuous deauth/kick) and Grove-port-detection
amendments, additionally:

- `make lint` passes clean: ruff, mypy (`Success: no issues found in 360
  source files`), `lint-imports` (both contracts kept, including "hardware
  drivers stay below the HAL ports", which covers the new Grove GPIO code),
  and all five custom guards (`draw-guard`, `shell-override-guard`,
  `key-hint-guard`, `raw-color-guard`, `daemon-guard`). `i18n-check` exits 0
  with every new/changed string translated in ko_KR, pt_BR and zh_CN (0
  fuzzy, 100% coverage in all three; pt_BR's `untranslated.json` ratchet
  baseline shrank, never grew).
- `make test` (full suite, mock HAL): 4,462–4,565 passed depending on run
  (sandbox has 2 CPU cores), with exactly one failure across several runs:
  `tests/test_nexmon_toggle_helper.py::test_continuous_capture_output_
  cannot_extend_deadline`, an onboard-nexmon test unrelated to this ADR's
  code (asserts a real subprocess completes within a tight 5s wall-clock
  margin against a 5.5s timeout) that re-confirmed passing every time it was
  run in isolation or in a smaller file-scoped run. Already a known,
  documented flake under this sandbox's CPU contention before this session
  (see the "make c5 selectable" and subsequent commit messages, which
  independently hit and re-confirmed the same single test) — not a
  regression from this work.
- New test coverage added this round: `tests/test_hal_real_wifi_c5_grove.py`
  (11 cases: Grove GPIO ordering, rail power-down on every disconnect path
  including a rejected `SNIFF`/failed probe, USB path never touching Grove
  GPIO, no-`gpio`-configured refusal); `tests/test_wifi_manager_monitor_
  source.py` and `tests/test_wifi_iface_monitor_source.py` extended for the
  Settings "Link" slot, snapshot/render behavior and the `c5_link` cycle
  helpers; `tests/test_board_profile.py` extended for `GrovePins` presence
  per board.
- Still **not verified**, same caveat as the rest of this ADR: no real
  CardputerZero, ESP32-C5 slave, or Grove-connected module of any kind to
  test against. The GPIO sequencing, rail timing (`_GROVE_POWER_SETTLE_S`),
  mode-select/enable pin assignments, and the UART-port guess are all
  reasoned from the schematic and from GPS's own bench-confirmed `/dev/
  ttyS0` usage, not bench-confirmed for Grove specifically. No on-device run
  has been performed for any amendment in this ADR.

## On-hardware findings (2026-12-27, first real ESP32-C5 slave)

A user (Seeed Studio ESP32-C5, single native USB-Serial/JTAG port) brought up
the USB path end to end for the first time. The serial protocol, SNIFF/DEAUTH
behavior and all the capture tools worked over USB once three real,
previously-unverified problems were fixed (0.0.88):

1. **venv missing pyserial → silent "no slave" over USB.** flint runs from
   `/opt/flint/.venv` (created `--system-site-packages`, flint installed
   `--no-deps`), so pyserial must come from the `python3-serial` apt
   dependency. That dependency is already declared in all three `control*.in`
   files, but an install predating it — or a bare `dpkg -i` that does not
   resolve Depends — leaves pyserial unimportable, and `C5Link.open()`'s
   `ImportError` branch turns into a silently-swallowed `FlintHWUnavailableError`
   → "no slave". `packaging/postinst` now verifies `import serial` in the venv
   after install and best-effort `pip install pyserial` into it if missing
   (guarded, never fails the install; offline installs log a one-line apt
   hint). pyserial is pure Python, so no wheel-build / 600s-timeout risk.
2. **First PING after (re)open dropped → tools stuck on "no C5 answered" /
   dongle fallback.** On this chip's USB-Serial/JTAG CDC, the first PING right
   after the port is opened is intermittently lost; with tools closing the
   port in `deinit` and the next tool reopening it moments later, c5-capable
   tools would land on the error screen until a manual Retry. `C5Link._handshake()`
   now re-sends PING up to `_HANDSHAKE_ATTEMPTS` times with a short settle,
   draining stale replies between attempts so a late PONG can't be read as the
   next command's reply. Covered by `tests/test_hal_real_wifi_c5_handshake.py`.
3. **Deauth IFACE field defaulted to `eth0` under the c5 source.** The config
   screen listed system NICs and `resolve_monitor_iface()` fell back to the
   first one; the attack still routed correctly (`enter_monitor_mode()` ignores
   the name for the c5 source and returns the `"c5"` sentinel), but the field
   was misleading. `WifiDeauth._enter_config()` now shows `"c5"`/`"wlan0"` for
   the c5/onboard sources. Covered in `tests/test_wifi_deauth_tool.py`.

Grove remains unverified: the current firmware routes `Serial` to USB
(`ARDUINO_USB_CDC_ON_BOOT=1` + `ARDUINO_USB_MODE=1` on the single-USB board),
so it cannot also answer on the Grove UART pins without a dual-serial firmware
build — out of scope for these host-side fixes.

### Follow-up (0.0.89): opening the port reset the chip

After 0.0.88 the handshake retry was not enough: the Settings readiness check
reported the C5 as "detected", but every capture tool then failed with "no C5
slave answered", and the board's LED blinked off on each failed attempt. Root
cause: pyserial opens a port with DTR/RTS asserted by default, and on the
ESP32-C5's USB-Serial/JTAG controller asserting those lines resets the chip
(the same mechanism esptool uses to enter the bootloader). flint opens the port
twice in quick succession — `wifi_c5_ready()` opens+closes it, then
`wifi_c5_connect()` reopens it — so the reopen reset the board and the
handshake hit a rebooting chip. `_c5_link._open_port()` now creates the port
unopened, sets `dtr=False`/`rts=False`, then opens, so flint never resets the
C5 by talking to it. Covered by `tests/test_hal_real_wifi_c5_handshake.py::
test_open_port_does_not_assert_dtr_rts`. A short post-open settle
(`_POST_OPEN_SETTLE_S`) was added alongside the existing handshake retry.

### Follow-up (0.0.90): the real "no C5 answered" cause — concurrent opens

0.0.89's reset-on-open fix was correct but was not the cause of the tool
failures. On-hardware diagnosis (0.0.89, Seeed ESP32-C5) showed the transport
is fine: opening `C5Link` four times one-after-another all handshook (each ~2s,
the first PING after open is dropped and the retry catches it — as designed).
Yet Settings reported "detected" while every capture tool failed with "no C5
slave answered". Root cause: a capture tool's `init()` starts its
`MonitorSourceGate` probe (`wifi_c5_ready`) in one background thread and its
capture worker (`wifi_c5_connect`) in another at nearly the same moment (e.g.
`beacon_monitor.init()` → `gate.check()` then `_start_scan()`). `c5_connect()`
held `_c5_lock` for its open, but `c5_ready()` only held it for the
`self._c5 is not None` check and opened the probe *outside* the lock — so the
two opened the single `/dev/ttyACM0` concurrently, interleaved their PING/PONG
handshakes, and one failed. Fix: `c5_ready()` now holds `_c5_lock` for the whole
probe, so the readiness probe and the connect take turns on the port. Covered
by `tests/test_hal_real_wifi_c5_sniff_lifecycle.py::
test_c5_ready_and_connect_never_open_the_port_concurrently`. This also explains
why the fix was so hard to pin down from the UI: the standalone transport,
`flint-cli`-style sequential opens, and the single-probe Settings screen never
reproduced it — only the gate+worker race did.

### Follow-up (0.0.89): Deauth AP picker

`wifi_deauth` gained a "Scan" action on its setup screen that opens a picker
(the `SCAN` view) listing nearby APs from a short beacon sweep over the
configured monitor source — the same beacon-capture path Device Finder and
Beacon Monitor already use over the C5 — and fills in the target BSSID on
select, so the user no longer types the AP MAC. The scan is continuous (the
list updates live) and its monitor session is torn down before the attack
runs. The client picker was deliberately not built: a per-AP station list over
the C5 does not exist yet (the dongle path uses airodump-ng's CSV), and the
broadcast-to-all-clients default covers the common case.

### Follow-up (0.0.92): Beacon Spam is dongle-only; AP picker is now two-phase

**Beacon Spam gated to a real dongle.** `beacon_spam` drives `mdk4`, whose
`osdep` layer opens a real monitor-mode *netdev*. The C5 slave is a serial
link, not a netdev, so pointing mdk4 at it (or at the fallback first interface,
`eth0`) fails with "Starting OSDEP failed". There is no C5 beacon-spam path:
the firmware has no beacon-flood command, and host-driven per-frame TX over
921600-baud serial cannot approach mdk4's rate. So `beacon_spam` now uses the
dongle-only `MonitorGate` (like `karma`, `eapol_inject`, `evil_twin`), which
shows a clear "needs a USB dongle" screen for the c5/onboard sources and even
points to Settings for the C5 option, instead of the cryptic eth0/OSDEP error.
Its iface default now also comes from `resolve_monitor_iface` rather than the
first netdev. Covered by `tests/test_beacon_spam_tool.py`
(`test_blocked_when_no_monitor_dongle`, `test_not_blocked_when_dongle_present`).

**AP picker: live list → scan-then-list.** The `SCAN` picker added in 0.0.89
updated its list in real time, which was laggy (a per-frame table rebuild fought
the single C5 serial link, and the list reshuffled under the cursor). It now
runs in two phases: `scanning` plays a `RadarPulse` + `ProgressBar` with a live
"found N" count for `_SCAN_DURATION_S` (8 s) while the sweep collects quietly
(no table drawn), then `_finish_scan()` freezes the results (strongest RSSI
first) into the static, scrollable list to pick from. `OK`/**Skip** ends the
wait early; **Rescan** re-runs the sweep. This is the reference pattern for the
broader "scan → animation → list" rework of the live Wi-Fi scan tools (Device
Finder, Beacon Monitor, Probe Scan, MAC Tracker, Multi-SSID), to be rolled out
one tool at a time so each stays verifiable on hardware.

### Follow-up (0.0.93): C5 beacon spam (BSPAM), ported from Cardlab-v2

0.0.92 gated Beacon Spam to a real dongle because its mdk4 path can't drive the
serial C5. That was the stopgap; the real fix is to have the C5 beacon in its
own firmware, exactly as Nico's Cardlab-v2 C5 slave already does (`BSPAM5` in
`c5_slave/c5_slave.ino`). Replicated here:

- **Firmware (FW v4):** new `BSPAM <count>` command. The slave replies
  `OK BSPAM READY`, reads the next `<count>` lines as SSID names (each gets a
  random locally-administered BSSID), then injects a beacon per SSID round-robin
  across 2.4GHz channels {1,6,11}, hopping every 400ms, reporting `BEACON <n>`
  ~1/s, until `STOP`. `build_beacon()` mirrors Cardlab's `buildBeacon5()`.
  Cardlab's version was 5GHz-only (it ran alongside the Cardputer's own 2.4GHz
  radio); here the C5 is the only radio, so it spams 2.4GHz.
- **Link (`_c5_link.py`):** `start_beacon_spam(ssids)` sends BSPAM, streams the
  names (no per-name reply), waits for `OK BSPAM GO`; `BEACON <n>` is routed to
  a latest-value slot like the DEAUTH heartbeat (`_is_beacon_heartbeat`).
- **HAL:** `wifi_c5_start_beacon_spam` / `wifi_c5_beacon_count` /
  `wifi_c5_stop_beacon_spam` (base, composite, ports, real, mock).
- **Tool (`beacon_spam.py`):** dropped the dongle-only `MonitorGate` for the
  per-source `MonitorSourceGate`; worker routes c5 → firmware BSPAM,
  dongle → mdk4, onboard → unsupported (mirrors wifi_deauth). SSID list is
  shared between the two paths (`_build_ssid_names`).

Covered by `tests/test_hal_c5_beacon_spam.py` and the c5/onboard cases in
`tests/test_beacon_spam_tool.py`. Not yet verified on hardware — the firmware
needs flashing (FW v4).

### Follow-up (0.0.94): scan-phase rollout to the discovery tools

The live-updating scan screens (a ScrollableTable/ListMenuScreen rebuilt every
frame while the capture worker mutated the backing dict) were laggy and
reshuffled under the cursor. Extracted the Deauth picker's two-phase pattern
into `flint/ui/scan_phase.py` (`ScanPhase`: idle→scanning→results, with a
RadarPulse + ProgressBar + live count scanning screen) and applied it to the
four discovery tools:

- **Beacon Monitor**, **Probe Scan**, **Multi-SSID Tracker**: sweep →
  freeze a sorted/static list → Rescan. Their workers stop at freeze; the
  per-probe/per-beacon table rebuild is gone (built once in `_freeze*`).
- **Device Finder**: only the *networks* view freezes (snapshot for display);
  the worker keeps running because Hunt and the client list read its live data.
  Networks view gains a third slot, Rescan.

MAC Tracker is deliberately left for a later pass: per the user it should scan →
list → pick one AP → track that one live (a different flow from freeze-to-list).
Covered by `tests/test_scan_phase.py` and the scan-phase cases added to each
tool's test file.

### Follow-up (0.0.95): adaptive scan window

The fixed 8s ScanPhase window could end before the channel hop had visited every
channel, so a sweep sometimes missed networks (reported on hardware). ScanPhase
is now adaptive: `tick(found_count)` keeps the sweep running while the result
count climbs and ends it only once the count has been steady for
`quiet_period_s` (past `min_duration_s`), or at a `max_duration_s` safety cap —
whichever comes first. The quiet period (8s) comfortably exceeds one full 2.4GHz
channel pass so it won't stop mid-pass just before a channel that has a network.
The four tools pass their live count into tick() (len of beacons / probes /
aps). The scanning progress bar now reflects "settling" (fills during quiet,
dips when a new result resets the quiet timer) rather than a fixed countdown.
OK/Skip still ends early. Covered by the rewritten `tests/test_scan_phase.py`.

### Follow-up (0.0.96): on-device C5 Flasher + firmware in-repo

To make C5 firmware updates painless (no PC/PlatformIO), the firmware source now
lives in the flint repo at `firmware/c5-slave/` and a new System tool,
`tools/system/c5_flasher.py`, flashes it over USB from the Cardputer itself:

- Detection: `wifi_c5_flash_ports()` (HAL) lists Espressif USB-Serial/JTAG
  devices (VID 0x303A), falling back to /dev/ttyACM*.
- Flashing: a plain `python -m esptool --chip esp32c5 --port <p> write_flash
  0x0 <bin>` via sys_spawn, with a progress bar parsed from esptool's "(NN %)".
  The tool disconnects the C5 monitor link first to free the port, and ignores
  keys mid-flash so a write can't be interrupted. esptool is added as a dep
  (pyproject + a guarded postinst venv install).
- Firmware image: a single merged `.bin` flashed at 0x0, built by
  `.github/workflows/build-c5-firmware.yml` (and release.yml) using pioarduino +
  `esptool merge_bin` (offsets from PlatformIO's flash_args when present), landed
  at `flint/resources/c5-slave.bin` (gitignored; bundled into the .deb via the
  existing `cp -r flint`). If absent, the flasher flashes a user-dropped
  `~/c5-slave.bin` or `/boot/c5-slave.bin` instead.

Covered by `tests/test_c5_flasher.py`.
