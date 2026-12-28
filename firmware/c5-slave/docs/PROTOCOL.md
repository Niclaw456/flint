# C5 Slave serial protocol (v1)

This is the "language" the ESP32-C5 firmware (`src/main.cpp`) speaks over its
USB-serial connection. It exists so that, later, Flint (or anything else) on
the CardputerZero side can be taught to talk to the dongle. **That host-side
code does not exist yet** — this document is the spec for writing it.

## Connection

- Baud rate: **921600** (matches `platformio.ini`). Both ends must agree.
- Every message, both directions, is one line of plain ASCII text ending in
  `\n` (a normal newline).
- The firmware ignores blank lines and unknown commands (it replies
  `ERR unknown command: <word>` so you can tell something was misspelled).

## Commands you send to the board

| Command | Example | What it does |
|---|---|---|
| `PING` | `PING` | Health check. |
| `STATUS` | `STATUS` | Ask for the board's current state. |
| `CH <n>` | `CH 6` or `CH 149` | Switch the radio to channel `n`: either a 2.4GHz channel (1–13) or a real 5GHz channel (36, 40, 44, 48, 149, 153, 157, 161, 165, or one of the "DFS" channels 52–144 — see note below). The radio can only use one band at a time, but you don't need a separate command to switch bands: asking for any 5GHz channel number switches it there automatically, and asking for a 2.4GHz one switches back. Any other number is rejected with `ERR`. |
| `SNIFF <0 or 1>` | `SNIFF 1` | Turn promiscuous-mode packet capture on/off. |
| `DEAUTH <bssid> <client> [count]` | `DEAUTH aa:bb:cc:dd:ee:ff 11:22:33:44:55:66 20` | Send `count` (default 10, max 200) rounds of deauthentication frames between the given access point and client MAC addresses, in both directions, then reply once. **`count` of exactly `0` means something different: continuous mode.** Instead of a fixed burst, the board starts flooding deauth frames in the background, replies immediately with `OK DEAUTH START`, and then sends a running-total line (`DEAUTH <n>`, see below) about once a second until a `STOP` command arrives. `client` can be `ff:ff:ff:ff:ff:ff` for "every client" (broadcast) or one real client's MAC for a targeted flood — this is the one `DEAUTH` command either way, not two separate commands. |
| `BSPAM <count>` | `BSPAM 14` | Beacon spam. The board replies `OK BSPAM READY`, then reads the **next `<count>` lines as SSID names** (one name per line, up to 64, each truncated to 32 bytes). Once every expected name is in, it gives each its own random BSSID and starts broadcasting a fake-network beacon for each in turn, hopping across 2.4GHz channels 1/6/11, and replies `OK BSPAM GO <n>`. It then sends a running total (`BEACON <n>`, see below) about once a second until a `STOP` arrives. (Ported from the Cardlab-v2 C5 slave's `BSPAM5`; there it ran 5GHz-only alongside the Cardputer's own 2.4GHz radio — here the C5 is the only radio, so it spams 2.4GHz.) |
| `STOP` | `STOP` | Cancels a continuous `DEAUTH` **or `BSPAM`** (see above). Always replies `OK STOP`, even if nothing was running — safe to send speculatively. |
| `TX <hexbytes>` | `TX 08410000ffffffffffff...` | Send one raw 802.11 frame you've already built yourself, given as hex bytes (same hex format as `PKT`'s own frame data, no `0x`, no spaces, **no RadioTap header** — just the real over-the-air frame, header through body). Lets a program driving this board (not just you, typing) send any frame it can construct, not only the one built-in `DEAUTH` shape — for example, forcing a Wi-Fi handshake to restart. Must be 10–400 bytes once decoded. |

MAC addresses are always written like `aa:bb:cc:dd:ee:ff`, lowercase or
uppercase, colon-separated.

### A note on 5GHz "DFS" channels (52–144)

Some 5GHz channels (52–144, split into chunks real Wi-Fi gear calls "UNII-2"
and "UNII-2-Extended") share spectrum with weather and military radar. Real
Wi-Fi equipment is legally required to listen for radar on one of these
channels for a while (a "Channel Availability Check", often a minute or more)
*before* it's allowed to transmit there, and must stop immediately if radar
shows up afterward. The ESP32-C5 doesn't implement this radar check, so this
firmware **will tune to and listen (`SNIFF`) on a DFS channel just fine, but
refuses to transmit there** — `DEAUTH` and `TX` both reply with an `ERR` if
you're currently tuned to one. Switch to a non-DFS channel (any 2.4GHz
channel, or 5GHz 36/40/44/48/149/153/157/161/165) first if you need to
transmit. Plain listening isn't restricted by DFS rules, so there's no
similar restriction on `SNIFF` or `CH` itself.

## Replies the board sends back

| Reply | Meaning |
|---|---|
| `READY C5SLAVE v<N>` | Sent once, right after power-on/reset, once the firmware is ready for commands. `<N>` is `FW_VERSION` in `src/main.cpp` — bump and check this after every reflash to confirm the new build actually made it onto the chip. |
| `PONG C5SLAVE v<N>` | Reply to `PING`. Same `<N>` as above. |
| `STATUS chip=ESP32-C5 mac=<mac> band=<2G\|5G> channel=<n> dfs=<0\|1> sniffing=<0\|1> uptime_ms=<n>` | Reply to `STATUS`. `dfs=1` means the current channel is one of the DFS channels above (transmit commands will be refused). |
| `OK CH <n>` | Channel changed successfully. |
| `OK SNIFF <0\|1>` | Sniff mode toggled successfully. |
| `OK DEAUTH <count>` | A finite deauth burst (`count` > 0) finished. |
| `OK DEAUTH START` | A continuous deauth (`count` was `0`) started. |
| `DEAUTH <n>` | Running-total heartbeat for a continuous deauth, sent unsolicited about once a second — **not a reply to anything**, so a host reading replies one-at-a-time must not treat this as the answer to its next command (see flint's own `_c5_link.py` for how it tells the two apart: a reply line that's just `DEAUTH` followed by digits is a heartbeat; `OK DEAUTH ...`/`ERR DEAUTH ...` are real replies). |
| `OK BSPAM READY` | Reply to `BSPAM <count>` — the board is now waiting for the `<count>` SSID-name lines. |
| `OK BSPAM GO <n>` | All `<n>` names are in and beacon spam has started. |
| `BEACON <n>` | Running-total heartbeat for beacon spam, sent unsolicited about once a second — like `DEAUTH <n>`, **not a reply to anything** (a bare `BEACON` followed by digits is the heartbeat; `OK BSPAM ...` are real replies). |
| `OK STOP` | Reply to `STOP` — always this, whether or not anything was actually running. |
| `OK TX <bytes>` | The raw frame from `TX` was handed to the radio (`<bytes>` is how many bytes were sent). This confirms the radio accepted it for transmission, not that any device actually received it. |
| `ERR <message>` | Something was wrong with the last command (bad MAC, bad channel, bad TX hex/length, etc). The board keeps running normally. |
| `PKT <channel> <rssi> <len> <hexbytes>` | One captured 802.11 frame, **only while `SNIFF 1` is active**. See below. |

## The `PKT` line, in detail

```
PKT 6 -54 112 0008...
    │  │   │   └─ the raw Wi-Fi frame's bytes, as hex (2 hex digits per
    │  │   │      byte, no spaces, no 0x). This is EXACTLY what the radio
    │  │   │      heard — same bytes you'd see in Wireshark, minus the
    │  │   │      4-byte checksum at the end (the chip already strips it).
    │  │   └─ how many bytes are in that hex string (112 bytes here)
    │  └─ signal strength in dBm (bigger/closer to 0 = stronger signal)
    └─ which Wi-Fi channel the board was listening on when it heard this
```

A frame longer than 400 bytes is cut short at 400 bytes (`MAX_CAPTURED_BYTES`
in `src/main.cpp`) rather than skipped — you still get the start of it
(enough for headers; some large data frames' tail is lost). Raise that
constant and reflash if you need full frames.

## Known limitations (be upfront about these before building on top)

- **One radio, one channel at a time.** Like virtually all single-radio Wi-Fi
  chips, the board can only listen to (or inject on) one channel at once.
  There's no automatic channel-hopping built in yet — whoever is driving it
  (eventually, Flint) has to send `CH <n>` itself on a timer if it wants to
  scan multiple channels, the same way Flint's existing "onboard" monitor
  source already does its own channel sweep.
- **No encryption/handshake smarts.** This firmware just forwards raw frames
  and sends raw deauth frames. It doesn't parse handshakes, decode anything,
  or rate-limit itself — all of that belongs on the host side (or in a later
  version of this firmware), same as a real USB Wi-Fi adapter leaves that
  work to the host's software (airodump-ng, etc.) rather than the adapter.
- **Untested on real Flint code.** This firmware has been written to a clear
  spec and should work standalone against a serial terminal, but no code in
  the `flintdevices/flint` repository talks to it yet — see "Next steps"
  below.
- **No country-code / regulatory-domain handling.** Beyond refusing to
  transmit on DFS channels (see above), this firmware has no concept of
  "what channels and power levels are legal where I am" — that's normally
  something you tell a Wi-Fi chip (a country code) and it enforces for you.
  You are responsible for only using this on channels and at power levels
  legal in your own country.
- **Never actually built or flashed.** Every change to this file has been
  checked for obviously broken syntax (balanced braces/parens) but has not
  been compiled with a real ESP-IDF/PlatformIO toolchain or run on real
  ESP32-C5 hardware. The 5GHz band-switching code in particular (adding
  `esp_wifi_set_band_mode()` calls) is new, unverified ESP-IDF API usage —
  it matches Espressif's own documentation, but "matches the docs" and
  "actually works on this board" are not the same thing until someone
  tries it.

## Status update

Everything in this file through v1 has since been built and is working in
the `flintdevices/flint` repository (the "Next steps" list right below is
historical at this point — kept for the record, not as a live TODO). Two
things worth knowing if you're reading this file fresh:

- **`SNIFF`'s own bug, found on real hardware:** the host-side code
  originally never actually sent `SNIFF 1` at all — every capture tool
  "scanned" forever and found nothing, on both bands, because
  `esp_wifi_set_promiscuous()` was simply never being turned on. Fixed in
  flint's `c5_connect()`/`c5_disconnect()` (brackets `SNIFF 1`/`SNIFF 0`
  around the whole connection, not per capture window) — see ADR-0043's
  "Amendment: real hardware found the capture path never actually
  captured" in the flint repo for the full story, plus the firmware
  robustness fixes (`esp_wifi_set_ps`, the initial band mode, and the
  `ieee80211_raw_frame_sanity_check` override) that came out of diffing
  this firmware against a working sibling project's C5 slave.
- **This firmware is deliberately staying on flint's own raw-packet-
  forwarding protocol**, not switching to match that sibling project's very
  different, task-specific command set (one-shot scans, structured
  device/SSID reports, on-chip attacks with a heartbeat, no raw-packet mode
  at all) — the two are incompatible at the wire level, and flint's
  existing capture tools depend on raw packets. Instead, this firmware's
  own command set is growing to cover equivalent capabilities on top of the
  same raw-packet foundation (continuous `DEAUTH`, documented above, is the
  first of these) — see the same ADR's "Amendment: Cardlab-v2 interop —
  'keep both', not a protocol replacement" for the reasoning.

## Next steps (not done in this delivery)

To actually make Flint recognize this as a Wi-Fi "dongle" option, someone
needs to, inside the `flint` repository:

1. Add a new `monitor_source` value (next to today's `"dongle"` and
   `"onboard"`) — e.g. `"c5"` — in `flint/core/prefs.py`.
2. Write a small Python module that opens the serial port (the `pyserial`
   library), sends these commands, and turns `PKT` lines back into whatever
   shape `tools/wifi/device_finder.py` and friends already expect (today
   they read airodump-ng's CSV output — see `tools/wifi/_airodump.py` — so
   either write a tiny CSV-like adapter, or add a new, parallel code path).
3. Wire `enter_monitor_mode()` / `exit_monitor_mode()` /
   `monitor_source_ready()` in `tools/wifi/_iface.py` to handle the new
   `"c5"` source the same way they already branch on `"onboard"` vs. the
   USB-dongle default.
4. Add the new option to the Monitor Setup settings screen and to the
   "supported adapters" messages in `flint/ui/monitor_unavailable.py`.
5. Per this repo's own contributing rules, write a short ADR
   (`adr/architecture/00XX-...md`) describing this new monitor source before
   merging, since it's a new HAL-level capability.

That's real, separate work — happy to do it once this firmware has been
flashed and tried against a real board, so the protocol above can be
corrected against reality first instead of guessed twice.
