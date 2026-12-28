"""Serial transport for the ESP32-C5 slave dongle.

This talks the line-based protocol implemented by the `c5-slave` firmware
(a separate PlatformIO project — see docs/c5-slave-protocol.md for the full
spec). It is deliberately a thin, dumb transport: all the Wi-Fi-specific
packet dissection lives in flint/hal/real/wifi.py, next to the existing USB
dongle code it mirrors.

Not covered yet (see docs/c5-slave-protocol.md "Known limitations"):
auto-discovery beyond the fixed candidate list below, firmware version
negotiation, and anything beyond one slave at a time.
"""
from __future__ import annotations

import glob
import queue
import threading
import time

from flint.core.errors import FlintHWUnavailableError

_BAUD = 921600
_COMMAND_TIMEOUT_S = 3.0
# After the SSID names are streamed, the firmware replies "OK BSPAM GO <n>"
# once they're all in. Allow a little longer than a normal command: a big list
# takes a moment to send and ingest over the serial link.
_BSPAM_GO_TIMEOUT_S = 5.0

# Handshake is retried, not one-shot: on the ESP32-C5's USB-Serial/JTAG CDC
# the very first PING right after the port is (re)opened can be dropped,
# especially during rapid tool-to-tool handoff on the single serial link —
# one tool closes the port in its deinit and the next reopens it a moment
# later (hardware-confirmed 2026-12-27: beacon_monitor / mac_tracker would
# intermittently report "no C5 slave answered" and the c5-capable tools' gate
# would fall back to the "needs a dongle" screen, all cleared by a manual
# Retry). Re-sending PING a few times with a short settle makes the open
# robust so the user never has to hit Retry themselves.
_HANDSHAKE_ATTEMPTS = 4
_HANDSHAKE_PING_TIMEOUT_S = 1.0
_HANDSHAKE_RETRY_DELAY_S = 0.25
# Let the chip settle after the port is opened before the first PING.
_POST_OPEN_SETTLE_S = 0.15

# Tried in order when no port is configured explicitly. USB-CDC ACM
# (most ESP32-C5 boards) shows up as ttyACM*; a handful of boards' USB
# bridges instead enumerate as ttyUSB*.
_CANDIDATE_PORT_GLOBS = ("/dev/ttyACM*", "/dev/ttyUSB*")


def _candidate_ports() -> list[str]:
    ports: list[str] = []
    for pattern in _CANDIDATE_PORT_GLOBS:
        ports.extend(sorted(glob.glob(pattern)))
    return ports


def _open_port(serial_mod, port: str):
    """Open the serial port WITHOUT resetting the ESP32-C5.

    The C5's USB-Serial/JTAG controller resets the chip whenever the serial
    control lines DTR/RTS are asserted — that is exactly how esptool drops the
    chip into its bootloader. flint opens this port more than once in quick
    succession: a readiness probe (wifi_c5_ready) opens and closes it, then the
    capture tool reopens it a moment later (wifi_c5_connect). With pyserial's
    default (DTR/RTS asserted on open) every reopen reset the board — so the
    reopen's handshake hit a chip that was still rebooting and failed with
    "no C5 slave answered", and the board's LED blinked off each time
    (hardware-confirmed 2026-12-27 on a Seeed XIAO ESP32-C5: the Settings
    readiness check showed "detected", but every capture tool then errored).

    Setting dtr/rts False on the *unopened* port makes them be applied at open
    with no asserting pulse, so opening never resets the chip.
    """
    ser = serial_mod.Serial()
    ser.port = port
    ser.baudrate = _BAUD
    ser.timeout = 0.2
    try:
        ser.dtr = False
        ser.rts = False
    except (OSError, ValueError):
        # A platform (or a mock) that can't set these before open: fall back
        # to a default open rather than failing to connect at all.
        pass
    ser.open()
    return ser


class C5Link:
    """One open connection to a C5 slave. Not thread-safe to use from two
    threads at once for *commands* (PING/CH/SNIFF/...) — only one command
    is ever in flight at a time in this codebase (guarded by _LOCK in
    RealWifiHAL) — but the packet queue is safe to drain from a different
    thread than the one sending commands.
    """

    def __init__(self, serial_obj, port_name: str) -> None:
        self._serial = serial_obj
        self.port_name = port_name
        self._packets: "queue.Queue[dict]" = queue.Queue(maxsize=4096)
        self._replies: "queue.Queue[str]" = queue.Queue()
        # Continuous DEAUTH (see cmd_deauth's "count 0" mode in the
        # firmware): once started, the firmware sends an unsolicited
        # "DEAUTH <n>" heartbeat line roughly once a second, with no
        # request behind it and no terminator. Those must never land in
        # _replies above — if one sat there, a later, unrelated command
        # (e.g. STOP) would read that stale heartbeat back instead of its
        # own real reply. So the reader thread below routes lines matching
        # that shape into this single latest-value slot instead; nothing
        # here needs a queue of every tick, just the most recent count.
        self._deauth_lock = threading.Lock()
        self._deauth_count: "int | None" = None
        # Beacon spam reports an unsolicited "BEACON <n>" running-total line the
        # same way DEAUTH does; it gets the same latest-value-slot treatment so
        # it never pollutes _replies. (See _is_beacon_heartbeat below.)
        self._beacon_lock = threading.Lock()
        self._beacon_count: "int | None" = None
        # Raw-console mode (see open(raw_console=True)): used by the C5 Slave
        # tool, which drives the CardLab c5_slave firmware with its own command
        # set (SCAN5 / SNIFF5 / DEAUTH5 / ...). CardLab streams free-form result
        # lines (NET ..., DEV ..., OK ..., ERR ..., CRED ...) that don't fit
        # flint's PKT/heartbeat/one-reply routing, so in this mode the reader
        # funnels EVERY decoded line into this one queue for the tool to drain
        # and display verbatim. Handshake still runs with normal routing first
        # (PING/PONG via _replies), then this flips on.
        self._console_lines: "queue.Queue[str]" = queue.Queue(maxsize=4096)
        self._raw_console = False
        self._stop = threading.Event()
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    # -- lifecycle --------------------------------------------------------

    @classmethod
    def open(cls, port: "str | None" = None, raw_console: bool = False) -> "C5Link":
        try:
            import serial  # pyserial
        except ImportError as exc:
            raise FlintHWUnavailableError(
                "pyserial is not installed — required for the ESP32-C5 slave"
            ) from exc

        ports = [port] if port else _candidate_ports()
        if not ports:
            raise FlintHWUnavailableError("no USB-serial port found for a C5 slave")

        last_error: "Exception | None" = None
        for candidate in ports:
            try:
                ser = _open_port(serial, candidate)
            except Exception as exc:  # port busy, permissions, unplugged mid-scan, ...
                last_error = exc
                continue
            link = cls(ser, candidate)
            try:
                link._handshake()
            except Exception as exc:
                last_error = exc
                link.close()
                continue
            # Handshake done with normal routing; from here the C5 Slave tool
            # wants every line verbatim (see _console_lines).
            link._raw_console = raw_console
            return link

        raise FlintHWUnavailableError(
            f"no C5 slave answered on {ports}" + (f" ({last_error})" if last_error else "")
        )

    def _handshake(self) -> None:
        # The firmware also sends an unsolicited "READY ..." line right
        # after boot/reset; a fresh pyserial open can race it (missed
        # entirely, or swallowed as the first reply below). PING is the
        # reliable handshake either way.
        #
        # Retried, not one-shot (see _HANDSHAKE_ATTEMPTS above). Each attempt
        # drains any reply left by a previous attempt first, so a late PONG
        # from an earlier PING can't be mistaken for — or left queued ahead
        # of — the reply to the next real command (e.g. c5_connect's
        # "SNIFF 1"); a successful handshake drains once more after a brief
        # settle for the same reason.
        time.sleep(_POST_OPEN_SETTLE_S)  # let the CDC port settle after open
        last_detail = "no reply from C5 slave"
        for attempt in range(_HANDSHAKE_ATTEMPTS):
            self._drain_replies()
            try:
                reply = self.command("PING", timeout=_HANDSHAKE_PING_TIMEOUT_S)
            except FlintHWUnavailableError as exc:
                last_detail = str(exc)
                reply = ""
            if reply.startswith("PONG"):
                time.sleep(_HANDSHAKE_RETRY_DELAY_S)
                self._drain_replies()
                return
            if reply:
                last_detail = f"unexpected handshake reply: {reply!r}"
            if attempt + 1 < _HANDSHAKE_ATTEMPTS:
                time.sleep(_HANDSHAKE_RETRY_DELAY_S)
        raise FlintHWUnavailableError(last_detail)

    def _drain_replies(self) -> None:
        """Discard any queued command replies (e.g. a late PONG from a prior
        handshake attempt) so the next command reads only its own reply."""
        while True:
            try:
                self._replies.get_nowait()
            except queue.Empty:
                return

    def close(self) -> None:
        self._stop.set()
        try:
            self._serial.close()
        except Exception:
            pass
        if self._reader.is_alive() and threading.current_thread() is not self._reader:
            self._reader.join(timeout=1.0)

    # -- commands -----------------------------------------------------------

    def command(self, line: str, timeout: float = _COMMAND_TIMEOUT_S) -> str:
        """Send one command line and return the firmware's one-line reply
        (OK ..., ERR ..., PONG ..., or STATUS ...). Raises
        FlintHWUnavailableError on a serial-level failure or timeout.

        `PKT ...` lines are never returned here — the reader thread routes
        those to the packet queue instead (see pop_packet()).
        """
        try:
            self._serial.write((line.strip() + "\n").encode("ascii", errors="replace"))
        except Exception as exc:
            raise FlintHWUnavailableError(f"write to {self.port_name} failed: {exc}") from exc

        try:
            return self._replies.get(timeout=timeout)
        except queue.Empty:
            raise FlintHWUnavailableError(
                f"no reply from C5 slave on {self.port_name} to {line!r}"
            ) from None

    # -- packets --------------------------------------------------------------

    def pop_packet(self, timeout: "float | None") -> "dict | None":
        """Return the next captured frame as {"channel", "rssi", "data"} (data
        is raw bytes), or None if nothing arrived within `timeout` seconds."""
        try:
            return self._packets.get(timeout=timeout)
        except queue.Empty:
            return None

    def drain_packets(self) -> None:
        while True:
            try:
                self._packets.get_nowait()
            except queue.Empty:
                return

    # -- continuous deauth --------------------------------------------------

    def reset_deauth_count(self) -> None:
        """Call right before starting a new continuous DEAUTH, so a stale
        heartbeat left over from a previous run can't be mistaken for an
        update from this one."""
        with self._deauth_lock:
            self._deauth_count = None

    def latest_deauth_count(self) -> "int | None":
        """The most recent running-total reported by an active continuous
        DEAUTH, or None if no heartbeat has arrived yet (e.g. the very first
        moment after starting one)."""
        with self._deauth_lock:
            return self._deauth_count

    # -- beacon spam --------------------------------------------------------

    def reset_beacon_count(self) -> None:
        """Clear any stale BEACON heartbeat before starting a new spam run."""
        with self._beacon_lock:
            self._beacon_count = None

    def latest_beacon_count(self) -> "int | None":
        """Most recent BEACON running-total, or None if none has arrived yet."""
        with self._beacon_lock:
            return self._beacon_count

    def start_beacon_spam(self, ssids: "list[str]") -> None:
        """Run beacon spam on the C5: "BSPAM <count>", then stream the SSID
        names (one per line), then wait for the firmware's "OK BSPAM GO <n>".

        The firmware sends no per-name reply — only "OK BSPAM READY" up front
        and "OK BSPAM GO <n>" once every expected name is in — so the names are
        written straight to the port and the GO line is read from the reply
        queue afterwards. Raises FlintHWUnavailableError if the firmware
        rejects the command or never confirms the start."""
        names = _clean_bspam_names(ssids)
        if not names:
            raise FlintHWUnavailableError("beacon spam needs at least one SSID name")
        self.reset_beacon_count()
        reply = self.command(f"BSPAM {len(names)}")
        if not reply.startswith("OK BSPAM READY"):
            raise FlintHWUnavailableError(f"C5 slave rejected BSPAM: {reply}")
        for name in names:
            self._write_line(name)
        try:
            go = self._replies.get(timeout=_BSPAM_GO_TIMEOUT_S)
        except queue.Empty:
            raise FlintHWUnavailableError(
                "C5 slave did not confirm beacon spam start (no OK BSPAM GO)"
            ) from None
        if not go.startswith("OK BSPAM GO"):
            raise FlintHWUnavailableError(f"C5 slave did not start beacon spam: {go}")

    def _write_line(self, line: str) -> None:
        """Write one line to the port with no reply wait (used for the BSPAM
        SSID stream, which the firmware answers only once at the end)."""
        try:
            self._serial.write((line.strip() + "\n").encode("ascii", errors="replace"))
        except Exception as exc:
            raise FlintHWUnavailableError(
                f"write to {self.port_name} failed: {exc}"
            ) from exc

    # -- raw CardLab console ------------------------------------------------

    def console_write(self, line: str) -> None:
        """Send one CardLab command line (SCAN5, DEAUTH5 ..., STOP, ...). No
        reply is waited for here — the firmware's answer and any streamed
        result lines arrive asynchronously and are read with console_read()."""
        self._write_line(line)

    def console_read(self, timeout: float = 0.3, max_lines: int = 300) -> "list[str]":
        """Return up to `max_lines` output lines from the CardLab slave. Blocks
        up to `timeout` seconds for the first line, then drains whatever else
        has already arrived without blocking. Empty list if nothing came."""
        out: "list[str]" = []
        try:
            out.append(self._console_lines.get(timeout=timeout))
        except queue.Empty:
            return out
        while len(out) < max_lines:
            try:
                out.append(self._console_lines.get_nowait())
            except queue.Empty:
                break
        return out

    # -- internals --------------------------------------------------------

    def _read_loop(self) -> None:
        buf = b""
        while not self._stop.is_set():
            try:
                chunk = self._serial.read(4096)
            except Exception:
                return
            if not chunk:
                continue
            buf += chunk
            while b"\n" in buf:
                raw_line, buf = buf.split(b"\n", 1)
                line = raw_line.decode("ascii", errors="replace").strip("\r").strip()
                if not line:
                    continue
                if self._raw_console:
                    # CardLab console mode: every line goes to the tool verbatim
                    # (results, OK/ERR, CRED, heartbeats — all of it). Drop the
                    # oldest on overflow so a flood never blocks the reader.
                    try:
                        self._console_lines.put_nowait(line)
                    except queue.Full:
                        try:
                            self._console_lines.get_nowait()
                            self._console_lines.put_nowait(line)
                        except queue.Empty:
                            pass
                    continue
                if line.startswith("PKT "):
                    pkt = _parse_pkt_line(line)
                    if pkt is not None:
                        try:
                            self._packets.put_nowait(pkt)
                        except queue.Full:
                            pass  # back-pressure: drop rather than block the reader
                elif line.startswith("READY"):
                    continue  # unsolicited boot banner, not a reply to anything
                elif _is_deauth_heartbeat(line):
                    with self._deauth_lock:
                        self._deauth_count = int(line.split(" ", 1)[1])
                elif _is_beacon_heartbeat(line):
                    with self._beacon_lock:
                        self._beacon_count = int(line.split(" ", 1)[1])
                else:
                    self._replies.put(line)


def _is_deauth_heartbeat(line: str) -> bool:
    """True for an unsolicited "DEAUTH <n>" running-total line (digits only
    after the space) from a continuous DEAUTH — but NOT for "DEAUTH START"
    or any other "DEAUTH ..." reply that's a direct, one-time answer to a
    command, which must still go to _replies like every other reply."""
    if not line.startswith("DEAUTH "):
        return False
    return line[len("DEAUTH "):].strip().isdigit()


def _is_beacon_heartbeat(line: str) -> bool:
    """True for an unsolicited "BEACON <n>" running-total line (digits only
    after the space) from a running beacon spam — but NOT for "OK BSPAM ..."
    replies, which are direct answers to a command and must go to _replies."""
    if not line.startswith("BEACON "):
        return False
    return line[len("BEACON "):].strip().isdigit()


# SSIDs are at most 32 bytes and can't contain a newline (the wire protocol is
# line-based). Drop blanks, strip CR/LF, and truncate; the firmware also caps
# at MAX_BSPAM_NAMES, so keep the list within that.
_MAX_BSPAM_NAMES = 64


def _clean_bspam_names(ssids: "list[str]") -> "list[str]":
    out: "list[str]" = []
    for raw in ssids:
        name = str(raw).replace("\r", "").replace("\n", "").strip()
        if not name:
            continue
        out.append(name[:32])
        if len(out) >= _MAX_BSPAM_NAMES:
            break
    return out


def _parse_pkt_line(line: str) -> "dict | None":
    # "PKT <channel> <rssi> <len> <hexbytes>"
    parts = line.split(" ", 4)
    if len(parts) != 5:
        return None
    try:
        channel = int(parts[1])
        rssi = int(parts[2])
        declared_len = int(parts[3])
        data = bytes.fromhex(parts[4])
    except ValueError:
        return None
    if len(data) != declared_len:
        # Truncated/garbled line (e.g. a USB hiccup) — better to drop the
        # frame than hand a mis-sized buffer to Dot11().
        return None
    return {"channel": channel, "rssi": rssi, "data": data}
