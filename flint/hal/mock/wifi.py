import random
import time
from contextlib import contextmanager
from typing import Any, Callable, Iterator

from flint.core.errors import FlintHWUnavailableError
from flint.hal.ports import WifiPort

_MOCK_PWNAGOTCHI_PEERS: list[dict[str, Any]] = [
    {"name": "alpha",   "face": "(^-^)",  "pwnd_tot": 42,  "pwnd_run": 3,  "uptime": 3600, "version": "1.8.4", "rssi": -55, "bssid": "de:ad:be:ef:de:01"},
    {"name": "beta",    "face": "(>_<)",  "pwnd_tot": 137, "pwnd_run": 11, "uptime": 7200, "version": "1.8.5", "rssi": -68, "bssid": "de:ad:be:ef:de:02"},
    {"name": "gamma",   "face": "(o_O)",  "pwnd_tot": 8,   "pwnd_run": 0,  "uptime": 600,  "version": "1.8.4", "rssi": -72, "bssid": "de:ad:be:ef:de:03"},
]


_MOCK_APS: list[dict[str, Any]] = [
    {"ssid": "FlintLab",      "bssid": "AA:BB:CC:DD:EE:01", "rssi": -45, "channel": 6,  "security": "WPA2"},
    {"ssid": "GuestNetwork",  "bssid": "AA:BB:CC:DD:EE:02", "rssi": -62, "channel": 1,  "security": "WPA2"},
    {"ssid": "NETGEAR-5G",    "bssid": "AA:BB:CC:DD:EE:03", "rssi": -71, "channel": 36, "security": "WPA3"},
    {"ssid": "xfinitywifi",   "bssid": "AA:BB:CC:DD:EE:04", "rssi": -80, "channel": 11, "security": "OPEN"},
    {"ssid": "TP-Link_2EF0",  "bssid": "AA:BB:CC:DD:EE:05", "rssi": -55, "channel": 6,  "security": "WPA2"},
    {"ssid": "Linksys00435",  "bssid": "AA:BB:CC:DD:EE:06", "rssi": -68, "channel": 11, "security": "WPA"},
    {"ssid": "FBI_Surveillance_Van_4", "bssid": "AA:BB:CC:DD:EE:07", "rssi": -72, "channel": 3, "security": "WPA2"},
    {"ssid": "HiddenNet",     "bssid": "AA:BB:CC:DD:EE:08", "rssi": -88, "channel": 9,  "security": "WEP"},
]


class MockWifiHAL(WifiPort):
    def __init__(self) -> None:
        self._enabled: bool = True
        self._connected_ssid: str | None = None
        self._iface_modes: dict[str, str] = {"wlan1": "managed", "wlan2": "monitor"}
        self._nexmon_fw_active: bool = True
        self._nexmon_monitor_active: bool = False
        self._nexmon_channel: int = 1
        # C5 slave: unlike nexmon, there's no separate "firmware active"
        # step — a real slave either answers PING over serial or it
        # doesn't — so the mock always reports one as plugged in and ready.
        self._c5_connected: bool = False
        self._c5_channel: int = 1
        self._c5_deauth_running: bool = False
        self._c5_deauth_started_at: float = 0.0
        self._c5_beacon_running: bool = False
        self._c5_beacon_started_at: float = 0.0
        self._c5_beacon_names: "list[str]" = []
        self._c5_flash_present: bool = True
        self._c5_link_mode: str = "usb"  # last link= passed to c5_connect()
        # Mock CardLab c5_slave console (see c5_console_*): a simulated slave
        # that answers the CardLab command set with its real line formats so
        # the C5 Slave tool, the emulator and tests all see plausible output.
        self._c5_console_open: bool = False
        self._c5_console_out: "list[str]" = []
        self._c5_console_stream: "str | None" = None  # active continuous mode
        self._c5_console_bspam_left: int = 0  # SSID names still expected

    def scan(self) -> list[dict]:
        time.sleep(0.1)
        aps = []
        for ap in _MOCK_APS:
            entry = dict(ap)
            entry["rssi"] = ap["rssi"] + random.randint(-3, 3)
            aps.append(entry)
        return aps

    def connect(self, ssid: str, password: str) -> None:
        time.sleep(0.05)
        self._connected_ssid = ssid

    def disconnect(self) -> None:
        self._connected_ssid = None

    def enable(self) -> None:
        self._enabled = True

    def disable(self) -> None:
        # Mirror RealWifiHAL.disable() / ADR-0036: never leave monitor mode
        # active while the radio is off.
        self._nexmon_monitor_active = False
        self._enabled = False
        self._connected_ssid = None

    def status(self) -> dict:
        ip = "192.168.1.42" if self._connected_ssid else None
        channel: int | None = None
        rssi: int | None = None
        if self._connected_ssid:
            for ap in _MOCK_APS:
                if ap["ssid"] == self._connected_ssid:
                    channel = ap["channel"]
                    rssi = ap["rssi"]
                    break
        return {
            "enabled": self._enabled,
            "connected_ssid": self._connected_ssid,
            "ip": ip,
            "channel": channel,
            "rssi": rssi,
        }

    def monitor_mode(self, interface: str) -> str:
        if interface in self._iface_modes:
            self._iface_modes[interface] = "monitor"
        return interface or "wlan0mon"

    def disable_monitor_mode(self, interface: str) -> None:
        if interface in self._iface_modes:
            self._iface_modes[interface] = "managed"

    def ap_up(self, interface: str, gateway_cidr: str) -> None:
        pass

    def ap_down(self, interface: str) -> None:
        pass

    def nat_up(self, interface: str) -> None:
        pass

    def nat_down(self) -> None:
        pass

    def sniff_probes(
        self,
        interface: str,
        callback: Callable[[str, str, "int | None"], None],
        stop_flag: Callable[[], bool],
    ) -> None:
        _MOCK_PROBES = [
            ("AA:11:22:33:44:01", "HomeNetwork",       -52),
            ("AA:11:22:33:44:02", "CoffeeShop_WiFi",   -68),
            ("AA:11:22:33:44:03", "",                   -74),
            ("AA:11:22:33:44:04", "Corp_SSID",         -61),
            ("AA:11:22:33:44:05", "AndroidAP_7F3B",    -80),
            ("AA:11:22:33:44:06", "HomeNetwork",        -55),
            ("AA:11:22:33:44:07", "FBI_Surveillance",  -70),
            ("AA:11:22:33:44:08", "",                   -85),
        ]
        i = 0
        while not stop_flag():
            mac, ssid, rssi = _MOCK_PROBES[i % len(_MOCK_PROBES)]
            callback(mac, ssid, rssi)
            time.sleep(0.01)
            i += 1

    def sniff_packets(
        self,
        interface: str,
        on_tick: "Callable[[int, int], None]",
        stop_flag: "Callable[[], bool]",
    ) -> None:
        _MOCK_TICKS = [
            (1, 12), (1, 18), (1, 9), (6, 34), (6, 41), (6, 28),
            (11, 7), (11, 15), (11, 11),
        ]
        for ch, cnt in _MOCK_TICKS:
            if stop_flag():
                return
            on_tick(ch, cnt)
            time.sleep(0.01)

    def sniff_beacons(
        self,
        interface: str,
        on_beacon: "Callable[[dict], None]",
        stop_flag: "Callable[[], bool]",
        timeout: float | None = None,
    ) -> None:
        deadline = time.monotonic() + timeout if timeout is not None else None
        while not stop_flag() and (deadline is None or time.monotonic() < deadline):
            for ap in _MOCK_APS:
                if stop_flag() or (deadline is not None and time.monotonic() >= deadline):
                    return
                on_beacon({
                    "ssid": ap["ssid"],
                    "bssid": ap["bssid"],
                    "channel": ap["channel"],
                    "rssi": ap["rssi"] + random.randint(-5, 5),
                })
                time.sleep(0.005)

    @contextmanager
    def beacon_capture_session(
        self,
        interface: str,
        on_beacon: Callable[[dict], None],
        stop_flag: Callable[[], bool],
    ) -> Iterator[Callable[[float | None], None]]:
        def capture_window(timeout: float | None) -> None:
            self.sniff_beacons(interface, on_beacon, stop_flag, timeout=timeout)

        yield capture_window

    def sniff_eapol(
        self,
        interface: str,
        on_frame: "Callable[[dict], None]",
        stop_flag: "Callable[[], bool]",
    ) -> None:
        _MOCK_EAPOL = [
            {"bssid": "AA:BB:CC:DD:EE:01", "client_mac": "11:22:33:44:55:01", "msg_num": 1, "channel": 6},
            {"bssid": "AA:BB:CC:DD:EE:01", "client_mac": "11:22:33:44:55:01", "msg_num": 2, "channel": 6},
            {"bssid": "AA:BB:CC:DD:EE:02", "client_mac": "11:22:33:44:55:02", "msg_num": 1, "channel": 1},
            {"bssid": "AA:BB:CC:DD:EE:01", "client_mac": "11:22:33:44:55:01", "msg_num": 3, "channel": 6},
            {"bssid": "AA:BB:CC:DD:EE:01", "client_mac": "11:22:33:44:55:01", "msg_num": 4, "channel": 6},
        ]
        for frame in _MOCK_EAPOL:
            on_frame(frame)
            if stop_flag():
                return

    def inject_eapol_msg1(
        self,
        interface: str,
        bssid: str,
        client_mac: str,
        channel: int,
    ) -> None:
        pass  # no-op in mock

    def sniff_pwnagotchi(
        self,
        interface: str,
        on_peer: "Callable[[dict], None]",
        stop_flag: "Callable[[], bool]",
    ) -> None:
        for peer in _MOCK_PWNAGOTCHI_PEERS:
            if stop_flag():
                return
            on_peer(dict(peer))
            time.sleep(0.01)

    def monitor_iface(self) -> "str | None":
        return "wlan0mon"

    def interfaces(self) -> list[dict]:
        return [
            {"name": name, "mode": mode, "usb": name == "wlan1"}
            for name, mode in self._iface_modes.items()
        ]

    def is_usb_dongle_iface(self, interface: str) -> bool:
        return interface == "wlan0mon"

    def nexmon_fw_active(self) -> bool:
        return self._nexmon_fw_active

    def nexmon_activation_pending_reboot(self) -> bool:
        # The mock has no process boundary to reboot across — Activate
        # takes effect immediately here. Always False; see RealWifiHAL for
        # the real reboot-gating logic this models.
        return False

    def nexmon_activate_firmware(self) -> None:
        self._nexmon_fw_active = True

    def nexmon_restore_firmware(self) -> None:
        self._nexmon_fw_active = False
        self._nexmon_monitor_active = False

    def nexmon_active(self) -> bool:
        return self._nexmon_monitor_active

    def nexmon_swap(self, enable: bool) -> None:
        if not self._nexmon_fw_active:
            raise FlintHWUnavailableError(
                "nexmon firmware not active — activate it and reboot before toggling monitor mode"
            )
        if enable:
            # Mirror RealWifiHAL: a monitor session requires the radio on.
            self._enabled = True
        self._nexmon_monitor_active = enable

    def nexmon_last_rssi_mac(self) -> tuple[int | None, str | None]:
        if not self._nexmon_monitor_active:
            return None, None
        # Draws from the same _MOCK_APS pool sniff_beacons() uses, so a
        # consumer correlating this MAC against an already-discovered AP
        # (the real IOCTL's rssi/mac pair is a single global, matched by
        # MAC — see RealWifiHAL.nexmon_last_rssi_mac) gets a believable hit
        # instead of always missing against unrelated mock MACs.
        ap = random.choice(_MOCK_APS)
        rssi = ap["rssi"] + random.randint(-5, 5)
        return rssi, ap["bssid"]

    def nexmon_set_channel(self, channel: int) -> None:
        if not self._nexmon_monitor_active:
            raise FlintHWUnavailableError("nexmon monitor mode not active — enable it before setting a channel")
        self._nexmon_channel = channel

    # ------------------------------------------------------------------
    # C5 slave (mirrors the nexmon_* mocks above, minus the activate/
    # reboot steps — see RealWifiHAL.c5_* for what this models).
    # ------------------------------------------------------------------

    def c5_ready(self, link: str = "usb") -> bool:
        # Always "pluggable" in the mock, whichever link is asked about,
        # same spirit as nexmon_fw_active defaulting True — this is a
        # software test double, not a stand-in for "is a slave physically
        # plugged in right now" (or "is it wired to Grove right now").
        return True

    def c5_connect(self, link: str = "usb") -> None:
        self._c5_connected = True
        self._c5_link_mode = link

    def c5_disconnect(self) -> None:
        self._c5_connected = False
        self._c5_deauth_running = False
        self._c5_beacon_running = False
        self._c5_link_mode = "usb"

    def c5_set_channel(self, channel: int) -> None:
        if not self._c5_connected:
            raise FlintHWUnavailableError("C5 slave not connected — connect it before setting a channel")
        self._c5_channel = channel

    def c5_start_deauth(self, bssid: str, client: str) -> None:
        if not self._c5_connected:
            raise FlintHWUnavailableError("C5 slave not connected — connect it before starting a deauth")
        if self._c5_deauth_running:
            raise FlintHWUnavailableError("a continuous DEAUTH is already running — stop it first")
        self._c5_deauth_running = True
        self._c5_deauth_started_at = time.monotonic()

    def c5_deauth_count(self) -> "int | None":
        if not self._c5_deauth_running:
            return None
        # Mirrors the real firmware's own pacing (one frame-pair roughly
        # every 5ms — see the loop()/g_deauth_sent comment in c5-slave/src/
        # main.cpp) and its once-a-second heartbeat granularity, so a tool
        # polling this in the mock sees a count that climbs the same way a
        # real one would, not just a static placeholder number.
        elapsed = time.monotonic() - self._c5_deauth_started_at
        if elapsed < 1.0:
            return None  # first heartbeat hasn't "arrived" yet
        return int(elapsed * 200)

    def c5_stop_deauth(self) -> None:
        self._c5_deauth_running = False

    def c5_start_beacon_spam(self, ssids: "list[str]") -> None:
        if not self._c5_connected:
            raise FlintHWUnavailableError("C5 slave not connected — connect it before starting beacon spam")
        if self._c5_beacon_running:
            raise FlintHWUnavailableError("beacon spam is already running — stop it first")
        names = [str(s).strip() for s in ssids if str(s).strip()]
        if not names:
            raise FlintHWUnavailableError("beacon spam needs at least one SSID name")
        self._c5_beacon_names = names[:64]
        self._c5_beacon_running = True
        self._c5_beacon_started_at = time.monotonic()

    def c5_beacon_count(self) -> "int | None":
        if not self._c5_beacon_running:
            return None
        # Mirrors the firmware's pacing (one beacon roughly every 3ms, see
        # the loop() BSPAM service in c5-slave/src/main.cpp) and its
        # once-a-second heartbeat granularity, so a polling tool sees a count
        # that climbs like a real one rather than a static placeholder.
        elapsed = time.monotonic() - self._c5_beacon_started_at
        if elapsed < 1.0:
            return None  # first heartbeat hasn't "arrived" yet
        return int(elapsed * 300)

    def c5_stop_beacon_spam(self) -> None:
        self._c5_beacon_running = False

    def c5_flash_ports(self) -> list[str]:
        # Pretend a C5 is plugged in and ready to flash, so the flasher UI and
        # its tests have something to detect.
        return ["/dev/ttyACM0"] if self._c5_flash_present else []

    # -- C5 Slave raw console (simulated CardLab c5_slave) -----------------

    def c5_console_open(self, link: str = "usb") -> bool:
        self._c5_console_open = True
        self._c5_console_out = []
        self._c5_console_stream = None
        self._c5_console_bspam_left = 0
        return True

    def c5_console_send(self, command: str) -> None:
        if not self._c5_console_open:
            return
        cmd = command.strip()
        out = self._c5_console_out
        # Mid-BSPAM load: each line is an SSID name until the expected count.
        if self._c5_console_bspam_left > 0 and cmd.upper() != "STOP":
            self._c5_console_bspam_left -= 1
            if self._c5_console_bspam_left == 0:
                out.append("OK BSPAM GO 1")
                self._c5_console_stream = "BSPAM"
            return
        head = cmd.split(" ", 1)[0].upper()
        if head == "PING":
            out.append("PONG")
        elif head == "SCAN5":
            out.append("AP AA:BB:CC:00:11:22 6 -45 MockNet-2G")
            out.append("AP AA:BB:CC:00:11:23 36 -58 MockNet-5G")
            out.append("AP DE:AD:BE:EF:00:01 149 -72 CoffeeShop")
            out.append("END")
        elif head == "SNIFF5":
            out.append("OK SNIFF5")
            self._c5_console_stream = "SNIFF5"
        elif head == "RSSI5":
            out.append("OK RSSI5")
            self._c5_console_stream = "RSSI5"
        elif head == "DEAUTH5":
            out.append("OK DEAUTH AA:BB:CC:00:11:23")
            self._c5_console_stream = "DEAUTH"
        elif head == "KICK5":
            out.append("OK KICK5 DE:AD:BE:EF:00:02")
        elif head == "BADMSG5":
            out.append("OK BADMSG5 DE:AD:BE:EF:00:02")
        elif head == "KARMA5":
            out.append("OK KARMA5")
            self._c5_console_stream = "KARMA"
        elif head == "CAP5":
            out.append("OK CAP5")
            self._c5_console_stream = "CAP"
        elif head == "BSPAM5":
            parts = cmd.split()
            n = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 1
            self._c5_console_bspam_left = max(1, n)
            out.append("OK BSPAM READY")
        elif head == "EAPOL5":
            out.append("OK EAPOL5")
        elif head == "PORTAL5":
            out.append("OK PORTAL5 192.168.4.1 c")
            self._c5_console_stream = "PORTAL"
        elif head == "WEBUI5":
            out.append("OK WEBUI5 flint-c5 192.168.4.1")
            self._c5_console_stream = "WEBUI"
        elif head == "JOIN5":
            out.append("OK JOIN5 192.168.1.50")
        elif head == "DHCPSTARVE5":
            out.append("OK DHCPSTARVE5")
            self._c5_console_stream = "DHCP"
        elif head == "HOSTSCAN5":
            out.append("OK HOSTSCAN5")
            self._c5_console_stream = "HOSTSCAN"
        elif head == "STOP":
            self._c5_console_stream = None
            self._c5_console_bspam_left = 0
            out.append("OK STOP")
        else:
            out.append("ERR unknown")

    def c5_console_read(self, timeout: float = 0.3) -> list[str]:
        if not self._c5_console_open:
            return []
        # Emit one simulated streamed line per read for active continuous modes,
        # so SNIFF5/RSSI5/etc. look alive in the emulator.
        stream = self._c5_console_stream
        if stream == "SNIFF5":
            self._c5_console_out.append("DEV 11:22:33:44:55:66 -61 MockNet-2G")
        elif stream == "RSSI5":
            self._c5_console_out.append("RSSI -59")
        elif stream == "DEAUTH":
            self._c5_console_out.append("DEAUTH 128")
        elif stream == "BSPAM":
            self._c5_console_out.append("BSPAM 240")
        out, self._c5_console_out = self._c5_console_out, []
        return out

    def c5_console_close(self) -> None:
        self._c5_console_open = False
        self._c5_console_out = []
        self._c5_console_stream = None
        self._c5_console_bspam_left = 0
