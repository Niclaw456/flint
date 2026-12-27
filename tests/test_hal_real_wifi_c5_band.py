import os
os.environ["FLINT_MOCK_HAL"] = "1"

from flint.hal.real.wifi import RealWifiHAL
from tools.wifi._iface import (
    _C5_2G_CHANNELS,
    _C5_5G_DFS_CHANNELS,
    _C5_5G_NON_DFS_CHANNELS,
    _C5_CHANNELS,
)

# A minimal raw 802.11 beacon frame, SSID-only — representative of a 5GHz
# beacon, which (unlike 2.4GHz) carries no DS Parameter Set IE (ID=3) for
# _beacon_handler's IE-based channel fallback to find. Built once via scapy
# and frozen here as bytes so this test has no scapy-construction dependency
# of its own: Dot11()/Dot11Beacon()/Dot11Elt(ID=0, info=b"test5g").
_BEACON_NO_DS_IE = bytes.fromhex(
    "80000000ffffffffffffaabbccddeeffaabbccddeeff"
    "00000000000000000000640000000006746573743567"
)


class _FakeC5Link:
    """Stands in for C5Link in these tests: pop_packet() replays a fixed
    list of PKT-shaped dicts (one per call) instead of reading real serial
    data, so _c5_sniff_loop can be driven without any hardware."""

    def __init__(self, packets):
        self._packets = list(packets)

    def pop_packet(self, timeout):
        if self._packets:
            return self._packets.pop(0)
        return None

    def close(self):
        pass


def _hal_with_fake_link(packets):
    hal = RealWifiHAL(exec_fn=lambda _argv: (0, ""))
    hal._c5 = _FakeC5Link(packets)
    return hal


def test_c5_channel_table_covers_2g_5g_non_dfs_and_dfs():
    assert _C5_2G_CHANNELS == tuple(range(1, 14))
    assert 36 in _C5_5G_NON_DFS_CHANNELS and 165 in _C5_5G_NON_DFS_CHANNELS
    assert 52 in _C5_5G_DFS_CHANNELS and 144 in _C5_5G_DFS_CHANNELS
    # No overlaps between the three tables, and the combined sweep list is
    # just their concatenation (order matters: 2.4GHz first, same as before
    # this change, so existing sweep timing/order assumptions still hold).
    assert set(_C5_2G_CHANNELS).isdisjoint(_C5_5G_NON_DFS_CHANNELS)
    assert set(_C5_5G_NON_DFS_CHANNELS).isdisjoint(_C5_5G_DFS_CHANNELS)
    assert _C5_CHANNELS == _C5_2G_CHANNELS + _C5_5G_NON_DFS_CHANNELS + _C5_5G_DFS_CHANNELS


def test_c5_beacon_capture_reports_ground_truth_channel_not_zero():
    # Simulates a beacon heard while the slave was tuned to 5GHz channel
    # 149 — a band with no DS Parameter Set IE, so without the ground-truth
    # override this would report channel 0 ("unknown") instead of 149.
    hal = _hal_with_fake_link(
        [{"channel": 149, "rssi": -40, "data": _BEACON_NO_DS_IE}]
    )
    seen = []
    hal.sniff_beacons("c5", lambda b: seen.append(b), lambda: len(seen) >= 1)

    assert len(seen) == 1
    assert seen[0]["channel"] == 149
    assert seen[0]["ssid"] == "test5g"


def test_c5_beacon_capture_session_also_applies_ground_truth_channel():
    hal = _hal_with_fake_link(
        [{"channel": 100, "rssi": -55, "data": _BEACON_NO_DS_IE}]
    )
    seen = []
    with hal.beacon_capture_session("c5", lambda b: seen.append(b), lambda: len(seen) >= 1) as capture_window:
        capture_window(None)

    assert len(seen) == 1
    assert seen[0]["channel"] == 100


def test_c5_set_channel_switches_band_and_reports_it(monkeypatch):
    hal = RealWifiHAL(exec_fn=lambda _argv: (0, ""))

    class _FakeLink:
        def __init__(self):
            self.commands = []

        def command(self, line, timeout=None):
            self.commands.append(line)
            return "OK CH"

    link = _FakeLink()
    hal._c5 = link

    hal.c5_set_channel(6)
    hal.c5_set_channel(149)
    hal.c5_set_channel(52)  # a DFS channel — still a valid CH target for listening

    assert link.commands == ["CH 6", "CH 149", "CH 52"]
