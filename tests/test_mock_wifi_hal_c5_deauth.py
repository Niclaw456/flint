"""Direct tests of MockWifiHAL's continuous-deauth simulation (mock-first
mandate — flint/hal/CLAUDE.md), mirroring the real HAL's c5_start_deauth()/
c5_deauth_count()/c5_stop_deauth() contract."""
import os

os.environ["FLINT_MOCK_HAL"] = "1"

import time

import pytest

from flint.core.errors import FlintHWUnavailableError
from flint.hal.mock.wifi import MockWifiHAL


def test_start_deauth_requires_connection():
    hal = MockWifiHAL()
    with pytest.raises(FlintHWUnavailableError):
        hal.c5_start_deauth("AA:BB:CC:DD:EE:FF", "FF:FF:FF:FF:FF:FF")


def test_deauth_count_is_none_before_start():
    hal = MockWifiHAL()
    hal.c5_connect()
    assert hal.c5_deauth_count() is None


def test_deauth_count_is_none_immediately_after_start():
    """Mirrors the real firmware: the first heartbeat is roughly a second
    out, not instant."""
    hal = MockWifiHAL()
    hal.c5_connect()
    hal.c5_start_deauth("AA:BB:CC:DD:EE:FF", "FF:FF:FF:FF:FF:FF")
    assert hal.c5_deauth_count() is None


def test_deauth_count_climbs_over_time():
    hal = MockWifiHAL()
    hal.c5_connect()
    hal.c5_start_deauth("AA:BB:CC:DD:EE:FF", "FF:FF:FF:FF:FF:FF")
    hal._c5_deauth_started_at = time.monotonic() - 2.0  # simulate 2s elapsed
    count = hal.c5_deauth_count()
    assert count is not None and count > 0


def test_start_deauth_rejects_a_second_start_while_running():
    hal = MockWifiHAL()
    hal.c5_connect()
    hal.c5_start_deauth("AA:BB:CC:DD:EE:FF", "FF:FF:FF:FF:FF:FF")
    with pytest.raises(FlintHWUnavailableError):
        hal.c5_start_deauth("11:22:33:44:55:66", "FF:FF:FF:FF:FF:FF")


def test_stop_deauth_clears_running_state():
    hal = MockWifiHAL()
    hal.c5_connect()
    hal.c5_start_deauth("AA:BB:CC:DD:EE:FF", "FF:FF:FF:FF:FF:FF")
    hal.c5_stop_deauth()
    assert hal.c5_deauth_count() is None


def test_stop_deauth_is_safe_when_nothing_running():
    hal = MockWifiHAL()
    hal.c5_connect()
    hal.c5_stop_deauth()  # must not raise


def test_disconnect_also_stops_a_running_deauth():
    hal = MockWifiHAL()
    hal.c5_connect()
    hal.c5_start_deauth("AA:BB:CC:DD:EE:FF", "FF:FF:FF:FF:FF:FF")
    hal.c5_disconnect()
    hal.c5_connect()
    assert hal.c5_deauth_count() is None
