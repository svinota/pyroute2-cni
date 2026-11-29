import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest

from pyroute2_cni.managers.cni_node_status_manager import CNINodeStatusManager
from pyroute2_cni.managers.interface_traffic_monitor import (
    InterfaceCounters,
    InterfaceTrafficMonitor,
)


@pytest.mark.parametrize(
    'second,status,reason',
    [
        ({'eth7': InterfaceCounters(7, 11, 20)}, 'True', 'TrafficObserved'),
        ({'eth7': InterfaceCounters(7, 10, 20)}, 'Unknown', 'NoRecentTraffic'),
        ({'eth7': InterfaceCounters(7, 0, 20)}, 'Unknown', 'BaselinePending'),
        (
            {'eth7': InterfaceCounters(8, 100, 20)},
            'Unknown',
            'BaselinePending',
        ),
        (None, 'Unknown', 'CountersUnavailable'),
        (OSError('read failed'), 'Unknown', 'ReadFailed'),
    ],
)
def test_counter_observations(monkeypatch, second, status, reason):
    manager = MagicMock(spec=CNINodeStatusManager)
    manager.publish = AsyncMock()
    monitor = InterfaceTrafficMonitor(manager)
    monkeypatch.setattr(
        monitor,
        'read_counters',
        AsyncMock(
            side_effect=[{'eth7': InterfaceCounters(7, 10, 20)}, second]
        ),
    )

    async def run():
        await monitor.poll()
        first = manager.update.call_args_list[0]
        assert first.args[:3] == (
            'VXLANReceiveTraffic',
            'Unknown',
            'BaselinePending',
        )
        await monitor.poll()

    asyncio.run(run())
    vxlan = manager.update.call_args_list[-2]
    assert vxlan.args[:3] == ('VXLANReceiveTraffic', status, reason)
    assert vxlan.kwargs == {'vxlan_traffic': reason}
    assert manager.publish.await_count == 2


def test_counter_reading_stub_is_unknown():
    manager = MagicMock(spec=CNINodeStatusManager)
    manager.publish = AsyncMock()
    monitor = InterfaceTrafficMonitor(manager)

    asyncio.run(monitor.poll())

    for update in manager.update.call_args_list:
        assert update.args[1:3] == ('Unknown', 'CountersUnavailable')


def test_protocols_are_observed_independently_across_interfaces(monkeypatch):
    manager = MagicMock(spec=CNINodeStatusManager)
    manager.publish = AsyncMock()
    monitor = InterfaceTrafficMonitor(manager)
    monkeypatch.setattr(
        monitor,
        'read_counters',
        AsyncMock(
            side_effect=[
                {
                    'eth7': InterfaceCounters(7, 10, 20),
                    'eth8': InterfaceCounters(8, 30, 40),
                },
                {
                    'eth7': InterfaceCounters(7, 10, 20),
                    'eth8': InterfaceCounters(8, 30, 41),
                },
            ]
        ),
    )

    async def run():
        await monitor.poll()
        await monitor.poll()

    asyncio.run(run())
    vxlan, bgp = manager.update.call_args_list[-2:]
    assert vxlan.args[:3] == (
        'VXLANReceiveTraffic',
        'Unknown',
        'NoRecentTraffic',
    )
    assert bgp.args[:3] == ('BGPReceiveTraffic', 'True', 'TrafficObserved')
    assert bgp.kwargs == {'bgp_traffic': 'TrafficObserved'}
    assert bgp.args[3] == 'Receive traffic observed on interfaces: eth8'


@pytest.mark.parametrize('interruption', [None, {}, OSError('read failed')])
def test_missing_snapshot_resets_baseline(monkeypatch, interruption):
    manager = MagicMock(spec=CNINodeStatusManager)
    manager.publish = AsyncMock()
    monitor = InterfaceTrafficMonitor(manager)
    monkeypatch.setattr(
        monitor,
        'read_counters',
        AsyncMock(
            side_effect=[
                {'eth7': InterfaceCounters(7, 10, 20)},
                interruption,
                {'eth7': InterfaceCounters(7, 100, 200)},
            ]
        ),
    )

    async def run():
        await monitor.poll()
        await monitor.poll()
        await monitor.poll()

    asyncio.run(run())
    for update in manager.update.call_args_list[-2:]:
        assert update.args[1:3] == ('Unknown', 'BaselinePending')


def test_counter_reading_cancellation_propagates(monkeypatch):
    manager = MagicMock(spec=CNINodeStatusManager)
    manager.publish = AsyncMock()
    monitor = InterfaceTrafficMonitor(manager)
    monkeypatch.setattr(
        monitor, 'read_counters', AsyncMock(side_effect=asyncio.CancelledError)
    )

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(monitor.poll())

    manager.update.assert_not_called()
    manager.publish.assert_not_awaited()
