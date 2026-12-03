import asyncio
from unittest.mock import AsyncMock, MagicMock, call

import pytest

from pyroute2_cni.managers import interface_traffic_monitor as traffic_monitor
from pyroute2_cni.managers.cni_node_status_manager import CNINodeStatusManager
from pyroute2_cni.managers.interface_traffic_monitor import (
    InterfaceCounters,
    InterfaceTrafficMonitor,
)


def available_counters(ifindex, vxlan_rx_packets, bgp_rx_packets):
    return InterfaceCounters(
        ifindex,
        vxlan_rx_packets,
        bgp_rx_packets,
        vxlan_rx_available=True,
        bgp_rx_available=True,
    )


def test_counter_defaults_are_unavailable_zeros():
    counters = InterfaceCounters(ifindex=7)
    assert counters.vxlan_rx_packets == 0
    assert counters.bgp_rx_packets == 0
    assert counters.vxlan_rx_available is False
    assert counters.bgp_rx_available is False


@pytest.mark.parametrize('packets', [0, 100])
@pytest.mark.parametrize(
    'vxlan_available,bgp_available',
    [(False, False), (True, False), (False, True), (True, True)],
)
def test_availability_is_independent_of_counter_values(
    monkeypatch, packets, vxlan_available, bgp_available
):
    manager = MagicMock(spec=CNINodeStatusManager)
    manager.publish = AsyncMock()
    monitor = InterfaceTrafficMonitor(manager, window_seconds=120)
    counters = InterfaceCounters(
        ifindex=7,
        vxlan_rx_packets=packets,
        bgp_rx_packets=packets,
        vxlan_rx_available=vxlan_available,
        bgp_rx_available=bgp_available,
    )
    monkeypatch.setattr(
        monitor, 'read_counters', AsyncMock(return_value={'eth7': counters})
    )

    async def run():
        for available_reason in ('BaselinePending', 'NoRecentTraffic'):
            manager.publish.reset_mock()
            await monitor.poll()
            manager.publish.assert_awaited()
            for condition, summary, field, available in zip(
                manager.set_condition.call_args_list[-2:],
                manager.set_summary.call_args_list[-2:],
                ('vxlan_traffic', 'bgp_traffic'),
                (vxlan_available, bgp_available),
            ):
                reason = 'CountersUnavailable'
                if available:
                    reason = available_reason
                assert condition.args[1:3] == ('Unknown', reason)
                assert summary == call(field, reason)

    asyncio.run(run())


@pytest.mark.parametrize(
    'second,status,reason',
    [
        ({'eth7': available_counters(7, 11, 20)}, 'True', 'TrafficObserved'),
        (
            {'eth7': available_counters(7, 10, 20)},
            'Unknown',
            'NoRecentTraffic',
        ),
        ({'eth7': available_counters(7, 0, 20)}, 'Unknown', 'BaselinePending'),
        (
            {'eth7': available_counters(8, 100, 20)},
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
    monitor = InterfaceTrafficMonitor(manager, window_seconds=120)
    monkeypatch.setattr(
        monitor,
        'read_counters',
        AsyncMock(
            side_effect=[{'eth7': available_counters(7, 10, 20)}, second]
        ),
    )

    async def run():
        await monitor.poll()
        first = manager.set_condition.call_args_list[0]
        assert first.args[:3] == (
            'VXLANReceiveTraffic',
            'Unknown',
            'BaselinePending',
        )
        assert manager.set_summary.call_args_list[0] == call(
            'vxlan_traffic', 'BaselinePending'
        )
        manager.publish.assert_awaited()
        manager.publish.reset_mock()
        await monitor.poll()

    asyncio.run(run())
    vxlan = manager.set_condition.call_args_list[-2]
    assert vxlan.args[:3] == ('VXLANReceiveTraffic', status, reason)
    assert manager.set_summary.call_args_list[-2] == call(
        'vxlan_traffic', reason
    )
    manager.publish.assert_awaited()


def test_counter_reading_stub_is_unknown():
    manager = MagicMock(spec=CNINodeStatusManager)
    manager.publish = AsyncMock()
    monitor = InterfaceTrafficMonitor(manager, window_seconds=120)

    asyncio.run(monitor.poll())

    assert manager.set_condition.call_count == 2
    for condition in manager.set_condition.call_args_list:
        assert condition.args[1:3] == ('Unknown', 'CountersUnavailable')
    assert manager.set_summary.call_args_list == [
        call('vxlan_traffic', 'CountersUnavailable'),
        call('bgp_traffic', 'CountersUnavailable'),
    ]
    manager.publish.assert_awaited()


def test_protocols_are_observed_independently_across_interfaces(monkeypatch):
    manager = MagicMock(spec=CNINodeStatusManager)
    manager.publish = AsyncMock()
    monitor = InterfaceTrafficMonitor(manager, window_seconds=120)
    monkeypatch.setattr(
        monitor,
        'read_counters',
        AsyncMock(
            side_effect=[
                {
                    'eth7': available_counters(7, 10, 20),
                    'eth8': available_counters(8, 30, 40),
                },
                {
                    'eth7': available_counters(7, 10, 20),
                    'eth8': available_counters(8, 30, 41),
                },
            ]
        ),
    )

    async def run():
        for _ in range(2):
            manager.publish.reset_mock()
            await monitor.poll()
            manager.publish.assert_awaited()

    asyncio.run(run())
    vxlan, bgp = manager.set_condition.call_args_list[-2:]
    assert vxlan.args[:3] == (
        'VXLANReceiveTraffic',
        'Unknown',
        'NoRecentTraffic',
    )
    assert bgp.args[:3] == ('BGPReceiveTraffic', 'True', 'TrafficObserved')
    assert manager.set_summary.call_args_list[-2:] == [
        call('vxlan_traffic', 'NoRecentTraffic'),
        call('bgp_traffic', 'TrafficObserved'),
    ]
    assert bgp.args[3] == 'Receive traffic observed on interfaces: eth8'


@pytest.mark.parametrize('interruption', [None, {}, OSError('read failed')])
def test_missing_snapshot_resets_baseline(monkeypatch, interruption):
    manager = MagicMock(spec=CNINodeStatusManager)
    manager.publish = AsyncMock()
    monitor = InterfaceTrafficMonitor(manager, window_seconds=120)
    monkeypatch.setattr(
        monitor,
        'read_counters',
        AsyncMock(
            side_effect=[
                {'eth7': available_counters(7, 10, 20)},
                interruption,
                {'eth7': available_counters(7, 100, 200)},
            ]
        ),
    )

    async def run():
        for _ in range(3):
            manager.publish.reset_mock()
            await monitor.poll()
            manager.publish.assert_awaited()

    asyncio.run(run())
    for condition in manager.set_condition.call_args_list[-2:]:
        assert condition.args[1:3] == ('Unknown', 'BaselinePending')
    assert manager.set_summary.call_args_list[-2:] == [
        call('vxlan_traffic', 'BaselinePending'),
        call('bgp_traffic', 'BaselinePending'),
    ]


def test_counter_reading_cancellation_propagates(monkeypatch):
    manager = MagicMock(spec=CNINodeStatusManager)
    manager.publish = AsyncMock()
    monitor = InterfaceTrafficMonitor(manager, window_seconds=120)
    monkeypatch.setattr(
        monitor, 'read_counters', AsyncMock(side_effect=asyncio.CancelledError)
    )

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(monitor.poll())

    manager.set_condition.assert_not_called()
    manager.set_summary.assert_not_called()
    manager.publish.assert_not_called()
    manager.publish.assert_not_awaited()


def test_activity_is_retained_until_window_expires(monkeypatch):
    manager = MagicMock(spec=CNINodeStatusManager)
    manager.publish = AsyncMock()
    monitor = InterfaceTrafficMonitor(manager, window_seconds=120)
    monkeypatch.setattr(
        traffic_monitor,
        'monotonic',
        MagicMock(side_effect=[0, 30, 60, 149, 150]),
    )
    initial = {'eth7': available_counters(7, 10, 20)}
    received = {'eth7': available_counters(7, 11, 21)}
    monkeypatch.setattr(
        monitor,
        'read_counters',
        AsyncMock(
            side_effect=[initial, received, received, received, received]
        ),
    )

    async def run():
        for expected_reason in (
            'BaselinePending',
            'TrafficObserved',
            'TrafficObserved',
            'TrafficObserved',
            'NoRecentTraffic',
        ):
            manager.publish.reset_mock()
            await monitor.poll()
            manager.publish.assert_awaited()
            expected_status = 'Unknown'
            if expected_reason == 'TrafficObserved':
                expected_status = 'True'
            for condition in manager.set_condition.call_args_list[-2:]:
                assert condition.args[1:3] == (
                    expected_status,
                    expected_reason,
                )
            assert manager.set_summary.call_args_list[-2:] == [
                call('vxlan_traffic', expected_reason),
                call('bgp_traffic', expected_reason),
            ]

    asyncio.run(run())


def test_unavailable_protocol_does_not_hide_other_traffic(monkeypatch):
    manager = MagicMock(spec=CNINodeStatusManager)
    manager.publish = AsyncMock()
    monitor = InterfaceTrafficMonitor(manager, window_seconds=120)
    monkeypatch.setattr(
        traffic_monitor,
        'monotonic',
        MagicMock(side_effect=[0, 30, 60, 90, 120]),
    )
    monkeypatch.setattr(
        monitor,
        'read_counters',
        AsyncMock(
            side_effect=[
                {'eth7': available_counters(7, 10, 20)},
                {'eth7': available_counters(7, 11, 21)},
                {'eth7': InterfaceCounters(7, 99, 21, bgp_rx_available=True)},
                {'eth7': available_counters(7, 100, 21)},
                {'eth7': available_counters(7, 101, 21)},
            ]
        ),
    )

    async def run():
        for vxlan_reason, bgp_reason in (
            ('BaselinePending', 'BaselinePending'),
            ('TrafficObserved', 'TrafficObserved'),
            ('CountersUnavailable', 'TrafficObserved'),
            ('BaselinePending', 'TrafficObserved'),
            ('TrafficObserved', 'TrafficObserved'),
        ):
            manager.publish.reset_mock()
            await monitor.poll()
            manager.publish.assert_awaited()
            vxlan, bgp = manager.set_condition.call_args_list[-2:]
            assert vxlan.args[2] == vxlan_reason
            assert bgp.args[2] == bgp_reason
            assert manager.set_summary.call_args_list[-2:] == [
                call('vxlan_traffic', vxlan_reason),
                call('bgp_traffic', bgp_reason),
            ]

    asyncio.run(run())


@pytest.mark.parametrize(
    'timestamp,snapshot,reason',
    [
        (60, {'eth7': available_counters(7, 0, 0)}, 'BaselinePending'),
        (60, {'eth7': available_counters(8, 11, 21)}, 'BaselinePending'),
        (60, {'eth7': InterfaceCounters(7, 100, 200)}, 'CountersUnavailable'),
        (60, None, 'CountersUnavailable'),
        (60, OSError('read failed'), 'ReadFailed'),
        (300, {'eth7': available_counters(7, 100, 200)}, 'BaselinePending'),
    ],
)
def test_invalid_sample_clears_recent_activity(
    monkeypatch, timestamp, snapshot, reason
):
    manager = MagicMock(spec=CNINodeStatusManager)
    manager.publish = AsyncMock()
    monitor = InterfaceTrafficMonitor(manager, window_seconds=120)
    monkeypatch.setattr(
        traffic_monitor, 'monotonic', MagicMock(side_effect=[0, 30, timestamp])
    )
    monkeypatch.setattr(
        monitor,
        'read_counters',
        AsyncMock(
            side_effect=[
                {'eth7': available_counters(7, 10, 20)},
                {'eth7': available_counters(7, 11, 21)},
                snapshot,
            ]
        ),
    )

    async def run():
        for _ in range(2):
            manager.publish.reset_mock()
            await monitor.poll()
            manager.publish.assert_awaited()
        for condition in manager.set_condition.call_args_list[-2:]:
            assert condition.args[1:3] == ('True', 'TrafficObserved')
        assert manager.set_summary.call_args_list[-2:] == [
            call('vxlan_traffic', 'TrafficObserved'),
            call('bgp_traffic', 'TrafficObserved'),
        ]
        manager.publish.reset_mock()
        await monitor.poll()
        manager.publish.assert_awaited()
        for condition in manager.set_condition.call_args_list[-2:]:
            assert condition.args[1:3] == ('Unknown', reason)
        assert manager.set_summary.call_args_list[-2:] == [
            call('vxlan_traffic', reason),
            call('bgp_traffic', reason),
        ]

    asyncio.run(run())


def test_observation_window_must_be_positive():
    manager = MagicMock(spec=CNINodeStatusManager)
    with pytest.raises(ValueError, match='window must be positive'):
        InterfaceTrafficMonitor(manager, window_seconds=0)
