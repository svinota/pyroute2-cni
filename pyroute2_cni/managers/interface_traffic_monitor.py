import logging
from dataclasses import dataclass
from time import monotonic

from pyroute2_cni.managers.cni_node_status_manager import CNINodeStatusManager


@dataclass(frozen=True)
class InterfaceCounters:
    ifindex: int
    vxlan_rx_packets: int = 0
    bgp_rx_packets: int = 0
    vxlan_rx_available: bool = False
    bgp_rx_available: bool = False


class InterfaceTrafficMonitor:
    def __init__(
        self, node_status: CNINodeStatusManager, *, window_seconds: int
    ) -> None:
        if window_seconds <= 0:
            raise ValueError('traffic observation window must be positive')
        self.node_status = node_status
        self.window_seconds = window_seconds
        self._previous: dict[str, InterfaceCounters] = {}
        self._previous_at: float | None = None
        self._last_received: dict[tuple[str, int, str], float] = {}

    async def read_counters(self) -> dict[str, InterfaceCounters] | None:
        """Return a complete snapshot keyed by interface name.

        Read ingress VXLAN and BGP filter counters on underlay interfaces.
        Match the configured VXLAN destination port and both source and
        destination TCP port 179 for BGP.

        Counter values are cumulative, nonnegative packet counts.
        Set the protocol's available flag only after a successful read.
        Counter values are ignored while their available flag is false.
        Return None when the entire snapshot is unavailable.
        """
        return None

    async def poll(self) -> int:
        unavailable_reason = 'CountersUnavailable'
        unavailable_message = 'Interface counters are unavailable'
        try:
            counters = await self.read_counters()
        except Exception:
            logging.exception('failed to read interface traffic counters')
            counters = None
            unavailable_reason = 'ReadFailed'
            unavailable_message = 'Failed to read interface traffic counters'

        current = {}
        if counters is not None:
            current = counters

        now = monotonic()
        if (
            self._previous_at is not None
            and now - self._previous_at >= self.window_seconds
        ):
            self._previous = {}

        last_received: dict[tuple[str, int, str], float] = {}
        for kind, counter_field, available_field, summary_field in (
            (
                'VXLANReceiveTraffic',
                'vxlan_rx_packets',
                'vxlan_rx_available',
                'vxlan_traffic',
            ),
            (
                'BGPReceiveTraffic',
                'bgp_rx_packets',
                'bgp_rx_available',
                'bgp_traffic',
            ),
        ):
            observed = []
            available = False
            comparable = bool(current)
            for name, sample in current.items():
                if not getattr(sample, available_field):
                    continue
                available = True
                previous = self._previous.get(name)
                if (
                    previous is None
                    or previous.ifindex != sample.ifindex
                    or not getattr(previous, available_field)
                ):
                    comparable = False
                    continue
                value = getattr(sample, counter_field)
                old_value = getattr(previous, counter_field)
                if value < old_value:
                    comparable = False
                    continue

                key = (name, sample.ifindex, counter_field)
                received_at = self._last_received.get(key)
                if value > old_value:
                    received_at = now
                if (
                    received_at is not None
                    and now - received_at < self.window_seconds
                ):
                    last_received[key] = received_at
                    observed.append(name)

            status = 'Unknown'
            reason = unavailable_reason
            message = unavailable_message
            if observed:
                status = 'True'
                reason = 'TrafficObserved'
                message = (
                    'Receive traffic observed on interfaces: '
                    + ', '.join(sorted(observed))
                )
            elif available and comparable:
                reason = 'NoRecentTraffic'
                message = (
                    'No receive traffic observed within the last '
                    f'{self.window_seconds}s'
                )
            elif available:
                reason = 'BaselinePending'
                message = 'Waiting for comparable interface counter samples'

            self.node_status.set_condition(kind, status, reason, message)
            self.node_status.set_summary(summary_field, reason)
            await self.node_status.publish()

        # Retain evidence only for counters present and comparable now.
        self._last_received = last_received
        self._previous = dict(current)
        self._previous_at = now
        await self.node_status.publish()
        return len(current)
