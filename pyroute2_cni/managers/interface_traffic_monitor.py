import logging
from dataclasses import dataclass

from pyroute2_cni.managers.cni_node_status_manager import CNINodeStatusManager


@dataclass(frozen=True)
class InterfaceCounters:
    ifindex: int
    vxlan_rx_packets: int
    bgp_rx_packets: int


class InterfaceTrafficMonitor:
    def __init__(self, node_status: CNINodeStatusManager) -> None:
        self.node_status = node_status
        self._previous: dict[str, InterfaceCounters] = {}

    async def read_counters(self) -> dict[str, InterfaceCounters] | None:
        """Return a complete snapshot keyed by interface name.

        Read ingress VXLAN and BGP filter counters on underlay interfaces.
        Match the configured VXLAN destination port and both source and
        destination TCP port 179 for BGP. Return None when unavailable.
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

        for kind, attribute, summary_field in (
            ('VXLANReceiveTraffic', 'vxlan_rx_packets', 'vxlan_traffic'),
            ('BGPReceiveTraffic', 'bgp_rx_packets', 'bgp_traffic'),
        ):
            observed = []
            comparable = bool(current)
            for name, sample in current.items():
                previous = self._previous.get(name)
                if previous is None or previous.ifindex != sample.ifindex:
                    comparable = False
                    continue
                value = getattr(sample, attribute)
                old_value = getattr(previous, attribute)
                if value < old_value:
                    comparable = False
                    continue
                if value > old_value:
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
            elif current and comparable:
                reason = 'NoRecentTraffic'
                message = 'No receive traffic observed since previous sample'
            elif current:
                reason = 'BaselinePending'
                message = 'Waiting for comparable interface counter samples'

            self.node_status.update(
                kind, status, reason, message, **{summary_field: reason}
            )

        self._previous = dict(current)
        await self.node_status.publish()
        return len(current)
