from dataclasses import dataclass
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class CNINodeStatusCondition:
    type: str
    status: str
    reason: str
    message: str
    last_transition_time: datetime


@dataclass(frozen=True)
class CNINodeStatusSummary:
    uplink: str
    system_vrf: str
    vxlan_traffic: str = ''
    bgp_traffic: str = ''


@dataclass(frozen=True)
class CNINodeStatusStatus:
    summary: CNINodeStatusSummary
    conditions: list[CNINodeStatusCondition]


@dataclass(frozen=True)
class CNINodeStatus:
    name: str
    status: CNINodeStatusStatus | None

    def render(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            'apiVersion': 'cni.pyroute2.org/v1alpha1',
            'kind': 'CNINodeStatus',
            'metadata': {'name': self.name},
        }
        if self.status is not None:
            body['status'] = _render_status(self.status)
        return body


def _render_status(status: CNINodeStatusStatus) -> dict[str, Any]:
    body: dict[str, Any] = {
        'summary': {
            'uplink': status.summary.uplink,
            'systemVRF': status.summary.system_vrf,
            'vxlanTraffic': status.summary.vxlan_traffic,
            'bgpTraffic': status.summary.bgp_traffic,
        }
    }
    if status.conditions:
        body['conditions'] = [
            {
                'type': item.type,
                'status': item.status,
                'reason': item.reason,
                'message': item.message,
                'lastTransitionTime': item.last_transition_time.isoformat(),
            }
            for item in status.conditions
        ]
    return body


def parse_cni_node_status(item: dict[str, Any]) -> CNINodeStatus:
    metadata = item.get('metadata') or {}
    status = item.get('status')
    parsed_status: CNINodeStatusStatus | None = None
    if isinstance(status, dict):
        summary = status.get('summary') or {}
        parsed_status = CNINodeStatusStatus(
            summary=CNINodeStatusSummary(
                uplink=str(summary.get('uplink') or ''),
                system_vrf=str(summary.get('systemVRF') or ''),
                vxlan_traffic=str(summary.get('vxlanTraffic') or ''),
                bgp_traffic=str(summary.get('bgpTraffic') or ''),
            ),
            conditions=[
                CNINodeStatusCondition(
                    type=str(entry.get('type', '')),
                    status=str(entry.get('status', '')),
                    reason=str(entry.get('reason', '')),
                    message=str(entry.get('message', '')),
                    last_transition_time=datetime.fromisoformat(
                        str(entry.get('lastTransitionTime', ''))
                    ),
                )
                for entry in status.get('conditions') or []
            ],
        )
    return CNINodeStatus(
        name=str(metadata.get('name') or ''), status=parsed_status
    )
