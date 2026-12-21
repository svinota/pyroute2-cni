from dataclasses import dataclass
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class CNINodeVersionCondition:
    type: str
    status: str
    reason: str
    message: str
    last_transition_time: datetime


@dataclass(frozen=True)
class CNINodeVersionSummary:
    cni_image: str
    frr_image: str
    strongswan_image: str
    frr_version: str
    strongswan_version: str
    pyroute2_version: str
    cni_git_describe: str = ''


@dataclass(frozen=True)
class CNINodeVersionStatus:
    summary: CNINodeVersionSummary
    conditions: list[CNINodeVersionCondition]


@dataclass(frozen=True)
class CNINodeVersion:
    name: str
    status: CNINodeVersionStatus | None

    def render(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            'apiVersion': 'cni.pyroute2.org/v1alpha1',
            'kind': 'CNINodeVersion',
            'metadata': {'name': self.name},
        }
        if self.status is not None:
            body['status'] = _render_status(self.status)
        return body


def _render_status(status: CNINodeVersionStatus) -> dict[str, Any]:
    body: dict[str, Any] = {
        'summary': {
            'cniImage': status.summary.cni_image,
            'frrImage': status.summary.frr_image,
            'strongswanImage': status.summary.strongswan_image,
            'frrVersion': status.summary.frr_version,
            'strongswanVersion': status.summary.strongswan_version,
            'pyroute2Version': status.summary.pyroute2_version,
            'cniGitDescribe': status.summary.cni_git_describe,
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


def parse_cni_node_version(item: dict[str, Any]) -> CNINodeVersion:
    metadata = item.get('metadata') or {}
    status = item.get('status')
    parsed_status: CNINodeVersionStatus | None = None
    if isinstance(status, dict):
        summary = status.get('summary') or {}
        parsed_status = CNINodeVersionStatus(
            summary=CNINodeVersionSummary(
                cni_image=str(summary.get('cniImage') or ''),
                frr_image=str(summary.get('frrImage') or ''),
                strongswan_image=str(summary.get('strongswanImage') or ''),
                frr_version=str(summary.get('frrVersion') or ''),
                strongswan_version=str(summary.get('strongswanVersion') or ''),
                pyroute2_version=str(summary.get('pyroute2Version') or ''),
                cni_git_describe=str(summary.get('cniGitDescribe') or ''),
            ),
            conditions=[
                CNINodeVersionCondition(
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
    return CNINodeVersion(
        name=str(metadata.get('name') or ''), status=parsed_status
    )
