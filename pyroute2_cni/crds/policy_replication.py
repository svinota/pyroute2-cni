from dataclasses import dataclass
from datetime import datetime
from typing import Any

GROUP = 'cni.pyroute2.org'
VERSION = 'v1alpha1'
API_VERSION = f'{GROUP}/{VERSION}'
KIND = 'PolicyReplication'
PLURAL = 'policyreplications'


@dataclass(frozen=True)
class PolicySourceRef:
    namespace: str
    name: str


@dataclass(frozen=True)
class PolicyReplicationCondition:
    type: str
    status: str
    observed_generation: int
    reason: str
    message: str
    last_transition_time: datetime


@dataclass(frozen=True)
class PolicyReplicationStatus:
    observed_generation: int | None
    conditions: list[PolicyReplicationCondition]

    def render(self) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if self.observed_generation is not None:
            body['observedGeneration'] = self.observed_generation
        if self.conditions:
            body['conditions'] = [
                {
                    'type': condition.type,
                    'status': condition.status,
                    'observedGeneration': condition.observed_generation,
                    'reason': condition.reason,
                    'message': condition.message,
                    'lastTransitionTime': (
                        condition.last_transition_time.isoformat()
                    ),
                }
                for condition in self.conditions
            ]
        return body


@dataclass(frozen=True)
class PolicyReplication:
    name: str
    uid: str
    generation: int
    namespace_selector: dict[str, Any]
    policies: tuple[PolicySourceRef, ...]
    status: PolicyReplicationStatus | None


def parse_policy_replication(
    item: dict[str, Any],
) -> PolicyReplication:
    metadata = item['metadata']
    spec = item['spec']
    status = item.get('status')
    parsed_status = None
    if isinstance(status, dict):
        parsed_status = PolicyReplicationStatus(
            observed_generation=status.get('observedGeneration'),
            conditions=[
                PolicyReplicationCondition(
                    type=entry['type'],
                    status=entry['status'],
                    observed_generation=entry['observedGeneration'],
                    reason=entry['reason'],
                    message=entry['message'],
                    last_transition_time=datetime.fromisoformat(
                        entry['lastTransitionTime']
                    ),
                )
                for entry in status.get('conditions') or []
            ],
        )
    return PolicyReplication(
        name=metadata['name'],
        uid=metadata['uid'],
        generation=metadata['generation'],
        namespace_selector=spec['namespaceSelector'],
        policies=tuple(
            PolicySourceRef(**entry['policySourceRef'])
            for entry in spec['policies']
        ),
        status=parsed_status,
    )
