import asyncio
import logging
from dataclasses import replace
from datetime import datetime, timezone
from enum import Enum, auto
from typing import Any

from kubernetes.client import CustomObjectsApi
from kubernetes.client.exceptions import ApiException

from pyroute2_cni.crds.cni_node_status import (
    CNINodeStatus,
    CNINodeStatusCondition,
    CNINodeStatusStatus,
    CNINodeStatusSummary,
    parse_cni_node_status,
)


class HeaderLayer(Enum):
    IP = auto()
    ENCRYPTION = auto()
    DATAPLANE = auto()


class HeaderProtocol(Enum):
    IPv4 = auto()
    IPv6 = auto()
    ESP = auto()
    VXLAN = auto()


class CNINodeStatusManager:
    def __init__(self, node_name: str, custom_api: CustomObjectsApi) -> None:
        if not node_name:
            raise RuntimeError('node name is not set')
        self.node_name = node_name
        self.custom_api = custom_api
        self.header_budget: dict[HeaderLayer, dict[HeaderProtocol, int]] = {}
        self._lock = asyncio.Lock()
        self._summary = CNINodeStatusSummary(uplink='', system_vrf='')
        self._conditions: dict[str, CNINodeStatusCondition] = {}

    def register_header_budget(
        self, layer: HeaderLayer, protocol: HeaderProtocol, size: int
    ) -> None:
        if size < 0:
            raise ValueError('Overhead can not be negative')
        self.header_budget.setdefault(layer, {})[protocol] = size

    def get_header_budget(self) -> int:
        return sum(
            max(protocol.values()) for protocol in self.header_budget.values()
        )

    def get_mtu(self, mtu: int) -> int:
        return mtu - self.get_header_budget()

    def condition_status(self, condition_type: str) -> str:
        return self._conditions[condition_type].status

    def set_condition(
        self,
        condition_type: str,
        status: str = 'Unknown',
        reason: str = 'Pending',
        message: str = '',
    ) -> None:
        self._conditions[condition_type] = CNINodeStatusCondition(
            type=condition_type,
            status=status,
            reason=reason,
            message=message[:32768],
            last_transition_time=datetime.now(timezone.utc),
        )

    def set_summary(self, kind: str, value: str) -> None:
        self._summary = replace(self._summary, **{kind: value})

    async def publish(self) -> None:
        async with self._lock:
            status = CNINodeStatusStatus(
                summary=self._summary,
                conditions=list(self._conditions.values()),
            )
            try:
                await asyncio.to_thread(self._publish_runner, status)
            except Exception:
                logging.exception(
                    'failed to publish CNINodeStatus node=%s', self.node_name
                )

    def _publish_runner(self, status: CNINodeStatusStatus) -> None:
        # SDK stubs omit transport kwargs and the CREATE response body.
        api: Any = self.custom_api
        args = ('cni.pyroute2.org', 'v1alpha1', 'cninodestatuses')
        try:
            current = api.get_cluster_custom_object(
                *args, self.node_name, _request_timeout=5
            )
        except ApiException as error:
            if error.status != 404:
                raise
            try:
                current = api.create_cluster_custom_object(
                    *args,
                    CNINodeStatus(name=self.node_name, status=None).render(),
                    _request_timeout=5,
                )
            except ApiException as conflict:
                if conflict.status != 409:
                    raise
                current = api.get_cluster_custom_object(
                    *args, self.node_name, _request_timeout=5
                )
        previous = parse_cni_node_status(current)
        by_type = {}
        if previous.status is not None:
            by_type = {item.type: item for item in previous.status.conditions}
        now = datetime.now(timezone.utc)
        conditions = []
        for condition in status.conditions:
            old = by_type.get(condition.type)
            last_transition_time = now
            if old is not None and old.status == condition.status:
                last_transition_time = old.last_transition_time
            conditions.append(
                replace(condition, last_transition_time=last_transition_time)
            )
        desired = CNINodeStatus(
            name=self.node_name, status=replace(status, conditions=conditions)
        )
        if desired.status == previous.status:
            return
        api.patch_cluster_custom_object_status(
            *args,
            self.node_name,
            {
                'metadata': {
                    'resourceVersion': current['metadata']['resourceVersion']
                },
                'status': desired.render()['status'],
            },
            _request_timeout=5,
        )
