from datetime import datetime, timezone

import pytest

from pyroute2_cni.crds.cni_node_status import (
    CNINodeStatus,
    CNINodeStatusCondition,
    CNINodeStatusStatus,
    CNINodeStatusSummary,
    parse_cni_node_status,
)


@pytest.mark.parametrize('with_conditions', [False, True])
def test_cni_node_status_round_trip(with_conditions):
    timestamp = datetime(2026, 1, 1, tzinfo=timezone.utc)
    conditions = []
    if with_conditions:
        conditions = [
            CNINodeStatusCondition(
                type='VRF',
                status='True',
                reason='Supported',
                message='Kernel VRF creation probe succeeded',
                last_transition_time=timestamp,
            )
        ]
    node_status = CNINodeStatus(
        name='node-1',
        status=CNINodeStatusStatus(
            summary=CNINodeStatusSummary(
                uplink='eth7',
                system_vrf='vrf-42',
                vxlan_traffic='TrafficObserved',
                bgp_traffic='NoRecentTraffic',
            ),
            conditions=conditions,
        ),
    )
    body = node_status.render()
    assert body['apiVersion'] == 'cni.pyroute2.org/v1alpha1'
    assert body['kind'] == 'CNINodeStatus'
    assert body['metadata'] == {'name': 'node-1'}
    assert body['status']['summary'] == {
        'uplink': 'eth7',
        'systemVRF': 'vrf-42',
        'vxlanTraffic': 'TrafficObserved',
        'bgpTraffic': 'NoRecentTraffic',
    }
    if with_conditions:
        assert body['status']['conditions'] == [
            {
                'type': 'VRF',
                'status': 'True',
                'reason': 'Supported',
                'message': 'Kernel VRF creation probe succeeded',
                'lastTransitionTime': timestamp.isoformat(),
            }
        ]
    else:
        assert 'conditions' not in body['status']
    assert parse_cni_node_status(body) == node_status


def test_cni_node_status_without_status():
    node_status = CNINodeStatus(name='node-1', status=None)
    body = node_status.render()
    assert body == {
        'apiVersion': 'cni.pyroute2.org/v1alpha1',
        'kind': 'CNINodeStatus',
        'metadata': {'name': 'node-1'},
    }
    assert parse_cni_node_status(body) == node_status


def test_cni_node_status_empty_status():
    assert parse_cni_node_status(
        {'metadata': {'name': 'node-1'}, 'status': {}}
    ) == CNINodeStatus(
        name='node-1',
        status=CNINodeStatusStatus(
            summary=CNINodeStatusSummary(uplink='', system_vrf=''),
            conditions=[],
        ),
    )
