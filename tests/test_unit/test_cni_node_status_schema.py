import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(params=['0.3', '0.4'])
def crds(request):
    version = request.param
    with (ROOT / f'kubernetes/crds/{version}/crd.yaml').open() as stream:
        return {
            document['metadata']['name']: document
            for document in yaml.safe_load_all(stream)
        }


def test_cni_node_status_resource(crds):
    crd = crds['cninodestatuses.cni.pyroute2.org']
    assert crd['apiVersion'] == 'apiextensions.k8s.io/v1'
    assert crd['kind'] == 'CustomResourceDefinition'
    spec = crd['spec']
    assert spec['group'] == 'cni.pyroute2.org'
    assert spec['scope'] == 'Cluster'
    assert spec['names'] == {
        'plural': 'cninodestatuses',
        'singular': 'cninodestatus',
        'kind': 'CNINodeStatus',
    }
    assert len(spec['versions']) == 1
    version = spec['versions'][0]
    assert version['name'] == 'v1alpha1'
    assert version['served'] is True
    assert version['storage'] is True
    assert version['subresources'] == {'status': {}}
    schema = version['schema']['openAPIV3Schema']
    assert schema['type'] == 'object'
    assert not schema.get('required')
    assert set(schema['properties']) == {'status'}


def test_cni_node_status_conditions(crds):
    schema = crds['cninodestatuses.cni.pyroute2.org']['spec']['versions'][0][
        'schema'
    ]['openAPIV3Schema']
    status = schema['properties']['status']
    assert status['type'] == 'object'
    assert set(status['properties']) == {'summary', 'conditions'}
    summary = status['properties']['summary']
    assert summary['type'] == 'object'
    assert set(summary['properties']) == {
        'uplink',
        'systemVRF',
        'vxlanTraffic',
        'bgpTraffic',
    }
    conditions = status['properties']['conditions']
    assert conditions['type'] == 'array'
    assert conditions['x-kubernetes-list-type'] == 'map'
    assert conditions['x-kubernetes-list-map-keys'] == ['type']
    condition = conditions['items']
    assert condition['type'] == 'object'
    assert set(condition['required']) == {
        'type',
        'status',
        'reason',
        'message',
        'lastTransitionTime',
    }
    properties = condition['properties']
    assert properties == {
        'type': {
            'type': 'string',
            'enum': [
                'VRF',
                'Forwarding',
                'Uplink',
                'SystemVRF',
                'VXLANReceiveTraffic',
                'BGPReceiveTraffic',
                'NetworkdManageForeignRoutingPolicyRules',
            ],
        },
        'status': {'type': 'string', 'enum': ['True', 'False', 'Unknown']},
        'reason': {
            'type': 'string',
            'minLength': 1,
            'maxLength': 1024,
            'pattern': '^[A-Za-z]([A-Za-z0-9_,:]*[A-Za-z0-9_])?$',
        },
        'message': {'type': 'string', 'maxLength': 32768},
        'lastTransitionTime': {'type': 'string', 'format': 'date-time'},
    }
    existing = crds['vrfnodeconfigs.cni.pyroute2.org']['spec']['versions'][0][
        'schema'
    ]['openAPIV3Schema']['properties']['status']['properties']['conditions'][
        'items'
    ][
        'properties'
    ]
    for field in ('reason', 'message', 'lastTransitionTime'):
        assert properties[field] == existing[field]


@pytest.mark.parametrize('field', ['uplink', 'systemVRF'])
@pytest.mark.parametrize(
    'value,expected',
    [
        ('', True),
        ('eth0', True),
        ('vrf-42', True),
        ('1eth0', False),
        ('eth/0', False),
        ('eth 0', False),
    ],
)
def test_cni_node_status_summary_name_pattern(crds, field, value, expected):
    schema = crds['cninodestatuses.cni.pyroute2.org']['spec']['versions'][0][
        'schema'
    ]['openAPIV3Schema']
    summary = schema['properties']['status']['properties']['summary']
    field_schema = summary['properties'][field]
    assert field_schema['minLength'] == 0
    assert field_schema['maxLength'] == 16
    matches = re.fullmatch(field_schema['pattern'], value) is not None
    assert matches is expected


@pytest.mark.parametrize(
    'role_name, expected',
    [
        (
            'pyroute2-cni-clusterrole',
            [
                {
                    'apiGroups': ['cni.pyroute2.org'],
                    'resources': ['cninodestatuses'],
                    'verbs': ['get', 'create'],
                },
                {
                    'apiGroups': ['cni.pyroute2.org'],
                    'resources': ['cninodestatuses/status'],
                    'verbs': ['patch'],
                },
            ],
        ),
        ('pyroute2-cm-clusterrole', []),
    ],
)
@pytest.mark.parametrize('version', ['0.3', '0.4'])
def test_cni_node_status_rbac(role_name, expected, version):
    with (ROOT / f'kubernetes/base/{version}/rbac.yaml').open() as stream:
        roles = {
            document['metadata']['name']: document
            for document in yaml.safe_load_all(stream)
            if document['kind'] == 'ClusterRole'
        }
    rules = [
        rule
        for rule in roles[role_name]['rules']
        if {'cni.pyroute2.org', '*'}.intersection(rule['apiGroups'])
        and {
            'cninodestatuses',
            'cninodestatuses/status',
            '*',
            '*/status',
        }.intersection(rule['resources'])
    ]
    assert rules == expected
