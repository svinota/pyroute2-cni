from pathlib import Path

import pytest
import yaml
from jsonschema import Draft4Validator

CRDS = Path(__file__).resolve().parents[2] / 'kubernetes/crds/0.5'


@pytest.fixture
def crd():
    return yaml.safe_load((CRDS / 'ipsecpolicy.yaml').read_text())


@pytest.fixture
def validator(crd):
    schema = crd['spec']['versions'][0]['schema']['openAPIV3Schema']
    Draft4Validator.check_schema(schema)
    return Draft4Validator(schema)


def test_ipsec_policy_resource(crd):
    bundle = yaml.safe_load((CRDS / 'kustomization.yaml').read_text())
    assert 'ipsecpolicy.yaml' in bundle['resources']
    assert crd['metadata']['name'] == 'ipsecpolicies.cni.pyroute2.org'
    spec = crd['spec']
    assert spec['scope'] == 'Cluster'
    assert spec['names']['kind'] == 'IPSecPolicy'
    (version,) = spec['versions']
    assert version['name'] == 'v1alpha1'
    assert version['served'] and version['storage']
    schema = version['schema']['openAPIV3Schema']
    properties = schema['properties']['spec']['properties']
    assert set(properties) == {'protocol', 'destinationPorts'}
    # Kubernetes validates uniqueness for lists declared as sets.
    assert properties['destinationPorts']['x-kubernetes-list-type'] == 'set'


@pytest.mark.parametrize(
    'resource, valid',
    [
        ({}, False),
        ({'spec': {'protocol': 'UDP'}}, False),
        ({'spec': {'destinationPorts': [4789]}}, False),
        ({'spec': {'protocol': 'SCTP', 'destinationPorts': [4789]}}, False),
        ({'spec': {'protocol': 'UDP', 'destinationPorts': [4789]}}, True),
        ({'spec': {'protocol': 'TCP', 'destinationPorts': [4789]}}, True),
    ],
)
def test_ipsec_policy_requires_udp_and_ports(validator, resource, valid):
    assert validator.is_valid(resource) is valid


@pytest.mark.parametrize(
    'ports, valid',
    [
        ([4789], True),
        ([1, 499, 501, 4499, 4501, 65535], True),
        ([], False),
        ([0], False),
        ([65536], False),
        (['4789'], False),
        ([4789.5], False),
    ],
)
def test_ipsec_policy_destination_ports(validator, ports, valid):
    resource = {'spec': {'protocol': 'UDP', 'destinationPorts': ports}}
    assert validator.is_valid(resource) is valid
