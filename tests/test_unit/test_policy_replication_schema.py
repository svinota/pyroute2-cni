import re
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft4Validator, ValidationError

ROOT = Path(__file__).resolve().parents[2]
POLICY_REPLICATION_CRD = 'policyreplications.cni.pyroute2.org'


@pytest.fixture
def crds():
    with (ROOT / 'kubernetes/crds/0.4/crd.yaml').open() as stream:
        return {
            document['metadata']['name']: document
            for document in yaml.safe_load_all(stream)
        }


@pytest.fixture
def validator(crds):
    schema = crds[POLICY_REPLICATION_CRD]['spec']['versions'][0]['schema'][
        'openAPIV3Schema'
    ]
    Draft4Validator.check_schema(schema)
    return Draft4Validator(schema)


def test_policy_replication_resource(crds):
    crd = crds[POLICY_REPLICATION_CRD]
    assert crd['apiVersion'] == 'apiextensions.k8s.io/v1'
    assert crd['kind'] == 'CustomResourceDefinition'
    spec = crd['spec']
    assert spec['group'] == 'cni.pyroute2.org'
    assert spec['scope'] == 'Cluster'
    assert spec['names'] == {
        'plural': 'policyreplications',
        'singular': 'policyreplication',
        'kind': 'PolicyReplication',
        'shortNames': ['polrep'],
    }
    assert len(spec['versions']) == 1
    version = spec['versions'][0]
    assert version['name'] == 'v1alpha1'
    assert version['served'] is True
    assert version['storage'] is True
    assert version['subresources'] == {'status': {}}


@pytest.mark.parametrize(
    'spec,valid',
    [
        ({'namespaceSelector': {}, 'policies': []}, True),
        ({'namespaceSelector': {}}, False),
        ({'policies': []}, False),
        ({'namespaceSelector': None, 'policies': []}, False),
        ({'namespaceSelector': {}, 'policies': None}, False),
        ({'namespaceSelector': {}, 'policies': [{}]}, False),
        *[
            (
                {
                    'namespaceSelector': {},
                    'policies': [{'policySourceRef': reference}],
                },
                valid,
            )
            for reference, valid in [
                ({'namespace': 'templates', 'name': 'baseline'}, True),
                ({'namespace': 'templates'}, False),
                ({'name': 'baseline'}, False),
                ({'namespace': '', 'name': 'baseline'}, False),
                ({'namespace': 'templates', 'name': ''}, False),
                ({'namespace': 42, 'name': 'baseline'}, False),
                ({'namespace': 'templates', 'name': 42}, False),
            ]
        ],
    ],
)
def test_policy_replication_spec_validation(validator, spec, valid):
    assert validator.is_valid({'spec': spec}) is valid


def test_policy_replication_requires_spec(validator):
    assert not validator.is_valid({})


@pytest.mark.parametrize(
    'selector,valid',
    [
        ({}, True),
        ({'matchLabels': {'example.org/team': 'blue'}}, True),
        ({'matchLabels': {'team': ''}}, True),
        ({'matchLabels': {'team': 42}}, False),
        ({'matchLabels': {'team': 'invalid/value'}}, False),
        ({'matchLabels': {'team': 'x' * 64}}, False),
        *[
            ({'matchExpressions': [expression]}, valid)
            for expression, valid in [
                ({'key': 'team', 'operator': 'In', 'values': ['blue']}, True),
                ({'key': 'team', 'operator': 'NotIn', 'values': ['']}, True),
                ({'key': 'team', 'operator': 'Exists'}, True),
                (
                    {'key': 'team', 'operator': 'DoesNotExist', 'values': []},
                    True,
                ),
                ({'key': 'team', 'operator': 'In'}, False),
                ({'key': 'team', 'operator': 'NotIn', 'values': []}, False),
                (
                    {'key': 'team', 'operator': 'Exists', 'values': ['x']},
                    False,
                ),
                (
                    {
                        'key': 'team',
                        'operator': 'DoesNotExist',
                        'values': ['x'],
                    },
                    False,
                ),
                ({'key': 'team', 'operator': 'Invalid'}, False),
                ({'key': '', 'operator': 'Exists'}, False),
                ({'key': 'bad key', 'operator': 'Exists'}, False),
                ({'key': 'x' * 64, 'operator': 'Exists'}, False),
                ({'key': 'x' * 63, 'operator': 'Exists'}, True),
                ({'key': 'example.org/team', 'operator': 'Exists'}, True),
                ({'key': 'x' * 253 + '/team', 'operator': 'Exists'}, True),
                ({'key': 'x' * 254 + '/team', 'operator': 'Exists'}, False),
                ({'key': 'team'}, False),
                ({'operator': 'Exists'}, False),
                ({'key': 'team', 'operator': 'In', 'values': [42]}, False),
                ({'key': 'team', 'operator': 'In', 'values': ['bad/']}, False),
            ]
        ],
    ],
)
def test_policy_replication_namespace_selector_validation(
    validator, selector, valid
):
    spec = {'namespaceSelector': selector, 'policies': []}
    assert validator.is_valid({'spec': spec}) is valid


def test_policy_replication_status(validator):
    status_schema = validator.schema['properties']['status']
    assert status_schema['type'] == 'object'
    properties = status_schema['properties']
    assert properties['observedGeneration'] == {
        'type': 'integer',
        'format': 'int64',
        'minimum': 0,
    }
    conditions = properties['conditions']
    assert conditions['type'] == 'array'
    assert conditions['x-kubernetes-list-type'] == 'map'
    assert conditions['x-kubernetes-list-map-keys'] == ['type']
    condition_schema = conditions['items']
    assert condition_schema['type'] == 'object'
    assert set(condition_schema['required']) == {
        'type',
        'status',
        'observedGeneration',
        'reason',
        'message',
        'lastTransitionTime',
    }
    assert condition_schema['properties'] == {
        'type': {'type': 'string', 'enum': ['Ready']},
        'status': {'type': 'string', 'enum': ['True', 'False', 'Unknown']},
        'observedGeneration': {
            'type': 'integer',
            'format': 'int64',
            'minimum': 0,
        },
        'reason': {
            'type': 'string',
            'minLength': 1,
            'maxLength': 1024,
            'pattern': '^[A-Za-z]([A-Za-z0-9_,:]*[A-Za-z0-9_])?$',
        },
        'message': {'type': 'string', 'maxLength': 32768},
        'lastTransitionTime': {'type': 'string', 'format': 'date-time'},
    }
    condition = {
        'type': 'Ready',
        'status': 'True',
        'observedGeneration': 3,
        'reason': 'Reconciled',
        'message': '',
        'lastTransitionTime': '2026-12-03T10:00:00Z',
    }
    resource = {
        'spec': {'namespaceSelector': {}, 'policies': []},
        'status': {'observedGeneration': 3, 'conditions': [condition]},
    }
    for status in ('True', 'False', 'Unknown'):
        condition['status'] = status
        validator.validate(resource)
    condition['status'] = 'Invalid'
    with pytest.raises(ValidationError):
        validator.validate(resource)


def test_replicator_dedicated_rbac():
    with (ROOT / 'kubernetes/base/0.4/replicator-rbac.yaml').open() as stream:
        documents = list(yaml.safe_load_all(stream))
    resources = {
        (document['kind'], document['metadata']['name']): document
        for document in documents
    }
    assert len(documents) == len(resources) == 3
    assert set(resources) == {
        ('ServiceAccount', 'pyroute2-replicator-sa'),
        ('ClusterRole', 'pyroute2-replicator-clusterrole'),
        ('ClusterRoleBinding', 'pyroute2-replicator-binding'),
    }
    account = resources['ServiceAccount', 'pyroute2-replicator-sa']
    role = resources['ClusterRole', 'pyroute2-replicator-clusterrole']
    binding = resources['ClusterRoleBinding', 'pyroute2-replicator-binding']
    assert account['metadata']['namespace'] == 'pyroute2-cni'
    assert not role.get('aggregationRule')
    permissions = set()
    for rule in role['rules']:
        assert set(rule) == {'apiGroups', 'resources', 'verbs'}
        permissions.update(
            (group, resource, verb)
            for group in rule['apiGroups']
            for resource in rule['resources']
            for verb in rule['verbs']
        )
    assert permissions == {
        (group, resource, verb)
        for group, resource, verbs in [
            (
                'networking.k8s.io',
                'networkpolicies',
                {
                    'get',
                    'list',
                    'watch',
                    'create',
                    'patch',
                    'update',
                    'delete',
                },
            ),
            ('', 'namespaces', {'get', 'list', 'watch'}),
            (
                'cni.pyroute2.org',
                'policyreplications',
                {'get', 'list', 'watch'},
            ),
            ('cni.pyroute2.org', 'policyreplications/status', {'patch'}),
        ]
        for verb in verbs
    }
    assert binding['roleRef'] == {
        'kind': 'ClusterRole',
        'name': role['metadata']['name'],
        'apiGroup': 'rbac.authorization.k8s.io',
    }
    assert binding['subjects'] == [
        {
            'kind': 'ServiceAccount',
            'name': account['metadata']['name'],
            'namespace': account['metadata']['namespace'],
        }
    ]


def test_replicator_deployment():
    base = ROOT / 'kubernetes/base/0.4'
    deployment = yaml.safe_load(
        (base / 'replicator-controller.yaml').read_text()
    )
    assert deployment['kind'] == 'Deployment'
    assert deployment['metadata']['name'] == 'pyroute2-replicator'
    assert deployment['metadata']['namespace'] == 'pyroute2-cni'
    spec = deployment['spec']
    assert spec['replicas'] == 1
    assert spec['strategy'] == {'type': 'Recreate'}
    assert (
        spec['selector']['matchLabels']
        == spec['template']['metadata']['labels']
    )
    pod = spec['template']['spec']
    assert pod['serviceAccountName'] == 'pyroute2-replicator-sa'
    assert pod['hostNetwork'] is True
    assert pod['nodeSelector'] == {'node-role.kubernetes.io/control-plane': ''}
    assert {frozenset(item.items()) for item in pod['tolerations']} == {
        frozenset(
            {'key': key, 'operator': 'Exists', 'effect': 'NoSchedule'}.items()
        )
        for key in (
            'node.kubernetes.io/not-ready',
            'node-role.kubernetes.io/control-plane',
            'node.cloudprovider.kubernetes.io/uninitialized',
        )
    }
    assert len(pod['containers']) == 1
    container = pod['containers'][0]
    assert re.fullmatch(
        r'ghcr\.io/svinota/pyroute2-cni:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}',
        container['image'],
    )
    assert container['command'] == ['/pyroute2-cni/start.sh']
    assert container['args'] == ['replicator']
    mounts = [
        mount
        for mount in container['volumeMounts']
        if mount['mountPath'] == '/pyroute2-cni/config'
    ]
    assert len(mounts) == 1
    assert not mounts[0].get('subPath')
    assert not mounts[0].get('subPathExpr')
    volumes = [
        volume
        for volume in pod['volumes']
        if volume['name'] == mounts[0]['name']
    ]
    assert len(volumes) == 1
    assert volumes[0]['configMap'] == {'name': 'server-config'}
    with (base / 'config.yaml').open() as stream:
        config = next(
            document
            for document in yaml.safe_load_all(stream)
            if document['kind'] == 'ConfigMap'
            and document['metadata']['name'] == 'server-config'
        )
    assert config['metadata']['namespace'] == 'pyroute2-cni'
    assert 'server.ini' in config['data']


@pytest.mark.parametrize('artifact', ['base', 'crds'])
def test_independent_artifacts(artifact):
    identities = {}
    for version in ('0.3', '0.4'):
        directory = ROOT / 'kubernetes' / artifact / version
        kustomization = directory / 'kustomization.yaml'
        assert kustomization.is_file() and not kustomization.is_symlink()
        resources = yaml.safe_load(kustomization.read_text())['resources']
        identities[version] = set()
        for resource in resources:
            path = directory / resource
            assert path.is_file()
            assert path.resolve().is_relative_to(directory.resolve())
            assert not path.is_symlink()
            if version == '0.4':
                source = directory.parent / '0.3' / resource
                if source.exists():
                    assert not path.samefile(source)
            with path.open() as stream:
                identities[version].update(
                    (
                        document['apiVersion'],
                        document['kind'],
                        document['metadata'].get('namespace'),
                        document['metadata']['name'],
                    )
                    for document in yaml.safe_load_all(stream)
                    if document is not None
                )
        if version == '0.4':
            assert not kustomization.samefile(
                directory.parent / '0.3/kustomization.yaml'
            )
    replication_resources = (
        {
            ('v1', 'ServiceAccount', 'pyroute2-cni', 'pyroute2-replicator-sa'),
            (
                'rbac.authorization.k8s.io/v1',
                'ClusterRole',
                None,
                'pyroute2-replicator-clusterrole',
            ),
            (
                'rbac.authorization.k8s.io/v1',
                'ClusterRoleBinding',
                None,
                'pyroute2-replicator-binding',
            ),
            ('apps/v1', 'Deployment', 'pyroute2-cni', 'pyroute2-replicator'),
        }
        if artifact == 'base'
        else {
            (
                'apiextensions.k8s.io/v1',
                'CustomResourceDefinition',
                None,
                POLICY_REPLICATION_CRD,
            )
        }
    )
    assert identities['0.3'].isdisjoint(replication_resources)
    assert identities['0.3'] | replication_resources <= identities['0.4']


@pytest.mark.parametrize(
    'filename', ['kustomization.yaml', 'kustomization.yaml.tpl']
)
def test_dev_uses_new_base(filename):
    manifest = yaml.safe_load(
        (ROOT / 'kubernetes/releases/dev' / filename).read_text()
    )
    assert manifest['resources'] == ['../../base/0.4']


@pytest.mark.parametrize('release', ['0.3.0', '0.3.1', '0.3.2'])
def test_stable_keeps_old_base(release):
    manifest = yaml.safe_load(
        (
            ROOT / 'kubernetes/releases' / release / 'kustomization.yaml'
        ).read_text()
    )
    assert manifest['resources'] == ['../../base/0.3']
