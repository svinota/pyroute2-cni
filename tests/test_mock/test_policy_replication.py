import signal
import threading
from copy import deepcopy
from datetime import datetime
from queue import Empty, Queue
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from kubernetes.client.exceptions import ApiException

from pyroute2_cni import replicator as runner
from pyroute2_cni.controllers import (
    policy_replication_controller as policy_replication,
)
from pyroute2_cni.controllers import watch_helper
from pyroute2_cni.crds.policy_replication import (
    API_VERSION,
    GROUP,
    KIND,
    PLURAL,
    VERSION,
    PolicySourceRef,
    parse_policy_replication,
)


def namespace(name, labels=None):
    return {
        'metadata': {
            'name': name,
            'labels': {'profile': 'yes'} if labels is None else labels,
        }
    }


def source(name='baseline', namespace='sources'):
    return {
        'apiVersion': 'networking.k8s.io/v1',
        'kind': 'NetworkPolicy',
        'metadata': {
            'name': name,
            'namespace': namespace,
            'uid': f'{namespace}-{name}-uid',
            'resourceVersion': '1',
            'labels': {'source-only': 'label'},
            'annotations': {'source-only': 'annotation'},
            'finalizers': ['example.org/source-only'],
            'ownerReferences': [{'uid': 'source-owner', 'kind': 'ConfigMap'}],
            'managedFields': [{'manager': 'source-writer'}],
            'creationTimestamp': '2026-01-01T00:00:00Z',
        },
        'spec': {
            'podSelector': {'matchLabels': {'app': 'web'}},
            'policyTypes': ['Ingress', 'Egress'],
            'ingress': [
                {
                    'from': [{'podSelector': {'matchLabels': {'app': 'api'}}}],
                    'ports': [{'protocol': 'TCP', 'port': 8080}],
                }
            ],
            'egress': [{'to': [{'ipBlock': {'cidr': '192.0.2.0/24'}}]}],
        },
        'status': {'source-only': True},
    }


def replication(name='baseline', refs=None, selector=None):
    if refs is None:
        refs = [('sources', 'baseline')]
    return {
        'apiVersion': API_VERSION,
        'kind': KIND,
        'metadata': {
            'name': name,
            'uid': f'{name}-uid',
            'generation': 1,
            'resourceVersion': '1',
        },
        'spec': {
            'namespaceSelector': (
                {'matchLabels': {'profile': 'yes'}}
                if selector is None
                else selector
            ),
            'policies': [
                {'policySourceRef': {'namespace': ns, 'name': policy}}
                for ns, policy in refs
            ],
        },
    }


class MockCluster:
    """Detached list snapshots and conditional writes, like the API server."""

    def __init__(self):
        self.namespaces = [namespace('team-a'), namespace('team-b')]
        self.policies = {('sources', 'baseline'): source()}
        self.replications = {'baseline': replication()}
        self.core = MagicMock()
        self.networking = MagicMock()
        self.custom = MagicMock()
        self.core.api_client.sanitize_for_serialization.side_effect = (
            lambda obj: obj
        )
        self.core.list_namespace.side_effect = lambda **kw: self.inventory(
            self.namespaces, **kw
        )
        self.networking.list_network_policy_for_all_namespaces.side_effect = (
            lambda **kw: self.inventory(self.policies.values(), **kw)
        )

        def list_replications(group, version, plural, **kwargs):
            assert (group, version, plural) == (GROUP, VERSION, PLURAL)
            return self.inventory(self.replications.values(), **kwargs)

        self.custom.list_cluster_custom_object.side_effect = list_replications
        self.networking.create_namespaced_network_policy.side_effect = (
            self.create
        )
        self.networking.replace_namespaced_network_policy.side_effect = (
            self.replace
        )
        self.networking.delete_namespaced_network_policy.side_effect = (
            self.delete
        )
        self.custom.patch_cluster_custom_object_status.side_effect = (
            self.patch_status
        )
        self.controller = self.new_controller()

    @staticmethod
    def inventory(items, *, _request_timeout):
        assert _request_timeout in (5, (5, 35))
        return {
            'metadata': {'resourceVersion': 'inventory-rv'},
            'items': deepcopy(list(items)),
        }

    def new_controller(self):
        return policy_replication.PolicyReplicationController(
            self.core, self.networking, self.custom
        )

    def reconcile(self):
        self.controller.reconcile()

    def key(self, namespace='team-a', name='baseline', index=None):
        parsed = parse_policy_replication(self.replications[name])
        ref = (
            PolicySourceRef('sources', 'baseline')
            if index is None
            else parsed.policies[index]
        )
        return namespace, policy_replication.copy_name(parsed, ref)

    def ready(self, name='baseline'):
        item = self.replications[name]
        status = item['status']
        assert status['observedGeneration'] == item['metadata']['generation']
        assert len(status['conditions']) == 1
        condition = status['conditions'][0]
        assert condition['type'] == 'Ready'
        assert (
            condition['observedGeneration'] == item['metadata']['generation']
        )
        assert condition['lastTransitionTime']
        return condition

    @staticmethod
    def bump(item):
        metadata = item['metadata']
        metadata['resourceVersion'] = str(int(metadata['resourceVersion']) + 1)

    def create(self, namespace, body, *, _request_timeout):
        assert _request_timeout == 5
        assert body['metadata']['namespace'] == namespace
        key = namespace, body['metadata']['name']
        if key in self.policies:
            raise ApiException(status=409)
        assert 'uid' not in body['metadata']
        assert 'resourceVersion' not in body['metadata']
        item = deepcopy(body)
        item['metadata'].update(
            uid=f'{namespace}-{key[1]}', resourceVersion='1'
        )
        self.policies[key] = item
        return deepcopy(item)

    def replace(self, name, namespace, body, *, _request_timeout):
        assert _request_timeout == 5
        current = self.policies[(namespace, name)]
        assert body['metadata']['name'] == name
        assert body['metadata']['namespace'] == namespace
        assert body['metadata']['uid'] == current['metadata']['uid']
        if (
            body['metadata']['resourceVersion']
            != current['metadata']['resourceVersion']
        ):
            raise ApiException(status=409)
        self.policies[(namespace, name)] = deepcopy(body)
        self.bump(self.policies[(namespace, name)])
        return deepcopy(self.policies[(namespace, name)])

    def delete(self, name, namespace, body, *, _request_timeout):
        assert _request_timeout == 5
        current = self.policies.get((namespace, name))
        if current is None:
            raise ApiException(status=404)
        assert body == {
            'preconditions': {
                'uid': current['metadata']['uid'],
                'resourceVersion': current['metadata']['resourceVersion'],
            }
        }
        del self.policies[(namespace, name)]

    def patch_status(
        self, group, version, plural, name, body, *, _request_timeout
    ):
        assert (group, version, plural, _request_timeout) == (
            GROUP,
            VERSION,
            PLURAL,
            5,
        )
        current = self.replications[name]
        assert body['metadata'] == {
            'resourceVersion': current['metadata']['resourceVersion']
        }
        assert set(body) == {'metadata', 'status'}
        current['status'] = deepcopy(body['status'])
        self.bump(current)
        return deepcopy(current)

    def reset_writes(self):
        self.networking.reset_mock()
        self.custom.patch_cluster_custom_object_status.reset_mock()

    def assert_no_policy_writes(self):
        self.networking.create_namespaced_network_policy.assert_not_called()
        self.networking.replace_namespaced_network_policy.assert_not_called()
        self.networking.delete_namespaced_network_policy.assert_not_called()


@pytest.fixture
def cluster():
    return MockCluster()


def test_create_exact_spec_without_source_metadata_or_mutation(cluster):
    original = deepcopy(cluster.policies[('sources', 'baseline')])
    cluster.reconcile()

    assert cluster.policies[('sources', 'baseline')] == original
    assert len(cluster.policies) == 3
    for ns in ('team-a', 'team-b'):
        copy = cluster.policies[cluster.key(ns)]
        assert copy['spec'] == original['spec']
        assert set(copy) == {'apiVersion', 'kind', 'metadata', 'spec'}
        assert copy['apiVersion'] == 'networking.k8s.io/v1'
        assert copy['kind'] == 'NetworkPolicy'
        metadata = deepcopy(copy['metadata'])
        assert metadata.pop('uid') != original['metadata']['uid']
        metadata.pop('resourceVersion')
        assert metadata == {
            'name': cluster.key(ns)[1],
            'namespace': ns,
            'labels': {policy_replication.OWNER_LABEL: 'baseline-uid'},
            'annotations': {
                policy_replication.SOURCE_ANNOTATION: 'sources/baseline'
            },
            'ownerReferences': [
                {
                    'apiVersion': API_VERSION,
                    'kind': KIND,
                    'name': 'baseline',
                    'uid': 'baseline-uid',
                    'controller': True,
                }
            ],
        }
    assert cluster.ready()['status'] == 'True'
    assert cluster.ready()['reason'] == 'Replicated'
    assert cluster.ready()['message'] == ''

    previous = deepcopy(cluster.replications)
    cluster.reset_writes()
    cluster.reconcile()
    cluster.assert_no_policy_writes()
    cluster.custom.patch_cluster_custom_object_status.assert_not_called()
    assert cluster.replications == previous


def test_source_replacement_removes_fields_and_preserves_copy_rv(cluster):
    cluster.reconcile()
    previous = deepcopy(cluster.policies[cluster.key()])
    desired = {'podSelector': {}, 'policyTypes': ['Ingress'], 'ingress': []}
    cluster.policies[('sources', 'baseline')]['spec'] = desired
    cluster.reset_writes()
    cluster.reconcile()
    assert cluster.networking.replace_namespaced_network_policy.call_count == 2
    updates = (
        cluster.networking.replace_namespaced_network_policy.call_args_list
    )
    for call in updates:
        assert call.args[2]['metadata']['resourceVersion'] == '1'
    copy = cluster.policies[cluster.key()]
    assert copy['spec'] == desired
    assert 'egress' not in copy['spec']
    assert copy['metadata']['uid'] == previous['metadata']['uid']
    assert copy['metadata']['resourceVersion'] == '2'
    cluster.reset_writes()
    cluster.reconcile()
    cluster.assert_no_policy_writes()

    cluster.policies[('sources', 'baseline')]['spec'] = {'podSelector': {}}
    cluster.reconcile()
    updates = (
        cluster.networking.replace_namespaced_network_policy.call_args_list
    )
    assert len(updates) == 2
    for call in updates:
        assert call.args[2]['metadata']['resourceVersion'] == '2'
    copy = cluster.policies[cluster.key()]
    assert copy['spec'] == {'podSelector': {}}
    assert copy['metadata']['uid'] == previous['metadata']['uid']
    assert copy['metadata']['resourceVersion'] == '3'


def test_self_namespace_is_skipped_per_source(cluster):
    cluster.namespaces = [namespace('sources'), namespace('team-a')]
    cluster.policies[('team-a', 'other')] = source('other', 'team-a')
    cluster.replications['baseline'] = replication(
        refs=[('sources', 'baseline'), ('team-a', 'other')]
    )
    originals = deepcopy(cluster.policies)
    cluster.reconcile()
    assert cluster.key('sources') not in cluster.policies
    assert cluster.key('team-a', index=1) not in cluster.policies
    assert cluster.key('team-a') in cluster.policies
    assert cluster.key('sources', index=1) in cluster.policies
    for key, original in originals.items():
        assert cluster.policies[key] == original
    assert cluster.ready()['status'] == 'True'


def test_match_expressions_follow_namespace_changes(cluster):
    cluster.replications['baseline']['spec']['namespaceSelector'] = {
        'matchLabels': {'profile': 'yes'},
        'matchExpressions': [
            {'key': 'environment', 'operator': 'In', 'values': ['prod']},
            {'key': 'region', 'operator': 'NotIn', 'values': ['blocked']},
            {'key': 'enabled', 'operator': 'Exists'},
            {'key': 'excluded', 'operator': 'DoesNotExist'},
        ],
    }
    labels = {'profile': 'yes', 'environment': 'prod', 'enabled': ''}
    cluster.namespaces = [namespace('team-a', deepcopy(labels))]
    cluster.reconcile()
    assert cluster.key() in cluster.policies
    cluster.namespaces.append(namespace('team-b', deepcopy(labels)))
    cluster.namespaces[0]['metadata']['labels']['excluded'] = ''
    cluster.reconcile()
    assert cluster.key() not in cluster.policies
    assert cluster.key('team-b') in cluster.policies
    cluster.namespaces[0]['metadata']['labels'].pop('excluded')
    cluster.namespaces[1]['metadata']['labels']['region'] = 'blocked'
    cluster.reconcile()
    assert cluster.key() in cluster.policies
    assert cluster.key('team-b') not in cluster.policies


def test_namespace_expression_deselection_deletes_only_owned_copy(cluster):
    selector = {
        'matchExpressions': [
            {'key': 'environment', 'operator': 'In', 'values': ['prod']},
            {'key': 'enabled', 'operator': 'Exists'},
            {'key': 'excluded', 'operator': 'DoesNotExist'},
            {'key': 'region', 'operator': 'NotIn', 'values': ['blocked']},
        ]
    }
    cluster.replications['baseline']['spec']['namespaceSelector'] = selector
    selected = {'environment': 'prod', 'enabled': ''}
    cluster.namespaces = [namespace('team-a', selected)]
    cluster.reconcile()
    assert cluster.key() in cluster.policies
    unrelated = source('unrelated', 'team-a')
    cluster.policies[('team-a', 'unrelated')] = deepcopy(unrelated)
    cluster.namespaces[0]['metadata']['labels'] = {
        'environment': 'dev',
        'enabled': '',
    }
    cluster.reconcile()
    assert cluster.key() not in cluster.policies
    assert cluster.policies[('team-a', 'unrelated')] == unrelated
    assert cluster.ready()['status'] == 'True'


def test_duplicate_refs_and_overlapping_replications_are_independent(cluster):
    cluster.replications['baseline']['spec']['policies'] *= 2
    cluster.replications['other'] = replication('other')
    cluster.reconcile()
    assert cluster.networking.create_namespaced_network_policy.call_count == 4
    assert cluster.key() != cluster.key(name='other')
    other = deepcopy(cluster.policies[cluster.key(name='other')])
    cluster.replications['baseline']['spec']['policies'] = []
    cluster.reconcile()
    assert cluster.key() not in cluster.policies
    assert cluster.key('team-b') not in cluster.policies
    assert cluster.policies[cluster.key(name='other')] == other
    assert cluster.ready('other')['status'] == 'True'


@pytest.mark.parametrize('marker', ['owner', 'label', 'annotation'])
def test_generated_source_rejected_across_replications(cluster, marker):
    cluster.reconcile()
    generated = cluster.policies[cluster.key()]
    metadata = generated['metadata']
    for field, retained in (
        ('ownerReferences', 'owner'),
        ('labels', 'label'),
        ('annotations', 'annotation'),
    ):
        if marker != retained:
            metadata.pop(field)
    # The producer need not still exist for the generated marker to be valid.
    cluster.replications.pop('baseline')
    cluster.replications['chain'] = replication(
        'chain', refs=[('team-a', metadata['name'])]
    )
    original = deepcopy(cluster.policies)
    cluster.reset_writes()
    cluster.reconcile()
    cluster.assert_no_policy_writes()
    assert cluster.policies == original
    assert cluster.ready('chain')['status'] == 'False'
    assert cluster.ready('chain')['reason'] == 'InvalidSource'
    assert 'is generated' in cluster.ready('chain')['message']


def test_copy_spec_and_managed_metadata_repair_with_owner_remaining(cluster):
    cluster.reconcile()
    copy = cluster.policies[cluster.key()]
    copy['spec'] = {'podSelector': {'matchLabels': {'tampered': 'yes'}}}
    copy['metadata']['labels'] = {'user-label': 'keep'}
    copy['metadata']['annotations'] = {'user-annotation': 'keep'}
    uid = copy['metadata']['uid']
    cluster.reconcile()
    copy = cluster.policies[cluster.key()]
    assert copy['metadata']['uid'] == uid
    assert copy['spec'] == cluster.policies[('sources', 'baseline')]['spec']
    assert copy['metadata']['labels'] == {
        'user-label': 'keep',
        policy_replication.OWNER_LABEL: 'baseline-uid',
    }
    assert copy['metadata']['annotations'] == {
        'user-annotation': 'keep',
        policy_replication.SOURCE_ANNOTATION: 'sources/baseline',
    }
    assert cluster.ready()['status'] == 'True'


@pytest.mark.parametrize(
    'ownership', ['none', 'labels-only', 'stale-uid', 'foreign-controller']
)
def test_foreign_or_stale_name_conflict_is_never_adopted(cluster, ownership):
    cluster.reconcile()
    copy = cluster.policies[cluster.key()]
    metadata = copy['metadata']
    if ownership == 'none':
        metadata.pop('ownerReferences')
        metadata.pop('labels')
        metadata.pop('annotations')
    elif ownership == 'labels-only':
        metadata.pop('ownerReferences')
    elif ownership == 'stale-uid':
        metadata['ownerReferences'][0]['uid'] = 'old-replication-uid'
    else:
        metadata['ownerReferences'].append(
            {
                'apiVersion': 'v1',
                'kind': 'Secret',
                'uid': 'foreign',
                'controller': True,
            }
        )
    copy['spec'] = {'podSelector': {}, 'ingress': []}
    original = deepcopy(copy)
    cluster.reset_writes()
    cluster.reconcile()
    assert cluster.policies[cluster.key()] == original
    cluster.assert_no_policy_writes()
    assert cluster.ready()['status'] == 'False'
    assert cluster.ready()['reason'] == 'NameConflict'
    assert '/'.join(cluster.key()) in cluster.ready()['message']
    cluster.replications['baseline']['spec']['policies'] = []
    cluster.reconcile()
    if ownership != 'foreign-controller':
        assert cluster.policies[cluster.key()] == original


def test_missing_source_on_first_reconcile_and_recovery(cluster):
    original = cluster.policies.pop(('sources', 'baseline'))
    cluster.reconcile()
    cluster.assert_no_policy_writes()
    assert cluster.ready()['status'] == 'False'
    assert cluster.ready()['reason'] == 'SourceNotFound'
    assert 'sources/baseline' in cluster.ready()['message']
    cluster.reset_writes()
    cluster.reconcile()
    cluster.assert_no_policy_writes()
    cluster.custom.patch_cluster_custom_object_status.assert_not_called()
    cluster.policies[('sources', 'baseline')] = original
    cluster.reconcile()
    assert cluster.key() in cluster.policies
    assert cluster.key('team-b') in cluster.policies
    assert cluster.ready()['status'] == 'True'


@pytest.mark.parametrize('restart', [False, True])
def test_missing_source_retains_unchanged_without_cache_or_recreation(
    cluster, restart
):
    cluster.reconcile()
    original = cluster.policies.pop(('sources', 'baseline'))
    # Even a manually changed copy must be left untouched while unresolved.
    cluster.policies[cluster.key()]['spec'] = {'podSelector': {}}
    cluster.policies[cluster.key()]['metadata'].pop('labels')
    del cluster.policies[cluster.key('team-b')]
    cluster.namespaces.append(namespace('team-c'))
    retained = deepcopy(cluster.policies)
    if restart:
        cluster.controller = cluster.new_controller()
    cluster.reset_writes()
    cluster.reconcile()
    cluster.assert_no_policy_writes()
    assert cluster.policies == retained
    assert cluster.ready()['reason'] == 'SourceNotFound'
    assert cluster.ready()['status'] == 'False'
    cluster.reset_writes()
    cluster.reconcile()
    cluster.assert_no_policy_writes()
    cluster.custom.patch_cluster_custom_object_status.assert_not_called()
    original['spec'] = {'podSelector': {}, 'ingress': []}
    cluster.policies[('sources', 'baseline')] = original
    cluster.reconcile()
    for ns in ('team-a', 'team-b', 'team-c'):
        assert cluster.policies[cluster.key(ns)]['spec'] == original['spec']
    assert cluster.ready()['status'] == 'True'


@pytest.mark.parametrize('cleanup', ['reference', 'deselection'])
def test_missing_source_still_allows_explicit_cleanup(cluster, cleanup):
    cluster.reconcile()
    del cluster.policies[('sources', 'baseline')]
    cluster.controller = cluster.new_controller()
    retained = deepcopy(cluster.policies[cluster.key('team-b')])
    if cleanup == 'reference':
        cluster.replications['baseline']['spec']['policies'] = []
    else:
        cluster.namespaces[0]['metadata']['labels'] = {'profile': 'no'}
    cluster.reset_writes()
    cluster.reconcile()
    assert cluster.key() not in cluster.policies
    if cleanup == 'reference':
        assert cluster.policies == {}
        assert cluster.ready()['status'] == 'True'
    else:
        assert cluster.policies[cluster.key('team-b')] == retained
        assert cluster.ready()['reason'] == 'SourceNotFound'
    cluster.networking.create_namespaced_network_policy.assert_not_called()
    cluster.networking.replace_namespaced_network_policy.assert_not_called()


def test_deleted_copy_is_recreated_only_with_available_source(cluster):
    cluster.reconcile()
    key = cluster.key()
    del cluster.policies[key]
    cluster.reset_writes()
    cluster.reconcile()
    cluster.networking.create_namespaced_network_policy.assert_called_once()
    assert cluster.policies[key]['spec'] == source()['spec']
    assert cluster.ready()['status'] == 'True'


def test_terminating_namespaces_do_not_receive_copies_and_are_cleaned(cluster):
    cluster.namespaces[0]['metadata'][
        'deletionTimestamp'
    ] = '2026-12-03T00:00:00Z'
    cluster.reconcile()
    assert cluster.key() not in cluster.policies
    assert cluster.key('team-b') in cluster.policies
    cluster.namespaces[1]['metadata'][
        'deletionTimestamp'
    ] = '2026-12-03T00:00:00Z'
    cluster.reset_writes()
    cluster.reconcile()
    assert cluster.key('team-b') not in cluster.policies
    cluster.networking.create_namespaced_network_policy.assert_not_called()
    cluster.networking.replace_namespaced_network_policy.assert_not_called()


def test_terminating_replication_leaves_copies_for_garbage_collection(cluster):
    cluster.reconcile()
    cluster.replications['baseline']['metadata'][
        'deletionTimestamp'
    ] = '2026-12-03T00:00:00Z'
    original = deepcopy(cluster.policies)
    cluster.namespaces = []
    cluster.reset_writes()
    cluster.reconcile()
    cluster.assert_no_policy_writes()
    cluster.custom.patch_cluster_custom_object_status.assert_not_called()
    assert cluster.policies == original


@pytest.mark.parametrize(
    'inventory', ['namespaces', 'policies', 'replications']
)
def test_list_failure_never_treated_as_empty_inventory(cluster, inventory):
    cluster.reconcile()
    cluster.replications['baseline']['spec']['policies'] = []
    original = deepcopy(cluster.policies)
    list_api = {
        'namespaces': cluster.core.list_namespace,
        'policies': cluster.networking.list_network_policy_for_all_namespaces,
        'replications': cluster.custom.list_cluster_custom_object,
    }[inventory]
    list_api.side_effect = ApiException(status=503)
    cluster.reset_writes()
    with pytest.raises(ApiException) as error:
        cluster.reconcile()
    assert error.value.status == 503
    cluster.assert_no_policy_writes()
    cluster.custom.patch_cluster_custom_object_status.assert_not_called()
    assert cluster.policies == original


@pytest.mark.parametrize('operation', ['create', 'replace', 'delete'])
def test_per_copy_conflict_continues_and_retries_with_correct_status(
    cluster, operation
):
    if operation != 'create':
        cluster.reconcile()
        if operation == 'replace':
            cluster.policies[('sources', 'baseline')]['spec'] = {
                'podSelector': {},
                'ingress': [],
            }
        else:
            cluster.replications['baseline']['spec']['policies'] = []
    api = getattr(cluster.networking, f'{operation}_namespaced_network_policy')
    successful_write = getattr(cluster, operation)

    def conflict(*args, **kwargs):
        namespace = args[0] if operation == 'create' else args[1]
        if namespace == 'team-a':
            raise ApiException(status=409)
        return successful_write(*args, **kwargs)

    api.side_effect = conflict
    cluster.reset_writes()
    cluster.reconcile()
    assert api.call_count == 2
    assert cluster.ready()['status'] == 'False'
    assert cluster.ready()['reason'] == (
        'DeleteFailed' if operation == 'delete' else 'WriteFailed'
    )
    assert '/'.join(cluster.key()) in cluster.ready()['message']
    assert '409' in cluster.ready()['message']
    if operation == 'delete':
        assert cluster.key('team-b') not in cluster.policies
    else:
        assert (
            cluster.policies[cluster.key('team-b')]['spec']
            == cluster.policies[('sources', 'baseline')]['spec']
        )
    status = deepcopy(cluster.replications['baseline']['status'])
    cluster.reset_writes()
    cluster.reconcile()
    assert cluster.replications['baseline']['status'] == status
    cluster.custom.patch_cluster_custom_object_status.assert_not_called()
    api.side_effect = successful_write
    cluster.reconcile()
    assert cluster.ready()['status'] == 'True'
    assert cluster.ready()['reason'] == 'Replicated'


def test_conditional_delete_conflict_protects_recreated_foreign_object(
    cluster,
):
    cluster.reconcile()
    key = cluster.key()
    original = deepcopy(cluster.policies[key])
    replacement = source(key[1], key[0])
    replacement['metadata']['uid'] = 'replacement-uid'
    cluster.replications['baseline']['spec']['policies'] = []

    def race(name, namespace, body, *, _request_timeout):
        if (namespace, name) == key:
            assert body == {
                'preconditions': {
                    'uid': original['metadata']['uid'],
                    'resourceVersion': original['metadata']['resourceVersion'],
                }
            }
            cluster.policies[key] = deepcopy(replacement)
            raise ApiException(status=409)
        return cluster.delete(
            name, namespace, body, _request_timeout=_request_timeout
        )

    cluster.networking.delete_namespaced_network_policy.side_effect = race
    cluster.reconcile()
    assert cluster.policies[key] == replacement
    assert cluster.key('team-b') not in cluster.policies
    assert cluster.ready()['reason'] == 'DeleteFailed'
    cluster.networking.delete_namespaced_network_policy.side_effect = (
        cluster.delete
    )
    cluster.reset_writes()
    cluster.reconcile()
    cluster.assert_no_policy_writes()
    assert cluster.policies[key] == replacement
    assert cluster.ready()['status'] == 'True'


def test_update_rv_conflict_preserves_concurrent_write_and_retries(cluster):
    cluster.reconcile()
    key = cluster.key()
    desired = {'podSelector': {}, 'ingress': []}
    cluster.policies[('sources', 'baseline')]['spec'] = deepcopy(desired)

    def race(name, namespace, body, *, _request_timeout):
        if (namespace, name) == key:
            assert body['metadata']['resourceVersion'] == '1'
            cluster.policies[key]['metadata']['annotations'][
                'concurrent'
            ] = 'keep'
            cluster.bump(cluster.policies[key])
        return cluster.replace(
            name, namespace, body, _request_timeout=_request_timeout
        )

    cluster.networking.replace_namespaced_network_policy.side_effect = race
    cluster.reconcile()
    assert cluster.policies[key]['spec'] != desired
    assert cluster.policies[cluster.key('team-b')]['spec'] == desired
    assert cluster.ready()['reason'] == 'WriteFailed'
    assert cluster.ready()['status'] == 'False'
    cluster.networking.replace_namespaced_network_policy.side_effect = (
        cluster.replace
    )
    cluster.reset_writes()
    cluster.reconcile()
    cluster.networking.replace_namespaced_network_policy.assert_called_once()
    body = cluster.networking.replace_namespaced_network_policy.call_args.args[
        2
    ]
    assert body['metadata']['resourceVersion'] == '2'
    assert body['metadata']['annotations']['concurrent'] == 'keep'
    assert cluster.policies[key]['spec'] == desired
    assert cluster.ready()['status'] == 'True'


def test_ready_timestamp_changes_only_when_ready_state_changes(cluster):
    cluster.reconcile()
    item = cluster.replications['baseline']
    condition = item['status']['conditions'][0]
    condition['lastTransitionTime'] = '2020-01-01T00:00:00Z'
    initial = datetime.fromisoformat(condition['lastTransitionTime'])
    item['metadata']['generation'] += 1
    cluster.reconcile()
    assert (
        datetime.fromisoformat(cluster.ready()['lastTransitionTime'])
        == initial
    )
    del cluster.policies[('sources', 'baseline')]
    cluster.reconcile()
    assert cluster.ready()['status'] == 'False'
    assert (
        datetime.fromisoformat(cluster.ready()['lastTransitionTime'])
        != initial
    )
    item['status']['conditions'][0][
        'lastTransitionTime'
    ] = '2021-01-01T00:00:00Z'
    failed = datetime.fromisoformat('2021-01-01T00:00:00Z')
    item['spec']['policies'].append(
        {'policySourceRef': {'namespace': 'sources', 'name': 'also-missing'}}
    )
    cluster.reconcile()
    assert (
        datetime.fromisoformat(cluster.ready()['lastTransitionTime']) == failed
    )
    assert 'sources/also-missing' in cluster.ready()['message']
    cluster.reset_writes()
    cluster.reconcile()
    cluster.custom.patch_cluster_custom_object_status.assert_not_called()


def test_unchanged_status_does_not_patch_timestamp_format(cluster):
    timestamp = '2026-12-03T10:00:00Z'
    cluster.reconcile()
    cluster.replications['baseline']['status']['conditions'][0][
        'lastTransitionTime'
    ] = timestamp
    cluster.reset_writes()
    cluster.reconcile()
    cluster.custom.patch_cluster_custom_object_status.assert_not_called()
    assert cluster.ready()['lastTransitionTime'] == timestamp


def test_watch_stop_joins_mock_watchers_without_network(cluster, monkeypatch):
    calls = []
    finished = []
    started = threading.Event()
    guard = threading.Lock()

    def watch(**kwargs):
        assert kwargs['initial_resource_version'] == 'inventory-rv'
        assert kwargs['load_config'] is False
        assert kwargs['loop'] is None
        assert isinstance(kwargs['queue'], Queue)
        for event in ('ADDED', 'MODIFIED', 'DELETED'):
            assert kwargs['event_handler']({'type': event}) == ('RESYNC', None)
        assert kwargs['event_handler']({'type': 'BOOKMARK'}) is None
        assert kwargs['refresh_resource_version']() == 'inventory-rv'
        with guard:
            calls.append(kwargs)
            if len(calls) == 3:
                started.set()
        assert kwargs['stop_event'].wait(5)
        with guard:
            finished.append(kwargs['watch_name'])

    watcher = MagicMock(side_effect=watch)
    monkeypatch.setattr(policy_replication, 'run_watch_loop', watcher)

    def reconcile():
        assert threading.current_thread() is threading.main_thread()
        assert started.wait(3)
        cluster.controller.stop.set()

    cluster.controller.reconcile = MagicMock(side_effect=reconcile)
    cluster.controller.watch()
    assert cluster.controller.stop.is_set()
    assert {call['watch_name'] for call in calls} == {
        'policy-replication/namespaces',
        'policy-replication/policies',
        'policy-replication/replications',
    }
    assert set(finished) == {call['watch_name'] for call in calls}
    cluster.controller.reconcile.assert_called_once_with()


@pytest.mark.parametrize('failure', ['initial-list', 'watch-worker'])
def test_watch_startup_worker_failure_stops_other_workers(
    cluster, monkeypatch, failure
):
    if failure == 'initial-list':
        cluster.core.list_namespace.side_effect = ApiException(status=503)

    def watch(**kwargs):
        if (
            failure == 'watch-worker'
            and kwargs['watch_name'] == 'policy-replication/namespaces'
        ):
            raise RuntimeError('watch startup failed')
        assert kwargs['stop_event'].wait(5)

    monkeypatch.setattr(policy_replication, 'run_watch_loop', watch)
    cluster.controller.reconcile = MagicMock()

    with pytest.raises(
        RuntimeError, match='^PolicyReplication watcher stopped$'
    ):
        cluster.controller.watch()
    assert cluster.controller.stop.is_set()
    cluster.assert_no_policy_writes()


@pytest.mark.parametrize('outcome', ['return', 'interrupt', 'failure'])
def test_runner_main_always_stops_and_restores_signal_handler(
    monkeypatch, outcome
):
    controller = SimpleNamespace(stop=threading.Event())
    error = {
        'return': None,
        'interrupt': KeyboardInterrupt,
        'failure': RuntimeError,
    }[outcome]
    controller.watch = MagicMock(side_effect=error)
    constructor = MagicMock(return_value=controller)
    monkeypatch.setattr(runner, 'PolicyReplicationController', constructor)

    previous = object()
    handler = MagicMock(return_value=previous)
    monkeypatch.setattr(runner.signal, 'signal', handler)
    if error is None:
        runner.main()
    else:
        with pytest.raises(error):
            runner.main()
    assert handler.call_count == 2
    assert handler.call_args_list[0].args[0] == signal.SIGTERM
    assert callable(handler.call_args_list[0].args[1])
    assert handler.call_args_list[1].args == (signal.SIGTERM, previous)
    assert controller.stop.is_set()
    controller.watch.assert_called_once_with()


def test_partial_watcher_thread_start_failure_stops_started_worker(
    cluster, monkeypatch
):
    workers = [MagicMock(), MagicMock(), MagicMock()]
    workers[1].start.side_effect = RuntimeError('cannot start watcher thread')
    constructor = MagicMock(side_effect=workers)
    # Replace only this module's threading binding, not pytest's threads.
    monkeypatch.setattr(
        policy_replication, 'threading', SimpleNamespace(Thread=constructor)
    )
    watch = MagicMock()
    monkeypatch.setattr(policy_replication, 'run_watch_loop', watch)

    with pytest.raises(RuntimeError, match='cannot start watcher thread'):
        cluster.controller.watch()
    assert cluster.controller.stop.is_set()
    workers[0].join.assert_called_once()
    workers[2].start.assert_not_called()
    watch.assert_not_called()
    cluster.assert_no_policy_writes()


def test_runner_loads_config_without_api(monkeypatch):
    configure = MagicMock()
    monkeypatch.setattr(runner.k8s_config, 'load_incluster_config', configure)
    main = MagicMock()
    monkeypatch.setattr(runner, 'main', main)
    runner.run()
    configure.assert_called_once_with()
    main.assert_called_once_with()


def test_reconcile_uses_calling_thread(cluster):
    original = cluster.core.list_namespace.side_effect
    caller = threading.get_ident()

    def list_namespaces(**kwargs):
        assert threading.get_ident() == caller
        return original(**kwargs)

    cluster.core.list_namespace.side_effect = list_namespaces
    cluster.reconcile()
    assert cluster.ready()['status'] == 'True'


def test_sigterm_stops_reconciliation_before_next_write(cluster, monkeypatch):
    previous = signal.getsignal(signal.SIGTERM)

    def create(*args, **kwargs):
        result = cluster.create(*args, **kwargs)
        signal.raise_signal(signal.SIGTERM)
        return result

    cluster.networking.create_namespaced_network_policy.side_effect = create
    cluster.controller.watch = cluster.controller.reconcile
    monkeypatch.setattr(
        runner, 'PolicyReplicationController', lambda: cluster.controller
    )
    runner.main()
    assert signal.getsignal(signal.SIGTERM) == previous
    assert cluster.controller.stop.is_set()
    cluster.networking.create_namespaced_network_policy.assert_called_once()
    cluster.custom.patch_cluster_custom_object_status.assert_not_called()


def test_reconcile_stop_between_inventory_reads(cluster):
    original = cluster.core.list_namespace.side_effect

    def list_namespaces(**kwargs):
        cluster.controller.stop.set()
        return original(**kwargs)

    cluster.core.list_namespace.side_effect = list_namespaces
    cluster.reconcile()
    list_policies = cluster.networking.list_network_policy_for_all_namespaces
    list_policies.assert_not_called()
    cluster.custom.list_cluster_custom_object.assert_not_called()
    cluster.assert_no_policy_writes()


def test_watch_idle_stop_checks_flag_without_waiting_for_resync(
    cluster, monkeypatch
):
    queue = MagicMock()

    def get(**kwargs):
        assert kwargs == {'timeout': 1}
        cluster.controller.stop.set()
        raise Empty

    queue.get.side_effect = get
    monkeypatch.setattr(policy_replication, 'Queue', lambda: queue)
    workers = [MagicMock(), MagicMock(), MagicMock()]
    monkeypatch.setattr(
        policy_replication,
        'threading',
        SimpleNamespace(Thread=MagicMock(side_effect=workers)),
    )
    cluster.controller.watch()
    queue.get.assert_called_once_with(timeout=1)
    for worker in workers:
        worker.join.assert_called_once()
    cluster.assert_no_policy_writes()


def test_watch_periodic_resync_remains_thirty_seconds(cluster, monkeypatch):
    queue = MagicMock()
    now = 0

    def get(**kwargs):
        nonlocal now
        assert kwargs == {'timeout': 1}
        now += 15
        raise Empty

    queue.get.side_effect = get
    queue.get_nowait.side_effect = Empty
    monkeypatch.setattr(policy_replication, 'Queue', lambda: queue)
    monkeypatch.setattr(policy_replication, 'monotonic', lambda: now)
    workers = [MagicMock(), MagicMock(), MagicMock()]
    monkeypatch.setattr(
        policy_replication,
        'threading',
        SimpleNamespace(Thread=MagicMock(side_effect=workers)),
    )
    cluster.controller.reconcile = MagicMock(
        side_effect=cluster.controller.stop.set
    )
    cluster.controller.watch()
    assert queue.get.call_count == 2
    cluster.controller.reconcile.assert_called_once_with()


def test_sync_watch_helper_handles_events_and_expired_resource_version(
    monkeypatch,
):
    stop = threading.Event()
    queue = Queue()
    watcher = MagicMock()

    def events():
        yield {
            'type': 'ADDED',
            'object': {'metadata': {'resourceVersion': '3'}},
        }
        stop.set()

    watcher.stream.side_effect = [ApiException(status=410), events()]
    monkeypatch.setattr(
        watch_helper.k8s_watch, 'Watch', MagicMock(return_value=watcher)
    )
    refresh = MagicMock(return_value='2')
    list_fn = MagicMock()
    watch_helper.run_watch_loop(
        watch_name='policy-replication/test',
        list_fn=list_fn,
        event_handler=lambda event: ('RESYNC', None),
        queue=queue,
        loop=None,
        stop_event=stop,
        initial_resource_version='1',
        refresh_resource_version=refresh,
        load_config=False,
    )
    assert queue.get_nowait() == ('RESYNC', None)
    assert queue.empty()
    refresh.assert_called_once_with()
    assert watcher.stream.call_args_list[0].kwargs['resource_version'] == '1'
    assert watcher.stream.call_args_list[1].kwargs['resource_version'] == '2'
    watcher.stop.assert_called_once_with()
