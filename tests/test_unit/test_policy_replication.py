import subprocess
from configparser import ConfigParser
from copy import deepcopy
from dataclasses import FrozenInstanceError
from datetime import datetime
from pathlib import Path

import pytest

from pyroute2_cni.controllers.policy_replication_controller import copy_name
from pyroute2_cni.crds.policy_replication import (
    PolicyReplication,
    PolicyReplicationCondition,
    PolicyReplicationStatus,
    PolicySourceRef,
    parse_policy_replication,
)


def test_parse_preserves_selector_and_explicit_source_references():
    item = {
        'metadata': {
            'name': 'baseline',
            'uid': 'replication-uid',
            'generation': 7,
        },
        'spec': {
            'namespaceSelector': {
                'matchLabels': {'profile': 'restricted'},
                'matchExpressions': [
                    {'key': 'excluded', 'operator': 'DoesNotExist'}
                ],
            },
            'policies': [
                {'policySourceRef': {'name': 'deny', 'namespace': 'sources'}},
                {'policySourceRef': {'name': 'allow', 'namespace': 'other'}},
                {'policySourceRef': {'name': 'deny', 'namespace': 'sources'}},
            ],
        },
    }
    original = deepcopy(item)
    parsed = parse_policy_replication(item)
    assert parsed == PolicyReplication(
        name='baseline',
        uid='replication-uid',
        generation=7,
        namespace_selector=item['spec']['namespaceSelector'],
        policies=(
            PolicySourceRef('sources', 'deny'),
            PolicySourceRef('other', 'allow'),
            PolicySourceRef('sources', 'deny'),
        ),
        status=None,
    )
    assert item == original
    assert len(set(parsed.policies)) == 2
    with pytest.raises(FrozenInstanceError):
        parsed.uid = 'changed'
    with pytest.raises(FrozenInstanceError):
        parsed.policies[0].name = 'changed'


def test_copy_name_is_deterministic_bounded_and_scoped_to_owner_and_source():
    ref = PolicySourceRef('sources', 'baseline')
    owner = PolicyReplication('baseline', 'uid-1', 1, {}, (ref,), None)
    name = copy_name(owner, ref)
    assert copy_name(owner, ref) == name
    assert name.startswith('replica-')
    assert len(name) <= 63
    assert set(name) <= set('abcdefghijklmnopqrstuvwxyz0123456789-')
    # Selection, generation, and replication name are not the copy identity.
    changed = PolicyReplication(
        'renamed', 'uid-1', 9, {'matchLabels': {'x': 'y'}}, (), None
    )
    assert copy_name(changed, ref) == name
    identities = {
        name,
        copy_name(
            PolicyReplication('baseline', 'uid-2', 1, {}, (ref,), None), ref
        ),
        copy_name(owner, PolicySourceRef('other', 'baseline')),
        copy_name(owner, PolicySourceRef('sources', 'other')),
    }
    assert len(identities) == 4


@pytest.mark.parametrize(
    'condition_status,timestamp',
    [
        ('True', '2026-12-03T10:00:00Z'),
        ('True', '2026-12-03T10:00:00+00:00'),
        ('True', '2026-12-03T13:00:00+03:00'),
        ('False', '2026-12-03T10:00:00Z'),
        ('Unknown', '2026-12-03T10:00:00Z'),
    ],
)
def test_status_parse_and_render_roundtrip(condition_status, timestamp):
    resource = {
        'metadata': {
            'name': 'baseline',
            'uid': 'replication-uid',
            'generation': 7,
        },
        'spec': {'namespaceSelector': {}, 'policies': []},
        'status': {
            'observedGeneration': 7,
            'conditions': [
                {
                    'type': 'Ready',
                    'status': condition_status,
                    'observedGeneration': 6,
                    'reason': 'Replicated',
                    'message': '',
                    'lastTransitionTime': timestamp,
                }
            ],
        },
    }
    original = deepcopy(resource)
    parsed = parse_policy_replication(resource)
    condition = PolicyReplicationCondition(
        type='Ready',
        status=condition_status,
        observed_generation=6,
        reason='Replicated',
        message='',
        last_transition_time=datetime.fromisoformat(timestamp),
    )
    assert parsed.status == PolicyReplicationStatus(
        observed_generation=7, conditions=[condition]
    )
    assert resource == original
    rendered = parsed.status.render()
    expected = deepcopy(original['status'])
    expected['conditions'][0][
        'lastTransitionTime'
    ] = condition.last_transition_time.isoformat()
    assert rendered == expected
    resource['status'] = rendered
    assert parse_policy_replication(resource) == parsed


def test_status_models_are_frozen():
    condition = PolicyReplicationCondition(
        type='Ready',
        status='True',
        observed_generation=1,
        reason='Replicated',
        message='',
        last_transition_time=datetime.fromisoformat('2026-12-03T10:00:00Z'),
    )
    status = PolicyReplicationStatus(1, [condition])
    with pytest.raises(FrozenInstanceError):
        condition.status = 'changed'
    with pytest.raises(FrozenInstanceError):
        status.observed_generation = 8


@pytest.mark.parametrize(
    'status,expected',
    [
        (None, None),
        ({}, PolicyReplicationStatus(None, [])),
        ({'conditions': []}, PolicyReplicationStatus(None, [])),
        ({'conditions': None}, PolicyReplicationStatus(None, [])),
        ({'observedGeneration': 0}, PolicyReplicationStatus(0, [])),
    ],
)
def test_parse_optional_status(status, expected):
    resource = {
        'metadata': {
            'name': 'baseline',
            'uid': 'replication-uid',
            'generation': 1,
        },
        'spec': {'namespaceSelector': {}, 'policies': []},
        'status': status,
    }
    parsed = parse_policy_replication(resource)
    assert parsed.status == expected
    if parsed.status is not None:
        assert parsed.status.render() == (
            {}
            if parsed.status.observed_generation is None
            else {'observedGeneration': parsed.status.observed_generation}
        )


def test_replicator_console_entrypoint():
    root = Path(__file__).resolve().parents[2]
    config = ConfigParser()
    config.read(root / 'setup.cfg')
    scripts = {}
    for line in config['options.entry_points']['console_scripts'].splitlines():
        if line.strip():
            name, target = line.split('=', 1)
            scripts[name.strip()] = target.strip()
    assert scripts['pyroute2-replicator'] == 'pyroute2_cni.replicator:run'


def test_start_script_dispatches_replicator():
    root = Path(__file__).resolve().parents[2]
    # Capture the exec target without requiring an installed container image.
    result = subprocess.run(
        [
            'bash',
            '-c',
            'exec() { printf "%s\\n" "$@"; }; . "$1" replicator',
            'bash',
            str(root / 'images/cni/start.sh'),
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=5,
    )
    assert result.stdout.splitlines() == ['/usr/local/bin/pyroute2-replicator']
    assert not result.stderr
