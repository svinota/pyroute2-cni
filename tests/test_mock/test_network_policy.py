from copy import deepcopy

import pytest

from pyroute2_cni.controllers.network_policy_controller import (
    compile_policies,
    matches,
)
from pyroute2_cni.crds.vrf_domain import VRFAttachment, VRFDomain


@pytest.mark.parametrize(
    'operator,labels,expected',
    [
        ('In', {'role': 'client'}, True),
        ('In', {}, False),
        ('NotIn', {}, True),
        ('NotIn', {'role': 'client'}, False),
        ('Exists', {}, False),
        ('Exists', {'role': 'client'}, True),
        ('DoesNotExist', {}, True),
        ('DoesNotExist', {'role': 'client'}, False),
    ],
)
def test_selector_expressions(operator, labels, expected):
    assert (
        matches(
            {
                'matchExpressions': [
                    {'key': 'role', 'operator': operator, 'values': ['client']}
                ]
            },
            labels,
        )
        is expected
    )


@pytest.fixture
def inputs():
    return {
        'pods': {
            'server': {
                'metadata': {'namespace': 'backend', 'labels': {'app': 'web'}}
            },
            'client': {
                'metadata': {
                    'namespace': 'frontend',
                    'labels': {'role': 'client'},
                }
            },
            'foreign': {
                'metadata': {
                    'namespace': 'frontend',
                    'labels': {'role': 'client'},
                }
            },
        },
        'namespaces': {
            'frontend': {'metadata': {'labels': {'team': 'public'}}}
        },
        'allocations': {
            'server': ('node-a', 42, '10.0.0.2'),
            'client': ('node-b', 42, '10.0.0.3'),
            'foreign': ('node-b', 43, '10.0.0.4'),
            'unknown': ('node-a', 42, '10.0.0.5'),
        },
        'domains': {
            vrf: VRFDomain(
                name=f'vrf-{vrf}',
                vrf=vrf,
                table=vrf,
                prefix='10.0.0.0',
                prefixlen=16,
                ipblocklen=24,
                attachments=[VRFAttachment('l3vni', vrf, 4789)],
            )
            for vrf in (42, 43)
        },
        'node_name': 'node-a',
    }


@pytest.fixture
def policy():
    return {
        'metadata': {
            'namespace': 'backend',
            'name': 'web',
            'uid': '7b6c8e21-4a93-4f05-9d72-1e8b3c6a204f',
        },
        'spec': {
            'podSelector': {'matchLabels': {'app': 'web'}},
            'ingress': [
                {
                    'from': [
                        {
                            'namespaceSelector': {
                                'matchLabels': {'team': 'public'}
                            },
                            'podSelector': {'matchLabels': {'role': 'client'}},
                        }
                    ],
                    'ports': [{'port': 8080, 'endPort': 8081}],
                }
            ],
        },
    }


def test_policy_chains_and_explicit_allow(inputs, policy):
    state, warnings = compile_policies([], **inputs)
    assert state['cidr_sets'] == {}
    assert state['allow_unselected'] == (('l3br-42', '10.0.0.2'),)
    assert ('l3br-42', '10.0.0.5') in state['sets']['managed']
    assert not warnings

    for uid, namespace, role, address in [
        ('namespace-only', 'frontend', 'other', '10.0.0.6'),
        ('pod-only', 'private', 'client', '10.0.0.7'),
    ]:
        inputs['pods'][uid] = {
            'metadata': {'namespace': namespace, 'labels': {'role': role}}
        }
        inputs['allocations'][uid] = ('node-b', 42, address)
    inputs['namespaces']['private'] = {
        'metadata': {'labels': {'team': 'private'}}
    }

    state, warnings = compile_policies([policy], **inputs)
    chain = f'np_{policy["metadata"]["uid"]}'
    assert state['sets'][f'{chain}_targets'] == (('l3br-42', '10.0.0.2'),)
    assert state['sets'][f'{chain}_r0_p0'] == (('l3br-42', '10.0.0.3'),)
    assert state['cidr_sets'] == {}
    assert state['chains'][chain]['allow'] == (
        (f'{chain}_r0_p0', 'tcp', 8080, 8081),
    )
    assert state['chains'][chain]['tail'] == 'return'
    assert not state['allow_unselected']
    assert not warnings

    deny = deepcopy(policy)
    deny['metadata']['name'] = 'default-deny'
    deny['metadata']['uid'] = 'e42015c3-79b2-467a-8526-30fdeb981a64'
    deny['spec']['ingress'] = []
    deny_chain = f'np_{deny["metadata"]["uid"]}'
    state, _ = compile_policies([deny, policy], **inputs)
    assert (
        state['sets'][f'{deny_chain}_targets']
        == state['sets'][f'{chain}_targets']
    )
    assert not state['chains'][deny_chain]['allow']
    assert state['chains'][chain]['allow']
    assert not state['allow_unselected']
    assert compile_policies([policy, deny], **inputs)[0] == state


@pytest.mark.parametrize('policy_types', [['Ingress'], ['Egress']])
def test_policy_names_stable_when_other_policy_added_or_reordered(
    inputs, policy, policy_types
):
    original, _ = compile_policies([policy], **inputs)
    chain = f'np_{policy["metadata"]["uid"]}'
    other = deepcopy(policy)
    other['metadata']['name'] = 'aaa'
    other['metadata']['uid'] = 'e42015c3-79b2-467a-8526-30fdeb981a64'
    other['spec']['policyTypes'] = policy_types

    combined, _ = compile_policies([other, policy], **inputs)
    assert combined['chains'][chain] == original['chains'][chain]
    for name, values in original['sets'].items():
        assert combined['sets'][name] == values
    assert compile_policies([policy, other], **inputs)[0] == combined


def test_recreated_policy_uses_new_uid(inputs, policy):
    original, _ = compile_policies([policy], **inputs)
    chain = f'np_{policy["metadata"]["uid"]}'
    policy['metadata']['uid'] = '32f8b640-25ce-4a97-b106-8e94d3c572af'
    recreated, _ = compile_policies([policy], **inputs)
    new_chain = f'np_{policy["metadata"]["uid"]}'

    assert set(original['chains']) == {chain}
    assert set(recreated['chains']) == {new_chain}
    assert (
        original['chains'][chain]['policy']
        == recreated['chains'][new_chain]['policy']
    )
    assert set(recreated['sets']) == {
        'managed',
        f'{new_chain}_targets',
        f'{new_chain}_r0_p0',
    }


def test_policy_uid_required(inputs, policy):
    del policy['metadata']['uid']
    with pytest.raises(KeyError, match='uid'):
        compile_policies([policy], **inputs)


@pytest.mark.parametrize(
    'unsupported',
    [
        {'ports': [{'port': 'http'}]},
        {'ports': [{'protocol': 'SCTP', 'port': 8080}]},
        {'from': [{'ipBlock': {'cidr': '2001:db8::/64'}}]},
    ],
)
def test_unsupported_does_not_open_ingress(inputs, policy, unsupported):
    policy['spec']['ingress'][0].update(unsupported)
    state, warnings = compile_policies([policy], **inputs)
    chain = f'np_{policy["metadata"]["uid"]}'
    assert not state['chains'][chain]['allow']
    assert not state['allow_unselected']
    assert warnings


@pytest.mark.parametrize(
    'block,expected',
    [
        ({'cidr': '192.0.2.19/32'}, ('192.0.2.19/32',)),
        ({'cidr': '192.0.2.19/24'}, ('192.0.2.0/24',)),
        ({'cidr': '0.0.0.0/0'}, ('0.0.0.0/0',)),
        ({'cidr': '0.0.0.0/0', 'except': ['128.0.0.0/1']}, ('0.0.0.0/1',)),
        (
            {
                'cidr': '192.0.2.19/24',
                'except': [
                    '192.0.2.129/26',
                    '192.0.2.0/27',
                    '192.0.2.32/27',
                    '192.0.2.0/28',
                    '192.0.2.0/27',
                ],
            },
            ('192.0.2.64/26', '192.0.2.192/26'),
        ),
        (
            {
                'cidr': '192.0.2.0/24',
                'except': ['192.0.2.128/25', '192.0.2.0/25'],
            },
            (),
        ),
    ],
)
def test_ipblock_canonical_cidr_sets(inputs, policy, block, expected):
    policy['spec']['ingress'] = [{'from': [{'ipBlock': block}]}]
    chain = f'np_{policy["metadata"]["uid"]}'
    peer = f'{chain}_r0_p0'

    state, warnings = compile_policies([policy], **inputs)

    assert state['cidr_sets'] == {peer: expected}
    assert set(state['sets']) == {'managed', f'{chain}_targets'}
    assert state['sets'][f'{chain}_targets'] == (('l3br-42', '10.0.0.2'),)
    assert state['chains'][chain]['allow'] == (
        (peer, 'tcp', 0, 65535),
        (peer, 'udp', 0, 65535),
    )
    assert not state['allow_unselected']
    assert not warnings


@pytest.mark.parametrize(
    'peer',
    [
        {'ipBlock': None},
        {'ipBlock': []},
        {'ipBlock': {}},
        {'ipBlock': {'cidr': None}},
        {'ipBlock': {'cidr': 123}},
        {'ipBlock': {'cidr': '192.0.2.1'}},
        {'ipBlock': {'cidr': 'not-a-network/24'}},
        {'ipBlock': {'cidr': '2001:db8::/64'}},
        {'ipBlock': {'cidr': '192.0.2.0/24', 'except': None}},
        {'ipBlock': {'cidr': '192.0.2.0/24', 'except': '192.0.2.0/25'}},
        {'ipBlock': {'cidr': '192.0.2.0/24', 'except': [123]}},
        {'ipBlock': {'cidr': '192.0.2.0/24', 'except': ['192.0.2.1']}},
        {'ipBlock': {'cidr': '192.0.2.0/24', 'except': ['bad/25']}},
        {'ipBlock': {'cidr': '192.0.2.0/24', 'except': ['2001:db8::/65']}},
        {'ipBlock': {'cidr': '192.0.2.0/24', 'except': ['198.51.100.0/25']}},
        {'ipBlock': {'cidr': '192.0.2.0/24', 'except': ['192.0.2.0/24']}},
        {'ipBlock': {'cidr': '192.0.2.0/24', 'except': ['192.0.2.0/23']}},
        {'ipBlock': {'cidr': '192.0.2.0/24'}, 'podSelector': {}},
        {'ipBlock': {'cidr': '192.0.2.0/24'}, 'namespaceSelector': {}},
        {
            'ipBlock': {
                'cidr': '192.0.2.0/24',
                'except': ['192.0.2.0/25', '198.51.100.0/25'],
            }
        },
    ],
)
def test_invalid_ipblock_skips_whole_peer(inputs, policy, peer):
    rule = policy['spec']['ingress'][0]
    rule['from'] = [peer]
    chain = f'np_{policy["metadata"]["uid"]}'

    state, warnings = compile_policies([policy], **inputs)
    assert warnings
    assert not state['chains'][chain]['allow']
    assert not state['cidr_sets']
    assert not state['allow_unselected']
    assert state['sets'][f'{chain}_targets'] == (('l3br-42', '10.0.0.2'),)


def test_invalid_ipblock_does_not_hide_valid_siblings(inputs, policy):
    rule = policy['spec']['ingress'][0]
    selector = rule['from'][0]
    rule['from'] = [
        {
            'ipBlock': {
                'cidr': '192.0.2.0/24',
                'except': ['192.0.2.0/25', '198.51.100.0/25'],
            }
        },
        selector,
        {'ipBlock': {'cidr': '203.0.113.0/24'}},
    ]
    chain = f'np_{policy["metadata"]["uid"]}'
    state, warnings = compile_policies([policy], **inputs)
    assert warnings
    assert state['chains'][chain]['allow'] == (
        (f'{chain}_r0_p1', 'tcp', 8080, 8081),
        (f'{chain}_r0_p2', 'tcp', 8080, 8081),
    )
    assert state['cidr_sets'] == {f'{chain}_r0_p2': ('203.0.113.0/24',)}
    assert set(state['sets']) == {
        'managed',
        f'{chain}_targets',
        f'{chain}_r0_p1',
    }
    assert state['sets'][f'{chain}_r0_p1'] == (('l3br-42', '10.0.0.3'),)
    assert not state['allow_unselected']


def test_ipblock_grants_are_additive_and_independent_of_allocations(
    inputs, policy
):
    selector = policy['spec']['ingress'][0]['from'][0]
    policy['spec']['ingress'] = [
        {
            'from': [
                {
                    'ipBlock': {
                        'cidr': '10.0.0.0/24',
                        'except': ['10.0.0.0/25'],
                    }
                },
                selector,
            ],
            'ports': [{'protocol': 'UDP', 'port': 53}],
        },
        {
            'from': [{'ipBlock': {'cidr': '10.0.0.0/25'}}],
            'ports': [{'port': 8080, 'endPort': 8081}],
        },
    ]
    other = deepcopy(policy)
    other['metadata'].update(uid='other', name='other')
    other['spec']['ingress'] = [
        {'from': [{'ipBlock': {'cidr': '10.0.0.3/32'}}]}
    ]
    chain = f'np_{policy["metadata"]["uid"]}'

    state, warnings = compile_policies([policy, other], **inputs)
    assert not warnings
    assert state['cidr_sets'] == {
        f'{chain}_r0_p0': ('10.0.0.128/25',),
        f'{chain}_r1_p0': ('10.0.0.0/25',),
        'np_other_r0_p0': ('10.0.0.3/32',),
    }
    assert state['sets'][f'{chain}_r0_p1'] == (('l3br-42', '10.0.0.3'),)
    assert state['chains'][chain]['allow'] == (
        (f'{chain}_r0_p0', 'udp', 53, 53),
        (f'{chain}_r0_p1', 'udp', 53, 53),
        (f'{chain}_r1_p0', 'tcp', 8080, 8081),
    )
    assert state['chains']['np_other']['allow'] == (
        ('np_other_r0_p0', 'tcp', 0, 65535),
        ('np_other_r0_p0', 'udp', 0, 65535),
    )
    assert not state['allow_unselected']
    assert compile_policies([other, policy], **inputs)[0] == state

    del inputs['allocations']['client']
    inputs['allocations']['foreign'] = ('node-b', 99, '198.51.100.9')
    inputs['pods']['remote-server'] = deepcopy(inputs['pods']['server'])
    inputs['allocations']['remote-server'] = ('node-b', 99, '10.0.0.20')
    changed, warnings = compile_policies([policy, other], **inputs)
    assert not warnings
    assert changed['cidr_sets'] == state['cidr_sets']
    assert changed['chains'] == state['chains']
    assert changed['sets'][f'{chain}_targets'] == (('l3br-42', '10.0.0.2'),)
    assert not changed['sets'][f'{chain}_r0_p1']

    inputs['node_name'] = 'node-c'
    no_targets, warnings = compile_policies([policy, other], **inputs)
    assert not warnings
    assert no_targets['cidr_sets'] == state['cidr_sets']
    assert no_targets['chains'] == state['chains']
    assert not no_targets['sets'][f'{chain}_targets']


@pytest.mark.parametrize(
    'ports,expected',
    [
        (None, ((None, 'tcp', 0, 65535), (None, 'udp', 0, 65535))),
        ([], ((None, 'tcp', 0, 65535), (None, 'udp', 0, 65535))),
        ([{}], ((None, 'tcp', 0, 65535),)),
        ([{'protocol': 'UDP'}], ((None, 'udp', 0, 65535),)),
        ([{'port': 8080}], ((None, 'tcp', 8080, 8080),)),
    ],
)
def test_port_defaults(inputs, policy, ports, expected):
    rule = {} if ports is None else {'ports': ports}
    policy['spec']['ingress'] = [rule]
    state, _ = compile_policies([policy], **inputs)
    chain = f'np_{policy["metadata"]["uid"]}'
    assert state['chains'][chain]['allow'] == expected


def test_egress_only_does_not_isolate_ingress(inputs, policy):
    spec = policy['spec']
    spec['policyTypes'] = ['Egress']
    del spec['ingress']
    spec['egress'] = []
    state, warnings = compile_policies([policy], **inputs)
    chain = f'np_{policy["metadata"]["uid"]}_egress'
    assert set(state['chains']) == {chain}
    assert state['chains'][chain]['direction'] == 'egress'
    assert state['chains'][chain]['allow'] == ()
    assert state['egress_selected'] == (
        ('l3br-42', '10.0.0.2'),
        ('vrf-42', '10.0.0.2'),
    )
    assert state['allow_unselected'] == (('l3br-42', '10.0.0.2'),)
    assert not warnings


def test_selector_namespace_scope_and_label_changes(inputs, policy):
    chain = f'np_{policy["metadata"]["uid"]}'
    peer = policy['spec']['ingress'][0]['from'][0]
    del peer['namespaceSelector']
    state, _ = compile_policies([policy], **inputs)
    assert not state['sets'][f'{chain}_r0_p0']

    inputs['pods']['client']['metadata']['namespace'] = 'backend'
    state, _ = compile_policies([policy], **inputs)
    assert state['sets'][f'{chain}_r0_p0'] == (('l3br-42', '10.0.0.3'),)

    inputs['pods']['server']['metadata']['labels']['app'] = 'other'
    state, _ = compile_policies([policy], **inputs)
    assert not state['sets'][f'{chain}_targets']
    assert state['allow_unselected'] == (('l3br-42', '10.0.0.2'),)


def test_missing_local_vrf_is_not_treated_as_unmanaged(inputs):
    del inputs['domains'][42]
    with pytest.raises(KeyError):
        compile_policies([], **inputs)
