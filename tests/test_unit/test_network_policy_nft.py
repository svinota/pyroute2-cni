import json
import shutil
import subprocess
from io import StringIO

import pytest

from pyroute2_cni.network_policy_nft import TABLE, compile_commands, run


@pytest.fixture
def state():
    chain = 'np_7b6c8e21-4a93-4f05-9d72-1e8b3c6a204f'
    return {
        'node': 'node-a',
        'warnings': [],
        'sets': {
            'managed': [['l3br-42', '10.0.0.2'], ['l3br-43', '10.0.0.2']],
            f'{chain}_targets': [['l3br-42', '10.0.0.2']],
            f'{chain}_r0_p0': [['l3br-42', '10.0.0.3']],
        },
        'chains': {
            chain: {
                'policy': 'backend/web',
                'targets': f'{chain}_targets',
                'allow': [[f'{chain}_r0_p0', 'tcp', 8080, 8081]],
                'tail': 'return',
            }
        },
        'allow_unselected': [['l3br-43', '10.0.0.2']],
    }


def test_complete_replacement_and_policy_rules(state):
    commands = compile_commands(state, node_sources=['192.0.2.10'])
    chain = next(iter(state['chains']))
    assert commands[:3] == [
        'add table ip pyroute2-cni-policy',
        'delete table ip pyroute2-cni-policy',
        'add table ip pyroute2-cni-policy',
    ]
    assert not any(command.startswith('flush ') for command in commands)
    assert (
        f'add rule {TABLE} {chain} meta l4proto tcp oifname . ip saddr '
        f'@{chain}_r0_p0 tcp dport 8080-8081 counter accept'
    ) in commands
    assert (
        f'add rule {TABLE} forward oifname . ip daddr '
        f'@{chain}_targets counter jump {chain}'
    ) in commands
    assert f'add rule {TABLE} {chain} counter return' in commands
    assert commands[-1] == (
        f'add rule {TABLE} forward '
        'oifname . ip daddr @allow_unselected counter accept'
    )
    assert (
        f'add rule {TABLE} {chain} '
        'ct state { established, related } counter accept'
    ) in commands


def test_stateful_accept_is_first_in_every_policy_chain(state):
    policy = next(iter(state['chains'].values()))
    state['chains']['np_e42015c3-79b2-467a-8526-30fdeb981a64'] = {
        **policy,
        'policy': 'backend/default-deny',
        'allow': [],
    }
    commands = compile_commands(state, node_sources=['192.0.2.10'])
    expected = []
    for name, policy in sorted(state['chains'].items()):
        prefix = f'add rule {TABLE} {name}'
        rule = f'{prefix} ct state {{ established, related }} counter accept'
        rules = [
            command for command in commands if command.startswith(f'{prefix} ')
        ]
        assert rules[0] == rule
        assert rules[-1] == f'{prefix} counter return'
        if not policy['allow']:
            assert rules == [rule, f'{prefix} counter return']
        expected.append(rule)

    assert [
        command for command in commands if ' ct state ' in command
    ] == expected
    assert not any(
        'ct state' in command
        for command in commands
        if command.startswith(f'add rule {TABLE} forward ')
    )


def test_no_stateful_exception_without_policy_chains(state):
    state['chains'] = {}
    commands = compile_commands(state, node_sources=['192.0.2.10'])
    assert not any('ct state' in command for command in commands)


def test_ip_family_and_rule_counters(state):
    commands = compile_commands(state, node_sources=['192.0.2.10'])
    assert all(command.split()[2] == 'ip' for command in commands)
    assert not any(
        'meta obrname' in cmd or 'meta protocol' in cmd for cmd in commands
    )
    rules = [cmd for cmd in commands if cmd.startswith('add rule ')]
    assert rules
    for rule in rules:
        words = rule.split()
        assert words.count('counter') == 1
        assert words[words.index('counter') + 1] in {
            'accept',
            'jump',
            'return',
        }
    forward = f'add rule {TABLE} forward'
    assert f'{forward} meta l4proto != {{ tcp, udp }} counter accept' in rules
    assert f'{forward} oifname . ip daddr != @managed counter accept' in rules
    assert f'{forward} ip saddr {{ 192.0.2.10 }} counter accept' in rules


def test_deterministic_after_json_round_trip(state):
    expected = compile_commands(state, node_sources=['192.0.2.10'])
    decoded = json.loads(json.dumps(state, sort_keys=True))
    assert (
        compile_commands(decoded, node_sources=['192.0.2.10', '192.0.2.10'])
        == expected
    )


def test_empty_peer_set_is_not_any_source(state):
    policy = next(iter(state['chains'].values()))
    peer = policy['allow'][0][0]
    state['sets'][peer] = []
    commands = compile_commands(state, node_sources=['192.0.2.10'])
    assert (
        f'add set {TABLE} {peer} {{ type ifname . ipv4_addr; }}'
    ) in commands
    assert any(f'@{peer}' in command for command in commands)
    assert not any(
        command.startswith(f'add element {TABLE} {peer} ')
        for command in commands
    )


def test_any_source_and_unrestricted_ports(state):
    chain, policy = next(iter(state['chains'].items()))
    policy['allow'] = [[None, 'udp', 0, 65535]]
    commands = compile_commands(state, node_sources=['192.0.2.10'])
    assert (
        f'add rule {TABLE} {chain} meta l4proto udp counter accept'
    ) in commands


def test_output_interface_context_is_preserved(state):
    commands = compile_commands(state, node_sources=['192.0.2.10'])
    text = '\n'.join(commands)
    assert '"l3br-42" . 10.0.0.2' in text
    assert '"l3br-43" . 10.0.0.2' in text


@pytest.mark.parametrize(
    'unselected',
    [
        [],
        [['l3br-43', '10.0.0.2']],
        [['l3br-42', '10.0.0.2'], ['l3br-43', '10.0.0.2']],
    ],
)
def test_self_traffic_uses_one_set_match(state, unselected):
    state['allow_unselected'] = unselected
    commands = compile_commands(state, node_sources=['192.0.2.10'])
    assert (
        f'add set {TABLE} self_traffic '
        '{ type ifname . ipv4_addr . ipv4_addr; }'
    ) in commands
    elements = sorted(
        f'"{bridge}" . {address} . {address}'
        for bridge, address in state['sets']['managed']
        if [bridge, address] not in unselected
    )
    additions = [
        command
        for command in commands
        if command.startswith(f'add element {TABLE} self_traffic ')
    ]
    assert additions == (
        [
            f'add element {TABLE} self_traffic '
            '{ ' + ', '.join(elements) + ' }'
        ]
        if elements
        else []
    )
    rule = (
        f'add rule {TABLE} forward oifname . ip saddr . ip daddr '
        '@self_traffic counter accept'
    )
    assert commands.count(rule) == 1
    assert not any('oifname . ip daddr {' in cmd for cmd in commands)
    assert commands.index(rule) < next(
        index for index, cmd in enumerate(commands) if ' jump np_' in cmd
    )
    assert 'self_traffic' not in state['sets']


@pytest.mark.parametrize(
    'endpoints',
    [
        [],
        [['l3br-43', '10.0.0.2']],
        [
            ['l3br-43', '10.0.0.2'],
            ['l3br-42', '10.0.0.2'],
            ['l3br-43', '10.0.0.2'],
        ],
    ],
)
def test_unselected_endpoints_use_one_set_match(state, endpoints):
    state['allow_unselected'] = endpoints
    commands = compile_commands(state, node_sources=['192.0.2.10'])
    assert (
        f'add set {TABLE} allow_unselected ' '{ type ifname . ipv4_addr; }'
    ) in commands
    rule = (
        f'add rule {TABLE} forward '
        'oifname . ip daddr @allow_unselected counter accept'
    )
    assert commands.count(rule) == 1
    assert f'add chain {TABLE} allow_unselected' not in commands
    assert not any(
        command.startswith(f'add rule {TABLE} allow_unselected ')
        for command in commands
    )
    assert not any('jump allow_unselected' in command for command in commands)
    elements = sorted(
        {f'"{bridge}" . {address}' for bridge, address in endpoints}
    )
    additions = [
        command
        for command in commands
        if command.startswith(f'add element {TABLE} allow_unselected ')
    ]
    assert additions == (
        [
            f'add element {TABLE} allow_unselected '
            '{ ' + ', '.join(elements) + ' }'
        ]
        if elements
        else []
    )
    assert 'allow_unselected' not in state['sets']


def test_node_sources_required(state):
    with pytest.raises(ValueError, match='node_sources'):
        compile_commands(state, node_sources=[])


@pytest.mark.parametrize(
    'name', ['bad"; flush ruleset; #', '1set', 'bad:name', 'a' * 256]
)
def test_unsafe_name_rejected(state, name):
    state['sets'][name] = []
    with pytest.raises(ValueError, match='invalid nft name'):
        compile_commands(state, node_sources=['192.0.2.10'])


@pytest.mark.parametrize('bridge', ['bad"name', 'bad\nname', 'b' * 16, None])
def test_unsafe_interface_name_rejected(state, bridge):
    state['sets']['managed'] = [[bridge, '10.0.0.2']]
    with pytest.raises(ValueError, match='invalid interface name'):
        compile_commands(state, node_sources=['192.0.2.10'])


def test_interface_values_are_quoted_independently_of_object_names(state):
    state['sets']['managed'] = [['42:bridge', '10.0.0.2']]
    commands = compile_commands(state, node_sources=['192.0.2.10'])
    assert (
        f'add element {TABLE} managed {{ "42:bridge" . 10.0.0.2 }}'
    ) in commands


def test_nft_check_in_isolated_network_namespace(state):
    nft = shutil.which('nft')
    unshare = shutil.which('unshare')
    if nft is None or unshare is None:
        pytest.skip('nft and unshare are required')
    namespace = [unshare, '--user', '--map-root-user', '--net']
    probe = subprocess.run(
        [*namespace, 'true'], capture_output=True, text=True, timeout=10
    )
    if probe.returncode:
        pytest.skip(f'isolated network namespace unavailable: {probe.stderr}')
    commands = compile_commands(state, node_sources=['192.0.2.10'])
    result = subprocess.run(
        [*namespace, nft, '--check', '-f', '-'],
        input='\n'.join(commands) + '\n',
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr


def test_cli_renders_one_snapshot(state, monkeypatch, capsys):
    monkeypatch.setattr('sys.stdin', StringIO(json.dumps(state)))
    monkeypatch.setattr(
        'sys.argv', ['network_policy_nft', '--node-source', '192.0.2.10']
    )
    run()
    captured = capsys.readouterr()
    assert captured.out.splitlines() == compile_commands(
        state, node_sources=['192.0.2.10']
    )
    assert not captured.err


def test_cli_rejects_invalid_input_without_output(state, monkeypatch, capsys):
    state['sets']['bad"; flush ruleset; #'] = []
    monkeypatch.setattr('sys.stdin', StringIO(json.dumps(state)))
    monkeypatch.setattr(
        'sys.argv', ['network_policy_nft', '--node-source', '192.0.2.10']
    )
    with pytest.raises(SystemExit) as error:
        run()
    assert error.value.code == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert 'invalid nft name' in captured.err
