import asyncio
import json
import threading
from configparser import ConfigParser
from ipaddress import IPv4Address
from unittest.mock import AsyncMock, MagicMock

import pytest

from pyroute2_cni import network_policy as runner
from pyroute2_cni.controllers import network_policy_controller, watch_helper
from pyroute2_cni.crds.vrf_domain import VRFAttachment, VRFDomain


@pytest.fixture
def domains():
    return {
        42: VRFDomain(
            name='vrf-42',
            vrf=42,
            table=42,
            prefix='10.0.0.0',
            prefixlen=24,
            ipblocklen=28,
            attachments=[VRFAttachment('l3vni', 42, 4789)],
        )
    }


@pytest.mark.parametrize('output_format', ['json', 'nft'])
def test_stdout_snapshots_without_netlink_or_nft(
    monkeypatch, capsys, output_format, domains
):
    config = ConfigParser()
    config.read_dict({'network': {'node_name': 'node-a'}})
    output_filter = None
    if output_format == 'nft':

        def render_nft(state):
            return '\n'.join(
                runner.compile_commands(state, node_sources=['192.0.2.10'])
            )

        output_filter = render_nft

    controller = runner.StdoutNetworkPolicyController(
        config, MagicMock(), output_filter=output_filter
    )
    pods = {
        'pod-1': {
            'metadata': {'namespace': 'default', 'labels': {'app': 'web'}}
        }
    }
    policies = [
        {
            'metadata': {
                'namespace': 'default',
                'name': 'deny-web',
                'uid': 'e42015c3-79b2-467a-8526-30fdeb981a64',
            },
            'spec': {
                'podSelector': {'matchLabels': {'app': 'web'}},
                'ingress': [],
            },
        }
    ]
    controller.snapshot = MagicMock(
        return_value=(
            policies,
            pods,
            {'default': {'metadata': {'name': 'default'}}},
            {'pod-1': ('node-a', 42, '10.0.0.2')},
            domains,
            set(),
        )
    )
    controller.replace_table = AsyncMock(
        side_effect=AssertionError('unexpected nft write')
    )
    spawn = AsyncMock(side_effect=AssertionError('unexpected nft execution'))
    monkeypatch.setattr(runner.asyncio, 'create_subprocess_exec', spawn)
    netlink = MagicMock(
        side_effect=AssertionError('unexpected netlink access')
    )
    monkeypatch.setattr(network_policy_controller, 'AsyncIPRoute', netlink)

    async def exercise():
        await controller.reconcile()
        await controller.reconcile()
        pods['pod-1']['metadata']['labels']['app'] = 'other'
        await controller.reconcile()

    asyncio.run(exercise())
    captured = capsys.readouterr()
    chain = f'np_{policies[0]["metadata"]["uid"]}'
    if output_format == 'json':
        snapshots = []
        remaining = captured.out.strip()
        while remaining:
            state, end = json.JSONDecoder().raw_decode(remaining)
            snapshots.append(state)
            remaining = remaining[end:].lstrip()

        assert len(snapshots) == 2
        assert snapshots[0]['node'] == 'node-a'
        assert snapshots[0]['sets'][f'{chain}_targets'] == [
            ['l3br-42', '10.0.0.2']
        ]
        assert snapshots[0]['allow_unselected'] == []
        assert snapshots[1]['allow_unselected'] == [['l3br-42', '10.0.0.2']]
        assert 'node_sources' not in snapshots[0]
    else:
        assert captured.out.count('delete table ip pyroute2-cni-policy\n') == 2
        assert f'jump {chain}' in captured.out
        assert (
            captured.out.count(
                'add element ip pyroute2-cni-policy '
                'allow_unselected '
                '{ "l3br-42" . 10.0.0.2 }\n'
            )
            == 1
        )
    controller.replace_table.assert_not_awaited()
    spawn.assert_not_awaited()
    netlink.assert_not_called()


@pytest.fixture
def output_controller():
    config = ConfigParser()
    config.read_dict({'network': {'node_name': 'node-a'}})
    controller = runner.StdoutNetworkPolicyController(config, MagicMock())
    controller.snapshot = MagicMock(return_value=([], {}, {}, {}, {}, set()))
    return controller


@pytest.mark.parametrize('output_format', ['json', 'nft'])
def test_ipblock_stdout_preserves_cidr_sets_without_side_effects(
    output_controller, monkeypatch, capsys, output_format, domains
):
    controller = output_controller
    controller.snapshot.return_value = (
        [
            {
                'metadata': {
                    'namespace': 'default',
                    'name': 'external',
                    'uid': 'external',
                },
                'spec': {
                    'podSelector': {},
                    'ingress': [
                        {
                            'from': [
                                {
                                    'ipBlock': {
                                        'cidr': '192.0.2.1/24',
                                        'except': ['192.0.2.0/25'],
                                    }
                                }
                            ],
                            'ports': [{'port': 443}],
                        }
                    ],
                },
            }
        ],
        {'pod-1': {'metadata': {'namespace': 'default'}}},
        {},
        {'pod-1': ('node-a', 42, '10.0.0.2')},
        domains,
        set(),
    )
    if output_format == 'nft':
        controller.output_filter = lambda state: '\n'.join(
            runner.compile_commands(state, node_sources=['192.0.2.10'])
        )
    controller.replace_table = AsyncMock(
        side_effect=AssertionError('unexpected nft write')
    )
    spawn = AsyncMock(side_effect=AssertionError('unexpected nft execution'))
    monkeypatch.setattr(runner.asyncio, 'create_subprocess_exec', spawn)
    netlink = MagicMock(
        side_effect=AssertionError('unexpected netlink access')
    )
    monkeypatch.setattr(network_policy_controller, 'AsyncIPRoute', netlink)

    async def exercise():
        await controller.reconcile()
        await controller.reconcile()

    asyncio.run(exercise())
    output = capsys.readouterr().out
    peer = 'np_external_r0_p0'
    if output_format == 'json':
        state = json.loads(output)
        assert state['cidr_sets'] == {peer: ['192.0.2.128/25']}
        assert peer not in state['sets']
        assert state['chains']['np_external']['allow'] == [
            [peer, 'tcp', 443, 443]
        ]
        assert not state['warnings']
    else:
        assert output.count('delete table ip pyroute2-cni-policy\n') == 1
        assert '192.0.2.128/25' in output
        assert f'ip saddr @{peer} tcp dport 443 counter accept' in output
    controller.replace_table.assert_not_awaited()
    spawn.assert_not_awaited()
    netlink.assert_not_called()


def test_filter_compares_rendered_output(
    output_controller, monkeypatch, capsys
):
    output_controller.output_filter = MagicMock(return_value='same output')
    compiler = MagicMock(
        side_effect=[({'sets': {}}, set()), ({'sets': {}}, {'warning'})]
    )
    monkeypatch.setattr(runner, 'compile_policies', compiler)

    async def exercise():
        await output_controller.reconcile()
        await output_controller.reconcile()

    asyncio.run(exercise())
    assert capsys.readouterr().out == 'same output\n'
    assert output_controller.output_filter.call_count == 2
    assert output_controller.output_filter.call_args.args[0]['warnings'] == [
        'warning'
    ]


def test_filter_error_keeps_last_output(output_controller, capsys):
    output_controller.output_filter = MagicMock(
        side_effect=['first', ValueError('render failed'), 'second']
    )

    async def exercise():
        await output_controller.reconcile()
        with pytest.raises(ValueError, match='render failed'):
            await output_controller.reconcile()
        assert output_controller.last_output == 'first'
        await output_controller.reconcile()

    asyncio.run(exercise())
    assert capsys.readouterr().out == 'first\nsecond\n'
    assert output_controller.last_output == 'second'


@pytest.mark.parametrize('output_format', ['json', 'nft'])
def test_cli_selects_output_filter(monkeypatch, output_format):
    args = ['network_policy', '--node', 'node-a']
    if output_format == 'nft':
        args += [
            '--output',
            'nft',
            '--node-source',
            '192.0.2.10',
            '--node-source',
            '192.0.2.11',
        ]
    monkeypatch.setattr('sys.argv', args)
    main = AsyncMock()
    monkeypatch.setattr(runner, 'main', main)
    compiler = MagicMock(
        return_value=['sentinel command 1', 'sentinel command 2']
    )
    monkeypatch.setattr(runner, 'compile_commands', compiler)
    runner.run()
    main.assert_awaited_once()
    assert main.await_args.args == ('node-a',)
    output_filter = main.await_args.kwargs['output_filter']
    if output_format == 'json':
        assert output_filter is None
        compiler.assert_not_called()
    else:
        state = {'sets': {'managed': []}, 'chains': {}, 'allow_unselected': []}
        assert output_filter(state) == 'sentinel command 1\nsentinel command 2'
        compiler.assert_called_once_with(
            state,
            node_sources=[
                IPv4Address('192.0.2.10'),
                IPv4Address('192.0.2.11'),
            ],
        )
        assert compiler.call_args.args[0] is state


@pytest.mark.parametrize('sources', [[], ['--node-source', 'not-an-ip']])
def test_cli_rejects_invalid_nft_sources(monkeypatch, capsys, sources):
    monkeypatch.setattr(
        'sys.argv',
        ['network_policy', '--node', 'node-a', '--output', 'nft'] + sources,
    )
    main = AsyncMock()
    monkeypatch.setattr(runner, 'main', main)
    with pytest.raises(SystemExit) as error:
        runner.run()
    assert error.value.code == 2
    assert not capsys.readouterr().out
    main.assert_not_called()


def test_main_passes_filter_to_controller(monkeypatch):
    pool = MagicMock()
    monkeypatch.setattr(runner, 'KubeconfigAddressPool', pool)
    controller = MagicMock()
    reconciled = asyncio.Event()

    def watch():
        assert reconciled.is_set()

    controller.return_value.reconcile = AsyncMock(side_effect=reconciled.set)
    controller.return_value.watch = AsyncMock(side_effect=watch)
    monkeypatch.setattr(runner, 'StdoutNetworkPolicyController', controller)
    output_filter = MagicMock()

    asyncio.run(runner.main('node-a', output_filter=output_filter))

    config = pool.call_args.args[1]
    assert config['network']['node_name'] == 'node-a'
    pool.assert_called_once_with('node-a', config)
    controller.assert_called_once_with(
        config, pool.return_value, output_filter=output_filter
    )
    controller.return_value.reconcile.assert_awaited_once_with()
    controller.return_value.watch.assert_awaited_once_with()


def test_runner_uses_local_kubeconfig(monkeypatch):
    local = MagicMock()
    incluster = MagicMock(
        side_effect=AssertionError('unexpected in-cluster configuration')
    )
    monkeypatch.setattr(runner.k8s_config, 'load_kube_config', local)
    monkeypatch.setattr(runner.k8s_config, 'load_incluster_config', incluster)
    config = ConfigParser()
    config.read_dict({'default': {'vrf': '42', 'prefixlen': '24'}})

    runner.KubeconfigAddressPool('node-a', config)

    local.assert_called_once_with()
    incluster.assert_not_called()


@pytest.mark.parametrize('load_config', [True, False])
def test_watch_preserves_configured_clients(monkeypatch, load_config):
    configure = MagicMock()
    watcher = MagicMock()
    monkeypatch.setattr(
        watch_helper.k8s_config, 'load_incluster_config', configure
    )
    monkeypatch.setattr(
        watch_helper.k8s_watch, 'Watch', MagicMock(return_value=watcher)
    )
    stop = threading.Event()
    stop.set()
    watch_helper.run_watch_loop(
        watch_name='test',
        list_fn=MagicMock(),
        event_handler=MagicMock(),
        queue=MagicMock(),
        loop=MagicMock(),
        stop_event=stop,
        initial_resource_version='1',
        load_config=load_config,
    )

    assert configure.call_count == int(load_config)
    watcher.stop.assert_called_once_with()
