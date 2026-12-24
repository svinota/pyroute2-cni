import asyncio
import logging
from configparser import ConfigParser
from ipaddress import IPv4Address, IPv4Network
from socket import AF_INET, AF_INET6
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, call

import pytest

from pyroute2_cni import network
from pyroute2_cni.address_pool import AddressAllocation, AddressPool
from pyroute2_cni.controllers import network_policy_controller as policy


@pytest.fixture
def config():
    config = ConfigParser()
    config.read_dict(
        {
            'network': {
                'node_name': 'node-1',
                'network_policy_enabled': 'true',
            },
            'default': {
                'vrf': '100',
                'prefix': '10.0.0.0',
                'prefixlen': '24',
                'ipblocklen': '28',
            },
        }
    )
    return config


@pytest.fixture
def pool(config, monkeypatch):
    core = MagicMock()
    core.api_client.sanitize_for_serialization.side_effect = lambda obj: obj
    core.list_pod_for_all_namespaces.return_value = {
        'items': [
            {
                'metadata': {'uid': 'pod-1', 'namespace': 'default'},
                'spec': {'nodeName': 'node-1'},
            }
        ]
    }
    core.list_namespace.return_value = {
        'items': [{'metadata': {'name': 'default'}}]
    }
    domain = {
        'metadata': {'name': 'vrf-100'},
        'spec': {
            'vrf': 100,
            'table': 100,
            'prefix': '10.0.0.0',
            'prefixlen': 24,
            'ipblocklen': 28,
            'attachments': [{'type': 'l3vni', 'vni': 100}],
        },
    }
    block = {
        'metadata': {'name': 'vrf-100-10-0-0-0-28'},
        'spec': {'nodeName': 'node-1', 'vrfTable': 100, 'cidr': '10.0.0.0/28'},
        'status': {
            'allocations': {'10.0.0.1': 'gateway', '10.0.0.2': 'pod-1'}
        },
    }
    custom = MagicMock()
    custom.list_cluster_custom_object.side_effect = (
        lambda group, version, plural: {
            'items': {
                'vrfdomains': [domain],
                'ipblocks': [block],
                'vrfdomainbindings': [],
            }[plural]
        }
    )
    custom.get_cluster_custom_object.return_value = domain
    monkeypatch.setattr(
        AddressPool, '_load_k8s_clients', lambda self: (custom, core)
    )
    return AddressPool('node-1', config)


@pytest.fixture
def controller(config, pool, monkeypatch):
    networking = MagicMock()
    networking.list_network_policy_for_all_namespaces.return_value = {
        'items': [
            {
                'metadata': {
                    'namespace': 'default',
                    'name': 'deny-ingress',
                    'uid': 'e42015c3-79b2-467a-8526-30fdeb981a64',
                },
                'spec': {'podSelector': {}, 'policyTypes': ['Ingress']},
            }
        ]
    }
    monkeypatch.setattr(
        policy.k8s_client,
        'NetworkingV1Api',
        MagicMock(return_value=networking),
    )
    return policy.NetworkPolicyController(config, pool)


@pytest.fixture
def iproute(monkeypatch):
    async def addresses():
        for address in [
            {'family': AF_INET, 'address': '192.0.2.2'},
            {'family': AF_INET6, 'address': '::1'},
            {'family': AF_INET, 'address': '127.0.0.1'},
            {'family': AF_INET, 'address': '192.0.2.2'},
            {'family': AF_INET},
        ]:
            yield address

    ipr = MagicMock()
    ipr.addr = AsyncMock(side_effect=lambda *args: addresses())
    constructor = MagicMock()
    constructor.return_value.__aenter__.return_value = ipr
    monkeypatch.setattr(policy, 'AsyncIPRoute', constructor)
    return constructor


@pytest.fixture
def desired():
    chain = 'np_e42015c3-79b2-467a-8526-30fdeb981a64'
    return {
        'cidr_sets': {},
        'sets': {
            'managed': (('l3br-100', '10.0.0.2'),),
            f'{chain}_targets': (('l3br-100', '10.0.0.2'),),
        },
        'chains': {
            chain: {
                'policy': 'default/deny-ingress',
                'direction': 'ingress',
                'targets': f'{chain}_targets',
                'allow': (),
                'tail': 'return',
            }
        },
        'allow_unselected': (),
        'egress_selected': (),
        'node_sources': ('10.0.0.1', '127.0.0.1', '192.0.2.2'),
    }


@pytest.fixture
def batch(desired):
    commands = policy.compile_commands(
        desired, node_sources=desired['node_sources']
    )
    return '\n'.join(commands) + '\n'


@pytest.fixture
def nft(monkeypatch, tmp_path):
    path = tmp_path / 'rules.nft'
    monkeypatch.setattr(policy, 'RULES_PATH', path)
    process = MagicMock(returncode=0)
    process.communicate = AsyncMock(return_value=(b'', b''))
    spawn = AsyncMock(return_value=process)
    monkeypatch.setattr(policy.asyncio, 'create_subprocess_exec', spawn)
    return SimpleNamespace(path=path, process=process, spawn=spawn)


@pytest.mark.parametrize(
    'index,replacement',
    [
        pytest.param(1, {}, id='missing-pod'),
        pytest.param(
            1,
            {
                'pod-1': {
                    'metadata': {'namespace': 'default'},
                    'spec': {'nodeName': 'node-2'},
                }
            },
            id='wrong-pod-node',
        ),
        pytest.param(2, {}, id='missing-namespace'),
        pytest.param(3, {}, id='missing-allocation'),
        pytest.param(
            3,
            {'pod-1': ('node-2', 100, '10.0.0.2')},
            id='wrong-allocation-node',
        ),
        pytest.param(
            3,
            {'pod-1': ('node-1', 200, '10.0.0.2')},
            id='wrong-allocation-vrf',
        ),
        pytest.param(
            3, {'pod-1': ('node-1', 100, '10.0.0.3')}, id='wrong-allocation-ip'
        ),
    ],
)
def test_required_inputs_fail_before_nft(
    controller, iproute, monkeypatch, index, replacement
):
    snapshot = list(controller.snapshot())
    snapshot[index] = replacement
    monkeypatch.setattr(controller, 'snapshot', lambda: snapshot)
    controller.replace_table = AsyncMock()

    with pytest.raises(RuntimeError, match='input is not ready for pod-1'):
        asyncio.run(controller.reconcile(required=('pod-1', 100, '10.0.0.2')))

    iproute.assert_not_called()
    controller.replace_table.assert_not_awaited()


@pytest.mark.parametrize('unchanged', [False, True])
def test_reconcile_without_pod_ip(controller, iproute, batch, unchanged):
    if unchanged:
        controller.last_applied = batch
    controller.replace_table = AsyncMock()

    asyncio.run(controller.reconcile(required=('pod-1', 100, '10.0.0.2')))

    iproute.return_value.__aenter__.return_value.addr.assert_awaited_once_with(
        'dump'
    )
    if unchanged:
        controller.replace_table.assert_not_awaited()
    else:
        controller.replace_table.assert_awaited_once_with(batch)
    assert controller.last_applied == batch


def test_apply_writes_before_start_and_logs_success(
    controller, iproute, desired, batch, nft, monkeypatch, caplog
):
    caplog.set_level(logging.INFO)
    compiler = MagicMock(wraps=policy.compile_commands)
    monkeypatch.setattr(policy, 'compile_commands', compiler)

    def spawn(*args, **kwargs):
        assert nft.path.read_text(encoding='utf-8') == batch
        assert nft.path.stat().st_mode & 0o777 == 0o600
        return nft.process

    nft.spawn.side_effect = spawn

    async def exercise():
        started = asyncio.Event()
        release = asyncio.Event()
        contending = asyncio.Event()
        acquire = controller.lock.acquire

        async def communicate():
            started.set()
            await release.wait()
            return b'', b''

        async def acquire_lock():
            if controller.lock.locked():
                contending.set()
            return await acquire()

        nft.process.communicate.side_effect = communicate
        monkeypatch.setattr(controller.lock, 'acquire', acquire_lock)
        tasks = [asyncio.create_task(controller.reconcile())]
        try:
            await asyncio.wait_for(started.wait(), timeout=5)
            tasks.append(asyncio.create_task(controller.reconcile()))
            await asyncio.wait_for(contending.wait(), timeout=5)
            nft.spawn.assert_awaited_once()
            assert all(not task.done() for task in tasks)
            assert controller.last_applied is None
        finally:
            release.set()
            await asyncio.wait_for(asyncio.gather(*tasks), timeout=5)

    asyncio.run(exercise())

    compiler.assert_called_with(desired, node_sources=desired['node_sources'])
    nft.spawn.assert_awaited_once_with(
        'nft',
        '-f',
        str(nft.path),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    nft.process.communicate.assert_awaited_once_with()
    assert controller.last_applied == batch
    assert 'rules applied' in caplog.text
    assert 'exit_code=0' in caplog.text
    assert str(nft.path) in caplog.text
    assert not list(nft.path.parent.glob('.rules.nft-*'))


@pytest.mark.parametrize('exit_code', [1, 2])
def test_nft_failure_is_logged_and_retried(
    controller, iproute, batch, nft, caplog, exit_code
):
    controller.last_applied = 'previous batch\n'
    nft.process.returncode = exit_code
    nft.process.communicate.return_value = (b'nft output', b'rules: invalid')
    with pytest.raises(RuntimeError, match=f'exit_code={exit_code}'):
        asyncio.run(controller.reconcile())
    assert controller.last_applied == 'previous batch\n'
    assert nft.path.read_text(encoding='utf-8') == batch
    assert f'exit_code={exit_code}' in caplog.text
    assert 'rules: invalid' in caplog.text
    assert 'nft output' in caplog.text
    assert 'rules applied' not in caplog.text

    nft.process.returncode = 0
    nft.process.communicate.return_value = (b'', b'')
    asyncio.run(controller.reconcile())
    assert nft.spawn.await_count == 2
    assert controller.last_applied == batch


def test_changed_rules_are_reapplied(controller, iproute, nft):
    async def exercise():
        await controller.reconcile()
        first = controller.last_applied
        policies = controller.networking.list_network_policy_for_all_namespaces
        policies.return_value['items'][0]['spec']['ingress'] = [{}]
        await controller.reconcile()
        assert controller.last_applied != first

    asyncio.run(exercise())
    assert nft.spawn.await_count == 2
    assert nft.path.read_text(encoding='utf-8') == controller.last_applied


def test_ipblock_edits_reconcile_semantic_changes_only(
    controller, iproute, nft, caplog
):
    policies = controller.networking.list_network_policy_for_all_namespaces
    item = policies.return_value['items'][0]
    block = {
        'cidr': '192.0.2.0/24',
        'except': ['192.0.2.0/27', '192.0.2.128/25'],
    }
    item['spec']['ingress'] = [{'from': [{'ipBlock': block}]}]
    peer = f'np_{item["metadata"]["uid"]}_r0_p0'

    async def exercise():
        await controller.reconcile()
        first = controller.last_applied
        assert f'ip saddr @{peer}' in first
        assert '192.0.2.32/27' in first
        assert nft.spawn.await_count == 1

        block['except'].append('192.0.2.32/27')
        await controller.reconcile()
        changed = controller.last_applied
        assert changed != first
        assert '192.0.2.64/26' in changed
        assert nft.spawn.await_count == 2

        block['except'] = [
            '192.0.2.128/25',
            '192.0.2.32/27',
            '192.0.2.0/27',
            '192.0.2.32/27',
        ]
        await controller.reconcile()
        assert controller.last_applied == changed
        assert nft.spawn.await_count == 2

        block['except'].append('198.51.100.0/25')
        await controller.reconcile()
        assert controller.last_applied != changed
        assert f'ip saddr @{peer}' not in controller.last_applied
        assert peer not in controller.last_applied
        assert f'jump np_{item["metadata"]["uid"]}' in controller.last_applied
        assert (
            'add element ip pyroute2-cni-policy allow_unselected '
            not in controller.last_applied
        )
        assert nft.spawn.await_count == 3

    asyncio.run(exercise())
    assert controller.warnings
    assert caplog.records
    assert nft.path.read_text(encoding='utf-8') == controller.last_applied


def test_warning_only_changes_do_not_reapply(controller, iproute, nft, caplog):
    async def exercise():
        await controller.reconcile()
        policies = controller.networking.list_network_policy_for_all_namespaces
        spec = policies.return_value['items'][0]['spec']
        spec['ingress'] = [{'ports': [{'port': 'http'}]}]
        await controller.reconcile()

    asyncio.run(exercise())
    nft.spawn.assert_awaited_once()
    assert 'named port http is unsupported' in caplog.text


def test_compile_failure_does_not_write_or_apply(
    controller, iproute, nft, monkeypatch
):
    monkeypatch.setattr(
        policy,
        'compile_commands',
        MagicMock(side_effect=ValueError('bad rule')),
    )
    with pytest.raises(ValueError, match='bad rule'):
        asyncio.run(controller.reconcile())
    assert controller.last_applied is None
    assert not nft.path.exists()
    nft.spawn.assert_not_awaited()


def test_write_failure_does_not_start_nft(controller, iproute, nft, caplog):
    nft.path.mkdir()
    with pytest.raises(OSError):
        asyncio.run(controller.reconcile())
    assert controller.last_applied is None
    nft.spawn.assert_not_awaited()
    assert not list(nft.path.parent.glob('.rules.nft-*'))
    assert 'could not write rules or start nft' in caplog.text


def test_spawn_failure_keeps_batch_without_caching(
    controller, iproute, batch, nft, caplog
):
    error = FileNotFoundError('nft executable missing')
    nft.spawn.side_effect = error
    with pytest.raises(
        FileNotFoundError, match='nft executable missing'
    ) as exc:
        asyncio.run(controller.reconcile())
    assert exc.value is error
    assert controller.last_applied is None
    assert nft.path.read_text(encoding='utf-8') == batch
    assert 'could not write rules or start nft' in caplog.text
    assert 'rules applied' not in caplog.text


def test_rules_file_does_not_follow_symlink(controller, iproute, nft):
    target = nft.path.parent / 'unrelated'
    target.write_text('keep', encoding='utf-8')
    nft.path.symlink_to(target)
    asyncio.run(controller.reconcile())
    assert target.read_text(encoding='utf-8') == 'keep'
    assert not nft.path.is_symlink()
    assert nft.path.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize('already_exited', [False, True])
def test_cancellation_reaps_nft_and_invalidates_cache(
    controller, iproute, batch, nft, caplog, already_exited
):
    controller.last_applied = batch
    policies = controller.networking.list_network_policy_for_all_namespaces
    spec = policies.return_value['items'][0]['spec']
    spec['ingress'] = [{}]

    async def exercise():
        started = asyncio.Event()

        async def communicate():
            if nft.process.communicate.await_count == 1:
                started.set()
                await asyncio.Event().wait()
            return b'', b''

        def kill():
            assert controller.lock.locked()
            if already_exited:
                raise ProcessLookupError
            nft.process.returncode = -9

        nft.process.communicate.side_effect = communicate
        nft.process.kill.side_effect = kill
        task = asyncio.create_task(controller.reconcile())
        await asyncio.wait_for(started.wait(), timeout=5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert not controller.lock.locked()

    asyncio.run(exercise())
    nft.process.kill.assert_called_once_with()
    assert nft.process.communicate.await_count == 2
    assert controller.last_applied is None
    assert 'nft cancelled' in caplog.text
    assert f'exit_code={0 if already_exited else -9}' in caplog.text

    # Returning to the previously successful batch must not skip application.
    del spec['ingress']
    nft.process.communicate.side_effect = None
    nft.process.returncode = 0
    asyncio.run(controller.reconcile())
    assert nft.spawn.await_count == 2
    assert controller.last_applied == batch


def test_repeated_cancellation_waits_for_nft_cleanup(controller, iproute, nft):
    async def exercise():
        started = asyncio.Event()
        cleanup_started = asyncio.Event()
        finish = asyncio.Event()

        async def communicate():
            if nft.process.communicate.await_count == 1:
                started.set()
                await asyncio.Event().wait()
            cleanup_started.set()
            await finish.wait()
            return b'', b''

        nft.process.communicate.side_effect = communicate
        task = asyncio.create_task(controller.reconcile())
        await asyncio.wait_for(started.wait(), timeout=5)
        task.cancel()
        await asyncio.wait_for(cleanup_started.wait(), timeout=5)
        task.cancel()
        await asyncio.sleep(0)
        assert controller.lock.locked()
        assert not task.done()
        finish.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert not controller.lock.locked()

    asyncio.run(exercise())
    nft.process.kill.assert_called_once_with()
    assert nft.process.communicate.await_count == 2
    assert controller.last_applied is None


def test_snapshot_uses_ipblocks_and_ignores_host_network(controller, pool):
    pool.k8s_v1.list_pod_for_all_namespaces.return_value['items'].append(
        {
            'metadata': {'uid': 'host-pod', 'namespace': 'default'},
            'spec': {'hostNetwork': True, 'nodeName': 'node-1'},
            'status': {'podIP': '192.0.2.2'},
        }
    )

    policies, pods, namespaces, allocations, domains, gateways = (
        controller.snapshot()
    )

    assert policies[0]['metadata']['name'] == 'deny-ingress'
    assert set(pods) == {'pod-1'}
    assert 'status' not in pods['pod-1']
    assert set(namespaces) == {'default'}
    assert allocations == {'pod-1': ('node-1', 100, '10.0.0.2')}
    assert {vrf: domain.bridge_name() for vrf, domain in domains.items()} == {
        100: 'l3br-100'
    }
    assert gateways == {'10.0.0.1'}


def test_snapshot_rejects_conflicting_uid_allocations(controller, pool):
    block = pool._raw_block_items()[0]
    block['status']['allocations']['10.0.0.3'] = 'pod-1'

    with pytest.raises(RuntimeError, match='ambiguous allocation: pod-1'):
        controller.snapshot()


def test_retry_reuses_allocation_in_full_block(pool):
    block = pool._raw_block_items()[0]
    block['spec']['cidr'] = '10.0.0.0/30'
    pool._acquire_block = AsyncMock(
        side_effect=AssertionError('existing allocation must be reused')
    )

    allocation = asyncio.run(
        pool.allocate(IPv4Network('10.0.0.0/24'), 30, 100, pod_uid='pod-1')
    )

    assert allocation == AddressAllocation(
        address=IPv4Address('10.0.0.2'), gateway=IPv4Address('10.0.0.1')
    )
    pool._acquire_block.assert_not_awaited()
    replace_status = pool.k8s_custom_api.replace_cluster_custom_object_status
    replace_status.assert_not_called()


def test_ensure_segment_policy_failure_precedes_netlink(
    config, pool, controller, monkeypatch
):
    monkeypatch.setattr(
        network, 'NetworkPolicyController', MagicMock(return_value=controller)
    )
    plugin = network.Plugin(config, pool)
    error = RuntimeError('nft failed')
    pool.allocate = AsyncMock(
        return_value=AddressAllocation(
            address=IPv4Address('10.0.0.2'), gateway=IPv4Address('10.0.0.1')
        )
    )
    controller.reconcile = AsyncMock(side_effect=error)
    iproute = MagicMock(
        side_effect=AssertionError('unexpected netlink access')
    )
    monkeypatch.setattr(network, 'AsyncIPRoute', iproute)
    events = MagicMock()
    events.attach_mock(pool.allocate, 'allocate')
    events.attach_mock(plugin.network_policy_controller.reconcile, 'reconcile')
    request = SimpleNamespace(env={'CNI_ARGS': 'K8S_POD_UID=pod-1'}, netns=123)

    with pytest.raises(RuntimeError) as exc:
        asyncio.run(plugin.ensure_segment('default', request))

    assert exc.value is error
    assert events.mock_calls == [
        call.allocate(IPv4Network('10.0.0.0/24'), 28, 100, pod_uid='pod-1'),
        call.reconcile(required=('pod-1', 100, '10.0.0.2')),
    ]
    pool.allocate.assert_awaited_once()
    plugin.network_policy_controller.reconcile.assert_awaited_once()
    iproute.assert_not_called()
