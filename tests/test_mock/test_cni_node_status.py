import asyncio
import errno
import threading
from configparser import ConfigParser
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, call

import pytest
from kubernetes.client import CustomObjectsApi
from kubernetes.client.exceptions import ApiException
from pyroute2 import NetlinkError

from pyroute2_cni.config_defaults import config_set_defaults
from pyroute2_cni.controllers import base_crd_controller
from pyroute2_cni.controllers import vrf_controller as vrf
from pyroute2_cni.crds.vrf_domain import VRFAttachment, VRFDomain
from pyroute2_cni.managers import cni_node_status_manager as status_manager
from pyroute2_cni.managers.cni_node_status_manager import CNINodeStatusManager


@pytest.fixture
def rig(monkeypatch, tmp_path):
    monkeypatch.setenv('NODE_NAME', 'node-1')
    monkeypatch.setattr(
        vrf, 'NETWORKD_CONFIG_PATH', str(tmp_path / 'networkd.conf')
    )
    config = ConfigParser()
    config.read_dict({'default': {'vrf': '42'}})
    config_set_defaults(config)
    api = MagicMock(spec=CustomObjectsApi)
    state = SimpleNamespace(
        obj={'metadata': {'name': 'node-1', 'resourceVersion': '1'}}, api=api
    )
    main_thread = threading.get_ident()

    def get(group, version, plural, name, *, _request_timeout):
        assert threading.get_ident() != main_thread
        assert (group, version, plural, name, _request_timeout) == (
            'cni.pyroute2.org',
            'v1alpha1',
            'cninodestatuses',
            'node-1',
            5,
        )
        if state.obj is None:
            raise ApiException(status=404)
        return deepcopy(state.obj)

    def create(group, version, plural, body, *, _request_timeout):
        assert (group, version, plural, _request_timeout) == (
            'cni.pyroute2.org',
            'v1alpha1',
            'cninodestatuses',
            5,
        )
        assert body == {
            'apiVersion': 'cni.pyroute2.org/v1alpha1',
            'kind': 'CNINodeStatus',
            'metadata': {'name': 'node-1'},
        }
        state.obj = deepcopy(body)
        state.obj['metadata']['resourceVersion'] = '1'
        return deepcopy(state.obj)

    def patch(group, version, plural, name, body, *, _request_timeout):
        assert (group, version, plural, name, _request_timeout) == (
            'cni.pyroute2.org',
            'v1alpha1',
            'cninodestatuses',
            'node-1',
            5,
        )
        assert body['metadata'] == {
            'resourceVersion': state.obj['metadata']['resourceVersion']
        }
        state.obj['status'] = deepcopy(body['status'])
        state.obj['metadata']['resourceVersion'] = str(
            int(state.obj['metadata']['resourceVersion']) + 1
        )
        return deepcopy(state.obj)

    api.get_cluster_custom_object.side_effect = get
    api.create_cluster_custom_object.side_effect = create
    api.patch_cluster_custom_object_status.side_effect = patch
    monkeypatch.setattr(
        base_crd_controller, 'get_custom_objects_api', lambda: api
    )
    firewall = MagicMock()
    firewall.setup_tables = AsyncMock()
    firewall.ensure_vrf_firewall = AsyncMock()
    firewall.remove_vrf_firewall = AsyncMock()
    monkeypatch.setattr(vrf, 'FirewallManager', lambda config: firewall)
    monkeypatch.setattr(vrf, 'GatewayManager', MagicMock())
    nodes_api = MagicMock()
    nodes_api.list_node.return_value.items = [
        SimpleNamespace(metadata=SimpleNamespace(name=name, uid=uid))
        for name, uid in [('node-2', 'uid-2'), ('node-1', 'uid-1')]
    ]
    monkeypatch.setattr(vrf.k8s_client, 'CoreV1Api', lambda: nodes_api)
    pool = MagicMock()
    pool.cleanup_domain = AsyncMock()
    pool._node_block_items.return_value = []
    frr = MagicMock()
    frr.reload = AsyncMock()
    frr.vrf_domain_items.return_value = {}
    frr.vrf_domain_snapshot.return_value = ({}, '1')
    ipr = MagicMock()
    ipr.ensure = AsyncMock(return_value=[{'index': 101}])
    ipr.route = AsyncMock(return_value=[{'oif': 7, 'prefsrc': '192.0.2.7'}])
    ipr.link = AsyncMock(return_value=[{'ifname': 'eth7'}])
    constructor = MagicMock()
    constructor.return_value.__aenter__.return_value = ipr
    monkeypatch.setattr(vrf, 'AsyncIPRoute', constructor)
    read = MagicMock(return_value='0\n')
    monkeypatch.setattr(vrf.Path, 'read_text', read)
    writer = MagicMock()
    monkeypatch.setattr(vrf, 'set_sysctl', writer)
    node_status = CNINodeStatusManager('node-1', api)
    port_manager = MagicMock()
    port_manager.propagate_attribute = AsyncMock()
    monkeypatch.setattr(vrf, 'PortManager', lambda: port_manager)
    state.controller = vrf.VRFController(config, pool, frr, node_status)
    state.config = config
    state.firewall = firewall
    state.pool = pool
    state.frr = frr
    state.ipr = ipr
    state.read = read
    state.writer = writer
    state.nodes_api = nodes_api
    return state


@pytest.fixture
def domain():
    return VRFDomain('default', 42, 1042, '10.42.0.0', 16, 24, [])


@pytest.mark.parametrize(
    'node_names,interface_name,expected',
    [
        ([], 'eth7', vrf.VTEPInfo('eth0', '192.0.2.1', 3, 1500)),
        (['node-2'], 'eth7', vrf.VTEPInfo('eth0', '192.0.2.1', 3, 1500)),
        (
            ['node-2', 'node-3'],
            'eth7',
            vrf.VTEPInfo('eth0', '192.0.2.1', 3, 1500),
        ),
        (
            ['node-1', 'node-2'],
            'eth7',
            vrf.VTEPInfo('eth7', '198.51.100.1', 7, 1500),
        ),
        (
            ['node-2', 'node-1'],
            'eth7',
            vrf.VTEPInfo('eth7', '198.51.100.1', 7, 1500),
        ),
        (['node-1'], 'missing0', vrf.VTEPInfo('eth0', '192.0.2.1', 3, 1500)),
    ],
)
def test_target_vtep_uses_only_matching_node_config(
    rig, domain, node_names, interface_name, expected
):
    async def links():
        yield {'ifname': 'eth0', 'index': 3, 'mtu': 1500}
        yield {'ifname': 'eth7', 'index': 7, 'mtu': 1500}

    rig.ipr.link.return_value = links()
    rig.controller.host_ifname = 'eth0'
    rig.controller.host_src = '192.0.2.1'
    rig.controller.host_link = 3
    rig.controller.host_mtu = 1500
    api = rig.frr.vrf_custom_api
    api.list_cluster_custom_object.return_value = {
        'items': [
            {
                'metadata': {'name': f'config-{name}'},
                'spec': {
                    'nodeRef': {'name': name},
                    'interfaces': [
                        {
                            'name': interface_name,
                            'local': f'198.51.100.{name.split("-")[-1]}',
                        }
                    ],
                },
            }
            for name in node_names
        ]
    }

    actual = asyncio.run(
        rig.controller._fetch_target_vtep_info(
            domain, VRFAttachment('l3vni', 6042, 4789)
        )
    )

    assert actual == expected
    rig.ipr.link.assert_awaited_once_with('dump')
    api.list_cluster_custom_object.assert_called_once_with(
        'cni.pyroute2.org', 'v1alpha1', 'vrfnodeconfigs'
    )


def condition(rig, kind):
    return next(
        item
        for item in rig.obj['status']['conditions']
        if item['type'] == kind
    )


def test_constructor_allocates_node_ids(rig, monkeypatch):
    allocations = {'uid-1': 0x1234, 'uid-2': 0xABCD}
    allocate = MagicMock(return_value=allocations)
    monkeypatch.setattr(vrf, 'allocate_node_ids', allocate)
    rig.nodes_api.list_node.reset_mock()

    controller = vrf.VRFController(
        rig.config, rig.pool, rig.frr, rig.controller.node_status
    )

    rig.nodes_api.list_node.assert_called_once_with()
    assert controller.node_uid == 'uid-1'
    allocate.assert_called_once()
    assert set(allocate.call_args.args[0]) == {'uid-1', 'uid-2'}
    assert controller.node_id_allocations is allocations


@pytest.mark.parametrize(
    'nodes',
    [
        [],
        [SimpleNamespace(metadata=None)],
        [SimpleNamespace(metadata=SimpleNamespace(name='node-1', uid=None))],
    ],
)
def test_constructor_requires_own_node(rig, nodes):
    rig.nodes_api.list_node.return_value.items = nodes
    with pytest.raises(RuntimeError, match='node node-1 not found'):
        vrf.VRFController(
            rig.config, rig.pool, rig.frr, rig.controller.node_status
        )


def test_constructor_skips_nodes_without_uid(rig):
    rig.nodes_api.list_node.return_value.items.extend(
        [
            SimpleNamespace(metadata=None),
            SimpleNamespace(metadata=SimpleNamespace(name='node-3', uid=None)),
        ]
    )
    controller = vrf.VRFController(
        rig.config, rig.pool, rig.frr, rig.controller.node_status
    )
    assert controller.node_id_allocations == rig.controller.node_id_allocations


@pytest.mark.parametrize('prefix', ['l2', 'l3'])
@pytest.mark.parametrize(
    'node_hash,vni,expected_mac',
    [
        (0x1234, 0x56789A, '02:12:34:56:78:9a'),
        (0, 1, '02:00:00:00:00:01'),
        (0xFFFF, 0xFFFFFF, '02:ff:ff:ff:ff:ff'),
    ],
)
@pytest.mark.parametrize(
    'current_mac', [None, '02:00:00:00:00:00', 'matching']
)
def test_ensure_vni_reconciles_bridge_mac(
    rig, domain, prefix, node_hash, vni, expected_mac, current_mac
):
    br_ifname = f'{prefix}br-{domain.vrf}'
    rig.controller.node_id_allocations[rig.controller.node_uid] = node_hash

    async def links():
        if current_mac is not None:
            yield {
                'ifname': br_ifname,
                'index': 101,
                'address': (
                    expected_mac if current_mac == 'matching' else current_mac
                ),
            }

    rig.ipr.link.return_value = links()
    rig.pool.allocate = AsyncMock()
    rig.controller.gateway_manager.ensure = AsyncMock()
    vtep = vrf.VTEPInfo('eth0', '192.0.2.1', 7, 1500)
    rig.controller._fetch_target_vtep_info = AsyncMock(return_value=vtep)
    rig.controller._fetch_existing_vtep_info = AsyncMock(
        return_value=(102, vtep)
    )

    result = asyncio.run(
        rig.controller.ensure_vni(
            domain, VRFAttachment(f'{prefix}vni', vni, 4789), prefix, 42
        )
    )

    assert result == 101
    if current_mac is None:
        rig.ipr.ensure.assert_awaited_once_with(
            rig.ipr.link,
            present=True,
            ifname=br_ifname,
            kind='bridge',
            address=expected_mac,
            state='up',
        )
    else:
        rig.ipr.ensure.assert_not_awaited()
    mac_updates = [
        update
        for update in rig.ipr.link.await_args_list
        if 'address' in update.kwargs
    ]
    assert mac_updates == (
        [call('set', index=101, address=expected_mac)]
        if current_mac not in (None, 'matching')
        else []
    )


def test_initial_conditions_are_unknown(rig):
    assert rig.controller.node_name == 'node-1'
    rig.api.get_cluster_custom_object.assert_not_called()
    asyncio.run(rig.controller.node_status.publish())
    assert [item['type'] for item in rig.obj['status']['conditions']] == [
        'VRF',
        'Forwarding',
        'Uplink',
        'SystemVRF',
        'NetworkdManageForeignRoutingPolicyRules',
    ]
    for kind in ('VRF', 'Forwarding', 'Uplink', 'SystemVRF'):
        item = condition(rig, kind)
        assert item['status'] == 'Unknown'
        assert item['reason'] == 'Pending'
        assert item['lastTransitionTime']
    networkd = condition(rig, 'NetworkdManageForeignRoutingPolicyRules')
    assert (networkd['status'], networkd['reason'], networkd['message']) == (
        'Unknown',
        'NotFound',
        'networkd.conf: file not found',
    )
    assert networkd['lastTransitionTime']
    assert 'vrf-42' in condition(rig, 'SystemVRF')['message']


@pytest.mark.parametrize(
    'contents,status,reason,message',
    [
        (
            '',
            'True',
            'OptionDefaultValue',
            'networkd.conf: config file exists',
        ),
        (
            '[Network]\nManageForeignRoutingPolicyRules=true\n',
            'True',
            'OptionFound',
            'networkd.conf: ManageForeignRoutingPolicyRules value',
        ),
        (
            '[Network]\nManageForeignRoutingPolicyRules=false\n',
            'False',
            'OptionFound',
            'networkd.conf: ManageForeignRoutingPolicyRules value',
        ),
    ],
)
def test_constructor_observes_networkd(rig, contents, status, reason, message):
    vrf.Path(vrf.NETWORKD_CONFIG_PATH).write_text(contents)
    vrf.VRFController(
        rig.config, rig.pool, rig.frr, rig.controller.node_status
    )
    rig.api.get_cluster_custom_object.assert_not_called()
    asyncio.run(rig.controller.node_status.publish())
    observed = condition(rig, 'NetworkdManageForeignRoutingPolicyRules')
    assert (observed['status'], observed['reason'], observed['message']) == (
        status,
        reason,
        message,
    )
    assert observed['lastTransitionTime']


def test_status_transitions_messages_and_noop(rig, monkeypatch):
    clock = MagicMock()
    clock.now.return_value = datetime(2026, 1, 1, tzinfo=timezone.utc)
    monkeypatch.setattr(status_manager, 'datetime', clock)

    async def run():
        manager = rig.controller.node_status
        manager.set_condition('VRF', 'True', 'Supported', 'ok')
        await manager.publish()
        first = deepcopy(condition(rig, 'VRF'))
        manager.set_condition('VRF', 'True', 'Supported', 'ok')
        await manager.publish()
        assert rig.api.patch_cluster_custom_object_status.call_count == 1
        clock.now.return_value = datetime(2026, 1, 2, tzinfo=timezone.utc)
        manager.set_condition('VRF', 'True', 'Supported', 'new')
        await manager.publish()
        updated = condition(rig, 'VRF')
        assert updated['lastTransitionTime'] == first['lastTransitionTime']
        assert (updated['reason'], updated['message']) == ('Supported', 'new')
        manager.set_condition('VRF', 'False', 'Unsupported')
        await manager.publish()
        assert condition(rig, 'VRF')['lastTransitionTime'] == (
            clock.now.return_value.isoformat()
        )
        assert condition(rig, 'VRF')['status'] == 'False'
        await manager.publish()
        assert rig.api.patch_cluster_custom_object_status.call_count == 3

    asyncio.run(run())
    assert rig.obj['metadata']['resourceVersion'] == '4'


def test_status_message_is_bounded(rig):
    rig.controller.node_status.set_condition('VRF', message='x' * 40000)
    asyncio.run(rig.controller.node_status.publish())
    assert condition(rig, 'VRF')['message'] == 'x' * 32768


def test_status_summary_change_is_published(rig):
    async def run():
        manager = rig.controller.node_status
        await manager.publish()
        before = deepcopy(rig.obj['status']['conditions'])
        manager.set_summary('uplink', 'eth7')
        manager.set_summary('system_vrf', 'vrf-42')
        await manager.publish()
        assert rig.api.patch_cluster_custom_object_status.call_count == 2
        assert rig.obj['status']['summary'] == {
            'uplink': 'eth7',
            'systemVRF': 'vrf-42',
            'vxlanTraffic': '',
            'bgpTraffic': '',
        }
        assert rig.obj['status']['conditions'] == before
        await manager.publish()
        assert rig.api.patch_cluster_custom_object_status.call_count == 2

    asyncio.run(run())


def test_status_reason_change_preserves_transition_time(rig, monkeypatch):
    clock = MagicMock()
    clock.now.return_value = datetime(2026, 1, 1, tzinfo=timezone.utc)
    monkeypatch.setattr(status_manager, 'datetime', clock)

    async def run():
        manager = rig.controller.node_status
        manager.set_condition('VRF', reason='Pending')
        await manager.publish()
        before = deepcopy(condition(rig, 'VRF'))
        clock.now.return_value = datetime(2026, 1, 2, tzinfo=timezone.utc)
        manager.set_condition('VRF', reason='ProbeFailed')
        await manager.publish()
        assert condition(rig, 'VRF')['reason'] == 'ProbeFailed'
        assert condition(rig, 'VRF')['lastTransitionTime'] == (
            before['lastTransitionTime']
        )

    asyncio.run(run())


def test_status_creates_and_recreates_deleted_object(rig):
    rig.obj = None
    rig.controller.node_status.set_condition('VRF', 'True', 'Supported')
    asyncio.run(rig.controller.node_status.publish())
    assert condition(rig, 'VRF')['status'] == 'True'
    rig.obj = None
    asyncio.run(rig.controller.node_status.publish())
    assert condition(rig, 'VRF')['status'] == 'True'
    assert rig.api.create_cluster_custom_object.call_count == 2
    assert rig.api.patch_cluster_custom_object_status.call_count == 2


def test_status_create_conflict_refetches(rig):
    rig.obj = None

    def conflict(*args, **kwargs):
        rig.obj = {'metadata': {'name': 'node-1', 'resourceVersion': '19'}}
        raise ApiException(status=409)

    rig.api.create_cluster_custom_object.side_effect = conflict
    rig.controller.node_status.set_condition('Uplink', 'True', 'Discovered')
    asyncio.run(rig.controller.node_status.publish())
    assert rig.api.get_cluster_custom_object.call_count == 2
    assert condition(rig, 'Uplink')['status'] == 'True'
    body = rig.api.patch_cluster_custom_object_status.call_args.args[4]
    assert body['metadata']['resourceVersion'] == '19'


@pytest.mark.parametrize(
    'method,status',
    [
        ('get_cluster_custom_object', 403),
        ('create_cluster_custom_object', 500),
        ('patch_cluster_custom_object_status', 500),
        ('patch_cluster_custom_object_status', 409),
    ],
)
def test_publication_errors_are_nonfatal_and_retried(
    rig, caplog, method, status
):
    if method == 'create_cluster_custom_object':
        rig.obj = None
    operation = getattr(rig.api, method)
    original = operation.side_effect
    operation.side_effect = ApiException(status=status)
    rig.controller.node_status.set_condition('VRF', 'True', 'Supported')
    asyncio.run(rig.controller.node_status.publish())
    assert rig.controller.node_status.condition_status('VRF') == 'True'
    assert 'failed to publish CNINodeStatus node=node-1' in caplog.text
    operation.side_effect = original
    asyncio.run(rig.controller.node_status.publish())
    assert condition(rig, 'VRF')['status'] == 'True'
    assert operation.call_count == 2


@pytest.mark.parametrize(
    'value,error,status,reason',
    [
        ('1\n', None, 'True', 'Enabled'),
        ('0\n', None, 'False', 'Disabled'),
        ('2\n', None, 'Unknown', 'ReadFailed'),
        ('bad', None, 'Unknown', 'ReadFailed'),
        ('', PermissionError('denied'), 'Unknown', 'ReadFailed'),
        ('', FileNotFoundError('missing'), 'Unknown', 'ReadFailed'),
    ],
)
def test_forwarding_is_observed_without_setting(
    rig, value, error, status, reason
):
    rig.read.return_value = value
    rig.read.side_effect = error
    asyncio.run(rig.controller._refresh_node_status(uplink=False))
    if reason == 'ReadFailed':
        assert rig.controller.node_status.condition_status('Forwarding') == (
            'Unknown'
        )
        rig.api.get_cluster_custom_object.assert_not_called()
        rig.api.patch_cluster_custom_object_status.assert_not_called()
        asyncio.run(rig.controller.node_status.publish())
    rig.api.patch_cluster_custom_object_status.assert_called_once()
    observed = condition(rig, 'Forwarding')
    assert (observed['status'], observed['reason']) == (status, reason)
    assert observed['message']
    rig.read.assert_called_once_with()
    rig.writer.assert_not_called()
    rig.ipr.route.assert_not_awaited()


@pytest.mark.parametrize('source', ['192.0.2.7', None])
def test_uplink_returns_values_and_publishes(rig, source):
    rig.ipr.route.return_value = [{'oif': 7, 'prefsrc': source}]
    expected_source = source or '127.0.0.1'
    assert asyncio.run(rig.controller._discover_host_if()) == (
        7,
        'eth7',
        expected_source,
        None,
    )
    rig.ipr.route.assert_awaited_once_with('get', dst='1.1.1.1')
    rig.ipr.link.assert_awaited_once_with('get', index=7)
    observed = condition(rig, 'Uplink')
    assert (observed['status'], observed['reason']) == ('True', 'Discovered')
    assert observed['message'] == (
        'Route to 1.1.1.1 uses interface=eth7 '
        f'ifindex=7 source={expected_source}'
    )
    assert (
        rig.controller.host_link,
        rig.controller.host_ifname,
        rig.controller.host_src,
    ) == (0, '', '')


@pytest.mark.parametrize(
    'routes,links,error,status,reason',
    [
        ([], [], None, 'False', 'NotFound'),
        ([{}], [], None, 'False', 'NotFound'),
        ([{'oif': 7}], [], None, 'False', 'NotFound'),
        ([{'oif': 7}], [{}], None, 'False', 'NotFound'),
        ([], [], NetlinkError(errno.ENETUNREACH), 'False', 'NotFound'),
        ([], [], NetlinkError(errno.EPERM), 'Unknown', 'DiscoveryFailed'),
        ([], [], PermissionError('denied'), 'Unknown', 'DiscoveryFailed'),
    ],
)
def test_uplink_absence_and_observation_errors(
    rig, routes, links, error, status, reason
):
    rig.ipr.route.return_value = routes
    rig.ipr.route.side_effect = error
    rig.ipr.link.return_value = links
    with pytest.raises(type(error) if error else LookupError) as raised:
        asyncio.run(rig.controller._discover_host_if())
    if error:
        assert raised.value is error
    observed = condition(rig, 'Uplink')
    assert (observed['status'], observed['reason']) == (status, reason)
    assert 'Route to 1.1.1.1:' in observed['message']


@pytest.mark.parametrize('succeeds', [True, False])
def test_host_discovery_retries_and_updates_cache_only_on_success(
    rig, monkeypatch, succeeds
):
    error = NetlinkError(errno.ENETUNREACH)
    rig.ipr.route.side_effect = [
        error,
        [{'oif': 7, 'prefsrc': '192.0.2.7'}] if succeeds else error,
    ]
    sleep = AsyncMock()
    monkeypatch.setattr(vrf.asyncio, 'sleep', sleep)
    rig.controller.host_link = 3
    rig.controller.host_ifname = 'cached'
    rig.controller.host_src = '192.0.2.3'
    if succeeds:
        asyncio.run(rig.controller._discover_host_if_with_retry(2, 0.25))
        expected = (7, 'eth7', '192.0.2.7')
    else:
        with pytest.raises(
            RuntimeError, match='host discovery failed after retries'
        ) as raised:
            asyncio.run(rig.controller._discover_host_if_with_retry(2, 0.25))
        assert raised.value.__cause__ is error
        expected = (3, 'cached', '192.0.2.3')
    assert (
        rig.controller.host_link,
        rig.controller.host_ifname,
        rig.controller.host_src,
    ) == expected
    assert rig.ipr.route.await_count == 2
    sleep.assert_awaited_once_with(0.25)
    assert condition(rig, 'Uplink')['status'] == (
        'True' if succeeds else 'False'
    )


def test_resync_probes_vrf_once_and_does_not_enable_forwarding(rig):
    asyncio.run(rig.controller.resync())
    assert rig.ipr.ensure.await_args_list == [
        call(
            rig.ipr.link, present=True, ifname='vrf-1', kind='vrf', vrf_table=1
        ),
        call(rig.ipr.link, present=False, index=101),
    ]
    assert condition(rig, 'VRF')['status'] == 'True'
    assert condition(rig, 'VRF')['reason'] == 'Supported'
    assert condition(rig, 'Forwarding')['status'] == 'False'
    assert condition(rig, 'SystemVRF')['status'] == 'False'
    assert condition(rig, 'SystemVRF')['reason'] == 'WaitingForDomain'
    assert 'vrf-42' in condition(rig, 'SystemVRF')['message']
    rig.writer.assert_called_once_with(
        {
            'net.ipv4.conf.all.rp_filter': 0,
            'net.vrf.strict_mode': 1,
            'net.ipv4.tcp_l3mdev_accept': 1,
            'net.ipv4.udp_l3mdev_accept': 1,
        }
    )
    first = rig.api.patch_cluster_custom_object_status.call_args_list[0].args[
        4
    ]
    assert {
        item['type']: (item['status'], item['reason'])
        for item in first['status']['conditions']
    } == {
        'VRF': ('Unknown', 'Pending'),
        'Forwarding': ('Unknown', 'Pending'),
        'Uplink': ('Unknown', 'Pending'),
        'SystemVRF': ('Unknown', 'Pending'),
        'NetworkdManageForeignRoutingPolicyRules': ('Unknown', 'NotFound'),
    }


@pytest.mark.parametrize(
    'code,status,reason',
    [
        (errno.EOPNOTSUPP, 'False', 'Unsupported'),
        (errno.EPERM, 'Unknown', 'ProbeFailed'),
    ],
)
def test_resync_probe_failure_preserves_exception(rig, code, status, reason):
    error = NetlinkError(code)

    async def fail(*args, **kwargs):
        assert condition(rig, 'VRF')['status'] == 'Unknown'
        raise error

    rig.ipr.ensure.side_effect = fail
    with pytest.raises(NetlinkError) as raised:
        asyncio.run(rig.controller.resync())
    assert raised.value is error
    assert rig.ipr.ensure.await_count == 1
    observed = condition(rig, 'VRF')
    assert (observed['status'], observed['reason']) == (status, reason)
    assert str(error) in observed['message']
    assert condition(rig, 'SystemVRF')['reason'] == 'StartupFailed'
    rig.writer.assert_not_called()


def test_system_vrf_true_only_after_default_ensure_finishes(rig, domain):
    async def firewall_done(current):
        assert current is domain
        assert condition(rig, 'SystemVRF')['status'] == 'Unknown'
        assert condition(rig, 'SystemVRF')['reason'] == 'Reconciling'

    rig.firewall.ensure_vrf_firewall.side_effect = firewall_done
    asyncio.run(rig.controller.ensure(domain))
    observed = condition(rig, 'SystemVRF')
    assert (observed['status'], observed['reason']) == ('True', 'Reconciled')
    assert 'interface=vrf-42 table=1042' in observed['message']
    rig.ipr.ensure.assert_awaited_once_with(
        rig.ipr.link,
        present=True,
        ifname='vrf-42',
        kind='vrf',
        vrf_table=1042,
        state='up',
    )


@pytest.mark.parametrize('failure', [False, True])
def test_repeated_default_ensure_keeps_condition_and_transition_time(
    rig, domain, failure
):
    async def run():
        if failure:
            rig.firewall.ensure_vrf_firewall.side_effect = RuntimeError(
                'failed'
            )
            with pytest.raises(RuntimeError, match='failed'):
                await rig.controller.ensure(domain)
        else:
            await rig.controller.ensure(domain)
        before = deepcopy(condition(rig, 'SystemVRF'))
        rig.api.patch_cluster_custom_object_status.reset_mock()
        if failure:
            with pytest.raises(RuntimeError, match='failed'):
                await rig.controller.ensure(domain)
        else:
            await rig.controller.ensure(domain)
        assert condition(rig, 'SystemVRF') == before
        rig.api.patch_cluster_custom_object_status.assert_not_called()

    asyncio.run(run())


@pytest.mark.parametrize('api_status', [403, None])
@pytest.mark.parametrize('network_failure', [False, True])
def test_reporting_failures_preserve_networking_outcome(
    rig, domain, api_status, network_failure
):
    rig.api.get_cluster_custom_object.side_effect = (
        ApiException(status=api_status)
        if api_status is not None
        else TimeoutError('status request timed out')
    )
    error = RuntimeError('networking failed')
    if network_failure:
        rig.firewall.ensure_vrf_firewall.side_effect = error
        with pytest.raises(RuntimeError) as raised:
            asyncio.run(rig.controller.ensure(domain))
        assert raised.value is error
    else:
        asyncio.run(rig.controller.ensure(domain))
    rig.firewall.ensure_vrf_firewall.assert_awaited_once_with(domain)
    assert rig.controller.node_status.condition_status('SystemVRF') == (
        'False' if network_failure else 'True'
    )


def test_multiple_monitors_preserve_each_others_observations(rig):
    async def run():
        manager = rig.controller.node_status
        manager.set_condition('Uplink', 'True', 'Discovered')
        manager.set_summary('uplink', 'eth7')
        await manager.publish()
        manager.set_condition(
            'VXLANReceiveTraffic',
            'True',
            'TrafficObserved',
            'Receive traffic observed on interfaces: eth7',
        )
        manager.set_summary('vxlan_traffic', 'TrafficObserved')
        await manager.publish()
        traffic = deepcopy(condition(rig, 'VXLANReceiveTraffic'))
        manager.set_condition('Forwarding', 'True', 'Enabled')
        await manager.publish()
        assert condition(rig, 'VXLANReceiveTraffic') == traffic
        assert condition(rig, 'Uplink')['status'] == 'True'
        assert condition(rig, 'Forwarding')['status'] == 'True'
        assert rig.obj['status']['summary']['uplink'] == 'eth7'
        assert rig.obj['status']['summary']['vxlanTraffic'] == (
            'TrafficObserved'
        )

    asyncio.run(run())


def test_update_during_publication_is_in_next_snapshot(rig):
    original_get = rig.api.get_cluster_custom_object.side_effect
    release = threading.Event()

    async def run():
        loop = asyncio.get_running_loop()
        started = asyncio.Event()

        def get(*args, **kwargs):
            loop.call_soon_threadsafe(started.set)
            assert release.wait(timeout=5)
            return original_get(*args, **kwargs)

        rig.api.get_cluster_custom_object.side_effect = get
        manager = rig.controller.node_status
        first = asyncio.create_task(manager.publish())
        try:
            await asyncio.wait_for(started.wait(), timeout=5)
            manager.set_condition(
                'VXLANReceiveTraffic', 'True', 'TrafficObserved'
            )
            manager.set_summary('vxlan_traffic', 'TrafficObserved')
            second = asyncio.create_task(manager.publish())
        finally:
            release.set()
        await asyncio.gather(first, second)

    asyncio.run(run())
    patches = rig.api.patch_cluster_custom_object_status.call_args_list
    assert len(patches) == 2
    first_status = patches[0].args[4]['status']
    assert first_status['summary']['vxlanTraffic'] == ''
    assert 'VXLANReceiveTraffic' not in {
        item['type'] for item in first_status['conditions']
    }
    assert condition(rig, 'VXLANReceiveTraffic')['status'] == 'True'
    assert rig.obj['status']['summary']['vxlanTraffic'] == 'TrafficObserved'


@pytest.mark.parametrize('stage', ['vrf', 'firewall'])
def test_default_ensure_failure_publishes_false_and_propagates(
    rig, domain, stage
):
    error = RuntimeError(f'{stage} failed')
    if stage == 'vrf':
        rig.ipr.ensure.side_effect = error
    else:
        rig.firewall.ensure_vrf_firewall.side_effect = error
    with pytest.raises(RuntimeError) as raised:
        asyncio.run(rig.controller.ensure(domain))
    assert raised.value is error
    observed = condition(rig, 'SystemVRF')
    assert (observed['status'], observed['reason']) == (
        'False',
        'ReconcileFailed',
    )
    assert str(error) in observed['message']


def test_resync_other_domain_failure_does_not_erase_system_vrf_true(
    rig, domain
):
    other = replace(domain, name='other', vrf=43, table=1043)
    rig.frr.vrf_domain_snapshot.return_value = ({43: other, 42: domain}, '1')
    error = RuntimeError('other domain failed')
    rig.firewall.ensure_vrf_firewall.side_effect = [None, error]
    with pytest.raises(RuntimeError) as raised:
        asyncio.run(rig.controller.resync())
    assert raised.value is error
    assert rig.firewall.ensure_vrf_firewall.await_args_list == [
        call(domain),
        call(other),
    ]
    assert condition(rig, 'SystemVRF')['status'] == 'True'
    assert condition(rig, 'SystemVRF')['reason'] == 'Reconciled'


def test_resync_invalid_default_network(rig, domain):
    rig.frr.vrf_domain_snapshot.return_value = (
        {42: replace(domain, prefix=None)},
        '1',
    )
    asyncio.run(rig.controller.resync())
    assert condition(rig, 'SystemVRF')['status'] == 'False'
    assert condition(rig, 'SystemVRF')['reason'] == 'InvalidConfiguration'
    rig.firewall.ensure_vrf_firewall.assert_not_awaited()


@pytest.mark.parametrize('deleting_event', [True, False])
def test_default_deletion_updates_system_status(rig, domain, deleting_event):
    asyncio.run(rig.controller.ensure(domain))
    if deleting_event:
        domain = replace(domain, deletion_timestamp='2026-01-01T00:00:00Z')
        asyncio.run(rig.controller.ensure(domain))
        reason = 'Deleting'
    else:
        asyncio.run(rig.controller.remove(domain))
        rig.firewall.remove_vrf_firewall.assert_awaited_once_with(domain)
        reason = 'WaitingForDomain'
    rig.pool.cleanup_domain.assert_awaited_once_with(domain)
    assert condition(rig, 'SystemVRF')['status'] == 'False'
    assert condition(rig, 'SystemVRF')['reason'] == reason


@pytest.mark.parametrize('missing_default', [True, False])
def test_periodic_refresh_preserves_counts_and_cached_networking(
    rig, domain, monkeypatch, missing_default
):
    other = replace(domain, name='other', vrf=43)
    broken = replace(domain, name='broken', vrf=44)
    domains = {43: other, 44: broken}
    asyncio.run(rig.controller.ensure(domain))
    if not missing_default:
        domains[42] = domain
    rig.frr.vrf_domain_items.return_value = domains
    rig.firewall.ensure_vrf_firewall.reset_mock()
    rig.firewall.ensure_vrf_firewall.side_effect = [
        None,
        RuntimeError('firewall failed'),
    ] + ([] if missing_default else [None])
    rig.ipr.ensure.reset_mock()
    ensure = AsyncMock()
    monkeypatch.setattr(rig.controller, 'ensure', ensure)
    rig.controller.host_link = 3
    rig.controller.host_ifname = 'cached'
    rig.controller.host_src = '192.0.2.3'
    assert asyncio.run(rig.controller.reconcile_firewall()) == (
        1 if missing_default else 2
    )
    assert rig.firewall.ensure_vrf_firewall.await_count == len(domains)
    assert condition(rig, 'Forwarding')['status'] == 'False'
    assert condition(rig, 'Uplink')['status'] == 'True'
    assert condition(rig, 'SystemVRF')['status'] == (
        'False' if missing_default else 'True'
    )
    if missing_default:
        assert condition(rig, 'SystemVRF')['reason'] == 'WaitingForDomain'
    assert (
        rig.controller.host_link,
        rig.controller.host_ifname,
        rig.controller.host_src,
    ) == (3, 'cached', '192.0.2.3')
    ensure.assert_not_awaited()
    rig.ipr.ensure.assert_not_awaited()
    rig.firewall.setup_tables.assert_not_awaited()
    rig.writer.assert_not_called()


def test_periodic_uplink_error_is_nonfatal(rig):
    rig.ipr.route.side_effect = NetlinkError(errno.EPERM)
    assert asyncio.run(rig.controller.reconcile_firewall()) == 0
    assert condition(rig, 'Uplink')['status'] == 'Unknown'
    assert condition(rig, 'Forwarding')['status'] == 'False'


@pytest.mark.parametrize('stage', ['firewall', 'sysctl', 'domains'])
def test_startup_failure_diagnostics_preserve_completed_observations(
    rig, stage
):
    error = RuntimeError(f'{stage} startup failed')
    if stage == 'firewall':
        rig.firewall.setup_tables.side_effect = error
    elif stage == 'sysctl':
        rig.writer.side_effect = error
    else:
        rig.frr.vrf_domain_snapshot.side_effect = error
    with pytest.raises(RuntimeError) as raised:
        asyncio.run(rig.controller.resync())
    assert raised.value is error
    observed = condition(rig, 'SystemVRF')
    assert (observed['status'], observed['reason']) == (
        'Unknown',
        'StartupFailed',
    )
    assert 'vrf-42' in observed['message']
    assert str(error) in observed['message']
    assert condition(rig, 'Forwarding')['status'] == 'False'
    expected = 'Unknown' if stage == 'firewall' else 'True'
    assert condition(rig, 'VRF')['status'] == expected
    assert condition(rig, 'Uplink')['status'] == expected
