import asyncio
import threading
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, Mock

import pytest
from kubernetes.client.exceptions import ApiException

from pyroute2_cni.controllers import base_crd_controller
from pyroute2_cni.controllers import ipsec_controller as module
from pyroute2_cni.controllers import watch_helper
from pyroute2_cni.controllers.node_controller import NodeController


def node(name, **addresses):
    return SimpleNamespace(
        metadata=SimpleNamespace(name=name),
        status=SimpleNamespace(
            addresses=[
                SimpleNamespace(type=kind, address=address)
                for kind, address in addresses.items()
            ]
        ),
    )


@pytest.fixture
def controller(policies):
    return module.IPSecController('local')


@pytest.fixture
def policies(monkeypatch):
    api = Mock()
    monkeypatch.setattr(
        base_crd_controller, 'get_custom_objects_api', Mock(return_value=api)
    )
    api.list_cluster_custom_object.return_value = {
        'items': [{'spec': {'protocol': 'UDP', 'destinationPorts': [4791]}}]
    }
    return api.list_cluster_custom_object


@pytest.fixture
def endpoints(monkeypatch, policies):
    nodes = Mock()
    monkeypatch.setattr(
        module.k8s_client, 'CoreV1Api', Mock(return_value=nodes)
    )
    session = Mock()
    session.list_sas.return_value = []
    monkeypatch.setattr(module.vici, 'Session', Mock(return_value=session))
    socket = SimpleNamespace(
        **{
            name: getattr(module.socket, name)
            for name in ('AF_UNIX', 'SOCK_STREAM', 'SOL_SOCKET', 'SO_RCVTIMEO')
        }
    )
    socket.socket = MagicMock()
    monkeypatch.setattr(module, 'socket', socket)
    return nodes.list_node, session


def test_reconcile_only_changed_managed_connections(controller, endpoints):
    list_node, session = endpoints
    local = node('local', InternalIP='192.0.2.1')
    peer = node('peer', ExternalIP='192.0.2.3', InternalIP='192.0.2.2')
    other = node('other', ExternalIP='192.0.2.4')
    list_node.return_value.items = [local, peer, other, node('pending')]
    session.get_conns.return_value = {'conns': [b'manual', b'p-deleted']}

    controller._reconcile()

    assert session.load_conn.call_count == 2
    session.load_conn.assert_called_with(
        {
            'p-peer': {
                'version': '2',
                'local_addrs': ['192.0.2.1'],
                'remote_addrs': ['192.0.2.2'],
                'childless': 'allow',
                'dpd_delay': '15s',
                'unique': 'never',
                'local': {'auth': 'psk', 'id': 'pyroute2-cni'},
                'remote': {'auth': 'psk', 'id': 'pyroute2-cni'},
                'children': {
                    'vxlan-out-4791': {
                        'mode': 'tunnel',
                        'local_ts': ['192.0.2.1/32[udp]'],
                        'remote_ts': ['192.0.2.2/32[udp/4791]'],
                    },
                    'vxlan-in-4791': {
                        'mode': 'tunnel',
                        'local_ts': ['192.0.2.1/32[udp/4791]'],
                        'remote_ts': ['192.0.2.2/32[udp]'],
                    },
                },
            }
        }
    )
    session.unload_conn.assert_called_once_with({'name': 'p-deleted'})

    session.get_conns.return_value = {
        'conns': [b'p-peer', b'p-other', b'manual']
    }
    session.reset_mock()
    controller._reconcile()
    session.load_conn.assert_not_called()
    session.unload_conn.assert_not_called()

    list_node.return_value.items = [
        local,
        node('peer', InternalIP='192.0.2.5'),
        other,
    ]
    controller._reconcile()
    session.load_conn.assert_called_once()
    changed = session.load_conn.call_args.args[0]
    assert changed['p-peer']['remote_addrs'] == ['192.0.2.5']
    children = changed['p-peer']['children']
    assert children['vxlan-out-4791']['remote_ts'] == [
        '192.0.2.5/32[udp/4791]'
    ]
    assert children['vxlan-in-4791']['remote_ts'] == ['192.0.2.5/32[udp]']
    session.unload_conn.assert_not_called()

    session.reset_mock()
    session.get_conns.return_value = {'conns': []}
    controller._reconcile()
    assert session.load_conn.call_count == 2
    session.unload_conn.assert_not_called()


def test_failed_inventory_does_not_touch_vici(controller, endpoints):
    list_node, session = endpoints
    list_node.side_effect = RuntimeError('API unavailable')

    with pytest.raises(RuntimeError, match='API unavailable'):
        controller._reconcile()

    assert not session.mock_calls


def test_policy_union_and_removal(controller, endpoints, policies):
    list_node, session = endpoints
    list_node.return_value.items = [
        node('local', InternalIP='192.0.2.1'),
        node('peer', InternalIP='192.0.2.2'),
    ]
    p1 = {'spec': {'protocol': 'UDP', 'destinationPorts': [4791, 4789]}}
    p2 = {'spec': {'protocol': 'UDP', 'destinationPorts': [4789]}}
    policies.return_value = {'items': [p1, p2]}
    session.get_conns.return_value = {'conns': [b'p-peer', b'manual']}
    session.terminate.return_value = []

    controller._reconcile()
    connection = session.load_conn.call_args.args[0]['p-peer']
    assert set(connection['children']) == {
        'vxlan-out-4789',
        'vxlan-in-4789',
        'vxlan-out-4791',
        'vxlan-in-4791',
    }
    assert connection['children']['vxlan-out-4789']['remote_ts'] == [
        '192.0.2.2/32[udp/4789]'
    ]
    session.load_conn.reset_mock()
    policies.return_value = {'items': [p1]}
    controller._reconcile()
    session.load_conn.assert_not_called()

    ike = {
        'local-host': b'192.0.2.1',
        'remote-host': b'192.0.2.2',
        'state': b'ESTABLISHED',
        'child-sas': {
            'old': {'name': b'vxlan-out-4791', 'uniqueid': b'17'},
            'kept': {
                'name': b'vxlan-out-4789',
                'uniqueid': b'18',
                'state': b'INSTALLED',
                'local-ts': [b'192.0.2.1/32[udp]'],
                'remote-ts': [b'192.0.2.2/32[udp/4789]'],
            },
        },
    }
    session.list_sas.return_value = [{'p-peer': ike}, {'manual': ike}]
    policies.return_value = {'items': [p2]}
    controller._reconcile()
    session.terminate.assert_called_once_with(
        {'child-id': b'17', 'timeout': '3000'}
    )
    session.unload_conn.assert_not_called()

    policies.side_effect = RuntimeError('policy API unavailable')
    session.reset_mock()
    with pytest.raises(RuntimeError, match='policy API unavailable'):
        controller._reconcile()
    assert not session.mock_calls

    policies.side_effect = None
    policies.return_value = {'items': []}
    assert controller._reconcile() == {}
    session.load_conn.assert_not_called()
    session.unload_conn.assert_called_once_with({'name': 'p-peer'})
    assert {
        call.args[0]['child-id'] for call in session.terminate.call_args_list
    } == {b'17', b'18'}


@pytest.mark.asyncio
async def test_policy_watch_signals_changes(controller, policies, monkeypatch):
    policies.return_value = {'items': []}

    def watch(**kwargs):
        kwargs['list_fn'](watch=True)
        handle = kwargs['event_handler']
        assert kwargs['retry_delay'] == 1.0
        assert handle({'type': 'BOOKMARK'}) is None
        for event, generation in (
            ('ADDED', 1),
            ('MODIFIED', 1),
            ('MODIFIED', 2),
            ('DELETED', 2),
        ):
            item = handle(
                {
                    'type': event,
                    'object': {
                        'metadata': {'name': 'vxlan', 'generation': generation}
                    },
                }
            )
            if item is None:
                continue
            kwargs['loop'].call_soon_threadsafe(
                kwargs['queue'].put_nowait, item
            )
        kwargs['loop'].call_soon_threadsafe(kwargs['queue'].put_nowait, None)

    monkeypatch.setattr(base_crd_controller, 'run_watch_loop', watch)
    request = Mock()
    monkeypatch.setattr(controller, 'request_reconcile', request)
    await asyncio.wait_for(
        controller.watch(asyncio.Queue(), asyncio.Event()), 1
    )

    policies.assert_called_once_with(
        'cni.pyroute2.org', 'v1alpha1', 'ipsecpolicies', watch=True
    )
    assert request.call_count == 3


@pytest.mark.parametrize('status', [403, 410])
def test_policy_watch_retries_api_failures(controller, monkeypatch, status):
    stop = threading.Event()
    wait = Mock()
    monkeypatch.setattr(stop, 'wait', wait)
    refresh = Mock(side_effect=ApiException(status=503))

    def stream_response(*args, **kwargs):
        if stream.call_count == 1:
            raise ApiException(status=status)
        stop.set()
        return iter(())

    stream = Mock(side_effect=stream_response)
    monkeypatch.setattr(
        watch_helper.k8s_watch,
        'Watch',
        lambda: SimpleNamespace(stream=stream, stop=Mock()),
    )
    watch_helper.run_watch_loop(
        watch_name=controller.watch_name,
        list_fn=Mock(),
        event_handler=Mock(),
        queue=Mock(),
        loop=None,
        stop_event=stop,
        refresh_resource_version=refresh,
        load_config=False,
        retry_delay=controller.watch_retry_delay,
    )
    wait.assert_called_once_with(1.0)
    assert stream.call_count == 2


@pytest.mark.asyncio
async def test_watch_retries_and_refreshes_on_node_events(
    controller, monkeypatch
):
    loop = asyncio.get_running_loop()
    attempts = asyncio.Queue()
    events = asyncio.Queue()
    calls = 0

    def reconcile():
        nonlocal calls
        calls += 1
        loop.call_soon_threadsafe(attempts.put_nowait, None)
        if calls == 1:
            raise FileNotFoundError('socket not ready')
        return {}

    frr = SimpleNamespace(reload=AsyncMock())
    watcher = NodeController(frr, controller.request_reconcile)
    monkeypatch.setattr(watcher, '_watch_worker', Mock())
    monkeypatch.setattr(controller, '_reconcile', reconcile)
    monkeypatch.setattr(controller, 'watch', AsyncMock())
    monkeypatch.setattr(module, 'IPSEC_RESYNC_SECONDS', 0.01)
    task = asyncio.create_task(controller.run())
    watch_task = asyncio.create_task(watcher.watch(events))
    try:
        await asyncio.wait_for(attempts.get(), 1)  # Startup resync.
        await asyncio.wait_for(attempts.get(), 1)  # Recovery without an event.
        monkeypatch.setattr(module, 'IPSEC_RESYNC_SECONDS', 60)
        for event in ('ADDED', 'MODIFIED', 'DELETED'):
            events.put_nowait((event, 'peer'))
            await asyncio.wait_for(attempts.get(), 1)
        assert frr.reload.await_count == 3
    finally:
        events.put_nowait(None)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        await asyncio.wait_for(watch_task, 1)


def test_only_elected_node_checks_child_selectors(controller, endpoints):
    list_node, session = endpoints
    list_node.return_value.items = [
        node('local', InternalIP='192.0.2.1'),
        node('peer', InternalIP='192.0.2.2'),
        node('earlier', InternalIP='192.0.2.3'),
    ]
    session.get_conns.return_value = {'conns': []}
    key = ('p-peer', ('192.0.2.1', '192.0.2.2'))
    child = {
        'name': b'vxlan-out-4791',
        'state': b'REKEYING',
        'local-ts': [b'192.0.2.1/32[udp]'],
        'remote-ts': [b'192.0.2.2/32[udp/4791]'],
    }
    ike = {
        'local-host': b'192.0.2.1',
        'remote-host': b'192.0.2.2',
        'state': b'ESTABLISHED',
        'child-sas': {'vxlan-out-1': child},
    }
    session.list_sas.return_value = [{'p-peer': ike}]
    assert controller._reconcile() == {key: 'vxlan-in-4791'}
    ike['child-sas']['vxlan-in-2'] = {
        'name': b'vxlan-in-4791',
        'state': b'INSTALLED',
        'local-ts': [b'192.0.2.1/32[udp/4791]'],
        'remote-ts': [b'192.0.2.2/32[udp]'],
    }
    assert controller._reconcile() == {}
    child['remote-ts'] = [b'192.0.2.2/32[udp/4789]']
    assert controller._reconcile() == {key: 'vxlan-out-4791'}
    ike['state'] = b'CONNECTING'
    assert controller._reconcile() == {key: None}
    ike['remote-host'] = b'192.0.2.4'
    assert controller._reconcile() == {key: 'vxlan-out-4791'}


def test_initiate_consumes_stream(controller, endpoints):
    _, session = endpoints
    consumed = Mock()

    def stream():
        yield {}
        consumed()

    session.initiate.return_value = stream()
    controller._initiate('p-peer', 'vxlan-in')
    session.initiate.assert_called_once_with(
        {'ike': 'p-peer', 'child': 'vxlan-in', 'timeout': '3000'}
    )
    consumed.assert_called_once()


@pytest.mark.asyncio
async def test_unreachable_peer_does_not_block_other_peers(
    controller, monkeypatch
):
    loop = asyncio.get_running_loop()
    attempts = asyncio.Queue()
    passes = asyncio.Queue()
    release = asyncio.Event()
    missing = {
        ('p-down', ('192.0.2.1', '192.0.2.2')): 'vxlan-out',
        ('p-up', ('192.0.2.1', '192.0.2.3')): 'vxlan-out',
    }
    up = ('p-up', ('192.0.2.1', '192.0.2.3'))

    def reconcile():
        loop.call_soon_threadsafe(passes.put_nowait, None)
        return missing.copy()

    async def to_thread(func, *args):
        if func == reconcile:
            return reconcile()
        name, child = args
        attempts.put_nowait((name, child))
        if name == 'p-down':
            await release.wait()
            raise TimeoutError
        if child == 'vxlan-out':
            missing[up] = 'vxlan-in'
        else:
            del missing[up]

    monkeypatch.setattr(controller, '_reconcile', reconcile)
    monkeypatch.setattr(controller, 'watch', AsyncMock())
    monkeypatch.setattr(module.asyncio, 'to_thread', to_thread)
    task = asyncio.create_task(controller.run())
    try:
        for attempt in (
            ('p-down', 'vxlan-out'),
            ('p-up', 'vxlan-out'),
            ('p-up', 'vxlan-in'),
        ):
            assert await asyncio.wait_for(attempts.get(), 1) == attempt
        release.set()
        await asyncio.sleep(0)
        while not passes.empty():
            passes.get_nowait()
        controller.request_reconcile()
        await asyncio.wait_for(passes.get(), 1)
        assert attempts.empty()
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
