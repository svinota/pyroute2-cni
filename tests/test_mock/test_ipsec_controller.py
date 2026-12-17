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
from pyroute2_cni.controllers.ipsec_controller import ConnectionName
from configparser import ConfigParser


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
    config = ConfigParser()
    config.read_dict(
            {
                'network': {
                    'node_name': 'local',
                },
                'ipsec': {
                    'assume_node_ips': True,
                },
            }
    )
    return module.IPSecController(config, MagicMock())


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
    custom_api = MagicMock()
    custom_api.list_cluster_custom_object = Mock(return_value={})
    monkeypatch.setattr(
            module, 'get_custom_objects_api', lambda: custom_api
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

    assert session.load_conn.call_count == 1
    peer_name = ConnectionName.encode('peer', 0)
    session.load_conn.assert_called_with(
        {
            peer_name: {
                'version': '2',
                'local_addrs': ['192.0.2.1'],
                'remote_addrs': ['192.0.2.2'],
                'dpd_delay': '15s',
                'unique': 'never',
                'local': {'auth': 'psk', 'id': 'pyroute2-cni'},
                'remote': {'auth': 'psk', 'id': 'pyroute2-cni'},
                'children': {
                    'udp-out-4791': {
                        'mode': 'tunnel',
                        'local_ts': ['192.0.2.1/32[udp]'],
                        'remote_ts': ['192.0.2.2/32[udp/4791]'],
                    },
                    'udp-in-4791': {
                        'mode': 'tunnel',
                        'local_ts': ['192.0.2.1/32[udp/4791]'],
                        'remote_ts': ['192.0.2.2/32[udp]'],
                    },
                },
            }
        }
    )


def test_failed_inventory_does_not_touch_vici(controller, endpoints):
    list_node, session = endpoints
    list_node.side_effect = RuntimeError('API unavailable')

    with pytest.raises(RuntimeError, match='API unavailable'):
        controller._reconcile()

    assert not session.mock_calls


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
