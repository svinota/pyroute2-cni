import asyncio
import signal
import socket
from configparser import ConfigParser
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, call

import pytest

from pyroute2_cni import server
from pyroute2_cni.server import (
    raise_if_task_stopped,
    wait_for_watchers_ready,
    watch_runner,
)


@pytest.fixture
def config(monkeypatch):
    monkeypatch.setenv('NODE_NAME', 'node-1')
    config = ConfigParser()
    config.read_dict(
        {
            'api': {
                'socket_path_fd': '/unused/fd',
                'socket_path_api': '/unused/api',
            },
            'readiness': {'host': '127.0.0.1', 'port': '24800'},
            'default': {
                'traffic_interval_seconds': '30',
                'traffic_window_seconds': '120',
                'gc_interval_seconds': '300',
                'fw_interval_seconds': '30',
            },
        }
    )
    return config


def test_watch_runner_creates_queue_and_passes_ready_event():
    async def run():
        ready = asyncio.Event()

        async def watch(queue, event):
            assert isinstance(queue, asyncio.Queue)
            assert queue.empty()
            assert event is ready
            event.set()

        await watch_runner(watch)(ready)
        assert ready.is_set()

    asyncio.run(run())


def test_readiness_wait_returns_without_stopping_watchers():
    async def run():
        ready = asyncio.Event()
        stop = asyncio.Event()

        async def watch():
            ready.set()
            await stop.wait()

        task = asyncio.create_task(watch(), name='watch:test')
        tasks = {'watch:test': task}
        try:
            await asyncio.wait_for(
                wait_for_watchers_ready({'test': ready}, tasks), timeout=1
            )
            assert not task.done()
            raise_if_task_stopped(tasks)
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    asyncio.run(run())


@pytest.mark.parametrize(
    'outcome,error,message',
    [
        ('return', RuntimeError, 'stopped unexpectedly'),
        ('raise', ValueError, 'watch failed'),
        ('cancel', RuntimeError, 'cancelled unexpectedly'),
    ],
)
def test_readiness_wait_detects_stopped_task(outcome, error, message):
    async def run():
        ready = asyncio.Event()

        async def watch():
            if outcome == 'raise':
                raise ValueError('watch failed')
            if outcome == 'cancel':
                raise asyncio.CancelledError

        task = asyncio.create_task(watch(), name='watch:test')
        try:
            with pytest.raises(error, match=message):
                await asyncio.wait_for(
                    wait_for_watchers_ready(
                        {'test': ready}, {'watch:test': task}
                    ),
                    timeout=1,
                )
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    asyncio.run(run())


def test_ready_event_does_not_hide_watcher_exit():
    async def run():
        ready = asyncio.Event()

        async def watch():
            ready.set()

        task = asyncio.create_task(watch(), name='watch:test')
        with pytest.raises(RuntimeError, match='stopped unexpectedly'):
            await wait_for_watchers_ready(
                {'test': ready}, {'watch:test': task}
            )

    asyncio.run(run())


@pytest.mark.parametrize(
    'failure,expected_error',
    [
        (ValueError('resync failed'), ValueError),
        (FileNotFoundError('FRR socket missing'), SystemExit),
    ],
)
def test_main_releases_bootstrap_resources_on_resync_failure(
    monkeypatch, config, failure, expected_error
):
    fd_receiver = MagicMock(spec=socket.socket)
    fd_receiver.fileno.return_value = 42
    http_server = MagicMock(spec=asyncio.AbstractServer)
    http_server.wait_closed = AsyncMock()
    readiness = AsyncMock(return_value=http_server)

    async def fail_resync():
        assert not readiness.call_args.args[0].is_set()
        raise failure

    plugin = MagicMock()
    plugin.resync = AsyncMock(side_effect=fail_resync)
    monkeypatch.setattr(
        server, 'run_fd_receiver', AsyncMock(return_value=fd_receiver)
    )
    monkeypatch.setattr(server, 'run_readiness_server', readiness)
    monkeypatch.setattr(server, 'AddressPool', MagicMock())
    monkeypatch.setattr(server, 'load_plugin', MagicMock(return_value=plugin))

    async def run():
        loop = asyncio.get_running_loop()
        add_signal = MagicMock()
        remove_signal = MagicMock()
        remove_reader = MagicMock()
        monkeypatch.setattr(loop, 'add_signal_handler', add_signal)
        monkeypatch.setattr(loop, 'remove_signal_handler', remove_signal)
        monkeypatch.setattr(loop, 'remove_reader', remove_reader)

        with pytest.raises(expected_error):
            await server.main(config)

        assert not readiness.call_args.args[0].is_set()
        http_server.close.assert_called_once_with()
        http_server.wait_closed.assert_awaited_once_with()
        remove_reader.assert_called_once_with(42)
        fd_receiver.close.assert_called_once_with()
        assert add_signal.call_count == 3
        assert remove_signal.call_args_list == [
            call(signal.SIGTERM),
            call(signal.SIGINT),
            call(signal.SIGQUIT),
        ]

    asyncio.run(run())


@pytest.mark.parametrize(
    'outcome', ['endpoint-failure', 'signal', 'startup-signal']
)
def test_main_stops_registered_tasks(monkeypatch, config, outcome):
    started: dict[str, asyncio.Task] = {}
    stopped = set()
    add_signal = MagicMock()
    readiness_at_signal = []
    ipsec_enabled = outcome == 'signal'
    config['network'] = {
        'node_name': 'test-node',
        'ipsec_policy_enabled': str(ipsec_enabled),
    }

    async def watch(queue, ready):
        task = asyncio.current_task()
        started[task.get_name()] = task
        try:
            assert not readiness.call_args.args[0].is_set()
            if outcome == 'startup-signal':
                if task.get_name() == 'watch:namespace':
                    callback = add_signal.call_args_list[0].args[1]
                    asyncio.get_running_loop().call_soon(callback)
            elif task.get_name() != 'watch:node':
                ready.set()
            await asyncio.Event().wait()
        finally:
            stopped.add(task.get_name())

    async def periodic(job, interval, description):
        task = asyncio.current_task()
        started[task.get_name()] = task
        try:
            await asyncio.Event().wait()
        finally:
            stopped.add(task.get_name())

    async def run_ipsec():
        await periodic(None, 0, '')

    request_reconcile = MagicMock()
    ipsec_factory = MagicMock(
        return_value=SimpleNamespace(
            run=run_ipsec, request_reconcile=request_reconcile
        )
    )
    monkeypatch.setattr(server, 'IPSecController', ipsec_factory)

    controller = SimpleNamespace(
        watch=watch, reconcile_firewall=AsyncMock(return_value=1)
    )
    for factory in (
        'NamespaceController',
        'NodeController',
        'VRFController',
        'VRFNodeConfigController',
        'VRFRoutingPolicyController',
        'CNIConfigSelectionController',
    ):
        monkeypatch.setattr(
            server, factory, MagicMock(return_value=controller)
        )
    for factory in (
        'AddressPool',
        'FRRManager',
        'CNINodeStatusManager',
        'InterfaceTrafficMonitor',
        'get_custom_objects_api',
    ):
        monkeypatch.setattr(server, factory, MagicMock())
    plugin = SimpleNamespace(
        resync=AsyncMock(), network_policy_controller=None
    )
    monkeypatch.setattr(server, 'load_plugin', MagicMock(return_value=plugin))
    monkeypatch.setattr(server, 'run_periodic_job', periodic)

    fd_receiver = MagicMock(spec=socket.socket)
    fd_receiver.fileno.return_value = 42
    http_server = MagicMock(spec=asyncio.AbstractServer)
    http_server.wait_closed = AsyncMock()
    readiness = AsyncMock(return_value=http_server)
    endpoint = MagicMock(spec=asyncio.AbstractServer)
    endpoint.wait_closed = AsyncMock()
    monkeypatch.setattr(
        server, 'run_fd_receiver', AsyncMock(return_value=fd_receiver)
    )
    monkeypatch.setattr(server, 'run_readiness_server', readiness)

    async def run():
        loop = asyncio.get_running_loop()
        monkeypatch.setattr(loop, 'add_signal_handler', add_signal)
        monkeypatch.setattr(loop, 'remove_signal_handler', MagicMock())
        monkeypatch.setattr(loop, 'remove_reader', MagicMock())

        async def setup_endpoint():
            assert not readiness.call_args.args[0].is_set()
            if outcome == 'endpoint-failure':
                raise OSError('endpoint failed')
            callback = add_signal.call_args_list[0].args[1]

            def stop():
                readiness_at_signal.append(
                    readiness.call_args.args[0].is_set()
                )
                callback()

            loop.call_soon(stop)

        monkeypatch.setattr(
            server,
            'CNIServer',
            MagicMock(
                return_value=SimpleNamespace(
                    endpoint=endpoint, setup_endpoint=setup_endpoint
                )
            ),
        )
        if outcome == 'endpoint-failure':
            with pytest.raises(OSError, match='endpoint failed'):
                await server.main(config)
            endpoint.close.assert_not_called()
        else:
            with pytest.raises(asyncio.CancelledError):
                await server.main(config)
            if outcome == 'signal':
                assert readiness_at_signal == [True]
                endpoint.close.assert_called_once_with()
                endpoint.wait_closed.assert_awaited_once_with()
            else:
                endpoint.close.assert_not_called()

        assert {
            'watch:namespace',
            'watch:node',
            'watch:vrf',
            'watch:vrfnodeconfig',
            'watch:vrfroutingpolicy',
            'watch:cniconfigselection',
            'periodic:ipblock-gc',
            'periodic:vrf-firewall',
        } <= started.keys()
        if ipsec_enabled:
            ipsec_factory.assert_called_once_with('test-node')
            assert server.NodeController.call_args.args[1] is request_reconcile
            assert 'ipsec' in started
        else:
            ipsec_factory.assert_not_called()
            assert 'ipsec' not in started
        assert all(task.done() for task in started.values())
        assert stopped == started.keys()
        assert not readiness.call_args.args[0].is_set()
        http_server.close.assert_called_once_with()
        http_server.wait_closed.assert_awaited_once_with()
        fd_receiver.close.assert_called_once_with()

    asyncio.run(run())


def test_fd_receiver_closes_socket_when_registration_fails(
    monkeypatch, tmp_path
):
    fd_receiver = MagicMock(spec=socket.socket)

    async def run():
        loop = asyncio.get_running_loop()
        with monkeypatch.context() as patch:
            patch.setattr(
                server.socket, 'socket', MagicMock(return_value=fd_receiver)
            )
            patch.setattr(
                loop, 'add_reader', MagicMock(side_effect=OSError('failed'))
            )
            with pytest.raises(OSError, match='failed'):
                await server.run_fd_receiver({}, str(tmp_path / 'fd.sock'))
        fd_receiver.close.assert_called_once_with()

    asyncio.run(run())
