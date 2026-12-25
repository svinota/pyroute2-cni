import asyncio
import threading
import time
from configparser import ConfigParser
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, call

import pytest

from pyroute2_cni.controllers import (
    base_crd_controller,
    cniconfig_controller,
    cniconfigselection_controller,
    namespace_controller,
    network_policy_controller,
    node_controller,
    watch_helper,
)
from pyroute2_cni.crds.cni_config import CNIConfig
from pyroute2_cni.crds.cni_config_selection import (
    CNIConfigSelection,
    CNIConfigSelectionActiveRef,
)


@pytest.fixture(params=['config', 'selection'])
def reconcile_case(request, monkeypatch, tmp_path):
    api = MagicMock()
    monkeypatch.setattr(
        base_crd_controller, 'get_custom_objects_api', lambda: api
    )
    config = ConfigParser()
    config.read_dict({'default': {'cni_config_dir': str(tmp_path)}})
    selection = CNIConfigSelection(
        name='default',
        generation=1,
        active_ref=CNIConfigSelectionActiveRef(name='active'),
        status=None,
    )
    api.get_cluster_custom_object.return_value = selection.render()
    if request.param == 'config':
        module = cniconfig_controller
        controller = module.CNIConfigController(config)
        args = ()
    else:
        module = cniconfigselection_controller
        controller = module.CNIConfigSelectionController(config)
        controller._write_config = MagicMock()
        controller._remove_config = MagicMock()
        args = (selection,)
    return module, controller, args, api


def test_reconcile_retry_can_be_cancelled(reconcile_case, monkeypatch):
    _, controller, args, api = reconcile_case
    api.list_cluster_custom_object.side_effect = RuntimeError(
        'API unavailable'
    )
    monkeypatch.setattr(
        time,
        'sleep',
        MagicMock(side_effect=AssertionError('blocking retry sleep')),
    )

    async def exercise():
        task = asyncio.create_task(controller.reconcile(*args))
        try:
            await asyncio.sleep(0)
            assert not task.done()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=1)
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    asyncio.run(exercise())
    api.list_cluster_custom_object.assert_called_once_with(
        'cni.pyroute2.org', 'v1alpha1', 'cniconfigs'
    )
    api.get_cluster_custom_object.assert_not_called()
    api.patch_namespaced_custom_object_status.assert_not_called()
    if args:
        controller._write_config.assert_not_called()
        controller._remove_config.assert_not_called()


def test_reconcile_retries_successfully(reconcile_case, monkeypatch):
    module, controller, args, api = reconcile_case
    api.list_cluster_custom_object.side_effect = [
        RuntimeError('API unavailable'),
        {
            'items': [
                {
                    'metadata': {'name': 'active'},
                    'spec': {'fileName': '10-active.conflist'},
                }
            ]
        },
    ]
    sleep = AsyncMock()
    monkeypatch.setattr(module, 'asyncio', SimpleNamespace(sleep=sleep))

    result = asyncio.run(controller.reconcile(*args))

    sleep.assert_awaited_once_with(1)
    assert api.list_cluster_custom_object.call_args_list == [
        call('cni.pyroute2.org', 'v1alpha1', 'cniconfigs'),
        call('cni.pyroute2.org', 'v1alpha1', 'cniconfigs'),
    ]
    if args:
        assert result is None
        controller._write_config.assert_called_once_with(
            CNIConfig(
                name='active',
                generation=0,
                enabled=False,
                priority=0,
                file_name='10-active.conflist',
                plugins=[],
                status=None,
            )
        )
        controller._remove_config.assert_not_called()
        api.get_cluster_custom_object.assert_not_called()
        api.patch_namespaced_custom_object_status.assert_not_called()
    else:
        assert result == 1
        api.get_cluster_custom_object.assert_called_once_with(
            'cni.pyroute2.org', 'v1alpha1', 'cniconfigselections', 'default'
        )
        api.patch_namespaced_custom_object_status.assert_called_once_with(
            'cni.pyroute2.org',
            'v1alpha1',
            '',
            'cniconfigs',
            'active',
            {'status': {'active': True}},
        )


@pytest.mark.parametrize(
    'kind', ['crd', 'namespace', 'node', 'network-policy']
)
def test_watch_joins_are_concurrent_and_off_event_loop(monkeypatch, kind):
    config = ConfigParser()
    config.read_dict({'network': {'node_name': 'node-1'}})
    monkeypatch.setattr(
        base_crd_controller, 'get_custom_objects_api', MagicMock()
    )
    if kind == 'crd':
        module = base_crd_controller
        controller = module.BaseCRDWatchController()
        controller.custom_api.list_cluster_custom_object.return_value = {
            'metadata': {'resourceVersion': '1'},
            'items': [],
        }
    elif kind == 'namespace':
        module = namespace_controller
        controller = module.NamespaceController(config)
    elif kind == 'node':
        module = node_controller
        controller = module.NodeController(MagicMock())
    else:
        module = network_policy_controller
        monkeypatch.setattr(module.k8s_client, 'NetworkingV1Api', MagicMock())
        controller = module.NetworkPolicyController(config, MagicMock())

    async def exercise():
        loop = asyncio.get_running_loop()
        loop_thread = threading.get_ident()
        joining = asyncio.Queue()
        release = threading.Event()
        stop_events = []
        workers = []

        def event():
            stop = threading.Event()
            stop_events.append(stop)
            return stop

        class Worker:
            def __init__(self, *, target, args, daemon):
                assert daemon
                workers.append(self)

            def start(self):
                pass

            def join(self, timeout):
                assert threading.get_ident() != loop_thread
                assert 0 < timeout <= 5
                loop.call_soon_threadsafe(joining.put_nowait, self)
                assert release.wait(timeout=2)

        monkeypatch.setattr(
            module, 'threading', SimpleNamespace(Event=event, Thread=Worker)
        )
        watch = (
            controller.watch()
            if kind == 'network-policy'
            else controller.watch(asyncio.Queue(), asyncio.Event())
        )
        task = asyncio.create_task(watch)
        try:
            await asyncio.sleep(0)
            assert len(workers) == (5 if kind == 'network-policy' else 1)
            task.cancel()
            for _ in workers:
                await asyncio.wait_for(joining.get(), timeout=1)
            assert all(stop.is_set() for stop in stop_events)
            assert not task.done()
            release.set()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=1)
        finally:
            release.set()
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    asyncio.run(exercise())


def test_watch_worker_does_not_notify_after_stop(monkeypatch):
    stop = threading.Event()
    watcher = MagicMock()

    def stream(*args, **kwargs):
        stop.set()
        return iter(())

    watcher.stream.side_effect = stream
    monkeypatch.setattr(watch_helper.k8s_watch, 'Watch', lambda: watcher)
    loop = MagicMock()
    queue = MagicMock()
    watch_helper.run_watch_loop(
        watch_name='test',
        list_fn=MagicMock(),
        event_handler=MagicMock(),
        queue=queue,
        loop=loop,
        stop_event=stop,
        initial_resource_version='1',
        load_config=False,
    )
    loop.call_soon_threadsafe.assert_not_called()
    watcher.stop.assert_called_once_with()
