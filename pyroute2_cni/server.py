import asyncio
import contextlib
import errno
import json
import logging
import os
import shutil
import signal
import socket
import struct
import tempfile
import time
import uuid
from configparser import ConfigParser
from functools import partial
from importlib.metadata import entry_points
from pathlib import Path
from typing import Any, Awaitable, Callable, Coroutine, Optional, TypeVar

from pydantic import ValidationError

from pyroute2_cni.address_pool import AddressPool
from pyroute2_cni.config_defaults import (
    DEFAULT_LOG_LEVEL,
    READINESS_HOST,
    READINESS_PORT,
    config_set_defaults,
)
from pyroute2_cni.controllers.cniconfigselection_controller import (
    CNIConfigSelectionController,
)
from pyroute2_cni.controllers.ipsec_controller import IPSecController
from pyroute2_cni.controllers.namespace_controller import NamespaceController
from pyroute2_cni.controllers.node_controller import NodeController
from pyroute2_cni.controllers.vrf_controller import VRFController
from pyroute2_cni.controllers.vrf_routing_policy_controller import (
    VRFRoutingPolicyController,
)
from pyroute2_cni.controllers.vrnc_controller import VRFNodeConfigController
from pyroute2_cni.kubernetes import get_custom_objects_api
from pyroute2_cni.managers.cni_node_status_manager import CNINodeStatusManager
from pyroute2_cni.managers.frr_manager import FRRManager
from pyroute2_cni.managers.interface_traffic_monitor import (
    InterfaceTrafficMonitor,
)
from pyroute2_cni.network import CNIError
from pyroute2_cni.protocols import PluginProtocol
from pyroute2_cni.request import CNIRequest

PLUGIN_NAME = 'pyroute2-cni-plugin'
T = TypeVar('T')


class CNIProtocol(asyncio.Protocol):

    transport: asyncio.Transport

    def __init__(
        self,
        on_con_lost: asyncio.Future,
        registry: dict[str, CNIRequest],
        config: ConfigParser,
        plugin: PluginProtocol,
    ):
        self.on_con_lost = on_con_lost
        self.registry = registry
        self.config = config
        self.plugin = plugin

    def error(self, spec: str):
        return self.transport.write(spec.encode('utf-8'))

    def data_received(self, data: bytes):
        # we have now two types of requests in the protocol.
        # 1. RID request -> returns request id
        # 2. CNI request -> returns CNI config by RID
        run_setup: bool = True
        try:
            request = CNIRequest.model_validate_json(data)
        except ValidationError as err:
            return self.error(err.json())
        logging.info(f'got request {request}')
        if request.rid is None:
            run_setup = False
            request.rid = str(uuid.uuid4())
            logging.info(f'answer with rid {request.rid}')
            self.transport.write(
                json.dumps({'rid': request.rid}).encode('utf-8')
            )
        if request.rid not in self.registry:
            logging.info(f'register request rid {request.rid}')
            self.registry[request.rid] = request
        else:
            logging.info(f'merge request rid {request.rid}')
            self.registry[request.rid].merge(request)
        if run_setup:
            response: dict[str, Any] = {'cniVersion': request.cni.cniVersion}
            command = request.env.get('CNI_COMMAND', None)

            if command == 'ADD':
                logging.info('cni ready, wait for fd')
                loop = asyncio.get_event_loop()
                loop.create_task(
                    self.cni_response_task(
                        self.plugin.setup, response, self.registry[request.rid]
                    )
                )
            elif command == 'DEL':
                logging.info('running cleanup')
                loop = asyncio.get_event_loop()
                loop.create_task(
                    self.cni_response_task(
                        self.plugin.cleanup,
                        response,
                        self.registry[request.rid],
                    )
                )
            else:
                logging.info(
                    f'return on command {request.env.get("CNI_COMMAND", None)}'
                )
                return self.cni_response(response)

    # do not annotate
    def connection_made(self, transport):
        self.transport = transport

    def cni_response(self, data):
        return self.transport.write(json.dumps(data).encode('utf-8'))

    async def cni_response_task(
        self, func: Callable, data: dict[str, Any], request: CNIRequest
    ) -> None:
        # forget RID
        self.registry.pop(str(request.rid), None)
        try:
            self.cni_response(await func(data, request))
        except CNIError as e:
            logging.exception('CNI request %s failed', request.rid)
            self.cni_response(
                {
                    'cniVersion': request.cni.cniVersion,
                    'code': e.code,
                    'msg': e.msg,
                    'details': e.details,
                }
            )
        except Exception as e:
            logging.exception('CNI request %s failed', request.rid)
            self.cni_response(
                {
                    'cniVersion': request.cni.cniVersion,
                    'code': 11,
                    'msg': str(e),
                    'details': str(e),
                }
            )


class CNIServer:

    endpoint: asyncio.AbstractServer

    def __init__(
        self,
        config: ConfigParser,
        registry: dict[str, CNIRequest],
        plugin: PluginProtocol,
        use_event_loop: Optional[asyncio.AbstractEventLoop] = None,
    ):
        self.event_loop = use_event_loop or asyncio.get_event_loop()
        self.connection_lost = self.event_loop.create_future()
        self.path = config['api']['socket_path_api']
        self.registry = registry
        self.config = config
        self.plugin = plugin

    async def setup_endpoint(self):
        self.endpoint = await self.event_loop.create_unix_server(
            lambda: CNIProtocol(
                self.connection_lost, self.registry, self.config, self.plugin
            ),
            path=self.path,
        )


def http_response(code: int, content: str) -> bytes:
    codes = {
        200: 'OK',
        404: 'Not Found',
        405: 'Method Not Allowed',
        503: 'Service Unavailable',
    }
    body = content.encode('utf-8')
    headers = (
        f'HTTP/1.1 {code} {codes[code]}\r\n'.encode('utf-8')
        + b'Content-Type: text/plain\r\n'
        + f'Content-Length: {len(body)}\r\n'.encode('utf-8')
        + b'Connection: close\r\n\r\n'
    )
    return headers + body


def render_metrics(
    ready: asyncio.Event, registry: dict[str, CNIRequest]
) -> str:
    ready_value = 1 if ready.is_set() else 0
    registry_entries = len(registry)
    return (
        '# HELP pyroute2_cni_ready Whether the server is ready\n'
        '# TYPE pyroute2_cni_ready gauge\n'
        f'pyroute2_cni_ready {ready_value}\n'
        '# HELP pyroute2_cni_registry_entries Number of tracked CNI requests\n'
        '# TYPE pyroute2_cni_registry_entries gauge\n'
        f'pyroute2_cni_registry_entries {registry_entries}\n'
    )


async def http_handler(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    ready: asyncio.Event,
    registry: dict[str, CNIRequest],
) -> None:
    try:
        request_line = await reader.readline()
        if not request_line:
            return
        method, path, _ = (
            request_line.decode('ascii').rstrip('\r\n').split(' ')
        )
        while True:
            line = await reader.readline()
            if line in (b'\r\n', b'\n', b''):
                break
        match (method, path):
            case ('GET', '/livez'):
                response = http_response(200, 'ok\n')
            case ('GET', '/readyz') if ready.is_set():
                response = http_response(200, 'ok\n')
            case ('GET', '/readyz'):
                response = http_response(503, 'starting\n')
            case ('GET', '/metrics'):
                response = http_response(200, render_metrics(ready, registry))
            case ('GET', _):
                response = http_response(404, 'not found\n')
            case _:
                response = http_response(405, '')
        writer.write(response)
        await writer.drain()
        return
    finally:
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()


async def run_readiness_server(
    ready: asyncio.Event,
    registry: dict[str, CNIRequest],
    host: str = READINESS_HOST,
    port: int = int(READINESS_PORT),
) -> asyncio.AbstractServer:
    return await asyncio.start_server(
        lambda r, w: http_handler(r, w, ready, registry), host=host, port=port
    )


def cni_request_handler(sock_dgram, registry):
    '''
    Receive JSON CNI config and CNI_NETNS file descriptor.
    '''
    data, ancdata, _, _ = sock_dgram.recvmsg(4096, socket.CMSG_SPACE(4))
    try:
        request = CNIRequest.model_validate_json(data)
    except ValidationError as err:
        logging.error('got ValidationError %s', err)
        return

    if request.rid not in registry:
        logging.info(f'orphan rid {request.rid}')
        return

    if not ancdata:
        logging.info(f'no ancdata for {request.rid}')
        return

    cmsg_level, cmsg_type, packed_fd = ancdata[0]
    if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
        fd = struct.unpack("i", packed_fd)[0]
        logging.info(f'register fd {fd} for {request.rid}')
        registry[request.rid].netns = fd
        registry[request.rid].set_ready()


async def run_fd_receiver(
    registry: dict[str, CNIRequest], socket_path: str
) -> socket.socket:
    if os.path.exists(socket_path):
        os.unlink(socket_path)
    server_sock_dgram = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        server_sock_dgram.bind(socket_path)
        server_sock_dgram.setblocking(False)
        loop = asyncio.get_running_loop()
        loop.add_reader(
            server_sock_dgram, cni_request_handler, server_sock_dgram, registry
        )
    except BaseException:
        server_sock_dgram.close()
        raise
    return server_sock_dgram


async def run_periodic_job(
    job: Callable[[], Awaitable[int]], interval: int, description: str
) -> None:
    while True:
        try:
            await asyncio.sleep(interval)
            await job()
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logging.warning('%s failed: %s', description, e)


def handle_signal(task: asyncio.Task[None], signal_num: int) -> None:
    logging.info(f'got signal {signal.Signals(signal_num).name}')
    task.cancel()


def watch_runner(
    watch: Callable[
        [asyncio.Queue[tuple[str, T] | None], asyncio.Event],
        Coroutine[Any, Any, None],
    ]
) -> Callable[[asyncio.Event], Coroutine[Any, Any, None]]:
    async def run(ready: asyncio.Event) -> None:
        queue: asyncio.Queue[tuple[str, T] | None] = asyncio.Queue()
        await watch(queue, ready)

    return run


def raise_if_task_stopped(tasks: dict[str, asyncio.Task[None]]) -> None:
    for name, task in tasks.items():
        if not task.done():
            continue
        if task.cancelled():
            raise RuntimeError(
                f'background task {name} cancelled unexpectedly'
            )
        task.result()
        raise RuntimeError(f'background task {name} stopped unexpectedly')


async def wait_for_watchers_ready(
    ready: dict[str, asyncio.Event], tasks: dict[str, asyncio.Task[None]]
) -> None:
    ready_wait = asyncio.gather(*(event.wait() for event in ready.values()))
    try:
        waitables: list[asyncio.Future[Any]] = [ready_wait, *tasks.values()]
        while True:
            done, _ = await asyncio.wait(
                waitables, timeout=1, return_when=asyncio.FIRST_COMPLETED
            )
            raise_if_task_stopped(tasks)
            if ready_wait in done:
                await ready_wait
                return
            pending = [
                name for name, event in ready.items() if not event.is_set()
            ]
            logging.info('waiting for controller readiness: %s', pending)
    finally:
        ready_wait.cancel()
        await asyncio.gather(ready_wait, return_exceptions=True)


def load_plugin(config: ConfigParser, address_pool: AddressPool):
    for ep in entry_points(group='pyroute2.cni'):
        if ep.name == 'network':
            plugin = ep.load()
            return plugin(config, address_pool)
    raise RuntimeError('No plugin found for the network plugin')


@contextlib.contextmanager
def temp_asset_path(dir: Path, prefix: str):
    tmp = tempfile.NamedTemporaryFile(dir=dir, prefix=prefix, delete=False)
    path = Path(tmp.name)
    try:
        tmp.close()
        yield path
    finally:
        with contextlib.suppress(FileNotFoundError):
            path.unlink()


def install_cni_assets() -> None:
    image_dir = Path('/pyroute2-cni')
    host_bin_dir = Path('/host/opt/cni/bin')
    plugin_src = image_dir / PLUGIN_NAME
    if not plugin_src.is_file():
        raise FileNotFoundError(f'Missing CNI plugin: {plugin_src}')
    host_bin_dir.mkdir(parents=True, exist_ok=True)
    plugin_dst = host_bin_dir / PLUGIN_NAME
    with temp_asset_path(host_bin_dir, f'.{PLUGIN_NAME}.') as temp_path:
        for _ in range(10):
            try:
                shutil.copy2(plugin_src, temp_path)
                os.replace(temp_path, plugin_dst)
                logging.info(f'Installed binary: {plugin_dst}')
                return
            except OSError as e:
                if e.errno != errno.ETXTBSY:
                    raise
                time.sleep(1)
        raise RuntimeError('Could not ensure the assets')


async def main(config: ConfigParser) -> None:
    node_name = os.environ['NODE_NAME']
    traffic_interval = int(config['default']['traffic_interval_seconds'])
    if traffic_interval <= 0:
        raise ValueError('traffic_interval_seconds must be positive')
    traffic_window = int(config['default']['traffic_window_seconds'])
    if traffic_window <= traffic_interval:
        raise ValueError(
            'traffic_window_seconds must exceed traffic_interval_seconds'
        )

    registry: dict[str, CNIRequest] = {}
    ready = asyncio.Event()
    tasks: dict[str, asyncio.Task[None]] = {}
    watch_ready: dict[str, asyncio.Event] = {}
    servers: list[asyncio.AbstractServer] = []
    registered_signals: list[signal.Signals] = []
    fd_receiver: socket.socket | None = None
    loop = asyncio.get_running_loop()
    main_task = asyncio.current_task()
    assert main_task is not None

    def start_task(
        name: str, coroutine: Coroutine[Any, Any, None]
    ) -> asyncio.Task[None]:
        if name in tasks:
            coroutine.close()
            raise ValueError(f'duplicate background task: {name}')
        task = asyncio.create_task(coroutine, name=name)
        tasks[name] = task
        return task

    try:
        for signal_num in (signal.SIGTERM, signal.SIGINT, signal.SIGQUIT):
            loop.add_signal_handler(
                signal_num, partial(handle_signal, main_task, signal_num)
            )
            registered_signals.append(signal_num)

        fd_receiver = await run_fd_receiver(
            registry, socket_path=config['api']['socket_path_fd']
        )
        servers.append(
            await run_readiness_server(
                ready,
                registry,
                host=config['readiness']['host'],
                port=int(config['readiness']['port']),
            )
        )

        address_pool = AddressPool(node_name, config)
        plugin = load_plugin(config, address_pool)
        try:
            await plugin.resync()
        except FileNotFoundError as e:
            logging.error('FRR reload socket never appeared: %s', e)
            raise SystemExit(1)

        frr_manager = FRRManager(
            '/pyroute2-cni/templates/frr.conf.tpl', config
        )
        node_status = CNINodeStatusManager(node_name, get_custom_objects_api())
        vrf_controller = VRFController(
            config, address_pool, frr_manager, node_status
        )
        traffic_monitor = InterfaceTrafficMonitor(
            node_status, window_seconds=traffic_window
        )
        namespace_controller = NamespaceController(config)
        on_node_change = None
        if config.getboolean(
            'network', 'ipsec_policy_enabled', fallback=False
        ):
            ipsec_controller = IPSecController(config['network']['node_name'])
            on_node_change = ipsec_controller.request_reconcile
            start_task('ipsec', ipsec_controller.run())
        node_controller = NodeController(frr_manager, on_node_change)
        vrfnodeconfig_controller = VRFNodeConfigController(config, frr_manager)
        vrfroutingpolicy_controller = VRFRoutingPolicyController(config)
        cniconfigselection_controller = CNIConfigSelectionController(config)

        watchers = {
            'namespace': watch_runner(namespace_controller.watch),
            'node': watch_runner(node_controller.watch),
            'vrf': watch_runner(vrf_controller.watch),
            'vrfnodeconfig': watch_runner(vrfnodeconfig_controller.watch),
            'vrfroutingpolicy': watch_runner(
                vrfroutingpolicy_controller.watch
            ),
            'cniconfigselection': watch_runner(
                cniconfigselection_controller.watch
            ),
        }
        for name, watch in watchers.items():
            event = asyncio.Event()
            watch_ready[name] = event
            start_task(f'watch:{name}', watch(event))

        periodic_jobs = (
            (
                'ipblock-gc',
                address_pool.gc_empty_blocks,
                int(config['default']['gc_interval_seconds']),
                'periodic IPBlock gc',
            ),
            (
                'vrf-firewall',
                vrf_controller.reconcile_firewall,
                int(config['default']['fw_interval_seconds']),
                'periodic VRF firewall reconciliation',
            ),
        )
        for name, job, interval, description in periodic_jobs:
            start_task(
                f'periodic:{name}',
                run_periodic_job(job, interval, description),
            )

        # Preserve the existing barrier: node watch is not required.
        required_ready = {
            name: event
            for name, event in watch_ready.items()
            if name != 'node'
        }
        await wait_for_watchers_ready(required_ready, tasks)

        if plugin.network_policy_controller is not None:
            await plugin.network_policy_controller.reconcile()
            start_task(
                'watch:network-policy',
                plugin.network_policy_controller.watch(),
            )

        logging.info(
            'all controllers ready; creating CNI API socket at path=%s',
            config['api']['socket_path_api'],
        )
        socket_parent = Path(config['api']['socket_path_api']).parent
        logging.info(
            'socket parent dir exists=%s writable=%s path=%s',
            socket_parent.exists(),
            os.access(socket_parent, os.W_OK),
            socket_parent,
        )
        cni_server = CNIServer(config, registry, plugin)
        try:
            await cni_server.setup_endpoint()
        except Exception:
            logging.exception(
                'failed to create CNI API socket at path=%s',
                config['api']['socket_path_api'],
            )
            raise
        servers.append(cni_server.endpoint)
        logging.info(
            'CNI API socket created successfully at path=%s',
            config['api']['socket_path_api'],
        )

        start_task(
            'periodic:interface-traffic',
            run_periodic_job(
                traffic_monitor.poll,
                traffic_interval,
                'periodic interface traffic observation',
            ),
        )
        raise_if_task_stopped(tasks)
        ready.set()
        await asyncio.wait(tasks.values(), return_when=asyncio.FIRST_COMPLETED)
        raise_if_task_stopped(tasks)
    finally:
        ready.clear()
        for signal_num in registered_signals:
            loop.remove_signal_handler(signal_num)
        for server in servers:
            server.close()
        if fd_receiver is not None:
            loop.remove_reader(fd_receiver.fileno())
            fd_receiver.close()
        for task in tasks.values():
            task.cancel()
        await asyncio.gather(*tasks.values(), return_exceptions=True)
        await asyncio.gather(
            *(server.wait_closed() for server in servers),
            return_exceptions=True,
        )


def run():
    config = ConfigParser()
    config.read('config/server.ini')
    config_set_defaults(config)
    logging_level = getattr(
        logging,
        config.get('logging', 'level', fallback=DEFAULT_LOG_LEVEL).upper(),
        logging.INFO,
    )
    logging.basicConfig(level=logging_level)

    install_cni_assets()
    try:
        asyncio.run(main(config=config))
    except asyncio.exceptions.CancelledError:
        pass


if __name__ == '__main__':
    run()
