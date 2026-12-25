import asyncio
import logging
import threading
from collections.abc import Callable
from typing import Any

from kubernetes import client as k8s_client
from kubernetes import config as k8s_config
from pyroute2_cni.controllers.watch_helper import (
    list_resource_version,
    run_watch_loop,
)
from pyroute2_cni.managers.frr_manager import FRRManager
from pyroute2_cni.types import SupportedNodeEndpointTypes


class NodeController:
    def __init__(
        self,
        frr_manager: FRRManager,
        on_endpoints_change: Callable[[], None] | None = None,
    ) -> None:
        self.frr_manager = frr_manager
        self.on_endpoints_change = on_endpoints_change
        self._addresses: dict[str, set[tuple[str, str]]] = {}

    @staticmethod
    def _node_addresses(node: k8s_client.V1Node) -> set[tuple[str, str]]:
        types = tuple(SupportedNodeEndpointTypes)
        addresses = node.status.addresses if node.status else None
        return {
            (address.type, address.address)
            for address in addresses or []
            if address.type in types
        }

    def _watch_worker(
        self,
        queue: asyncio.Queue[tuple[str, tuple[str, bool]] | None],
        loop: asyncio.AbstractEventLoop,
        stop_event: threading.Event,
    ) -> None:
        def update_addresses(node_list: k8s_client.V1NodeList) -> None:
            addresses = {
                node.metadata.name: self._node_addresses(node)
                for node in node_list.items
                if node.metadata is not None and node.metadata.name is not None
            }
            if (
                addresses != self._addresses
                and self.on_endpoints_change is not None
                and not stop_event.is_set()
            ):
                loop.call_soon_threadsafe(self.on_endpoints_change)
            self._addresses = addresses

        try:
            k8s_config.load_incluster_config()  # type: ignore[attr-defined]
            v1 = k8s_client.CoreV1Api()
            node_list = v1.list_node()
            resource_version = list_resource_version(node_list)
            update_addresses(node_list)
        except Exception:
            logging.exception('error starting node watch')
            if not stop_event.is_set():
                loop.call_soon_threadsafe(queue.put_nowait, None)
            return
        if stop_event.is_set():
            return
        loop.call_soon_threadsafe(queue.put_nowait, ('RESYNC', ('', False)))

        def refresh_resource_version() -> str:
            node_list = v1.list_node()
            rv = getattr(node_list.metadata, 'resource_version', None) or ''
            logging.info('node watch relisted at rv=%s', rv)
            update_addresses(node_list)
            return rv

        run_watch_loop(
            watch_name='node',
            list_fn=v1.list_node,
            event_handler=self._handle_watch_event,
            queue=queue,
            loop=loop,
            stop_event=stop_event,
            initial_resource_version=resource_version,
            refresh_resource_version=refresh_resource_version,
            load_config=False,
        )

    def _handle_watch_event(
        self, event: dict[str, Any]
    ) -> tuple[str, tuple[str, bool]] | None:
        event_type = event.get('type')
        obj = event.get('object')
        metadata = getattr(obj, 'metadata', None) if obj else None
        rv = getattr(metadata, 'resource_version', None) if metadata else None
        if event_type not in {'ADDED', 'MODIFIED', 'DELETED'}:
            return None
        if not obj or not metadata:
            return None
        name = metadata.name
        if event_type == 'DELETED':
            self._addresses.pop(name, None)
            changed = True
        else:
            addresses = self._node_addresses(obj)
            changed = addresses != self._addresses.get(name)
            self._addresses[name] = addresses
        logging.info(
            'node watch event: type=%s name=%s rv=%s', event_type, name, rv
        )
        return event_type, (name, changed)

    async def watch(
        self,
        queue: asyncio.Queue[tuple[str, tuple[str, bool]] | None],
        ready: asyncio.Event | None = None,
    ) -> None:
        loop = asyncio.get_running_loop()
        stop_event = threading.Event()
        worker = threading.Thread(
            target=self._watch_worker,
            args=(queue, loop, stop_event),
            daemon=True,
        )
        worker.start()
        if ready is not None:
            ready.set()
        try:
            while True:
                event = await queue.get()
                if event is None:
                    break
                event_type, (name, changed) = event
                if changed and self.on_endpoints_change is not None:
                    self.on_endpoints_change()
                if event_type != 'RESYNC':
                    logging.info(
                        'Node controller: node=%s event=%s', event_type, name
                    )
                await self.frr_manager.reload({}, set(), peers_only=True)
        finally:
            stop_event.set()
            await asyncio.to_thread(worker.join, timeout=5)
