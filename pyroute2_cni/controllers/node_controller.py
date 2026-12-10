import asyncio
import logging
import threading
from collections.abc import Callable

from kubernetes import client as k8s_client
from pyroute2_cni.controllers.watch_helper import run_watch_loop
from pyroute2_cni.managers.frr_manager import FRRManager


class NodeController:
    def __init__(
        self,
        frr_manager: FRRManager,
        on_node_change: Callable[[], None] | None = None,
    ) -> None:
        self.frr_manager = frr_manager
        self.on_node_change = on_node_change

    def _watch_worker(
        self,
        queue: asyncio.Queue[tuple[str, str] | None],
        loop: asyncio.AbstractEventLoop,
        stop_event: threading.Event,
    ) -> None:
        v1 = k8s_client.CoreV1Api()

        def refresh_resource_version() -> str:
            node_list = v1.list_node()
            rv = getattr(node_list.metadata, 'resource_version', None) or ''
            logging.info('node watch relisted at rv=%s', rv)
            if self.on_node_change is not None and not stop_event.is_set():
                loop.call_soon_threadsafe(self.on_node_change)
            return rv

        run_watch_loop(
            watch_name='node',
            list_fn=v1.list_node,
            event_handler=self._handle_watch_event,
            queue=queue,
            loop=loop,
            stop_event=stop_event,
            refresh_resource_version=refresh_resource_version,
        )

    def _handle_watch_event(
        self, event: dict[str, object]
    ) -> tuple[str, str] | None:
        event_type = event.get('type')
        obj = event.get('object')
        metadata = getattr(obj, 'metadata', None) if obj else None
        rv = getattr(metadata, 'resource_version', None) if metadata else None
        if event_type not in {'ADDED', 'MODIFIED', 'DELETED'}:
            return None
        if not obj or not metadata:
            return None
        logging.info(
            'node watch event: type=%s name=%s rv=%s',
            event_type,
            getattr(metadata, 'name', None),
            rv,
        )
        return event_type, metadata.name

    async def watch(
        self,
        queue: asyncio.Queue[tuple[str, str] | None],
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
                if self.on_node_change is not None:
                    self.on_node_change()
                event_type, name = event
                logging.info(
                    'Node controller: node=%s event=%s', event_type, name
                )
                await self.frr_manager.reload({}, set(), peers_only=True)
        finally:
            stop_event.set()
            await asyncio.to_thread(worker.join, timeout=5)
