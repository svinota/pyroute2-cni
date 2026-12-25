import asyncio
import logging
import threading
from functools import partial
from typing import Any, Generic, TypeVar

from pyroute2_cni.controllers.errors import is_transient_error
from pyroute2_cni.controllers.watch_helper import (
    list_resource_version,
    run_watch_loop,
)
from pyroute2_cni.kubernetes import get_custom_objects_api

T = TypeVar('T')


class BaseCRDWatchController(Generic[T]):
    group = 'cni.pyroute2.org'
    version = 'v1alpha1'
    plural = ''
    watch_name = 'crd'
    watch_retry_delay = 0.0

    def __init__(self) -> None:
        self.custom_api = get_custom_objects_api()
        self._generation_cache: dict[str, int] = {}

    async def resync(self) -> str:
        response = self.custom_api.list_cluster_custom_object(
            self.group, self.version, self.plural
        )
        version = list_resource_version(response)
        for obj in response['items']:
            item = self._handle_watch_event({'type': 'ADDED', 'object': obj})
            if item is None:
                continue
            event_type, payload = item
            try:
                await self.ensure(payload)
            except Exception as error:
                if not self._on_reconcile_error(event_type, payload, error):
                    raise
        return version

    async def ensure(self, name: T) -> None:
        raise NotImplementedError

    async def remove(self, name: T) -> None:
        raise NotImplementedError

    def _parse_payload(self, obj: dict[str, Any]) -> T | None:
        metadata = obj.get('metadata') or {}
        if isinstance(metadata, dict):
            return metadata.get('name')  # type: ignore[return-value]
        raise TypeError('invalid object metadata')

    def _watch_worker(
        self,
        queue: asyncio.Queue[tuple[str, T] | None],
        loop: asyncio.AbstractEventLoop,
        stop_event: threading.Event,
        initial_resource_version: str,
    ) -> None:
        def refresh_resource_version() -> str:
            response = self.custom_api.list_cluster_custom_object(
                self.group, self.version, self.plural
            )
            metadata = response.get('metadata') or {}
            rv = str(metadata.get('resourceVersion') or '')
            logging.info(f'{self.watch_name} watch relisted at rv={rv}')
            return rv

        run_watch_loop(
            watch_name=self.watch_name,
            list_fn=partial(
                self.custom_api.list_cluster_custom_object,
                self.group,
                self.version,
                self.plural,
            ),
            event_handler=lambda event: self._handle_watch_event(event),
            queue=queue,
            loop=loop,
            stop_event=stop_event,
            initial_resource_version=initial_resource_version,
            refresh_resource_version=refresh_resource_version,
            retry_delay=self.watch_retry_delay,
        )

    def _handle_watch_event(
        self, event: dict[str, Any]
    ) -> tuple[str, T] | None:
        event_type = event.get('type')
        obj = event.get('object')
        if not obj:
            return None
        if event_type not in {'ADDED', 'MODIFIED', 'DELETED'}:
            return None
        metadata = obj.get('metadata') or {}
        if isinstance(metadata, dict):
            name = str(metadata.get('name') or '')
            generation = int(metadata.get('generation') or 0)
            if name:
                if event_type == 'MODIFIED':
                    cached_generation = self._generation_cache.get(name)
                    if cached_generation == generation:
                        return None
                self._generation_cache[name] = generation
        payload = self._parse_payload(obj)
        if payload is None:
            return None
        return event_type, payload

    def _on_reconcile_error(
        self, event_type: str, payload: T, err: Exception
    ) -> bool:
        if is_transient_error(err):
            logging.warning(
                (
                    '%s transient reconcile failure for event=%s payload=%r: '
                    '%s; continuing watch loop'
                ),
                self.watch_name,
                event_type,
                payload,
                err,
            )
            return True
        logging.exception(
            '%s reconcile failed for event=%s payload=%r',
            self.watch_name,
            event_type,
            payload,
        )
        return False

    async def watch(
        self, queue: asyncio.Queue[tuple[str, T] | None], ready: asyncio.Event
    ) -> None:
        loop = asyncio.get_running_loop()
        stop_event = threading.Event()
        logging.info('%s watch: starting resync', self.watch_name)
        resource_version = await self.resync()
        worker = threading.Thread(
            target=self._watch_worker,
            args=(queue, loop, stop_event, resource_version),
            daemon=True,
        )
        logging.info(
            '%s watch: resync finished, starting worker', self.watch_name
        )
        worker.start()
        logging.info('%s watch: setting ready event', self.watch_name)
        ready.set()
        try:
            while True:
                item = await queue.get()
                if item is None:
                    break
                event_type, name = item
                try:
                    if event_type == 'DELETED':
                        await self.remove(name)
                    else:
                        await self.ensure(name)
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    if not self._on_reconcile_error(event_type, name, e):
                        raise
        finally:
            stop_event.set()
            await asyncio.to_thread(worker.join, timeout=5)
