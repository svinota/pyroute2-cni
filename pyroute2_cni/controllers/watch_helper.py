import asyncio
import logging
import threading
from collections.abc import Callable
from queue import Queue
from typing import Any, TypeVar

from kubernetes.client.exceptions import ApiException

from kubernetes import config as k8s_config
from kubernetes import watch as k8s_watch  # type: ignore[attr-defined]

T = TypeVar('T')


def run_watch_loop(
    watch_name: str,
    list_fn: Callable[..., Any],
    event_handler: Callable[[dict[str, Any]], tuple[str, T] | None],
    queue: asyncio.Queue[tuple[str, T] | None] | Queue[tuple[str, T] | None],
    loop: asyncio.AbstractEventLoop | None,
    stop_event: threading.Event,
    initial_resource_version: str,
    refresh_resource_version: Callable[[], str] | None = None,
    load_config: bool = True,
    retry_delay: float = 0.0,
) -> None:
    def notify(item: tuple[str, T] | None) -> None:
        if stop_event.is_set():
            return
        if loop is None:
            queue.put_nowait(item)
        else:
            loop.call_soon_threadsafe(queue.put_nowait, item)

    if not initial_resource_version:
        raise ValueError(f'{watch_name} watch requires a LIST resourceVersion')

    if load_config:
        try:
            k8s_config.load_incluster_config()  # type: ignore[attr-defined]
        except Exception as e:
            logging.error(f'error starting {watch_name} watch: {e}')
            notify(None)
            return

    watcher = k8s_watch.Watch()
    resource_version = initial_resource_version

    try:
        while not stop_event.is_set():
            try:
                for event in watcher.stream(
                    list_fn,
                    timeout_seconds=30,
                    resource_version=resource_version or None,
                ):
                    if stop_event.is_set():
                        break
                    item = event_handler(event)
                    resource_version = _update_resource_version(
                        resource_version, event.get('object')
                    )
                    if not item:
                        continue
                    event_type, payload = item
                    notify((event_type, payload))
            except ApiException as e:
                if e.status == 410 or 'Expired' in str(e):
                    logging.warning(
                        f'{watch_name} watch expired rv={resource_version}, '
                        f'resetting: {e}'
                    )
                    if refresh_resource_version is not None:
                        try:
                            resource_version = refresh_resource_version()
                        except Exception as error:
                            if not retry_delay:
                                raise
                            logging.warning(
                                '%s watch relist failed: %s', watch_name, error
                            )
                            stop_event.wait(retry_delay)
                            resource_version = ''
                    else:
                        resource_version = ''
                    continue
                logging.warning(
                    f'{watch_name} watch api exception, restarting '
                    f'rv={resource_version}: {e}'
                )
                if retry_delay:
                    stop_event.wait(retry_delay)
            except Exception as e:
                logging.warning(
                    f'{watch_name} watch failed, restarting '
                    f'rv={resource_version}: {e}'
                )
                if retry_delay:
                    stop_event.wait(retry_delay)
    finally:
        watcher.stop()
        notify(None)


def list_resource_version(response: Any) -> str:
    version = _update_resource_version('', response)
    if not version:
        raise ValueError('Kubernetes LIST has no resourceVersion')
    return version


def _update_resource_version(current: str, obj: Any) -> str:
    metadata = getattr(obj, 'metadata', None)
    if metadata is None and isinstance(obj, dict):
        metadata = obj.get('metadata')
    rv = getattr(metadata, 'resource_version', None)
    if rv is None and isinstance(metadata, dict):
        rv = metadata.get('resourceVersion') or metadata.get(
            'resource_version'
        )
    return str(rv or current)
