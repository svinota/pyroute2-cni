import asyncio
import logging
from typing import Any, Callable, Coroutine, TypeVar

T = TypeVar('T')
Watcher = Callable[[asyncio.Event], Coroutine[Any, Any, None]]


def watch_runner(
    watch: Callable[
        [asyncio.Queue[tuple[str, T] | None], asyncio.Event],
        Coroutine[Any, Any, None],
    ]
) -> Watcher:
    async def run(ready: asyncio.Event) -> None:
        queue: asyncio.Queue[tuple[str, T] | None] = asyncio.Queue()
        await watch(queue, ready)

    return run


def start_watchers(
    watchers: dict[str, Watcher],
) -> tuple[dict[str, asyncio.Event], dict[str, asyncio.Task[None]]]:
    ready = {name: asyncio.Event() for name in watchers}
    tasks = {
        f'watch:{name}': asyncio.create_task(
            watch(ready[name]), name=f'watch:{name}'
        )
        for name, watch in watchers.items()
    }
    return ready, tasks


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
