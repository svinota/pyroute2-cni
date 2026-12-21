import asyncio
import logging
import signal
from configparser import ConfigParser

from pyroute2_cni.config_defaults import DEFAULT_LOG_LEVEL, config_set_defaults
from pyroute2_cni.controllers.cniconfig_controller import CNIConfigController
from pyroute2_cni.controllers.lifecycle import (
    raise_if_task_stopped,
    start_watchers,
    wait_for_watchers_ready,
    watch_runner,
)


async def main(config: ConfigParser) -> None:
    controller = CNIConfigController(config)
    await asyncio.to_thread(controller.ensure_strongswan_psk)
    tasks: dict[str, asyncio.Task[None]] = {}
    loop = asyncio.get_running_loop()
    main_task = asyncio.current_task()
    if main_task is None:
        raise RuntimeError('the main task failure')
    loop.add_signal_handler(signal.SIGTERM, main_task.cancel)
    try:
        watch_ready, tasks = start_watchers(
            {'cniconfig': watch_runner(controller.watch)}
        )
        await wait_for_watchers_ready(watch_ready, tasks)
        await asyncio.wait(tasks.values(), return_when=asyncio.FIRST_COMPLETED)
        raise_if_task_stopped(tasks)
    finally:
        for task in tasks.values():
            task.cancel()
        try:
            await asyncio.gather(*tasks.values(), return_exceptions=True)
        finally:
            loop.remove_signal_handler(signal.SIGTERM)


def run() -> None:
    config = ConfigParser()
    config.read('config/server.ini')
    config_set_defaults(config)
    logging.basicConfig(
        level=getattr(
            logging,
            config.get('logging', 'level', fallback=DEFAULT_LOG_LEVEL).upper(),
            logging.INFO,
        )
    )
    try:
        asyncio.run(main(config=config))
    except asyncio.exceptions.CancelledError:
        pass


if __name__ == '__main__':
    run()
