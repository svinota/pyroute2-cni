import logging
import signal
from configparser import ConfigParser

import kubernetes.config as k8s_config

from pyroute2_cni.config_defaults import DEFAULT_LOG_LEVEL
from pyroute2_cni.controllers.policy_replication_controller import (
    PolicyReplicationController,
)


def main() -> None:
    controller = PolicyReplicationController()
    previous = signal.signal(signal.SIGTERM, lambda *_: controller.stop.set())
    try:
        controller.watch()
    finally:
        controller.stop.set()
        signal.signal(signal.SIGTERM, previous)


def run() -> None:
    config = ConfigParser()
    config.read('config/server.ini')
    logging.basicConfig(
        level=getattr(
            logging,
            config.get('logging', 'level', fallback=DEFAULT_LOG_LEVEL).upper(),
            logging.INFO,
        )
    )
    k8s_config.load_incluster_config()  # type: ignore[attr-defined]
    main()


if __name__ == '__main__':
    run()
