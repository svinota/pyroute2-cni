import asyncio
import logging
import socket
import struct
from collections.abc import Iterator
from contextlib import contextmanager
from ipaddress import ip_address
from random import uniform

import vici  # type: ignore[import-untyped]

from kubernetes import client as k8s_client

VICI_SOCKET = '/run/strongswan-vici/charon.vici'
# VICI connection name = 255 bytes
# K8s node name = 253 bytes
# => we can use 2 bytes for the prefix w/o hashing the node name
VICI_CONNECTION_PREFIX = 'p-'
IPSEC_RESYNC_SECONDS = 30
IPSEC_VXLAN_PORT = 4791
MAX_INITIATIONS = 4
INITIATE_TIMEOUT_MS = 3000


class IPSecController:
    def __init__(self, node_name: str) -> None:
        self.node_name = node_name
        self._applied: dict[str, tuple[str, str]] = {}
        self._refresh = asyncio.Event()

    def request_reconcile(self) -> None:
        self._refresh.set()

    @staticmethod
    @contextmanager
    def _session() -> Iterator[vici.Session]:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(5)
            # vici switches to blocking reads after receiving a partial frame.
            sock.setsockopt(
                socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack('@ll', 5, 0)
            )
            sock.connect(VICI_SOCKET)
            yield vici.Session(sock)

    def _reconcile(self) -> dict[tuple[str, tuple[str, str]], str | None]:
        nodes = k8s_client.CoreV1Api().list_node()
        addresses = {}
        for node in nodes.items:
            if not node.metadata or not node.metadata.name or not node.status:
                continue
            node_addresses = node.status.addresses or []
            for kind in ('InternalIP', 'ExternalIP'):
                for address in node_addresses:
                    if address.type != kind:
                        continue
                    try:
                        addresses[node.metadata.name] = str(
                            ip_address(address.address)
                        )
                    except ValueError:
                        continue
                    break
                if node.metadata.name in addresses:
                    break

        local_addr = addresses.pop(self.node_name, None)
        if local_addr is None:
            logging.warning(
                'No Node IP for local IKE endpoint %s', self.node_name
            )
            return {}
        desired = {
            f'{VICI_CONNECTION_PREFIX}{name}': (local_addr, remote_addr)
            for name, remote_addr in addresses.items()
        }
        auth = {'auth': 'psk', 'id': 'pyroute2-cni'}
        expected = {}
        with self._session() as session:
            loaded = {
                name.decode('ascii')
                for name in session.get_conns()['conns']
                if name.startswith(VICI_CONNECTION_PREFIX.encode('ascii'))
            }
            for name, endpoints in sorted(desired.items()):
                local, remote = endpoints
                local_host = f'{local}/{ip_address(local).max_prefixlen}'
                remote_host = f'{remote}/{ip_address(remote).max_prefixlen}'
                vxlan_udp = f'[udp/{IPSEC_VXLAN_PORT}]'
                # Both senders use 4791 as the destination port.
                children = {
                    'vxlan-out': (
                        f'{local_host}[udp]',
                        f'{remote_host}{vxlan_udp}',
                    ),
                    'vxlan-in': (
                        f'{local_host}{vxlan_udp}',
                        f'{remote_host}[udp]',
                    ),
                }
                if self.node_name < name[len(VICI_CONNECTION_PREFIX) :]:
                    expected[name] = children
                if name in loaded and self._applied.get(name) == endpoints:
                    continue
                self._applied.pop(name, None)
                session.load_conn(
                    {
                        name: {
                            'version': '2',
                            'local_addrs': [local],
                            'remote_addrs': [remote],
                            'childless': 'allow',
                            'dpd_delay': '15s',
                            # All nodes share the same IKE identity.
                            'unique': 'never',
                            'local': auth,
                            'remote': auth,
                            'children': {
                                child: {
                                    'mode': 'tunnel',
                                    'local_ts': [local_ts],
                                    'remote_ts': [remote_ts],
                                }
                                for child, (
                                    local_ts,
                                    remote_ts,
                                ) in children.items()
                            },
                        }
                    }
                )
                self._applied[name] = endpoints

            for name in sorted(loaded - desired.keys()):
                session.unload_conn({'name': name})
            self._applied = desired

            if not expected:
                return {}
            pending = set()
            installed: dict[str, set[str]] = {}
            for entry in session.list_sas():
                for name, ike in entry.items():
                    if name not in expected:
                        continue
                    if (ike['local-host'], ike['remote-host']) != tuple(
                        ip.encode('ascii') for ip in desired[name]
                    ):
                        continue
                    if ike['state'] in (b'CONNECTING', b'REKEYING'):
                        pending.add(name)
                        continue
                    for child in ike['child-sas'].values():
                        child_name = child['name'].decode('utf-8')
                        selectors = expected[name].get(child_name)
                        if selectors is None or (
                            child['local-ts'],
                            child['remote-ts'],
                        ) != tuple([ts.encode('ascii')] for ts in selectors):
                            continue
                        if child['state'] in (b'INSTALLED', b'REKEYING'):
                            installed.setdefault(name, set()).add(child_name)
                        elif child['state'] == b'INSTALLING':
                            pending.add(name)

        missing: dict[tuple[str, tuple[str, str]], str | None] = {}
        for name, children in expected.items():
            if name in pending:
                missing[name, desired[name]] = None
                continue
            for child in children:
                if child not in installed.get(name, set()):
                    missing[name, desired[name]] = child
                    break
        return missing

    def _initiate(self, name: str, child: str) -> None:
        with self._session() as session:
            for _ in session.initiate(
                {
                    'ike': name,
                    'child': child,
                    'timeout': str(INITIATE_TIMEOUT_MS),
                }
            ):
                pass

    async def run(self) -> None:
        loop = asyncio.get_running_loop()
        active: dict[str, asyncio.Task[None]] = {}
        retries: dict[tuple[str, tuple[str, str], str], tuple[int, float]] = {}

        async def initiate(
            name: str, endpoints: tuple[str, str], child: str
        ) -> None:
            key = (name, endpoints, child)
            failures, _ = retries.get(key, (0, 0))
            delay = 5.0
            try:
                await asyncio.to_thread(self._initiate, name, child)
                failures = 0
            except Exception as error:
                failures = min(failures + 1, 4)
                delay = min(30 * 2 ** (failures - 1), 120) + uniform(0, 5)
                logging.warning(
                    'IKE initiate %s/%s failed: %s', name, child, error
                )
            finally:
                retries[key] = (failures, loop.time() + delay)
                active.pop(name, None)
                self.request_reconcile()

        try:
            while True:
                self._refresh.clear()
                try:
                    missing = await asyncio.to_thread(self._reconcile)
                except Exception as error:
                    logging.warning('IPsec reconciliation failed: %s', error)
                else:
                    for key in list(retries):
                        name, endpoints, child = key
                        # None means charon is still negotiating this pair.
                        needed = missing.get((name, endpoints), '')
                        if needed not in (None, child):
                            del retries[key]
                    for (name, endpoints), needed_child in missing.items():
                        if len(active) >= MAX_INITIATIONS:
                            break
                        if needed_child is None or name in active:
                            continue
                        key = (name, endpoints, needed_child)
                        _, due = retries.get(key, (0, 0))
                        if loop.time() >= due:
                            active[name] = asyncio.create_task(
                                initiate(name, endpoints, needed_child)
                            )
                try:
                    await asyncio.wait_for(
                        self._refresh.wait(), IPSEC_RESYNC_SECONDS
                    )
                except asyncio.TimeoutError:
                    pass
        finally:
            tasks = list(active.values())
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
