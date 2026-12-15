import asyncio
import base64
import hashlib
import logging
import socket
import struct
from collections.abc import Iterator
from configparser import ConfigParser
from contextlib import contextmanager
from ipaddress import ip_address
from itertools import count
from random import uniform

import vici  # type: ignore[import-untyped]
from vici.exception import CommandException  # type: ignore[import-untyped]

from kubernetes import client as k8s_client
from pyroute2_cni.controllers.base_crd_controller import BaseCRDWatchController
from pyroute2_cni.crds.vrf_node_config import parse_vrf_node_config
from pyroute2_cni.kubernetes import get_custom_objects_api
from pyroute2_cni.managers.cni_node_status_manager import (
    CNINodeStatusManager,
    HeaderLayer,
    HeaderProtocol,
)

VICI_SOCKET = '/run/strongswan-vici/charon.vici'
# VICI connection name = 255 bytes
# K8s node name = 253 bytes
# => we can use 2 bytes for the prefix w/o hashing the node name
VICI_CONNECTION_PREFIX = 'pr2'
VICI_MAX_CONNECTION_BASE_LEN = 200
IPSEC_RESYNC_SECONDS = 30
MAX_INITIATIONS = 4
INITIATE_TIMEOUT_MS = 3000
HASH_DIGEST_SIZE = 16


class ConnectionName:

    hash_digest_size = 16
    hash_digest_len = 22
    uif_len = 8
    id_left = 31  # hash_digest_len + separator + uif_len
    id_right = 9  # separator + uif_len

    @classmethod
    def is_encoded(cls, name: str) -> bool:
        return name.startswith(VICI_CONNECTION_PREFIX)

    @classmethod
    def get_id(cls, name: str) -> str:
        if not cls.is_encoded(name):
            name = cls.encode(name, 0)
        return name[-cls.id_left : -cls.id_right]

    @classmethod
    def compare(cls, left: str, right: str) -> bool:
        return cls.get_id(left) < cls.get_id(right)

    @classmethod
    def encode(cls, name: str, counter: int) -> str:
        raw_hash = hashlib.blake2s(
            name.encode('ascii'), digest_size=HASH_DIGEST_SIZE
        )
        safe_hash = (
            base64.urlsafe_b64encode(raw_hash.digest()).decode().rstrip('=')
        )
        return '-'.join(
            (VICI_CONNECTION_PREFIX, name[:150], safe_hash, f'{counter:08d}')
        )


class IPSecController(BaseCRDWatchController[str]):
    plural = 'ipsecpolicies'
    watch_name = 'ipsec-policy'
    watch_retry_delay = 1.0

    def __init__(
        self, config: ConfigParser, node_status: CNINodeStatusManager
    ) -> None:
        super().__init__()
        self.node_name = config['network']['node_name']
        self.node_status = node_status
        # TUNNEL, ESP:AES_GCM_16-128 overhead = 37
        self.node_status.register_header_budget(
            HeaderLayer.ENCRYPTION, HeaderProtocol.ESP, 37
        )
        self.assume_node_ips = config.getboolean(
            'ipsec', 'assume_node_ips', fallback=False
        )
        self._applied: dict[
            str, tuple[str, str, tuple[tuple[int, str], ...]]
        ] = {}
        self._refresh = asyncio.Event()
        self.log = logging.getLogger('IPSecController')

    def request_reconcile(self) -> None:
        self._refresh.set()

    async def ensure(self, name: str) -> None:
        self.request_reconcile()

    async def remove(self, name: str) -> None:
        self.request_reconcile()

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
        policies = self.custom_api.list_cluster_custom_object(
            self.group, self.version, self.plural
        )
        ports = tuple(
            sorted(
                {
                    (port, policy['spec']['protocol'].lower())
                    for policy in policies['items']
                    for port in policy['spec']['destinationPorts']
                }
            )
        )
        desired = self._node_endpoints() if ports else {}
        if desired is None:
            return {}
        return self._reconcile_connections(desired, ports)

    def _node_endpoints(self) -> dict[str, tuple[str, str]] | None:
        #
        # Here we return endpoint pairs.
        #
        # 1. InternalIP for the Node | other nodes
        # 2. ExternalIP for the Node | other nodes
        # 3. VRFNodeConfig interface local address pairs
        node_specs: dict[str, dict[str, set[str]]] = {}

        # Fetch Nodes
        nodes = k8s_client.CoreV1Api().list_node()
        for node in nodes.items:
            if not node.metadata or not node.metadata.name or not node.status:
                continue
            if node.metadata.name not in node_specs:
                node_specs[node.metadata.name] = {
                    'InternalIP': set(),
                    'ExternalIP': set(),
                    'VTEP': set(),
                }
            if self.assume_node_ips:
                for address in node.status.addresses or []:
                    if address.type not in node_specs[node.metadata.name]:
                        continue
                    node_specs[node.metadata.name][address.type].add(
                        address.address
                    )

        # Fetch addresses from VRFNodeConfigs
        api = get_custom_objects_api()
        for item in api.list_cluster_custom_object(
            'cni.pyroute2.org', 'v1alpha1', 'vrfnodeconfigs'
        ).get('items', []):
            vrnc = parse_vrf_node_config(item)
            if vrnc.node_ref.name not in node_specs:
                self.log.warning(
                    'Skip extra VRFNodeConfig name=%s nodeRef=%s ',
                    vrnc.name,
                    vrnc.node_ref.name,
                )
                continue
            for interface in vrnc.interfaces:
                node_specs[vrnc.node_ref.name]['VTEP'].add(interface.local)

        local_spec = node_specs.pop(self.node_name, None)
        if local_spec is None:
            self.log.warning(
                'No IPs collected for local IKE endpoint %s', self.node_name
            )
            return None

        ret: dict[str, tuple[str, str]] = {}
        counter = count()

        for remote_name_base, remote_spec in node_specs.items():
            if len(remote_name_base) > VICI_MAX_CONNECTION_BASE_LEN:
                remote_name_base = (
                    remote_name_base[: VICI_MAX_CONNECTION_BASE_LEN - 3]
                    + '...'
                )
            for kind in sorted(local_spec.keys()):
                for local_ts, remote_ts in zip(
                    sorted(local_spec[kind]), sorted(remote_spec[kind])
                ):
                    connection_name = ConnectionName().encode(
                        remote_name_base, next(counter)
                    )
                    self.log.debug(
                        'Desired connection=%s local_ts=%s remote_ts=%s',
                        connection_name,
                        local_ts,
                        remote_ts,
                    )
                    ret[connection_name] = (local_ts, remote_ts)

        return ret

    def _reconcile_connections(
        self,
        desired: dict[str, tuple[str, str]],
        ports: tuple[tuple[int, str], ...],
    ) -> dict[tuple[str, tuple[str, str]], str | None]:
        auth = {'auth': 'psk', 'id': 'pyroute2-cni'}
        # Used in SAS listing
        child_names = {
            f'{protocol}-{direction}-{port}'
            for port, protocol in ports
            for direction in ('out', 'in')
        }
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
                # Each direction matches the sender's UDP destination port.
                children = {}
                for port, protocol in ports:
                    if protocol == 'udp' and port in (500, 4500):
                        self.log.warning('ignore UDP port %s', port)
                        continue
                    target_port = f'[{protocol}/{port}]'
                    children[f'{protocol}-out-{port}'] = (
                        f'{local_host}[{protocol}]',
                        f'{remote_host}{target_port}',
                    )
                    children[f'{protocol}-in-{port}'] = (
                        f'{local_host}{target_port}',
                        f'{remote_host}[{protocol}]',
                    )
                if ConnectionName.compare(self.node_name, name):
                    expected[name] = children
                target = (local, remote, ports)
                if name in loaded and self._applied.get(name) == target:
                    continue
                self._applied.pop(name, None)
                self.log.info(
                    'Load connection name=%s local=%s remote=%s ports=%s',
                    name,
                    local,
                    remote,
                    ports,
                )
                session.load_conn(
                    {
                        name: {
                            'version': '2',
                            'local_addrs': [local],
                            'remote_addrs': [remote],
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
                self._applied[name] = target

            for name in sorted(loaded - desired.keys()):
                self.log.info('Unload connection name=%s', name)
                session.unload_conn({'name': name})
                self._applied.pop(name, None)

            pending = set()
            installed: dict[str, set[str]] = {}
            # Drain list-sas before issuing commands on the same VICI socket.
            retired = []
            for entry in session.list_sas():
                for name, ike in entry.items():
                    if not name.startswith(VICI_CONNECTION_PREFIX):
                        continue
                    for child in ike['child-sas'].values():
                        child_name = child['name'].decode('utf-8')
                        if child_name not in child_names:
                            retired.append(
                                (name, child_name, child['uniqueid'])
                            )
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
            for name, child_name, child_id in retired:
                try:
                    for _ in session.terminate(
                        {
                            'child-id': child_id,
                            'timeout': str(INITIATE_TIMEOUT_MS),
                        }
                    ):
                        self.log.info(
                            'Terminate SAS name=%s child_name=%s child_id=%s',
                            name,
                            child_name,
                            child_id,
                        )
                except CommandException as error:
                    self.log.error(
                        'Terminate SAS failed name=%s child_name=%s error=%s',
                        name,
                        child_name,
                        error,
                    )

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
                self.log.info('Initiate SAS name=%s child=%s', name, child)

    async def run(self) -> None:
        loop = asyncio.get_running_loop()
        active: dict[str, asyncio.Task[None]] = {}
        retries: dict[tuple[str, tuple[str, str], str], tuple[int, float]] = {}
        policy_watch = asyncio.create_task(
            self.watch(asyncio.Queue(), asyncio.Event())
        )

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
                self.log.warning(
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
                    self.log.warning('IPsec reconciliation failed: %s', error)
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
            tasks = [policy_watch, *active.values()]
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
