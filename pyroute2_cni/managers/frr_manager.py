import asyncio
import time
from configparser import ConfigParser
from pathlib import Path
from string import Template
from typing import Any

from kubernetes.client.exceptions import ApiException

from kubernetes import client as k8s_client
from pyroute2_cni.crds.vrf_domain import VRFDomain, parse_vrf_domain
from pyroute2_cni.crds.vrf_node_config import (
    VRFNodeConfig,
    parse_vrf_node_config,
)


class FRRManager:
    def __init__(self, template_path: str, config: ConfigParser) -> None:
        self.template_path = Path(template_path)
        self.config = config
        self.output_path = Path('/etc/frr/frr.conf')
        self.vrf_custom_api = k8s_client.CustomObjectsApi()
        self.reload_sock = '/var/run/frr/reload.sock'
        self._known_peers: set[str] = set()
        self._applied_peering: tuple[str, frozenset[str]] | None = None
        self._reload_lock = asyncio.Lock()
        self.router_id: str = config['network']['ipaddr']

    @staticmethod
    def _node_peer_ip(node: Any) -> str | None:
        addresses = getattr(node.status, 'addresses', None) or []
        for addr in addresses:
            if addr.type == 'InternalIP':
                return addr.address
        for addr in addresses:
            if addr.type == 'ExternalIP':
                return addr.address
        return None

    def _get_node_config(self, node_name: str) -> VRFNodeConfig | None:
        try:
            response = self.vrf_custom_api.list_cluster_custom_object(
                'cni.pyroute2.org', 'v1alpha1', 'vrfnodeconfigs'
            )
        except ApiException as e:
            if e.status != 404:
                raise
            return None

        for item in response.get('items', []):
            node_config = parse_vrf_node_config(item)
            if node_config.node_ref.name == node_name:
                return node_config
        return None

    def refresh_peers(self, v1: k8s_client.CoreV1Api) -> set[str]:
        peer_ips: set[str] = set()
        self.router_id = self.config['network']['ipaddr']
        local_node_name = self.config['network']['node_name']
        node_config = self._get_node_config(local_node_name)
        if node_config is not None:
            if node_config.router_id:
                self.router_id = node_config.router_id
            for peer in node_config.route_reflectors:
                peer_ips.add(peer)
        if peer_ips:
            # RR are fetched, stop and return
            return peer_ips
        # no RRs found, build mesh network
        for node in v1.list_node().items:
            if node.metadata is None or node.metadata.name is None:
                continue
            if node.metadata.name == local_node_name:
                continue
            node_config = self._get_node_config(node.metadata.name)
            if node_config is not None and node_config.router_id:
                peer_ips.add(node_config.router_id)
                continue
            peer_ip = self._node_peer_ip(node)
            if peer_ip is not None:
                peer_ips.add(peer_ip)
        return peer_ips

    def vrf_domain_items(self) -> dict[int, VRFDomain]:
        domains, _ = self.vrf_domain_snapshot()
        return domains

    def vrf_domain_snapshot(self) -> tuple[dict[int, VRFDomain], str]:
        response = self.vrf_custom_api.list_cluster_custom_object(
            'cni.pyroute2.org', 'v1alpha1', 'vrfdomains'
        )
        domains = dict(
            (
                (x.vrf, x)
                for x in (
                    parse_vrf_domain(item)
                    for item in response.get('items', [])
                )
            )
        )
        metadata = response.get('metadata') or {}
        return domains, str(metadata.get('resourceVersion') or '')

    def render_config(
        self,
        vrf_cleanup: dict[int, VRFDomain],
        peer_cleanup: set[str],
        peers: set[str],
    ) -> str:
        vrf_sections = []
        vrf_router_sections = []
        for item in vrf_cleanup.values():
            vrf_sections.append(
                f'no vrf vrf-{item.vrf}\n'
                f'no router bgp 65000 vrf vrf-{item.vrf}\n'
            )
        vrfs = {
            k: v
            for k, v in self.vrf_domain_items().items()
            if k not in vrf_cleanup
        }
        for item in vrfs.values():
            section = (
                f'router bgp 65000 vrf vrf-{item.vrf}\n'
                f' !\n'
                f' address-family ipv4 unicast\n'
                f'  redistribute connected\n'
                f'  redistribute static\n'
                f'  redistribute kernel\n'
                f' exit-address-family\n'
                f' !\n'
                f' address-family l2vpn evpn\n'
                f'  advertise ipv4 unicast\n'
            )
            for attachment in item.attachments:
                if attachment.kind == 'l3vni':
                    vrf_sections.append(
                        f'vrf vrf-{item.vrf}\n vni {attachment.vni}\nexit-vrf'
                    )
                section += (
                    f'  route-target import 65000:{item.vrf}\n'
                    f'  route-target export 65000:{item.vrf}\n'
                )
            section += ' exit-address-family\n' 'exit'
            vrf_router_sections.append(section)

        peer_records = '\n'.join(
            f' neighbor {peer} peer-group PR2' for peer in sorted(peers)
        )
        peer_cleanup_records = '\n'.join(
            f' no neighbor {peer} peer-group PR2'
            for peer in sorted(peer_cleanup)
        )

        template = Template(self.template_path.read_text(encoding='utf-8'))
        return template.substitute(
            router_id=self.router_id,
            peer_records='\n'.join(
                item for item in (peer_cleanup_records, peer_records) if item
            ),
            vrf_sections='\n!\n'.join(vrf_sections),
            vrf_router_sections='\n!\n'.join(vrf_router_sections),
        )

    async def _send_command(
        self, command: bytes, read_timeout: float
    ) -> bytes:
        reader, writer = await asyncio.open_unix_connection(self.reload_sock)
        try:
            writer.write(command)
            await writer.drain()
            return (
                await asyncio.wait_for(reader.read(), read_timeout)
            ).strip()
        finally:
            writer.close()
            await writer.wait_closed()

    async def send_reload_command(self):
        for attempt in range(30):
            response = await self._send_command(b'reload\n', read_timeout=30)
            if response == b'OK':
                return
            if response:
                raise RuntimeError(f'FRR reload failed: {response!r}')

            if attempt < 30:
                await asyncio.sleep(1)

        raise RuntimeError(f'FRR reload failed: {response!r}')

    async def get_version(self) -> str:
        try:
            async with asyncio.timeout(15):
                while True:
                    try:
                        async with self._reload_lock:
                            response = await self._send_command(
                                b'version\n', read_timeout=4
                            )
                        if response == b'ERR unknown command':
                            return ''
                        if response.startswith(b'OK '):
                            return response[3:].decode('ascii')
                    except (OSError, UnicodeDecodeError):
                        pass
                    await asyncio.sleep(1)
        except TimeoutError:
            return ''

    async def reload(
        self,
        vrf_cleanup: dict[int, VRFDomain],
        peer_cleanup: set[str],
        peers_only: bool = False,
    ) -> None:
        async with self._reload_lock:
            if peer_cleanup is None:
                peer_cleanup = set()
            peers = self.refresh_peers(k8s_client.CoreV1Api())
            desired_peering = (self.router_id, frozenset(peers))
            if (
                peers_only
                and not vrf_cleanup
                and not peer_cleanup
                and desired_peering == self._applied_peering
            ):
                return

            peer_cleanup = peer_cleanup | (self._known_peers - peers)
            body = self.render_config(vrf_cleanup, peer_cleanup, peers)

            # A failed attempt may still partially change FRR.
            self._applied_peering = None
            self._known_peers.update(peers)
            self.output_path.write_text(body, encoding='utf-8')

            deadline = time.monotonic() + 120
            while True:
                try:
                    await self.send_reload_command()
                    self._known_peers = peers
                    self._applied_peering = desired_peering
                    return
                except FileNotFoundError:
                    if time.monotonic() >= deadline:
                        raise
                    await asyncio.sleep(0.5)
                    continue
