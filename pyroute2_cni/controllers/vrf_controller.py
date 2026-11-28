import asyncio
import errno
import logging
import os
from configparser import ConfigParser
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from ipaddress import IPv4Network
from pathlib import Path

from kubernetes.client.exceptions import ApiException
from pyroute2 import AsyncIPRoute, NetlinkError

from pyroute2_cni.address_pool import AddressPool
from pyroute2_cni.controllers.base_crd_controller import BaseCRDWatchController
from pyroute2_cni.controllers.errors import is_transient_error
from pyroute2_cni.crds.cni_node_status import (
    CNINodeStatus,
    CNINodeStatusCondition,
    CNINodeStatusStatus,
    CNINodeStatusSummary,
    parse_cni_node_status,
)
from pyroute2_cni.crds.vrf_domain import (
    VRFAttachment,
    VRFDomain,
    parse_vrf_domain,
)
from pyroute2_cni.crds.vrf_node_config import (
    VRFNodeConfig,
    parse_vrf_node_config,
)
from pyroute2_cni.managers.firewall_manager import FirewallManager
from pyroute2_cni.managers.frr_manager import FRRManager
from pyroute2_cni.managers.gateway_manager import GatewayManager


def set_sysctl(config: dict[str, int]) -> None:
    for path, value in config.items():
        with open(f'/proc/sys/{path.replace(".", "/")}', 'w') as f:
            f.write(str(value))


@dataclass
class VTEPInfo:
    ifname: str
    local: str
    link: int


class VRFController(BaseCRDWatchController[VRFDomain]):
    plural = 'vrfdomains'
    watch_name = 'vrfdomain'

    def __init__(
        self,
        config: ConfigParser,
        address_pool: AddressPool,
        frr_manager: FRRManager,
    ) -> None:
        super().__init__()
        self.config = config
        self.firewall = FirewallManager(config)
        self.gateway_manager = GatewayManager(config)
        self.address_pool = address_pool
        self.frr_manager = frr_manager
        self.host_link: int = 0
        self.host_src: str = ''
        self.host_ifname: str = ''
        self.node_name = os.environ.get('NODE_NAME', '')
        if not self.node_name:
            raise RuntimeError('node name is not set')
        self._node_status_lock = asyncio.Lock()
        self._node_summary = CNINodeStatusSummary(uplink='', system_vrf='')
        self._node_conditions: dict[str, CNINodeStatusCondition] = {}
        for kind in ('VRF', 'Forwarding', 'Uplink', 'SystemVRF'):
            message = 'Observation has not completed'
            if kind == 'SystemVRF':
                message = (
                    f'Default interface=vrf-{config["default"]["vrf"]} '
                    'has not been reconciled'
                )
            self._node_conditions[kind] = CNINodeStatusCondition(
                type=kind,
                status='Unknown',
                reason='Pending',
                message=message,
                last_transition_time=datetime.now(timezone.utc),
            )

    def _publish_runner(self, status: CNINodeStatusStatus) -> None:
        args = (self.group, self.version, 'cninodestatuses')
        current = {}
        try:
            current = self.custom_api.get_cluster_custom_object(
                *args, self.node_name
            )
        except ApiException as error:
            if error.status != 404:
                raise
            try:
                current = self.custom_api.create_cluster_custom_object(
                    *args,
                    CNINodeStatus(name=self.node_name, status=None).render(),
                )
            except ApiException as conflict:
                if conflict.status != 409:
                    raise
                current = self.custom_api.get_cluster_custom_object(
                    *args, self.node_name
                )
        previous = parse_cni_node_status(current)
        by_type = {}
        if previous.status is not None:
            by_type = {
                item.type: item for item in previous.status.conditions
            }
        now = datetime.now(timezone.utc)
        conditions = []
        for condition in status.conditions:
            old = by_type.get(condition.type)
            last_transition_time = now
            if old is not None and old.status == condition.status:
                last_transition_time = old.last_transition_time
            conditions.append(
                replace(
                    condition,
                    last_transition_time=last_transition_time,
                )
            )
        desired = CNINodeStatus(
            name=self.node_name, status=replace(status, conditions=conditions)
        )
        if desired.status == previous.status:
            return
        self.custom_api.patch_cluster_custom_object_status(
            *args,
            self.node_name,
            {
                'metadata': {
                    'resourceVersion': current['metadata']['resourceVersion']
                },
                'status': desired.render()['status'],
            },
        )

    async def _publish_node_status(
        self,
        condition_type: str | None = None,
        status: str = 'Unknown',
        reason: str = 'Pending',
        message: str = '',
    ) -> None:
        if condition_type is not None:
            self._node_conditions[condition_type] = CNINodeStatusCondition(
                type=condition_type,
                status=status,
                reason=reason,
                message=message[:32768],
                last_transition_time=datetime.now(timezone.utc),
            )
        async with self._node_status_lock:
            node_status = CNINodeStatusStatus(
                summary=self._node_summary,
                conditions=list(self._node_conditions.values()),
            )

            try:
                await asyncio.to_thread(self._publish_runner, node_status)
            except Exception:
                logging.exception(
                    'failed to publish CNINodeStatus node=%s', self.node_name
                )

    async def _refresh_node_status(self, *, uplink: bool = True) -> None:
        try:
            value = int(Path('/proc/sys/net/ipv4/ip_forward').read_text())
            if value not in (0, 1):
                raise ValueError(f'unexpected ip_forward value: {value}')
        except (OSError, ValueError) as error:
            await self._publish_node_status(
                'Forwarding', 'Unknown', 'ReadFailed', str(error)
            )
        else:
            await self._publish_node_status(
                'Forwarding',
                'True' if value else 'False',
                'Enabled' if value else 'Disabled',
                f'net.ipv4.ip_forward={value}',
            )
        if uplink:
            try:
                await self._discover_host_if()
            except Exception as error:
                logging.warning('uplink status observation failed: %s', error)

    def _parse_payload(self, obj: dict[str, object]) -> VRFDomain:
        return parse_vrf_domain(obj)

    async def remove_vrf(self, domain: VRFDomain) -> None:
        logging.info(f'Remove VRF {domain.vrf}')
        vrf_ifname = f'vrf-{domain.vrf}'
        async with AsyncIPRoute() as ipr:
            await ipr.ensure(ipr.link, present=False, ifname=vrf_ifname)
        await self.frr_manager.reload({domain.vrf: domain}, set())

    async def remove_vni(
        self, domain: VRFDomain, attachment: VRFAttachment, prefix: str
    ) -> None:
        l2vx_ifname = f'{prefix}vx-{attachment.vni}'
        l2br_ifname = f'{prefix}br-{domain.vrf}'
        async with AsyncIPRoute() as ipr:
            await ipr.ensure(ipr.link, present=False, ifname=l2br_ifname)
            await ipr.ensure(ipr.link, present=False, ifname=l2vx_ifname)

    async def ensure_vrf(self, domain: VRFDomain) -> int:
        logging.info(f'Ensure VRF: {domain}')
        await self.frr_manager.reload({}, set())
        vrf_ifname = f'vrf-{domain.vrf}'
        async with AsyncIPRoute() as ipr:
            return (
                await ipr.ensure(
                    ipr.link,
                    present=True,
                    ifname=vrf_ifname,
                    kind='vrf',
                    vrf_table=domain.table,
                    state='up',
                )
            )[0].get('index')

    async def _fetch_existing_vtep_info(
        self, vx_ifname: str
    ) -> tuple[int, VTEPInfo]:
        async with AsyncIPRoute() as ipr:
            try:
                (vxlan,) = await ipr.link('get', ifname=vx_ifname)
                (uplink,) = await ipr.link(
                    'get', index=vxlan.get(('linkinfo', 'data', 'vxlan_link'))
                )
                return vxlan.get('index'), VTEPInfo(
                    ifname=uplink.get('ifname'),
                    local=vxlan.get(('linkinfo', 'data', 'vxlan_local')),
                    link=vxlan.get(('linkinfo', 'data', 'vxlan_link')),
                )
            except NetlinkError as e:
                if e.code != errno.ENODEV:
                    raise e
        return 0, VTEPInfo(ifname='', local='', link=0)

    async def _fetch_target_vtep_info(
        self, domain: VRFDomain, attachment: VRFAttachment
    ) -> VTEPInfo:
        #
        # fetch all the interfaces info
        #
        async with AsyncIPRoute() as ipr:
            links = dict(
                [(x.get('ifname'), x) async for x in await ipr.link('dump')]
            )

        try:
            response = (
                self.frr_manager.vrf_custom_api.list_cluster_custom_object(
                    'cni.pyroute2.org', 'v1alpha1', 'vrfnodeconfigs'
                )
            )
            node_config: VRFNodeConfig | None = None
            for item in response.get('items', []):
                node_config = parse_vrf_node_config(item)
                if node_config.node_ref.name == self.node_name:
                    break
            if node_config is None:
                raise KeyError('nodeRef')
            #
            # Iterate through the definitions and pick the first matching
            #
            interfaces = sorted(
                (
                    x
                    for x in node_config.interfaces
                    if x.name is None or x.name in links
                ),
                key=lambda x: x.name is None,
            )

            for item in interfaces:
                if item.name in links:
                    return VTEPInfo(
                        ifname=item.name,
                        local=item.local,
                        link=links[item.name].get('index'),
                    )
        except ApiException as e:
            status = (
                f'failed to read VRFNodeConfig node={self.node_name} '
                f'type={type(e)} status={e.status}'
            )
        except Exception as e:
            status = (
                f'failed to read VRFNodeConfig node={self.node_name} '
                f'type={type(e)} error={e}'
            )
        logging.warning(status)
        logging.info('falling back to netlink defaults')
        return VTEPInfo(
            ifname=self.host_ifname, local=self.host_src, link=self.host_link
        )

    async def ensure_vni(
        self,
        domain: VRFDomain,
        attachment: VRFAttachment,
        prefix: str,
        vrf_idx: int,
    ) -> int:
        vx_ifname = f'{prefix}vx-{attachment.vni}'
        br_ifname = f'{prefix}br-{domain.vrf}'
        logging.info(f'ensure attachment: {attachment}')
        br_idx = 0
        async with AsyncIPRoute() as ipr:
            links = dict(
                [(x.get('ifname'), x) async for x in await ipr.link('dump')]
            )
            br_idx = links.get(br_ifname, {}).get('index') or (
                await ipr.ensure(
                    ipr.link,
                    present=True,
                    ifname=br_ifname,
                    kind='bridge',
                    state='up',
                )
            )[0].get('index')
            prefix = domain.prefix or str(self.config['default']['prefix'])
            prefixlen = domain.prefixlen or int(
                self.config['default']['prefixlen']
            )
            network = IPv4Network(f'{prefix}/{prefixlen}')
            allocation = await self.address_pool.allocate(
                network, domain.ipblocklen, domain.vrf, is_gateway=True
            )
            bridge_ipaddr = allocation.gateway.compressed
            await self.gateway_manager.ensure(
                present=True,
                domain=domain,
                index=br_idx,
                address=bridge_ipaddr,
                prefixlen=domain.bridge_prefixlen(),
            )

            #
            # NB: vxlan_link is the output device for VXLAN, not a
            #     master device; the master device will be the bridge
            #
            logging.info(
                'ensure_vni: fetching VTEP info for domain=%s', domain.name
            )

            vx_idx = 0
            target_vtep_info = await self._fetch_target_vtep_info(
                domain, attachment
            )
            logging.info(f'target vtep info: {target_vtep_info}')

            vx_idx, existing_vtep_info = await self._fetch_existing_vtep_info(
                vx_ifname
            )
            logging.info(f'existing vtep info: {existing_vtep_info}')

            if target_vtep_info != existing_vtep_info:
                if vx_idx > 0:
                    #
                    # Some VTEP attributes can not be changed, so if they
                    # do not match, just remove the port
                    #
                    await ipr.ensure(ipr.link, present=False, index=vx_idx)
                #
                # Ensure VTEP
                #
                vx_idx = (
                    await ipr.ensure(
                        ipr.link,
                        present=True,
                        ifname=vx_ifname,
                        kind='vxlan',
                        vxlan_link=target_vtep_info.link,
                        vxlan_id=attachment.vni,
                        vxlan_port=attachment.port,
                        vxlan_local=target_vtep_info.local,
                        vxlan_learning=0,
                        state='up',
                    )
                )[0].get('index')
            logging.info(
                'ensure_vni: linking bridge->vrf br_idx=%s vrf_idx=%s',
                br_idx,
                vrf_idx,
            )
            await ipr.link('set', index=br_idx, master=vrf_idx)
            logging.info(
                'ensure_vni: linking vxlan->bridge vx_idx=%s br_idx=%s',
                vx_idx,
                br_idx,
            )
            await ipr.link('set', index=vx_idx, master=br_idx)
            logging.info('ensure_vni: completed for domain=%s', domain.name)
        set_sysctl({f'net.ipv4.conf.{br_ifname}.rp_filter': 0})
        return br_idx

    async def ensure(self, domain: VRFDomain) -> None:
        system = domain.vrf == int(self.config['default']['vrf'])
        description = (
            f'Default VRFDomain={domain.name} '
            f'interface={domain.vrf_name} table={domain.table}'
        )
        if domain.deletion_timestamp:
            if system:
                self._node_summary = replace(self._node_summary, system_vrf='')
                await self._publish_node_status(
                    'SystemVRF', 'False', 'Deleting', description
                )
            await self._finalize_deletion(domain)
            return
        if (
            system
            and self._node_conditions['SystemVRF'].status == 'Unknown'
        ):
            await self._publish_node_status(
                'SystemVRF', 'Unknown', 'Reconciling', description
            )
        try:
            vrf_idx = await self.ensure_vrf(domain)
            bridges: dict[str, int] = {}
            for attachment in domain.attachments:
                match attachment.kind:
                    case 'l2vni':
                        bridges['l2vni'] = await self.ensure_vni(
                            domain, attachment, 'l2', vrf_idx
                        )
                    case 'l3vni':
                        bridges['l3vni'] = await self.ensure_vni(
                            domain, attachment, 'l3', vrf_idx
                        )
                    case _:
                        pass
            await self.firewall.ensure_vrf_firewall(domain)
        except Exception as error:
            if system:
                await self._publish_node_status(
                    'SystemVRF',
                    'False',
                    'ReconcileFailed',
                    f'{description}: {error}',
                )
            raise
        if system:
            self._node_summary = replace(
                self._node_summary, system_vrf=domain.vrf_name
            )
            await self._publish_node_status(
                'SystemVRF', 'True', 'Reconciled', f'{description} reconciled'
            )

    async def _finalize_deletion(self, domain: VRFDomain) -> None:
        for attempt in range(30):
            await self.address_pool.cleanup_domain(domain)
            if not self._has_domain_blocks(domain):
                return
            logging.info(
                f'waiting for IPBlocks to disappear for VRFDomain '
                f'{domain.name}, attempt {attempt + 1}/30'
            )
            await asyncio.sleep(1)
        logging.warning(
            f'giving up waiting for IPBlocks to disappear for VRFDomain '
            f'{domain.name}'
        )

    def _has_domain_blocks(self, domain: VRFDomain) -> bool:
        return any(
            block.vrf_table == domain.vrf
            for block in self.address_pool._node_block_items()
        )

    async def reconcile_firewall(self) -> int:
        await self._refresh_node_status()
        reconciled = 0
        domains = self.frr_manager.vrf_domain_items()
        default_vrf = int(self.config['default']['vrf'])
        if default_vrf not in domains:
            await self._publish_node_status(
                'SystemVRF',
                'False',
                'WaitingForDomain',
                f'Default VRFDomain for vrf-{default_vrf} is missing',
            )
        for domain in domains.values():
            try:
                await self.firewall.ensure_vrf_firewall(domain)
                reconciled += 1
            except asyncio.CancelledError:
                raise
            except Exception as e:
                if is_transient_error(e):
                    logging.warning(
                        (
                            'firewall reconcile transient failure for '
                            'vrf=%s domain=%s: %s; continuing'
                        ),
                        domain.vrf,
                        domain.name,
                        e,
                    )
                    continue
                logging.exception(
                    'firewall reconcile failed for vrf=%s domain=%s',
                    domain.vrf,
                    domain.name,
                )
        return reconciled

    async def remove(self, domain: VRFDomain) -> None:
        if domain.vrf == int(self.config['default']['vrf']):
            await self._publish_node_status(
                'SystemVRF',
                'False',
                'Deleting',
                f'Default VRFDomain={domain.name} is being removed',
            )
        await self.address_pool.cleanup_domain(domain)
        for attachment in domain.attachments:
            match attachment.kind:
                case 'l2vni':
                    await self.remove_vni(domain, attachment, 'l2')
                case 'l3vni':
                    await self.remove_vni(domain, attachment, 'l3')
                case _:
                    pass
        await self.remove_vrf(domain)
        await self.firewall.remove_vrf_firewall(domain)
        if domain.vrf == int(self.config['default']['vrf']):
            await self._publish_node_status(
                'SystemVRF',
                'False',
                'WaitingForDomain',
                f'Default VRFDomain={domain.name} was removed',
            )

    async def _discover_host_if(self) -> tuple[int, str, str]:
        try:
            async with AsyncIPRoute() as ipr:
                routes = tuple(await ipr.route('get', dst='1.1.1.1'))
                if not routes or not routes[0].get('oif'):
                    raise LookupError('No output interface for 1.1.1.1')
                link = routes[0].get('oif')
                source = routes[0].get('prefsrc') or '127.0.0.1'
                interfaces = tuple(await ipr.link('get', index=link))
                if not interfaces or not interfaces[0].get('ifname'):
                    raise LookupError(
                        f'Output interface index={link} is missing'
                    )
                name = interfaces[0].get('ifname')
                self._node_summary = replace(self._node_summary, uplink=name)
        except Exception as error:
            unavailable = isinstance(error, LookupError) or getattr(
                error, 'code', None
            ) in (
                errno.ENETUNREACH,
                errno.EHOSTUNREACH,
                errno.ENODEV,
                errno.ESRCH,
            )
            await self._publish_node_status(
                'Uplink',
                'False' if unavailable else 'Unknown',
                'NotFound' if unavailable else 'DiscoveryFailed',
                f'Route to 1.1.1.1: {error}',
            )
            raise
        await self._publish_node_status(
            'Uplink',
            'True',
            'Discovered',
            f'Route to 1.1.1.1 uses interface={name} '
            f'ifindex={link} source={source}',
        )
        return link, name, source

    async def _discover_host_if_with_retry(
        self, attempts: int = 10, delay_seconds: float = 1.0
    ) -> None:
        last_error: Exception | None = None
        for attempt in range(1, attempts + 1):
            try:
                self.host_link, self.host_ifname, self.host_src = (
                    await self._discover_host_if()
                )
                logging.info(
                    f'Host discovery: {self.host_link}:'
                    f'{self.host_ifname}:{self.host_src}'
                )
                return
            except asyncio.CancelledError:
                raise
            except Exception as e:
                last_error = e
                if attempt == attempts:
                    break
                logging.warning(
                    (
                        'host discovery attempt %s/%s failed: %s; '
                        'retrying in %.1fs'
                    ),
                    attempt,
                    attempts,
                    e,
                    delay_seconds,
                )
                await asyncio.sleep(delay_seconds)
        raise RuntimeError(
            'host discovery failed after retries'
        ) from last_error

    async def resync(self) -> None:
        logging.info('vrf resync: start')
        await self._publish_node_status()
        await self._refresh_node_status(uplink=False)
        try:
            await self.firewall.setup_tables()
            async with AsyncIPRoute() as ipr:
                logging.info('Trying to load VRF module')
                try:
                    (vrf1,) = await ipr.ensure(
                        ipr.link,
                        present=True,
                        ifname='vrf-1',
                        kind='vrf',
                        vrf_table=1,
                    )
                except Exception as error:
                    unsupported = (
                        isinstance(error, NetlinkError)
                        and error.code == errno.EOPNOTSUPP
                    )
                    await self._publish_node_status(
                        'VRF',
                        'False' if unsupported else 'Unknown',
                        'Unsupported' if unsupported else 'ProbeFailed',
                        f'Kernel VRF creation probe failed: {error}',
                    )
                    raise
                await self._publish_node_status(
                    'VRF',
                    'True',
                    'Supported',
                    'Kernel VRF creation probe succeeded',
                )
                await ipr.ensure(ipr.link, present=False, index=vrf1['index'])
            logging.info('Trying to calculate host_if')
            await self._discover_host_if_with_retry()
            logging.info('Setting sysctl variables')
            set_sysctl(
                {
                    'net.ipv4.conf.all.rp_filter': 0,
                    'net.vrf.strict_mode': 1,
                    'net.ipv4.tcp_l3mdev_accept': 1,
                    'net.ipv4.udp_l3mdev_accept': 1,
                }
            )
            logging.info('vrf resync: loading VRFDomain list')
            domains = self.frr_manager.vrf_domain_items()
            default_vrf = int(self.config['default']['vrf'])
            if default_vrf not in domains:
                await self._publish_node_status(
                    'SystemVRF',
                    'False',
                    'WaitingForDomain',
                    f'Default VRFDomain for vrf-{default_vrf} is missing',
                )
                logging.warning(
                    'vrf resync: default VRFDomain vrf-%s missing; '
                    'waiting for CM bootstrap',
                    default_vrf,
                )
                return
            vrfs = [default_vrf] + [
                x for x in sorted(domains) if x != default_vrf
            ]
            logging.info(
                'vrf resync: reconciling %s domains ordered_vrfs=%s',
                len(vrfs),
                vrfs,
            )
            for vrf in vrfs:
                domain = domains[vrf]
                if domain.network is None:
                    if vrf == default_vrf:
                        await self._publish_node_status(
                            'SystemVRF',
                            'False',
                            'InvalidConfiguration',
                            f'Default VRFDomain={domain.name} has no network',
                        )
                    continue
                logging.info(f'VRFDomain: {domain.vrf}->{domain.network}')
                logging.info('vrf resync: ensuring domain=%s', domain.name)
                await self.ensure(domain)
        except Exception as error:
            if self._node_conditions['SystemVRF'].status == 'Unknown':
                await self._publish_node_status(
                    'SystemVRF',
                    'Unknown',
                    'StartupFailed',
                    f'Default vrf-{self.config["default"]["vrf"]}: {error}',
                )
            raise
        logging.info('vrf resync: complete')
