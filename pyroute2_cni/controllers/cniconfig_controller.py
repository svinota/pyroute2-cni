import asyncio
import logging
from base64 import b64encode
from configparser import ConfigParser
from secrets import token_bytes
from typing import Any

from kubernetes.client.exceptions import ApiException

from kubernetes import client as k8s_client
from pyroute2_cni.config_defaults import DEFAULT_SELECTION_NAME
from pyroute2_cni.controllers.base_crd_controller import BaseCRDWatchController
from pyroute2_cni.controllers.watch_helper import list_resource_version
from pyroute2_cni.crds.cni_config import (
    CNIConfig,
    default_cni_config,
    parse_cni_config,
)
from pyroute2_cni.crds.cni_config_selection import (
    CNIConfigSelection,
    CNIConfigSelectionActiveRef,
    parse_cni_config_selection,
)
from pyroute2_cni.crds.vrf_domain import VRFAttachment, VRFDomain


class CNIConfigController(BaseCRDWatchController[CNIConfig]):
    plural = 'cniconfigs'
    watch_name = 'cniconfig'

    def __init__(self, config: ConfigParser) -> None:
        super().__init__()
        self.config = config

    def _parse_payload(self, obj: dict[str, object]) -> CNIConfig | None:
        return parse_cni_config(obj)

    def ensure_strongswan_psk(self) -> None:
        namespace = 'pyroute2-cni'
        name = 'strongswan-psk'
        api = k8s_client.CoreV1Api()
        try:
            api.read_namespaced_secret(name, namespace)
            return
        except ApiException as e:
            if e.status != 404:
                raise

        psk = b64encode(token_bytes(32)).decode('ascii')
        body = k8s_client.V1Secret(
            metadata=k8s_client.V1ObjectMeta(name=name),
            type='Opaque',
            string_data={
                'psk.conf': (
                    'secrets {\n'
                    '    ike-poc {\n'
                    '        id = pyroute2-cni\n'
                    f'        secret = 0s{psk}\n'
                    '    }\n'
                    '}\n'
                )
            },
        )
        try:
            api.create_namespaced_secret(namespace, body)
        except ApiException as e:
            if e.status == 409:
                return
            # Do not log an API response that might include credential data.
            raise RuntimeError(
                f'Failed to create Secret {namespace}/{name}: HTTP {e.status}'
            ) from None
        logging.info('Created Secret %s/%s', namespace, name)

    async def resync(self) -> str:
        logging.info('Running resync')
        listed, _ = await self._reconcile()
        if listed == 0:
            logging.info('Create default config')
            self.ensure_default_config()
            logging.info('Done')

        self.ensure_default_vrf_domain()
        self.ensure_default_selection()
        _, response = await self._reconcile()
        return list_resource_version(response)

    def ensure_default_selection(self) -> None:
        try:
            self.custom_api.get_cluster_custom_object(
                self.group,
                self.version,
                'cniconfigselections',
                DEFAULT_SELECTION_NAME,
            )
            return
        except ApiException as e:
            if e.status != 404:
                raise

        default = default_cni_config()
        self.ensure_default_config()
        active_name = default.name

        try:
            self.custom_api.create_cluster_custom_object(
                self.group,
                self.version,
                'cniconfigselections',
                CNIConfigSelection(
                    name=DEFAULT_SELECTION_NAME,
                    generation=0,
                    active_ref=CNIConfigSelectionActiveRef(name=active_name),
                    status=None,
                ).render(),
            )
        except ApiException as e:
            if e.status != 409:
                raise
            logging.info(
                'CNIConfigSelection %s already exists', DEFAULT_SELECTION_NAME
            )
            return
        logging.info(
            'Created default CNIConfigSelection %s -> %s',
            DEFAULT_SELECTION_NAME,
            active_name,
        )

    def ensure_default_config(self) -> bool:
        default = default_cni_config()
        try:
            self.custom_api.create_cluster_custom_object(
                self.group, self.version, self.plural, default.render()
            )
            logging.info('Created default CNIConfig name=%s', default.name)
            return True
        except ApiException as e:
            if e.status != 409:
                raise
            logging.info(
                'Default CNIConfig already exists name=%s', default.name
            )
            return False
        except Exception as e:
            logging.error('CNIConfig default create failed: %s', e)
            return False

    def ensure_default_vrf_domain(self) -> bool:
        default_vrf = int(self.config['default']['vrf'])
        default_name = f'vrf-{default_vrf}'
        protection_configmap = self.config.get(
            'default', 'vrf_protection_configmap', fallback=''
        )
        if protection_configmap:
            namespace = 'pyroute2-cni'
            api = k8s_client.CoreV1Api()
            current = api.read_namespaced_config_map(
                protection_configmap, namespace
            )
            if (current.data or {}).get('system-domain') != default_name:
                api.patch_namespaced_config_map(
                    protection_configmap,
                    namespace,
                    {'data': {'system-domain': default_name}},
                )
        try:
            self.custom_api.get_cluster_custom_object(
                self.group, self.version, 'vrfdomains', default_name
            )
            return False
        except ApiException as e:
            if e.status != 404:
                raise

        try:
            default_prefix = self.config['default']['prefix']
            default_prefixlen = int(self.config['default']['prefixlen'])
            default_ipblocklen = int(self.config['default']['ipblocklen'])
            default_vrf_type = self.config['default']['system_vrf_type']
            domain = VRFDomain(
                name=default_name,
                vrf=default_vrf,
                table=default_vrf,
                prefix=default_prefix,
                prefixlen=default_prefixlen,
                ipblocklen=default_ipblocklen,
                attachments=[
                    VRFAttachment(
                        kind=default_vrf_type, vni=default_vrf, port=4789
                    )
                ],
            )
        except (KeyError, TypeError, ValueError) as e:
            logging.error(
                (
                    'Skip default VRFDomain bootstrap: invalid [default] '
                    'config (required keys: vrf, prefix, prefixlen, '
                    'ipblocklen, system_vrf_type): %s'
                ),
                e,
            )
            return False
        try:
            self.custom_api.create_cluster_custom_object(
                self.group, self.version, 'vrfdomains', domain.render()
            )
            logging.info('Created default VRFDomain name=%s', default_name)
            return True
        except ApiException as e:
            if e.status != 409:
                raise
            logging.info(
                'Default VRFDomain already exists name=%s', default_name
            )
            return False

    async def reconcile(self) -> int:
        listed, _ = await self._reconcile()
        return listed

    async def _reconcile(self) -> tuple[int, dict[str, Any]]:
        while True:
            try:
                response = self.custom_api.list_cluster_custom_object(
                    self.group, self.version, self.plural
                )
                configs = [
                    parse_cni_config(item)
                    for item in response.get('items', [])
                ]
                listed_count = len(configs)

                active_name = None
                try:
                    selection = parse_cni_config_selection(
                        self.custom_api.get_cluster_custom_object(
                            self.group,
                            self.version,
                            'cniconfigselections',
                            DEFAULT_SELECTION_NAME,
                        )
                    )
                    active_name = selection.active_ref.name or None
                except ApiException as e:
                    if e.status != 404:
                        raise

                for config in configs:
                    desired_active = config.name == active_name
                    current_active = bool(
                        config.status and config.status.active
                    )
                    if current_active == desired_active:
                        continue
                    self.custom_api.patch_namespaced_custom_object_status(
                        self.group,
                        self.version,
                        '',
                        self.plural,
                        config.name,
                        {'status': {'active': desired_active}},
                    )
                return listed_count, response
            except Exception as e:
                logging.error('CNIConfig reconcile failed: %s', e)
                await asyncio.sleep(1)

    async def ensure(self, cniconfig: CNIConfig) -> None:
        logging.info(f'CNIConfig ADD/MODIFY event: {cniconfig.name}')
        await self.reconcile()

    async def remove(self, cniconfig: CNIConfig) -> None:
        logging.info(f'CNIConfig DEL event: {cniconfig.name}')
        await self.reconcile()
