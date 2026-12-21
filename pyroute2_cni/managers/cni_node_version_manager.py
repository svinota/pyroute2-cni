import asyncio
import logging
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

from kubernetes.client import CoreV1Api, CustomObjectsApi
from kubernetes.client.exceptions import ApiException

from pyroute2_cni.crds.cni_node_version import (
    CNINodeVersion,
    CNINodeVersionCondition,
    CNINodeVersionStatus,
    CNINodeVersionSummary,
    parse_cni_node_version,
)


class CNINodeVersionManager:
    def __init__(self, node_name: str, custom_api: CustomObjectsApi) -> None:
        if not node_name:
            raise RuntimeError('node name is not set')
        self.node_name = node_name
        self.custom_api = custom_api

    async def publish_from_pod(
        self,
        name: str,
        namespace: str,
        get_frr_version: Callable[[], Awaitable[str]],
        get_strongswan_version: Callable[[], Awaitable[str]],
    ) -> None:
        frr_version, strongswan_version = await asyncio.gather(
            get_frr_version(), get_strongswan_version()
        )
        try:
            pyroute2_version = version('pyroute2')
        except PackageNotFoundError:
            pyroute2_version = ''
        try:
            cni_git_describe = (
                Path('/pyroute2-cni/build-git-describe')
                .read_text(encoding='utf-8', errors='replace')
                .strip()
            )
        except OSError:
            cni_git_describe = ''

        while True:
            try:
                await asyncio.to_thread(
                    self._publish_runner,
                    name,
                    namespace,
                    frr_version,
                    strongswan_version,
                    pyroute2_version,
                    cni_git_describe,
                )
            except Exception:
                logging.exception(
                    'failed to publish CNINodeVersion node=%s', self.node_name
                )
                await asyncio.sleep(5)
            else:
                return

    def _publish_runner(
        self,
        name: str,
        namespace: str,
        frr_version: str,
        strongswan_version: str,
        pyroute2_version: str,
        cni_git_describe: str,
    ) -> None:
        api: Any = self.custom_api
        core_api: Any = CoreV1Api(api.api_client)
        pod = core_api.read_namespaced_pod(name, namespace, _request_timeout=5)
        images = {
            container.name: container.image
            for container in pod.spec.containers
        }
        args = ('cni.pyroute2.org', 'v1alpha1', 'cninodeversions')
        try:
            current = api.get_cluster_custom_object(
                *args, self.node_name, _request_timeout=5
            )
        except ApiException as error:
            if error.status != 404:
                raise
            try:
                current = api.create_cluster_custom_object(
                    *args,
                    CNINodeVersion(name=self.node_name, status=None).render(),
                    _request_timeout=5,
                )
            except ApiException as conflict:
                if conflict.status != 409:
                    raise
                current = api.get_cluster_custom_object(
                    *args, self.node_name, _request_timeout=5
                )

        previous = parse_cni_node_version(current).status
        by_type = (
            {item.type: item for item in previous.conditions}
            if previous is not None
            else {}
        )
        now = datetime.now(timezone.utc)
        image_versions = {}
        conditions = []
        for name, condition_type in (
            ('cni', 'CNIImage'),
            ('frr', 'FRRImage'),
            ('strongswan', 'StrongSwanImage'),
        ):
            image = images.get(name, '')
            image_version = ''
            if image:
                repository, _, digest = image.partition('@')
                _, _, tag = repository.rsplit('/', 1)[-1].partition(':')
                image_version = tag or digest or 'latest'
            image_versions[name] = image_version

            status = 'True' if image else 'False'
            old = by_type.get(condition_type)
            conditions.append(
                CNINodeVersionCondition(
                    type=condition_type,
                    status=status,
                    reason=(
                        'ImageConfigured' if image else 'ImageNotConfigured'
                    ),
                    message=image or f'No image configured for {name}',
                    last_transition_time=(
                        old.last_transition_time
                        if old is not None and old.status == status
                        else now
                    ),
                )
            )
        desired = CNINodeVersionStatus(
            summary=CNINodeVersionSummary(
                cni_image=image_versions['cni'],
                frr_image=image_versions['frr'],
                strongswan_image=image_versions['strongswan'],
                frr_version=frr_version,
                strongswan_version=strongswan_version,
                pyroute2_version=pyroute2_version,
                cni_git_describe=cni_git_describe,
            ),
            conditions=conditions,
        )
        if desired == previous:
            return
        body = CNINodeVersion(self.node_name, desired).render()
        api.patch_cluster_custom_object_status(
            *args,
            self.node_name,
            {
                'metadata': {
                    'resourceVersion': current['metadata']['resourceVersion']
                },
                'status': body['status'],
            },
            _request_timeout=5,
        )
