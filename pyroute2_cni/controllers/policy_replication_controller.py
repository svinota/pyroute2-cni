import logging
import threading
from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from functools import partial
from hashlib import sha256
from queue import Empty, Queue
from time import monotonic
from typing import Any

from kubernetes.client.exceptions import ApiException

from kubernetes import client as k8s_client
from pyroute2_cni.controllers.network_policy_controller import matches
from pyroute2_cni.controllers.watch_helper import run_watch_loop
from pyroute2_cni.crds.policy_replication import (
    API_VERSION,
    GROUP,
    KIND,
    PLURAL,
    VERSION,
    PolicyReplication,
    PolicyReplicationCondition,
    PolicyReplicationStatus,
    PolicySourceRef,
    parse_policy_replication,
)

OWNER_LABEL = f'{GROUP}/policy-replication-uid'
SOURCE_ANNOTATION = f'{GROUP}/policy-source'


@dataclass(frozen=True)
class WatchSource:
    name: str
    list_fn: Callable[..., Any]


def copy_name(replication: PolicyReplication, source: PolicySourceRef) -> str:
    identity = f'{replication.uid}/{source.namespace}/{source.name}'
    return 'replica-' + sha256(identity.encode('utf-8')).hexdigest()[:32]


def is_generated(policy: dict[str, Any]) -> bool:
    metadata = policy['metadata']
    return bool(
        metadata.get('labels', {}).get(OWNER_LABEL)
        or metadata.get('annotations', {}).get(SOURCE_ANNOTATION)
        or any(
            owner.get('kind') == KIND
            and owner.get('apiVersion', '').split('/')[0] == GROUP
            for owner in metadata.get('ownerReferences', [])
        )
    )


class PolicyReplicationController:
    def __init__(self, core=None, networking=None, custom=None) -> None:
        self.core: Any = core if core is not None else k8s_client.CoreV1Api()
        api: Any = self.core  # SDK stubs omit api_client and transport kwargs.
        self.networking: Any = (
            networking
            if networking is not None
            else k8s_client.NetworkingV1Api(api_client=api.api_client)
        )
        self.custom: Any = (
            custom
            if custom is not None
            else k8s_client.CustomObjectsApi(api_client=api.api_client)
        )
        self.stop = threading.Event()
        self.sources: list[WatchSource] = [
            WatchSource(name='namespaces', list_fn=self.core.list_namespace),
            WatchSource(
                name='policies',
                list_fn=self.networking.list_network_policy_for_all_namespaces,
            ),
            WatchSource(
                name='replications',
                list_fn=partial(
                    self.custom.list_cluster_custom_object,
                    GROUP,
                    VERSION,
                    PLURAL,
                ),
            ),
        ]

    def reconcile(self) -> None:
        # Read all inventories first: a failed list is not an empty set.
        serialize = self.core.api_client.sanitize_for_serialization
        inventories = []
        for source in self.sources:
            if self.stop.is_set():
                return
            inventories.append(
                serialize(source.list_fn(_request_timeout=5))['items']
            )
        namespaces, policies, replications = inventories
        by_key = {
            (item['metadata']['namespace'], item['metadata']['name']): item
            for item in policies
        }
        for item in replications:
            if self.stop.is_set():
                return
            if item['metadata'].get('deletionTimestamp'):
                continue
            try:
                self._replicate(item, namespaces, by_key)
            except Exception:
                logging.exception(
                    'policy-replication: reconciliation failed name=%s',
                    item['metadata']['name'],
                )

    def _replicate(self, item, namespaces, policies) -> None:
        replication = parse_policy_replication(item)
        owner = {
            'apiVersion': API_VERSION,
            'kind': KIND,
            'name': replication.name,
            'uid': replication.uid,
            'controller': True,
        }
        destinations = sorted(
            ns['metadata']['name']
            for ns in namespaces
            if not ns['metadata'].get('deletionTimestamp')
            and matches(
                replication.namespace_selector, ns['metadata'].get('labels')
            )
        )
        expected = set()
        errors = []
        for source in sorted(
            set(replication.policies),
            key=lambda ref: (ref.namespace, ref.name),
        ):
            identity = f'{source.namespace}/{source.name}'
            policy = policies.get((source.namespace, source.name))
            if policy is None:
                errors.append(('SourceNotFound', identity))
            elif is_generated(policy):
                errors.append(('InvalidSource', f'{identity} is generated'))
                policy = None
            for namespace in destinations:
                if namespace == source.namespace:
                    continue
                key = (namespace, copy_name(replication, source))
                # Unavailable sources still reserve their existing copies.
                expected.add(key)
                if policy is None:
                    continue
                if self.stop.is_set():
                    return
                current = policies.get(key)
                if current is not None and not self._owned(
                    current, replication
                ):
                    errors.append(('NameConflict', '/'.join(key)))
                    continue
                body: dict[str, Any] = (
                    deepcopy(current)
                    if current is not None
                    else {
                        'apiVersion': 'networking.k8s.io/v1',
                        'kind': 'NetworkPolicy',
                        'metadata': {'name': key[1], 'namespace': namespace},
                    }
                )
                metadata = body['metadata']
                references = metadata.get('ownerReferences', [])
                if any(
                    ref.get('controller') and ref.get('uid') != replication.uid
                    for ref in references
                ):
                    errors.append(('NameConflict', '/'.join(key)))
                    continue
                metadata['ownerReferences'] = [owner] + [
                    ref
                    for ref in references
                    if ref.get('uid') != replication.uid
                ]
                metadata.setdefault('labels', {})[
                    OWNER_LABEL
                ] = replication.uid
                metadata.setdefault('annotations', {})[
                    SOURCE_ANNOTATION
                ] = identity
                body['spec'] = deepcopy(policy['spec'])
                if body == current:
                    continue
                try:
                    if current is None:
                        self.networking.create_namespaced_network_policy(
                            namespace, body, _request_timeout=5
                        )
                    else:
                        self.networking.replace_namespaced_network_policy(
                            key[1], namespace, body, _request_timeout=5
                        )
                except ApiException as error:
                    errors.append(
                        ('WriteFailed', f'{"/".join(key)}: {error.status}')
                    )

        for key, current in sorted(policies.items()):
            if self.stop.is_set():
                return
            if key in expected or not self._owned(current, replication):
                continue
            metadata = current['metadata']
            try:
                self.networking.delete_namespaced_network_policy(
                    key[1],
                    key[0],
                    body={
                        'preconditions': {
                            'uid': metadata['uid'],
                            'resourceVersion': metadata['resourceVersion'],
                        }
                    },
                    _request_timeout=5,
                )
            except ApiException as error:
                if error.status != 404:
                    errors.append(
                        ('DeleteFailed', f'{"/".join(key)}: {error.status}')
                    )
        if not self.stop.is_set():
            self._publish_status(
                replication, item['metadata']['resourceVersion'], errors
            )

    @staticmethod
    def _owned(policy, replication) -> bool:
        return any(
            owner.get('apiVersion') == API_VERSION
            and owner.get('kind') == KIND
            and owner.get('name') == replication.name
            and owner.get('uid') == replication.uid
            for owner in policy['metadata'].get('ownerReferences', [])
        )

    def _publish_status(
        self, replication: PolicyReplication, resource_version: str, errors
    ) -> None:
        previous = replication.status
        condition = PolicyReplicationCondition(
            type='Ready',
            status='False' if errors else 'True',
            observed_generation=replication.generation,
            reason=errors[0][0] if errors else 'Replicated',
            message='\n'.join(
                f'{reason}: {message}'
                for reason, message in sorted(set(errors))
            )[:32768],
            last_transition_time=datetime.now(timezone.utc),
        )
        if previous is not None:
            for old in previous.conditions:
                if (
                    old.type == condition.type
                    and old.status == condition.status
                ):
                    condition = replace(
                        condition,
                        last_transition_time=old.last_transition_time,
                    )
        status = PolicyReplicationStatus(
            observed_generation=replication.generation, conditions=[condition]
        )
        if status != previous:
            self.custom.patch_cluster_custom_object_status(
                GROUP,
                VERSION,
                PLURAL,
                replication.name,
                {
                    'metadata': {'resourceVersion': resource_version},
                    'status': status.render(),
                },
                _request_timeout=5,
            )

    def watch(self) -> None:
        queue: Queue[tuple[str, None] | None] = Queue()

        def worker(source: WatchSource):
            def relist():
                response = source.list_fn(_request_timeout=5)
                if not self.stop.is_set():
                    queue.put_nowait(('RESYNC', None))
                if isinstance(response, dict):
                    return response['metadata']['resourceVersion']
                return response.metadata.resource_version

            try:
                run_watch_loop(
                    watch_name=f'policy-replication/{source.name}',
                    list_fn=partial(source.list_fn, _request_timeout=(5, 35)),
                    event_handler=lambda event: (
                        ('RESYNC', None)
                        if event.get('type')
                        in {'ADDED', 'MODIFIED', 'DELETED'}
                        else None
                    ),
                    queue=queue,
                    loop=None,
                    stop_event=self.stop,
                    initial_resource_version=relist(),
                    refresh_resource_version=relist,
                    load_config=False,
                )
            except Exception:
                logging.exception(
                    'policy-replication: %s watcher failed', source.name
                )
            finally:
                if not self.stop.is_set():
                    queue.put_nowait(None)

        workers = [
            threading.Thread(target=worker, args=(source,), daemon=True)
            for source in self.sources
        ]
        started = []
        try:
            for thread in workers:
                thread.start()
                started.append(thread)
            next_resync = monotonic() + 30
            while not self.stop.is_set():
                try:
                    item = queue.get(timeout=1)
                except Empty:
                    if monotonic() < next_resync:
                        continue
                    item = ('RESYNC', None)
                if item is None:
                    raise RuntimeError('PolicyReplication watcher stopped')
                while True:
                    try:
                        pending = queue.get_nowait()
                    except Empty:
                        break
                    if pending is None:
                        raise RuntimeError('PolicyReplication watcher stopped')
                if self.stop.is_set():
                    break
                try:
                    self.reconcile()
                except Exception:
                    logging.exception(
                        'policy-replication: reconciliation failed'
                    )
                next_resync = monotonic() + 30
        finally:
            self.stop.set()
            deadline = monotonic() + 5
            for thread in started:
                thread.join(timeout=max(0, deadline - monotonic()))
