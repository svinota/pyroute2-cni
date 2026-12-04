import asyncio
import logging
import threading
from functools import partial
from ipaddress import IPv4Network, collapse_addresses
from pathlib import Path
from socket import AF_INET
from tempfile import NamedTemporaryFile

from pyroute2 import AsyncIPRoute

from kubernetes import client as k8s_client
from pyroute2_cni.controllers.watch_helper import run_watch_loop
from pyroute2_cni.crds.vrf_domain import parse_vrf_domain
from pyroute2_cni.network_policy_nft import compile_commands

RULES_PATH = Path('/tmp/rules.nft')


def matches(selector, labels):
    labels = labels or {}
    for key, value in selector.get('matchLabels', {}).items():
        if labels.get(key) != value:
            return False
    for expression in selector.get('matchExpressions', []):
        key = expression['key']
        values = expression.get('values', [])
        operator = expression['operator']
        if operator == 'In':
            matched = key in labels and labels[key] in values
        elif operator == 'NotIn':
            matched = key not in labels or labels[key] not in values
        elif operator == 'Exists':
            matched = key in labels
        elif operator == 'DoesNotExist':
            matched = key not in labels
        else:
            raise ValueError(f'unsupported selector operator: {operator}')
        if not matched:
            return False
    return True


def compile_policies(
    policies, pods, namespaces, allocations, bridges, node_name
):
    # allocations: Pod UID -> (node name, VRF ID, IPv4 address).
    # Address sets contain (bridge name, IP), without CIDR aggregation.
    local = {
        uid: (bridges[vrf], address)
        for uid, (node, vrf, address) in allocations.items()
        if node == node_name
    }
    sets = {'managed': tuple(sorted(local.values()))}
    cidr_sets = {}
    chains = {}
    selected = set()
    warnings = set()

    policies = sorted(
        policies,
        key=lambda policy: (
            policy['metadata']['namespace'],
            policy['metadata']['name'],
        ),
    )
    for policy in policies:
        metadata = policy['metadata']
        namespace = metadata['namespace']
        identity = f'{namespace}/{metadata["name"]}'
        spec = policy['spec']
        types = spec.get('policyTypes')
        if types is None:
            types = ['Ingress']
            if spec.get('egress'):
                types.append('Egress')
        if 'Egress' in types:
            warnings.add(f'{identity}: egress is unsupported')
        if 'Ingress' not in types:
            continue

        targets = {
            uid
            for uid, pod in pods.items()
            if pod['metadata']['namespace'] == namespace
            and matches(
                spec.get('podSelector', {}), pod['metadata'].get('labels')
            )
        }
        selected.update(targets)
        target_vrfs = {allocations[uid][1] for uid in targets if uid in local}
        chain = f'np_{metadata["uid"]}'
        target_set = f'{chain}_targets'
        sets[target_set] = tuple(
            sorted(local[uid] for uid in targets if uid in local)
        )
        rules = []

        for rule_index, rule in enumerate(spec.get('ingress', [])):
            ports = []
            for port in rule.get('ports') or [None]:
                if port is None:
                    ports.extend([('tcp', 0, 65535), ('udp', 0, 65535)])
                    continue
                protocol = port.get('protocol', 'TCP')
                start = port.get('port')
                if protocol not in {'TCP', 'UDP'}:
                    warnings.add(
                        f'{identity}: protocol {protocol} is unsupported'
                    )
                    continue
                if isinstance(start, str):
                    warnings.add(
                        f'{identity}: named port {start} is unsupported'
                    )
                    continue
                end = port.get('endPort', start)
                ports.append(
                    (
                        protocol.lower(),
                        start if start is not None else 0,
                        end if end is not None else 65535,
                    )
                )

            for peer_index, peer in enumerate(rule.get('from') or [{}]):
                peer_set = None
                if 'ipBlock' in peer:
                    try:
                        block = peer['ipBlock']
                        if (
                            set(peer) != {'ipBlock'}
                            or not isinstance(block, dict)
                            or not isinstance(block.get('cidr'), str)
                            or '/' not in block['cidr']
                            or not isinstance(block.get('except', []), list)
                        ):
                            raise ValueError('invalid ipBlock fields')
                        network = IPv4Network(block['cidr'], strict=False)
                        exclusions = []
                        for value in block.get('except', []):
                            if not isinstance(value, str) or '/' not in value:
                                raise ValueError('invalid exception CIDR')
                            excluded = IPv4Network(value, strict=False)
                            if excluded == network or not excluded.subnet_of(
                                network
                            ):
                                raise ValueError(
                                    'exception must be a strict subnet of cidr'
                                )
                            exclusions.append(excluded)
                        allowed = [network]
                        for excluded in collapse_addresses(exclusions):
                            remaining = []
                            for fragment in allowed:
                                if not fragment.overlaps(excluded):
                                    remaining.append(fragment)
                                elif not fragment.subnet_of(excluded):
                                    remaining.extend(
                                        fragment.address_exclude(excluded)
                                    )
                            allowed = remaining
                    except (TypeError, ValueError) as error:
                        warnings.add(
                            f'{identity}: ingress[{rule_index}].from'
                            f'[{peer_index}]: invalid IPv4 ipBlock: {error}'
                        )
                        continue
                    peer_set = f'{chain}_r{rule_index}_p{peer_index}'
                    cidr_sets[peer_set] = tuple(
                        str(fragment)
                        for fragment in collapse_addresses(allowed)
                    )
                elif peer:
                    addresses = set()
                    for uid, pod in pods.items():
                        allocation = allocations.get(uid)
                        if allocation is None:
                            continue
                        _, vrf, address = allocation
                        if vrf not in target_vrfs:
                            continue
                        pod_metadata = pod['metadata']
                        peer_namespace = pod_metadata['namespace']
                        if 'namespaceSelector' in peer:
                            ns = namespaces.get(peer_namespace)
                            if ns is None or not matches(
                                peer['namespaceSelector'],
                                ns['metadata'].get('labels'),
                            ):
                                continue
                        elif peer_namespace != namespace:
                            continue
                        if 'podSelector' in peer and not matches(
                            peer['podSelector'], pod_metadata.get('labels')
                        ):
                            continue
                        addresses.add((bridges[vrf], address))

                    peer_set = f'{chain}_r{rule_index}_p{peer_index}'
                    sets[peer_set] = tuple(sorted(addresses))

                for protocol, start, end in ports:
                    rules.append((peer_set, protocol, start, end))

        chains[chain] = {
            'policy': identity,
            'targets': target_set,
            'allow': tuple(rules),
            'tail': 'return',
        }

    return {
        'sets': sets,
        'cidr_sets': cidr_sets,
        'chains': chains,
        'allow_unselected': tuple(
            sorted(
                endpoint
                for uid, endpoint in local.items()
                if uid in pods and uid not in selected
            )
        ),
    }, warnings


class NetworkPolicyController:
    def __init__(self, config, address_pool):
        self.node_name = config['network']['node_name']
        self.address_pool = address_pool
        self.core = address_pool.k8s_v1
        self.custom = address_pool.k8s_custom_api
        self.networking = k8s_client.NetworkingV1Api(
            api_client=self.core.api_client
        )
        self.lock = asyncio.Lock()
        self.warnings = set()
        self.last_applied: str | None = None
        self.sources = [
            ('pods', self.core.list_pod_for_all_namespaces),
            ('namespaces', self.core.list_namespace),
            (
                'policies',
                self.networking.list_network_policy_for_all_namespaces,
            ),
            (
                'ipblocks',
                partial(
                    self.custom.list_cluster_custom_object,
                    'ipam.pyroute2.org',
                    'v1alpha1',
                    'ipblocks',
                ),
            ),
            (
                'vrfdomains',
                partial(
                    self.custom.list_cluster_custom_object,
                    'cni.pyroute2.org',
                    'v1alpha1',
                    'vrfdomains',
                ),
            ),
        ]

    def snapshot(self):
        serialize = self.core.api_client.sanitize_for_serialization
        pods = serialize(self.core.list_pod_for_all_namespaces())['items']
        namespaces = serialize(self.core.list_namespace())['items']
        policies = serialize(
            self.networking.list_network_policy_for_all_namespaces()
        )['items']
        domains = self.custom.list_cluster_custom_object(
            'cni.pyroute2.org', 'v1alpha1', 'vrfdomains'
        )['items']
        bridges = {}
        gateways = set()
        for item in domains:
            domain = parse_vrf_domain(item)
            bridges[domain.vrf] = domain.bridge_name()

        # Read allocations last; ADD has already committed its IPBlock.
        allocations = {}
        for item in self.address_pool._raw_block_items():
            block = self.address_pool._parse_block(item)
            for address, uid in block.allocations.items():
                if uid == 'gateway':
                    gateways.add(address)
                    continue
                allocation = (block.node_name, block.vrf_table, address)
                if uid in allocations and allocations[uid] != allocation:
                    raise RuntimeError(f'ambiguous allocation: {uid}')
                allocations[uid] = allocation

        return (
            policies,
            {
                pod['metadata']['uid']: pod
                for pod in pods
                if not pod.get('spec', {}).get('hostNetwork')
            },
            {ns['metadata']['name']: ns for ns in namespaces},
            allocations,
            bridges,
            gateways,
        )

    async def reconcile(self, required=None):
        async with self.lock:
            policies, pods, namespaces, allocations, bridges, gateways = (
                await asyncio.to_thread(self.snapshot)
            )
            if required is not None:
                uid, vrf, address = required
                pod = pods.get(uid)
                if (
                    pod is None
                    or pod['metadata']['namespace'] not in namespaces
                    or pod.get('spec', {}).get('nodeName') != self.node_name
                    or allocations.get(uid) != (self.node_name, vrf, address)
                ):
                    raise RuntimeError(
                        f'NetworkPolicy input is not ready for {uid}'
                    )

            desired, warnings = compile_policies(
                policies,
                pods,
                namespaces,
                allocations,
                bridges,
                self.node_name,
            )
            async with AsyncIPRoute() as ipr:
                local_addresses = {
                    address.get('address')
                    async for address in await ipr.addr('dump')
                    if address.get('family') == AF_INET
                    and address.get('address')
                }
            desired['node_sources'] = tuple(sorted(local_addresses | gateways))

            for message in sorted(warnings - self.warnings):
                logging.warning('networkpolicy: %s', message)
            self.warnings = warnings

            commands = compile_commands(
                desired, node_sources=desired['node_sources']
            )
            batch = '\n'.join(commands) + '\n'
            if batch != self.last_applied:
                await self.replace_table(batch)
                self.last_applied = batch

    async def watch(self):
        queue = asyncio.Queue()
        loop = asyncio.get_running_loop()
        stop = threading.Event()

        def worker(name, list_fn):
            def relist():
                response = list_fn()
                if not stop.is_set():
                    loop.call_soon_threadsafe(
                        queue.put_nowait, ('RESYNC', None)
                    )
                if isinstance(response, dict):
                    return response['metadata']['resourceVersion']
                return response.metadata.resource_version

            try:
                run_watch_loop(
                    watch_name=f'networkpolicy/{name}',
                    list_fn=list_fn,
                    event_handler=lambda event: (
                        ('RESYNC', None)
                        if event.get('type')
                        in {'ADDED', 'MODIFIED', 'DELETED'}
                        else None
                    ),
                    queue=queue,
                    loop=loop,
                    stop_event=stop,
                    initial_resource_version=relist(),
                    refresh_resource_version=relist,
                    load_config=False,
                )
            except Exception:
                logging.exception('networkpolicy: %s watcher failed', name)
            finally:
                if not stop.is_set():
                    loop.call_soon_threadsafe(queue.put_nowait, None)

        workers = [
            threading.Thread(target=worker, args=source, daemon=True)
            for source in self.sources
        ]
        for thread in workers:
            thread.start()
        try:
            while True:
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=30)
                except asyncio.TimeoutError:
                    item = ('RESYNC', None)
                if item is None:
                    raise RuntimeError('NetworkPolicy watcher stopped')
                while not queue.empty():
                    if queue.get_nowait() is None:
                        raise RuntimeError('NetworkPolicy watcher stopped')
                try:
                    await self.reconcile()
                except NotImplementedError:
                    raise
                except Exception:
                    logging.exception(
                        'networkpolicy: reconciliation failed; '
                        'keeping previous state'
                    )
        finally:
            stop.set()
            await asyncio.gather(
                *(
                    asyncio.to_thread(thread.join, timeout=5)
                    for thread in workers
                )
            )

    async def replace_table(self, batch):
        """Write and apply one nft batch; called under self.lock."""
        temporary = None
        try:
            # Replace the path, rather than following a symlink in /tmp.
            with NamedTemporaryFile(
                mode='w',
                encoding='utf-8',
                dir=RULES_PATH.parent,
                prefix='.rules.nft-',
                delete=False,
            ) as stream:
                temporary = Path(stream.name)
                stream.write(batch)
            temporary.replace(RULES_PATH)
            process = await asyncio.create_subprocess_exec(
                'nft',
                '-f',
                str(RULES_PATH),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except asyncio.CancelledError:
            self.last_applied = None
            raise
        except Exception:
            logging.exception(
                'networkpolicy: could not write rules or start nft file=%s',
                RULES_PATH,
            )
            raise
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

        try:
            stdout, stderr = await process.communicate()
        except asyncio.CancelledError:
            # The transaction may already have committed before cancellation.
            self.last_applied = None
            try:
                process.kill()
            except ProcessLookupError:
                pass
            cleanup = asyncio.create_task(process.communicate())
            while not cleanup.done():
                try:
                    await asyncio.shield(cleanup)
                except asyncio.CancelledError:
                    pass
            cleanup.result()
            logging.warning(
                'networkpolicy: nft cancelled file=%s exit_code=%s',
                RULES_PATH,
                process.returncode,
            )
            raise

        stdout = stdout.decode('utf-8', errors='replace').strip()
        stderr = stderr.decode('utf-8', errors='replace').strip()
        if process.returncode != 0:
            logging.error(
                'networkpolicy: nft failed file=%s exit_code=%s '
                'stdout=%s stderr=%s',
                RULES_PATH,
                process.returncode,
                stdout,
                stderr,
            )
            raise RuntimeError(
                f'nft failed exit_code={process.returncode}: '
                f'{stderr or stdout}'
            )
        logging.info(
            'networkpolicy: rules applied file=%s exit_code=%s '
            'stdout=%s stderr=%s',
            RULES_PATH,
            process.returncode,
            stdout,
            stderr,
        )
