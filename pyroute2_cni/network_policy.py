import argparse
import asyncio
import json
import logging
from collections.abc import Callable, Iterable
from configparser import ConfigParser
from functools import partial
from ipaddress import IPv4Address

from kubernetes import client as k8s_client
from kubernetes import config as k8s_config
from pyroute2_cni.address_pool import AddressPool
from pyroute2_cni.controllers.network_policy_controller import (
    NetworkPolicyController,
    RequiredPod,
    compile_policies,
)
from pyroute2_cni.network_policy_nft import (
    CompiledNetworkPolicy,
    compile_commands,
)


class NetworkPolicyOutput(CompiledNetworkPolicy):
    node: str
    warnings: list[str]


OutputFilter = Callable[[NetworkPolicyOutput], str]


def _render_nft(
    state: NetworkPolicyOutput, *, node_sources: Iterable[IPv4Address]
) -> str:
    return '\n'.join(compile_commands(state, node_sources=node_sources))


class KubeconfigAddressPool(AddressPool):
    def _load_k8s_clients(
        self,
    ) -> tuple[k8s_client.CustomObjectsApi, k8s_client.CoreV1Api]:
        k8s_config.load_kube_config()  # type: ignore[attr-defined]
        return k8s_client.CustomObjectsApi(), k8s_client.CoreV1Api()


class StdoutNetworkPolicyController(NetworkPolicyController):
    def __init__(
        self,
        config: ConfigParser,
        address_pool: AddressPool,
        *,
        output_filter: OutputFilter | None = None,
    ) -> None:
        super().__init__(config, address_pool)
        self.output_filter = output_filter
        self.last_output: str | None = None

    async def reconcile(self, required: RequiredPod | None = None) -> None:
        async with self.lock:
            policies, pods, namespaces, allocations, domains, _ = (
                await asyncio.to_thread(self.snapshot)
            )
            desired, warnings = compile_policies(
                policies,
                pods,
                namespaces,
                allocations,
                domains,
                self.node_name,
            )
            for message in sorted(warnings - self.warnings):
                logging.warning('networkpolicy: %s', message)
            self.warnings = warnings

            state: NetworkPolicyOutput = {
                'node': self.node_name,
                **desired,
                'warnings': sorted(warnings),
            }
            output = (
                self.output_filter(state)
                if self.output_filter is not None
                else json.dumps(state, sort_keys=True, indent=4)
            )
            if output != self.last_output:
                print(output, flush=True)
                self.last_output = output


async def main(
    node: str, *, output_filter: OutputFilter | None = None
) -> None:
    config = ConfigParser()
    config.read_dict(
        {
            'network': {'node_name': node},
            # Parsing defaults only; this runner never allocates addresses.
            'default': {'vrf': '42', 'prefixlen': '24'},
        }
    )
    pool = KubeconfigAddressPool(node, config)
    controller = StdoutNetworkPolicyController(
        config, pool, output_filter=output_filter
    )
    await controller.reconcile()
    await controller.watch()


def run() -> None:
    parser = argparse.ArgumentParser(
        description='Watch compiled NetworkPolicy state without applying it.'
    )
    parser.add_argument(
        '--node', required=True, help='Kubernetes node to compile policies for'
    )
    parser.add_argument(
        '--output',
        choices=['json', 'nft'],
        default='json',
        help='Output format',
    )
    parser.add_argument(
        '--node-source',
        type=IPv4Address,
        action='append',
        help='Local node IPv4 address; required for nft, repeat as needed',
    )
    args = parser.parse_args()
    output_filter: OutputFilter | None = None
    if args.output == 'nft':
        if not args.node_source:
            parser.error('--node-source is required for --output nft')

        output_filter = partial(_render_nft, node_sources=args.node_source)

    logging.basicConfig(level=logging.INFO)
    try:
        asyncio.run(main(args.node, output_filter=output_filter))
    except KeyboardInterrupt:
        pass


if __name__ == '__main__':
    run()
