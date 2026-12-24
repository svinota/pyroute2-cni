"""Offline nft rendering of compiled NetworkPolicy snapshots."""

import argparse
import json
import re
import sys
from collections.abc import Iterable, Sequence
from ipaddress import IPv4Address, IPv4Network, collapse_addresses
from typing import Literal, NotRequired, TypedDict

TABLE = 'ip pyroute2-cni-policy'

Direction = Literal['ingress', 'egress']
Endpoint = tuple[str, str]
AllowRule = tuple[str | None, str, int, int]


class PolicyChain(TypedDict):
    policy: str
    direction: NotRequired[Direction]
    targets: str
    allow: Sequence[AllowRule]
    tail: Literal['return']


class CompiledNetworkPolicy(TypedDict):
    sets: dict[str, Sequence[Endpoint]]
    chains: dict[str, PolicyChain]
    cidr_sets: NotRequired[dict[str, Sequence[str]]]
    allow_unselected: Sequence[Endpoint]
    egress_selected: NotRequired[Sequence[Endpoint]]
    node_sources: NotRequired[tuple[str, ...]]


def _name(value: str) -> str:
    # Object names are identifiers, not quoted string values.
    if not isinstance(value, str) or not re.fullmatch(
        r'[A-Za-z_][A-Za-z0-9_.-]{0,254}', value
    ):
        raise ValueError(f'invalid nft name: {value!r}')
    return value


def _endpoint(bridge: str, address: str) -> str:
    if not isinstance(bridge, str) or not re.fullmatch(
        r'[A-Za-z0-9_.:-]{1,15}', bridge
    ):
        raise ValueError(f'invalid interface name: {bridge!r}')
    return f'"{bridge}" . {IPv4Address(address)}'


def compile_commands(
    desired: CompiledNetworkPolicy,
    *,
    node_sources: Iterable[str | IPv4Address],
) -> list[str]:
    """Return one complete nft batch, without reading or applying state.

    Ingress retains its established/related exception. Egress exempts only
    established replies, not established traffic in the original direction.
    Neither exception provides conntrack isolation between VRFs.
    """
    unselected = {
        (bridge, address) for bridge, address in desired['allow_unselected']
    }
    sets: dict[str, Iterable[Endpoint]] = {
        **desired['sets'],
        'allow_unselected': unselected,
    }
    cidr_sets = desired.get('cidr_sets', {})
    reserved = {'self_traffic', 'forward', 'forward_egress', 'egress_selected'}
    if not isinstance(cidr_sets, dict):
        raise ValueError('cidr_sets must be a mapping')
    if cidr_sets.keys() & (sets.keys() | reserved):
        raise ValueError('duplicate or reserved CIDR set name')
    chains = sorted(desired['chains'].items())
    if 'managed' not in sets:
        raise ValueError('missing managed set')
    if (reserved | {'allow_unselected'}) & desired['chains'].keys():
        raise ValueError('reserved policy chain name')
    if {'forward_egress', 'egress_selected'} & sets.keys():
        raise ValueError('reserved endpoint set name')

    egress_selected = desired.get('egress_selected', ())
    for _, policy in chains:
        if policy['tail'] != 'return':
            raise ValueError(f'unsupported policy tail: {policy["tail"]!r}')
        if policy['targets'] not in sets:
            raise ValueError(f'missing target set: {policy["targets"]!r}')
        policy_direction = policy.get('direction', 'ingress')
        if policy_direction not in {'ingress', 'egress'}:
            raise ValueError(
                f'unsupported policy direction: {policy_direction!r}'
            )
        if policy_direction == 'egress' and 'egress_selected' not in desired:
            raise ValueError('missing egress_selected in egress snapshot')
    if egress_selected:
        sets['egress_selected'] = egress_selected

    sources = sorted({str(IPv4Address(ip)) for ip in node_sources})
    if not sources:
        raise ValueError('node_sources must be explicitly provided')

    # "add table" succeeds for an existing table. Submit the entire batch
    # together so deleting/recreating it never exposes an empty ruleset.
    commands = [
        f'add table {TABLE}',
        f'delete table {TABLE}',
        f'add table {TABLE}',
    ]

    for name, endpoints in sorted(sets.items()):
        elements = sorted(
            {_endpoint(bridge, address) for bridge, address in endpoints}
        )
        commands.append(
            f'add set {TABLE} {_name(name)} {{ type ifname . ipv4_addr; }}'
        )
        if elements:
            commands.append(
                f'add element {TABLE} {_name(name)} '
                '{ ' + ', '.join(elements) + ' }'
            )

    for name, cidrs in sorted(cidr_sets.items()):
        if not isinstance(cidrs, (tuple, list)) or any(
            not isinstance(cidr, str) or '/' not in cidr for cidr in cidrs
        ):
            raise ValueError(f'invalid IPv4 CIDRs for set {name!r}')
        cidr_elements = [
            str(network)
            for network in collapse_addresses(
                IPv4Network(cidr, strict=False) for cidr in cidrs
            )
        ]
        commands.append(
            f'add set {TABLE} {_name(name)} '
            '{ type ipv4_addr; flags interval; }'
        )
        if cidr_elements:
            commands.append(
                f'add element {TABLE} {_name(name)} '
                '{ ' + ', '.join(cidr_elements) + ' }'
            )

    self_elements = sorted(
        f'{_endpoint(bridge, address)} . {IPv4Address(address)}'
        for bridge, address in (
            {(iface, ip) for iface, ip in sets['managed']} - unselected
        )
    )
    commands.append(
        f'add set {TABLE} self_traffic '
        '{ type ifname . ipv4_addr . ipv4_addr; }'
    )
    if self_elements:
        commands.append(
            f'add element {TABLE} self_traffic '
            '{ ' + ', '.join(self_elements) + ' }'
        )

    commands.append(
        f'add chain {TABLE} forward '
        '{ type filter hook forward priority 0; policy drop; }'
    )
    if egress_selected:
        # An accept in either base chain does not skip the other check.
        commands.append(
            f'add chain {TABLE} forward_egress '
            '{ type filter hook forward priority 1; policy accept; }'
        )
    for name, _ in chains:
        commands.append(f'add chain {TABLE} {_name(name)}')

    for name, policy in chains:
        prefix = f'add rule {TABLE} {_name(name)}'
        if policy.get('direction') == 'egress':
            iface, peer_addr = 'iifname', 'daddr'
        else:
            iface, peer_addr = 'oifname', 'saddr'
            commands.append(
                f'{prefix} ct state {{ established, related }} counter accept'
            )
        for peer, protocol, start, end in policy['allow']:
            if protocol not in {'tcp', 'udp'}:
                raise ValueError(f'unsupported protocol: {protocol!r}')
            if (
                type(start) is not int
                or type(end) is not int
                or not 0 <= start <= end <= 65535
            ):
                raise ValueError(f'invalid port range: {start!r}..{end!r}')

            match = f'meta l4proto {protocol}'
            if peer is not None:
                if peer in cidr_sets:
                    match += f' ip {peer_addr} @{_name(peer)}'
                elif peer in sets:
                    match += f' {iface} . ip {peer_addr} @{_name(peer)}'
                else:
                    raise ValueError(f'missing peer set: {peer!r}')
            if (start, end) != (0, 65535):
                ports = str(start) if start == end else f'{start}-{end}'
                match += f' {protocol} dport {ports}'
            commands.append(f'{prefix} {match} counter accept')
        commands.append(f'{prefix} counter return')

    for direction, chain, target_expr, final_rule in (
        (
            'ingress',
            'forward',
            'oifname . ip daddr',
            '@allow_unselected counter accept',
        ),
        (
            'egress',
            'forward_egress',
            'iifname . ip saddr',
            '@egress_selected counter drop',
        ),
    ):
        if direction == 'egress' and not egress_selected:
            continue
        forward = f'add rule {TABLE} {chain}'
        commands.append(
            f'{forward} meta l4proto != {{ tcp, udp }} counter accept'
        )
        if direction == 'ingress':
            commands.extend(
                [
                    f'{forward} oifname . ip daddr != @managed counter accept',
                    f'{forward} ip saddr {{ {", ".join(sources)} }} '
                    'counter accept',
                    f'{forward} oifname . ip saddr . ip daddr '
                    '@self_traffic counter accept',
                ]
            )
        else:
            commands.append(
                f'{forward} ct direction reply ct state established '
                'counter accept'
            )
        for name, policy in chains:
            if policy.get('direction', 'ingress') == direction:
                commands.append(
                    f'{forward} {target_expr} @{_name(policy["targets"])}'
                    f' counter jump {_name(name)}'
                )
        commands.append(f'{forward} {target_expr} {final_rule}')
    return commands


def run() -> None:
    parser = argparse.ArgumentParser(
        description=(
            'Render one NetworkPolicy JSON snapshot as a complete '
            'nft batch. Does not apply rules.'
        )
    )
    parser.add_argument(
        '--node-source',
        action='append',
        required=True,
        help='Local node IPv4 address; repeat for multiple addresses',
    )
    args = parser.parse_args()
    try:
        desired: CompiledNetworkPolicy = json.load(sys.stdin)
        commands = compile_commands(desired, node_sources=args.node_source)
    except (KeyError, TypeError, ValueError) as error:
        parser.error(str(error))
    print('\n'.join(commands))


if __name__ == '__main__':
    run()
