"""Offline nft rendering of compiled NetworkPolicy snapshots."""

import argparse
import json
import re
import sys
from ipaddress import IPv4Address, IPv4Network, collapse_addresses

TABLE = 'ip pyroute2-cni-policy'


def _name(value):
    # Object names are identifiers, not quoted string values.
    if not isinstance(value, str) or not re.fullmatch(
        r'[A-Za-z_][A-Za-z0-9_.-]{0,254}', value
    ):
        raise ValueError(f'invalid nft name: {value!r}')
    return value


def _endpoint(bridge, address):
    if not isinstance(bridge, str) or not re.fullmatch(
        r'[A-Za-z0-9_.:-]{1,15}', bridge
    ):
        raise ValueError(f'invalid interface name: {bridge!r}')
    return f'"{bridge}" . {IPv4Address(address)}'


def compile_commands(desired, *, node_sources):
    """Return one complete nft batch, without reading or applying state.

    Each policy chain accepts established/related traffic before checking
    its explicit ingress permissions. This does not provide conntrack
    isolation between VRFs.
    """
    unselected = {tuple(endpoint) for endpoint in desired['allow_unselected']}
    sets = {**desired['sets'], 'allow_unselected': unselected}
    cidr_sets = desired.get('cidr_sets', {})
    if not isinstance(cidr_sets, dict):
        raise ValueError('cidr_sets must be a mapping')
    if cidr_sets.keys() & (sets.keys() | {'self_traffic', 'forward'}):
        raise ValueError('duplicate or reserved CIDR set name')
    chains = desired['chains']
    if 'managed' not in sets:
        raise ValueError('missing managed set')
    if {'forward', 'allow_unselected'} & chains.keys():
        raise ValueError('reserved policy chain name')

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
        elements = [
            str(network)
            for network in collapse_addresses(
                IPv4Network(cidr, strict=False) for cidr in cidrs
            )
        ]
        commands.append(
            f'add set {TABLE} {_name(name)} '
            '{ type ipv4_addr; flags interval; }'
        )
        if elements:
            commands.append(
                f'add element {TABLE} {_name(name)} '
                '{ ' + ', '.join(elements) + ' }'
            )

    self_elements = sorted(
        f'{_endpoint(bridge, address)} . {IPv4Address(address)}'
        for bridge, address in (
            {tuple(endpoint) for endpoint in sets['managed']} - unselected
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
    for name in sorted(chains):
        commands.append(f'add chain {TABLE} {_name(name)}')

    for name, policy in sorted(chains.items()):
        if policy['tail'] != 'return':
            raise ValueError(f'unsupported policy tail: {policy["tail"]!r}')
        if policy['targets'] not in sets:
            raise ValueError(f'missing target set: {policy["targets"]!r}')

        prefix = f'add rule {TABLE} {_name(name)}'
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
                    match += f' ip saddr @{_name(peer)}'
                elif peer in sets:
                    match += f' oifname . ip saddr @{_name(peer)}'
                else:
                    raise ValueError(f'missing peer set: {peer!r}')
            if (start, end) != (0, 65535):
                ports = str(start) if start == end else f'{start}-{end}'
                match += f' {protocol} dport {ports}'
            commands.append(f'{prefix} {match} counter accept')
        commands.append(f'{prefix} counter return')

    forward = f'add rule {TABLE} forward'
    commands.extend(
        [
            f'{forward} meta l4proto != {{ tcp, udp }} counter accept',
            f'{forward} oifname . ip daddr != @managed counter accept',
            f'{forward} ip saddr {{ {", ".join(sources)} }} counter accept',
            f'{forward} oifname . ip saddr . ip daddr '
            '@self_traffic counter accept',
        ]
    )

    for name, policy in sorted(chains.items()):
        commands.append(
            f'{forward} oifname . ip daddr '
            f'@{_name(policy["targets"])} counter jump {_name(name)}'
        )
    commands.append(
        f'{forward} oifname . ip daddr @allow_unselected counter accept'
    )
    return commands


def run():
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
        desired = json.load(sys.stdin)
        commands = compile_commands(desired, node_sources=args.node_source)
    except (KeyError, TypeError, ValueError) as error:
        parser.error(str(error))
    print('\n'.join(commands))


if __name__ == '__main__':
    run()
