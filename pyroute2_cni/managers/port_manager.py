import logging
from dataclasses import dataclass

from pyroute2 import AsyncIPRoute
from pyroute2 import config as pyroute2_config

pyroute2_config.netns_path.append('/host/run/netns')


@dataclass
class NetNSInfo:
    netns: str
    netns_id: int


class PortManager:

    def __init__(self):
        self.log = logging.getLogger('PortManager')

    async def propagate_attribute(
        self, bridge_name: str, attribute_name: str, attribute_value: str | int
    ) -> None:
        peers: dict[str, NetNSInfo] = {}

        async with AsyncIPRoute() as ipr:
            # get netns info
            async for netns in await ipr.get_netns_info():
                peers[netns.get('peer')] = NetNSInfo(
                    netns=netns.get('path'), netns_id=netns.get('netnsid')
                )

            # get domain bridge
            bridges = await ipr.link('get', ifname=bridge_name)
            if len(bridges) != 1:
                self.log.error('could not load bridge=%s', bridge_name)
                raise ValueError('could not load domain bridge')
            bridge = bridges[0]

            # get veth ports
            veth_ports = [
                x
                async for x in await ipr.link(
                    'dump',
                    match=lambda x: x.get('master') == bridge.get('index')
                    and x.get(('linkinfo', 'kind')) == 'veth',
                )
            ]
            for port in veth_ports:
                ifname = port.get('ifname')
                index = port.get('index')
                netns = peers[ifname].netns
                if ifname not in peers:
                    self.log.warning('missing netnsinfo peer=%s', ifname)
                    continue

                # apply the attribute to the local veth port
                await ipr.link(
                    'set', index=index, **{attribute_name: attribute_value}
                )
                self.log.info(
                    'propagated veth=%s name=%s value=%s',
                    ifname,
                    attribute_name,
                    attribute_value,
                )

                # apply the attribute to the container interface
                async with AsyncIPRoute(netns=netns) as netns_ipr:
                    self.log.debug('enter netns=%s', netns)
                    links = await netns_ipr.link('get', ifname='eth0')
                    if len(links) != 1:
                        self.log.error('could not locate eth0 netns=%s', netns)
                    else:
                        await netns_ipr.link(
                            'set',
                            index=links[0].get('index'),
                            **{attribute_name: attribute_value}
                        )
                        self.log.info(
                            'propagated netns=%s name=%s value=%s',
                            netns,
                            attribute_name,
                            attribute_value,
                        )
