from dataclasses import InitVar, dataclass, field
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address, ip_address
from socket import AddressFamily
from typing import ClassVar


@dataclass(frozen=True)
class Endpoint:
    source: InitVar[str]
    address: IPv4Address | IPv6Address = field(init=False)
    family: AddressFamily = field(init=False)
    defined: bool = False

    def __hash__(self):
        return hash(self.address.compressed)

    def __post_init__(self, source: str) -> None:
        if source == '':
            object.__setattr__(self, 'family', AddressFamily.AF_INET6)
            object.__setattr__(self, 'address', IPv6Address('::'))
            return

        address = ip_address(source)
        match address.version:
            case 4:
                object.__setattr__(self, 'family', AddressFamily.AF_INET)
            case 6:
                object.__setattr__(self, 'family', AddressFamily.AF_INET6)
            case _:
                raise ValueError('Address family not supported')
        object.__setattr__(self, 'address', address)
        object.__setattr__(self, 'defined', True)


class SupportedNodeEndpointTypes(StrEnum):
    InternalIP = "InternalIP"
    ExternalIP = "ExternalIP"


# this explicit declaration is needed to preserve type piority
class SupportedEndpointTypes(StrEnum):
    VTEP = "VTEP"
    InternalIP = "InternalIP"
    ExternalIP = "ExternalIP"


@dataclass
class Endpoints:
    InternalIP: set[Endpoint] = field(default_factory=set)
    ExternalIP: set[Endpoint] = field(default_factory=set)
    VTEP: set[Endpoint] = field(default_factory=set)

    node_types: ClassVar[type[SupportedNodeEndpointTypes]] = (
        SupportedNodeEndpointTypes
    )
    all_types: ClassVar[type[SupportedEndpointTypes]] = SupportedEndpointTypes
