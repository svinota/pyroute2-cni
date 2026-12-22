from logging import Logger

from kubernetes import client as k8s_client
from pyroute2_cni.crds.vrf_node_config import parse_vrf_node_config
from pyroute2_cni.kubernetes import get_custom_objects_api
from pyroute2_cni.types import Endpoint, Endpoints, SupportedEndpointTypes


def get_endpoints(logger: Logger) -> tuple[str, dict[str, set[Endpoint]]]:
    '''Return endpoints for the cluster

    * If VRFNodeConfigs defined: return spec.interfaces | .local
    * .. if no addresses yet: return InternalIPs for the Nodes
    * .. if no addresses yet: return ExternalIPs for the Nodes

    VRFNodeConfig values are returned only if there is strictly one
    VRFNodeConfig for each Node, and none of them contain no interface
    definitions.
    '''
    custom_api = get_custom_objects_api()
    specs: dict[str, Endpoints] = {}
    #
    # fetch nodes
    nodes = k8s_client.CoreV1Api().list_node()
    for node in nodes.items:
        if not node.metadata or not node.metadata.name or not node.status:
            continue
        specs[node.metadata.name] = endpoints = Endpoints()
        for address in node.status.addresses or []:
            if address.type not in endpoints.node_types:
                continue
            vars(endpoints)[address.type].add(Endpoint(address.address))
    #
    # try to fetch from VRFNodeConfig
    for item in custom_api.list_cluster_custom_object(
        'cni.pyroute2.org', 'v1alpha1', 'vrfnodeconfigs'
    ).get('items', []):
        vrnc = parse_vrf_node_config(item)
        if vrnc.node_ref.name not in specs:
            logger.warning(
                'skip extra VRFNodeConfig name=%s nodeRef=%s ',
                vrnc.name,
                vrnc.node_ref.name,
            )
            continue
        for interface in vrnc.interfaces:
            specs[vrnc.node_ref.name].VTEP.add(Endpoint(interface.local))

    #
    # return first full endpoints list in this order:
    # VTEP, InternalIP, ExternalIP
    for endpoint_type in SupportedEndpointTypes:
        if all([vars(x)[endpoint_type] for x in specs.values()]):
            return (
                endpoint_type,
                {
                    node: vars(endpoints)[endpoint_type]
                    for node, endpoints in specs.items()
                },
            )
    return ('', {})
