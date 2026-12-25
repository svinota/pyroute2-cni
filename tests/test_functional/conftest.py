import pytest

from kubernetes import client, config

from .data import NamespaceEnv, PodInfo, PodKind, PodsEnv
from .utils import (
    get_ip,
    get_mac,
    namespace_gone,
    packets_received,
    pod_gone,
    pod_running,
    run_cmd,
    unique_name,
    vrb_gone,
    vrd_gone,
    wait_for,
)


@pytest.fixture
def env_namespace():
    config.load_kube_config()
    v1 = client.CoreV1Api()
    custom_api = client.CustomObjectsApi()
    namespace = NamespaceEnv(v1, custom_api, unique_name('test-ns'))
    vrfdomain_name = unique_name('vrfdomain')
    vrfdomainbinding_name = unique_name('vrfdomainbinding')
    vrfdomain = {
        'apiVersion': 'cni.pyroute2.org/v1alpha1',
        'kind': 'VRFDomain',
        'metadata': {'name': vrfdomain_name},
        'spec': {
            'attachments': [{'type': 'l3vni', 'port': 4789, 'vni': 50200}],
            'ipblocklen': 29,
            'prefix': '10.150.0.0',
            'prefixlen': 16,
            'table': 2200,
            'vrf': 200,
        },
    }
    vrfdomainbinding = {
        'apiVersion': 'cni.pyroute2.org/v1alpha1',
        'kind': 'VRFDomainBinding',
        'metadata': {'name': vrfdomainbinding_name},
        'spec': {
            'namespaceRef': {'name': namespace.name},
            'vrfDomainRef': {'name': vrfdomain_name},
        },
    }
    try:
        custom_api.create_cluster_custom_object(
            'cni.pyroute2.org', 'v1alpha1', 'vrfdomains', vrfdomain
        )
        custom_api.create_cluster_custom_object(
            'cni.pyroute2.org',
            'v1alpha1',
            'vrfdomainbindings',
            vrfdomainbinding,
        )
        v1.create_namespace(namespace.manifest)
        yield namespace
    finally:
        v1.delete_namespace(name=namespace.name)
        wait_for(lambda: namespace_gone(v1, namespace.name))
        custom_api.delete_cluster_custom_object(
            'cni.pyroute2.org',
            'v1alpha1',
            'vrfdomainbindings',
            vrfdomainbinding_name,
        )
        custom_api.delete_cluster_custom_object(
            'cni.pyroute2.org', 'v1alpha1', 'vrfdomains', vrfdomain_name
        )
        wait_for(lambda: vrb_gone(custom_api, vrfdomainbinding_name))
        wait_for(lambda: vrd_gone(custom_api, vrfdomain_name))


@pytest.fixture
def env_pods(env_namespace):
    v1, namespace = env_namespace.v1, env_namespace.name
    pod_1 = PodInfo(PodKind.PROBE, unique_name('pod'))
    pod_2 = PodInfo(PodKind.NGINX, unique_name('pod'))
    pod_3 = PodInfo(PodKind.CONTROL, unique_name('pod'))
    if pod_2.config_map is not None:
        v1.create_namespaced_config_map(
            namespace=namespace, body=pod_2.config_map
        )
    try:
        for pod in (pod_1, pod_2, pod_3):
            v1.create_namespaced_pod(namespace=namespace, body=pod.manifest)
            wait_for(lambda: pod_running(v1, pod.name, namespace))
            wait_for(lambda: get_ip(v1, pod.name, namespace) is not None)
            ip = get_ip(v1, pod.name, namespace)
            mac = get_mac(v1, pod.name, namespace)
            object.__setattr__(pod, 'ip', ip)
            object.__setattr__(pod, 'mac', mac)

        wait_for(
            lambda: packets_received(
                run_cmd(
                    v1,
                    namespace,
                    pod_1.name,
                    ['ping', '-c', '1', '-W', '1', pod_2.ip],
                ),
                1,
            ),
            timeout=180.0,
            interval=1.0,
        )

        yield PodsEnv(v1, namespace, [pod_1, pod_2], [pod_3])
    finally:
        for pod in (pod_1, pod_2, pod_3):
            v1.delete_namespaced_pod(name=pod.name, namespace=namespace)
            wait_for(lambda: pod_gone(v1, namespace, pod.name))
