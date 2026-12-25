import pytest

from kubernetes import client

from .data import PodKind, get_anti_kind
from .utils import run_cmd, wait_for

PROBE_PORTS = ('80', '82', '8080', '8082')
OPEN_PROBE_PORTS = ('8080', '8082')
BLOCKED_PROBE_PORTS = ('80', '82')


def nc(ip, port):
    return ['nc', '-w', '1', '-z', '-v', ip, port]


def test_open_pod_to_pod(env_pods):
    v1, namespace = env_pods.v1, env_pods.namespace
    src_pod, dst_pod = env_pods.pods

    for port in PROBE_PORTS:
        assert 'open' in run_cmd(
            v1, namespace, src_pod.name, nc(dst_pod.ip, port)
        )


@pytest.mark.parametrize(
    'direction, label', (('Ingress', PodKind.NGINX), ('Egress', PodKind.PROBE))
)
def test_blocked_all_pod_to_pod(env_pods, direction, label):
    v1, namespace = env_pods.v1, env_pods.namespace
    src_pod, dst_pod = env_pods.pods
    assert dst_pod.ip is not None
    for port in PROBE_PORTS:
        assert 'open' in run_cmd(
            v1, namespace, src_pod.name, nc(dst_pod.ip, port)
        )

    client.NetworkingV1Api().create_namespaced_network_policy(
        namespace=namespace,
        body={
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {'name': f'deny-test-{direction.lower()}'},
            'spec': {
                'podSelector': {'matchLabels': {'pyroute2.org/kind': label}},
                'policyTypes': [direction],
                direction.lower(): [],
            },
        },
    )
    for port in PROBE_PORTS:
        wait_for(
            lambda: 'open'
            not in run_cmd(v1, namespace, src_pod.name, nc(dst_pod.ip, port)),
            timeout=60,
        )


@pytest.mark.parametrize(
    'direction, label', (('Ingress', PodKind.NGINX), ('Egress', PodKind.PROBE))
)
def test_blocked_port_pod_to_pod(env_pods, direction, label):
    v1, namespace = env_pods.v1, env_pods.namespace
    src_pod, dst_pod = env_pods.pods
    assert dst_pod.ip is not None
    for port in PROBE_PORTS:
        assert 'open' in run_cmd(
            v1, namespace, src_pod.name, nc(dst_pod.ip, port)
        )

    client.NetworkingV1Api().create_namespaced_network_policy(
        namespace=namespace,
        body={
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {'name': f'deny-test-{direction.lower()}'},
            'spec': {
                'podSelector': {'matchLabels': {'pyroute2.org/kind': label}},
                'policyTypes': [direction],
                direction.lower(): [
                    {
                        'to' if direction == 'Egress' else 'from': [
                            {
                                'podSelector': {
                                    'matchLabels': {
                                        'pyroute2.org/kind': str(anti)
                                    }
                                }
                            }
                            for anti in get_anti_kind(label)
                        ],
                        'ports': [
                            {'protocol': 'TCP', 'port': 8000, 'endPort': 8100}
                        ],
                    }
                ],
            },
        },
    )
    for port in OPEN_PROBE_PORTS:
        assert 'open' in run_cmd(
            v1, namespace, src_pod.name, nc(dst_pod.ip, port)
        )
    for port in BLOCKED_PROBE_PORTS:
        wait_for(
            lambda: 'open'
            not in run_cmd(v1, namespace, src_pod.name, nc(dst_pod.ip, port)),
            timeout=60,
        )
