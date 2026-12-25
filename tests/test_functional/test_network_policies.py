import pytest

from kubernetes import client

from .data import PodKind
from .utils import run_cmd, wait_for


def test_open_pod_to_pod(env_pods):
    v1, namespace = env_pods.v1, env_pods.namespace
    src_pod, dst_pod = env_pods.pods

    for port in ('80', '8080'):
        cmd_output = run_cmd(
            v1,
            namespace,
            src_pod.name,
            ['nc', '-w', '1', '-z', '-v', dst_pod.ip, port],
        )
        assert 'open' in cmd_output


@pytest.mark.parametrize(
    'direction, label', (('Ingress', PodKind.NGINX), ('Egress', PodKind.PROBE))
)
def test_blocked_pod_to_pod(env_pods, direction, label):
    v1, namespace = env_pods.v1, env_pods.namespace
    src_pod, dst_pod = env_pods.pods
    assert dst_pod.ip is not None
    command = ['nc', '-w', '1', '-z', '-v', dst_pod.ip, '80']
    assert 'open' in run_cmd(v1, namespace, src_pod.name, command)

    client.NetworkingV1Api().create_namespaced_network_policy(
        namespace=namespace,
        body={
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {'name': f'deny-test-{direction.lower()}'},
            'spec': {
                'podSelector': {'matchLabels': {'pyroute2.org/policy': label}},
                'policyTypes': [direction],
                'ingress': [],
                'egress': [],
            },
        },
    )
    wait_for(
        lambda: 'open' not in run_cmd(v1, namespace, src_pod.name, command),
        timeout=60,
    )
