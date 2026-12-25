from kubernetes import client

from .utils import run_cmd, wait_for


def test_ingress_pod_to_pod_open(env_pods):

    v1, namespace = env_pods.v1, env_pods.namespace
    src_pod, dst_pod = env_pods.pods

    cmd_output = run_cmd(
        v1,
        namespace,
        src_pod.name,
        ['nc', '-w', '1', '-z', '-v', dst_pod.ip, '80'],
    )
    assert 'open' in cmd_output


def test_ingress_pod_to_pod_closed(env_pods):
    v1, namespace = env_pods.v1, env_pods.namespace
    src_pod, dst_pod = env_pods.pods
    assert dst_pod.ip is not None
    command = ['nc', '-w', '1', '-z', '-v', dst_pod.ip, '80']
    assert 'open' in run_cmd(v1, namespace, src_pod.name, command)

    labels = {'policy-test': 'server'}
    v1.patch_namespaced_pod(
        name=dst_pod.name,
        namespace=namespace,
        body={'metadata': {'labels': labels}},
    )
    client.NetworkingV1Api().create_namespaced_network_policy(
        namespace=namespace,
        body={
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {'name': 'deny-server-ingress'},
            'spec': {
                'podSelector': {'matchLabels': labels},
                'policyTypes': ['Ingress'],
                'ingress': [],
            },
        },
    )
    wait_for(
        lambda: 'open' not in run_cmd(v1, namespace, src_pod.name, command),
        timeout=60,
    )
