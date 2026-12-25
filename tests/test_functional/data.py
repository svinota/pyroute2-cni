from dataclasses import InitVar, dataclass, field
from enum import StrEnum

from kubernetes import client


class PodKind(StrEnum):
    PROBE = "probe"
    NGINX = "tcp-server"
    CONTROL = "control"


@dataclass(frozen=True)
class PodInfo:
    kind: InitVar[PodKind]
    name: str
    ip: str | None = None
    mac: str | None = None
    manifest: client.V1Pod = field(init=False)
    config_map: client.V1ConfigMap | None = field(init=False)

    def __post_init__(self, kind):
        manifest, config_map = _create_test_pod(self.name, kind)
        object.__setattr__(self, 'manifest', manifest)
        object.__setattr__(self, 'config_map', config_map)


@dataclass(frozen=True)
class PodsEnv:
    v1: client.CoreV1Api
    namespace: str
    pods: list[PodInfo]
    control: list[PodInfo]


@dataclass
class NamespaceEnv:
    v1: client.CoreV1Api
    custom_api: client.CustomObjectsApi
    name: str
    manifest: client.V1Namespace = field(init=False)

    def __post_init__(self):
        object.__setattr__(self, 'manifest', _create_test_namespace(self.name))


def _create_test_namespace(name: str) -> client.V1Namespace:
    return client.V1Namespace(
        metadata=client.V1ObjectMeta(
            name=name, labels={'pyroute2.org/test': 'true'}
        )
    )


def get_anti_kind(kind: PodKind) -> list[PodKind]:
    match kind:
        case PodKind.PROBE:
            return [PodKind.NGINX, PodKind.PROBE]
        case PodKind.CONTROL:
            return [PodKind.NGINX]
        case PodKind.NGINX:
            return [PodKind.PROBE, PodKind.CONTROL]
    raise ValueError('wrong pod kind')


def _pod_anti_affinity(kind: PodKind) -> client.V1PodAntiAffinity:
    return client.V1PodAntiAffinity(
        preferred_during_scheduling_ignored_during_execution=[
            client.V1WeightedPodAffinityTerm(
                weight=100,
                pod_affinity_term=client.V1PodAffinityTerm(
                    label_selector=client.V1LabelSelector(
                        match_labels={'pyroute2.org/kind': anti}
                    ),
                    topology_key='kubernetes.io/hostname',
                ),
            )
            for anti in get_anti_kind(kind)
        ]
    )


def _create_test_pod(
    name: str, kind: PodKind
) -> tuple[client.V1Pod, client.V1ConfigMap | None]:
    config_map = None
    volumes: list[client.V1Volume] = []
    match kind:
        case PodKind.PROBE:
            containers = [
                client.V1Container(
                    name='sleep',
                    image='busybox:1.36',
                    command=[
                        'sh',
                        '-c',
                        'trap : TERM INT; sleep infinity & wait',
                    ],
                )
            ]
        case PodKind.CONTROL:
            containers = [
                client.V1Container(
                    name='sleep',
                    image='busybox:1.36',
                    command=[
                        'sh',
                        '-c',
                        'trap : TERM INT; sleep infinity & wait',
                    ],
                )
            ]
        case PodKind.NGINX:
            config_name = f'{name}-nginx'
            config_map = client.V1ConfigMap(
                metadata=client.V1ObjectMeta(name=config_name),
                data={
                    'default.conf': (
                        'server {\n'
                        '    listen 80;\n'
                        '    location / {\n'
                        '        root /usr/share/nginx/html;\n'
                        '    }\n'
                        '}\n'
                        '\n'
                        'server {\n'
                        '    listen 82;\n'
                        '    location / {\n'
                        '        root /usr/share/nginx/html;\n'
                        '    }\n'
                        '}\n'
                        'server {\n'
                        '    listen 8080;\n'
                        '    location / {\n'
                        '        root /usr/share/nginx/html;\n'
                        '    }\n'
                        '}\n'
                        '\n'
                        'server {\n'
                        '    listen 8082;\n'
                        '    location / {\n'
                        '        root /usr/share/nginx/html;\n'
                        '    }\n'
                        '}\n'
                    )
                },
            )
            volumes.append(
                client.V1Volume(
                    name='nginx-config',
                    config_map=client.V1ConfigMapVolumeSource(
                        name=config_name
                    ),
                )
            )
            containers = [
                client.V1Container(
                    name='nginx',
                    image='nginx:latest',
                    volume_mounts=[
                        client.V1VolumeMount(
                            name='nginx-config',
                            mount_path='/etc/nginx/conf.d/default.conf',
                            sub_path='default.conf',
                            read_only=True,
                        )
                    ],
                )
            ]
        case _:
            raise ValueError('Unknown pod type')

    manifest = client.V1Pod(
        metadata=client.V1ObjectMeta(
            name=name,
            labels={
                'app': 'test-pod-create-delete',
                'pyroute2.org/test': 'true',
                'pyroute2.org/kind': kind,
            },
        ),
        spec=client.V1PodSpec(
            containers=containers,
            volumes=volumes or None,
            affinity=client.V1Affinity(
                pod_anti_affinity=_pod_anti_affinity(kind)
            ),
            restart_policy='Never',
        ),
    )
    return manifest, config_map
