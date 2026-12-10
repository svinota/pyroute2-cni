from base64 import b64decode
from configparser import ConfigParser
from unittest.mock import Mock

import pytest
from kubernetes.client.exceptions import ApiException

from pyroute2_cni.controllers import base_crd_controller, cniconfig_controller


@pytest.fixture
def bootstrap(monkeypatch):
    monkeypatch.setattr(base_crd_controller, 'get_custom_objects_api', Mock())
    core = Mock()
    monkeypatch.setattr(cniconfig_controller.k8s_client, 'CoreV1Api', core)
    config = ConfigParser()
    config.read_dict({'network': {'ipsec_policy_enabled': 'true'}})
    return cniconfig_controller.CNIConfigController(config), core


@pytest.mark.parametrize('value', [None, 'false'])
def test_disabled_does_not_access_secrets(bootstrap, value):
    controller, core = bootstrap
    if value is None:
        controller.config.remove_option('network', 'ipsec_policy_enabled')
    else:
        controller.config.set('network', 'ipsec_policy_enabled', value)

    controller.ensure_strongswan_psk()

    core.assert_not_called()


def test_existing_secret_is_preserved(bootstrap):
    controller, core = bootstrap

    controller.ensure_strongswan_psk()

    core.return_value.read_namespaced_secret.assert_called_once_with(
        'strongswan-psk', 'pyroute2-cni'
    )
    core.return_value.create_namespaced_secret.assert_not_called()


@pytest.mark.parametrize('already_created', [False, True])
def test_missing_secret_creates_one_ike_identity(bootstrap, already_created):
    controller, core = bootstrap
    api = core.return_value
    api.read_namespaced_secret.side_effect = ApiException(status=404)
    if already_created:
        api.create_namespaced_secret.side_effect = ApiException(status=409)

    controller.ensure_strongswan_psk()

    api.create_namespaced_secret.assert_called_once()
    namespace, secret = api.create_namespaced_secret.call_args.args
    assert namespace == 'pyroute2-cni'
    assert secret.metadata.name == 'strongswan-psk'
    assert secret.type == 'Opaque'
    assert set(secret.string_data) == {'psk.conf'}
    lines = secret.string_data['psk.conf'].splitlines()
    assert lines[:3] == [
        'secrets {',
        '    ike-poc {',
        '        id = pyroute2-cni',
    ]
    assert lines[3].startswith('        secret = 0s')
    assert len(b64decode(lines[3].split('0s', 1)[1], validate=True)) == 32
    assert lines[4:] == ['    }', '}']


def test_read_failure_does_not_create_secret(bootstrap):
    controller, core = bootstrap
    api = core.return_value
    api.read_namespaced_secret.side_effect = ApiException(status=403)

    with pytest.raises(ApiException) as error:
        controller.ensure_strongswan_psk()

    assert error.value.status == 403
    api.create_namespaced_secret.assert_not_called()


def test_create_failure_does_not_expose_response_body(bootstrap):
    controller, core = bootstrap
    api = core.return_value
    api.read_namespaced_secret.side_effect = ApiException(status=404)
    denied = ApiException(status=403)
    denied.body = 'credential payload'
    api.create_namespaced_secret.side_effect = denied

    with pytest.raises(RuntimeError, match='HTTP 403') as error:
        controller.ensure_strongswan_psk()

    assert 'credential payload' not in str(error.value)
    assert error.value.__suppress_context__
