from pyroute2_cni.request import CNIRequest


def test_request_defaults():
    req = CNIRequest()
    assert req.error == ''
    assert req.errno == 0
    assert req.netns == 0
