"""Tests split from test_workflows_e2e.py."""

from pathlib import Path

import pytest

from easy_x.domain.errors import VerificationError
from easy_x.domain.topology import ProtocolId
from easy_x.workflows import verification
from tests.workflows.support import _Host, _install


def test_verify_local_rejects_bad_status_and_camouflage_bytes(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    result = _install(host, ProtocolId.REALITY_CLOUDFRONT)
    host.http.override = {"token=invalid": 200}
    with pytest.raises(VerificationError):
        verification.verify_local_deployment(host.container, result.state)
    host.http.override = {"token=invalid": 403}
    host.http.camouflage_body = b"tampered"
    with pytest.raises(VerificationError):
        verification.verify_local_deployment(host.container, result.state)


def test_verify_public_rejects_unexpected_fingerprint(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    result = _install(host, ProtocolId.REALITY_CLOUDFRONT)
    verification.verify_public_deployment(host.container, result.state)
    with pytest.raises(VerificationError):
        verification.verify_public_deployment(
            host.container, result.state, expected_cert_sha256="cd" * 32
        )


@pytest.mark.parametrize(
    ("protocol", "public_host", "guarded"),
    [
        (ProtocolId.REALITY, "direct.example.com", False),
        (ProtocolId.CLOUDFLARE, "node.example.com", True),
        (ProtocolId.REALITY_CLOUDFRONT, "sub.example.com", True),
        (ProtocolId.REALITY_CLOUDFLARE, "node.example.com", True),
    ],
)
def test_verify_without_subscription_probes_the_closed_endpoint_and_the_public_edge(
    tmp_path: Path, protocol: ProtocolId, public_host: str, guarded: bool
) -> None:
    host = _Host(tmp_path)
    # 安装收尾就要跑本机验收：未部署订阅时订阅路径必须回 404。
    host.http.override = {"token=invalid": 404}
    result = _install(
        host,
        protocol,
        deploy_subscription=False,
        # 只有模式 3 的订阅域名兼作 CloudFront 节点域名，不部署订阅也保留。
        subscription_domain=(
            "sub.example.com" if protocol is ProtocolId.REALITY_CLOUDFRONT else None
        ),
    )
    # 订阅路径必须探到 404：拿到 403 说明订阅端点还在跑。
    host.http.override = {"token=invalid": 403}
    with pytest.raises(VerificationError, match="subscribe_closed"):
        verification.verify_local_deployment(host.container, result.state)
    host.http.override = {"token=invalid": 404}
    host.http.requests.clear()
    local = verification.verify_local_deployment(host.container, result.state)
    assert {name: ok for name, ok, _ in local.checks}["subscribe_closed"] is True

    # 本机未知路径探针与公网同口径：带源站守卫的拓扑用 POST，404 才证明守卫生效。
    method, local_url, headers = next(
        request for request in host.http.requests
        if request[1].endswith("/__easy_x_404_check__")
    )
    assert method == ("POST" if guarded else "GET")
    assert (headers is not None) is guarded
    local_site = {
        ProtocolId.REALITY: "https://direct.example.com:9443",
        ProtocolId.CLOUDFLARE: "https://node.example.com:443",
        ProtocolId.REALITY_CLOUDFRONT: "https://direct.example.com:9443",
        ProtocolId.REALITY_CLOUDFLARE: "https://node.example.com:9443",
    }[protocol]
    assert local_url == f"{local_site}/__easy_x_404_check__"
    if guarded:
        # 405 说明 Caddy 里的源站头与 state 不一致（未重载或配置残留）：必须明确失败，
        # 不能被伪装站兜底的 404 掩盖。
        host.http.override = {"token=invalid": 404, "__easy_x_404_check__": 405}
        with pytest.raises(VerificationError, match="本机源站头守卫未命中"):
            verification.verify_local_deployment(host.container, result.state)
        host.http.override = {"token=invalid": 404}

    host.http.calls.clear()
    host.http.requests.clear()
    host.runner.calls.clear()
    public = verification.verify_public_deployment(host.container, result.state)
    assert [(name, ok) for name, ok, _ in public.checks] == [("public_unknown_path_404", True)]
    probe_url = f"https://{public_host}/__easy_x_404_check__"
    method, _url, headers = next(req for req in host.http.requests if req[1] == probe_url)
    # 公网探针绝不自带源站头，由 CDN 注入；带源站守卫的拓扑用 POST 区分 404（生效）与 405（缺失）。
    assert headers is None
    assert method == ("POST" if guarded else "GET")
    if guarded:
        host.http.override = {"__easy_x_404_check__": 405}
        with pytest.raises(VerificationError, match="CDN 未注入源站头"):
            verification.verify_public_deployment(host.container, result.state)
