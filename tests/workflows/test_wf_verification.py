"""Tests split from test_workflows_e2e.py."""

from pathlib import Path

import pytest

from easy_x.domain.errors import (
    VerificationError,
)
from easy_x.domain.topology import ProtocolId, required_listen_ports
from easy_x.workflows import (
    install,
    lifecycle,
    verification,
)
from tests.workflows.support import (
    _Host,
    _init,
    _install,
    _request,
)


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
        # 只有模式 2 的订阅域名兼作 CloudFront 节点域名，不部署订阅也保留。
        subscription_domain=(
            "sub.example.com" if protocol is ProtocolId.REALITY_CLOUDFRONT else None
        ),
    )
    # 订阅路径必须探到 404：拿到 403 说明订阅端点还在跑。
    host.http.override = {"token=invalid": 403}
    with pytest.raises(VerificationError, match="subscribe_closed"):
        verification.verify_local_deployment(host.container, result.state)
    host.http.override = {"token=invalid": 404}
    local = verification.verify_local_deployment(host.container, result.state)
    assert {name: ok for name, ok, _ in local.checks}["subscribe_closed"] is True

    host.http.calls.clear()
    host.runner.calls.clear()
    public = verification.verify_public_deployment(host.container, result.state)
    expected_checks = [("public_unknown_path_404", True)]
    if protocol is ProtocolId.REALITY_CLOUDFLARE:
        expected_checks.append(("public_cloudflare_grpc", True))
    assert [(name, ok) for name, ok, _ in public.checks] == expected_checks
    probe_url = f"https://{public_host}/__easy_x_404_check__"
    # gRPC 探活走 runner 而非 http，这里按 URL 取而不是靠顺序，以后加探活也不会误读。
    _url, headers = next(call for call in host.http.calls if call[0] == probe_url)
    assert (headers is not None) is guarded
    grpc_calls = [call for call in host.runner.calls if call[:1] == ("curl",)]
    assert len(grpc_calls) == (1 if protocol is ProtocolId.REALITY_CLOUDFLARE else 0)


def test_verify_public_cloudflare_grpc_handles_403_405_origin_errors_and_retry(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path)
    result = _install(host, ProtocolId.REALITY_CLOUDFLARE)

    # 非交互场景：403 统一提示检查 Network → gRPC 与 WAF/限速。
    host.runner.grpc_probe_status = 403
    with pytest.raises(VerificationError, match="Network → gRPC"):
        verification.verify_public_deployment(host.container, result.state)

    # 405：穿过 CF 到了 Caddy 伪装站 POST 守卫，明确归因 Transform Rule 未注入源站头。
    host.runner.grpc_probe_status = 405
    with pytest.raises(VerificationError, match="Transform Rule"):
        verification.verify_public_deployment(host.container, result.state)

    # 502 等回源失败码：给出明确的回源排查提示。
    host.runner.grpc_probe_status = 502
    with pytest.raises(VerificationError, match="Cloudflare 回源失败"):
        verification.verify_public_deployment(host.container, result.state)

    # 交互场景：403 触发一次提示，用户开启后重试拿到 404 并记录“重试后 404”。
    host.runner.grpc_probe_status = 403
    prompts: list[str] = []

    def _enable_grpc(message: str) -> None:
        prompts.append(message)
        host.runner.grpc_probe_status = 404

    report = verification.verify_public_deployment(
        host.container, result.state, retry_zone_setting=_enable_grpc
    )
    assert len(prompts) == 1
    assert "Network → gRPC" in prompts[0]
    details = {name: (ok, detail) for name, ok, detail in report.checks}
    assert details["public_cloudflare_grpc"] == (True, "重试后 404")

    # 交互重试后仍为 403：中止并报错，不再无限循环。
    host.runner.grpc_probe_status = 403
    prompts.clear()
    with pytest.raises(VerificationError, match="Network → gRPC"):
        verification.verify_public_deployment(
            host.container, result.state, retry_zone_setting=prompts.append
        )
    assert len(prompts) == 1


def test_install_verify_public_and_apply_cloud_wire_grpc_retry_and_403_downgrade(
    tmp_path: Path,
) -> None:
    # run_install(verify_public=True, retry_zone_setting=cb) 透传校验：首探 403 触发回调并重试通过。
    host = _Host(tmp_path / "install-retry")
    _init(host)
    host.runner.listen_ports = set(required_listen_ports(ProtocolId.REALITY_CLOUDFLARE))
    host.runner.grpc_probe_status = 403
    install_prompts: list[str] = []

    def _fix_during_install(message: str) -> None:
        install_prompts.append(message)
        host.runner.grpc_probe_status = 404

    install.run_install(
        host.container,
        _request(ProtocolId.REALITY_CLOUDFLARE, verify_public=True),
        retry_zone_setting=_fix_during_install,
    )
    assert len(install_prompts) == 1
    assert "Network → gRPC" in install_prompts[0]

    # apply_cloud 不传 on_warning 时不静默吞 403。
    host.runner.grpc_probe_status = 403
    with pytest.raises(VerificationError, match="Network → gRPC"):
        lifecycle.apply_cloud(host.container)

    # apply_cloud 传入 on_warning（如 CLI）时：403 经重试仍为 403 降级为 warning。
    apply_prompts: list[str] = []
    apply_warnings: list[str] = []
    lifecycle.apply_cloud(
        host.container,
        retry_zone_setting=apply_prompts.append,
        on_warning=apply_warnings.append,
    )
    assert len(apply_prompts) == 1
    assert len(apply_warnings) == 1
    assert "Network → gRPC" in apply_warnings[0]

    # apply_cloud：405（Transform Rule 缺失）即使有 on_warning 也必须硬失败。
    host.runner.grpc_probe_status = 405
    with pytest.raises(VerificationError, match="Transform Rule"):
        lifecycle.apply_cloud(host.container, on_warning=apply_warnings.append)
