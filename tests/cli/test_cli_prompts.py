"""Tests split from orig_cli.py."""

import json
from io import StringIO
from pathlib import Path

import pytest

from easy_x.cli.app import main
from easy_x.domain.models import (
    SecretStr,
)
from tests.cli.support import (
    _AWS_SECRET,
    _CF_TOKEN,
    _OWNER_TOKEN,
    _FakeIO,
    _Host,
    _init_host,
    _install_argv,
    _install_env,
    _run,
)


def test_install_mode_two_hides_secrets(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    code, out, err = _run(
        _install_argv(
            "--protocol",
            "reality-cloudflare",
            "--direct-domain",
            "direct.example.com",
            "--direct-node-name",
            "direct-edge",
        ),
        host=host,
        env=_install_env(),
    )
    assert code == 0, err
    assert _CF_TOKEN not in out
    assert _AWS_SECRET not in out
    payload = json.loads(out)
    assert payload["protocol"] == "reality-cloudflare"
    assert payload["domains"]["cf_node_domain"] == "node.example.com"
    # 安装结束直接披露订阅与节点，订阅 Token 只出现在订阅链接里。
    assert payload["subscription_urls"] == {
        "owner": f"https://node.example.com/subscribe?token={_OWNER_TOKEN}"
    }
    assert len(payload["node_uris"]) == 2
    assert out.count(_OWNER_TOKEN) == 1
    assert "sudo easy_x show" in payload["next"]
    assert host.paths.state_file.exists()
    assert "cloudflare.transform_rule" in host.calls.entries
    assert "firewall.allow:443" in host.calls.entries
    assert (host.paths.subscription_dir / "mihomo.yaml").exists()
    # 单 Token 路径保持逐字节兼容：allowedTokens 仍是 {"owner": <token>}
    assert host.state_store.load_state().subscription_config.allowed_tokens == {
        "owner": SecretStr(_OWNER_TOKEN)
    }


@pytest.mark.parametrize(
    ("answer", "expected_code"),
    [("y", 0), ("n", 6)],
    ids=["take-over", "keep-the-record"],
)
def test_install_asks_before_taking_over_a_foreign_dns_record(
    tmp_path: Path, answer: str, expected_code: int
) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    host.cloudflare.foreign = {"node.example.com"}
    io = _FakeIO(
        tty=True,
        lines=[
            "example.com",
            "direct.example.com",
            "node.example.com",
            "direct-edge",
            "edge",
            "main",
            _OWNER_TOKEN,
            "203.0.113.10",
            answer,
        ],
        secrets=[_CF_TOKEN],
    )
    out = StringIO()
    err = StringIO()

    code = main(
        _install_argv(
            "--protocol",
            "reality-cloudflare",
            "--direct-domain",
            "direct.example.com",
            "--direct-node-name",
            "direct-edge",
        ),
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == expected_code, err.getvalue() or out.getvalue()
    assert any(
        "node.example.com" in message and "接管并覆盖为 203.0.113.10" in message
        for message in io.written
    )
    assert host.paths.state_file.exists() is (expected_code == 0)
    if expected_code != 0:
        assert "不属于 easy_x" in json.loads(out.getvalue())["error"]


def test_install_refuses_a_foreign_dns_record_without_a_terminal(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    host.cloudflare.foreign = {"node.example.com"}
    code, out, err = _run(
        _install_argv(
            "--protocol",
            "reality-cloudflare",
            "--direct-domain",
            "direct.example.com",
            "--direct-node-name",
            "direct-edge",
        ),
        host=host,
        env=_install_env(),
    )
    assert code == 6, err or out
    assert "不属于 easy_x" in json.loads(out)["error"]


def test_install_rejects_non_interactive_flag_and_invalid_protocol_in_chinese(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    host = _Host(tmp_path / "root")
    code, out, _ = _run(["install", "--non-interactive"], host=host)
    assert code == 2
    assert out == ""
    assert "--non-interactive" in capsys.readouterr().err

    code, out, _ = _run(
        _install_argv("--protocol", "reality-foo"),
        host=host,
        env=_install_env(),
    )
    assert code == 2
    error = json.loads(out)["error"]
    assert "部署模式无效" in error
    assert "unknown protocol" not in error


def test_install_auto_initializes_uninitialized_host(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    code, out, err = _run(
        _install_argv(
            "--protocol",
            "reality-cloudflare",
            "--direct-domain",
            "direct.example.com",
            "--direct-node-name",
            "direct-edge",
            "--tcp-acceleration",
            "bbr",
            "--ssh-port",
            "22222",
        ),
        host=host,
        env=_install_env(),
    )
    assert code == 0, err or out
    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.tcp_acceleration == "bbr"
    assert marker.ssh_port == 22222
    assert "host.apt" in host.calls.entries
    assert "host.ssh:22222" in host.calls.entries
    assert host.paths.state_file.exists()


def test_install_checks_the_host_before_asking_for_credentials(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.paths.ufw_snapshot_file.parent.mkdir(parents=True, exist_ok=True)
    host.paths.ufw_snapshot_file.write_text("{}", encoding="utf-8")

    # tty=True 且没有脚本化答案：任何提问都会抛 AssertionError，故成功断言即证明未提问。
    code, out, err = _run(_install_argv("--protocol", "reality-cloudflare"), host=host, tty=True)

    assert code == 2, err or out
    assert "未显式指定 TCP 加速模式" in json.loads(out)["error"]
    assert not host.paths.install_progress_file.exists()


def test_install_reports_the_ssh_drop_in_port_before_asking_for_credentials(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    drop_in = host.root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf"
    drop_in.parent.mkdir(parents=True, exist_ok=True)
    drop_in.write_text("Port 22222\n", encoding="utf-8")

    code, out, err = _run(_install_argv("--protocol", "reality-cloudflare"), host=host, tty=True)

    assert code == 2, err or out
    assert "--ssh-port 22222" in json.loads(out)["error"]


def test_install_mode_one_non_interactive_defaults_cf_origin_domain_to_direct_domain(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    argv = [
        "install",
        "--protocol",
        "reality-cloudfront",
        "--ipv4",
        "203.0.113.10",
        "--cf-zone",
        "example.com",
        "--direct-domain",
        "direct.example.com",
        "--direct-node-name",
        "direct-edge",
        "--subscription-domain",
        "sub.example.com",
        "--cf-node-prefix",
        "edge",
        "--sub-download-name",
        "main",
        "--json",
    ]
    code, out, err = _run(argv, host=host, env=_install_env())
    assert code == 0, err or out
    state = host.state_store.load_state()
    assert state.cf_origin_domain == "direct.example.com"
    assert state.cf_node_domain == "sub.example.com"


def test_install_mode_one_reboot_hour_and_secrecy(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    argv = _install_argv(
        "--protocol",
        "reality-cloudfront",
        "--direct-domain",
        "direct.example.com",
        "--direct-node-name",
        "direct-edge",
        "--subscription-domain",
        "sub.example.com",
        "--cf-origin-domain",
        "origin.example.com",
        "--reboot-hour",
        "4",
    )
    code, out, err = _run(argv, host=host, env=_install_env())
    assert code == 0, err
    assert _CF_TOKEN not in out
    assert _AWS_SECRET not in out
    payload = json.loads(out)
    assert payload["protocol"] == "reality-cloudfront"
    assert payload["subscription_urls"] == {
        "owner": f"https://sub.example.com/subscribe?token={_OWNER_TOKEN}"
    }
    assert out.count(_OWNER_TOKEN) == 1
    state = host.state_store.load_state()
    assert state.scheduled_reboot_enabled is True
    assert state.scheduled_reboot_hour == 4
    assert "cloudfront.ensure_distribution" in host.calls.entries
    assert "certbot.issue:easy_x" in host.calls.entries
    assert "probe_log.install" in host.calls.entries
    assert "mangle.ensure" in host.calls.entries
    assert (host.paths.camouflage_dir / "index.html").exists()


def test_install_text_output_discloses_the_subscription_links(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    code, out, err = _run(
        [
            "install",
            "--protocol",
            "reality-cloudflare",
            "--ipv4",
            "203.0.113.10",
            "--cf-zone",
            "example.com",
            "--cf-node-domain",
            "node.example.com",
            "--cf-node-prefix",
            "edge",
            "--sub-download-name",
            "main",
            "--direct-domain",
            "direct.example.com",
            "--direct-node-name",
            "direct-edge",
        ],
        host=host,
        env=_install_env(),
    )
    assert code == 0, err
    assert f"订阅（owner）：https://node.example.com/subscribe?token={_OWNER_TOKEN}" in out
    assert "节点：vless://" in out
    assert "后续可随时手动执行 sudo easy_x show" in out
    assert _AWS_SECRET not in out
