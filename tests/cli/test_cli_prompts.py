"""Tests split from orig_cli.py."""

import getpass
import json
import sys
from io import StringIO
from pathlib import Path

import pytest

from easy_x.adapters.host_init import restore_managed_ports
from easy_x.cli.app import _confirm_dns_takeover, main
from easy_x.cli.prompts import StdioPromptIO, prompt_grub_pc
from easy_x.domain.constants import (
    CF_MANAGED_COMMENT,
    CLOUDFLARE_FIXED_EDGE_ENDPOINTS,
    CLOUDFRONT_FIXED_EDGE_ENDPOINTS,
)
from easy_x.domain.errors import UserInputError
from easy_x.domain.models import (
    SecretStr,
)
from easy_x.ports.cloud import DnsRecord
from tests.cli.support import (
    _AWS_KEY,
    _AWS_SECRET,
    _CF_TOKEN,
    _OWNER_TOKEN,
    _FakeIO,
    _Host,
    _init_host,
    _run,
)

# 模式 4：加速模式（仅未初始化主机问）→ 部署模式 → 是否部署订阅 → 根域名 → 直连域名
# → 节点域名 → 两个节点名 → 订阅名 → Owner Token → IPv4 → 定时重启策略；CF Token 走不回显输入。
_CLOUDFLARE_ANSWERS = [
    "4",
    "1",  # 订阅部署：部署
    "example.com",
    "direct.example.com",
    "node.example.com",
    "direct-edge",
    "edge",
    "main",
    _OWNER_TOKEN,
    "203.0.113.10",
    "",  # 定时重启策略：默认每天凌晨 4 点
]

# 模式 2（纯 CloudFlare）：不问直连域名/直连节点名/AWS 凭据。
_PURE_CLOUDFLARE_ANSWERS = [
    "2",
    "1",  # 订阅部署：部署
    "example.com",
    "node.example.com",
    "edge",
    "main",
    _OWNER_TOKEN,
    "203.0.113.10",
    "",  # 定时重启策略：默认每天凌晨 4 点
]

# 模式 3 把节点域名换成一个订阅域名，并在 CF Token 之后额外收 AWS 凭据。
_CLOUDFRONT_ANSWERS = [
    "3",
    "1",  # 订阅部署：部署
    "example.com",
    "direct.example.com",
    "sub.example.com",
    "direct-edge",
    "edge",
    "main",
    _OWNER_TOKEN,
    "203.0.113.10",
    _AWS_KEY,
]

# 模式 1 不问 CDN 节点域名/名称与 AWS 凭据。
_REALITY_ANSWERS = [
    "1",
    "1",  # 订阅部署：部署
    "example.com",
    "direct.example.com",
    "sub.example.com",
    "direct-edge",
    "main",
    _OWNER_TOKEN,
    "203.0.113.10",
    "",  # 定时重启策略：默认每天凌晨 4 点
]


def _install(
    host: _Host, lines: list[str], secrets: list[str], *extra: str
) -> tuple[int, str, str, _FakeIO]:
    """Run one scripted interactive install and return its exit code, streams and prompt log."""
    io = _FakeIO(tty=True, lines=[*lines, ""], secrets=secrets)
    out = StringIO()
    err = StringIO()
    code = main(
        ["install", *extra, "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )
    return code, out.getvalue(), err.getvalue(), io


def test_install_cloudflare_hides_secrets(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    code, out, err, _ = _install(host, _CLOUDFLARE_ANSWERS, [_CF_TOKEN, ""])
    assert code == 0, err or out
    assert _CF_TOKEN not in out
    assert _CF_TOKEN not in err
    assert _AWS_SECRET not in out
    payload = json.loads(out)
    assert payload["protocol"] == "reality-cloudflare"
    assert payload["domains"]["cf_node_domain"] == "node.example.com"
    # 安装结束直接披露订阅与节点，订阅 Token 只出现在订阅链接里。
    assert payload["subscription_urls"] == {
        "owner": f"https://node.example.com/subscribe?token={_OWNER_TOKEN}"
    }
    # `node_uris` 是按用户映射：owner 拿到 1 直连 + 1 默认 CDN 节点 + 6 个固化大厂边缘节点。
    assert set(payload["node_uris"]) == {"owner"}
    assert len(payload["node_uris"]["owner"]) == 2 + len(CLOUDFLARE_FIXED_EDGE_ENDPOINTS)
    assert out.count(_OWNER_TOKEN) == 1
    assert "sudo easy_x show" in payload["next"]
    assert host.paths.state_file.exists()
    assert "cloudflare.transform_rule" in host.calls.entries
    assert "firewall.allow:443" in host.calls.entries
    assert (host.paths.user_subscriptions_dir / "owner" / "mihomo.yaml").exists()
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
    code, out, err, io = _install(host, [*_CLOUDFLARE_ANSWERS, answer], [_CF_TOKEN, ""])
    assert code == expected_code, err or out
    assert any(
        "node.example.com" in message and "接管并覆盖为 203.0.113.10" in message
        for message in io.written
    )
    assert host.paths.state_file.exists() is (expected_code == 0)
    if expected_code != 0:
        assert "不属于 easy_x" in json.loads(out)["error"]


def test_confirm_dns_takeover_wording_distinguishes_owned_cross_type_records() -> None:
    owned = DnsRecord(
        id="rec-1",
        record_type="CNAME",
        name="node.example.com",
        content="target.example.net",
        proxied=False,
        ttl=1,
        comment=CF_MANAGED_COMMENT,
    )
    io = _FakeIO(tty=True, lines=["y"])
    assert _confirm_dns_takeover(io, owned, "203.0.113.10") is True
    message = io.written[0]
    assert "是 easy_x 自有记录" in message
    assert "不属于 easy_x" not in message
    assert "接管并覆盖为 203.0.113.10" in message

    foreign = DnsRecord(
        id="rec-2",
        record_type="CNAME",
        name="node.example.com",
        content="target.example.net",
        proxied=False,
        ttl=1,
        comment="user-note",
    )
    io = _FakeIO(tty=True, lines=["n"])
    assert _confirm_dns_takeover(io, foreign, "203.0.113.10") is False
    assert "不属于 easy_x" in io.written[0]


def test_install_requires_a_terminal(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    code, out, _ = _run(["install", "--json"], host=host)
    assert code == 2
    assert "只支持交互安装" in json.loads(out)["error"]
    assert host.calls.entries == []
    assert not host.paths.state_file.exists()
    assert not host.paths.host_init_marker_file.exists()


def test_install_auto_initializes_uninitialized_host(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    code, out, err, _ = _install(host, ["2", "", *_CLOUDFLARE_ANSWERS], [_CF_TOKEN, ""])
    assert code == 0, err or out
    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.tcp_acceleration == "bbr"
    # 首次 install 也会问 SSH 端口保护（默认 1 迁到 22222），并把主机初始化完整跑完。
    assert marker.ssh_port == 22222
    assert "host.apt" in host.calls.entries
    assert "host.ssh:22222" in host.calls.entries
    assert host.paths.state_file.exists()


def test_install_finishes_host_init_after_interrupted_run_with_snapshot(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.paths.ufw_snapshot_file.parent.mkdir(parents=True, exist_ok=True)
    host.paths.ufw_snapshot_file.write_text(
        '{"schema_version":1,"active":false,"ufw_default_ipv6":"yes","rules_text":""}',
        encoding="utf-8",
    )

    # 上一轮初始化半途中断留下装前快照（无 marker）：重跑 install 会问加速模式与 SSH 端口，
    # 然后把服务器初始化完整跑完，不再被“未显式指定 TCP 加速模式”卡死。
    code, out, err, io = _install(host, ["2", "", *_CLOUDFLARE_ANSWERS], [_CF_TOKEN, ""])

    assert code == 0, err or out
    assert "SSH 端口选项（1-3）" in "".join(io.written)
    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.tcp_acceleration == "bbr"
    assert marker.ssh_port == 22222
    assert host.paths.state_file.exists()


def _seed_interrupted_port_migration(host: _Host) -> tuple[Path, Path]:
    """上一轮迁到 22222 后被中断：drop-in 已写、标记没落，镜像的 Port 22 还在。"""
    drop_in = host.root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf"
    drop_in.parent.mkdir(parents=True, exist_ok=True)
    drop_in.write_text("Port 22222\n", encoding="utf-8")
    sshd_config = host.root / "etc" / "ssh" / "sshd_config"
    sshd_config.parent.mkdir(parents=True, exist_ok=True)
    sshd_config.write_text("Port 22\n", encoding="utf-8")
    host.runner.sshd_ports = (22, 22222)
    host.runner.sshd_owned_ports = {22, 22222}
    host.runner.listen_ports.update({22, 22222})
    return drop_in, sshd_config


def test_install_keeps_the_port_an_interrupted_migration_already_switched(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    drop_in, sshd_config = _seed_interrupted_port_migration(host)

    # 端口提问里选 1（迁到 22222）：沿用已写的配置，并把主机初始化完整跑完。
    code, out, err, io = _install(host, ["2", "1", *_CLOUDFLARE_ANSWERS], [_CF_TOKEN, ""])

    assert code == 0, err or out
    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.ssh_port == 22222
    assert drop_in.read_text(encoding="utf-8") == "Port 22222\n"
    commented = sshd_config.read_text(encoding="utf-8")
    assert "easy_x-managed" in commented and "Port 22" in commented
    assert restore_managed_ports(commented) == "Port 22\n"
    assert host.paths.state_file.exists()


def test_install_keeps_22_and_drops_the_port_an_interrupted_migration_wrote(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    drop_in, _ = _seed_interrupted_port_migration(host)

    # 选 2（保持现状）：回到镜像自带的 22，撤掉 easy_x 写的 22222。
    code, out, err, io = _install(host, ["2", "2", *_CLOUDFLARE_ANSWERS], [_CF_TOKEN, ""])

    assert code == 0, err or out
    assert "撤掉 easy_x 写的 22222" in "".join(io.written)
    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.ssh_port is None
    assert not drop_in.exists()
    assert host.runner.sshd_ports == (22,)


def test_install_cloudfront_derives_cf_domains_from_the_subscription_and_direct_domain(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    code, out, err, _ = _install(host, [*_CLOUDFRONT_ANSWERS, ""], [_CF_TOKEN, _AWS_SECRET])
    assert code == 0, err or out
    state = host.state_store.load_state()
    assert state.cf_origin_domain == "direct.example.com"
    assert state.cf_node_domain == "sub.example.com"


def test_install_cloudfront_reboot_hour_and_secrecy(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    code, out, err, _ = _install(
        host, _CLOUDFRONT_ANSWERS, [_CF_TOKEN, _AWS_SECRET], "--reboot-hour", "4"
    )
    assert code == 0, err or out
    assert _CF_TOKEN not in out
    assert _AWS_SECRET not in out
    payload = json.loads(out)
    assert payload["protocol"] == "reality-cloudfront"
    assert payload["subscription_urls"] == {
        "owner": f"https://sub.example.com/subscribe?token={_OWNER_TOKEN}"
    }
    assert set(payload["node_uris"]) == {"owner"}
    assert len(payload["node_uris"]["owner"]) == 2 + len(CLOUDFRONT_FIXED_EDGE_ENDPOINTS)
    assert out.count(_OWNER_TOKEN) == 1
    state = host.state_store.load_state()
    assert state.scheduled_reboot_enabled is True
    assert state.scheduled_reboot_hour == 4
    assert "cloudfront.ensure_distribution" in host.calls.entries
    assert "certbot.issue:easy_x" in host.calls.entries
    assert "probe_log.install" in host.calls.entries
    assert "mangle.ensure" in host.calls.entries
    assert (host.paths.camouflage_dir / "index.html").exists()


def test_install_reality_skips_cdn_and_aws_questions(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    code, out, err, io = _install(host, _REALITY_ANSWERS, [_CF_TOKEN])
    assert code == 0, err or out
    asked = "\n".join(io.written)
    assert "CDN 节点域名" not in asked
    assert "CDN 节点名称" not in asked
    assert "CDN 优选前缀" not in asked
    assert "AWS Access Key ID" not in asked
    assert "AWS Secret Access Key" not in asked
    payload = json.loads(out)
    assert payload["protocol"] == "reality"
    assert payload["domains"] == {
        "direct_domain": "direct.example.com",
        "subscription_domain": "sub.example.com",
    }
    assert payload["subscription_urls"] == {
        "owner": f"https://sub.example.com/subscribe?token={_OWNER_TOKEN}"
    }
    assert set(payload["node_uris"]) == {"owner"}
    assert len(payload["node_uris"]["owner"]) == 1
    state = host.state_store.load_state()
    assert state.cf_node_domain is None
    assert state.cf_node_prefix is None
    assert state.origin_header_secret is None
    assert state.cdn_traffic_protection_gb is None
    assert state.subscription_config.cdn_edge_address is None
    assert "cloudflare.upsert:sub.example.com" in host.calls.entries
    assert "cloudflare.upsert:direct.example.com" in host.calls.entries
    assert "cloudflare.transform_rule" not in host.calls.entries
    assert "cloudfront.ensure_distribution" not in host.calls.entries
    assert "certbot.issue:easy_x" in host.calls.entries
    assert "certbot.issue:easy_x-cdn" in host.calls.entries
    assert "mangle.ensure" not in host.calls.entries
    assert "firewall.allow:443" in host.calls.entries
    assert (host.paths.camouflage_dir / "index.html").exists()


def test_install_pure_cloudflare_skips_reality_and_aws_questions(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    code, out, err, io = _install(host, _PURE_CLOUDFLARE_ANSWERS, [_CF_TOKEN])
    assert code == 0, err or out
    asked = "\n".join(io.written)
    assert "直连域名" not in asked
    assert "直连节点名称" not in asked
    assert "CDN 优选前缀" not in asked
    assert "AWS Access Key ID" not in asked
    payload = json.loads(out)
    assert payload["protocol"] == "cloudflare"
    assert payload["domains"] == {"cf_node_domain": "node.example.com"}
    assert payload["subscription_urls"] == {
        "owner": f"https://node.example.com/subscribe?token={_OWNER_TOKEN}"
    }
    assert set(payload["node_uris"]) == {"owner"}
    assert len(payload["node_uris"]["owner"]) == 1 + len(CLOUDFLARE_FIXED_EDGE_ENDPOINTS)
    state = host.state_store.load_state()
    assert state.direct_domain is None
    assert state.direct_node_name is None
    assert state.cf_node_domain == "node.example.com"
    assert "cloudflare.transform_rule" in host.calls.entries
    assert "certbot.issue:easy_x" in host.calls.entries
    assert "certbot.issue:easy_x-cdn" not in host.calls.entries
    assert (host.paths.camouflage_dir / "index.html").exists()


def test_install_text_output_discloses_the_subscription_links(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    out = StringIO()
    err = StringIO()
    code = main(
        ["install"],
        container=host.container,
        is_root=lambda: True,
        io=_FakeIO(tty=True, lines=[*_CLOUDFLARE_ANSWERS, ""], secrets=[_CF_TOKEN, ""]),
        stdout=out,
        stderr=err,
    )
    text = out.getvalue()
    assert code == 0, err.getvalue() or text
    assert f"订阅（owner）：https://node.example.com/subscribe?token={_OWNER_TOKEN}" in text
    assert "节点（owner）：vless://" in text
    assert "后续可随时手动执行 sudo easy_x show" in text
    assert _AWS_SECRET not in text


def test_prompt_grub_pc_defaults_to_skipping_and_accepts_an_explicit_disk() -> None:
    io = _FakeIO(tty=True, lines=["", "2", "vda1", "2", "/dev/vda", "3", "1"])
    assert prompt_grub_pc(io, disks=["/dev/vda"]) is None
    assert prompt_grub_pc(io, disks=["/dev/vda"]) == "/dev/vda"
    assert prompt_grub_pc(io, disks=[]) is None
    rendered = "".join(io.written)
    assert "本机磁盘：/dev/vda" in rendered
    assert "输入无效：请填写整盘设备路径，如 /dev/vda" in rendered
    assert "输入无效：请输入 1 或 2" in rendered


def test_terminal_input_drops_escape_sequences_from_typed_lines(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """方向键与粘贴标记不能跟着答案一起进校验与状态。"""
    stdin = StdioPromptIO()
    # stdout 不是终端（管道/重定向）：走整行读，终端直接把转义序列交上来。
    monkeypatch.setattr(sys, "stdin", StringIO("node\x1b[D.example.com\r\n"))
    assert stdin.read_line("直连域名: ") == "node.example.com"
    # stdin 与 stdout 都是终端时 input() 才挂着 readline：粘贴标记同样要被剔除。
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _prompt: "\x1b[200~token-1234567\x1b[201~")
    assert stdin.read_line("订阅访问密码: ") == "token-1234567"
    # 隐藏输入走 getpass（自己读 /dev/tty），同样只留可打印内容。
    monkeypatch.setattr(getpass, "getpass", lambda label: "\x1b[201~s3cret\r")
    assert stdin.read_secret("Cloudflare API Token: ") == "s3cret"


def test_terminal_input_accepts_an_empty_answer_and_reports_eof(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """直接回车是合法答案（走默认值），只有真的没有输入才算输入已关闭。"""
    stdin = StdioPromptIO()
    monkeypatch.setattr(sys, "stdin", StringIO("\n"))
    assert stdin.read_line("部署模式: ") == ""
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _prompt: "")
    assert stdin.read_line("部署模式: ") == ""

    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)
    monkeypatch.setattr(sys, "stdin", StringIO(""))
    with pytest.raises(UserInputError):
        stdin.read_line("部署模式: ")


def test_terminal_prompt_text_is_handed_to_the_line_editor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """提示文案得交给 readline 当 prompt：先自己打印再读空提示，重绘会从第 0 列擦掉它。"""
    stdin = StdioPromptIO()
    written: list[str] = []
    prompts: list[str] = []

    def _typed(prompt: str) -> str:
        prompts.append(prompt)
        return "node.example.com"

    monkeypatch.setattr(stdin, "write", written.append)
    monkeypatch.setattr("builtins.input", _typed)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)

    assert stdin.read_line("CDN 节点域名（默认 node.example.com）: ") == "node.example.com"
    assert prompts == ["CDN 节点域名（默认 node.example.com）: "]
    # 终端上不能再把同一行文案预先写到 stderr：那样行编辑不知道它占了哪些列。
    assert written == []

    # 管道/重定向没有 readline，文案照旧先写到 stderr，回显由管道自带。
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)
    monkeypatch.setattr(sys, "stdin", StringIO("direct.example.com\n"))
    assert stdin.read_line("直连域名: ") == "direct.example.com"
    assert written == ["直连域名: "]

    # 只有 stdout 是终端（stdin 被管道接走）时 readline 不会生效：仍走整行读，
    # 文案留在 stderr，不把提示推到可能是 --json 载荷的 stdout 上。
    monkeypatch.setattr(sys, "stdin", StringIO("edge.example.com\n"))
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    assert stdin.read_line("节点名称: ") == "edge.example.com"
    assert written == ["直连域名: ", "节点名称: "]


def test_prompt_layer_enables_terminal_line_editing() -> None:
    """行编辑交给 readline：方向键/Ctrl-U 不再作为字面转义文本插入输入值。"""
    import easy_x.cli.prompts as prompts

    # 真行为要真终端才能验；这里守住唯一入口——提示层必须把那套行编辑拉进来。
    assert hasattr(prompts, "readline")


def test_install_repairs_a_port_drift_on_an_initialized_host(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host, ssh_port=22222)
    # drop-in 丢了、sshd 退回 22：端口侧漂移，install 应该问一次并修好。
    host.host_init.drop_in.unlink()
    host.runner.sshd_ports = (22,)
    host.calls.entries.clear()

    code, out, err, io = _install(host, ["2", *_CLOUDFLARE_ANSWERS], [_CF_TOKEN, ""])

    assert code == 0, err or out
    assert "保持现状（22222）" in "".join(io.written)
    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.ssh_port == 22222
    assert host.host_init.drop_in.read_text(encoding="utf-8") == "Port 22222\n"


def test_install_can_cancel_a_port_drift_back_to_22(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)  # 标记里没有端口
    _seed_interrupted_port_migration(host)

    code, out, err, io = _install(host, ["2", *_CLOUDFLARE_ANSWERS], [_CF_TOKEN, ""])

    assert code == 0, err or out
    assert "撤掉 easy_x 写的 22222" in "".join(io.written)
    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.ssh_port is None
    assert not host.host_init.drop_in.exists()


def test_install_rejects_a_non_port_drift_before_asking_for_credentials(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    host.host_init.verify_error = "sysctl 文件缺少 net.core.rmem_max = 16777216"

    io = _FakeIO(tty=True)  # 没有任何脚本化答案：一旦提问就会炸
    out = StringIO()
    err = StringIO()
    code = main(
        ["install", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    # ConfigError → 退出码 4；关键是没有向操作者提任何问题。
    assert code == 4, err.getvalue() or out.getvalue()
    assert io.written == []
    assert not host.paths.state_file.exists()
