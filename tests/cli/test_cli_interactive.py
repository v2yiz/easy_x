"""Tests split from orig_cli.py."""

import json
from collections.abc import Mapping
from dataclasses import replace
from io import StringIO
from pathlib import Path

import pytest

from easy_x.cli.app import _choose_grub_pc, main
from easy_x.domain.constants import (
    CERTBOT_LINEAGE_DIRECT,
    TOKEN_VALUE_RE,
)
from easy_x.domain.models import (
    SecretStr,
)
from easy_x.domain.topology import TOPOLOGIES, ProtocolId
from easy_x.ports.cloud import DnsRecord
from easy_x.ports.system import HttpResponse
from tests.cli.support import (
    _ALICE_TOKEN,
    _AWS_KEY,
    _AWS_SECRET,
    _CF_TOKEN,
    _OWNER_TOKEN,
    _FakeIO,
    _Host,
    _Http,
    _init_host,
    _progress,
    _reality_cloudflare_state,
    _run,
    _seed_camouflage,
    _subscription_document,
)


def test_install_interactive_displays_available_modes(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    io = _FakeIO(
        tty=True,
        lines=[
            "2",  # 加速模式 bbr
            "2",  # SSH 端口：保持现状
            "4",  # 部署模式 reality-cloudflare
            "1",  # 订阅部署：部署
            "example.com",
            "direct.example.com",
            "node.example.com",
            "direct-edge",
            "edge",
            "main",
            _OWNER_TOKEN,
            "203.0.113.10",
            "1",  # 定时重启策略：每天凌晨 4 点（默认）
            "",  # 收尾菜单：默认稍后自己重启
        ],
        secrets=[_CF_TOKEN, ""],
    )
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

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    max_mode = max(spec.mode_number for spec in TOPOLOGIES.values())
    mode_prompt = f"部署模式（1-{max_mode}，默认 1）"
    assert "1. reality" in rendered
    assert "2. cloudflare" in rendered
    assert "3. reality-cloudfront" in rendered
    assert "4. reality-cloudflare" in rendered
    assert rendered.index("3. reality-cloudfront") < rendered.index(mode_prompt)
    # 加速模式属于主机基线：必须在部署字段与凭据之前问完。
    assert rendered.index("加速模式（1-3，默认 1）") < rendered.index(mode_prompt)
    assert rendered.index("加速模式（1-3，默认 1）") < rendered.index("订阅访问密码")
    assert rendered.index("直连域名") < rendered.index("CDN 节点域名")
    assert rendered.index("CDN 节点域名") < rendered.index("直连节点名称")
    assert rendered.index("直连节点名称") < rendered.index("CDN 节点名称")
    assert rendered.index("订阅名称") < rendered.index("订阅访问密码")
    assert rendered.index("订阅访问密码") < rendered.index("VPS 公网 IPv4")
    assert rendered.index("VPS 公网 IPv4") < rendered.index("Cloudflare API Token")
    assert json.loads(out.getvalue())["protocol"] == "reality-cloudflare"


def test_install_interactive_cloudfront_skips_cf_node_domain_auto_detects_ip_and_retries(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")

    class _IpDetectHttp(_Http):
        def request(
            self,
            method: str,
            url: str,
            *,
            headers: Mapping[str, str] | None = None,
            body: bytes | None = None,
            timeout: float = 30.0,
            resolve_ip: str | None = None,
            ca_file: Path | None = None,
        ) -> HttpResponse:
            if "api.ipify.org" in url:
                return HttpResponse(status=200, headers={}, body=b"203.0.113.10\n")
            return super().request(
                method,
                url,
                headers=headers,
                body=body,
                timeout=timeout,
                resolve_ip=resolve_ip,
                ca_file=ca_file,
            )

    host.container = replace(host.container, http=_IpDetectHttp(host.paths))
    io = _FakeIO(
        tty=True,
        lines=[
            "2",  # 加速模式 bbr
            "2",  # SSH 端口：保持现状
            "9",  # 非法编号 -> 重新提问
            "reality-foo",  # 不再接受协议名 -> 再次重新提问
            "3",  # reality-cloudfront
            "1",  # 订阅部署：部署
            "bad-zone",  # invalid fqdn -> retries
            "example.com",
            "direct.example.com",
            "direct.example.com",  # conflicts with direct_domain -> retries
            "sub.example.com",
            "",  # accept default direct node name ("reality")
            "",  # accept default cdn node prefix ("cdn")
            "",  # accept default sub download name ("easy_x")
            "short",  # invalid owner token -> retries
            _OWNER_TOKEN,
            "",  # accept auto-detected IPv4 ("203.0.113.10")
            _AWS_KEY,
            "1",  # 定时重启策略：每天凌晨 4 点（默认）
            "",  # 收尾菜单：默认稍后自己重启
        ],
        secrets=[_CF_TOKEN, _AWS_SECRET],
    )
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

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "CDN 节点域名" not in rendered
    assert "回源域名" not in rendered
    assert "VPS 公网 IPv4（默认 203.0.113.10）" in rendered
    max_mode = max(spec.mode_number for spec in TOPOLOGIES.values())
    assert f"输入无效：请输入 1 到 {max_mode} 之间的序号" in rendered
    assert "unknown protocol" not in rendered
    assert "Cloudflare 根域名格式无效（请填写合法域名，如 example.com）" in rendered
    assert "cf_zone" not in rendered
    assert "Owner Token 格式无效" in rendered
    assert "owner_token" not in rendered
    assert "订阅域名不能与直连域名（direct.example.com）相同" in rendered
    assert "输入无效" in rendered
    state = host.state_store.load_state()
    assert state.protocol is ProtocolId.REALITY_CLOUDFRONT
    assert state.vps_public_ipv4 == "203.0.113.10"
    assert state.cf_node_prefix == "cdn"
    assert state.sub_download_name == "EASY-X"
    assert state.direct_node_name == "reality"
    assert state.cf_node_domain == "sub.example.com"
    assert state.cf_origin_domain == "direct.example.com"


def test_install_interactive_ignores_private_detected_ipv4(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")

    class _PrivateIpHttp(_Http):
        def request(
            self,
            method: str,
            url: str,
            *,
            headers: Mapping[str, str] | None = None,
            body: bytes | None = None,
            timeout: float = 30.0,
            resolve_ip: str | None = None,
            ca_file: Path | None = None,
        ) -> HttpResponse:
            if "api.ipify.org" in url:
                return HttpResponse(status=200, headers={}, body=b"10.0.0.1\n")
            return super().request(
                method,
                url,
                headers=headers,
                body=body,
                timeout=timeout,
                resolve_ip=resolve_ip,
                ca_file=ca_file,
            )

    host.container = replace(host.container, http=_PrivateIpHttp(host.paths))
    io = _FakeIO(
        tty=True,
        lines=[
            "2",  # 加速模式 bbr
            "2",  # SSH 端口：保持现状
            "4",  # 部署模式 reality-cloudflare
            "1",  # 订阅部署：部署
            "example.com",
            "direct.example.com",
            "node.example.com",
            "reality",
            "cdn",
            "easy_x",
            _OWNER_TOKEN,
            "203.0.113.10",
            "1",  # 定时重启策略：每天凌晨 4 点（默认）
            "",  # 收尾菜单：默认稍后自己重启
        ],
        secrets=[_CF_TOKEN, ""],
    )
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

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "VPS 公网 IPv4（默认" not in rendered
    assert "10.0.0.1" not in rendered
    assert host.state_store.load_state().vps_public_ipv4 == "203.0.113.10"


def test_install_interactive_cloudfront_accepts_all_defaults_and_autogenerates_owner_token(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")

    class _IpDetectHttp(_Http):
        def request(
            self,
            method: str,
            url: str,
            *,
            headers: Mapping[str, str] | None = None,
            body: bytes | None = None,
            timeout: float = 30.0,
            resolve_ip: str | None = None,
            ca_file: Path | None = None,
        ) -> HttpResponse:
            if "api.ipify.org" in url:
                return HttpResponse(status=200, headers={}, body=b"203.0.113.10\n")
            return super().request(
                method,
                url,
                headers=headers,
                body=body,
                timeout=timeout,
                resolve_ip=resolve_ip,
                ca_file=ca_file,
            )

    host.container = replace(host.container, http=_IpDetectHttp(host.paths))
    io = _FakeIO(
        tty=True,
        lines=[
            "2",  # 加速模式 bbr
            "2",  # SSH 端口：保持现状
            "3",  # mode 3 (reality-cloudfront)
            "1",  # 订阅部署：部署
            "example.com",  # cf_zone
            "",  # default direct_domain ("direct.example.com")
            "",  # default subscription_domain ("sub.example.com")
            "",  # default direct_node_name ("reality")
            "",  # default cf_node_prefix ("cdn")
            "",  # default sub_download_name ("EASY-X")
            "",  # auto-generate owner_token
            "",  # default detected ipv4 ("203.0.113.10")
            _AWS_KEY,
            "1",  # 定时重启策略：每天凌晨 4 点（默认）
            "",  # 收尾菜单：默认稍后自己重启
        ],
        secrets=[_CF_TOKEN, _AWS_SECRET],
    )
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

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    max_mode = max(spec.mode_number for spec in TOPOLOGIES.values())
    assert f"部署模式（1-{max_mode}，默认 1）" in rendered
    assert "直连域名（一级子域名，如 direct.example.com）（默认 direct.example.com）" in rendered
    assert "默认 sub.example.com" in rendered
    assert "直连节点名称（客户端显示名，如 reality）（默认 reality）" in rendered
    assert "CDN 节点名称（客户端显示名，如 cdn）（默认 cdn）" in rendered
    assert (
        "订阅名称（客户端显示的订阅名，不带后缀，仅字母/数字/._-，如 EASY-X）"
        "（默认 EASY-X）" in rendered
    )
    assert "直接回车自动生成" in rendered
    assert "回源域名" not in rendered
    state = host.state_store.load_state()
    assert state.protocol is ProtocolId.REALITY_CLOUDFRONT
    assert state.direct_domain == "direct.example.com"
    assert state.cf_origin_domain == "direct.example.com"
    assert state.subscription_domain == "sub.example.com"
    assert state.cf_node_domain == "sub.example.com"
    assert state.direct_node_name == "reality"
    assert state.cf_node_prefix == "cdn"
    assert state.sub_download_name == "EASY-X"
    assert state.vps_public_ipv4 == "203.0.113.10"
    # 模式 3 改用 6 个固定 AWS 边缘域，安装时不再询问或默认生成第三方泛域名。
    assert "CDN 优选前缀" not in rendered
    assert state.subscription_config.cdn_edge_address is None
    generated_token = state.owner_token.reveal()
    assert TOKEN_VALUE_RE.match(generated_token) is not None
    payload = json.loads(out.getvalue())
    assert payload["subscription_urls"] == {
        "owner": f"https://sub.example.com/subscribe?token={generated_token}"
    }
    assert generated_token not in rendered
    # 凭据收齐后每完成一步就打印一行进度，而不是装完才一次性输出。
    prompts = io.written
    aws_index = next(
        index for index, message in enumerate(prompts) if "AWS Secret Access Key" in message
    )
    steps = [message for message in prompts[aws_index:] if message.startswith("已完成：")]
    assert steps[-1] == "已完成：安装状态保存\n"
    assert "已完成：TLS 证书签发\n" in steps
    # 服务器初始化阶段逐条报开始与完成，不再整段静默；该段最后仍是总结行。
    progress = [
        message for message in prompts[aws_index:] if message.startswith(("开始：", "已完成："))
    ]
    assert progress[:3] == [
        "开始：服务器初始化\n",
        "开始：配置时区与时间同步\n",
        "已完成：配置时区与时间同步\n",
    ]
    init_end = progress.index("已完成：服务器初始化\n")
    assert progress[init_end - 1] == "已完成：复核主机基线\n"
    assert progress[init_end + 1 : init_end + 5] == [
        "开始：系统依赖安装\n",
        "已完成：系统依赖安装\n",
        "已完成：AWS CLI v2 就绪（aws-cli/2.36.12）\n",
        "已完成：Cloudflare 区域校验\n",
    ]


def test_install_interactive_reality_accepts_mode_and_field_defaults(
    tmp_path: Path,
) -> None:
    """部署模式直接回车走默认 1（纯 Reality），域名/节点名/Token 也全取默认。"""
    host = _Host(tmp_path / "root")
    io = _FakeIO(
        tty=True,
        lines=[
            "2",  # 加速模式 bbr
            "2",  # SSH 端口：保持现状
            "",  # 部署模式：回车走默认 1 (reality)
            "1",  # 订阅部署：部署
            "example.com",  # cf_zone
            "",  # default direct_domain ("direct.example.com")
            "",  # default subscription_domain ("sub.example.com")
            "",  # default direct_node_name ("reality")
            "",  # default sub_download_name ("EASY-X")
            "",  # auto-generate owner_token
            "203.0.113.10",
            "1",  # 定时重启策略：每天凌晨 4 点（默认）
            "",  # 收尾菜单：默认稍后自己重启
        ],
        secrets=[_CF_TOKEN],
    )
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

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    max_mode = max(spec.mode_number for spec in TOPOLOGIES.values())
    assert f"部署模式（1-{max_mode}，默认 1）" in rendered
    assert "直连域名（一级子域名，如 direct.example.com）（默认 direct.example.com）" in rendered
    assert "默认 sub.example.com" in rendered
    assert "直连节点名称（客户端显示名，如 reality）（默认 reality）" in rendered
    assert (
        "订阅名称（客户端显示的订阅名，不带后缀，仅字母/数字/._-，如 EASY-X）"
        "（默认 EASY-X）" in rendered
    )
    assert "直接回车自动生成" in rendered
    # 纯 Reality 不问 CDN 节点域名/名称、优选前缀与 AWS 凭据。
    assert "CDN 节点域名" not in rendered
    assert "CDN 优选前缀" not in rendered
    assert "AWS Access Key ID" not in rendered
    state = host.state_store.load_state()
    assert state.protocol is ProtocolId.REALITY
    assert state.direct_domain == "direct.example.com"
    assert state.subscription_domain == "sub.example.com"
    assert state.direct_node_name == "reality"
    assert state.sub_download_name == "EASY-X"
    assert state.cf_node_domain is None
    assert state.cf_node_prefix is None
    assert state.subscription_config.cdn_edge_address is None
    generated_token = state.owner_token.reveal()
    assert TOKEN_VALUE_RE.match(generated_token) is not None
    assert json.loads(out.getvalue())["subscription_urls"] == {
        "owner": f"https://sub.example.com/subscribe?token={generated_token}"
    }
    assert generated_token not in rendered


def test_install_interactive_reality_cloudflare_accepts_subdomain_and_token_defaults(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    io = _FakeIO(
        tty=True,
        lines=[
            "2",  # 加速模式 bbr
            "2",  # SSH 端口：保持现状
            "4",  # 部署模式 reality-cloudflare
            "1",  # 订阅部署：部署
            "example.com",
            "",  # default direct_domain ("direct.example.com")
            "",  # default cf_node_domain ("node.example.com")
            "",  # default direct_node_name ("reality")
            "",  # default cf_node_prefix ("cdn")
            "",  # default sub_download_name ("EASY-X")
            "",  # auto-generate owner token
            "203.0.113.10",
            "1",  # 定时重启策略：每天凌晨 4 点（默认）
            "",  # 收尾菜单：默认稍后自己重启
        ],
        secrets=[_CF_TOKEN, ""],
    )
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

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert (
        "CDN 节点域名（一级子域名，如 node.example.com；部署订阅时订阅链接也用该域名）"
        "（默认 node.example.com）"
    ) in rendered
    state = host.state_store.load_state()
    assert state.protocol is ProtocolId.REALITY_CLOUDFLARE
    assert state.direct_domain == "direct.example.com"
    assert state.cf_node_domain == "node.example.com"
    assert state.direct_node_name == "reality"
    assert state.cf_node_prefix == "cdn"
    assert state.sub_download_name == "EASY-X"
    assert TOKEN_VALUE_RE.match(state.owner_token.reveal()) is not None


def test_install_interactive_accepts_multi_user_token_json(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    io = _FakeIO(
        tty=True,
        lines=[
            "2",  # 加速模式 bbr
            "2",  # SSH 端口：保持现状
            "4",  # 部署模式 reality-cloudflare
            "1",  # 订阅部署：部署
            "example.com",
            "",  # default direct_domain ("direct.example.com")
            "",  # default cf_node_domain ("node.example.com")
            "",  # default direct_node_name ("reality")
            "",  # default cf_node_prefix ("cdn")
            "",  # default sub_download_name ("EASY-X")
            '{"alice": "' + _OWNER_TOKEN + '", "alice": "' + _ALICE_TOKEN + '"}',  # 重复用户名
            "{",
            "",  # 空行结束未闭合的粘贴 -> 报错重来
            *json.dumps({"bob": _ALICE_TOKEN, "alice": _OWNER_TOKEN}, indent=2).splitlines(),
            "203.0.113.10",
            "1",  # 定时重启策略：每天凌晨 4 点（默认）
            "",  # 收尾菜单：默认稍后自己重启
        ],
        secrets=[_CF_TOKEN, ""],
    )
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

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "订阅访问密码含重复用户名" in rendered
    assert "订阅访问密码的 JSON 未闭合" in rendered
    assert "> " in rendered  # 多行粘贴使用续读提示
    state = host.state_store.load_state()
    assert set(state.subscription_config.allowed_tokens) == {"alice", "bob"}
    assert state.subscription_config.allowed_tokens["bob"].reveal() == _ALICE_TOKEN
    assert state.subscription_config.nodes == ()
    assert state.owner_token.reveal() == _OWNER_TOKEN  # 字典序最小用户名 alice 的 token
    shown_code, shown, shown_err = _run(["show", "--json"], host=host)
    assert shown_code == 0, shown_err
    assert set(json.loads(shown)["subscription_urls"]) == {"alice", "bob"}
    # 安装结束即披露与 show 一致的订阅链接，两个 Token 均只出现在各自的链接里。
    assert json.loads(out.getvalue())["subscription_urls"] == {
        "alice": f"https://node.example.com/subscribe?token={_OWNER_TOKEN}",
        "bob": f"https://node.example.com/subscribe?token={_ALICE_TOKEN}",
    }
    for secret in (_OWNER_TOKEN, _ALICE_TOKEN):
        assert secret not in err.getvalue()


def test_install_interactive_reprompts_when_the_token_table_has_an_invalid_username(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    io = _FakeIO(
        tty=True,
        lines=[
            "2",  # 加速模式 bbr
            "2",  # SSH 端口：保持现状
            "4",  # 部署模式 reality-cloudflare
            "1",  # 订阅部署：部署
            "example.com",
            "direct.example.com",
            "node.example.com",
            "direct-edge",
            "edge",
            "main",
            '{"bad user": "tokentoken123"}',  # 非法用户名 -> 报错重问，不能中止安装
            '{"alice": "' + _ALICE_TOKEN + '"}',
            "203.0.113.10",
            "1",  # 定时重启策略：每天凌晨 4 点（默认）
            "",  # 收尾菜单：默认稍后自己重启
        ],
        secrets=[_CF_TOKEN, ""],
    )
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

    assert code == 0, err.getvalue() or out.getvalue()
    assert "输入无效：" in "".join(io.written)
    state = host.state_store.load_state()
    assert state.subscription_config.allowed_tokens == {"alice": SecretStr(_ALICE_TOKEN)}


def test_install_interactive_rejects_trailing_comma_json_without_paste_prompt(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    io = _FakeIO(
        tty=True,
        lines=[
            "2",  # 加速模式 bbr
            "2",  # SSH 端口：保持现状
            "4",  # 部署模式 reality-cloudflare
            "1",  # 订阅部署：部署
            "example.com",
            "",  # default direct_domain ("direct.example.com")
            "",  # default cf_node_domain ("node.example.com")
            "",  # default direct_node_name ("reality")
            "",  # default cf_node_prefix ("cdn")
            "",  # default sub_download_name ("EASY-X")
            '{"alice": "' + _ALICE_TOKEN + '",}',  # 尾逗号：完整但畸形，不得当成未闭合
            _OWNER_TOKEN,
            "203.0.113.10",
            "1",  # 定时重启策略：每天凌晨 4 点（默认）
            "",  # 收尾菜单：默认稍后自己重启
        ],
        secrets=[_CF_TOKEN, ""],
    )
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

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "订阅访问密码解析失败" in rendered
    assert "JSON 未闭合" not in rendered
    assert host.state_store.load_state().subscription_config.allowed_tokens == {
        "owner": SecretStr(_OWNER_TOKEN)
    }


def _fresh_install_lines(acceleration_answer: str, *extra: str) -> list[str]:
    """Fresh-host answers: acceleration and SSH port come before deployment fields."""
    return [
        acceleration_answer,
        *extra,
        "",  # SSH 端口：默认迁到 22222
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
        "1",  # 定时重启策略：每天凌晨 4 点（默认）
        "",  # 收尾菜单：默认稍后自己重启
    ]


def test_install_interactive_acceleration_defaults_to_skyline(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    io = _FakeIO(tty=True, lines=_fresh_install_lines(""), secrets=[_CF_TOKEN, ""])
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

    assert code == 0, err.getvalue() or out.getvalue()
    assert "加速模式（1-3，默认 1）" in "".join(io.written)
    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.tcp_acceleration == "skyline"
    assert any(entry.startswith("skyline:") for entry in host.calls.entries)


def test_install_interactive_acceleration_accepts_bbr(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    io = _FakeIO(tty=True, lines=_fresh_install_lines("2"), secrets=[_CF_TOKEN, ""])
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

    assert code == 0, err.getvalue() or out.getvalue()
    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.tcp_acceleration == "bbr"
    assert "host.sysctl:True" in host.calls.entries
    assert not any(entry.startswith("skyline:") for entry in host.calls.entries)


def test_install_interactive_acceleration_rejects_unknown_and_accepts_no_acceleration(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    io = _FakeIO(tty=True, lines=_fresh_install_lines("9", "3"), secrets=[_CF_TOKEN, ""])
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

    assert code == 0, err.getvalue() or out.getvalue()
    assert "输入无效：请输入 1、2 或 3" in "".join(io.written)
    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.tcp_acceleration == "default"
    assert "host.sysctl:False" in host.calls.entries


def _init_answers(acceleration_answer: str, port_answer: str) -> list[str]:
    """`easy_x init` answers: acceleration mode first, then the SSH port question."""
    return [acceleration_answer, port_answer]


def test_init_interactive_migrates_the_ssh_port_by_default(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    io = _FakeIO(
        tty=True,
        lines=_init_answers("2", ""),  # bbr + 回车默认迁到 22222
        env={"SSH_CONNECTION": "10.0.0.9 5555 203.0.113.10 22"},
    )
    out = StringIO()
    err = StringIO()

    code = main(
        ["init", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.tcp_acceleration == "bbr"
    assert marker.ssh_port == 22222
    assert "host.ssh:22222" in host.calls.entries
    rendered = "".join(io.written)
    assert "SSH 端口选项（1-3）" in rendered
    # 会话来自内网地址 → 提示"经本机代理回连"，先别在裸会话里执行。
    assert "经本机代理或跳板回连" in rendered


def test_init_interactive_can_keep_the_current_port(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    io = _FakeIO(tty=True, lines=_init_answers("2", "2"))
    out = StringIO()
    err = StringIO()

    code = main(
        ["init", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.ssh_port is None
    # “保持现状”不该发起迁移，只允许幂等的撤销调用。
    assert not any(
        entry.startswith("host.ssh:") and entry != "host.ssh:restore"
        for entry in host.calls.entries
    )


def test_init_interactive_moves_the_port_on_an_initialized_host(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host, mode="bbr")
    before = host.state_store.load_host_init_marker()
    assert before is not None and before.ssh_port is None

    io = _FakeIO(tty=True, lines=["3", "22443", "3"])  # 手输 22443；收尾不动旧端口
    out = StringIO()
    err = StringIO()

    code = main(
        ["init"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    text = out.getvalue()
    assert code == 0, err.getvalue() or text
    # 迁移成功后必须告诉操作者另开终端验证，并说明不需要 apply。
    assert "SSH 端口已迁到 22443" in text
    assert "另开一个终端用 ssh -p 22443" in text
    assert "不需要再执行 apply" in text
    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.ssh_port == 22443
    assert marker.tcp_acceleration == "bbr"
    assert "host.ssh:22443" in host.calls.entries
    assert "host.fail2ban:22443" in host.calls.entries


def test_init_force_replays_the_host_baseline_on_an_initialized_host(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host, mode="bbr", ssh_port=22222)
    host.calls.entries.clear()

    io = _FakeIO(tty=True, lines=["1"])  # 迁到 22222，与标记端口一致
    out = StringIO()
    err = StringIO()

    code = main(
        ["init", "--force"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    text = out.getvalue()
    assert code == 0, err.getvalue() or text
    assert "服务器初始化已完成" in text
    # --force 必须真的重放整条基线，而不是只对一遍 SSH 端口。
    assert "host.apt" in host.calls.entries
    assert "host.sysctl:True" in host.calls.entries
    assert "host.verify" in host.calls.entries


def test_init_without_force_surfaces_baseline_drift(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host, mode="bbr", ssh_port=22222)
    host.host_init.verify_error = "sysctl 文件缺少 net.core.rmem_max = 16777216"

    io = _FakeIO(tty=True, lines=[""])  # 回车默认 22222，与标记端口一致
    out = StringIO()
    err = StringIO()

    code = main(
        ["init"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    text = out.getvalue()
    assert code == 0, err.getvalue() or text
    # 漂移不能再被默默咽下：要报出来，并且提示可执行的修复命令。
    assert "net.core.rmem_max = 16777216" in text
    assert "sudo easy_x init --force" in text


def test_init_repairs_a_lost_drop_in_without_moving_the_recorded_port(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host, mode="bbr", ssh_port=22222)
    # 上一轮中断/回滚：drop-in 丢了，sshd 退回基础镜像的 22。
    host.host_init.drop_in.unlink()
    host.runner.sshd_ports = (22,)

    io = _FakeIO(tty=True, lines=["2"])  # 保持现状：按标记里登记的端口修，不退回 22
    out = StringIO()
    err = StringIO()

    code = main(
        ["init"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    text = out.getvalue() + "".join(io.written)
    assert code == 0, err.getvalue() or text
    # 菜单要直接写明“保持现状”就是 22222，不能让人以为会退回 22。
    assert "保持现状（22222）" in text
    assert "SSH 端口已迁到 22222" in text
    assert host.host_init.drop_in.read_text(encoding="utf-8") == "Port 22222\n"
    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.ssh_port == 22222
    assert 22222 in host.runner.sshd_ports


def test_init_keeps_the_recorded_port_when_only_other_baseline_drifted(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host, mode="bbr", ssh_port=22222)
    # 基础镜像自带的 Port 22 让 sshd 同时监听两个；漂移来自 sysctl，不是端口。
    host.runner.sshd_ports = (22, 22222)
    host.host_init.verify_error = "sysctl 文件缺少 net.core.rmem_max = 16777216"

    io = _FakeIO(tty=True, lines=["2", "3"])  # 保持现状；收尾菜单不动旧端口
    out = StringIO()
    err = StringIO()

    code = main(
        ["init"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    text = out.getvalue()
    assert code == 0, err.getvalue() or text
    assert "net.core.rmem_max = 16777216" in text
    # 漂移与端口无关时不能动端口：min(current_ports) 会把已迁移的 22222 改回 22。
    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.ssh_port == 22222
    assert host.host_init.drop_in.read_text(encoding="utf-8") == "Port 22222\n"


def test_init_keeps_22_and_drops_the_port_an_interrupted_migration_wrote(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host, mode="bbr")  # 标记里没有端口
    # 中断在写 drop-in 与写标记之间：drop-in 已写、sshd 已在听，标记还是空的。
    host.host_init.drop_in.parent.mkdir(parents=True, exist_ok=True)
    host.host_init.drop_in.write_text("Port 22222\n", encoding="utf-8")
    host.runner.sshd_ports = (22, 22222)

    io = _FakeIO(tty=True, lines=["2"])  # 保持现状
    out = StringIO()
    err = StringIO()

    code = main(
        ["init"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    text = out.getvalue()
    assert code == 0, err.getvalue() or text
    # “保持现状”就是保持 22：撤掉上一轮中断留下的 22222 托管，标记留空。
    assert "保持现状（22；撤掉 easy_x 写的 22222）" in "".join(io.written)
    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.ssh_port is None
    assert not host.host_init.drop_in.exists()
    assert set(host.runner.sshd_ports) == {22}


def test_init_rewrites_a_drop_in_deleted_while_sshd_kept_the_port(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host, mode="bbr", ssh_port=22222)
    # 未 reload 时 sshd 仍持有 22222，但配置已丢：不修 drop-in 就永远停在漂移里。
    host.host_init.drop_in.unlink()
    host.runner.sshd_ports = (22,)
    host.runner.listen_ports.add(22222)
    host.runner.sshd_owned_ports.add(22222)

    io = _FakeIO(tty=True, lines=["2"])
    out = StringIO()
    err = StringIO()

    code = main(
        ["init"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    text = out.getvalue()
    # 旧 sshd 自己还握着 22222，不能报“已被本机其它服务监听”，也不能误报成“已迁”。
    assert code == 0, err.getvalue() or text
    assert "已被本机其它服务监听" not in err.getvalue() + text
    assert "SSH 端口配置已修复为 22222" in text
    assert host.host_init.drop_in.read_text(encoding="utf-8") == "Port 22222\n"
    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.ssh_port == 22222


def test_init_force_repairs_a_lost_drop_in(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host, mode="bbr", ssh_port=22222)
    host.host_init.drop_in.unlink()
    host.runner.sshd_ports = (22,)
    # 未 reload 的旧 sshd 还握着 22222：--force 重放也不能被“已被其它服务监听”挡住。
    host.runner.listen_ports.add(22222)
    host.runner.sshd_owned_ports.add(22222)

    io = _FakeIO(tty=True, lines=["2"])  # 选 2（回到已登记的 22222），验证 --force 回放路径
    out = StringIO()
    err = StringIO()

    code = main(
        ["init", "--force"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    text = out.getvalue()
    assert code == 0, err.getvalue() or text
    # --force 下“保持现状”就是按标记端口重放，菜单要直接写那个端口。
    assert "保持现状（22222）" in "".join(io.written)
    assert host.host_init.drop_in.read_text(encoding="utf-8") == "Port 22222\n"
    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.ssh_port == 22222
    io.assert_all_lines_consumed()


def test_init_interactive_rejects_reserved_privileged_and_busy_ports(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.runner.listen_ports.add(22000)
    io = _FakeIO(
        tty=True,
        lines=["2", "3", "3306", "3", "22", "3", "²", "3", "22000", "3", "22222"],
    )
    out = StringIO()
    err = StringIO()

    code = main(
        ["init", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "3306 是 easy_x 或常见服务占用的端口" in rendered
    assert "1024-65535" in rendered
    assert "22000 已被本机其它服务监听" in rendered
    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.ssh_port == 22222


def test_init_requires_a_terminal(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    code, out, _ = _run(["init", "--json"], host=host)
    assert code == 2
    assert "只支持交互运行" in json.loads(out)["error"]
    assert host.calls.entries == []


# 已初始化主机上安装：不再问加速模式，问答只剩部署字段。
_REALITY_CLOUDFLARE_FIELDS = [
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


def _seed_pending_reboot_and_stale_port(host: _Host) -> None:
    """Mark a pending reboot and a base image that still listens on 22."""
    host.paths.kernel_reboot_marker.parent.mkdir(parents=True, exist_ok=True)
    host.paths.kernel_reboot_marker.write_text("pending\n", encoding="utf-8")
    host.runner.sshd_ports = (22, 22222)
    host.firewall.seed_allowed_ports((22, 22222))


def test_install_offers_to_retire_the_old_port_and_reboot(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host, mode="bbr", ssh_port=22222)
    _seed_pending_reboot_and_stale_port(host)
    io = _FakeIO(tty=True, lines=[*_REALITY_CLOUDFLARE_FIELDS, "1"], secrets=[_CF_TOKEN, ""])
    out = StringIO()
    err = StringIO()

    code = main(
        ["install"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    text = out.getvalue() + "".join(io.written)
    assert code == 0, err.getvalue() or text
    assert "旧端口 22 仍可连" in text
    assert "已收掉旧端口：22" in text
    assert "firewall.deny:22" in host.calls.entries
    assert "runner:systemctl reboot -i" in host.calls.entries
    # 重启前必须给出新端口与逃生命令。
    assert "ssh -p 22222" in text
    assert "sudo ufw allow 22/tcp comment easy_x-managed" in text


def test_dying_reboot_offer_never_appends_a_second_json_document(tmp_path: Path) -> None:
    """收尾重启抛非 EasyXError 时 stdout 已有一份成功文档：再拼 {"error": …} 就是两份。"""
    host = _Host(tmp_path / "root")
    _init_host(host, mode="bbr", ssh_port=22222)
    _seed_pending_reboot_and_stale_port(host)
    host.runner.reboot_oserror = True
    # SSH 端口：保持现状（22222） / 收尾：立即重启（收掉旧端口后 systemctl reboot 抛 OSError）。
    io = _FakeIO(tty=True, lines=["2", "1"])
    out = StringIO()
    err = StringIO()

    code = main(
        ["init", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code != 0
    # 一份文档才可解析：追加第二份会让 json.loads 报 Extra data。
    assert json.loads(out.getvalue())["initialized"] is True
    assert "{" not in out.getvalue().split("}", 1)[1]
    assert "OSError" in err.getvalue()


def test_choose_grub_pc_keeps_the_absolute_path_the_listing_already_returned(
    tmp_path: Path,
) -> None:
    """`lsblk -p` 已经给出 /dev/vda：再拼一次前缀就是 /dev//dev/vda。"""
    host = _Host(tmp_path / "root")
    host.runner.lsblk_stdout = "/dev/vda 512110190592\n"
    io = _FakeIO(tty=True, lines=["2", "/dev/vda"])

    assert _choose_grub_pc(io, host.container) == "/dev/vda"

    shown = "".join(io.written)
    assert "本机磁盘：/dev/vda" in shown
    assert "/dev//dev/vda" not in shown


def test_install_keeps_the_old_port_when_the_operator_declines(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host, mode="bbr", ssh_port=22222)
    _seed_pending_reboot_and_stale_port(host)
    io = _FakeIO(tty=True, lines=[*_REALITY_CLOUDFLARE_FIELDS, "3"], secrets=[_CF_TOKEN, ""])
    out = StringIO()
    err = StringIO()

    code = main(
        ["install"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    assert "firewall.deny:22" not in host.calls.entries
    assert not any(entry.startswith("runner:systemctl reboot") for entry in host.calls.entries)


def test_install_always_offers_the_closing_reboot(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host, mode="bbr")  # 没有待重启标记，也没有旧端口
    io = _FakeIO(tty=True, lines=[*_REALITY_CLOUDFLARE_FIELDS, "1"], secrets=[_CF_TOKEN, ""])
    out = StringIO()
    err = StringIO()

    code = main(
        ["install"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    text = out.getvalue() + "".join(io.written)
    assert code == 0, err.getvalue() or text
    # 安装完成后重启是必做项，与是否待激活内核无关。
    assert "安装完成后需要重启一次" in text
    assert "runner:systemctl reboot -i" in host.calls.entries
    # systemd 接单后要十几秒才关机，提示必须说清楚，避免用户当卡住又重发一次 reboot。
    assert "10-20 秒才开始关机" in text
    assert not any(entry.startswith("firewall.deny") for entry in host.calls.entries)


def test_install_reports_a_reboot_systemd_never_queued(tmp_path: Path) -> None:
    """返回码 0 但作业队列里没有 shutdown：必须报错而不是静默当成功。"""
    host = _Host(tmp_path / "root")
    _init_host(host, mode="bbr")
    host.runner.reboot_jobs = ""
    io = _FakeIO(tty=True, lines=[*_REALITY_CLOUDFLARE_FIELDS, "1"], secrets=[_CF_TOKEN, ""])
    out = StringIO()
    err = StringIO()

    code = main(
        ["install"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 5, err.getvalue() or out.getvalue()
    assert "重启未生效" in err.getvalue()
    assert "sudo reboot" in err.getvalue()


def test_install_reports_the_systemd_reason_when_the_reboot_is_rejected(tmp_path: Path) -> None:
    """systemctl 拒绝重启时完整透出多行 stderr，避免只取末行丢掉根因。"""
    host = _Host(tmp_path / "root")
    _init_host(host, mode="bbr")
    host.runner.reboot_returncode = 1
    host.runner.reboot_stderr = (
        "Failed to start reboot.target: Unit reboot.target is masked.\n"
        "See system logs and 'systemctl status reboot.target' for details.\n"
    )
    io = _FakeIO(tty=True, lines=[*_REALITY_CLOUDFLARE_FIELDS, "1"], secrets=[_CF_TOKEN, ""])
    out = StringIO()
    err = StringIO()

    code = main(
        ["install"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 5, err.getvalue() or out.getvalue()
    assert "触发重启失败（退出码 1）" in err.getvalue()
    assert "Unit reboot.target is masked." in err.getvalue()
    assert "See system logs" in err.getvalue()


def test_install_treats_list_jobs_failure_as_shutdown_in_progress(tmp_path: Path) -> None:
    """触发重启后若 list-jobs 因关机 D-Bus 断开返回非零，应视为正在关机而非失败。"""
    host = _Host(tmp_path / "root")
    _init_host(host, mode="bbr")
    host.runner.reboot_jobs = ""
    host.runner.reboot_jobs_returncode = 1
    io = _FakeIO(tty=True, lines=[*_REALITY_CLOUDFLARE_FIELDS, "1"], secrets=[_CF_TOKEN, ""])
    out = StringIO()
    err = StringIO()

    code = main(
        ["install"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()


def test_install_resumes_an_interrupted_install_by_default(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    host.state_store.save_progress(
        replace(_progress(("ufw_rules",)), protocol=ProtocolId.REALITY_CLOUDFLARE)
    )
    io = _FakeIO(tty=True, lines=["", *_REALITY_CLOUDFLARE_FIELDS, ""], secrets=[_CF_TOKEN, ""])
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

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "检测到上次未完成的 reality-cloudflare 安装" in rendered
    assert "处理方式（1-3，默认 1）" in rendered
    assert "已回滚" not in rendered
    assert host.state_store.load_state().protocol is ProtocolId.REALITY_CLOUDFLARE
    assert not host.paths.install_progress_file.exists()
    io.assert_all_lines_consumed()


def test_install_can_clean_the_residue_before_reinstalling(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    host.state_store.save_progress(
        replace(_progress(("ufw_rules",)), protocol=ProtocolId.REALITY_CLOUDFLARE)
    )
    io = _FakeIO(tty=True, lines=["2", *_REALITY_CLOUDFLARE_FIELDS, ""], secrets=[_CF_TOKEN, ""])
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

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "已回滚：ufw_rules" in rendered
    assert "本机残留已清理，继续本次安装" in rendered
    assert "firewall.delete:443" in host.calls.entries
    assert host.paths.state_file.exists()
    io.assert_all_lines_consumed()


def test_install_residue_prompt_can_cancel_without_touching_anything(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    host.state_store.save_progress(
        replace(_progress(("ufw_rules",)), protocol=ProtocolId.REALITY_CLOUDFLARE)
    )
    io = _FakeIO(tty=True, lines=["3"], secrets=[_CF_TOKEN])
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

    assert code == 2
    assert "已取消安装（未做任何改动）" in json.loads(out.getvalue())["error"]
    assert not host.paths.state_file.exists()
    assert host.paths.install_progress_file.exists()


@pytest.mark.parametrize(
    ("answers", "expected_hour"),
    [(("2", "22"), 22), (("3",), None)],
    ids=["custom-hour", "no-timer"],
)
def test_install_asks_for_the_daily_reboot_schedule(
    tmp_path: Path, answers: tuple[str, ...], expected_hour: int | None
) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    io = _FakeIO(
        tty=True,
        lines=[*_REALITY_CLOUDFLARE_FIELDS[:-1], *answers, ""],
        secrets=[_CF_TOKEN, ""],
    )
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

    assert code == 0, err.getvalue() or out.getvalue()
    assert "重启策略（1-3，默认 1）" in "".join(io.written)
    state = host.state_store.load_state()
    assert state.scheduled_reboot_enabled is (expected_hour is not None)
    assert state.scheduled_reboot_hour == expected_hour
    if expected_hour is not None:
        assert any(entry.endswith("easy_x-reboot.timer") for entry in host.systemd.units)
    io.assert_all_lines_consumed()


def test_install_rejects_an_out_of_range_reboot_hour_and_reprompts(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    io = _FakeIO(
        tty=True,
        lines=[*_REALITY_CLOUDFLARE_FIELDS[:-1], "2", "24", "7", ""],
        secrets=[_CF_TOKEN, ""],
    )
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

    assert code == 0, err.getvalue() or out.getvalue()
    assert "小时必须是 0-23 之间的整数" in "".join(io.written)
    assert host.state_store.load_state().scheduled_reboot_hour == 7
    io.assert_all_lines_consumed()


def test_install_retries_the_zone_ssl_check_after_the_operator_fixes_it(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    host.cloudflare.ssl_mode_sequence = ["flexible", "strict"]
    io = _FakeIO(tty=True, lines=[*_REALITY_CLOUDFLARE_FIELDS, "", ""], secrets=[_CF_TOKEN, ""])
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

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "SSL 模式必须是 strict" in rendered
    assert "改好后按回车重试" in rendered
    assert host.calls.entries.count("cloudflare.zone_settings") == 2
    io.assert_all_lines_consumed()


def test_install_aborts_when_the_zone_stays_off_strict(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    host.cloudflare.ssl_mode_sequence = ["flexible", "flexible"]
    io = _FakeIO(tty=True, lines=[*_REALITY_CLOUDFLARE_FIELDS, ""], secrets=[_CF_TOKEN, ""])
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

    assert code == 4
    assert "SSL 模式必须是 strict" in json.loads(out.getvalue())["error"]
    assert not host.paths.state_file.exists()


def test_edit_sub_prompts_for_the_name_and_a_pasted_document(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    _seed_camouflage(host)
    io = _FakeIO(
        tty=True,
        lines=[
            "rotated",
            "direct-new",
            "direct-new",  # 与直连节点名重复 -> 报错重问
            "cdn-new",
            _subscription_document("extra"),
        ],
    )
    out = StringIO()
    err = StringIO()

    code = main(
        ["edit-sub", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "订阅名称" in rendered
    assert "直连节点名称" in rendered
    assert "CDN 节点名称" in rendered
    assert "CDN 节点名称不能与直连节点名称（direct-new）相同" in rendered
    assert "订阅配置 JSON" in rendered
    # 当前值只做参考：终端里不能回显任何用户 Token。
    assert _OWNER_TOKEN not in rendered
    assert _ALICE_TOKEN not in rendered
    state = host.state_store.load_state()
    assert state.sub_download_name == "rotated"
    assert state.direct_node_name == "direct-new"
    assert state.cf_node_prefix == "cdn-new"
    assert set(state.subscription_config.allowed_tokens) == {"alice"}
    assert [node.name for node in state.subscription_config.nodes] == ["extra"]
    assert json.loads(out.getvalue())["external_nodes"] == ["extra"]
    mihomo = (host.paths.user_subscriptions_dir / "alice" / "mihomo.yaml").read_text(
        encoding="utf-8"
    )
    assert "direct-new" in mihomo
    assert "cdn-new" in mihomo
    io.assert_all_lines_consumed()


def test_edit_sub_re_pastes_the_document_after_a_rejected_config(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    _seed_camouflage(host)
    io = _FakeIO(
        tty=True,
        lines=[
            "",  # 订阅名称：保留
            "",  # 直连节点名称：保留
            "",  # CDN 节点名称：保留
            _subscription_document("direct-edge"),  # 与本机直连节点重名 -> 校验失败
            _subscription_document("extra"),  # 重新粘贴
        ],
    )
    out = StringIO()
    err = StringIO()

    code = main(
        ["edit-sub", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    assert "订阅配置未通过校验" in "".join(io.written)
    state = host.state_store.load_state()
    assert [node.name for node in state.subscription_config.nodes] == ["extra"]
    io.assert_all_lines_consumed()


def test_edit_sub_re_pastes_a_document_without_allowed_tokens(tmp_path: Path) -> None:
    """少了 allowedTokens 也只重贴一次：不能以退出码 2 中断整轮问答。"""
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    _seed_camouflage(host)
    without_tokens = json.loads(_subscription_document("extra"))
    del without_tokens["allowedTokens"]
    io = _FakeIO(
        tty=True,
        lines=[
            "",  # 订阅名称：保留
            "",  # 直连节点名称：保留
            "",  # CDN 节点名称：保留
            json.dumps(without_tokens),  # 缺 allowedTokens -> 校验失败
            _subscription_document("extra"),  # 重新粘贴
        ],
    )
    out = StringIO()
    err = StringIO()

    code = main(
        ["edit-sub", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "订阅配置未通过校验" in rendered
    assert "allowedTokens" in rendered
    state = host.state_store.load_state()
    assert [node.name for node in state.subscription_config.nodes] == ["extra"]
    io.assert_all_lines_consumed()


def test_edit_sub_pure_reality_skips_cdn_node_name_prompt(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    install_io = _FakeIO(
        tty=True,
        lines=["1", "1", "example.com", "", "", "", "", "", "203.0.113.10", "1", ""],
        secrets=[_CF_TOKEN],
    )
    assert (
        main(
            ["install", "--json"],
            container=host.container,
            is_root=lambda: True,
            io=install_io,
            stdout=StringIO(),
            stderr=StringIO(),
        )
        == 0
    )
    io = _FakeIO(tty=True, lines=["", "my-direct", ""])
    out = StringIO()
    err = StringIO()

    code = main(
        ["edit-sub", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "直连节点名称" in rendered
    assert "CDN 节点名称" not in rendered
    state = host.state_store.load_state()
    assert state.direct_node_name == "my-direct"
    assert state.cf_node_prefix is None
    io.assert_all_lines_consumed()


def test_edit_sub_warns_about_node_name_collisions_before_the_json_prompt(
    tmp_path: Path,
) -> None:
    """重名只在 JSON 编辑前提示；本轮改完即通过，保留冲突则在写入时被硬拦。"""
    host = _Host(tmp_path / "root")
    state = _reality_cloudflare_state()
    # 改名前完全合法（不与现有机名或彼此冲突），改名后外部节点与 CDN 代理组名同时触发重名提示。
    colliding_node = replace(state.subscription_config.nodes[0], name="prefix-2")
    host.state_store.save_state(
        replace(
            state,
            subscription_config=replace(
                state.subscription_config,
                nodes=(colliding_node,),
                cdn_group_name="cdn-renamed",
            ),
        )
    )
    _seed_camouflage(host)
    io = _FakeIO(
        tty=True,
        lines=["", "cdn-renamed-自动选优", "prefix-2", _subscription_document("extra")],
    )
    out = StringIO()
    err = StringIO()

    code = main(
        ["edit-sub", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "当前外部聚合节点与本机节点或代理组重名（prefix-2）" in rendered
    assert "当前 CDN 代理组名（cdn-renamed-自动选优）与本机节点重名" in rendered
    # 提示必须出现在 JSON 问题之前，否则用户看不到就该决定怎么粘贴了。
    assert rendered.index("cdn-renamed-自动选优") < rendered.index("订阅配置 JSON（")
    config = host.state_store.load_state().subscription_config
    assert [node.name for node in config.nodes] == ["extra"]
    assert config.cdn_group_name is None
    io.assert_all_lines_consumed()


def test_edit_sub_allows_a_direct_node_named_after_the_default_group_of_a_custom_base(
    tmp_path: Path,
) -> None:
    """自定义 cdnGroupName 时，直连名与默认派生组名同名是合法的，不能被预检锁死。"""
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    _seed_camouflage(host)
    document = json.loads(_subscription_document("extra"))
    document["cdnGroupName"] = "MyCDN"
    io = _FakeIO(
        tty=True,
        lines=["", "edge-自动选优", "edge", json.dumps(document, ensure_ascii=False)],
    )
    out = StringIO()
    err = StringIO()

    code = main(
        ["edit-sub", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    config = host.state_store.load_state().subscription_config
    assert config.cdn_group_name == "MyCDN"
    mihomo = (host.paths.user_subscriptions_dir / "alice" / "mihomo.yaml").read_text(
        encoding="utf-8"
    )
    assert '    - name: "MyCDN-自动选优"' in mihomo
    assert "负载均衡" not in mihomo
    io.assert_all_lines_consumed()


def test_edit_sub_warns_when_an_external_node_collides_with_a_derived_group(
    tmp_path: Path,
) -> None:
    """改前缀后旧外部节点可能撞上新前缀的派生组名，JSON 编辑前应提示。"""
    host = _Host(tmp_path / "root")
    state = _reality_cloudflare_state()
    node = replace(state.subscription_config.nodes[0], name="new-自动选优")
    host.state_store.save_state(
        replace(state, subscription_config=replace(state.subscription_config, nodes=(node,)))
    )
    _seed_camouflage(host)
    io = _FakeIO(tty=True, lines=["", "", "new", _subscription_document("extra")])
    out = StringIO()
    err = StringIO()

    code = main(
        ["edit-sub", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    assert "本机节点或代理组重名（new-自动选优）" in "".join(io.written)
    io.assert_all_lines_consumed()


def test_edit_sub_reprompts_when_a_node_collides_with_a_derived_cdn_group(
    tmp_path: Path,
) -> None:
    """撞上 `<CDN 名称>-自动选优` 时应提示重贴，而不是抛 StateError 中止。"""
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    _seed_camouflage(host)
    io = _FakeIO(
        tty=True,
        lines=[
            "",
            "",
            "edge",
            _subscription_document("edge-自动选优"),
            _subscription_document("extra"),
        ],
    )
    out = StringIO()
    err = StringIO()

    code = main(
        ["edit-sub", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "订阅配置未通过校验" in rendered
    assert "collides with a local node: edge-自动选优" in rendered
    config = host.state_store.load_state().subscription_config
    assert [node.name for node in config.nodes] == ["extra"]
    io.assert_all_lines_consumed()


def test_edit_sub_requires_a_config_file_without_a_terminal(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.state_store.save_state(_reality_cloudflare_state())
    code, out, _ = _run(["edit-sub", "--json"], host=host)
    assert code == 2
    assert "--config-file" in json.loads(out)["error"]


def test_purge_cloud_asks_for_the_scope_then_the_zone(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.cloudflare.records = (
        DnsRecord(
            id="rec-1",
            record_type="A",
            name="node.example.com",
            content="203.0.113.10",
            proxied=True,
            ttl=1,
            comment="easy_x-managed",
        ),
    )
    io = _FakeIO(
        tty=True,
        lines=["", "example.com", ""],
        env={"EASY_X_CF_TOKEN": _CF_TOKEN},
    )
    out = StringIO()
    err = StringIO()

    code = main(
        ["purge-cloud", "--yes", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "清理范围：" in rendered
    assert "Zone 根域名（如 example.com）" in rendered
    assert "cloudflare.verify" in host.calls.entries
    assert json.loads(out.getvalue())["deleted"] == ["cloudflare:dns:node.example.com"]
    io.assert_all_lines_consumed()


def test_purge_cloud_can_cover_every_zone_the_token_sees(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    host.cloudflare.records = (
        DnsRecord(
            id="rec-1",
            record_type="A",
            name="node.example.com",
            content="203.0.113.10",
            proxied=True,
            ttl=1,
            comment="easy_x-managed",
        ),
    )
    io = _FakeIO(tty=True, lines=["2"], env={"EASY_X_CF_TOKEN": _CF_TOKEN})
    out = StringIO()
    err = StringIO()

    code = main(
        ["purge-cloud", "--yes", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 0, err.getvalue() or out.getvalue()
    assert "cloudflare.list_zones" in host.calls.entries
    assert "cloudflare.verify" not in host.calls.entries
    assert json.loads(out.getvalue())["deleted"] == ["cloudflare:dns:node.example.com"]
    io.assert_all_lines_consumed()


def test_purge_cloud_rejects_all_together_with_a_zone(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    io = _FakeIO(tty=True, lines=[], env={"EASY_X_CF_TOKEN": _CF_TOKEN})
    out = StringIO()
    err = StringIO()

    code = main(
        ["purge-cloud", "--all", "--zone", "example.com", "--yes", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 2
    assert "--all" in json.loads(out.getvalue())["error"]


def test_install_reality_cloudflare_skips_cdn_edge_prefix_prompt(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    io = _FakeIO(tty=True, lines=[*_REALITY_CLOUDFLARE_FIELDS, ""], secrets=[_CF_TOKEN, ""])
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

    assert code == 0, err.getvalue() or out.getvalue()
    assert "CDN 优选前缀" not in "".join(io.written)
    assert host.state_store.load_state().subscription_config.cdn_edge_address is None
    io.assert_all_lines_consumed()


def test_install_reality_cloudfront_skips_cdn_edge_prefix_prompt(
    tmp_path: Path,
) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    io = _FakeIO(
        tty=True,
        lines=[
            "3",  # reality-cloudfront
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
            "",
            "",
        ],
        secrets=[_CF_TOKEN, _AWS_SECRET],
    )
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

    assert code == 0, err.getvalue() or out.getvalue()
    assert "CDN 优选前缀" not in "".join(io.written)
    assert host.state_store.load_state().subscription_config.cdn_edge_address is None
    io.assert_all_lines_consumed()


def test_install_reprompts_a_cdn_node_name_colliding_with_a_fixed_edge_name(
    tmp_path: Path,
) -> None:
    """直连名占用了 <prefix>-<边缘域>：安装交互层就报错重问，不必等到工作流。"""
    host = _Host(tmp_path / "root")
    _init_host(host)
    io = _FakeIO(
        tty=True,
        lines=[
            "4",  # reality-cloudflare
            "1",  # 订阅部署：部署
            "example.com",
            "direct.example.com",
            "node.example.com",
            "edge-Visa-SG",  # 直连名占用了 edge-Visa-SG
            "edge",  # 与上面的直连名冲突 -> 报错重问
            "edge2",
            "main",
            _OWNER_TOKEN,
            "203.0.113.10",
            "",
            "",
        ],
        secrets=[_CF_TOKEN],
    )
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

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "直连节点名称（edge-Visa-SG）不能占用 CDN 节点名称（edge）" in rendered
    assert host.state_store.load_state().cf_node_prefix == "edge2"
    io.assert_all_lines_consumed()


def test_install_reprompts_a_cdn_node_name_colliding_with_a_derived_group_name(
    tmp_path: Path,
) -> None:
    """直连名占用了 <前缀>-自动选优：安装问答当场报错重问。"""
    host = _Host(tmp_path / "root")
    _init_host(host)
    io = _FakeIO(
        tty=True,
        lines=[
            "4",  # reality-cloudflare
            "1",  # 订阅部署：部署
            "example.com",
            "direct.example.com",
            "node.example.com",
            "cdn-自动选优",  # 直连名撞上默认派生组名
            "cdn",  # 与上面的直连名冲突 -> 报错重问
            "cdn2",
            "main",
            _OWNER_TOKEN,
            "203.0.113.10",
            "",
            "",
        ],
        secrets=[_CF_TOKEN],
    )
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

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "直连节点名称（cdn-自动选优）不能占用 CDN 代理组名称" in rendered
    assert host.state_store.load_state().cf_node_prefix == "cdn2"
    io.assert_all_lines_consumed()


def test_purge_cloud_needs_a_scope_without_a_terminal_or_flags(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    io = _FakeIO(tty=False, env={"EASY_X_CF_TOKEN": _CF_TOKEN})
    out = StringIO()
    err = StringIO()

    code = main(
        ["purge-cloud", "--yes", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    assert code == 2
    assert "purge-cloud 需要 --zone 或 --all" in json.loads(out.getvalue())["error"]
    assert host.calls.entries == []


# 不部署订阅：确认后跳过订阅名称/访问密码，模式 1 连订阅域名都不问。
_NO_SUBSCRIPTION_ANSWERS: list[tuple[ProtocolId, list[str], list[str]]] = [
    # 模式 1：根域名 → 直连域名 → 直连节点名 → IPv4 → 定时重启 → 收尾菜单。
    (ProtocolId.REALITY, ["1", "2", "example.com", "", "", "203.0.113.10", "1", ""], [_CF_TOKEN]),
    # 模式 2（纯 CloudFlare）：根域名 → CDN 节点域名 → CDN 节点名 → IPv4 → 定时重启 → 收尾菜单。
    (
        ProtocolId.CLOUDFLARE,
        ["2", "2", "example.com", "", "", "203.0.113.10", "1", ""],
        [_CF_TOKEN],
    ),
    # 模式 3：订阅域名仍在（兼作 CloudFront 节点域名），不再问订阅名、密码与优选前缀。
    (
        ProtocolId.REALITY_CLOUDFRONT,
        ["3", "2", "example.com", "", "", "", "", "203.0.113.10", _AWS_KEY, "1", ""],
        [_CF_TOKEN, _AWS_SECRET],
    ),
    # 模式 4：不问订阅域名、订阅名称与访问密码。
    (
        ProtocolId.REALITY_CLOUDFLARE,
        ["4", "2", "example.com", "", "", "", "", "203.0.113.10", "1", ""],
        [_CF_TOKEN],
    ),
]


@pytest.mark.parametrize(("protocol", "answers", "secrets"), _NO_SUBSCRIPTION_ANSWERS)
def test_install_without_subscription_prints_only_node_links(
    tmp_path: Path, protocol: ProtocolId, answers: list[str], secrets: list[str]
) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    host.http.subscribe_closed = True
    io = _FakeIO(tty=True, lines=answers, secrets=secrets)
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

    assert code == 0, err.getvalue() or out.getvalue()
    rendered = "".join(io.written)
    assert "订阅名称" not in rendered
    assert "订阅访问密码" not in rendered
    # 全模式均不再询问 CDN 优选前缀。
    assert "CDN 优选前缀" not in rendered
    # 模式 3 的订阅域名兼作 CloudFront 节点域名，其余模式均不问订阅域名。
    assert ("订阅域名" in rendered) is (protocol is ProtocolId.REALITY_CLOUDFRONT)
    state = host.state_store.load_state()
    assert state.protocol is protocol
    assert state.deploy_subscription is False
    assert state.subscription_domain == (
        "sub.example.com" if protocol is ProtocolId.REALITY_CLOUDFRONT else None
    )
    caddyfile = host.paths.caddy_config.read_text(encoding="utf-8")
    assert "@easy_x_sub" not in caddyfile
    assert "/subscribe" not in caddyfile
    payload = json.loads(out.getvalue())
    assert payload["subscription_urls"] == {}
    # `node_uris` 是按用户映射：每个用户一到两条本机节点链接。
    assert set(payload["node_uris"]) == {"owner"}
    assert len(payload["node_uris"]["owner"]) == (
        1 if protocol in {ProtocolId.REALITY, ProtocolId.CLOUDFLARE} else 2
    )
    io.assert_all_lines_consumed()


def test_without_subscription_skips_the_subscription_site_and_certificate(
    tmp_path: Path,
) -> None:
    """模式 1 不部署订阅：不建订阅域名 DNS、不签第二张证书，show 只给节点。"""
    host = _Host(tmp_path / "root")
    _init_host(host)
    # 订阅端点从未渲染过：本机验收必须探到 404，而不是 Token 鉴权的 403。
    host.http.subscribe_closed = True
    answers = ["1", "2", "example.com", "", "", "203.0.113.10", "1", ""]
    io = _FakeIO(tty=True, lines=answers, secrets=[_CF_TOKEN])

    code = main(
        ["install", "--json"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=StringIO(),
        stderr=StringIO(),
    )

    assert code == 0
    upserts = [entry for entry in host.calls.entries if entry.startswith("cloudflare.upsert:")]
    assert upserts == ["cloudflare.upsert:direct.example.com"]
    issued = [entry for entry in host.calls.entries if entry.startswith("certbot.issue:")]
    assert issued == [f"certbot.issue:{CERTBOT_LINEAGE_DIRECT}"]
    show_code, show_out, show_err = _run(["show"], host=host)
    assert show_code == 0, show_err
    assert "订阅（" not in show_out
    assert "订阅：未部署" in show_out
    assert show_out.count("节点（owner）：") == 1
    apply_code, apply_out, apply_err = _run(["apply"], host=host)
    assert apply_code == 0, apply_err
    assert "本地配置已更新（未部署订阅）" in apply_out
    assert not host.paths.user_subscriptions_dir.exists()

    cloud_code, cloud_out, cloud_err = _run(
        ["apply-cloud"], host=host, env={"EASY_X_CF_TOKEN": _CF_TOKEN}
    )
    assert cloud_code == 0, cloud_err
    assert "直连域名：direct.example.com" in cloud_out
    assert "订阅域名" not in cloud_out
    assert "None" not in cloud_out

    # 交互式 edit-sub 在提问之前就拒绝：不能先让用户录完再报错。
    edit_io = _FakeIO(tty=True)
    interactive_err = StringIO()
    interactive_code = main(
        ["edit-sub"],
        container=host.container,
        is_root=lambda: True,
        io=edit_io,
        stdout=StringIO(),
        stderr=interactive_err,
    )
    assert interactive_code == 4
    assert "未部署订阅" in interactive_err.getvalue()
    assert edit_io.written == []

    config = tmp_path / "subscription.json"
    config.write_text(
        json.dumps({"allowedTokens": {"bob": "bob-token-12345"}, "nodes": []}), encoding="utf-8"
    )
    edit_code, edit_out, _ = _run(["edit-sub", "--config-file", str(config), "--json"], host=host)
    assert edit_code == 4
    assert "未部署订阅" in json.loads(edit_out)["error"]


def test_init_accepts_a_port_the_old_sshd_still_holds(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host, mode="bbr", ssh_port=22222)
    # drop-in 丢了、配置退回 22，但旧 sshd 进程还握着 22222 的 socket。
    host.host_init.drop_in.unlink()
    host.runner.sshd_ports = (22,)
    host.runner.listen_ports.update({22, 22222})
    host.runner.sshd_owned_ports.update({22, 22222})

    io = _FakeIO(tty=True, lines=["3", "22222"])
    out = StringIO()
    err = StringIO()
    code = main(
        ["init"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    text = out.getvalue() + "".join(io.written)
    assert code == 0, err.getvalue() or text
    # sshd 自己的旧 socket 不能算“其它服务”，否则手输同一端口会被无理由拒掉。
    assert "已被本机其它服务监听" not in text
    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.ssh_port == 22222


def test_init_clears_a_managed_port_comment_left_without_a_record(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host, mode="bbr")  # 标记里没有端口
    # 上一轮撤到一半：drop-in 没了，主配置里还留着 easy_x 注释掉的 Port 22。
    sshd_config = host.host_init.sshd_config
    sshd_config.parent.mkdir(parents=True, exist_ok=True)
    sshd_config.write_text("#Port 22  # easy_x-managed\n", encoding="utf-8")

    io = _FakeIO(tty=True, lines=["2"])  # 保持现状：回到 22
    out = StringIO()
    err = StringIO()
    code = main(
        ["init"],
        container=host.container,
        is_root=lambda: True,
        io=io,
        stdout=out,
        stderr=err,
    )

    text = out.getvalue()
    assert code == 0, err.getvalue() or text
    # 漂移检测按布尔用：猜不出“登记端口”也必须能就地修，而不是报“无需变更”。
    assert "已撤销 easy_x 的 SSH 端口托管" in text
    assert sshd_config.read_text(encoding="utf-8") == "Port 22\n"
    marker = host.state_store.load_host_init_marker()
    assert marker is not None
    assert marker.ssh_port is None
