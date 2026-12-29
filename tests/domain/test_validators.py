"""Tests split from test_phase1_contracts.py."""

import pytest

from easy_x.domain.cdn_edges import cdn_auto_group_name, fixed_cdn_endpoints
from easy_x.domain.constants import (
    PRIVATE_IPV4_CIDRS,
)
from easy_x.domain.errors import ConfigError, ValidationError
from easy_x.domain.models import (
    VlessRealityNode,
    VlessXhttpNode,
)
from easy_x.domain.validators import (
    is_ssrf_private_ipv4,
    validate_allowed_tokens,
    validate_fqdn,
    validate_ipv4,
    validate_local_node_conflict,
    validate_short_id,
    validate_sub_download_name,
    validate_subscription_config,
    validate_subscription_domain_conflict,
    validate_token_value,
    validate_user_vless_uuids,
    validate_uuid,
    validate_vless_path,
)
from tests.domain.support import (
    _TOKEN_ALICE,
    _UUID_REALITY,
    _UUID_XHTTP,
    _subscription_payload,
    _subscription_with_node,
)


def test_validate_subscription_config_accepts_all_node_kinds() -> None:
    config = validate_subscription_config(_subscription_payload())
    assert list(config.allowed_tokens) == ["alice"]
    assert config.allowed_tokens["alice"].reveal() == _TOKEN_ALICE
    assert config.cdn_edge_address == "edge.example.com"
    assert [type(node) for node in config.nodes] == [VlessRealityNode, VlessXhttpNode]


def test_validate_subscription_config_allows_absent_cdn_edge_address() -> None:
    payload = _subscription_payload()
    del payload["cdnEdgeAddress"]
    assert validate_subscription_config(payload).cdn_edge_address is None


def test_validate_subscription_config_rejects_unknown_config_key() -> None:
    payload = _subscription_payload()
    payload["bogus"] = 1
    with pytest.raises(ValidationError):
        validate_subscription_config(payload)


def test_validate_subscription_config_rejects_missing_tokens() -> None:
    payload = _subscription_payload()
    del payload["allowedTokens"]
    with pytest.raises(ValidationError):
        validate_subscription_config(payload)


@pytest.mark.parametrize("bad_tokens", [{}, {"alice": ""}, {"alice": "short"}])
def test_validate_allowed_tokens_rejects_bad_tables(bad_tokens: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        validate_allowed_tokens(bad_tokens)


def test_validate_allowed_tokens_trims_inputs() -> None:
    tokens = validate_allowed_tokens({" alice ": f" {_TOKEN_ALICE} "})
    assert list(tokens) == ["alice"]
    assert tokens["alice"].reveal() == _TOKEN_ALICE


def test_validate_allowed_tokens_rejects_case_insensitive_duplicates() -> None:
    with pytest.raises(ValidationError):
        validate_allowed_tokens({"alice": _TOKEN_ALICE, "Alice": "token-bob-99"})
    with pytest.raises(ValidationError):
        validate_allowed_tokens({"alice": _TOKEN_ALICE, "bob": _TOKEN_ALICE.upper()})


def test_validate_allowed_tokens_error_hides_token_value() -> None:
    with pytest.raises(ValidationError) as excinfo:
        validate_allowed_tokens({"alice": "bad token!"})
    assert "bad token!" not in str(excinfo.value)


def test_validate_subscription_config_rejects_reserved_node_name() -> None:
    config, node = _subscription_with_node(0)
    node["name"] = "proxy"
    with pytest.raises(ValidationError):
        validate_subscription_config(config)


def test_validate_subscription_config_rejects_local_node_name_collision() -> None:
    with pytest.raises(ValidationError):
        validate_subscription_config(_subscription_payload(), local_node_names=("xhttp-node",))


def test_validate_subscription_config_rejects_duplicate_node_names() -> None:
    config, node = _subscription_with_node(1)
    node["name"] = "reality-node"
    with pytest.raises(ValidationError):
        validate_subscription_config(config)


def test_validate_subscription_config_rejects_bad_cdn_edge_address() -> None:
    payload = _subscription_payload()
    payload["cdnEdgeAddress"] = "not a host"
    with pytest.raises(ValidationError):
        validate_subscription_config(payload)


@pytest.mark.parametrize(
    ("node_index", "key", "value"),
    [
        (0, "uuid", "not-a-uuid"),
        (0, "sid", "zz"),
        (0, "security", "tls"),
        (0, "bogus", 1),
        (0, "port", True),
        (0, "port", "443"),
        (0, "port", 0),
        (0, "port", 65536),
        (1, "mode", "packet-down"),
        (1, "xhttpUplinkHttpMethod", "PUT"),
        (1, "path", "edge"),
    ],
)
def test_validate_subscription_config_rejects_bad_nodes(
    node_index: int, key: str, value: object
) -> None:
    config, node = _subscription_with_node(node_index)
    node[key] = value
    with pytest.raises(ValidationError):
        validate_subscription_config(config)


def test_validate_subscription_config_defaults_node_port() -> None:
    config, node = _subscription_with_node(0)
    del node["port"]
    assert validate_subscription_config(config).nodes[0].port == 443


@pytest.mark.parametrize("host", ["2001:db8::1", "::1"])
def test_validate_subscription_config_rejects_ipv6_node_host(host: str) -> None:
    for index in (0, 1):
        config, node = _subscription_with_node(index)
        node["host"] = host
        with pytest.raises(ValidationError):
            validate_subscription_config(config)


@pytest.mark.parametrize(
    "host",
    ["bad_host.example.com", "bad host.example.com", "999.1.1.1", "-bad.example.com", ""],
)
def test_validate_subscription_config_rejects_bad_node_host(host: str) -> None:
    for index in (0, 1):
        config, node = _subscription_with_node(index)
        node["host"] = host
        with pytest.raises(ValidationError):
            validate_subscription_config(config)


def test_validate_subscription_config_rejects_ssrf_node_hosts() -> None:
    bad_hosts = (
        "127.0.0.1",
        "10.0.0.1",
        "localhost",
        "2130706433",
        "127.1",
        "0x7f.0.0.1",
        "0177.0.0.1",
    )
    for bad in bad_hosts:
        config, node = _subscription_with_node(0)
        node["host"] = bad
        with pytest.raises(ValidationError):
            validate_subscription_config(config)


@pytest.mark.parametrize("host", ["203.0.113.10", "node.example.com"])
def test_validate_subscription_config_accepts_node_host_forms(host: str) -> None:
    config, node = _subscription_with_node(0)
    node["host"] = host
    reality = validate_subscription_config(config).nodes[0]
    assert isinstance(reality, VlessRealityNode)
    assert reality.host == host


@pytest.mark.parametrize(
    ("value", "expected"),
    [("Example.COM", "example.com"), (" node.example.com ", "node.example.com")],
)
def test_validate_fqdn_normalises(value: str, expected: str) -> None:
    assert validate_fqdn(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "localhost",
        "1.2.3.4",
        "*.example.com",
        "http://example.com",
        "exa mple.com",
        ".example.com",
        "-bad.example.com",
        "example..com",
    ],
)
def test_validate_fqdn_rejects(value: str) -> None:
    with pytest.raises(ValidationError):
        validate_fqdn(value)


def test_validate_ipv4_normalises_and_rejects() -> None:
    assert validate_ipv4("203.0.113.10") == "203.0.113.10"
    for value in ("256.0.0.1", "1.2.3", "::1", ""):
        with pytest.raises(ValidationError):
            validate_ipv4(value)


def test_validate_uuid_lowercases_and_rejects() -> None:
    assert validate_uuid(_UUID_REALITY.upper()) == _UUID_REALITY
    with pytest.raises(ValidationError):
        validate_uuid("not-a-uuid")


def test_validate_vless_path_accepts_and_rejects() -> None:
    assert validate_vless_path("/edge") == "/edge"
    with pytest.raises(ValidationError):
        validate_vless_path("edge")


def test_validate_short_id_lowercases_and_rejects() -> None:
    assert validate_short_id("AB") == "ab"
    for value in ("abc", "zz", ""):
        with pytest.raises(ValidationError):
            validate_short_id(value)


def test_validate_sub_download_name_accepts_and_rejects() -> None:
    assert validate_sub_download_name("main") == "main"
    for value in (".", "..", "bad name", ""):
        with pytest.raises(ValidationError):
            validate_sub_download_name(value)


def test_validate_token_value_trims_and_rejects() -> None:
    assert validate_token_value(f" {_TOKEN_ALICE} ").reveal() == _TOKEN_ALICE
    for value in ("short", "bad token"):
        with pytest.raises(ValidationError):
            validate_token_value(value)


def test_validate_token_value_error_hides_value() -> None:
    with pytest.raises(ValidationError) as excinfo:
        validate_token_value("bad token!")
    assert "bad token!" not in str(excinfo.value)


@pytest.mark.parametrize(
    "ip",
    [
        "0.1.2.3",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.1.1",
        "172.16.5.4",
        "192.0.0.5",
        "192.168.1.1",
        "198.18.0.1",
        "224.0.0.1",
        "240.0.0.1",
    ],
)
def test_is_ssrf_private_ipv4_blocks_every_reserved_range(ip: str) -> None:
    assert is_ssrf_private_ipv4(ip) is True


@pytest.mark.parametrize("ip", ["203.0.113.10", "8.8.8.8", "1.1.1.1"])
def test_is_ssrf_private_ipv4_allows_public_addresses(ip: str) -> None:
    assert is_ssrf_private_ipv4(ip) is False


def test_private_ipv4_cidrs_cover_every_blocked_address() -> None:
    assert len(PRIVATE_IPV4_CIDRS) == 12
    assert is_ssrf_private_ipv4("192.88.99.1") is True
    with pytest.raises(ValidationError):
        is_ssrf_private_ipv4("not-an-ip")


def test_subscription_domain_conflict_rejects_cname_collisions_only() -> None:
    with pytest.raises(ValidationError):
        validate_subscription_domain_conflict(
            subscription_domain="same.example.com",
            cf_origin_domain="same.example.com",
            direct_domain=None,
        )
    with pytest.raises(ValidationError):
        validate_subscription_domain_conflict(
            subscription_domain="same.example.com",
            cf_origin_domain="origin.example.com",
            direct_domain="same.example.com",
        )
    # direct == origin shares the single origin A record and stays legal.
    validate_subscription_domain_conflict(
        subscription_domain="sub.example.com",
        cf_origin_domain="edge.example.com",
        direct_domain="edge.example.com",
    )


@pytest.mark.parametrize(
    "value",
    [
        "/edge\n",
        "/edge/",
        "/edge extra",
        '/edge"x',
        "/edge\\x",
        "/edge#x",
        "/edge?x",
        "/",
        "",
    ],
)
def test_validate_vless_path_rejects_trailing_slash_specials_and_newlines(value: str) -> None:
    with pytest.raises(ValidationError):
        validate_vless_path(value)


@pytest.mark.parametrize("value", ["//ws", "/a//b", "/a/../b", "/a/./b", "/a/.", "/a/.."])
def test_validate_vless_path_rejects_empty_dot_and_parent_segments(value: str) -> None:
    # Caddy 匹配 path 前会规范化请求路径：这些段会让代理流量无法命中 @easy_x_vless。
    with pytest.raises(ValidationError, match="segments"):
        validate_vless_path(value)


def test_validate_subscription_config_rejects_a_malformed_fingerprint() -> None:
    for fingerprint in ("bad fp", "x" * 65, "chr(1)"):
        config, node = _subscription_with_node(0)
        node["fp"] = fingerprint
        with pytest.raises(ValidationError, match="fp"):
            validate_subscription_config(config)


def test_validate_vless_path_enforces_the_length_window() -> None:
    assert validate_vless_path("/" + "a" * 127) == "/" + "a" * 127
    with pytest.raises(ValidationError):
        validate_vless_path("/" + "a" * 128)


@pytest.mark.parametrize(
    "value",
    ["/edge\n", "127.0.0.1\n", "main\n", "ab\n"],
)
def test_anchored_messages_reject_a_trailing_newline(value: str) -> None:
    validators = (
        validate_vless_path,
        validate_ipv4,
        validate_sub_download_name,
        validate_short_id,
    )
    for validator in validators:
        with pytest.raises(ValidationError):
            validator(value)


def test_validate_local_node_conflict_is_case_insensitive_for_both_cdn_providers() -> None:
    with pytest.raises(ValidationError):
        validate_local_node_conflict(
            direct_node_name="Edge", cf_node_prefix="edge", cdn_provider="cloudfront"
        )
    with pytest.raises(ValidationError):
        validate_local_node_conflict(
            direct_node_name="edge-static",
            cf_node_prefix="edge",
            cdn_provider="cloudfront",
        )
    with pytest.raises(ValidationError):
        validate_local_node_conflict(
            direct_node_name="edge-visa-sg",
            cf_node_prefix="edge",
            cdn_provider="cloudflare",
        )
    with pytest.raises(ValidationError):
        validate_local_node_conflict(
            direct_node_name="edge-自动选优",
            cf_node_prefix="edge",
            cdn_provider="cloudfront",
        )


def test_validate_subscription_config_allows_a_group_base_matching_a_node_name() -> None:
    # 组名是 <基名>-自动选优：基名与本机节点同名并不构成重名。
    payload = _subscription_payload()
    payload["cdnGroupName"] = "direct-node"
    config = validate_subscription_config(
        payload,
        ("direct-node",),
        cdn_group_forbidden_names=("direct-node",),
        cdn_node_prefix="edge",
    )
    assert config.cdn_group_name == "direct-node"


def test_fixed_cdn_endpoints_rejects_none_provider() -> None:
    with pytest.raises(ConfigError):
        fixed_cdn_endpoints("edge", "none")


@pytest.mark.parametrize(
    ("custom", "expected"),
    [
        (None, "edge-自动选优"),
        ("", "edge-自动选优"),
        ("自动", "edge-自动选优"),
        ("自动选优", "edge-自动选优"),
        ("🇺🇸AWS-自动", "🇺🇸AWS-自动选优"),
        ("🇺🇸AWS-自动选优", "🇺🇸AWS-自动选优"),
        ("🇺🇸AWS-Auto", "🇺🇸AWS-自动选优"),
        ("我的 CDN", "我的 CDN-自动选优"),
        ("🇺🇸AWS-自动选优-自动", "🇺🇸AWS-自动选优"),
        ("---自动", "edge-自动选优"),
        (" 自动 ", "edge-自动选优"),
        ("AUTO", "edge-自动选优"),
        ("MyAuto", "MyAuto-自动选优"),
    ],
)
def test_cdn_auto_group_name_inherits_the_cdn_name_and_normalizes_type_keywords(
    custom: str | None, expected: str
) -> None:
    assert cdn_auto_group_name("edge", custom) == expected


def test_cdn_auto_group_name_normalizes_a_prefix_that_carries_a_type_suffix() -> None:
    assert cdn_auto_group_name("CF-自动", None) == "CF-自动选优"
    # 自定义基名被剥空后回退前缀，前缀也要继续归一化。
    assert cdn_auto_group_name("CF-自动", "自动") == "CF-自动选优"
    # 尾随分隔符先裁掉，不会拼出 CF---自动选优。
    assert cdn_auto_group_name("CF-自动-", None) == "CF-自动选优"
    assert cdn_auto_group_name("edge", "---") == "edge-自动选优"


@pytest.mark.parametrize(
    "prefix",
    ["自动-auto", "auto-自动", "自动选优-auto", "自动-"],
)
def test_cdn_auto_group_name_terminates_on_multi_keyword_prefixes(prefix: str) -> None:
    # 多个类型关键词互剥会回到已处理过的状态：必须收手而不是循环。
    auto = cdn_auto_group_name(prefix, None)
    assert auto.endswith("-自动选优")
    assert "--" not in auto


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ({}, {}),
        ({"alice": _UUID_REALITY}, {"alice": _UUID_REALITY}),
        ({"alice": _UUID_REALITY.upper()}, {"alice": _UUID_REALITY}),
        ({" alice ": _UUID_REALITY}, {"alice": _UUID_REALITY}),
        (
            {"alice": _UUID_REALITY, "bob_2": _UUID_XHTTP},
            {"alice": _UUID_REALITY, "bob_2": _UUID_XHTTP},
        ),
    ],
    ids=["empty-pending", "single-user", "lowercases-uuid", "trims-username", "two-users"],
)
def test_validate_user_vless_uuids_accepts(
    raw: dict[str, object], expected: dict[str, str]
) -> None:
    assert validate_user_vless_uuids(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        {"alice": _UUID_REALITY, "Alice": _UUID_XHTTP},
        {"alice": _UUID_REALITY, "bob": _UUID_REALITY},
        {"alice": _UUID_REALITY.upper(), "bob": _UUID_REALITY},
        {"alice": "not-a-uuid"},
        {"alice": ""},
        {"alice": 7},
        {"alice": None},
        {"": _UUID_REALITY},
        {".": _UUID_REALITY},
        {"..": _UUID_REALITY},
        {"bad name": _UUID_REALITY},
        {"alice>evil": _UUID_REALITY},
        {"用户": _UUID_REALITY},
        {"x" * 65: _UUID_REALITY},
        {7: _UUID_REALITY},
    ],
    ids=[
        "duplicate-username-case",
        "duplicate-uuid",
        "duplicate-uuid-after-lowercasing",
        "malformed-uuid",
        "empty-uuid",
        "non-string-uuid-int",
        "non-string-uuid-none",
        "empty-username",
        "dot-username",
        "dotdot-username",
        "space-in-username",
        "gt-in-username",
        "non-ascii-username",
        "too-long-username",
        "non-string-username",
    ],
)
def test_validate_user_vless_uuids_rejects(raw: dict[object, object]) -> None:
    with pytest.raises(ValidationError):
        validate_user_vless_uuids(raw)


@pytest.mark.parametrize("raw", [[], ["alice", _UUID_REALITY], "alice", None, 7])
def test_validate_user_vless_uuids_rejects_a_non_mapping(raw: object) -> None:
    with pytest.raises(ValidationError, match="user_vless_uuids must be an object"):
        validate_user_vless_uuids(raw)  # type: ignore[arg-type]


def test_validate_user_vless_uuids_errors_never_echo_a_uuid() -> None:
    with pytest.raises(ValidationError) as bad:
        validate_user_vless_uuids({"alice": "not-a-uuid-value-1234"})
    assert "not-a-uuid-value-1234" not in str(bad.value)
    with pytest.raises(ValidationError) as duplicated:
        validate_user_vless_uuids({"alice": _UUID_REALITY, "bob": _UUID_REALITY})
    assert _UUID_REALITY not in str(duplicated.value)
