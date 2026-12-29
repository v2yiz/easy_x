"""Pure validation functions for every value that crosses an external boundary."""

import ipaddress
import re
from collections.abc import Collection, Mapping, Sequence
from typing import Literal

from easy_x.domain.cdn_edges import cdn_auto_group_name, fixed_cdn_endpoints
from easy_x.domain.constants import (
    NODE_FP_RE,
    PRIVATE_IPV4_CIDRS,
    REALITY_PUBLIC_KEY_RE,
    REALITY_SHORT_ID_RE,
    RESERVED_NODE_NAMES,
    SUB_DOWNLOAD_NAME_RE,
    TCP_ACCELERATION_MODES,
    TOKEN_USERNAME_RE,
    TOKEN_VALUE_RE,
    UUID_RE,
    VLESS_PATH_RE,
)
from easy_x.domain.errors import EasyXError, StateError, ValidationError
from easy_x.domain.models import (
    ExternalNode,
    SecretStr,
    SubscriptionConfig,
    VlessRealityNode,
    VlessXhttpNode,
)
from easy_x.domain.topology import CdnProvider

_SUBSCRIPTION_KEYS: frozenset[str] = frozenset(
    {"allowedTokens", "nodes", "cdnEdgeAddress", "cdnGroupName"}
)

_REALITY_NODE_KEYS: frozenset[str] = frozenset(
    {
        "type",
        "name",
        "host",
        "port",
        "security",
        "network",
        "uuid",
        "sni",
        "pbk",
        "sid",
        "fp",
        "supportX25519Mlkem768",
        "udp",
        "optional",
    }
)

_XHTTP_NODE_KEYS: frozenset[str] = frozenset(
    {
        "type",
        "name",
        "host",
        "port",
        "security",
        "network",
        "uuid",
        "sni",
        "path",
        "mode",
        "fp",
        "xhttpUplinkHttpMethod",
        "xhttpNoGrpcHeader",
        "udp",
        "optional",
    }
)

_XHTTP_MODES_TYPED: dict[str, Literal["stream-up", "packet-up"]] = {
    "stream-up": "stream-up",
    "packet-up": "packet-up",
}
_XHTTP_METHODS_TYPED: dict[str, Literal["POST", "GET"]] = {"POST": "POST", "GET": "GET"}

_PRIVATE_NETWORKS: tuple[ipaddress.IPv4Network, ...] = tuple(
    ipaddress.IPv4Network(cidr) for cidr in PRIVATE_IPV4_CIDRS
)

_RESERVED_NODE_NAMES_LOWER: frozenset[str] = frozenset(name.lower() for name in RESERVED_NODE_NAMES)
_HEADER_SECRET_RE = re.compile(r"^[A-Za-z0-9._~+/=-]{1,256}\Z")
_VLESS_PATH_MAX_LENGTH = 128
_LOCAL_NODE_NAME_MAX_LENGTH = 64
_FORBIDDEN_HOST_LABELS: tuple[str, ...] = ("localhost", "localdomain")


def reject_unknown_keys(
    raw: Mapping[str, object],
    allowed: Collection[str],
    label: str,
    *,
    error: type[EasyXError] = ValidationError,
) -> None:
    """Reject every key outside ``allowed`` before any value is decoded."""
    unknown = sorted(str(key) for key in set(raw) - set(allowed))
    if unknown:
        raise error(f"{label} has unknown keys: {unknown}")


def parse_int(raw: Mapping[str, object], key: str, *, label: str) -> int:
    """Read one integer document field, refusing booleans and non-integers."""
    value = raw.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise StateError(f"{label} {key} 必须是整数")
    return value


def parse_bool(raw: Mapping[str, object], key: str, *, label: str) -> bool:
    """Read one boolean document field, refusing integers and missing keys."""
    value = raw.get(key)
    if not isinstance(value, bool):
        raise StateError(f"{label} {key} 必须是布尔值")
    return value


def validate_tcp_acceleration(value: str) -> str:
    """Accept only the acceleration modes the host workflows can act on."""
    if value not in TCP_ACCELERATION_MODES:
        raise ValidationError(f"tcp_acceleration must be one of {sorted(TCP_ACCELERATION_MODES)}")
    return value


def validate_header_secret(value: str) -> str:
    """Keep the origin header value inside the charset the Caddy CEL literal can hold."""
    if _HEADER_SECRET_RE.fullmatch(value) is None:
        raise ValidationError(
            "origin_header_secret must be 1..256 characters of [A-Za-z0-9._~+/=-]"
        )
    return value


def validate_subscription_domain_conflict(
    *,
    subscription_domain: str | None,
    cf_origin_domain: str | None,
    direct_domain: str | None,
) -> None:
    """Reject a subscription CNAME that would collide with an existing A record.

    ``direct_domain == cf_origin_domain`` stays legal: both roles share the single
    origin A record and the certificate lineage is de-duplicated.
    """
    if subscription_domain is None:
        return
    for label, other in (
        ("回源域名", cf_origin_domain),
        ("直连域名", direct_domain),
    ):
        if other is not None and subscription_domain == other:
            raise ValidationError(f"订阅域名与{label}不能相同")


def matches_domain_scope(name: str, domains: Collection[str]) -> bool:
    """Whether a DNS name equals one of the scoped domains or is a subdomain of it."""
    candidate = name.lower().rstrip(".")
    for domain in domains:
        base = domain.lower().rstrip(".")
        if candidate == base or candidate.endswith("." + base):
            return True
    return False


def validate_hostname_labels(
    labels: Sequence[str], *, field_name: str, allow_underscore: bool = False
) -> None:
    """Assert every dotted label is a short, ASCII, hyphen-safe LDH string."""
    for label in labels:
        if not 1 <= len(label) <= 63:
            raise ValidationError(f"{field_name} has an empty or over-long label")
        if label[0] == "-" or label[-1] == "-":
            raise ValidationError(f"{field_name} labels must not start or end with '-'")
        legal = all(
            character.isascii()
            and (character.isalnum() or character == "-" or (allow_underscore and character == "_"))
            for character in label
        )
        if not legal:
            raise ValidationError(f"{field_name} contains an illegal character")


def _is_ipv4_form_label(label: str) -> bool:
    """Whether one label is written the way an obfuscated IPv4 literal is."""
    return label.isdigit() or label.lower().startswith("0x")


def validate_fqdn(value: str, *, field_name: str = "domain", allow_underscore: bool = False) -> str:
    """Return a normalised lowercase hostname, rejecting literals and decorations."""
    if not isinstance(value, str):
        raise ValidationError(f"{field_name} must be a string")
    candidate = value.strip().lower()
    if allow_underscore:
        candidate = candidate.rstrip(".")
    if not 1 <= len(candidate) <= 253:
        raise ValidationError(f"{field_name} must be 1..253 characters")
    if not all(character.isascii() for character in candidate):
        raise ValidationError(f"{field_name} must be an ASCII hostname")
    if any(character in "*:/?#@ \t" for character in candidate):
        raise ValidationError(f"{field_name} must be a bare hostname")
    labels = candidate.split(".")
    if len(labels) < 2:
        raise ValidationError(f"{field_name} must have at least two labels")
    validate_hostname_labels(labels, field_name=field_name, allow_underscore=allow_underscore)
    if all(_is_ipv4_form_label(label) for label in labels):
        raise ValidationError(f"{field_name} must not be an IP literal")
    return candidate


def validate_local_node_name(value: str, *, field_name: str = "node_name") -> str:
    """Reject empty, over-long, unprintable or reserved proxy group/node names."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field_name} 不能为空")
    trimmed = value.strip()
    if len(trimmed) > _LOCAL_NODE_NAME_MAX_LENGTH:
        raise ValidationError(f"{field_name} 不能超过 {_LOCAL_NODE_NAME_MAX_LENGTH} 个字符")
    if _has_control_characters(trimmed):
        raise ValidationError(f"{field_name} 不能包含控制字符")
    if trimmed.upper() in RESERVED_NODE_NAMES:
        raise ValidationError(f"{field_name} 不能使用保留名称 {trimmed}")
    return trimmed


def validate_local_node_conflict(
    *,
    direct_node_name: str | None,
    cf_node_prefix: str | None,
    cdn_provider: CdnProvider,
    check_group_names: bool = True,
) -> None:
    """Reject a CDN node name that collides with the direct node or its fixed edge pool.

    ``check_group_names=False`` 用于编辑交互：组名取决于后面粘贴的 cdnGroupName，
    交给 ``validate_subscription_config`` 按最终基名判定，避免把合法配置锁死。
    """
    if direct_node_name is None or cf_node_prefix is None:
        return
    if direct_node_name.lower() == cf_node_prefix.lower():
        raise ValidationError(f"CDN 节点名称不能与直连节点名称（{cf_node_prefix}）相同")
    if cdn_provider != "none" and direct_node_name.lower() in {
        name.lower() for name, _domain in fixed_cdn_endpoints(cf_node_prefix, cdn_provider)
    }:
        raise ValidationError(
            f"直连节点名称（{direct_node_name}）不能占用 CDN 节点名称（{cf_node_prefix}）"
            "下的固定边缘域节点名，请修改直连节点名称或换一个 CDN 节点名称"
        )
    if check_group_names and cdn_provider != "none":
        group_name = cdn_auto_group_name(cf_node_prefix, None)
        if direct_node_name.lower() == group_name.lower():
            raise ValidationError(
                f"直连节点名称（{direct_node_name}）不能占用 CDN 代理组名称（{group_name}）"
            )


def validate_ipv4(value: str, *, field_name: str = "ipv4") -> str:
    """Return the canonical dotted-quad form of an IPv4 address."""
    if not isinstance(value, str):
        raise ValidationError(f"{field_name} must be a string")
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError as exc:
        raise ValidationError(f"{field_name} is not a valid IPv4 address") from exc


def validate_uuid(value: str) -> str:
    """Return a lowercase canonical UUID."""
    if not isinstance(value, str) or not UUID_RE.match(value):
        raise ValidationError("uuid is invalid")
    return value.lower()


def validate_vless_path(value: str) -> str:
    """Return a VLESS HTTP path: leading slash, no trailing slash, no specials."""
    if not isinstance(value, str) or not 2 <= len(value) <= _VLESS_PATH_MAX_LENGTH:
        raise ValidationError("vless path is invalid or has an unsupported length")
    if VLESS_PATH_RE.match(value) is None:
        raise ValidationError("vless path is invalid")
    # Caddy 匹配 path 前会规范化请求路径：含空段（//）或 . / .. 段会让路径匹配失效。
    if any(segment in {"", ".", ".."} for segment in value.split("/")[1:]):
        raise ValidationError("vless path must not contain empty, '.' or '..' segments")
    return value


def validate_short_id(value: str) -> str:
    """Return a lowercase Reality short id made of whole hex byte pairs."""
    if not isinstance(value, str) or not REALITY_SHORT_ID_RE.match(value):
        raise ValidationError("reality short id is invalid")
    return value.lower()


def validate_sub_download_name(value: str) -> str:
    """Return a subscription download name that is safe as a URL path segment."""
    if not isinstance(value, str) or value in {".", ".."} or not SUB_DOWNLOAD_NAME_RE.match(value):
        raise ValidationError("subscription download name is invalid")
    return value


def validate_token_value(value: str, *, field_name: str = "token") -> SecretStr:
    """Return a trimmed access token wrapped in SecretStr; errors never echo the value."""
    if not isinstance(value, str):
        raise ValidationError(f"{field_name} must be a string")
    candidate = value.strip()
    if not TOKEN_VALUE_RE.match(candidate):
        raise ValidationError(f"{field_name} is invalid")
    return SecretStr(candidate)


def validate_allowed_tokens(raw: Mapping[str, object]) -> dict[str, SecretStr]:
    """Validate the subscription token table, rejecting case-insensitive duplicates."""
    if not isinstance(raw, Mapping) or not raw:
        raise ValidationError("allowedTokens must be a non-empty object")
    tokens: dict[str, SecretStr] = {}
    seen_usernames: set[str] = set()
    seen_values: set[str] = set()
    for username, value in raw.items():
        if not isinstance(username, str) or not isinstance(value, str):
            raise ValidationError("allowedTokens keys and values must be strings")
        candidate = _canonical_username(username, label="allowedTokens")
        secret = validate_token_value(value, field_name=f"allowedTokens token for {candidate}")
        lowered_username = candidate.lower()
        lowered_value = secret.reveal().lower()
        if lowered_username in seen_usernames:
            raise ValidationError("allowedTokens contains duplicate usernames")
        if lowered_value in seen_values:
            raise ValidationError("allowedTokens contains duplicate token values")
        seen_usernames.add(lowered_username)
        seen_values.add(lowered_value)
        tokens[candidate] = secret
    return tokens


def validate_user_vless_uuids(raw: Mapping[str, object]) -> dict[str, str]:
    """Validate the per-user VLESS UUID table, rejecting duplicates on both axes.

    Keys are usernames from the same charset as ``allowedTokens`` (trimmed and
    case-insensitively unique); values are canonical lowercase UUIDs that must
    all differ from each other. Errors never echo the offending UUID.
    """
    if not isinstance(raw, Mapping):
        raise ValidationError("user_vless_uuids must be an object")
    uuids: dict[str, str] = {}
    seen_usernames: set[str] = set()
    seen_values: set[str] = set()
    for username, value in raw.items():
        candidate = _canonical_username(username, label="user_vless_uuids")
        if not isinstance(value, str):
            raise ValidationError("user_vless_uuids values must be strings")
        uuid = validate_uuid(value)
        if candidate.lower() in seen_usernames:
            raise ValidationError("user_vless_uuids contains duplicate usernames")
        if uuid in seen_values:
            raise ValidationError("user_vless_uuids contains duplicate uuid values")
        seen_usernames.add(candidate.lower())
        seen_values.add(uuid)
        uuids[candidate] = uuid
    return uuids


def validate_subscription_config(
    raw: Mapping[str, object],
    local_node_names: Collection[str] = (),
    *,
    cdn_group_forbidden_names: Collection[str] = (),
    cdn_node_prefix: str | None = None,
) -> SubscriptionConfig:
    """Validate an external subscription document and build its immutable model."""
    if not isinstance(raw, Mapping):
        raise ValidationError("subscription config must be an object")
    reject_unknown_keys(raw, _SUBSCRIPTION_KEYS, "subscription config")
    if "allowedTokens" not in raw:
        raise ValidationError("subscription config requires allowedTokens")
    tokens_raw = raw["allowedTokens"]
    if not isinstance(tokens_raw, Mapping):
        raise ValidationError("allowedTokens must be an object")
    allowed_tokens = validate_allowed_tokens(tokens_raw)
    nodes_raw = raw.get("nodes", [])
    if not isinstance(nodes_raw, list):
        raise ValidationError("nodes must be a list")
    cdn_edge_address: str | None = None
    if raw.get("cdnEdgeAddress") is not None:
        address = raw["cdnEdgeAddress"]
        if not isinstance(address, str):
            raise ValidationError("cdnEdgeAddress must be a string")
        cdn_edge_address = validate_fqdn(address, field_name="cdnEdgeAddress")
    cdn_group_name: str | None = None
    if raw.get("cdnGroupName") is not None:
        group_name = raw["cdnGroupName"]
        if not isinstance(group_name, str):
            raise ValidationError("cdnGroupName must be a string")
        cdn_group_name = validate_local_node_name(group_name, field_name="cdnGroupName")
    # 组名是渲染时才拼出来的 <CDN 名称>-自动选优，重名校验得按它算。
    derived_group = (
        cdn_auto_group_name(cdn_node_prefix, cdn_group_name)
        if cdn_node_prefix is not None
        else None
    )
    forbidden_lower = {name.lower() for name in cdn_group_forbidden_names}
    if derived_group is not None and derived_group.lower() in forbidden_lower:
        raise ValidationError(f"CDN proxy group name collides with a local node: {derived_group}")
    reserved_names = _RESERVED_NODE_NAMES_LOWER
    local_names = {name.lower() for name in local_node_names}
    if derived_group is not None:
        local_names.add(derived_group.lower())
    seen_names: set[str] = set()
    nodes: list[ExternalNode] = []
    for index, entry in enumerate(nodes_raw):
        if not isinstance(entry, Mapping):
            raise ValidationError(f"nodes[{index}] must be an object")
        node_type = entry.get("type")
        node: ExternalNode | None = None
        if node_type == "vless":
            security = entry.get("security")
            network = entry.get("network")
            allowed_keys: frozenset[str] | None = None
            if security == "reality" and network == "tcp":
                allowed_keys = _REALITY_NODE_KEYS
            if security == "tls" and network == "xhttp":
                allowed_keys = _XHTTP_NODE_KEYS
            if allowed_keys is None:
                raise ValidationError("vless node must be reality/tcp or tls/xhttp")
            reject_unknown_keys(entry, allowed_keys, "vless node")
            name = _node_str(entry, "name")
            host = _node_str(entry, "host")
            if ":" in host:
                raise ValidationError("node host must not be an IPv6 literal")
            if len(host) > 253:
                raise ValidationError("node host must be at most 253 characters")
            host_labels = host.split(".")
            if len(host_labels) < 2:
                raise ValidationError(
                    "node host must be a dotted IPv4 address or a multi-label domain"
                )
            validate_hostname_labels(host_labels, field_name="node host")
            lowered_host = host.lower()
            if any(
                lowered_host == local or lowered_host.endswith("." + local)
                for local in _FORBIDDEN_HOST_LABELS
            ):
                raise ValidationError("node host must not be a local hostname")
            if all(_is_ipv4_form_label(label) for label in host_labels):
                if len(host_labels) != 4 or any(
                    len(label) > 1 and label[0] == "0" for label in host_labels
                ):
                    raise ValidationError("node host must be a standard dotted IPv4 address")
                try:
                    ipaddress.IPv4Address(host)
                except ValueError:
                    raise ValidationError("node host is not a valid IPv4 address") from None
                if is_ssrf_private_ipv4(host):
                    raise ValidationError(
                        "node host must not be a private or reserved IPv4 address"
                    )
            port = entry.get("port", 443)
            if isinstance(port, bool) or not isinstance(port, int):
                raise ValidationError("node field must be an integer: port")
            if not 1 <= port <= 65535:
                raise ValidationError("node port must be 1..65535")
            uuid = validate_uuid(_node_str(entry, "uuid"))
            sni = validate_fqdn(_node_str(entry, "sni"), field_name="sni")
            fingerprint_raw = _node_optional_str(entry, "fp")
            if fingerprint_raw is None:
                fingerprint = "chrome"
            elif NODE_FP_RE.match(fingerprint_raw) is None:
                raise ValidationError("node field fp is invalid")
            else:
                fingerprint = fingerprint_raw
            udp = _node_bool(entry, "udp", default=True)
            optional = _node_bool(entry, "optional", default=False)
            if security == "reality":
                pbk = _node_str(entry, "pbk")
                if REALITY_PUBLIC_KEY_RE.match(pbk) is None:
                    raise ValidationError("node field pbk is not a valid reality public key")
                node = VlessRealityNode(
                    name=name,
                    host=host,
                    uuid=uuid,
                    sni=sni,
                    pbk=pbk,
                    sid=validate_short_id(_node_str(entry, "sid")),
                    port=port,
                    fp=fingerprint,
                    support_x25519_mlkem768=_node_bool(
                        entry, "supportX25519Mlkem768", default=True
                    ),
                    udp=udp,
                    optional=optional,
                )
            else:
                mode = _XHTTP_MODES_TYPED.get(_node_optional_str(entry, "mode") or "stream-up")
                if mode is None:
                    raise ValidationError("xhttp mode must be 'stream-up' or 'packet-up'")
                method = _XHTTP_METHODS_TYPED.get(
                    _node_optional_str(entry, "xhttpUplinkHttpMethod") or "POST"
                )
                if method is None:
                    raise ValidationError("xhttpUplinkHttpMethod must be 'POST' or 'GET'")
                node = VlessXhttpNode(
                    name=name,
                    host=host,
                    uuid=uuid,
                    sni=sni,
                    path=validate_vless_path(_node_str(entry, "path")),
                    port=port,
                    mode=mode,
                    fp=fingerprint,
                    xhttp_uplink_http_method=method,
                    xhttp_no_grpc_header=_node_bool(entry, "xhttpNoGrpcHeader", default=False),
                    udp=udp,
                    optional=optional,
                )
        if node is None:
            raise ValidationError(f"nodes[{index}] type must be 'vless'")
        lowered_name = node.name.lower()
        if len(node.name) > _LOCAL_NODE_NAME_MAX_LENGTH:
            raise ValidationError(f"nodes[{index}] name must be at most 64 characters")
        if lowered_name in reserved_names:
            raise ValidationError(f"nodes[{index}] name is reserved: {node.name}")
        if lowered_name in local_names:
            raise ValidationError(f"nodes[{index}] name collides with a local node: {node.name}")
        if lowered_name in seen_names:
            raise ValidationError(f"nodes[{index}] name is duplicated: {node.name}")
        seen_names.add(lowered_name)
        nodes.append(node)
    return SubscriptionConfig(
        allowed_tokens=allowed_tokens,
        nodes=tuple(nodes),
        cdn_edge_address=cdn_edge_address,
        cdn_group_name=cdn_group_name,
    )


def is_ssrf_private_ipv4(ip: str) -> bool:
    """Return True when the address falls into any private or reserved SSRF range."""
    address = ipaddress.IPv4Address(validate_ipv4(ip))
    return any(address in network for network in _PRIVATE_NETWORKS)


def _canonical_username(username: object, *, label: str) -> str:
    """Trim one username key and reject anything outside ``TOKEN_USERNAME_RE``."""
    if not isinstance(username, str):
        raise ValidationError(f"{label} username must be a string")
    candidate = username.strip()
    if candidate in {"", ".", ".."} or not TOKEN_USERNAME_RE.match(candidate):
        raise ValidationError(f"{label} contains an invalid username")
    return candidate


def _node_str(raw: Mapping[str, object], key: str) -> str:
    if key not in raw:
        raise ValidationError(f"node requires key: {key}")
    value = raw[key]
    if not isinstance(value, str):
        raise ValidationError(f"node field must be a string: {key}")
    candidate = value.strip()
    if not candidate or _has_control_characters(candidate):
        raise ValidationError(f"node field must be printable text: {key}")
    return candidate


def _node_optional_str(raw: Mapping[str, object], key: str) -> str | None:
    value = raw.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"node field must be a non-empty string: {key}")
    candidate = value.strip()
    if _has_control_characters(candidate):
        raise ValidationError(f"node field must be printable text: {key}")
    return candidate


def _node_bool(raw: Mapping[str, object], key: str, *, default: bool) -> bool:
    value = raw.get(key, default)
    if not isinstance(value, bool):
        raise ValidationError(f"node field must be a boolean: {key}")
    return value


def _has_control_characters(value: str) -> bool:
    """Whether the text carries a C0 control byte or DEL."""
    return any(ord(character) < 0x20 or ord(character) == 0x7F for character in value)
