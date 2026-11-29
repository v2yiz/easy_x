"""Immutable domain models: credential wrapper, external nodes, subscription config, state."""

import hmac
from collections.abc import Callable, Mapping
from dataclasses import dataclass, fields
from types import MappingProxyType
from typing import Literal

from easy_x.domain.constants import (
    INSTALL_PROGRESS_SCHEMA_VERSION,
    STATE_SCHEMA_VERSION,
    TOKEN_VALUE_RE,
)
from easy_x.domain.errors import StateError, ValidationError
from easy_x.domain.topology import ProtocolId, get_topology, required_state_fields

_MASK = "***"
_OMIT = object()


def _document_value(value: object, *, include_secrets: bool) -> object:
    """Encode one persisted field, using a sentinel for values the schema omits."""
    if isinstance(value, SubscriptionConfig):
        return value.to_json_dict(include_secrets=include_secrets)
    if isinstance(value, SecretStr):
        return value.reveal() if include_secrets else _MASK
    if isinstance(value, ProtocolId):
        return value.value
    return _OMIT if value is None else value


class SecretStr:
    """Credential wrapper whose textual representations never expose the value."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        if not isinstance(value, str):
            raise TypeError("SecretStr requires a str value")
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __str__(self) -> str:
        return _MASK

    def __repr__(self) -> str:
        return _MASK

    def __format__(self, format_spec: str) -> str:
        return _MASK

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SecretStr):
            return NotImplemented
        return hmac.compare_digest(self._value.encode("utf-8"), other._value.encode("utf-8"))

    def __hash__(self) -> int:
        return hash(self._value)


@dataclass(frozen=True)
class VlessRealityNode:
    """External VLESS Reality over TCP node."""

    name: str
    host: str
    uuid: str
    sni: str
    pbk: str
    sid: str
    port: int = 443
    fp: str = "chrome"
    support_x25519_mlkem768: bool = True
    udp: bool = True
    optional: bool = False

    def to_json_dict(self, *, include_secrets: bool = True) -> dict[str, object]:
        return {
            "type": "vless",
            "name": self.name,
            "host": self.host,
            "port": self.port,
            "security": "reality",
            "network": "tcp",
            "uuid": self.uuid,
            "sni": self.sni,
            "pbk": self.pbk,
            "sid": self.sid,
            "fp": self.fp,
            "supportX25519Mlkem768": self.support_x25519_mlkem768,
            "udp": self.udp,
            "optional": self.optional,
        }


@dataclass(frozen=True)
class VlessXhttpNode:
    """External VLESS TLS over XHTTP node."""

    name: str
    host: str
    uuid: str
    sni: str
    path: str
    port: int = 443
    mode: Literal["stream-up", "packet-up"] = "stream-up"
    fp: str = "chrome"
    xhttp_uplink_http_method: Literal["POST", "GET"] = "POST"
    xhttp_no_grpc_header: bool = False
    udp: bool = True
    optional: bool = False

    def to_json_dict(self, *, include_secrets: bool = True) -> dict[str, object]:
        return {
            "type": "vless",
            "name": self.name,
            "host": self.host,
            "port": self.port,
            "security": "tls",
            "network": "xhttp",
            "uuid": self.uuid,
            "sni": self.sni,
            "path": self.path,
            "mode": self.mode,
            "fp": self.fp,
            "xhttpUplinkHttpMethod": self.xhttp_uplink_http_method,
            "xhttpNoGrpcHeader": self.xhttp_no_grpc_header,
            "udp": self.udp,
            "optional": self.optional,
        }


@dataclass(frozen=True)
class MieruNode:
    """External mieru node; its password is always a SecretStr."""

    name: str
    host: str
    username: str
    password: SecretStr
    port: int | None = None
    port_range: str | None = None
    transport: Literal["TCP"] = "TCP"
    multiplexing: Literal[
        "MULTIPLEXING_OFF", "MULTIPLEXING_LOW", "MULTIPLEXING_MIDDLE", "MULTIPLEXING_HIGH"
    ] = "MULTIPLEXING_LOW"
    traffic_pattern: str | None = None
    mtu: int = 1400
    udp: bool = True
    optional: bool = False

    def to_json_dict(self, *, include_secrets: bool = True) -> dict[str, object]:
        payload: dict[str, object] = {
            "type": "mieru",
            "name": self.name,
            "host": self.host,
            "username": self.username,
            "password": self.password.reveal() if include_secrets else _MASK,
            "transport": self.transport,
            "multiplexing": self.multiplexing,
            "mtu": self.mtu,
            "udp": self.udp,
            "optional": self.optional,
        }
        if self.port is not None:
            payload["port"] = self.port
        if self.port_range is not None:
            payload["portRange"] = self.port_range
        if self.traffic_pattern is not None:
            payload["trafficPattern"] = self.traffic_pattern
        return payload


ExternalNode = VlessRealityNode | VlessXhttpNode | MieruNode


@dataclass(frozen=True)
class SubscriptionConfig:
    """Token-protected subscription document with external aggregated nodes."""

    allowed_tokens: Mapping[str, SecretStr]
    nodes: tuple[ExternalNode, ...]
    cdn_edge_address: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "allowed_tokens", MappingProxyType(dict(self.allowed_tokens)))

    def to_json_dict(self, include_secrets: bool = True) -> dict[str, object]:
        tokens = {
            username: secret.reveal() if include_secrets else _MASK
            for username, secret in self.allowed_tokens.items()
        }
        payload: dict[str, object] = {
            "allowedTokens": tokens,
            "nodes": [node.to_json_dict(include_secrets=include_secrets) for node in self.nodes],
        }
        if self.cdn_edge_address is not None:
            payload["cdnEdgeAddress"] = self.cdn_edge_address
        return payload


@dataclass(frozen=True)
class State:
    """Persisted deployment state for exactly one topology."""

    schema_version: int
    protocol: ProtocolId
    tcp_acceleration: str
    vps_public_ipv4: str
    cf_zone: str
    cloudflare_zone_id: str
    sub_download_name: str
    owner_token: SecretStr
    subscription_config: SubscriptionConfig
    mihomo_template_snapshot: str
    scheduled_reboot_enabled: bool
    cf_node_domain: str
    cf_node_prefix: str
    vless_uuid: str
    vless_path: str
    scheduled_reboot_hour: int | None = None
    direct_domain: str | None = None
    direct_node_name: str | None = None
    reality_private_key: SecretStr | None = None
    reality_public_key: str | None = None
    reality_short_id: str | None = None
    subscription_domain: str | None = None
    cf_origin_domain: str | None = None
    aws_cloudfront_distribution_id: str | None = None
    aws_cloudfront_domain: str | None = None
    aws_acm_certificate_arn: str | None = None
    cdn_traffic_protection_gb: int | None = None
    origin_header_secret: SecretStr | None = None
    cloudflare_transform_ruleset_id: str | None = None
    cloudflare_transform_rule_id: str | None = None

    def __post_init__(self) -> None:
        # Local import keeps this module free of a models <-> validators import cycle.
        from easy_x.domain import validators

        if isinstance(self.schema_version, bool) or self.schema_version != STATE_SCHEMA_VERSION:
            raise StateError(f"state schema version must be {STATE_SCHEMA_VERSION}")
        if not TOKEN_VALUE_RE.match(self.owner_token.reveal()):
            raise StateError("owner token is invalid")
        if self.scheduled_reboot_enabled:
            hour = self.scheduled_reboot_hour
            if isinstance(hour, bool) or not isinstance(hour, int) or not 0 <= hour <= 23:
                raise StateError("scheduled reboot hour must be 0..23 when reboots are enabled")
        elif self.scheduled_reboot_hour is not None:
            raise StateError("scheduled reboot hour must be null when reboots are disabled")
        required = required_state_fields(self.protocol)
        for name in required:
            value = getattr(self, name)
            if value is None:
                raise StateError(f"required state field is missing: {name}")
            if isinstance(value, (str, SecretStr)) and not (
                value if isinstance(value, str) else value.reveal()
            ):
                raise StateError(f"required state field is empty: {name}")
        for name in _TOPOLOGY_CONDITIONAL_FIELDS:
            if name not in required and getattr(self, name) is not None:
                raise StateError(f"state field is not part of {self.protocol.value}: {name}")
        spec = get_topology(self.protocol)
        validators.validate_local_node_name(self.cf_node_prefix, field_name="cf_node_prefix")
        if self.direct_node_name is not None:
            validators.validate_local_node_name(
                self.direct_node_name, field_name="direct_node_name"
            )
        if spec.direct_reality:
            if self.direct_node_name == self.cf_node_prefix:
                raise StateError("direct_node_name must differ from cf_node_prefix")
            if self.direct_domain == self.cf_node_domain:
                raise StateError("direct_domain must differ from cf_node_domain")
        if self.cdn_traffic_protection_gb is not None and self.cdn_traffic_protection_gb <= 0:
            raise StateError("cdn_traffic_protection_gb must be greater than 0")
        if self.reality_public_key is not None and (
            not self.reality_public_key.strip()
            or any(
                ord(character) < 0x20 or ord(character) == 0x7F
                for character in self.reality_public_key
            )
        ):
            raise StateError("reality_public_key must be non-empty printable text")
        if spec.cdn_provider == "cloudfront":
            validators.validate_subscription_domain_conflict(
                subscription_domain=self.subscription_domain,
                cf_origin_domain=self.cf_origin_domain,
                direct_domain=self.direct_domain,
            )

    def to_json_dict(self, include_secrets: bool = True) -> dict[str, object]:
        payload: dict[str, object] = {}
        for field in fields(self):
            value = _document_value(getattr(self, field.name), include_secrets=include_secrets)
            if value is not _OMIT:
                payload[field.name] = value
            elif field.name == "scheduled_reboot_hour":
                payload[field.name] = None
        return payload

    @classmethod
    def from_json_dict(cls, raw: Mapping[str, object]) -> "State":
        # Local import keeps this module free of a models <-> validators import cycle.
        from easy_x.domain import validators as v

        try:
            v.reject_unknown_keys(
                raw, {field.name for field in fields(cls)}, "state document", error=StateError
            )
            if not isinstance(config_raw := _require(raw, "subscription_config"), Mapping):
                raise TypeError("state key must be an object: subscription_config")
            local_names = [
                name
                for key in ("cf_node_prefix", "direct_node_name")
                if (name := _as_optional_str(raw, key)) is not None
            ]
            return cls(
                schema_version=_as_schema_version(raw, STATE_SCHEMA_VERSION),
                protocol=get_topology(_as_str(raw, "protocol")).protocol,
                tcp_acceleration=v.validate_tcp_acceleration(_as_str(raw, "tcp_acceleration")),
                vps_public_ipv4=v.validate_ipv4(_as_str(raw, "vps_public_ipv4")),
                cf_zone=v.validate_fqdn(_as_str(raw, "cf_zone"), field_name="cf_zone"),
                cloudflare_zone_id=_as_str(raw, "cloudflare_zone_id"),
                sub_download_name=v.validate_sub_download_name(_as_str(raw, "sub_download_name")),
                owner_token=v.validate_token_value(
                    _as_str(raw, "owner_token"), field_name="owner_token"
                ),
                subscription_config=v.validate_subscription_config(
                    config_raw, local_node_names=local_names
                ),
                mihomo_template_snapshot=_as_str(raw, "mihomo_template_snapshot"),
                scheduled_reboot_enabled=v.parse_bool(
                    raw, "scheduled_reboot_enabled", label="state document"
                ),
                cf_node_domain=v.validate_fqdn(
                    _as_str(raw, "cf_node_domain"), field_name="cf_node_domain"
                ),
                cf_node_prefix=_as_str(raw, "cf_node_prefix"),
                vless_uuid=v.validate_uuid(_as_str(raw, "vless_uuid")),
                vless_path=v.validate_vless_path(_as_str(raw, "vless_path")),
                scheduled_reboot_hour=_as_optional_int(raw, "scheduled_reboot_hour"),
                direct_domain=_optional_fqdn(raw, "direct_domain"),
                direct_node_name=_as_optional_str(raw, "direct_node_name"),
                reality_private_key=_optional_secret(raw, "reality_private_key"),
                reality_public_key=_as_optional_str(raw, "reality_public_key"),
                reality_short_id=_optional_short_id(raw, "reality_short_id"),
                subscription_domain=_optional_fqdn(raw, "subscription_domain"),
                cf_origin_domain=_optional_fqdn(raw, "cf_origin_domain"),
                aws_cloudfront_distribution_id=_as_optional_str(
                    raw, "aws_cloudfront_distribution_id"
                ),
                aws_cloudfront_domain=_optional_fqdn(raw, "aws_cloudfront_domain"),
                aws_acm_certificate_arn=_as_optional_str(raw, "aws_acm_certificate_arn"),
                cdn_traffic_protection_gb=_as_optional_int(raw, "cdn_traffic_protection_gb"),
                origin_header_secret=_optional_secret(
                    raw, "origin_header_secret", v.validate_header_secret
                ),
                cloudflare_transform_ruleset_id=_as_optional_str(
                    raw, "cloudflare_transform_ruleset_id"
                ),
                cloudflare_transform_rule_id=_as_optional_str(raw, "cloudflare_transform_rule_id"),
            )
        except StateError:
            raise
        except (ValidationError, TypeError, ValueError, KeyError) as exc:
            raise StateError(f"invalid state document: {exc}") from exc


_TOPOLOGY_CONDITIONAL_FIELDS: tuple[str, ...] = tuple(
    field.name
    for field in fields(State)
    if field.name != "scheduled_reboot_hour" and field.default is None
)


@dataclass(frozen=True)
class InstallIdentity:
    """Non-secret install identity retained for resume and cleanup decisions."""

    protocol: ProtocolId
    cf_zone: str
    cf_node_domain: str
    vless_uuid: str
    vless_path: str
    direct_domain: str | None = None
    reality_public_key: str | None = None
    reality_short_id: str | None = None
    subscription_domain: str | None = None
    cf_origin_domain: str | None = None

    def __post_init__(self) -> None:
        spec = get_topology(self.protocol)
        if not spec.direct_reality and (
            self.direct_domain is not None
            or self.reality_public_key is not None
            or self.reality_short_id is not None
        ):
            raise StateError(
                f"install identity carries reality fields for {self.protocol.value}"
            )
        if spec.cdn_provider != "cloudfront" and (
            self.subscription_domain is not None or self.cf_origin_domain is not None
        ):
            raise StateError(
                f"install identity carries cloudfront fields for {self.protocol.value}"
            )

    def to_json_dict(self) -> dict[str, object]:
        payload = {
            field.name: _document_value(getattr(self, field.name), include_secrets=True)
            for field in fields(self)
        }
        return {name: value for name, value in payload.items() if value is not _OMIT}

    @classmethod
    def from_json_dict(cls, raw: Mapping[str, object]) -> "InstallIdentity":
        # Local import keeps this module free of a models <-> validators import cycle.
        from easy_x.domain import validators as v

        try:
            v.reject_unknown_keys(
                raw, {field.name for field in fields(cls)}, "install identity", error=StateError
            )
            return cls(
                protocol=get_topology(_as_str(raw, "protocol")).protocol,
                cf_zone=v.validate_fqdn(_as_str(raw, "cf_zone"), field_name="cf_zone"),
                cf_node_domain=v.validate_fqdn(
                    _as_str(raw, "cf_node_domain"), field_name="cf_node_domain"
                ),
                vless_uuid=v.validate_uuid(_as_str(raw, "vless_uuid")),
                vless_path=v.validate_vless_path(_as_str(raw, "vless_path")),
                direct_domain=_optional_fqdn(raw, "direct_domain"),
                reality_public_key=_as_optional_str(raw, "reality_public_key"),
                reality_short_id=_optional_short_id(raw, "reality_short_id"),
                subscription_domain=_optional_fqdn(raw, "subscription_domain"),
                cf_origin_domain=_optional_fqdn(raw, "cf_origin_domain"),
            )
        except StateError:
            raise
        except (ValidationError, TypeError, ValueError, KeyError) as exc:
            raise StateError(f"invalid install identity: {exc}") from exc


@dataclass(frozen=True)
class InstallProgress:
    """Journal of installation progress so an interrupted install can resume or roll back."""

    schema_version: int
    protocol: ProtocolId
    stage: str
    completed_local_steps: tuple[str, ...]
    retained_cloud_inventory: tuple[str, ...]

    def __post_init__(self) -> None:
        if (
            isinstance(self.schema_version, bool)
            or self.schema_version != INSTALL_PROGRESS_SCHEMA_VERSION
        ):
            raise StateError(
                f"install progress schema version must be {INSTALL_PROGRESS_SCHEMA_VERSION}"
            )
        if not self.stage:
            raise StateError("install progress stage must not be empty")

    def to_json_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "protocol": self.protocol.value,
            "stage": self.stage,
            "completed_local_steps": list(self.completed_local_steps),
            "retained_cloud_inventory": list(self.retained_cloud_inventory),
        }

    @classmethod
    def from_json_dict(cls, raw: Mapping[str, object]) -> "InstallProgress":
        # Local import keeps this module free of a models <-> validators import cycle.
        from easy_x.domain import validators as v

        try:
            v.reject_unknown_keys(
                raw, {field.name for field in fields(cls)}, "install progress", error=StateError
            )
            return cls(
                schema_version=_as_schema_version(raw, INSTALL_PROGRESS_SCHEMA_VERSION),
                protocol=get_topology(_as_str(raw, "protocol")).protocol,
                stage=_as_str(raw, "stage"),
                completed_local_steps=_as_str_tuple(raw, "completed_local_steps"),
                retained_cloud_inventory=_as_str_tuple(raw, "retained_cloud_inventory"),
            )
        except StateError:
            raise
        except (ValidationError, TypeError, ValueError, KeyError) as exc:
            raise StateError(f"invalid install progress: {exc}") from exc


def _require(raw: Mapping[str, object], key: str) -> object:
    if key not in raw:
        raise StateError(f"missing document key: {key}")
    return raw[key]


def _as_schema_version(raw: Mapping[str, object], expected: int) -> int:
    value = _require(raw, "schema_version")
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("schema_version must be an integer")
    if value != expected:
        raise StateError(f"document schema version must be {expected}")
    return value


def _as_str(raw: Mapping[str, object], key: str) -> str:
    value = _require(raw, key)
    if not isinstance(value, str):
        raise TypeError(f"document key must be a string: {key}")
    return value


def _as_optional_str(raw: Mapping[str, object], key: str) -> str | None:
    value = raw.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise TypeError(f"document key must be a string or null: {key}")
    return value


def _optional_fqdn(raw: Mapping[str, object], key: str) -> str | None:
    """Read one optional document field that must hold a bare hostname."""
    # Local import keeps this module free of a models <-> validators import cycle.
    from easy_x.domain import validators

    value = _as_optional_str(raw, key)
    if value is None:
        return None
    return validators.validate_fqdn(value, field_name=key)


def _optional_short_id(raw: Mapping[str, object], key: str) -> str | None:
    """Read one optional document field that must hold a Reality short id."""
    # Local import keeps this module free of a models <-> validators import cycle.
    from easy_x.domain import validators

    value = _as_optional_str(raw, key)
    if value is None:
        return None
    return validators.validate_short_id(value)


def _optional_secret(
    raw: Mapping[str, object], key: str, clean: Callable[[str], str] | None = None
) -> SecretStr | None:
    """Read one optional document field as a SecretStr, optionally cleaned first."""
    value = _as_optional_str(raw, key)
    if value is None:
        return None
    return SecretStr(value if clean is None else clean(value))


def _as_optional_int(raw: Mapping[str, object], key: str) -> int | None:
    value = raw.get(key)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"document key must be an integer or null: {key}")
    return value


def _as_str_tuple(raw: Mapping[str, object], key: str) -> tuple[str, ...]:
    value = _require(raw, key)
    if not isinstance(value, list):
        raise TypeError(f"document key must be a list of strings: {key}")
    items: list[str] = []
    for entry in value:
        if not isinstance(entry, str):
            raise TypeError(f"document key must be a list of strings: {key}")
        items.append(entry)
    return tuple(items)
