"""Shared low-level helpers for the renderers: URI encoding, scalars and structure access.

Kept deliberately free of IO so the whole ``renderers`` package stays pure.
"""

import json
import string
from collections.abc import Mapping, Sequence
from typing import cast

from easy_x.domain.errors import ConfigError

_UNRESERVED = frozenset(string.ascii_letters + string.digits + "-_.~")


def uri_component(value: str) -> str:
    """Percent-encode every byte outside the RFC 3986 unreserved set (jq ``@uri``)."""
    encoded: list[str] = []
    for character in value:
        if character in _UNRESERVED:
            encoded.append(character)
        else:
            encoded.extend(f"%{byte:02X}" for byte in character.encode("utf-8"))
    return "".join(encoded)


def json_scalar(value: str) -> str:
    """Render a double-quoted JSON (and YAML) scalar with non-ASCII text intact."""
    return json.dumps(value, ensure_ascii=False)


def as_mapping(value: object, *, label: str) -> Mapping[str, object]:
    """Return ``value`` as a string-keyed mapping or raise ``ConfigError``."""
    if isinstance(value, Mapping):
        return cast("Mapping[str, object]", value)
    raise ConfigError(f"{label} 必须是对象")


def as_sequence(value: object, *, label: str) -> Sequence[object]:
    """Return ``value`` as a sequence or raise ``ConfigError``."""
    if isinstance(value, (list, tuple)):
        return cast("Sequence[object]", value)
    raise ConfigError(f"{label} 必须是数组")


def yaml_bool(value: bool) -> str:
    """Render a JSON-style boolean literal for a Mihomo scalar."""
    return "true" if value else "false"


def render_vless_uri(
    *, uuid: str, host: str, port: int, name: str, query: Sequence[tuple[str, str]]
) -> str:
    """One canonical ``vless://`` share link with percent-encoded query values."""
    pairs = "&".join(f"{key}={uri_component(value)}" for key, value in query)
    return f"vless://{uuid}@{host}:{port}?{pairs}#{uri_component(name)}"


def render_vless_mihomo_yaml(
    *,
    name: str,
    host: str,
    port: int,
    uuid: str,
    network: str,
    sni: str,
    extra: Sequence[str] = (),
    udp: bool = True,
    flow: str | None = None,
    fingerprint: str = "chrome",
) -> str:
    """One Mihomo ``vless`` proxy block with the fields every node kind shares."""
    lines = [
        f"  - name: {json_scalar(name)}",
        "    type: vless",
        f"    server: {json_scalar(host)}",
        f"    port: {port}",
        f"    uuid: {json_scalar(uuid)}",
        f"    network: {network}",
        "    tls: true",
        f"    udp: {yaml_bool(udp)}",
        "    skip-cert-verify: false",
    ]
    if flow is not None:
        lines.append(f"    flow: {flow}")
    lines += [
        f"    servername: {json_scalar(sni)}",
        f"    client-fingerprint: {json_scalar(fingerprint)}",
    ]
    if udp:
        lines.append("    packet-encoding: xudp")
    lines += list(extra)
    lines.append("    ip-version: ipv4")
    return "\n".join(lines)
