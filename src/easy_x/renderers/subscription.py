"""Subscription products: Base64 links and Mihomo YAML."""

import base64
import binascii
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from easy_x.domain.errors import ConfigError
from easy_x.domain.models import MieruNode, State, VlessRealityNode, VlessXhttpNode
from easy_x.domain.topology import get_topology
from easy_x.renderers._shared import (
    json_scalar,
    render_vless_mihomo_yaml,
    render_vless_uri,
    uri_component,
    yaml_bool,
)
from easy_x.renderers.xray_server import (
    build_mihomo_xray_cdn_yaml,
    build_mihomo_xray_reality_yaml,
    build_xray_cdn_uri,
    build_xray_reality_uri,
)

_NODE_MARKER = "# EASY_X_PROXY_NODE"
_NAME_MARKER = "# EASY_X_PROXY_NAME"
_GROUP_MARKER = "# EASY_X_PROXY_GROUP"
_SNIFFER_MARKER = "sniffer:"
_TCP_CONCURRENT_RE = re.compile(r"^tcp-concurrent:[ \t]*true[ \t]*(#.*)?\Z")


@dataclass(frozen=True)
class SubscriptionBundle:
    """Rendered subscription files keyed by published file name."""

    files: Mapping[str, bytes]


def strip_mihomo_sniffer_for_ios(yaml_text: str) -> str:
    """Drop the top-level sniffer block and disable tcp-concurrent for iOS clients."""
    output: list[str] = []
    skipping = False
    for line in yaml_text.splitlines():
        if not skipping and line.startswith(_SNIFFER_MARKER):
            remainder = line[len(_SNIFFER_MARKER) :].strip()
            if remainder and not remainder.startswith("#"):
                raise ConfigError("Mihomo 模板的 sniffer 段必须写成块映射")
            skipping = True
            continue
        if skipping:
            if line.startswith("#"):
                output.append(line)
                continue
            if line and not line[0].isspace():
                skipping = False
            else:
                continue
        if _TCP_CONCURRENT_RE.match(line):
            output.append("tcp-concurrent: false")
            continue
        output.append(line)
    stripped = "\n".join(output)
    if yaml_text.endswith("\n"):
        stripped += "\n"
    return stripped


def render_subscription_bundle(state: State, *, mihomo_template: str) -> SubscriptionBundle:
    """Render every subscription product once per node and publish both variants."""
    spec = get_topology(state.protocol)
    products: list[tuple[bool, str, str, str]] = []
    if spec.direct_reality:
        node_name = state.direct_node_name
        if node_name is None:
            raise ConfigError(f"{state.protocol.value} 缺少直连节点名")
        direct = (build_xray_reality_uri(state), build_mihomo_xray_reality_yaml(state))
        products.append((False, node_name, *direct))
    cdn = (build_xray_cdn_uri(state), build_mihomo_xray_cdn_yaml(state))
    products.append((False, state.cf_node_prefix, *cdn))
    for node in state.subscription_config.nodes:
        if isinstance(node, MieruNode):
            uri, block = (
                _mieru_product(node, yaml_block=False),
                _mieru_product(node, yaml_block=True),
            )
        elif isinstance(node, VlessRealityNode):
            uri, block = (
                _reality_product(node, yaml_block=False),
                _reality_product(node, yaml_block=True),
            )
        else:
            uri, block = (
                _xhttp_product(node, yaml_block=False),
                _xhttp_product(node, yaml_block=True),
            )
        products.append((node.optional, node.name, uri, block))
    lines = mihomo_template.splitlines()
    for marker in (_NODE_MARKER, _NAME_MARKER, _GROUP_MARKER):
        if sum(1 for line in lines if line == marker) != 1:
            raise ConfigError(f"Mihomo 模板占位符必须且只能出现一次：{marker}")
    ios_lines = strip_mihomo_sniffer_for_ios(mihomo_template).splitlines()
    files: dict[str, bytes] = {}
    for suffix, include_optional in (("", False), ("-all", True)):
        chosen = [entry for entry in products if include_optional or not entry[0]]
        uris = [uri for _, _, uri, _ in chosen]
        names = [name for _, name, _, _ in chosen]
        blocks = [block for _, _, _, block in chosen]
        files[f"base64{suffix}.txt"] = base64.b64encode("\n".join(uris).encode()) + b"\n"
        files[f"mihomo{suffix}.yaml"] = _substitute_mihomo(lines, names, blocks).encode()
        ios = _substitute_mihomo(ios_lines, names, blocks)
        files[f"mihomo-ios{suffix}.yaml"] = ios.encode()
    for label, secret in (
        ("源站头密钥", state.origin_header_secret),
        ("Reality 私钥", state.reality_private_key),
    ):
        if secret is None:
            continue
        plaintext = secret.reveal().encode("utf-8")
        for name, content in files.items():
            scanned = content
            if name.startswith("base64") and name.endswith(".txt"):
                try:
                    scanned = base64.b64decode(content.strip(), validate=True)
                except (binascii.Error, ValueError):
                    scanned = content
            if plaintext in scanned or plaintext in content:
                raise ConfigError(f"订阅产物 {name} 泄露{label}")
    return SubscriptionBundle(files=files)


def _substitute_mihomo(
    template_lines: Sequence[str], names: Sequence[str], blocks: Sequence[str]
) -> str:
    """Expand the three template markers with the node blocks and proxy names."""
    output: list[str] = []
    for line in template_lines:
        if line == _NODE_MARKER:
            for block in blocks:
                output.extend(block.splitlines())
            continue
        if line == _NAME_MARKER:
            output.extend(f"        - {json_scalar(name)}" for name in names)
            continue
        if line != _GROUP_MARKER:
            output.append(line)
    return "\n".join(output) + "\n"


def _mieru_product(node: MieruNode, *, yaml_block: bool) -> str:
    """The ``mierus://`` share link or Mihomo block of one external mieru node."""
    port = node.port_range if node.port_range is not None else node.port
    if port is None or port == "":
        raise ConfigError(f"mieru 节点 {node.name} 缺少端口")
    if not yaml_block:
        query = [
            ("mtu", str(node.mtu)),
            ("multiplexing", node.multiplexing),
            ("port", str(port)),
            ("profile", "default"),
            ("protocol", node.transport),
        ]
        if node.traffic_pattern is not None:
            query.append(("traffic-pattern", node.traffic_pattern))
        pairs = "&".join(f"{key}={uri_component(value)}" for key, value in query)
        return (
            f"mierus://{uri_component(node.username)}:{uri_component(node.password.reveal())}"
            f"@{node.host}?{pairs}#{uri_component(node.name)}"
        )
    lines = [
        f"  - name: {json_scalar(node.name)}",
        "    type: mieru",
        f"    server: {json_scalar(node.host)}",
    ]
    if node.port_range is not None:
        lines.append(f"    port-range: {json_scalar(node.port_range)}")
    else:
        lines.append(f"    port: {node.port}")
    lines += [
        f"    transport: {node.transport}",
        f"    udp: {yaml_bool(node.udp)}",
        f"    username: {json_scalar(node.username)}",
        f"    password: {json_scalar(node.password.reveal())}",
        f"    multiplexing: {node.multiplexing}",
    ]
    if node.traffic_pattern is not None:
        lines.append(f"    traffic-pattern: {json_scalar(node.traffic_pattern)}")
    lines.append("    ip-version: ipv4")
    return "\n".join(lines)


def _reality_product(node: VlessRealityNode, *, yaml_block: bool) -> str:
    """The ``vless://`` share link or Mihomo block of one external Reality node."""
    query = [
        ("encryption", "none"),
        ("security", "reality"),
        ("type", "tcp"),
        ("sni", node.sni),
        ("fp", node.fp),
        ("pbk", node.pbk),
        ("sid", node.sid),
        ("flow", "xtls-rprx-vision"),
    ]
    if node.udp:
        query.append(("packetEncoding", "xudp"))
    if not node.support_x25519_mlkem768:
        query.append(("mlkem", "0"))
    if not yaml_block:
        return render_vless_uri(
            uuid=node.uuid, host=node.host, port=node.port, name=node.name, query=query
        )
    reality = [
        "    reality-opts:",
        f"      public-key: {json_scalar(node.pbk)}",
        f"      short-id: {json_scalar(node.sid)}",
    ]
    if node.support_x25519_mlkem768:
        reality.append("      support-x25519mlkem768: true")
    return render_vless_mihomo_yaml(
        name=node.name,
        host=node.host,
        port=node.port,
        uuid=node.uuid,
        network="tcp",
        sni=node.sni,
        udp=node.udp,
        flow="xtls-rprx-vision",
        fingerprint=node.fp,
        extra=reality,
    )


def _xhttp_product(node: VlessXhttpNode, *, yaml_block: bool) -> str:
    """The ``vless://`` share link or Mihomo block of one external XHTTP node."""
    extra_json = json.dumps(
        {
            "uplinkHTTPMethod": node.xhttp_uplink_http_method,
            "noGRPCHeader": node.xhttp_no_grpc_header,
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )
    query = [
        ("encryption", "none"),
        ("security", "tls"),
        ("type", "xhttp"),
        ("sni", node.sni),
        ("fp", node.fp),
        ("alpn", "h2"),
        ("host", node.sni),
        ("path", node.path),
        ("mode", node.mode),
        ("extra", extra_json),
    ]
    if node.udp:
        query.append(("packetEncoding", "xudp"))
    if not yaml_block:
        return render_vless_uri(
            uuid=node.uuid, host=node.host, port=node.port, name=node.name, query=query
        )
    options = [
        "    alpn:",
        "      - h2",
        "    xhttp-opts:",
        f"      host: {json_scalar(node.sni)}",
        f"      path: {json_scalar(node.path)}",
        f"      mode: {json_scalar(node.mode)}",
    ]
    if node.xhttp_no_grpc_header:
        options.append("      no-grpc-header: true")
    options.append(f"      uplink-http-method: {json_scalar(node.xhttp_uplink_http_method)}")
    return render_vless_mihomo_yaml(
        name=node.name,
        host=node.host,
        port=node.port,
        uuid=node.uuid,
        network="xhttp",
        sni=node.sni,
        udp=node.udp,
        fingerprint=node.fp,
        extra=options,
    )
