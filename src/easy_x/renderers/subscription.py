"""Subscription products: Base64 links and Mihomo YAML."""

import base64
import binascii
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from easy_x.domain.cdn_ip_pool import fixed_cdn_endpoints
from easy_x.domain.constants import (
    CDN_BACKUP_AUTO_BALANCE_GROUP,
    CDN_BACKUP_AUTO_GROUP,
    CDN_BACKUP_BALANCE_GROUP,
    CDN_BACKUP_FIXED_GROUP,
)
from easy_x.domain.errors import ConfigError
from easy_x.domain.models import State, VlessRealityNode, VlessXhttpNode
from easy_x.domain.topology import get_topology
from easy_x.renderers._shared import (
    json_scalar,
    render_vless_mihomo_yaml,
    render_vless_uri,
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

# 优选模式的自动测速组：成员恒为实际渲染出的优选节点，永不为空；
# 面板可见便于直接查看各优选 IP 延迟，同时保留 lazy: false 让内核定时刷新。
_CDN_BACKUP_GROUP = CDN_BACKUP_AUTO_GROUP
_CDN_BACKUP_BLOCK_HEAD = (
    f"    - name: {_CDN_BACKUP_GROUP}",
    "      type: url-test",
    "      url: 'https://www.gstatic.com/generate_204'",
    "      interval: 300",
    # 比当前节点快 25ms 以上才换，兼顾“贴近最优”与避免抖动频繁切。
    "      tolerance: 25",
    "      lazy: false",
    "      proxies:",
)
# 优选 IP 池的隐藏负载均衡组：同梯队低延迟优选 IP 按 round-robin 打散，在 PROXY 中紧跟自动测速组。
_CDN_AUTO_BALANCE_GROUP = CDN_BACKUP_AUTO_BALANCE_GROUP
_CDN_AUTO_BALANCE_BLOCK_HEAD = (
    f"    - name: {_CDN_AUTO_BALANCE_GROUP}",
    "      type: load-balance",
    "      strategy: round-robin",
    "      hidden: true",
    "      url: 'https://www.gstatic.com/generate_204'",
    "      interval: 300",
    "      lazy: false",
    "      proxies:",
)
# 固化的大厂边缘域名手动切换组：晚高峰看视频卡时可手动锁到指定大厂段，
# 避免被 url-test 按 0 字节 204 延迟切回限速免费段；
# 也可切到末项 备用-CDN-均衡 按连接轮询分散单 IP 限速。
_CDN_FIXED_GROUP = CDN_BACKUP_FIXED_GROUP
_CDN_FIXED_BLOCK_HEAD = (
    f"    - name: {_CDN_FIXED_GROUP}",
    "      type: select",
    "      proxies:",
)
# 隐藏的负载均衡组：将 6 个大厂边缘域按 round-robin 打散，供 备用-CDN-固定 末项调用。
_CDN_BALANCE_GROUP = CDN_BACKUP_BALANCE_GROUP
_CDN_BALANCE_BLOCK_HEAD = (
    f"    - name: {_CDN_BALANCE_GROUP}",
    "      type: load-balance",
    "      strategy: round-robin",
    "      hidden: true",
    "      url: 'https://www.gstatic.com/generate_204'",
    "      interval: 300",
    "      lazy: false",
    "      proxies:",
)


@dataclass(frozen=True)
class SubscriptionBundle:
    """Rendered subscription files keyed by published file name."""

    files: Mapping[str, bytes]


def render_subscription_bundle(
    state: State, *, mihomo_template: str, cdn_endpoints: Sequence[tuple[str, str]] = ()
) -> SubscriptionBundle:
    """Render every subscription product once per node for both default and -all variants.

    ``cdn_endpoints`` holds ``(node_name, server_ip)`` pairs of the optimised CDN edges.
    An empty sequence (cold start, no cache) degrades to the single ``cf_node_domain`` node.
    """
    spec = get_topology(state.protocol)
    products: list[tuple[bool, str, str, str]] = []
    cdn_node_names: list[str] = []
    fixed_cdn_names: list[str] = []
    if spec.direct_reality:
        node_name = state.direct_node_name
        if node_name is None:
            raise ConfigError(f"{state.protocol.value} 缺少直连节点名")
        direct = (build_xray_reality_uri(state), build_mihomo_xray_reality_yaml(state))
        products.append((False, node_name, *direct))
    use_cdn_auto = spec.ip_optimizer != "none" and bool(cdn_endpoints)
    use_cdn_fixed = spec.ip_optimizer != "none" and spec.cdn_provider != "none"
    if spec.cdn_provider != "none":
        prefix = state.cf_node_prefix
        if prefix is None:
            raise ConfigError(f"{state.protocol.value} 缺少 CDN 节点名")
        endpoints: list[tuple[str, str | None]] = (
            [(name, server) for name, server in cdn_endpoints]
            if use_cdn_auto
            else []
        )
        if not endpoints:
            endpoints = [(prefix, None)]
        for name, server in endpoints:
            cdn_node_names.append(name)
            products.append(
                (
                    False,
                    name,
                    build_xray_cdn_uri(state, server_override=server, name_override=name),
                    build_mihomo_xray_cdn_yaml(state, server_override=server, name_override=name),
                )
            )
        if use_cdn_fixed:
            for name, domain in fixed_cdn_endpoints(prefix):
                fixed_cdn_names.append(name)
                products.append(
                    (
                        False,
                        name,
                        build_xray_cdn_uri(state, server_override=domain, name_override=name),
                        build_mihomo_xray_cdn_yaml(
                            state, server_override=domain, name_override=name
                        ),
                    )
                )
    for node in state.subscription_config.nodes:
        if isinstance(node, VlessRealityNode):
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
    files: dict[str, bytes] = {}
    groups: list[str] = []
    if use_cdn_auto:
        groups.extend(
            [
                *_CDN_BACKUP_BLOCK_HEAD,
                *(f"        - {json_scalar(name)}" for name in cdn_node_names),
                *_CDN_AUTO_BALANCE_BLOCK_HEAD,
                *(f"        - {json_scalar(name)}" for name in cdn_node_names),
            ]
        )
    if use_cdn_fixed:
        groups.extend(
            [
                *_CDN_FIXED_BLOCK_HEAD,
                *(f"        - {json_scalar(name)}" for name in fixed_cdn_names),
                f"        - {json_scalar(_CDN_BALANCE_GROUP)}",
                *_CDN_BALANCE_BLOCK_HEAD,
                *(f"        - {json_scalar(name)}" for name in fixed_cdn_names),
            ]
        )
    for suffix, include_optional in (("", False), ("-all", True)):
        chosen = [entry for entry in products if include_optional or not entry[0]]
        uris = [uri for _, _, uri, _ in chosen]
        names = [name for _, name, _, _ in chosen]
        if use_cdn_auto or use_cdn_fixed:
            # 单个动态优选节点留在 备用-CDN-AUTO / 备用-CDN-AUTO-均衡，
            # 固定大厂节点留在 备用-CDN-固定，都不平铺进 PROXY 组，避免主选择列表被边缘节点刷屏。
            grouped: set[str] = set()
            inserted: list[str] = []
            if use_cdn_auto:
                grouped.update(cdn_node_names)
                inserted.append(_CDN_BACKUP_GROUP)
                inserted.append(_CDN_AUTO_BALANCE_GROUP)
            if use_cdn_fixed:
                grouped.update(fixed_cdn_names)
                inserted.append(_CDN_FIXED_GROUP)
            non_grouped = [name for name in names if name not in grouped]
            if spec.direct_reality and non_grouped:
                # 未启用动态优选时保留直连与默认单 CDN 节点在前，备用-CDN-固定紧随其后。
                head_end = 1 if use_cdn_auto else min(len(non_grouped), 2)
                names = [*non_grouped[:head_end], *inserted, *non_grouped[head_end:]]
            else:
                names = [*inserted, *non_grouped]
        blocks = [block for _, _, _, block in chosen]
        files[f"base64{suffix}.txt"] = base64.b64encode("\n".join(uris).encode()) + b"\n"
        output: list[str] = []
        for line in lines:
            if line == _NODE_MARKER:
                output.extend(text for block in blocks for text in block.splitlines())
                continue
            if line == _NAME_MARKER:
                output.extend(f"        - {json_scalar(name)}" for name in names)
                continue
            if line == _GROUP_MARKER:
                output.extend(groups)
                continue
            output.append(line)
        files[f"mihomo{suffix}.yaml"] = ("\n".join(output) + "\n").encode()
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
