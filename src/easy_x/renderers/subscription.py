"""Subscription products: Base64 links and Mihomo YAML."""

import base64
import binascii
import json
from collections.abc import Mapping
from dataclasses import dataclass

from easy_x.domain.cdn_edges import cdn_auto_group_name, fixed_cdn_endpoints
from easy_x.domain.errors import ConfigError
from easy_x.domain.models import State, VlessRealityNode, VlessXhttpNode
from easy_x.domain.rulesets import REMOTE_RULESETS, ruleset_mirror_segment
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
    resolved_xray_clients,
)

_NODE_MARKER = "# EASY_X_PROXY_NODE"
_NAME_MARKER = "# EASY_X_PROXY_NAME"
_GROUP_MARKER = "# EASY_X_PROXY_GROUP"


@dataclass(frozen=True)
class SubscriptionBundle:
    """Rendered subscription files keyed by published file name."""

    files: Mapping[str, bytes]


def _subscription_surfaces(name: str, content: bytes) -> tuple[bytes, ...]:
    """Every byte view of one product that a leaked secret or UUID could show through.

    ``base64*.txt`` 是整份链接列表的 Base64 文本：明文里的 UUID/密钥得解出来才看得见，
    而原文本身也要扫——编码串里直接出现明文就说明这份产物已经串了内容。
    """
    if name.startswith("base64") and name.endswith(".txt"):
        try:
            return (content, base64.b64decode(content.strip(), validate=True))
        except (binascii.Error, ValueError):
            return (content,)
    return (content,)


def render_subscription_bundle(
    state: State, *, mihomo_template: str, uuid: str
) -> SubscriptionBundle:
    """Render every subscription product once per node for both default and -all variants.

    全模式统一使用 Xray 核心，均产出 ``base64{,-all}.txt`` 与 ``mihomo{,-all}.yaml``
    四份产物。每个 CDN 模式的 Mihomo ``PROXY`` 保留一个隐藏的 6 域优选组：
    ``<CDN 名称>-自动选优``（``hidden: true`` / ``lazy: true``，30ms 容差的 url-test）；
    Base64 是纯链接列表，平铺单 CDN 节点与固定节点（模式 3/4 另含直连）。

    ``uuid`` 是本机 4 个节点的用户专属 VLESS UUID（外部聚合节点仍用各自的 ``node.uuid``）。
    """
    spec = get_topology(state.protocol)

    products: list[tuple[bool, str, str, str]] = []
    cdn_node_names: list[str] = []
    fixed_cdn_names: list[str] = []
    direct_node_name: str | None = None
    if spec.direct_reality:
        direct_node_name = state.direct_node_name
        if direct_node_name is None:
            raise ConfigError(f"{state.protocol.value} 缺少直连节点名")
        direct = (
            build_xray_reality_uri(state, uuid=uuid),
            build_mihomo_xray_reality_yaml(state, uuid=uuid),
        )
        products.append((False, direct_node_name, *direct))
    # 模式 2/3/4 的固定边缘域节点进 Mihomo 隐藏自动选优组（`hidden: true`），
    # 单 CDN 节点只服务 Base64。
    cdn_prefix: str | None = None
    cdn_auto_group: str | None = None
    if spec.cdn_provider != "none":
        cdn_prefix = state.cf_node_prefix
        if cdn_prefix is None:
            raise ConfigError(f"{state.protocol.value} 缺少 CDN 节点名")
        cdn_node_names.append(cdn_prefix)
        products.append(
            (
                False,
                cdn_prefix,
                build_xray_cdn_uri(state, uuid=uuid),
                build_mihomo_xray_cdn_yaml(state, uuid=uuid),
            )
        )
        cdn_auto_group = cdn_auto_group_name(cdn_prefix, state.subscription_config.cdn_group_name)
        for name, domain in fixed_cdn_endpoints(cdn_prefix, spec.cdn_provider):
            fixed_cdn_names.append(name)
            products.append(
                (
                    False,
                    name,
                    build_xray_cdn_uri(
                        state, uuid=uuid, server_override=domain, name_override=name
                    ),
                    build_mihomo_xray_cdn_yaml(
                        state, uuid=uuid, server_override=domain, name_override=name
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
    # 七个远端 MRS 由 easy_x 自己镜像转发，不再让手机直连公共 CDN：URL 与订阅
    # 同 host，客户端才走同一条可达路径（镜像在源站头守卫作用域内、无需 Token）。
    if state.deploy_subscription:
        host = (
            state.cf_node_domain if spec.cdn_provider == "cloudflare" else state.subscription_domain
        )
        if host is None:
            raise ConfigError(f"{state.protocol.value} 缺少订阅域名，无法渲染规则集镜像 URL")
        segment = ruleset_mirror_segment(state.owner_token.reveal())
        for ruleset in REMOTE_RULESETS:
            upstream = f"url: '{ruleset.url}'"
            if mihomo_template.count(upstream) != 1:
                raise ConfigError(f"Mihomo 模板缺少规则集 URL（或出现多次）：{ruleset.name}")
            mirror = f"https://{host}/ruleset/{segment}/{ruleset.name}.mrs"
            mihomo_template = mihomo_template.replace(upstream, f"url: '{mirror}'")
    lines = mihomo_template.splitlines()
    for marker in (_NODE_MARKER, _NAME_MARKER, _GROUP_MARKER):
        if sum(1 for line in lines if line == marker) != 1:
            raise ConfigError(f"Mihomo 模板占位符必须且只能出现一次：{marker}")
    files: dict[str, bytes] = {}
    groups: list[str] = []
    if cdn_auto_group is not None:
        # 隐藏的自动测速组：6 个固定边缘域按 url-test 选最快，结果直接进 PROXY。
        groups.extend(
            [
                f"    - name: {json_scalar(cdn_auto_group)}",
                "      type: url-test",
                "      hidden: true",
                "      url: 'https://www.gstatic.com/generate_204'",
                "      interval: 300",
                # 比当前节点快 30ms 以上才换，与 Mihomo 自动选优组保持一致，避免抖动频繁切。
                "      tolerance: 30",
                # 隐藏组懒加载：仅在使用该组时探测，降低移动端待机功耗与免费额度请求消耗。
                "      lazy: true",
                "      proxies:",
                *(f"        - {json_scalar(name)}" for name in fixed_cdn_names),
            ]
        )
    cdn_node_set = set(cdn_node_names)
    fixed_cdn_set = set(fixed_cdn_names)
    for suffix, include_optional in (("", False), ("-all", True)):
        chosen = [entry for entry in products if include_optional or not entry[0]]
        uris = [uri for _, _, uri, _ in chosen]
        mihomo_chosen = [entry for entry in chosen if entry[1] not in cdn_node_set]
        names = [name for _, name, _, _ in mihomo_chosen]
        if cdn_auto_group is not None:
            # 6 个固定边缘节点收进隐藏自动选优组（组名 = `<CDN 名称>-自动选优`），
            # 不平铺进 PROXY；Mihomo PROXY 保留直连、自动选优组（外加外部聚合节点）。
            non_grouped = [name for name in names if name not in fixed_cdn_set]
            if direct_node_name is not None and direct_node_name in non_grouped:
                rest = [name for name in non_grouped if name != direct_node_name]
                names = [direct_node_name, cdn_auto_group, *rest]
            else:
                names = [cdn_auto_group, *non_grouped]
        blocks = [block for _, _, _, block in mihomo_chosen]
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
            surfaces = _subscription_surfaces(name, content)
            if any(plaintext in surface for surface in surfaces):
                raise ConfigError(f"订阅产物 {name} 泄露{label}")
    return SubscriptionBundle(files=files)


def render_user_subscription_bundles(
    state: State, *, mihomo_template: str
) -> dict[str, SubscriptionBundle]:
    """Every user's own four subscription products, keyed by ``username.lower()``.

    Caddy 用 Token→用户目录把同一份订阅 URL 分发到各人的目录，所以每份产物必须只带
    本用户的 VLESS UUID：串进别人的 UUID，等于把别人的节点凭据发给这个 Token 的主人；
    自己的 UUID 一个都没有，则是发了一份用不了的订阅。两边都 fail-closed。
    """
    clients = resolved_xray_clients(state)
    bundles: dict[str, SubscriptionBundle] = {}
    for username, uid in clients:
        own = uid.encode("utf-8")
        others = [other.encode("utf-8") for _, other in clients if other != uid]
        bundle = render_subscription_bundle(state, mihomo_template=mihomo_template, uuid=uid)
        for name, content in bundle.files.items():
            surfaces = _subscription_surfaces(name, content)
            if not any(own in surface for surface in surfaces):
                raise ConfigError(f"订阅产物 {name} 缺少本用户的 VLESS UUID")
            if any(leaked in surface for leaked in others for surface in surfaces):
                raise ConfigError(f"订阅产物 {name} 泄露了其他用户的 VLESS UUID")
        bundles[username.lower()] = bundle
    return bundles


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
