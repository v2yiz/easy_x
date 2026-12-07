"""Caddyfile rendering for every topology, plus structural validation."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from easy_x.domain.constants import (
    ORIGIN_KEY_HEADER,
    PORT_LOCAL_CDN_BACKEND,
    PORT_LOCAL_REALITY_CAMOUFLAGE,
    PORT_PUBLIC_HTTPS,
)
from easy_x.domain.errors import ConfigError
from easy_x.domain.models import State
from easy_x.domain.topology import TopologySpec, get_topology

_SUB_PATHS = "/subscribe /sub"
_SUB_HEADERS = (
    'Vary "User-Agent"',
    'Cache-Control "no-store, no-cache, must-revalidate, max-age=0"',
    'Pragma "no-cache"',
    'X-Content-Type-Options "nosniff"',
    'X-Robots-Tag "noindex, nofollow, noarchive"',
)
_SINGBOX_FLAGS = ("singbox", "sing-box")
_SINGBOX_UA_CLIENTS = ("sfa", "sfi", "sfm", "sft", "sfw", "sfl")
_SINGBOX_UA_EXPR = " || ".join(
    f"{{http.request.header.User-Agent}}.lowerAscii().startsWith('{client} (sing-box ')"
    for client in _SINGBOX_UA_CLIENTS
)
_YAML_FLAGS = ("clash", "mihomo", "meta", "stash", "yaml")
_BASE64_FLAGS = ("base64", "uri", "v2ray", "shadowrocket")
_REWRITE_TARGETS = (
    "mihomo.yaml",
    "mihomo-all.yaml",
    "base64.txt",
    "base64-all.txt",
)
_SINGBOX_REWRITE_TARGETS = (
    "singbox.json",
    "singbox-all.json",
)
_SUB_MATCHERS = (
    "@easy_x_sub_singbox_flag",
    "@easy_x_sub_yaml_flag",
    "@easy_x_sub_base64_flag",
    "@easy_x_sub_singbox_ua",
    "@easy_x_sub_yaml_ua",
    "@easy_x_sub_all",
)

# Caddy 2.11.6+ 默认启用 1 分钟 read_body_idle / write_idle 流空闲超时，
# 会强杀静默超过 60s 的代理长流，显式置 -1s 关闭（保留 read_header 与 idle）。
# grace_period 5s：SIGTERM 后最多等 5 秒排空在途连接（默认无限，长流会让 Caddy 一直
# 不退场，只能等 systemd 的 TimeoutStopSec 兜底 SIGKILL）。
_GLOBAL_OPTIONS = (
    "{",
    "\tadmin unix/%(admin_socket)s",
    "\tauto_https off",
    "\tgrace_period 5s",
    "\tservers {",
    "\t\tprotocols h1 h2",
    "\t\ttimeouts {",
    "\t\t\tread_body_idle -1s",
    "\t\t\twrite_idle -1s",
    "\t\t}",
    "\t}",
    "}",
    "",
)

_SUB_ROUTE_HEAD = (
    "%(indent)s@easy_x_sub path " + _SUB_PATHS,
    "",
    "%(indent)shandle @easy_x_sub {",
    "%(indent)s\troute {",
    "%(indent)s\t\troot * %(subscription_dir)s",
    *(
        '%(indent)s\t\theader ' + header
        for header in _SUB_HEADERS
    ),
    "",
    "%(indent)s\t\t@easy_x_sub_bad_method not method GET HEAD",
    "%(indent)s\t\trespond @easy_x_sub_bad_method 405",
    "%(indent)s\t\t@easy_x_sub_denied expression !({query.token} in %(tokens)s)",
    "%(indent)s\t\trespond @easy_x_sub_denied 403",
)

_SUB_ROUTE_USERINFO = (
    '%(indent)s\t\theader Subscription-Userinfo "{file.%(userinfo)s}"',
)

_SUB_ROUTE_UNAVAILABLE = (
    "%(indent)s\t\trespond 503",
    "%(indent)s\t}",
    "%(indent)s}",
    "",
)

_SUB_ROUTE_MATCHERS = (
    "%(indent)s\t\t@easy_x_sub_singbox_flag expression "
    "{query.flag}.lowerAscii() in [%(singbox_flags)s]",
    "%(indent)s\t\t@easy_x_sub_yaml_flag expression "
    "{query.flag}.lowerAscii() in [%(yaml_flags)s]",
    "%(indent)s\t\t@easy_x_sub_base64_flag expression "
    "{query.flag}.lowerAscii() in [%(base64_flags)s]",
    f'%(indent)s\t\t@easy_x_sub_singbox_ua expression "{_SINGBOX_UA_EXPR}"',
    "%(indent)s\t\t@easy_x_sub_yaml_ua expression "
    "{http.request.header.User-Agent}.lowerAscii()"
    ".matches('.*(clash|mihomo|stash|flclash|verge|bettbox).*')",
    "%(indent)s\t\t@easy_x_sub_all expression {query.node}.lowerAscii() == 'all'",
)

_SUB_ROUTE_TAIL = (
    "%(indent)s\t\tfile_server",
    "%(indent)s\t}",
    "%(indent)s}",
    "",
)

_SUB_HEADER_MARKERS = tuple(f"header {header}" for header in _SUB_HEADERS)

_REQUIRED_SNIPPETS: tuple[tuple[str, str], ...] = (
    ("auto_https off", "Caddyfile 缺少 auto_https off"),
    ("grace_period 5s", "Caddyfile 缺少 grace_period 5s"),
    ("admin unix/", "Caddyfile 缺少 admin socket"),
    ("protocols h1 h2", "Caddyfile 缺少 h1/h2 协议声明"),
    ("read_body_idle -1s", "Caddyfile 缺少 read_body_idle -1s"),
    ("write_idle -1s", "Caddyfile 缺少 write_idle -1s"),
    ("header -Server", "Caddyfile 缺少 header -Server"),
)

_REQUIRED_SUBSCRIPTION_SNIPPETS: tuple[tuple[str, str], ...] = (
    (f"@easy_x_sub path {_SUB_PATHS}", "Caddyfile 缺少 /subscribe 与 /sub"),
    ("@easy_x_sub_bad_method not method GET HEAD", "Caddyfile 缺少方法守卫"),
    ("expression !({query.token} in [", "Caddyfile 缺少 Token 鉴权守卫"),
)

_ORDERED_AFTER_HEADERS: tuple[tuple[str, str], ...] = (
    ("respond @easy_x_sub_bad_method 405", "405 方法守卫必须位于公共响应头之后"),
    ("respond @easy_x_sub_denied 403", "403 Token 鉴权守卫必须位于公共响应头之后"),
)

_SUB_ABSENT_SNIPPETS: tuple[tuple[str, str], ...] = (
    (
        "handle @easy_x_sub_all { handle @easy_x_sub_all",
        "订阅处理器出现重复嵌套的 handle @easy_x_sub_all 块",
    ),
)


_FORBIDDEN_SNIPPETS: tuple[tuple[str, str], ...] = (
    ("/easy_x-health", "Caddyfile 不得暴露健康检查端点"),
    ("bind 0.0.0.0", "Caddyfile 不得公网监听"),
)

_SUB_BLOCK_SNIPPETS: tuple[tuple[str, str], ...] = (
    *((f"/{target}", f"订阅处理器缺少重写目标：/{target}") for target in _REWRITE_TARGETS),
    ("file_server", "订阅处理器缺少 file_server"),
    *((matcher, f"订阅处理器缺少分发 matcher：{matcher}") for matcher in _SUB_MATCHERS),
)

_NORMALIZED_SUB_SNIPPETS: tuple[tuple[str, str], ...] = (
    (
        "handle @easy_x_sub_all { rewrite * /mihomo-all.yaml } handle { rewrite * /mihomo.yaml }",
        "Mihomo 分支缺少 node=all 与默认兜底",
    ),
    (
        "handle @easy_x_sub_all { rewrite * /base64-all.txt } handle { rewrite * /base64.txt }",
        "默认 Base64 兜底必须是 route 顶层的两个同级块",
    ),
)


@dataclass(frozen=True)
class CaddyPaths:
    """Explicit, IO-free paths the rendered Caddyfile must reference."""

    admin_socket: str
    subscription_dir: str
    camouflage_dir: str
    userinfo_file: str
    direct_cert_file: str
    direct_key_file: str
    cdn_cert_file: str | None = None
    cdn_key_file: str | None = None


def _render_template(lines: Sequence[str], values: Mapping[str, str]) -> list[str]:
    """Expand one Caddyfile template block with the given substitutions."""
    return [line % values for line in lines]


def render_caddyfile(
    state: State,
    paths: CaddyPaths,
    *,
    blocked: bool = False,
    subscription_ok: bool = True,
) -> str:
    """Render the Caddyfile for the state's topology."""
    spec = get_topology(state.protocol)
    addresses = _site_addresses(state, spec)
    upstream = f"127.0.0.1:{PORT_LOCAL_CDN_BACKEND}"
    lines = _render_template(_GLOBAL_OPTIONS, {"admin_socket": paths.admin_socket})
    if spec.cert_topology == "single_le" and spec.cdn_provider != "none":
        lines += _guarded_site(
            state,
            spec,
            paths,
            blocked,
            subscription_ok,
            address=addresses[0],
            cert_file=paths.direct_cert_file,
            key_file=paths.direct_key_file,
            upstream=upstream,
        )
        return "\n".join(lines)
    lines += [
        f"{addresses[0]} {{",
        "\tbind 127.0.0.1",
        f"\ttls {paths.direct_cert_file} {paths.direct_key_file}",
        "\theader -Server",
        "",
        "\troute {",
    ]
    lines += _camouflage_routes(paths, "\t\t")
    lines += ["\t}", "}", ""]
    if spec.cdn_provider == "none" and not state.deploy_subscription:
        # 模式 1 不部署订阅：直连站点只留伪装站，没有第二个订阅站点。
        # 模式 4 的第二个站点本身就是 CDN 入口，不部署订阅也照旧渲染。
        return "\n".join(lines)
    cdn_cert = paths.cdn_cert_file
    cdn_key = paths.cdn_key_file
    if cdn_cert is None or cdn_key is None:
        raise ConfigError(f"{spec.protocol.value} 需要独立的 CDN 证书与私钥路径")
    lines += _guarded_site(
        state,
        spec,
        paths,
        blocked,
        subscription_ok,
        address=addresses[1],
        cert_file=cdn_cert,
        key_file=cdn_key,
        upstream=upstream,
    )
    return "\n".join(lines)


def _site_addresses(state: State, spec: TopologySpec) -> tuple[str, ...]:
    """The site address lines this topology must render, in file order."""
    if not spec.direct_reality:
        if state.cf_node_domain is None:
            raise ConfigError(f"{state.protocol.value} 缺少 CDN 节点域名")
        return (f"https://{state.cf_node_domain}:{PORT_PUBLIC_HTTPS}",)
    suffix = f":{PORT_LOCAL_REALITY_CAMOUFLAGE}"
    direct = state.direct_domain
    if direct is None:
        raise ConfigError(f"{state.protocol.value} 缺少直连域名")
    if spec.cert_topology == "single_le" and spec.cdn_provider != "none":
        origin = state.cf_origin_domain
        if origin is None:
            raise ConfigError(f"{state.protocol.value} 缺少 CDN 源站域名")
        hosts = (direct,) if origin == direct else (direct, origin)
        return (", ".join(f"https://{host}{suffix}" for host in hosts),)
    if spec.cdn_provider == "none":
        if not state.deploy_subscription:
            return (f"https://{direct}{suffix}",)
        if state.subscription_domain is None:
            raise ConfigError(f"{state.protocol.value} 缺少订阅域名")
        return (f"https://{direct}{suffix}", f"https://{state.subscription_domain}{suffix}")
    if state.cf_node_domain is None:
        raise ConfigError(f"{state.protocol.value} 缺少 CDN 节点域名")
    return (
        f"https://{direct}{suffix}",
        f"https://{state.cf_node_domain}{suffix}",
    )


def _guarded_site(
    state: State,
    spec: TopologySpec,
    paths: CaddyPaths,
    blocked: bool,
    subscription_ok: bool,
    *,
    address: str,
    cert_file: str,
    key_file: str,
    upstream: str,
) -> list[str]:
    """One loopback site: origin-guarded when the topology has a CDN, token-only otherwise."""
    guarded = spec.edge_guard == "origin_secret"
    indent = "\t\t\t" if guarded else "\t\t"
    values = {
        "indent": indent,
        "subscription_dir": paths.subscription_dir,
        "userinfo": paths.userinfo_file,
        "tokens": "["
        + ",".join(
            f"'{secret.reveal()}'"
            for _, secret in sorted(state.subscription_config.allowed_tokens.items())
        )
        + "]",
        "singbox_flags": _cel_list(_SINGBOX_FLAGS),
        "yaml_flags": _cel_list(_YAML_FLAGS),
        "base64_flags": _cel_list(_BASE64_FLAGS),
    }
    lines = [
        f"{address} {{",
        *(["\tbind 127.0.0.1"] if spec.direct_reality else []),
        f"\ttls {cert_file} {key_file}",
        "\theader -Server",
        "",
        "\troute {",
    ]
    if guarded:
        lines += [
            f"\t\t@easy_x_valid_origin expression "
            f"{{http.request.header.{ORIGIN_KEY_HEADER}}} == '{_origin_secret(state)}'",
            "\t\thandle @easy_x_valid_origin {",
            f"\t\t\t@easy_x_vless path {state.vless_path} {state.vless_path}/*",
            "\t\t\thandle @easy_x_vless {",
            "\t\t\t\trespond 503" if blocked else f"\t\t\t\treverse_proxy {upstream}",
            "\t\t\t}",
            "",
        ]
    if state.deploy_subscription:
        lines += _render_template(_SUB_ROUTE_HEAD, values)
        if spec.traffic_guard:
            lines += _render_template(_SUB_ROUTE_USERINFO, values)
        if not subscription_ok:
            lines += _render_template(_SUB_ROUTE_UNAVAILABLE, values)
        else:
            lines += _render_template(_SUB_ROUTE_MATCHERS, values)
            lines += _singbox_handler("@easy_x_sub_singbox_flag", state, indent)
            lines += _mihomo_handler("@easy_x_sub_yaml_flag", state, indent)
            lines += _base64_handler("@easy_x_sub_base64_flag", indent)
            lines += _singbox_handler("@easy_x_sub_singbox_ua", state, indent)
            lines += _mihomo_handler("@easy_x_sub_yaml_ua", state, indent)
            lines += _base64_handler(None, indent)
            lines += _render_template(_SUB_ROUTE_TAIL, values)
    if guarded:
        lines += ["\t\t\thandle {", "\t\t\t\trespond 404", "\t\t\t}", "\t\t}", "\t\thandle {"]
    else:
        lines += ["\t\thandle {"]
    lines += _camouflage_routes(paths, "\t\t\t")
    lines += ["\t\t}", "\t}", "}", ""]
    return lines


def _camouflage_routes(paths: CaddyPaths, indent: str) -> list[str]:
    """The camouflage static site routes the fallback handler serves."""
    return [
        f"{indent}root * {paths.camouflage_dir}",
        f'{indent}header Cache-Control "no-store"',
        f'{indent}header X-Frame-Options "DENY"',
        f'{indent}header X-Content-Type-Options "nosniff"',
        f'{indent}header Referrer-Policy "same-origin"',
        f"{indent}@easy_x_camo_dotfiles path */.*",
        f"{indent}handle @easy_x_camo_dotfiles {{",
        f"{indent}\trespond 404",
        f"{indent}}}",
        f"{indent}@easy_x_camo_auth {{",
        f"{indent}\tmethod POST",
        f"{indent}\tpath /login /api/auth/login",
        f"{indent}}}",
        f"{indent}handle @easy_x_camo_auth {{",
        f'{indent}\theader Content-Type "application/json; charset=utf-8"',
        f'{indent}\trespond "{{\\"error\\":\\"Invalid email or password\\"}}" 401',
        f"{indent}}}",
        f"{indent}@easy_x_camo_page {{",
        f"{indent}\tmethod GET HEAD",
        f"{indent}\tfile {{",
        f"{indent}\t\ttry_files {{path}} {{path}}/index.html",
        f"{indent}\t}}",
        f"{indent}}}",
        f"{indent}handle @easy_x_camo_page {{",
        f"{indent}\tfile_server",
        f"{indent}}}",
        f"{indent}@easy_x_camo_favicon {{",
        f"{indent}\tmethod GET HEAD",
        f"{indent}\tpath /favicon.ico",
        f"{indent}}}",
        f"{indent}handle @easy_x_camo_favicon {{",
        f"{indent}\trespond 204",
        f"{indent}}}",
        f"{indent}@easy_x_camo_bad_method not method GET HEAD",
        f"{indent}handle @easy_x_camo_bad_method {{",
        f"{indent}\trespond 405",
        f"{indent}}}",
        f"{indent}handle {{",
        f"{indent}\trespond 404",
        f"{indent}}}",
    ]


def _cel_list(values: tuple[str, ...]) -> str:
    return ",".join(f"'{value}'" for value in values)


def _singbox_handler(matcher: str, state: State, indent: str) -> list[str]:
    body = f"{indent}\t\t"
    return [
        f"{body}handle {matcher} {{",
        f'{body}\theader Content-Type "application/json; charset=utf-8"',
        f'{body}\theader Content-Disposition "attachment; '
        f'filename={state.sub_download_name}.json"',
        f"{body}\thandle @easy_x_sub_all {{",
        f"{body}\t\trewrite * /singbox-all.json",
        f"{body}\t}}",
        f"{body}\thandle {{",
        f"{body}\t\trewrite * /singbox.json",
        f"{body}\t}}",
        f"{body}}}",
    ]


def _mihomo_handler(matcher: str, state: State, indent: str) -> list[str]:
    body = f"{indent}\t\t"
    return [
        f"{body}handle {matcher} {{",
        f'{body}\theader Content-Disposition "attachment; '
        f'filename={state.sub_download_name}"',
        f"{body}\thandle @easy_x_sub_all {{",
        f"{body}\t\trewrite * /mihomo-all.yaml",
        f"{body}\t}}",
        f"{body}\thandle {{",
        f"{body}\t\trewrite * /mihomo.yaml",
        f"{body}\t}}",
        f"{body}}}",
    ]


def _base64_handler(matcher: str | None, indent: str) -> list[str]:
    """The Base64 dispatch block, or the plain top-level fallback when matcher is None."""
    body = f"{indent}\t\t"
    prefix = f"handle {matcher} {{" if matcher is not None else "handle {"
    lines = [f"{body}{prefix}"] if matcher is not None else []
    lines += (
        [
            f"{body}\thandle @easy_x_sub_all {{",
            f"{body}\t\trewrite * /base64-all.txt",
            f"{body}\t}}",
            f"{body}\thandle {{",
            f"{body}\t\trewrite * /base64.txt",
            f"{body}\t}}",
        ]
        if matcher is not None
        else [
            f"{body}handle @easy_x_sub_all {{",
            f"{body}\trewrite * /base64-all.txt",
            f"{body}}}",
            f"{body}handle {{",
            f"{body}\trewrite * /base64.txt",
            f"{body}}}",
        ]
    )
    if matcher is not None:
        lines.append(f"{body}}}")
    return lines


def _origin_secret(state: State) -> str:
    secret = state.origin_header_secret
    if secret is None:
        raise ConfigError(f"{state.protocol.value} 缺少源站头密钥")
    return secret.reveal()


def validate_caddyfile(
    content: str,
    *,
    state: State,
    blocked: bool = False,
    subscription_ok: bool = True,
) -> None:
    """Assert the rendered Caddyfile keeps the topology, guard and subscription invariants."""
    spec = get_topology(state.protocol)
    _expect(content.count("{") == content.count("}"), "Caddyfile 花括号不平衡")
    for snippet, message in _REQUIRED_SNIPPETS:
        _expect(snippet in content, message)
    for snippet, message in _FORBIDDEN_SNIPPETS:
        _expect(snippet not in content, message)
    guarded = spec.edge_guard == "origin_secret"
    if state.deploy_subscription:
        for snippet, message in _REQUIRED_SUBSCRIPTION_SNIPPETS:
            _expect(snippet in content, message)
        header_positions = [content.find(header) for header in _SUB_HEADER_MARKERS]
        for header, position in zip(_SUB_HEADER_MARKERS, header_positions, strict=True):
            _expect(position >= 0, f"Caddyfile 缺少订阅响应头：{header}")
        for snippet, message in _ORDERED_AFTER_HEADERS:
            _expect(content.find(snippet) > max(header_positions), message)
        for secret in state.subscription_config.allowed_tokens.values():
            _expect(f"'{secret.reveal()}'" in content, "订阅 Token 未出现在鉴权列表")
        subscription = _block(content, "handle @easy_x_sub {")
        if subscription_ok:
            normalized = " ".join(subscription.split())
            for snippet, message in (*_SUB_BLOCK_SNIPPETS, *_NORMALIZED_SUB_SNIPPETS):
                _expect(snippet in subscription or snippet in normalized, message)
            for target in _SINGBOX_REWRITE_TARGETS:
                _expect(
                    f"/{target}" in subscription,
                    f"订阅处理器缺少 sing-box 重写目标：/{target}",
                )
            for snippet, message in _SUB_ABSENT_SNIPPETS:
                _expect(snippet not in normalized, message)
        else:
            _expect("respond 503" in subscription, "订阅不可用态缺少 503")
            _expect("file_server" not in subscription, "订阅不可用态不得输出 file_server")
    else:
        _expect("@easy_x_sub" not in content, "未部署订阅时 Caddyfile 不得暴露订阅处理器")
    _expect(
        ("Subscription-Userinfo" in content) == (spec.traffic_guard and state.deploy_subscription),
        "Subscription-Userinfo 与拓扑不一致",
    )
    if guarded:
        _expect("handle @easy_x_valid_origin" in content, "Caddyfile 缺少源站头守卫")
        _expect(f"http.request.header.{ORIGIN_KEY_HEADER}" in content, "Caddyfile 缺少源站头守卫")
        _expect(f"'{_origin_secret(state)}'" in content, "源站头守卫缺少精确密钥比较")
        origin = _block(content, "handle @easy_x_valid_origin {")
        _expect(
            f"@easy_x_vless path {state.vless_path} {state.vless_path}/*" in origin,
            "Caddyfile 的 CDN 路径必须同时匹配基路径与子路径",
        )
        proxy_target = f"reverse_proxy 127.0.0.1:{PORT_LOCAL_CDN_BACKEND}"
        _expect((proxy_target in origin) != blocked, "阻断状态与反向代理目标不一致")
        if blocked:
            _expect("respond 503" in origin, "阻断态缺少 503")
    else:
        _expect(ORIGIN_KEY_HEADER not in content, "无 CDN 的拓扑不得渲染源站头守卫")
        _expect("reverse_proxy" not in content, "无 CDN 的拓扑不得渲染反向代理")
    for address in _site_addresses(state, spec):
        _expect(f"{address} {{" in content, f"Caddyfile 缺少站点地址：{address}")
    sites = (
        1
        if (spec.cert_topology == "single_le" and spec.cdn_provider != "none")
        or (spec.cdn_provider == "none" and not state.deploy_subscription)
        else 2
    )
    expected_loopback_binds = sites if spec.direct_reality else 0
    _expect(content.count("bind 127.0.0.1") == expected_loopback_binds, "回环站点数量与拓扑不一致")
    _expect("h2c://" not in content, "Caddyfile 不得使用已下线的 h2c 反向代理")
    # 伪装站各分支必须以互斥 handle 块排在兜底 404 之前，避免 Caddy 默认指令序吞掉 204/405。
    camo_order = (
        "handle @easy_x_camo_dotfiles { respond 404 }",
        "handle @easy_x_camo_auth {",
        "handle @easy_x_camo_page { file_server }",
        "handle @easy_x_camo_favicon { respond 204 }",
        "handle @easy_x_camo_bad_method { respond 405 }",
        "handle { respond 404 }",
    )
    # 按 matcher 定义切段：每个伪装站里 @easy_x_camo_dotfiles 出现两次（定义 + handle），
    # 直接按标识符切会把每段拆成两半，段数与站点数永远对不上。
    camo_sections = content.split("@easy_x_camo_dotfiles path */.*")[1:]
    _expect(len(camo_sections) == sites, "Caddyfile 伪装站路由数量与站点数量不一致")
    for section in camo_sections:
        normalized_camo = " ".join(section.split())
        positions = [normalized_camo.find(snippet) for snippet in camo_order]
        _expect(all(pos >= 0 for pos in positions), "伪装站缺少必需的互斥 handle 分支")
        _expect(positions == sorted(positions), "伪装站兜底 404 不得排在 204/405 守卫之前")


def _block(content: str, marker: str) -> str:
    start = content.find(marker)
    if start < 0:
        raise ConfigError(f"Caddyfile 缺少指令块：{marker}")
    depth = 0
    for index in range(content.find("{", start), len(content)):
        depth += {"{": 1, "}": -1}.get(content[index], 0)
        if depth == 0:
            return content[start : index + 1]
    raise ConfigError(f"Caddyfile 指令块花括号不平衡：{marker}")


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise ConfigError(message)
