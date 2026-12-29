"""Caddyfile rendering for every topology, plus safety-semantics validation.

本模块含一个只覆盖本仓产出子集的块解析器（`_parse_caddyfile`）：安全不变量全部写成
解析树上的路径断言，新增指令请先加进解析矩阵测试
（`tests/test_renderers.py` 的 `test_caddyfile_parse_matrix`）。
"""

from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass

from easy_x.domain.constants import (
    ORIGIN_KEY_HEADER,
    PORT_LOCAL_CDN_BACKEND,
    PORT_LOCAL_REALITY_CAMOUFLAGE,
    PORT_PUBLIC_HTTPS,
)
from easy_x.domain.errors import ConfigError
from easy_x.domain.models import State
from easy_x.domain.rulesets import MIRROR_DIR_NAME, REMOTE_RULESETS, ruleset_mirror_segment
from easy_x.domain.topology import TopologySpec, get_topology

_SUB_PATHS = "/subscribe /sub"
_SUB_HEADERS = (
    'Vary "User-Agent"',
    'Cache-Control "no-store, no-cache, must-revalidate, max-age=0"',
    'Pragma "no-cache"',
    'X-Content-Type-Options "nosniff"',
    'X-Robots-Tag "noindex, nofollow, noarchive"',
)
_YAML_FLAGS = ("clash", "mihomo", "meta", "stash", "yaml")
_BASE64_FLAGS = ("base64", "uri", "v2ray", "shadowrocket")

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

# 订阅目录占位符：Caddy 的 `map` 把它设成 `<username_lower>`，唯一那行 `root` 再拼到
# `subscriptions/users/` 下。两处必须逐字一致，所以共用一个常量。
_SUB_USER_VAR = "{easy_x_sub_user}"

_SUB_ROUTE_HEAD = (
    "%(indent)s%(sub_path_matcher)s",
    "",
    "%(indent)shandle @easy_x_sub {",
    "%(indent)s\troute {",
    *("%(indent)s\t\theader " + header for header in _SUB_HEADERS),
    "",
    "%(indent)s\t\t%(sub_bad_method_matcher)s",
    "%(indent)s\t\t%(sub_bad_method_respond)s",
    "%(indent)s\t\t%(sub_denied_matcher)s",
    "%(indent)s\t\t%(sub_denied_respond)s",
)

_SUB_ROUTE_USERINFO = ('%(indent)s\t\theader Subscription-Userinfo "{file.%(userinfo)s}"',)

_SUB_ROUTE_UNAVAILABLE = (
    "%(indent)s\t\trespond 503",
    "%(indent)s\t}",
    "%(indent)s}",
    "",
)

_SUB_ROUTE_MATCHERS = (
    "%(indent)s\t\t@easy_x_sub_yaml_flag expression {query.flag}.lowerAscii() in [%(yaml_flags)s]",
    "%(indent)s\t\t@easy_x_sub_base64_flag expression "
    "{query.flag}.lowerAscii() in [%(base64_flags)s]",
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

# 健康检查端点只允许存在于运维探测里：任何一行把它挂进 Caddyfile 都是公网可探。
_HEALTH_PATH = "/easy_x-health"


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
    backend = f"127.0.0.1:{PORT_LOCAL_CDN_BACKEND}"
    if spec.cdn_transport == "xhttp":
        # XHTTP stream-up 只能跨 HTTP/2 prior-knowledge 转发，`proxy_pass` 式的 HTTP/1.1
        # 不成立；flush_interval -1 关掉响应缓冲，否则长下行流会被 Caddy 攒成整块。
        proxy_lines: tuple[str, ...] = (
            f"\t\t\t\treverse_proxy h2c://{backend} {{",
            "\t\t\t\t\tflush_interval -1",
            "\t\t\t\t}",
        )
    else:
        proxy_lines = (f"\t\t\t\treverse_proxy {backend}",)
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
            proxy_lines=proxy_lines,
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
        proxy_lines=proxy_lines,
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
    proxy_lines: tuple[str, ...],
) -> list[str]:
    """One loopback site: origin-guarded when the topology has a CDN, token-only otherwise."""
    guarded = spec.edge_guard == "origin_secret"
    indent = "\t\t\t" if guarded else "\t\t"
    values = {
        "indent": indent,
        "userinfo": paths.userinfo_file,
        "sub_path_matcher": _sub_path_matcher_line(),
        "sub_bad_method_matcher": _sub_bad_method_matcher_line(),
        "sub_bad_method_respond": _sub_bad_method_respond_line(),
        "sub_denied_matcher": _sub_denied_matcher_line(state),
        "sub_denied_respond": _sub_denied_respond_line(),
        "yaml_flags": _cel_list(_YAML_FLAGS),
        "base64_flags": _cel_list(_BASE64_FLAGS),
    }
    # 非 Reality 拓扑（模式 2）显式只绑 IPv4 0.0.0.0：UFW 基线为 IPV6=no，若留空
    # Caddy 会默认监听 [::]:443，公网 IPv6 直连源站会完全绕过 UFW 白名单。
    lines = [
        f"{address} {{",
        "\tbind 127.0.0.1" if spec.direct_reality else "\tbind 0.0.0.0",
        f"\ttls {cert_file} {key_file}",
        "\theader -Server",
        "",
        "\troute {",
    ]
    if guarded:
        lines += [
            f"\t\t{_origin_guard_line(state)}",
            "\t\thandle @easy_x_valid_origin {",
            f"\t\t\t{_vless_matcher_line(state)}",
            "\t\t\thandle @easy_x_vless {",
            *(["\t\t\t\trespond 503"] if blocked else proxy_lines),
            "\t\t\t}",
            "",
        ]
    if state.deploy_subscription:
        lines += _render_template(_SUB_ROUTE_HEAD, values)
        if subscription_ok:
            # 同一个订阅 URL 按 Token 分到各自的用户目录：map 只认逐字白名单，
            # 未命中的 Token 走 default 落到 `@invalid`（不可用的占位路径），
            # 403 已经在上面把它们拦掉，这里再兜一层避免落到订阅根目录。
            body = f"{indent}\t\t"
            lines.append(f"{body}map {{query.token}} {_SUB_USER_VAR} {{")
            lines += [
                f"{body}\t{token} {username}" for token, username in _sub_user_map_entries(state)
            ]
            lines.append(f"{body}\tdefault @invalid")
            lines.append(f"{body}}}")
            lines.append(f"{body}root * {paths.subscription_dir}/users/{_SUB_USER_VAR}")
        if spec.traffic_guard:
            lines += _render_template(_SUB_ROUTE_USERINFO, values)
        if not subscription_ok:
            lines += _render_template(_SUB_ROUTE_UNAVAILABLE, values)
        else:
            lines += _render_template(_SUB_ROUTE_MATCHERS, values)
            lines += _mihomo_handler("@easy_x_sub_yaml_flag", state, indent)
            lines += _base64_handler("@easy_x_sub_base64_flag", indent)
            lines += _mihomo_handler("@easy_x_sub_yaml_ua", state, indent)
            lines += _base64_handler(None, indent)
            lines += _render_template(_SUB_ROUTE_TAIL, values)
        if subscription_ok:
            # 规则集镜像与订阅同站同源（且在源站头守卫作用域内）。Mode 1 没有源站头
            # 守卫，路径里用由 owner_token 派生、不可预测的段，避免固定路径探测指纹；
            # 内容只是 MetaCubeX 的公开 MRS，所以不再要求 Token。
            lines += [
                f"{indent}{_ruleset_matcher_line(state)}",
                f"{indent}handle @easy_x_ruleset {{",
                f"{indent}\troute {{",
                f"{indent}\t\t{_ruleset_bad_method_matcher_line()}",
                f"{indent}\t\trespond @easy_x_ruleset_bad_method 405",
                f'{indent}\t\theader X-Robots-Tag "noindex, nofollow, noarchive"',
                f'{indent}\t\theader X-Content-Type-Options "nosniff"',
                f'{indent}\t\theader Cache-Control "no-store"',
                f"{indent}\t\turi strip_prefix {_ruleset_path_base(state)}",
                f"{indent}\t\troot * {paths.subscription_dir}/{MIRROR_DIR_NAME}",
                f"{indent}\t\tfile_server",
                f"{indent}\t}}",
                f"{indent}}}",
            ]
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


def _mihomo_handler(matcher: str, state: State, indent: str) -> list[str]:
    body = f"{indent}\t\t"
    return [
        f"{body}handle {matcher} {{",
        f'{body}\theader Content-Disposition "attachment; filename={state.sub_download_name}"',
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


def _origin_guard_line(state: State) -> str:
    """The origin-secret matcher line, character for character as rendered."""
    secret = state.origin_header_secret
    if secret is None:
        raise ConfigError(f"{state.protocol.value} 缺少源站头密钥")
    return (
        f"@easy_x_valid_origin expression "
        f"{{http.request.header.{ORIGIN_KEY_HEADER}}} == '{secret.reveal()}'"
    )


def _sub_path_matcher_line() -> str:
    """The subscription path matcher line, character for character as rendered."""
    return f"@easy_x_sub path {_SUB_PATHS}"


def _sub_bad_method_matcher_line() -> str:
    """The non-GET/HEAD matcher definition, character for character as rendered.

    matcher 定义本身不拦截任何请求，但它决定下面那条 `respond … 405` 会不会被触发：
    改成 `path /__never__` 之类的空 matcher 后，405 永远不执行（方法限制消失）。
    """
    return "@easy_x_sub_bad_method not method GET HEAD"


def _sub_user_map_entries(state: State) -> tuple[tuple[str, str], ...]:
    """Every accepted Token with the user directory it maps to, as ``(token, username_lower)``.

    403 白名单与 `map {query.token} {easy_x_sub_user}` 的映射行必须出自这一个序列：
    各处各算一遍就可能出现「放行了某个 Token，但 map 里指向的不是它自己的目录」。
    """
    return tuple(
        sorted(
            (secret.reveal(), username.lower())
            for username, secret in state.subscription_config.allowed_tokens.items()
        )
    )


def _sub_denied_matcher_line(state: State) -> str:
    """The token guard definition, character for character as rendered.

    白名单逐字来自 state：`&& false`（置空鉴权）、多一个后门 Token、换成通配都在
    `validate_caddyfile` 里被整行相等拦下。
    """
    tokens = ",".join(f"'{token}'" for token, _ in _sub_user_map_entries(state))
    return f"@easy_x_sub_denied expression !({{query.token}} in [{tokens}])"


def _vless_matcher_line(state: State) -> str:
    """The CDN proxy path matcher line, character for character as rendered."""
    return f"@easy_x_vless path {state.vless_path} {state.vless_path}/*"


def _sub_bad_method_respond_line() -> str:
    """The non-GET/HEAD rejection, character for character as rendered."""
    return "respond @easy_x_sub_bad_method 405"


def _ruleset_path_base(state: State) -> str:
    """The owner-token-derived public path prefix of the rule-set mirror."""
    return f"/ruleset/{ruleset_mirror_segment(state.owner_token.reveal())}"


def _ruleset_matcher_line(state: State) -> str:
    """The owner-token-derived path matcher of the server-hosted rule-set mirror."""
    base = _ruleset_path_base(state)
    paths = " ".join(f"{base}/{ruleset.name}.mrs" for ruleset in REMOTE_RULESETS)
    return f"@easy_x_ruleset path {paths}"


def _ruleset_bad_method_matcher_line() -> str:
    """The non-GET/HEAD matcher of the rule-set mirror route."""
    return "@easy_x_ruleset_bad_method not method GET HEAD"


def _sub_denied_respond_line() -> str:
    """The invalid-token rejection, character for character as rendered."""
    return "respond @easy_x_sub_denied 403"


@dataclass(frozen=True)
class _CaddyNode:
    """One parsed Caddyfile node: its comment-free text, line number and block children."""

    text: str
    lineno: int
    tokens: tuple[str, ...]
    children: tuple["_CaddyNode", ...] = ()

    @property
    def label(self) -> str:
        """The directive with runs of whitespace collapsed, for structural comparison."""
        return " ".join(self.tokens)


_LOOPBACK_BIND = ("bind", "127.0.0.1")
_IPV4_PUBLIC_BIND = ("bind", "0.0.0.0")
# `handle` 闭集的预期是布局常量：新增一个 handler 必须先在这里登记，否则校验拒绝。
_CAMO_MATCHERS = ("dotfiles", "auth", "page", "favicon", "bad_method")
_CAMOUFLAGE_HANDLES = (*[f"handle @easy_x_camo_{name}" for name in _CAMO_MATCHERS], "handle")
_SUB_DISPATCHERS = ("yaml_flag", "base64_flag", "yaml_ua")
_SUBSCRIPTION_HANDLES = (
    *[
        label
        for name in _SUB_DISPATCHERS
        for label in (f"handle @easy_x_sub_{name}", "handle @easy_x_sub_all", "handle")
    ],
    "handle @easy_x_ruleset",
    "handle @easy_x_sub_all",
    "handle",
)


def _parse_caddyfile(content: str) -> tuple[_CaddyNode, ...]:
    """Parse the Caddyfile subset this repo renders into a tree of block nodes.

    支持 `label {` / `directive {` 开块、单独一行 `}` 收块、一行一条指令（含
    `matcher 参数…` 形式），并剥掉行内 `#` 注释——引号内的 `#` 是正文
    （`header X "a#b"` 保持完整）。块只由“整行最后一个 `{`”界定，`{path}`、
    `{query.token}`、`"…{…}…"` 这类占位符留在指令文本里。

    这里只对四种结构性错误抛 `ConfigError`（都带行号）：引号没有闭合、`}` 没有配对的
    `{`、一行里出现行内 `{`/`}`（开块与收块必须各自独占一行）、块到文件结束仍未闭合。
    其余一律不判：一行写两条指令不会在这里报错，它变成一个多 token 节点（`text` 是整行、
    `tokens` 是这行拆出来的全部词），由 `validate_caddyfile` 的整行逐字相等 / token 前缀
    计数断言失配拦下。解析器只覆盖本仓产出的子集，遇到新写法先扩解析器与
    `test_caddyfile_parse_matrix`。
    """
    root: list[_CaddyNode] = []
    stack: list[tuple[str, int, tuple[str, ...], list[_CaddyNode]]] = []
    current = root
    for lineno, raw in enumerate(content.splitlines(), start=1):
        tokens: list[str] = []
        word: list[str] = []
        quote = ""
        escaped = False
        cut = len(raw)
        for index, char in enumerate(raw):
            if quote:
                # `\` 转义下一个字符（连转义符本身一起留在 token 里）；引号字符收尾。
                if char == quote and not escaped:
                    quote = ""
                escaped = char == "\\" and not escaped
                word.append(char)
                continue
            if char in '"`':
                quote = char
                word.append(char)
                continue
            if char == "#" and not word:
                # 行内注释：`#` 起一个 token 时到行尾全是注释；引号内的 `#` 是正文。
                cut = index
                break
            if char.isspace():
                if word:
                    tokens.append("".join(word))
                    word = []
                continue
            word.append(char)
        if quote:
            raise ConfigError(f"Caddyfile 第 {lineno} 行的引号没有闭合")
        if word:
            tokens.append("".join(word))
        text = raw[:cut].strip()
        if not text:
            continue
        if tokens == ["}"]:
            if not stack:
                raise ConfigError(f"Caddyfile 第 {lineno} 行的 `}}` 没有配对的 `{{`")
            head, start, opening, _ = stack.pop()
            closed = _CaddyNode(head, start, opening, tuple(current))
            current = stack[-1][3] if stack else root
            current.append(closed)
            continue
        if tokens[-1] == "{":
            children: list[_CaddyNode] = []
            stack.append((text, lineno, tuple(tokens[:-1]), children))
            current = children
            continue
        if "{" in tokens or "}" in tokens:
            raise ConfigError(
                f"Caddyfile 第 {lineno} 行是不支持的行内块写法：开块与收块必须各自独占一行"
            )
        current.append(_CaddyNode(text, lineno, tuple(tokens)))
    if stack:
        head, start, _, _ = stack[-1]
        raise ConfigError(f"Caddyfile 第 {start} 行的 `{head}` 到文件结束都没有闭合")
    return tuple(root)


def _walk(nodes: Sequence[_CaddyNode]) -> Iterator[_CaddyNode]:
    """Every node of the subtree, parents before their children."""
    for node in nodes:
        yield node
        yield from _walk(node.children)


def _unique(node: _CaddyNode, tokens: tuple[str, ...], message: str) -> _CaddyNode:
    """The single direct child matching ``tokens``; ``message`` says what it protects."""
    matches = [child for child in node.children if child.tokens == tokens]
    if len(matches) != 1:
        raise ConfigError(message)
    return matches[0]


def _expect_lines(nodes: Sequence[_CaddyNode], line: str, expected: int, message: str) -> None:
    """Assert exactly ``expected`` nodes of this subtree equal ``line`` verbatim."""
    _expect(sum(node.text == line for node in _walk(nodes)) == expected, message)


def _expect_directives(
    nodes: Sequence[_CaddyNode], tokens: tuple[str, ...], expected: int, message: str
) -> None:
    """Assert exactly ``expected`` nodes of this subtree open with ``tokens``."""
    _expect(
        sum(node.tokens[: len(tokens)] == tokens for node in _walk(nodes)) == expected,
        message,
    )


def validate_caddyfile(
    content: str,
    *,
    state: State,
    blocked: bool = False,
    subscription_ok: bool = True,
    paths: CaddyPaths | None = None,
) -> None:
    """Assert the safety semantics the rendered Caddyfile must never lose.

    行序与缩进由 `tests/snapshots/` 的金快照锁定；这里只守那些能说清“改了就是破防线”的
    语义，全部写成 `_parse_caddyfile` 解析树上的路径断言：安全语义行按整行逐字相等，结构
    指令（`handle`/`bind`/`reverse_proxy`）与三个小闭集（`handle` 多重集合、顶层站点集合、
    `bind` 地址集合）按 token 相等——多一个空格不等于多一条指令，多一条指令却是真的多一条
    路由。

    ``paths`` 显式传入时，per-user ``root`` 的绝对路径逐字比对到 ``paths.subscription_dir``；
    不传时只校验它以 ``/users/{easy_x_sub_user}`` 结尾，这样既有的无参调用不必改签。
    订阅产物一定要落到 ``subscriptions/users/<username_lower>/``：两个目录层级混了，订阅就
    要么取不到、要么把别人的目录交出去。

    边界（写给以后改它的人，审计再提同类构造以本条为准）：

    - 它只消费本仓渲染器在内存里的产物，**不是**“防有人手工改配置”的安全边界：能改
      `/etc/easy_x/caddy/Caddyfile` 的人已经是 root，改完直接 `caddy reload` 就行，
      Python 侧任何断言都拦不住。
    - 唯一职责：渲染器自身发生回归时，在写盘与重载之前 fail-closed。
    - 布局漂移（行序、缩进、指令怎么拼）由 `tests/snapshots/` 锁定；本函数只表达安全
      语义，不要把它扩成第二份快照。
    - 已知未覆盖：站点块内、任何 `handle` 之外的插入（如站点级 `file_server` / `respond` /
      `root`）；行内 `#` 注释伪装的极端组合；守卫定义绑定到具体站点（多站点拓扑）。
    - 新增指令或块必须同时更新 `handle` 闭集常量（`_CAMOUFLAGE_HANDLES` /
      `_SUBSCRIPTION_HANDLES`）与 `tests/test_renderers.py` 的矩阵用例，否则合法产物会被
      判成非法——闭集只认“登记过的形状”。
    - 不校验 Caddy 语法合法性（那是 `caddy validate` / `caddy run` 的事）。
    """
    spec = get_topology(state.protocol)
    guarded = spec.edge_guard == "origin_secret"
    deployed = state.deploy_subscription
    wanted = 1 if deployed else 0
    nodes = _parse_caddyfile(content)
    addresses = _site_addresses(state, spec)
    # 站点标签就是路由入口：多一个站点头就多一套能把任意 handle 摆到守卫之外的路由。
    _expect(
        [node.label for node in nodes] == ["", *addresses],
        f"顶层站点必须恰好是 {list(addresses)} 这些标签加一个全局选项块：一个不多一个不少",
    )
    sites = nodes[1:]
    routes = [
        _unique(site, ("route",), f"站点 {site.label} 必须恰有一个 route 块") for site in sites
    ]
    # 绑定地址按 token 判定：Reality 拓扑固定回环 127.0.0.1；非 Reality 拓扑（模式 2）
    # 固定 IPv4 0.0.0.0，避免 Caddy 默认监听 [::]:443 绕过 IPV6=no 的 UFW 白名单。
    expected_bind = _LOOPBACK_BIND if spec.direct_reality else _IPV4_PUBLIC_BIND
    for site in sites:
        _expect_directives(
            site.children,
            ("bind",),
            1,
            (
                f"站点 {site.label} 必须恰好一行回环绑定 bind 127.0.0.1：少了就是公网直连代理端口"
                if spec.direct_reality
                else (
                    f"站点 {site.label} 必须恰好一行 IPv4 绑定 bind 0.0.0.0："
                    "否则会监听 IPv6 绕过 UFW 白名单"
                )
            ),
        )
    _expect(
        {node.tokens for node in _walk(nodes) if node.tokens[:1] == ("bind",)} == {expected_bind},
        (
            "bind 的地址参数必须恰为 127.0.0.1：多绑一个地址同样是把代理端口交给公网"
            if spec.direct_reality
            else "bind 的地址参数必须恰为 0.0.0.0：禁止绑定 IPv6 或额外地址绕过 UFW 白名单"
        ),
    )
    _expect(
        not [token for node in _walk(nodes) for token in node.tokens if _HEALTH_PATH in token],
        f"Caddyfile 不得暴露健康检查端点 {_HEALTH_PATH}",
    )
    # 关键块（守卫/代理/订阅）的位置与份数由下面的树路径断言和 handle 闭集共同钉住：
    # 同名块多一份就多一条能抢在真正那块之前命中的路径。
    guard: _CaddyNode | None = None
    vless: _CaddyNode | None = None
    if guarded:
        # 守卫只允许挂在受保护站点的 route 下：搬进别的站点，受保护的请求就不再要源站头。
        guard = _unique(
            routes[-1],
            ("handle", "@easy_x_valid_origin"),
            "受保护站点的 route 下必须恰有一个 handle @easy_x_valid_origin",
        )
        _expect_lines(
            routes[-1].children,
            _origin_guard_line(state),
            1,
            "Caddyfile 缺少源站头守卫或守卫被改写成非逐字比较（`expression true || …` 恒真）",
        )
        vless = _unique(
            guard,
            ("handle", "@easy_x_vless"),
            "CDN 代理 handle @easy_x_vless 必须恰好一份且留在守卫作用域里",
        )
    # 订阅必须留在守卫作用域内：搬到守卫之外，订阅就在没有源站头校验的情况下对公网裸奔。
    # 渲染把两条 respond 放在 `handle @easy_x_sub` 的 route 里，所以“受保护站点下的守卫块
    # 里恰有一份”落成树路径上的“守卫子树里恰一行”，更深的层级由下面订阅块的直接子节点
    # 断言钉住。
    scope = guard if guard is not None else routes[-1]
    for line, gap in (
        (_sub_denied_respond_line(), "Token 校验形同虚设，任何持 /subscribe 的请求都会拿到订阅"),
        (_sub_bad_method_respond_line(), "非 GET/HEAD 请求越过方法限制直接落到订阅分发上"),
    ):
        _expect_lines(
            scope.children,
            line,
            wanted,
            f"守卫作用域内必须恰好一行 `{line}`：缺这条则{gap}",
        )
    if not deployed:
        _expect(
            not [node for node in _walk(nodes) if node.tokens[:1] == ("map",)],
            "未部署订阅的拓扑不得出现任何 map：多出的 map 能把 query 变量改写成任意值",
        )
    if deployed:
        sub = _unique(
            scope,
            ("handle", "@easy_x_sub"),
            "订阅处理器 handle @easy_x_sub 必须恰好一份且在源站头守卫的作用域里",
        )
        sub_route = _unique(
            sub, ("route",), "订阅处理器 handle @easy_x_sub 必须恰有一个 route 子节点"
        )
        children = sub_route.children
        # 两条 respond 必须是 route 的直接子节点：塞进更深一层的 handle 里，行号仍排在
        # file_server 之前，但那个 handle 永远命中不到，两条限制就永不执行。
        denied = [i for i, child in enumerate(children) if child.text == _sub_denied_respond_line()]
        method = [
            i for i, child in enumerate(children) if child.text == _sub_bad_method_respond_line()
        ]
        _expect(
            len(denied) == 1 and len(method) == 1,
            "两条订阅拒绝响应必须是 `handle @easy_x_sub` 的 route 的直接子节点：挪进更深的"
            " handle 块里就永不执行，Token 与方法限制只剩门牌号",
        )
        # 不可用态必须整块 503 且一行 file_server 都不能有；可服务态反之。
        _expect_lines(
            sub.children,
            "respond 503",
            0 if subscription_ok else 1,
            "订阅块的 503 兜底与可用状态不一致：不可用态必须整块 503，可服务态不能有 503",
        )
        _expect_directives(
            sub.children,
            ("file_server",),
            1 if subscription_ok else 0,
            "订阅块的可服务态必须恰有一行 file_server，不可用态一行都不能有（含更深层）",
        )
        if not subscription_ok:
            _expect(
                not [node for node in _walk(nodes) if node.tokens[:1] == ("map",)]
                and not [
                    node for node in _walk(sub_route.children) if node.tokens[:1] == ("root",)
                ],
                "订阅不可用态必须整块 503：map 与 root 一行都不能有，否则 503 之外还能从磁盘"
                "读到订阅产物",
            )
        if subscription_ok:
            # route 保序：file_server 排到两条 respond 之后，两条限制永远轮不到执行。
            serving = [
                i for i, child in enumerate(children) if child.tokens[:1] == ("file_server",)
            ]
            _expect(
                len(serving) == 1 and denied[0] < serving[0] and method[0] < serving[0],
                "订阅 route 的 file_server 必须是直接子节点且排在两条 respond 之后：route "
                "保序，排到它之后的响应永远不会执行",
            )
            # Token→用户目录的 map 全文件唯一且是 route 直接子节点：挂在别处的第二份 map
            # 能把 query.token 改写成任何用户目录，403 白名单再也管不住它。
            map_at = [i for i, child in enumerate(children) if child.tokens[:1] == ("map",)]
            _expect(
                len(map_at) == 1
                and len([node for node in _walk(nodes) if node.tokens[:1] == ("map",)]) == 1
                and children[map_at[0]].tokens == ("map", "{query.token}", _SUB_USER_VAR)
                and bool(children[map_at[0]].children),
                "订阅可服务态必须恰有一个 `map {query.token} {easy_x_sub_user}` 块且是 "
                "`handle @easy_x_sub` 的 route 直接子节点：挂到别处的第二份 map 能把 "
                "query.token 改写成任何值",
            )
            # 映射行逐字等于渲染期那组 (Token, 用户名小写) + default：多一条就是给某个
            # Token 开的后门目录，少一条则合法用户落到 @invalid 上取不到订阅。
            _expect(
                [child.tokens for child in children[map_at[0]].children]
                == [*_sub_user_map_entries(state), ("default", "@invalid")],
                "订阅 map 的映射行必须逐字等于渲染期的 (Token, 用户名小写) 清单加一行 "
                "`default @invalid`：多一条映射就是某个 Token 能读到别人订阅目录的后门",
            )
            root_at = [i for i, child in enumerate(children) if child.tokens[:1] == ("root",)]
            _expect(
                len(root_at) == 1
                and len(
                    [node for node in _walk(sub_route.children) if node.tokens[:1] == ("root",)]
                )
                == 1,
                "订阅 route 子树必须恰有一行 root 且是 route 直接子节点：多一份 root 会把"
                "订阅根目录或另一个用户目录再暴露一次",
            )
            _expect(
                denied[0] < map_at[0] < root_at[0] < serving[0],
                "订阅 route 的 map 与 per-user root 必须排在 403 与 file_server 之前：route "
                "保序，排在它们之后的映射与根目录永远轮不到生效",
            )
            root_tokens = children[root_at[0]].tokens
            _expect(
                root_tokens == ("root", "*", f"{paths.subscription_dir}/users/{_SUB_USER_VAR}")
                if paths is not None
                else (
                    len(root_tokens) == 3
                    and root_tokens[:2] == ("root", "*")
                    and root_tokens[2].startswith("/")
                    and root_tokens[2].endswith(f"/users/{_SUB_USER_VAR}")
                ),
                "订阅 per-user root 必须逐字指向 subscriptions/users/{easy_x_sub_user}："
                "指向别处就是把别的用户目录或订阅根目录交出去",
            )
            ruleset = _unique(
                scope,
                ("handle", "@easy_x_ruleset"),
                "规则集镜像 handle @easy_x_ruleset 必须恰有一份且在源站头守卫作用域内",
            )
            ruleset_route = _unique(
                ruleset,
                ("route",),
                "规则集镜像 handle 必须恰有一个 route 子节点（否则指令会被重新排序）",
            )
            ruleset_children = ruleset_route.children
            _expect_directives(
                ruleset.children,
                ("file_server",),
                1,
                "规则集镜像 handle 必须用 file_server 提供订阅目录下的只读 MRS 文件",
            )
            _expect_directives(
                ruleset.children,
                ("root",),
                1,
                "规则集镜像 handle 必须显式 root 到订阅目录，否则会落到伪装站或别处",
            )
            root_directives = [
                child for child in _walk(ruleset.children) if child.tokens[:1] == ("root",)
            ]
            _expect(
                len(root_directives) == 1
                and root_directives[0].tokens[-1].endswith(f"/{MIRROR_DIR_NAME}"),
                "规则集镜像 root 必须收窄到 subscriptions/ruleset/，不能暴露订阅根目录",
            )
            _expect_directives(
                ruleset.children,
                ("header",),
                3,
                "规则集镜像 handle 必须带防索引、nosniff 与 no-store 三个响应头",
            )
            _expect_lines(
                ruleset.children,
                _ruleset_bad_method_matcher_line(),
                1,
                "规则集镜像必须限制 method GET/HEAD，非 GET/HEAD 返回 405",
            )
            _expect_lines(
                ruleset.children,
                "respond @easy_x_ruleset_bad_method 405",
                1,
                "规则集镜像的 method 拒绝必须真的被 respond 引用",
            )
            _expect_lines(
                ruleset.children,
                f"uri strip_prefix {_ruleset_path_base(state)}",
                1,
                "规则集镜像必须用 uri strip_prefix 去掉 /ruleset/<segment> 前缀，"
                "才会映射到磁盘上的 ruleset/<name>.mrs",
            )
            serving_at = [
                index
                for index, child in enumerate(ruleset_children)
                if child.tokens[:1] == ("file_server",)
            ]
            deny_at = [
                index
                for index, child in enumerate(ruleset_children)
                if child.text == "respond @easy_x_ruleset_bad_method 405"
            ]
            strip_at = [
                index
                for index, child in enumerate(ruleset_children)
                if child.tokens[:2] == ("uri", "strip_prefix")
            ]
            _expect(
                len(serving_at) == 1
                and len(deny_at) == 1
                and len(strip_at) == 1
                and max(deny_at[0], strip_at[0]) < serving_at[0],
                "规则集镜像 route 的 respond 405 与 uri strip_prefix 必须排在 file_server 之前",
            )
    # matcher 定义行必须逐字等于渲染期那几行：matcher 本身不拦截请求，删掉或换成通配后
    # 它们守护的路由就再也命中不到，而按指令名计数看不出来。
    for line, expected, hint in (
        (_sub_path_matcher_line(), wanted, "订阅路径 matcher"),
        (_sub_denied_matcher_line(state), wanted, "订阅鉴权守卫"),
        (_sub_bad_method_matcher_line(), wanted, "订阅方法 matcher"),
        (_ruleset_matcher_line(state), wanted if subscription_ok else 0, "规则集镜像 matcher"),
        (
            _ruleset_bad_method_matcher_line(),
            wanted if subscription_ok else 0,
            "规则集镜像 method matcher",
        ),
        (_vless_matcher_line(state), 1 if guarded else 0, "CDN 路径 matcher"),
    ):
        _expect_lines(nodes, line, expected, f"{hint} 必须恰好一行且逐字等于渲染期的 `{line}`")
    # reverse_proxy 只允许出现在 CDN 代理块里，阻断态一处都不能有。
    scheme = "h2c://" if spec.cdn_transport == "xhttp" else ""
    backend = f"{scheme}127.0.0.1:{PORT_LOCAL_CDN_BACKEND}"
    proxies = [node for node in _walk(nodes) if node.tokens[:1] == ("reverse_proxy",)]
    in_block = (
        [child for child in vless.children if child.tokens[:1] == ("reverse_proxy",)]
        if vless is not None
        else []
    )
    _expect(
        len(proxies) == len(in_block) == (0 if blocked or not guarded else 1),
        "Caddyfile 的 reverse_proxy 必须只出现在 CDN 代理块里且数量与阻断态一致：多一份副本"
        "会把订阅或伪装站流量也转发出去",
    )
    if in_block:
        # XHTTP 只能跨 HTTP/2 prior-knowledge（h2c://）转发且要关掉响应缓冲；WS 都不能有。
        _expect(
            in_block[0].tokens[1:] == (backend,)
            and [child.tokens for child in in_block[0].children]
            == ([("flush_interval", "-1")] if spec.cdn_transport == "xhttp" else []),
            "CDN 代理块必须逐字等于期望回源目标，并让 h2c 与 flush_interval 跟拓扑传输一致",
        )
    if vless is not None:
        _expect_lines(
            vless.children,
            "respond 503",
            1 if blocked else 0,
            "阻断态缺少 503" if blocked else "非阻断态的 CDN 代理块不得输出 503",
        )
    # `Subscription-Userinfo` 按“指令名 + 参数 token”判定：下载名也渲染进 `filename=`，
    # 按子串判会把合法模式误杀。
    _expect_directives(
        nodes,
        ("header", "Subscription-Userinfo"),
        1 if spec.traffic_guard and deployed else 0,
        "Subscription-Userinfo 响应头与拓扑不一致：流量守卫开启时必须恰有一行"
        "`header Subscription-Userinfo …`（客户端靠它显示当月用量），未开启时不得输出",
    )
    # handle 闭集：全文件所有 `handle …` 的多重集合必须恰好等于本拓扑的预期。多一个
    # `handle /subscribe { root * …; file_server }` 会用自己的 matcher 抢在守卫之前命中，
    # 在没有任何源站头与 Token 校验的情况下把订阅目录交出去，而三处同名块的计数都没变。
    expected_handles: Counter[str] = Counter()
    for _ in sites:
        expected_handles.update(_CAMOUFLAGE_HANDLES)
    if spec.cdn_provider != "none" or deployed:
        # 边缘站点由 `_guarded_site` 渲染：伪装站整块套在一个兜底 `handle {` 里。
        expected_handles["handle"] += 1
    if guarded:
        expected_handles.update(("handle @easy_x_valid_origin", "handle @easy_x_vless", "handle"))
    if deployed:
        expected_handles["handle @easy_x_sub"] += 1
        if subscription_ok:
            expected_handles.update(_SUBSCRIPTION_HANDLES)
    _expect(
        Counter(node.label for node in _walk(nodes) if node.tokens[:1] == ("handle",))
        == expected_handles,
        f"handle 块必须恰是本拓扑预期的多重集合 {dict(sorted(expected_handles.items()))}："
        "多出来的 handle 会用自己的 matcher 抢在守卫/订阅块之前命中请求",
    )


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise ConfigError(message)
