"""Golden snapshots of the rendered Caddyfile and Xray server config.

这些快照锁的是**布局**：行序、缩进、指令怎么拼。矩阵刻意收窄到「协议 × 阻断 × 是否
部署订阅」三根轴（24 份 = 4 拓扑 × 2 阻断 × 2 订阅形态的 16 份 Caddyfile + 4 拓扑 ×
2 阻断的 8 份 Xray 配置），其它维度（流量守卫、下载名、节点名）由
`tests/test_renderers.py` 的语义用例覆盖。

更新快照前必须逐行审阅 `git diff tests/snapshots/`，特别是下面这几行——它们是安全
不变量，`validate_caddyfile` / `validate_xray_server_config` 会再挡一次，快照被「看
一眼就更新」等于把这一层也扔掉：

- `@easy_x_valid_origin …`：源站头守卫，少了或改成恒真就是公网可绕
- `@easy_x_sub_denied …`：订阅 Token 白名单，多一个 Token 就是后门
- `map {query.token} {easy_x_sub_user} …` 与 `default @invalid`：Token→用户目录映射，
  多一行就是某个 Token 能读到别人的订阅，少 default 会把未知 Token 落到订阅根目录
- `root * …/subscriptions/users/{easy_x_sub_user}`：per-user 根目录，退回平铺的
  `root * …/subscriptions` 就是把整个订阅根交给任何持 Token 的请求
- `reverse_proxy …`：回源目标，写错就是把流量转给别处
- `bind 127.0.0.1`：直连 Reality 模式的回环监听，少了就是公网直连代理端口
- `bind 0.0.0.0`：模式 2 的纯 IPv4 监听，少了会监听 IPv6 绕过 UFW 白名单
- `respond 503`：阻断态兜底，改成别的状态码就是阻断失效
- Xray 快照里的 `api`（只 `StatsService`，听 127.0.0.1:10085）、`stats: {}` 与
  `policy.levels.0` 双计数开关：多一个服务就是多一份本机写权限，少一个开关就少记一半流量
- Xray 快照里的 `clients[].email`/`id`：每用户一行，email 就是 `user>>><email>` 统计器
  的键，重复或缺失都让流量记不到人头上

平时只比对；`EASY_X_UPDATE_SNAPSHOTS=1` 时才写盘。
"""

import difflib
import json
import os
from pathlib import Path

import pytest

from easy_x.renderers import render_caddyfile, render_xray_server_config
from tests.test_renderers import _caddy_paths, _no_sub_state, _state

_SNAPSHOT_ROOT = Path(__file__).resolve().parent / "snapshots"
_UPDATE_ENV = "EASY_X_UPDATE_SNAPSHOTS"
_DIFF_HEAD_LINES = 60
_PROTOCOLS = ("reality", "cloudflare", "reality-cloudfront", "reality-cloudflare")


def _caddy_name(protocol: str, blocked: bool, deploy_subscription: bool) -> str:
    """Snapshot stem for one Caddyfile case, shared by the file name and the case id."""
    state_part = "blocked" if blocked else "live"
    sub_part = "sub" if deploy_subscription else "nosub"
    return f"{protocol}-{state_part}-{sub_part}"


def _xray_name(protocol: str, blocked: bool) -> str:
    """Snapshot stem for one Xray server config case, shared by the file name and the case id."""
    return f"{protocol}-{'blocked' if blocked else 'live'}"


_CADDY_CASES = [
    pytest.param(
        protocol,
        blocked,
        deploy_subscription,
        id=_caddy_name(protocol, blocked, deploy_subscription),
    )
    for protocol in _PROTOCOLS
    for blocked in (False, True)
    for deploy_subscription in (True, False)
]

_XRAY_CASES = [
    pytest.param(protocol, blocked, id=_xray_name(protocol, blocked))
    for protocol in _PROTOCOLS
    for blocked in (False, True)
]


def _assert_snapshot(path: Path, rendered: str) -> None:
    """Overwrite ``path`` under the update switch, otherwise require an exact match."""
    relative = path.relative_to(_SNAPSHOT_ROOT)
    if os.environ.get(_UPDATE_ENV) == "1":
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(rendered, encoding="utf-8")
        return
    if not path.exists():
        pytest.fail(
            f"缺少快照文件：{relative.as_posix()}\n"
            f"先跑 {_UPDATE_ENV}=1 pytest tests/test_snapshots.py 生成，并逐行审阅 diff"
        )
    expected = path.read_text(encoding="utf-8")
    if rendered == expected:
        return
    diff = list(
        difflib.unified_diff(
            expected.splitlines(keepends=True),
            rendered.splitlines(keepends=True),
            fromfile=f"snapshot/{relative.as_posix()}",
            tofile="rendered",
            n=2,
        )
    )
    truncated = len(diff) > _DIFF_HEAD_LINES
    preview = "".join(diff[:_DIFF_HEAD_LINES])
    tail = f"\n… diff 共 {len(diff)} 行，上面只显示前 {_DIFF_HEAD_LINES} 行" if truncated else ""
    pytest.fail(f"渲染结果与快照不一致：{relative.as_posix()}{tail}\n{preview}")


@pytest.mark.parametrize(("protocol", "blocked", "deploy_subscription"), _CADDY_CASES)
def test_caddyfile_matches_snapshot(
    protocol: str, blocked: bool, deploy_subscription: bool
) -> None:
    state = _state(protocol) if deploy_subscription else _no_sub_state(protocol)
    rendered = render_caddyfile(state, _caddy_paths(), blocked=blocked)
    path = _SNAPSHOT_ROOT / "caddy" / f"{_caddy_name(protocol, blocked, deploy_subscription)}.txt"
    _assert_snapshot(path, rendered)


@pytest.mark.parametrize(("protocol", "blocked"), _XRAY_CASES)
def test_xray_server_config_matches_snapshot(protocol: str, blocked: bool) -> None:
    rendered = (
        json.dumps(
            render_xray_server_config(_state(protocol), blocked=blocked),
            ensure_ascii=False,
            indent=2,
        )
        + "\n"
    )
    path = _SNAPSHOT_ROOT / "xray" / f"{_xray_name(protocol, blocked)}.json"
    _assert_snapshot(path, rendered)
