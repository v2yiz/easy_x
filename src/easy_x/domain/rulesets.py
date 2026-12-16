"""The remote Mihomo rule sets easy_x mirrors on its own subscription host.

The subscription template keeps the upstream URL for every remote rule-provider:
six MetaCubeX meta-rules-dat MRS files plus the anti-AD ad-filter MRS.  At render
time the subscription renderer replaces those URLs with the deployment's own
``/ruleset/<segment>/<name>.mrs`` endpoint, and the server keeps a local copy of the
seven files under the subscription directory.  The segment is derived from the
deployment's owner token so the mirror path is not a fixed probe fingerprint and
does not rotate when an ``edit-sub`` adds or removes an allowed token.
"""

import hashlib
from dataclasses import dataclass

_META_RULES_BASE = "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo"
_ANTI_AD_MRS = "https://anti-ad.net/mihomo.mrs"
MIRROR_DIR_NAME = "ruleset"


def ruleset_mirror_segment(seed: str) -> str:
    """Opaque, owner-token-derived path segment for the public rule-set mirror."""
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class RemoteRuleSet:
    """One remote MRS and the size cap the Mihomo template gives it."""

    name: str
    url: str
    size_limit: int


REMOTE_RULESETS: tuple[RemoteRuleSet, ...] = (
    RemoteRuleSet(
        name="geosite-private",
        url=f"{_META_RULES_BASE}/geosite/private.mrs",
        size_limit=1048576,
    ),
    RemoteRuleSet(
        name="geosite-apple-cn",
        url=f"{_META_RULES_BASE}/geosite/apple-cn.mrs",
        size_limit=1048576,
    ),
    RemoteRuleSet(
        name="geosite-cn",
        url=f"{_META_RULES_BASE}/geosite/cn.mrs",
        size_limit=8388608,
    ),
    RemoteRuleSet(
        name="geosite-ai",
        url=f"{_META_RULES_BASE}/geosite/category-ai-!cn.mrs",
        size_limit=1048576,
    ),
    RemoteRuleSet(
        name="geosite-google",
        url=f"{_META_RULES_BASE}/geosite/google.mrs",
        size_limit=1048576,
    ),
    RemoteRuleSet(
        name="geoip-cn",
        url=f"{_META_RULES_BASE}/geoip/cn.mrs",
        size_limit=1048576,
    ),
    # anti-AD 官方去广告域名 MRS（约 10 万条 '+.' 后缀）。主路由把它前置 REJECT，
    # 与广告集重叠的旧直连域名已删除。size-limit 同时是 FlClash/Concord 的 MRS
    # 解压窗口上限；上游 zstd 帧窗口为 8 MiB（同 geosite-cn），不能按压缩体积收紧。
    RemoteRuleSet(
        name="ads-antiad",
        url=_ANTI_AD_MRS,
        size_limit=8388608,
    ),
)
