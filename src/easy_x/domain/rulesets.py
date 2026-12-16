"""The remote Mihomo rule sets easy_x mirrors on its own subscription host.

The subscription template still carries the upstream jsDelivr URL for every remote
rule-provider (a copy of the official MetaCubeX meta-rules-dat MRS).  At render time
the subscription renderer replaces those URLs with the deployment's own
``/ruleset/<segment>/<name>.mrs`` endpoint, and the server keeps a local copy of the
six files under the subscription directory.  The segment is derived from the
deployment's owner token so the mirror path is not a fixed probe fingerprint and
does not rotate when an ``edit-sub`` adds or removes an allowed token.
"""

import hashlib
from dataclasses import dataclass

_META_RULES_BASE = "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo"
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
)
