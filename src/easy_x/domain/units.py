"""Human-readable traffic sizes shared by CLI text output and workflow warnings.

文本输出统一按二进制 GB（1024³）换算：用量保留两位小数（不足 1 GB 也用小数），
上限/阈值用整数 GB。账本、state、``--json`` 与 ``Subscription-Userinfo`` 响应头
仍是原始字节，不经过这里。
"""

BYTES_PER_GB = 1024**3


def format_gb(size_bytes: int) -> str:
    """Render a byte amount as GB with two decimals (sub-GB values keep decimals)."""
    return f"{size_bytes / BYTES_PER_GB:.2f} GB"


def format_gb_whole(size_bytes: int) -> str:
    """Render a byte ceiling as whole GB, e.g. ``100 GB``."""
    return f"{size_bytes / BYTES_PER_GB:.0f} GB"
