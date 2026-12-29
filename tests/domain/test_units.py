"""Contract tests for the shared traffic-size display units."""

import pytest

from easy_x.domain.units import BYTES_PER_GB, format_gb, format_gb_whole


def test_bytes_per_gb_is_binary() -> None:
    assert BYTES_PER_GB == 1024**3


@pytest.mark.parametrize(
    ("size_bytes", "expected"),
    [
        (0, "0.00 GB"),
        (1500, "0.00 GB"),
        (161061274, "0.15 GB"),
        (1610612736, "1.50 GB"),
        (2147483648, "2.00 GB"),
        (3758096384, "3.50 GB"),
        (100 * BYTES_PER_GB, "100.00 GB"),
    ],
)
def test_format_gb_keeps_two_decimals(size_bytes: int, expected: str) -> None:
    assert format_gb(size_bytes) == expected


@pytest.mark.parametrize(
    ("size_bytes", "expected"),
    [
        (0, "0 GB"),
        (100 * BYTES_PER_GB, "100 GB"),
        (985 * BYTES_PER_GB, "985 GB"),
    ],
)
def test_format_gb_whole_renders_integer_gb(size_bytes: int, expected: str) -> None:
    assert format_gb_whole(size_bytes) == expected
