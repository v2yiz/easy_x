"""Tests split from test_phase1_contracts.py."""

from pathlib import Path

from easy_x.paths import PathLayout


def test_path_layout_default() -> None:
    layout = PathLayout.default()
    assert layout.etc_dir == Path("/etc/easy_x")
    assert layout.var_lib_dir == Path("/var/lib/easy_x")
    assert layout.www_dir == Path("/var/www/easy_x")
    assert layout.install_dir == Path("/usr/local/lib/easy_x")
    assert layout.command_path == Path("/usr/local/bin/easy_x")
    assert layout.systemd_dir == Path("/etc/systemd/system")
    assert layout.state_file == Path("/etc/easy_x/state.json")
    assert layout.install_identity_file == Path("/var/lib/easy_x/install-identity.json")
    assert layout.install_progress_file == Path("/var/lib/easy_x/install-progress.json")
    assert layout.runtime_write_lock == Path("/var/lib/easy_x/runtime-write.lock")
    assert layout.ufw_snapshot_file == Path("/var/lib/easy_x/ufw-preinstall.snapshot.json")
    assert layout.traffic_state_file == Path("/var/lib/easy_x/cdn-traffic.json")
    assert layout.user_traffic_file == Path("/var/lib/easy_x/user-traffic.json")
    assert layout.user_subscriptions_dir == Path("/var/lib/easy_x/subscriptions/users")
    assert layout.xray_bin == Path("/etc/easy_x/xray/xray")
    assert layout.xray_config == Path("/etc/easy_x/xray/config.json")
    assert layout.caddy_bin == Path("/etc/easy_x/caddy/caddy")
    assert layout.caddy_config == Path("/etc/easy_x/caddy/Caddyfile")
    assert layout.subscription_dir == Path("/var/lib/easy_x/subscriptions")
    assert layout.camouflage_dir == Path("/var/www/easy_x/camouflage")
    assert layout.camouflage_manifest == Path("/var/lib/easy_x/camouflage-managed.json")


def test_path_layout_for_root_is_fully_anchored(tmp_path: Path) -> None:
    layout = PathLayout.for_root(tmp_path)
    anchored = (
        layout.etc_dir,
        layout.var_lib_dir,
        layout.www_dir,
        layout.install_dir,
        layout.command_path,
        layout.systemd_dir,
        layout.state_file,
        layout.caddy_config,
        layout.camouflage_manifest,
    )
    for candidate in anchored:
        assert candidate.is_relative_to(tmp_path)
    assert layout.state_file == tmp_path / "etc" / "easy_x" / "state.json"
    assert layout.camouflage_manifest == tmp_path / "var" / "lib" / "easy_x" / (
        "camouflage-managed.json"
    )
    assert layout.user_traffic_file == tmp_path / "var" / "lib" / "easy_x" / "user-traffic.json"
    assert layout.user_subscriptions_dir == (
        tmp_path / "var" / "lib" / "easy_x" / "subscriptions" / "users"
    )
