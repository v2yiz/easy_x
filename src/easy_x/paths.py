"""Runtime directory and file layout, overridable for isolated tests.

Each field is one absolute root that the application layer injects. Adapters that
still default to their own absolute paths (host init sysctl/sshd/fstab/fail2ban,
UFW `/etc/default/ufw`, `journald.conf.d`, certbot lineage dir) only get a virtual
root when the caller passes an explicit override, so test isolation for those
files depends on the caller, not on this layout.
"""

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class PathLayout:
    """Every path easy_x writes or executes, anchored to the injected roots."""

    etc_dir: Path = Path("/etc/easy_x")
    var_lib_dir: Path = Path("/var/lib/easy_x")
    www_dir: Path = Path("/var/www/easy_x")
    install_dir: Path = Path("/usr/local/lib/easy_x")
    command_path: Path = Path("/usr/local/bin/easy_x")
    systemd_dir: Path = Path("/etc/systemd/system")
    letsencrypt_dir: Path = Path("/etc/letsencrypt")

    @classmethod
    def default(cls) -> "PathLayout":
        return cls(
            install_dir=Path(os.environ.get("EASY_X_INSTALL_DIR") or "/usr/local/lib/easy_x"),
            command_path=Path(os.environ.get("EASY_X_BIN_PATH") or "/usr/local/bin/easy_x"),
        )

    @classmethod
    def for_root(cls, root: Path) -> "PathLayout":
        return cls(
            etc_dir=root / "etc" / "easy_x",
            var_lib_dir=root / "var" / "lib" / "easy_x",
            www_dir=root / "var" / "www" / "easy_x",
            install_dir=root / "usr" / "local" / "lib" / "easy_x",
            command_path=root / "usr" / "local" / "bin" / "easy_x",
            systemd_dir=root / "etc" / "systemd" / "system",
            letsencrypt_dir=root / "etc" / "letsencrypt",
        )

    @property
    def host_init_marker_file(self) -> Path:
        return self.var_lib_dir / "host-init.json"

    @property
    def state_file(self) -> Path:
        return self.etc_dir / "state.json"

    @property
    def install_identity_file(self) -> Path:
        return self.var_lib_dir / "install-identity.json"

    @property
    def install_progress_file(self) -> Path:
        return self.var_lib_dir / "install-progress.json"

    @property
    def runtime_write_lock(self) -> Path:
        return self.var_lib_dir / "runtime-write.lock"

    @property
    def ufw_snapshot_file(self) -> Path:
        return self.var_lib_dir / "ufw-preinstall.snapshot.json"

    @property
    def traffic_state_file(self) -> Path:
        return self.var_lib_dir / "cdn-traffic.json"

    @property
    def xray_bin(self) -> Path:
        return self.etc_dir / "xray" / "xray"

    @property
    def xray_config(self) -> Path:
        return self.etc_dir / "xray" / "config.json"

    @property
    def caddy_bin(self) -> Path:
        return self.etc_dir / "caddy" / "caddy"

    @property
    def caddy_config(self) -> Path:
        return self.etc_dir / "caddy" / "Caddyfile"

    @property
    def subscription_dir(self) -> Path:
        return self.var_lib_dir / "subscriptions"

    @property
    def kernel_reboot_marker(self) -> Path:
        return self.var_lib_dir / "kernel-reboot-required"

    @property
    def skyline_source_dir(self) -> Path:
        return self.var_lib_dir / "skyline-speeder"

    @property
    def skyline_qdisc_backup_dir(self) -> Path:
        return self.var_lib_dir / "qdisc-backups"

    @property
    def camouflage_dir(self) -> Path:
        return self.www_dir / "camouflage"

    @property
    def camouflage_manifest(self) -> Path:
        return self.var_lib_dir / "camouflage-managed.json"

    @property
    def globalping_token_file(self) -> Path:
        return self.etc_dir / "globalping.token"

    @property
    def gcore_origin_nft_file(self) -> Path:
        return self.etc_dir / "nftables" / "gcore-origin.nft"

    @property
    def gcore_cdn_ips_file(self) -> Path:
        return self.var_lib_dir / "gcore-cdn-ips.json"

    @property
    def gcore_origin_ips_file(self) -> Path:
        return self.var_lib_dir / "gcore-origin-ipv4.json"
