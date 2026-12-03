"""Dependency wiring for the workflows layer: ports, adapters and path derivations."""

import json
from dataclasses import dataclass
from pathlib import Path

from easy_x.adapters.aws_cloudfront import AwsCloudFrontAdapter
from easy_x.adapters.certbot import CertbotAdapter
from easy_x.adapters.cloudflare import CloudflareAdapter
from easy_x.adapters.core_installer import CoreInstaller
from easy_x.adapters.firewall import UfwFirewallManager
from easy_x.adapters.fs import AtomicFileStore
from easy_x.adapters.gcore import GcoreAdapter
from easy_x.adapters.globalping import GlobalpingAdapter
from easy_x.adapters.host_init import HostInitializer
from easy_x.adapters.http import UrllibHttpClient
from easy_x.adapters.lock import FlockLockProvider, SystemClock
from easy_x.adapters.mangle import MangleTrafficCounter
from easy_x.adapters.nftables import NftablesOriginSetAdapter
from easy_x.adapters.probe_log import ProbeLogManager
from easy_x.adapters.process import SubprocessCommandRunner
from easy_x.adapters.skyline import SkylineManager
from easy_x.adapters.systemd import SystemdManager
from easy_x.domain.constants import CERTBOT_LINEAGE_CDN, CERTBOT_LINEAGE_DIRECT
from easy_x.domain.models import State
from easy_x.domain.topology import ProtocolId, get_topology
from easy_x.paths import PathLayout
from easy_x.ports.cloud import (
    AwsCloudFrontGateway,
    CertbotGateway,
    CloudflareGateway,
    GcoreGateway,
)
from easy_x.ports.probe import GlobalpingGateway
from easy_x.ports.system import (
    Clock,
    CommandRunner,
    FileStore,
    HttpClient,
    LockProvider,
    OriginIpSetGateway,
)
from easy_x.renderers import (
    CaddyPaths,
    render_xray_server_config,
    validate_xray_server_config,
)

CADDY_UNIT = "easy_x-caddy.service"
XRAY_UNIT = "easy_x-xray.service"
CORE_UNITS: tuple[str, ...] = (CADDY_UNIT, XRAY_UNIT)
TRAFFIC_GUARD_UNITS: tuple[str, ...] = (
    "easy_x-cdn-traffic-guard.timer",
    "easy_x-cdn-traffic-guard.service",
)
REBOOT_UNITS: tuple[str, ...] = ("easy_x-reboot.timer", "easy_x-reboot.service")
CERT_RENEW_UNITS: tuple[str, ...] = (
    "easy_x-certbot-renew.timer",
    "easy_x-certbot-renew.service",
)
PROBE_LOG_UNIT = "easy_x-probe-log.service"
GCORE_ORIGIN_APPLY_UNIT = "easy_x-gcore-origin-apply.service"
GCORE_IP_REFRESH_UNITS: tuple[str, ...] = (
    "easy_x-gcore-ip-refresh.timer",
    "easy_x-gcore-ip-refresh.service",
)
GCORE_ORIGIN_REFRESH_UNITS: tuple[str, ...] = (
    "easy_x-gcore-origin-refresh.timer",
    "easy_x-gcore-origin-refresh.service",
)
GCORE_UNITS: tuple[str, ...] = (
    GCORE_ORIGIN_APPLY_UNIT,
    *GCORE_IP_REFRESH_UNITS,
    *GCORE_ORIGIN_REFRESH_UNITS,
)
CADDY_ADMIN_SOCKET = "/run/easy_x-caddy/admin.sock"


@dataclass(frozen=True)
class ServiceContainer:
    """Every port and local system manager one workflow invocation may touch."""

    paths: PathLayout
    templates_dir: Path
    fs: FileStore
    runner: CommandRunner
    http: HttpClient
    lock: LockProvider
    clock: Clock
    cloudflare: CloudflareGateway
    cloudfront: AwsCloudFrontGateway
    certbot: CertbotGateway
    systemd: SystemdManager
    firewall: UfwFirewallManager
    mangle: MangleTrafficCounter
    probe_log: ProbeLogManager
    host_init: HostInitializer
    core_installer: CoreInstaller
    skyline: SkylineManager
    gcore: GcoreGateway
    globalping: GlobalpingGateway
    origin_ip_set: OriginIpSetGateway

    @classmethod
    def from_ports(
        cls,
        *,
        paths: PathLayout,
        templates_dir: Path,
        fs: FileStore,
        runner: CommandRunner,
        http: HttpClient,
        lock: LockProvider,
        clock: Clock,
        cloudflare: CloudflareGateway,
        cloudfront: AwsCloudFrontGateway,
        certbot: CertbotGateway,
        gcore: GcoreGateway | None = None,
        globalping: GlobalpingGateway | None = None,
        origin_ip_set: OriginIpSetGateway | None = None,
        host_root: Path | None = None,
    ) -> "ServiceContainer":
        """Assemble a container from injected ports, optionally anchoring host paths."""
        host_prefix = Path("/") if host_root is None else host_root
        if host_root is None:
            firewall = UfwFirewallManager(runner, fs)
            probe_log = ProbeLogManager(runner, fs)
            host_init = HostInitializer(runner, fs)
        else:
            firewall = UfwFirewallManager(
                runner, fs, ufw_default_config=host_root / "etc" / "default" / "ufw"
            )
            probe_log = ProbeLogManager(
                runner, fs, journald_conf_dir=host_root / "etc" / "systemd" / "journald.conf.d"
            )
            host_init = HostInitializer(
                runner,
                fs,
                sysctl_file=host_root / "etc" / "sysctl.d" / "99-easy_x.conf",
                sshd_dropin_file=(
                    host_root / "etc" / "ssh" / "sshd_config.d" / "99-easy_x-port.conf"
                ),
                fstab_file=host_root / "etc" / "fstab",
                fail2ban_jail_file=(
                    host_root / "etc" / "fail2ban" / "jail.d" / "99-easy_x-sshd.conf"
                ),
            )
        return cls(
            paths=paths,
            templates_dir=templates_dir,
            fs=fs,
            runner=runner,
            http=http,
            lock=lock,
            clock=clock,
            cloudflare=cloudflare,
            cloudfront=cloudfront,
            certbot=certbot,
            systemd=SystemdManager(runner, fs, paths.systemd_dir),
            firewall=firewall,
            mangle=MangleTrafficCounter(runner),
            probe_log=probe_log,
            host_init=host_init,
            core_installer=CoreInstaller(runner, http, fs, paths),
            skyline=SkylineManager(runner, http, fs, paths, host_root=host_prefix),
            gcore=GcoreAdapter(http, clock) if gcore is None else gcore,
            globalping=GlobalpingAdapter(http, clock) if globalping is None else globalping,
            origin_ip_set=(
                NftablesOriginSetAdapter(runner, fs, snapshot_file=paths.gcore_origin_nft_file)
                if origin_ip_set is None
                else origin_ip_set
            ),
        )

    @classmethod
    def production(
        cls, *, paths: PathLayout | None = None, templates_dir: Path | None = None
    ) -> "ServiceContainer":
        """Assemble the container with production adapters for a real host."""
        resolved_paths = PathLayout.default() if paths is None else paths
        resolved_templates = (
            Path(__file__).resolve().parents[1] / "templates"
            if templates_dir is None
            else templates_dir
        )
        fs = AtomicFileStore()
        runner = SubprocessCommandRunner()
        http = UrllibHttpClient()
        clock = SystemClock()
        return cls.from_ports(
            paths=resolved_paths,
            templates_dir=resolved_templates,
            fs=fs,
            runner=runner,
            http=http,
            lock=FlockLockProvider(),
            clock=clock,
            cloudflare=CloudflareAdapter(http),
            cloudfront=AwsCloudFrontAdapter(runner, clock),
            certbot=CertbotAdapter(runner, fs, letsencrypt_dir=resolved_paths.letsencrypt_dir),
        )

    def userinfo_file(self) -> Path:
        """Single source for the subscription-userinfo file Caddy serves and the guard writes."""
        return self.paths.etc_dir / "caddy" / "subscription-userinfo"

    def caddy_paths(self, state: State) -> CaddyPaths:
        """Derive every path the rendered Caddyfile must reference for this topology."""
        cert_topology = get_topology(state.protocol).cert_topology
        direct_cert, direct_key = self._lineage_paths(CERTBOT_LINEAGE_DIRECT)
        cdn_cert: Path | None = None
        cdn_key: Path | None = None
        if cert_topology == "split_le":
            cdn_cert, cdn_key = self._lineage_paths(CERTBOT_LINEAGE_CDN)
        return CaddyPaths(
            admin_socket=CADDY_ADMIN_SOCKET,
            subscription_dir=str(self.paths.subscription_dir),
            camouflage_dir=str(self.paths.camouflage_dir),
            userinfo_file=str(self.userinfo_file()),
            direct_cert_file=str(direct_cert),
            direct_key_file=str(direct_key),
            cdn_cert_file=None if cdn_cert is None else str(cdn_cert),
            cdn_key_file=None if cdn_key is None else str(cdn_key),
        )

    def proxy_unit(self, state: State) -> str:
        """systemd unit of the proxy core this topology runs."""
        return XRAY_UNIT

    def proxy_config_path(self, state: State) -> Path:
        """On-disk server configuration of the proxy core this topology runs."""
        return self.paths.xray_config

    def write_proxy_config(self, state: State, *, blocked: bool = False) -> None:
        """Render, validate and atomically publish the proxy server configuration."""
        spec = get_topology(state.protocol)
        config = render_xray_server_config(state, blocked=blocked)
        validate_xray_server_config(config, spec=spec, blocked=blocked)
        payload = json.dumps(config, ensure_ascii=False, indent=2) + "\n"
        self.fs.write_atomic(self.proxy_config_path(state), payload.encode("utf-8"), mode=0o600)

    def certbot_lineages(self, protocol: ProtocolId) -> tuple[str, ...]:
        """Certbot lineages this topology owns locally."""
        if get_topology(protocol).cert_topology == "split_le":
            return (CERTBOT_LINEAGE_DIRECT, CERTBOT_LINEAGE_CDN)
        return (CERTBOT_LINEAGE_DIRECT,)

    def _lineage_paths(self, lineage: str) -> tuple[Path, Path]:
        live = self.paths.letsencrypt_dir / "live" / lineage
        return (live / "fullchain.pem", live / "privkey.pem")


SKYLINE_SETUP_UNIT = "easy_x-skyline-setup.service"


def install_skyline_setup_unit(container: ServiceContainer) -> None:
    """Persist the deferred Skyline setup unit that finishes after the kernel reboot."""
    paths = container.paths
    container.systemd.install_unit(
        SKYLINE_SETUP_UNIT,
        container.systemd.render_service_unit(
            description="easy_x skyline setup after kernel upgrade",
            exec_start=f"{paths.command_path} tcp-resume",
            unit_type="oneshot",
            restart="no",
            condition_path_exists=(
                str(paths.host_init_marker_file),
                str(paths.kernel_reboot_marker),
            ),
        ),
    )
    container.systemd.enable(SKYLINE_SETUP_UNIT)


def remove_skyline_setup_unit(
    container: ServiceContainer, *, stop_first: bool = True
) -> None:
    """Drop the deferred Skyline unit once the running kernel can host it."""
    if container.fs.exists(container.paths.systemd_dir / SKYLINE_SETUP_UNIT):
        container.systemd.remove_unit(SKYLINE_SETUP_UNIT, stop_first=stop_first)


def install_probe_log_unit(container: ServiceContainer) -> None:
    """Persist the boot-time unit that re-inserts the GFW probe LOG rule."""
    paths = container.paths
    container.systemd.install_unit(
        PROBE_LOG_UNIT,
        container.systemd.render_service_unit(
            description="easy_x GFW probe log rule restore",
            exec_start=f"{paths.command_path} probe-log-apply",
            after=("ufw.service", "network-online.target"),
            unit_type="oneshot",
            restart="no",
            condition_path_exists=str(paths.state_file),
        ),
    )
    container.systemd.enable(PROBE_LOG_UNIT)


def install_gcore_origin_apply_unit(container: ServiceContainer) -> None:
    """Persist and enable the oneshot unit that reloads the origin allowlist on boot."""
    paths = container.paths
    container.systemd.install_unit(
        GCORE_ORIGIN_APPLY_UNIT,
        container.systemd.render_service_unit(
            description="easy_x Gcore origin allowlist restore",
            exec_start=f"{paths.command_path} gcore-origin-apply",
            after=("ufw.service",),
            unit_type="oneshot",
            restart="no",
            condition_path_exists=str(paths.gcore_origin_nft_file),
        ),
    )
    container.systemd.enable(GCORE_ORIGIN_APPLY_UNIT)
