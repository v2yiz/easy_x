"""Certbot adapter: DNS-01 issuance, lineage inspection and handshake verification."""

from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

from easy_x.adapters._common import failure_message, validate_port
from easy_x.adapters.cloudflare import validate_cf_token
from easy_x.domain.constants import CERTBOT_LINEAGE_RE
from easy_x.domain.errors import CloudApiError, ExternalCommandError, ValidationError
from easy_x.domain.models import SecretStr
from easy_x.domain.validators import validate_fqdn, validate_ipv4
from easy_x.ports.cloud import CertbotCertInfo
from easy_x.ports.system import CommandResult, CommandRunner, FileStore

_FINGERPRINT_ALPHABET = frozenset("0123456789abcdef")
_PEM_BEGIN = "-----BEGIN CERTIFICATE-----"
_PEM_END = "-----END CERTIFICATE-----"
_MISSING_LINEAGE_MARKER = "No certificate found"


def _validate_lineage(lineage: str) -> str:
    """Accept only the lineage names certbot itself can address."""
    if not isinstance(lineage, str) or lineage in {".", ".."}:
        raise ValidationError("certbot lineage is invalid")
    if not CERTBOT_LINEAGE_RE.match(lineage):
        raise ValidationError("certbot lineage is invalid")
    return lineage


def _parse_fingerprint(stdout: str) -> str:
    """Read the sha256 fingerprint openssl printed on any of its output lines."""
    for line in stdout.splitlines():
        if "Fingerprint=" not in line:
            continue
        value = line.split("Fingerprint=", 1)[1].strip().replace(":", "").lower()
        if len(value) == 64 and set(value) <= _FINGERPRINT_ALPHABET:
            return value
        raise CloudApiError("openssl x509 reported a malformed sha256 fingerprint")
    raise CloudApiError("openssl x509 did not report a sha256 fingerprint")


class CertbotAdapter:
    """CertbotGateway implementation that only speaks through injected ports."""

    def __init__(
        self,
        runner: CommandRunner,
        fs: FileStore,
        *,
        letsencrypt_dir: Path = Path("/etc/letsencrypt"),
        credentials_dir: Path | None = None,
    ) -> None:
        self._runner = runner
        self._fs = fs
        self._letsencrypt_dir = letsencrypt_dir
        self._credentials_dir = (
            letsencrypt_dir / ".easy_x-tmp" if credentials_dir is None else credentials_dir
        )

    def _certbot_dirs(self) -> list[str]:
        """Every certbot invocation must stay inside one anchored config tree."""
        return [
            "--config-dir",
            str(self._letsencrypt_dir),
            "--work-dir",
            str(self._letsencrypt_dir / "work"),
            "--logs-dir",
            str(self._letsencrypt_dir / "logs"),
        ]

    def _run(
        self,
        argv: Sequence[str],
        *,
        input_data: bytes | None = None,
        timeout: float | None = None,
        redact: Sequence[str] = (),
        tolerate: str | None = None,
    ) -> CommandResult:
        """Run one openssl/certbot command, reporting a redacted, truncated failure."""
        label = " ".join(argv[:2])
        try:
            result = self._runner.run(argv, timeout=timeout, input_data=input_data)
        except ExternalCommandError as exc:
            raise CloudApiError(failure_message(label, str(exc), redact)) from None
        if result.returncode != 0:
            # ``tolerate`` is matched against the raw stderr: the marker may sit past the
            # truncation point of the reported message.
            if tolerate is not None and tolerate in result.stderr:
                return result
            raise CloudApiError(
                failure_message(label, f"exit {result.returncode}: {result.stderr}", redact)
            )
        return result

    def issue_or_renew_dns_cf(
        self,
        lineage: str,
        domains: Sequence[str],
        *,
        cf_token: SecretStr,
        staging: bool = False,
    ) -> CertbotCertInfo:
        name = _validate_lineage(lineage)
        normalized = [validate_fqdn(domain, field_name="domain") for domain in domains]
        if not normalized:
            raise ValidationError("certbot domains must contain at least one domain")
        token = validate_cf_token(cf_token)
        credentials_path = self._credentials_dir / f"cf-{name}.ini"
        # 上次被 SIGKILL 时 finally 不会执行：开始前先收走残留的凭据文件。
        for stale in sorted(self._credentials_dir.glob("cf-*.ini")):
            self._fs.remove(stale)
        self._fs.write_atomic(
            credentials_path,
            f"dns_cloudflare_api_token = {token}\n".encode(),
            mode=0o600,
        )
        try:
            argv = [
                "certbot",
                "certonly",
                "--non-interactive",
                "--agree-tos",
                "--register-unsafely-without-email",
                "--expand",
                "--dns-cloudflare",
                "--dns-cloudflare-credentials",
                str(credentials_path),
                "--cert-name",
                name,
                *self._certbot_dirs(),
            ]
            if staging:
                argv.append("--staging")
            for domain in normalized:
                argv.extend(["-d", domain])
            self._run(argv, redact=(token,), timeout=300.0)
        finally:
            self._fs.remove(credentials_path)
        info = self.read_cert_info(name)
        if info is None:
            raise CloudApiError(f"certbot lineage {name} is missing certificate material")
        return info

    def read_cert_info(self, lineage: str) -> CertbotCertInfo | None:
        name = _validate_lineage(lineage)
        live_dir = self._letsencrypt_dir / "live" / name
        certificate_path = live_dir / "cert.pem"
        private_key_path = live_dir / "privkey.pem"
        fullchain_path = live_dir / "fullchain.pem"
        present = (
            self._fs.exists(certificate_path)
            and self._fs.exists(private_key_path)
            and self._fs.exists(fullchain_path)
        )
        if not present:
            return None
        result = self._run(
            [
                "openssl",
                "x509",
                "-in",
                str(certificate_path),
                "-noout",
                "-enddate",
                "-fingerprint",
                "-sha256",
                "-ext",
                "subjectAltName",
            ]
        )
        not_after: datetime | None = None
        domains: list[str] = []
        for line in result.stdout.splitlines():
            if line.startswith("notAfter=") and not_after is None:
                raw = line.split("=", 1)[1].strip()
                try:
                    parsed = datetime.strptime(raw, "%b %d %H:%M:%S %Y %Z")
                except ValueError:
                    raise CloudApiError("certificate expiry could not be parsed") from None
                not_after = parsed.replace(tzinfo=timezone.utc)
            for entry in line.split(","):
                candidate = entry.strip()
                if not candidate.startswith("DNS:"):
                    continue
                domain = candidate[len("DNS:") :].strip()
                if domain and domain not in domains:
                    domains.append(domain)
        if not_after is None:
            raise CloudApiError("openssl x509 did not report notAfter")
        if not domains:
            raise CloudApiError("openssl x509 did not report any dns subject alternative name")
        return CertbotCertInfo(
            lineage=name,
            cert_path=certificate_path,
            privkey_path=private_key_path,
            fullchain_path=fullchain_path,
            domains=tuple(domains),
            not_after_utc=not_after,
            sha256_fingerprint=_parse_fingerprint(result.stdout),
        )

    def delete_lineage(self, lineage: str) -> None:
        """Delete one lineage, treating an already-absent certificate as success."""
        name = _validate_lineage(lineage)
        if self.read_cert_info(name) is None:
            return
        self._run(
            [
                "certbot",
                "delete",
                "--non-interactive",
                "--cert-name",
                name,
                *self._certbot_dirs(),
            ],
            tolerate=_MISSING_LINEAGE_MARKER,
        )

    def verify_tls_handshake_fingerprint(
        self,
        host: str,
        port: int,
        *,
        expected_sha256: str,
        resolve_ip: str | None = None,
        timeout: float = 15.0,
    ) -> str:
        name = validate_fqdn(host, field_name="host")
        validate_port(port, label="tls port")
        target = name if resolve_ip is None else validate_ipv4(resolve_ip)
        handshake = self._run(
            [
                "openssl",
                "s_client",
                "-servername",
                name,
                "-connect",
                f"{target}:{port}",
            ],
            input_data=b"",
            timeout=timeout,
        )
        start = handshake.stdout.find(_PEM_BEGIN)
        stop = handshake.stdout.find(_PEM_END, start) if start >= 0 else -1
        if start < 0 or stop < 0:
            raise CloudApiError("openssl s_client did not return a complete certificate")
        certificate = handshake.stdout[start : stop + len(_PEM_END)] + "\n"
        probe = self._run(
            ["openssl", "x509", "-noout", "-fingerprint", "-sha256"],
            input_data=certificate.encode("utf-8"),
            timeout=timeout,
        )
        actual = _parse_fingerprint(probe.stdout)
        expected = expected_sha256.replace(":", "").strip().lower()
        if actual != expected:
            raise CloudApiError(
                f"tls handshake for {name}:{port} presented fingerprint {actual}, "
                f"expected {expected}"
            )
        return actual
