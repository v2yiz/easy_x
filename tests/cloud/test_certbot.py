"""Tests split from orig_cloud.py."""

import stat
from datetime import datetime, timezone
from pathlib import Path

import pytest

from easy_x.adapters.fs import AtomicFileStore
from easy_x.domain.errors import CloudApiError, ValidationError
from easy_x.ports.system import CommandResult
from tests.cloud.support import (
    _CERTBOT_CF_TOKEN,
    _CF_TOKEN,
    _OPENSSL_X509_OUTPUT,
    _S_CLIENT_OUTPUT,
    _certbot_adapter,
    _RespondingRunner,
    _ScriptedRunner,
    _write_lineage,
)


def test_certbot_issue_writes_temporary_credentials_and_cleans_up(tmp_path: Path) -> None:
    observed_modes: list[int] = []

    def responder(command: tuple[str, ...], stdin: bytes | None) -> CommandResult:
        if command[1] == "certonly":
            credentials = Path(command[command.index("--dns-cloudflare-credentials") + 1])
            observed_modes.append(stat.S_IMODE(credentials.stat().st_mode))
            return CommandResult(0, "", "")
        return CommandResult(0, _OPENSSL_X509_OUTPUT, "")

    runner = _RespondingRunner(responder)
    adapter, letsencrypt = _certbot_adapter(runner, tmp_path)
    _write_lineage(letsencrypt)
    token = _CERTBOT_CF_TOKEN
    info = adapter.issue_or_renew_dns_cf(
        "easy_x", ["Example.com", "www.example.com"], cf_token=token, staging=True
    )
    assert info.lineage == "easy_x"
    assert info.domains == ("example.com", "www.example.com")
    assert info.not_after_utc == datetime(2030, 6, 1, tzinfo=timezone.utc)
    assert info.sha256_fingerprint == "ab" * 32
    assert observed_modes == [0o600]
    assert not (letsencrypt / ".easy_x-tmp" / "cf-easy_x.ini").exists()
    command = runner.calls[0][0]
    assert "--expand" in command
    assert "--staging" in command
    assert command[command.index("--config-dir") + 1] == str(letsencrypt)
    assert command[command.index("--work-dir") + 1] == str(letsencrypt / "work")
    assert command[command.index("--logs-dir") + 1] == str(letsencrypt / "logs")
    assert command[command.index("--cert-name") + 1] == "easy_x"
    assert command.count("-d") == 2
    assert all(token.reveal() not in argument for argument in command)


def test_certbot_issue_removes_credentials_when_certbot_fails(tmp_path: Path) -> None:
    runner = _ScriptedRunner([CommandResult(1, "", "challenge failed")])
    adapter, letsencrypt = _certbot_adapter(runner, tmp_path)
    token = _CERTBOT_CF_TOKEN
    with pytest.raises(CloudApiError) as excinfo:
        adapter.issue_or_renew_dns_cf("easy_x", ["example.com"], cf_token=token)
    assert token.reveal() not in str(excinfo.value)
    assert not (letsencrypt / ".easy_x-tmp" / "cf-easy_x.ini").exists()


def test_certbot_issue_reports_a_missing_lineage_after_success(tmp_path: Path) -> None:
    runner = _ScriptedRunner([CommandResult(0, "", "")])
    adapter, _ = _certbot_adapter(runner, tmp_path)
    with pytest.raises(CloudApiError):
        adapter.issue_or_renew_dns_cf("easy_x", ["example.com"], cf_token=_CERTBOT_CF_TOKEN)


@pytest.mark.parametrize("lineage", ["../evil", ".", "..", "a" * 65])
def test_certbot_rejects_unsafe_lineages(lineage: str, tmp_path: Path) -> None:
    adapter, _ = _certbot_adapter(_ScriptedRunner([]), tmp_path)
    with pytest.raises(ValidationError):
        adapter.read_cert_info(lineage)


def test_certbot_read_cert_info_returns_none_without_certificate_files(tmp_path: Path) -> None:
    adapter, letsencrypt = _certbot_adapter(_ScriptedRunner([]), tmp_path)
    assert adapter.read_cert_info("easy_x") is None
    AtomicFileStore().write_atomic(letsencrypt / "live" / "easy_x" / "cert.pem", b"placeholder")
    assert adapter.read_cert_info("easy_x") is None


def test_certbot_delete_lineage_passes_config_dir_and_reports_failures(tmp_path: Path) -> None:
    runner = _ScriptedRunner(
        [
            CommandResult(0, _OPENSSL_X509_OUTPUT, ""),
            CommandResult(1, "", "boom"),
        ]
    )
    adapter, letsencrypt = _certbot_adapter(runner, tmp_path)
    _write_lineage(letsencrypt)
    with pytest.raises(CloudApiError):
        adapter.delete_lineage("easy_x")
    command = runner.calls[1][0]
    assert command[1] == "delete"
    assert command[command.index("--config-dir") + 1] == str(letsencrypt)


def test_certbot_delete_lineage_is_idempotent_for_a_missing_lineage(tmp_path: Path) -> None:
    runner = _ScriptedRunner([])
    adapter, _ = _certbot_adapter(runner, tmp_path)
    adapter.delete_lineage("easy_x")
    assert runner.calls == []


def test_certbot_delete_lineage_accepts_a_vanished_certificate(tmp_path: Path) -> None:
    runner = _ScriptedRunner(
        [
            CommandResult(0, _OPENSSL_X509_OUTPUT, ""),
            CommandResult(1, "", "No certificate found with name easy_x"),
        ]
    )
    adapter, letsencrypt = _certbot_adapter(runner, tmp_path)
    _write_lineage(letsencrypt)
    adapter.delete_lineage("easy_x")
    assert runner.calls[1][0][1] == "delete"


def test_certbot_verify_tls_handshake_fingerprint_matches(tmp_path: Path) -> None:
    fingerprint = "ab" * 32
    x509_output = f"SHA256 Fingerprint={':'.join(['AB'] * 32)}\n"
    runner = _ScriptedRunner(
        [CommandResult(0, _S_CLIENT_OUTPUT, ""), CommandResult(0, x509_output, "")]
    )
    adapter, _ = _certbot_adapter(runner, tmp_path)
    actual = adapter.verify_tls_handshake_fingerprint(
        "cdn.example.com", 443, expected_sha256=fingerprint, resolve_ip="203.0.113.5"
    )
    assert actual == fingerprint
    command, _, stdin, timeout = runner.calls[0]
    assert command[1] == "s_client"
    assert command[command.index("-servername") + 1] == "cdn.example.com"
    assert command[command.index("-connect") + 1] == "203.0.113.5:443"
    assert stdin == b""
    assert timeout == 15.0
    assert runner.calls[1][2] == (
        b"-----BEGIN CERTIFICATE-----\nMIIBFAKE\n-----END CERTIFICATE-----\n"
    )


def test_certbot_verify_tls_handshake_fingerprint_detects_a_mismatch(tmp_path: Path) -> None:
    x509_output = f"SHA256 Fingerprint={':'.join(['AB'] * 32)}\n"
    runner = _ScriptedRunner(
        [CommandResult(0, _S_CLIENT_OUTPUT, ""), CommandResult(0, x509_output, "")]
    )
    adapter, _ = _certbot_adapter(runner, tmp_path)
    with pytest.raises(CloudApiError):
        adapter.verify_tls_handshake_fingerprint("cdn.example.com", 443, expected_sha256="cd" * 32)


def test_certbot_verify_tls_handshake_fingerprint_reports_command_failures(
    tmp_path: Path,
) -> None:
    runner = _ScriptedRunner([CommandResult(1, "", "connect: Connection refused")])
    adapter, _ = _certbot_adapter(runner, tmp_path)
    with pytest.raises(CloudApiError):
        adapter.verify_tls_handshake_fingerprint("cdn.example.com", 443, expected_sha256="ab" * 32)


@pytest.mark.parametrize("port", [0, 65536, -1])
def test_certbot_verify_tls_handshake_fingerprint_validates_the_port(
    port: int, tmp_path: Path
) -> None:
    adapter, _ = _certbot_adapter(_ScriptedRunner([]), tmp_path)
    with pytest.raises(ValidationError):
        adapter.verify_tls_handshake_fingerprint("cdn.example.com", port, expected_sha256="ab" * 32)


def test_certbot_delete_lineage_tolerates_a_marker_past_the_truncation_point(
    tmp_path: Path,
) -> None:
    padding = "x" * 400
    runner = _ScriptedRunner(
        [
            CommandResult(0, _OPENSSL_X509_OUTPUT, ""),
            CommandResult(1, "", padding + " No certificate found with name easy_x"),
        ]
    )
    adapter, letsencrypt = _certbot_adapter(runner, tmp_path)
    _write_lineage(letsencrypt)

    adapter.delete_lineage("easy_x")

    assert runner.calls[1][0][1] == "delete"


def test_certbot_removes_a_stale_credentials_file_before_issuing(tmp_path: Path) -> None:
    runner = _ScriptedRunner(
        [CommandResult(0, "", ""), CommandResult(0, _OPENSSL_X509_OUTPUT, "")]
    )
    adapter, letsencrypt = _certbot_adapter(runner, tmp_path)
    _write_lineage(letsencrypt)
    stale = letsencrypt / ".easy_x-tmp" / "cf-easy_x-cdn.ini"
    stale.parent.mkdir(parents=True, exist_ok=True)
    stale.write_text("dns_cloudflare_api_token = old-token\n", encoding="utf-8")

    adapter.issue_or_renew_dns_cf("easy_x", ("direct.example.com",), cf_token=_CF_TOKEN)

    assert not stale.exists()
