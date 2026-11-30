"""Tests split from orig_cloud.py."""

import pytest

from easy_x.adapters.aws_cloudfront import AwsCloudFrontAdapter
from easy_x.domain.constants import CF_MANAGED_COMMENT
from easy_x.domain.errors import CloudApiError
from easy_x.ports.system import CommandResult
from tests.cloud.support import (
    _ACCESS_KEY,
    _ACM_ARN,
    _SECRET_KEY,
    _acm_summary,
    _assert_credentials_only_in_env,
    _aws_result,
    _cname_record,
    _FakeClock,
    _managed_tags,
    _pending_describe,
    _ScriptedRunner,
)


def test_aws_ensure_acm_certificate_reuses_an_existing_certificate() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "CertificateSummaryList": [
                        {"DomainName": "sub.example.com", "CertificateArn": _ACM_ARN}
                    ]
                }
            ),
            _managed_tags(),
            _aws_result(
                {
                    "Certificate": {
                        "Status": "ISSUED",
                        "DomainValidationOptions": [
                            {
                                "ResourceRecord": {
                                    "Name": "_x.sub.example.com.",
                                    "Type": "CNAME",
                                    "Value": "_y.acm-validations.aws.",
                                }
                            },
                            {
                                "ResourceRecord": {
                                    "Name": "_x.sub.example.com.",
                                    "Type": "CNAME",
                                    "Value": "_y.acm-validations.aws.",
                                }
                            },
                        ],
                    }
                }
            ),
        ]
    )
    arn, cnames = AwsCloudFrontAdapter(runner, _FakeClock()).ensure_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, "sub.example.com"
    )
    assert arn == _ACM_ARN
    assert cnames == (("_x.sub.example.com.", "_y.acm-validations.aws."),)
    commands = [call[0] for call in runner.calls]
    assert not any("request-certificate" in command for command in commands)
    _assert_credentials_only_in_env(runner, (_ACCESS_KEY, _SECRET_KEY.reveal()))


def test_aws_ensure_acm_certificate_requests_a_new_certificate() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result({"CertificateSummaryList": []}),
            _aws_result({"CertificateArn": _ACM_ARN}),
            _aws_result({"Certificate": {"Status": "PENDING_VALIDATION"}}),
            _aws_result(
                {
                    "Certificate": {
                        "Status": "PENDING_VALIDATION",
                        "DomainValidationOptions": [
                            {
                                "ResourceRecord": {
                                    "Name": "_abc.sub.example.com.",
                                    "Type": "CNAME",
                                    "Value": "_xyz.acm-validations.aws.",
                                }
                            }
                        ],
                    }
                }
            ),
        ]
    )
    arn, cnames = AwsCloudFrontAdapter(runner, _FakeClock()).ensure_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, "sub.example.com"
    )
    assert arn == _ACM_ARN
    assert cnames == (("_abc.sub.example.com.", "_xyz.acm-validations.aws."),)
    commands = [call[0] for call in runner.calls]
    request = next(command for command in commands if "request-certificate" in command)
    assert request[request.index("--domain-name") + 1] == "sub.example.com"
    assert request[request.index("--validation-method") + 1] == "DNS"


def test_aws_wait_acm_issued_polls_until_issued() -> None:
    clock = _FakeClock()
    runner = _ScriptedRunner(
        [
            _aws_result({"Certificate": {"Status": "PENDING_VALIDATION"}}),
            _aws_result({"Certificate": {"Status": "ISSUED"}}),
        ]
    )
    AwsCloudFrontAdapter(runner, clock).wait_acm_issued(
        _ACCESS_KEY, _SECRET_KEY, _ACM_ARN, timeout_seconds=60.0
    )
    assert clock.sleeps == [10.0]
    assert len(runner.calls) == 2


def test_aws_wait_acm_issued_stops_on_a_terminal_failure() -> None:
    clock = _FakeClock()
    runner = _ScriptedRunner([_aws_result({"Certificate": {"Status": "FAILED"}})])
    with pytest.raises(CloudApiError):
        AwsCloudFrontAdapter(runner, clock).wait_acm_issued(
            _ACCESS_KEY, _SECRET_KEY, _ACM_ARN, timeout_seconds=60.0
        )
    assert clock.sleeps == []


def test_aws_wait_acm_issued_times_out() -> None:
    clock = _FakeClock()
    pending = _aws_result({"Certificate": {"Status": "PENDING_VALIDATION"}})
    runner = _ScriptedRunner([pending, pending, pending])
    with pytest.raises(CloudApiError):
        AwsCloudFrontAdapter(runner, clock).wait_acm_issued(
            _ACCESS_KEY, _SECRET_KEY, _ACM_ARN, timeout_seconds=15.0
        )


def test_aws_delete_acm_certificate_redacts_credentials_from_failures() -> None:
    runner = _ScriptedRunner(
        [CommandResult(1, "", f"denied for {_ACCESS_KEY} using {_SECRET_KEY.reveal()}")]
    )
    with pytest.raises(CloudApiError) as excinfo:
        AwsCloudFrontAdapter(runner, _FakeClock()).delete_acm_certificate(
            _ACCESS_KEY, _SECRET_KEY, _ACM_ARN
        )
    message = str(excinfo.value)
    assert _ACCESS_KEY not in message
    assert _SECRET_KEY.reveal() not in message
    assert "***" in message


def test_aws_delete_acm_certificate_succeeds() -> None:
    # delete-certificate 成功时没有任何输出。
    runner = _ScriptedRunner([CommandResult(0, "", "")])
    AwsCloudFrontAdapter(runner, _FakeClock()).delete_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, _ACM_ARN
    )
    command = runner.calls[0][0]
    assert command[:2] == ("aws", "acm")
    assert command[command.index("--certificate-arn") + 1] == _ACM_ARN


def test_aws_delete_acm_certificate_tolerates_a_missing_certificate() -> None:
    runner = _ScriptedRunner(
        [
            CommandResult(
                1,
                "",
                "An error occurred (ResourceNotFoundException) when calling the "
                "DeleteCertificate operation",
            )
        ]
    )
    AwsCloudFrontAdapter(runner, _FakeClock()).delete_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, _ACM_ARN
    )
    assert len(runner.calls) == 1


def test_aws_ensure_acm_certificate_follows_pagination_and_prefers_issued() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "CertificateSummaryList": [
                        {
                            "DomainName": "sub.example.com",
                            "CertificateArn": "arn:aws:acm:us-east-1:1:certificate/pending",
                            "Status": "PENDING_VALIDATION",
                        }
                    ],
                    "NextToken": "page-2",
                }
            ),
            _aws_result(
                {
                    "CertificateSummaryList": [
                        {
                            "DomainName": "sub.example.com",
                            "CertificateArn": _ACM_ARN,
                            "Status": "ISSUED",
                        }
                    ]
                }
            ),
            _managed_tags(),
            _aws_result(
                {
                    "Certificate": {
                        "Status": "ISSUED",
                        "DomainValidationOptions": [
                            {
                                "ResourceRecord": {
                                    "Name": "_v.sub.example.com.",
                                    "Type": "CNAME",
                                    "Value": "_x.acm-validations.aws.",
                                }
                            }
                        ],
                    }
                }
            ),
        ]
    )
    arn, cnames = AwsCloudFrontAdapter(runner, _FakeClock()).ensure_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, "sub.example.com"
    )
    assert arn == _ACM_ARN
    assert cnames == (("_v.sub.example.com.", "_x.acm-validations.aws."),)
    commands = [call[0] for call in runner.calls]
    assert any("--next-token" in command for command in commands)
    assert not any("request-certificate" in command for command in commands)


def test_aws_ensure_acm_certificate_skips_an_expired_pending_certificate() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "CertificateSummaryList": [
                        _acm_summary(CreatedAt="2023-12-30T00:00:00+00:00")
                    ]
                }
            ),
            _managed_tags(),
            _aws_result({"CertificateArn": _ACM_ARN}),
            _pending_describe(
                DomainValidationOptions=[
                    {
                        "ResourceRecord": {
                            "Name": "_x.sub.example.com.",
                            "Type": "CNAME",
                            "Value": "_y.acm-validations.aws.",
                        }
                    }
                ]
            ),
        ]
    )
    AwsCloudFrontAdapter(runner, _FakeClock()).ensure_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, "sub.example.com"
    )
    commands = [call[0] for call in runner.calls]
    # The stale certificate is skipped without a describe call: the request comes next.
    assert any("request-certificate" in command for command in commands)


def test_aws_ensure_acm_certificate_accepts_a_naive_pending_timestamp() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "CertificateSummaryList": [
                        _acm_summary(CreatedAt="2024-01-01T00:00:00")
                    ]
                }
            ),
            _managed_tags(),
            _pending_describe(
                DomainValidationOptions=[
                    {
                        "ResourceRecord": {
                            "Name": "_x.sub.example.com.",
                            "Type": "CNAME",
                            "Value": "_y.acm-validations.aws.",
                        }
                    }
                ]
            ),
            _pending_describe(
                DomainValidationOptions=[
                    {
                        "ResourceRecord": {
                            "Name": "_x.sub.example.com.",
                            "Type": "CNAME",
                            "Value": "_y.acm-validations.aws.",
                        }
                    }
                ]
            ),
        ]
    )
    arn, cnames = AwsCloudFrontAdapter(runner, _FakeClock()).ensure_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, "sub.example.com"
    )
    assert arn == _ACM_ARN
    assert cnames == (("_x.sub.example.com.", "_y.acm-validations.aws."),)
    assert not any("request-certificate" in call[0] for call in runner.calls)


def test_aws_ensure_acm_certificate_requires_validation_records_to_reuse() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result({"CertificateSummaryList": [_acm_summary()]}),
            _managed_tags(),
            _pending_describe(),
            _aws_result({"CertificateArn": _ACM_ARN}),
            _pending_describe(
                DomainValidationOptions=[
                    {
                        "ResourceRecord": {
                            "Name": "_x.sub.example.com.",
                            "Type": "CNAME",
                            "Value": "_y.acm-validations.aws.",
                        }
                    }
                ]
            ),
        ]
    )
    AwsCloudFrontAdapter(runner, _FakeClock()).ensure_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, "sub.example.com"
    )
    assert any("request-certificate" in call[0] for call in runner.calls)


def test_aws_delete_acm_certificate_retries_while_the_distribution_releases_it() -> None:
    clock = _FakeClock()
    runner = _ScriptedRunner(
        [
            CommandResult(1, "", "An error occurred (ResourceInUseException)"),
            CommandResult(1, "", "An error occurred (ResourceInUseException)"),
            CommandResult(0, "", ""),
        ]
    )
    AwsCloudFrontAdapter(runner, clock).delete_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, _ACM_ARN
    )
    assert len(runner.calls) == 3
    assert clock.sleeps == [10.0, 10.0]


def test_aws_delete_acm_certificate_gives_up_after_three_in_use_failures() -> None:
    runner = _ScriptedRunner(
        [CommandResult(1, "", "An error occurred (ResourceInUseException)")] * 3
    )
    with pytest.raises(CloudApiError, match="ResourceInUseException"):
        AwsCloudFrontAdapter(runner, _FakeClock()).delete_acm_certificate(
            _ACCESS_KEY, _SECRET_KEY, _ACM_ARN
        )
    assert len(runner.calls) == 3


def test_aws_ensure_acm_certificate_reuses_a_pending_certificate_without_created_at() -> None:
    records = {
        "DomainValidationOptions": [
            {
                "ResourceRecord": {
                    "Name": "_x.sub.example.com.",
                    "Type": "CNAME",
                    "Value": "_y.acm-validations.aws.",
                }
            }
        ]
    }
    runner = _ScriptedRunner(
        [
            _aws_result({"CertificateSummaryList": [_acm_summary()]}),
            _managed_tags(),
            _pending_describe(**records),
            _pending_describe(**records),
        ]
    )
    arn, cnames = AwsCloudFrontAdapter(runner, _FakeClock()).ensure_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, "sub.example.com"
    )
    assert arn == _ACM_ARN
    assert cnames == (("_x.sub.example.com.", "_y.acm-validations.aws."),)
    assert not any("request-certificate" in call[0] for call in runner.calls)


@pytest.mark.parametrize(
    "describe_payload",
    [
        {"Status": "FAILED", "DomainValidationOptions": [{"ResourceRecord": _cname_record()}]},
        {
            "Status": "PENDING_VALIDATION",
            "DomainValidationOptions": [
                {"ValidationStatus": "FAILED", "ResourceRecord": _cname_record()}
            ],
        },
        {
            "Status": "PENDING_VALIDATION",
            "DomainValidationOptions": [
                {"ValidationStatus": "EXPIRED", "ResourceRecord": _cname_record()}
            ],
        },
    ],
    ids=["certificate-failed", "option-failed", "option-expired"],
)
def test_aws_ensure_acm_certificate_never_reuses_a_dead_pending_certificate(
    describe_payload: dict[str, object],
) -> None:
    runner = _ScriptedRunner(
        [
            _aws_result({"CertificateSummaryList": [_acm_summary()]}),
            _managed_tags(),
            _aws_result({"Certificate": describe_payload}),
            _aws_result({"CertificateArn": _ACM_ARN}),
            _aws_result(
                {
                    "Certificate": {
                        "Status": "PENDING_VALIDATION",
                        "DomainValidationOptions": [{"ResourceRecord": _cname_record()}],
                    }
                }
            ),
        ]
    )
    arn, cnames = AwsCloudFrontAdapter(runner, _FakeClock()).ensure_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, "sub.example.com"
    )
    assert arn == _ACM_ARN
    assert cnames == (("_x.sub.example.com.", "_y.acm-validations.aws."),)
    commands = [call[0] for call in runner.calls]
    assert any("request-certificate" in command for command in commands)


def test_aws_list_acm_certificates_follows_next_token_and_reads_tags() -> None:
    second_arn = "arn:aws:acm:us-east-1:123456789012:certificate/def"
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "CertificateSummaryList": [
                        {
                            "DomainName": "sub.example.com",
                            "CertificateArn": _ACM_ARN,
                            "InUseBy": ["E1DIST"],
                        }
                    ],
                    "NextToken": "page-2",
                }
            ),
            _aws_result(
                {
                    "CertificateSummaryList": [
                        {"DomainName": "cdn.example.com", "CertificateArn": second_arn}
                    ]
                }
            ),
            _aws_result({"Tags": [{"Key": CF_MANAGED_COMMENT, "Value": "true"}]}),
            _aws_result({"Tags": []}),
        ]
    )

    certificates = AwsCloudFrontAdapter(runner, _FakeClock()).list_acm_certificates(
        _ACCESS_KEY, _SECRET_KEY
    )

    assert [
        (item.arn, item.domain_name, item.in_use_by, item.tags) for item in certificates
    ] == [
        (_ACM_ARN, "sub.example.com", ("E1DIST",), {CF_MANAGED_COMMENT: "true"}),
        (second_arn, "cdn.example.com", (), {}),
    ]
    commands = [call[0] for call in runner.calls]
    assert commands[0] == (
        "aws",
        "acm",
        "list-certificates",
        "--region",
        "us-east-1",
        "--output",
        "json",
    )
    assert commands[1] == (
        "aws",
        "acm",
        "list-certificates",
        "--region",
        "us-east-1",
        "--next-token",
        "page-2",
        "--output",
        "json",
    )
    assert commands[2] == (
        "aws",
        "acm",
        "list-tags-for-certificate",
        "--region",
        "us-east-1",
        "--certificate-arn",
        _ACM_ARN,
        "--output",
        "json",
    )
    assert commands[3][:5] == ("aws", "acm", "list-tags-for-certificate", "--region", "us-east-1")
    assert commands[3][6] == second_arn
    _assert_credentials_only_in_env(runner, (_SECRET_KEY.reveal(),))


def test_aws_list_acm_certificates_returns_empty_for_an_empty_account() -> None:
    runner = _ScriptedRunner([_aws_result({"CertificateSummaryList": []})])
    certificates = AwsCloudFrontAdapter(runner, _FakeClock()).list_acm_certificates(
        _ACCESS_KEY, _SECRET_KEY
    )
    assert certificates == ()
    assert len(runner.calls) == 1


@pytest.mark.parametrize(
    "summary",
    [
        "not-a-mapping",
        {"DomainName": "sub.example.com"},
        {"CertificateArn": _ACM_ARN},
        {"DomainName": "sub.example.com", "CertificateArn": ""},
    ],
    ids=["not-a-mapping", "missing-arn", "missing-domain", "blank-arn"],
)
def test_aws_list_acm_certificates_rejects_malformed_summaries(summary: object) -> None:
    runner = _ScriptedRunner(
        [
            _aws_result({"CertificateSummaryList": [summary]}),
            _aws_result({"Tags": []}),
        ]
    )
    with pytest.raises(CloudApiError):
        AwsCloudFrontAdapter(runner, _FakeClock()).list_acm_certificates(
            _ACCESS_KEY, _SECRET_KEY
        )


def test_aws_list_acm_certificates_propagates_a_failing_tag_lookup() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "CertificateSummaryList": [
                        {"DomainName": "sub.example.com", "CertificateArn": _ACM_ARN}
                    ]
                }
            ),
            CommandResult(1, "", "AccessDenied"),
        ]
    )
    with pytest.raises(CloudApiError, match="AccessDenied"):
        AwsCloudFrontAdapter(runner, _FakeClock()).list_acm_certificates(
            _ACCESS_KEY, _SECRET_KEY
        )


def test_aws_ensure_acm_certificate_never_reuses_an_untagged_certificate() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result({"CertificateSummaryList": [_acm_summary(Status="ISSUED")]}),
            _aws_result({"Tags": [{"Key": "Owner", "Value": "user"}]}),
            _aws_result({"CertificateArn": _ACM_ARN}),
            _pending_describe(
                DomainValidationOptions=[{"ResourceRecord": _cname_record()}]
            ),
        ]
    )
    arn, _ = AwsCloudFrontAdapter(runner, _FakeClock()).ensure_acm_certificate(
        _ACCESS_KEY, _SECRET_KEY, "sub.example.com"
    )
    assert arn == _ACM_ARN
    commands = [call[0] for call in runner.calls]
    assert any("request-certificate" in command for command in commands)
    assert sum(1 for command in commands if command[2] == "describe-certificate") == 1
