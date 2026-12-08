"""Tests split from orig_cloud.py."""

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from easy_x.adapters.aws_cloudfront import AwsCloudFrontAdapter
from easy_x.domain.constants import CF_MANAGED_COMMENT, CF_MANAGED_TAG_VALUE
from easy_x.domain.errors import CloudApiError, ExternalCommandError, ValidationError
from easy_x.domain.models import SecretStr
from easy_x.ports.system import CommandResult
from tests.cloud.support import (
    _ACCESS_KEY,
    _ACM_ARN,
    _MANAGED_DRIFT_PATHS,
    _SECRET_KEY,
    _WAF_ARN,
    _aws_result,
    _created_config,
    _distribution_description,
    _distribution_summary,
    _FakeClock,
    _get_path,
    _managed_distribution_config,
    _RespondingRunner,
    _ScriptedRunner,
    _set_path,
)


def test_aws_list_distributions_pages_until_not_truncated() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [_distribution_summary("dist-1", aliases=["a.example.com"])],
                        "IsTruncated": True,
                        "NextMarker": "marker-2",
                    }
                }
            ),
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [_distribution_summary("dist-2")],
                        "IsTruncated": False,
                    }
                }
            ),
        ]
    )
    distributions = AwsCloudFrontAdapter(runner, _FakeClock()).list_distributions(
        _ACCESS_KEY, _SECRET_KEY
    )
    assert [distribution.distribution_id for distribution in distributions] == [
        "dist-1",
        "dist-2",
    ]
    assert distributions[0].aliases == ("a.example.com",)
    assert distributions[0].origin_domain == "origin.example.com"
    assert "--marker" in runner.calls[1][0]
    assert "marker-2" in runner.calls[1][0]


def test_aws_list_distributions_rejects_a_malformed_document() -> None:
    runner = _ScriptedRunner([_aws_result({"DistributionList": {"Items": "oops"}})])
    with pytest.raises(CloudApiError):
        AwsCloudFrontAdapter(runner, _FakeClock()).list_distributions(_ACCESS_KEY, _SECRET_KEY)


def test_aws_ensure_distribution_creates_with_a_stdin_config() -> None:
    header_secret = SecretStr("origin-header-secret")
    runner = _ScriptedRunner(
        [
            _aws_result({"DistributionList": {"Items": [], "IsTruncated": False}}),
            _aws_result({"WebACLs": []}),
            _aws_result({"Summary": {"ARN": _WAF_ARN}}),
            _aws_result(
                {
                    "Distribution": _distribution_description(
                        "dist-9", aliases=["cdn.example.com"]
                    ),
                    "ETag": "E1",
                }
            ),
            _aws_result({"DistributionConfig": _created_config(), "ETag": "E1"}),
        ]
    )
    distribution = AwsCloudFrontAdapter(runner, _FakeClock()).ensure_distribution(
        _ACCESS_KEY,
        _SECRET_KEY,
        alias="cdn.example.com",
        origin_domain="origin.example.com",
        acm_certificate_arn=_ACM_ARN,
        origin_header_name="X-Easy-X-Origin-Key",
        origin_header_secret=header_secret,
    )
    assert distribution.distribution_id == "dist-9"
    assert distribution.arn == "arn:aws:cloudfront::123456789012:distribution/dist-9"
    assert distribution.etag == "E1"
    assert distribution.web_acl_arn == _WAF_ARN
    waf_create_cmd = runner.calls[2][0]
    assert "create-web-acl" in waf_create_cmd
    assert waf_create_cmd[waf_create_cmd.index("--name") + 1] == "easy-x-cdn-example-com"
    assert waf_create_cmd[waf_create_cmd.index("--scope") + 1] == "CLOUDFRONT"
    assert waf_create_cmd[waf_create_cmd.index("--default-action") + 1] == '{"Allow":{}}'
    assert f"Key={CF_MANAGED_COMMENT},Value={CF_MANAGED_TAG_VALUE}" in waf_create_cmd
    command, _, stdin, _ = runner.calls[3]
    assert command[-2:] == ("--output", "json")
    assert "file:///dev/stdin" in command
    assert all(header_secret.reveal() not in argument for argument in command)
    config = json.loads(stdin or b"{}")
    origin = config["Origins"]["Items"][0]
    assert origin["CustomOriginConfig"]["HTTPSPort"] == 443
    assert origin["CustomOriginConfig"]["OriginProtocolPolicy"] == "https-only"
    assert origin["CustomHeaders"]["Items"][0]["HeaderValue"] == header_secret.reveal()
    assert config["ViewerCertificate"]["ACMCertificateArn"] == _ACM_ARN
    assert config["Aliases"] == {"Quantity": 1, "Items": ["cdn.example.com"]}
    assert config["CallerReference"].startswith("easy-x-cdn.example.com-")
    assert config["Comment"] == CF_MANAGED_COMMENT
    assert (
        config["DefaultCacheBehavior"]["OriginRequestPolicyId"]
        == "b689b0a8-53d0-40ab-baf2-68738e2966ac"
    )
    assert config["DefaultCacheBehavior"]["TargetOriginId"] == "easy-x-origin"
    assert config["PriceClass"] == "PriceClass_All"
    assert config["WebACLId"] == _WAF_ARN
    assert config["Enabled"] is True


def test_aws_ensure_distribution_reuses_a_matching_distribution() -> None:
    matching_config = _managed_distribution_config()
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [_distribution_summary("dist-1", aliases=["cdn.example.com"])],
                        "IsTruncated": False,
                    }
                }
            ),
            _aws_result({"ETag": "E1", "DistributionConfig": matching_config}),
        ]
    )
    distribution = AwsCloudFrontAdapter(runner, _FakeClock()).ensure_distribution(
        _ACCESS_KEY,
        _SECRET_KEY,
        alias="cdn.example.com",
        origin_domain="origin.example.com",
        acm_certificate_arn=_ACM_ARN,
        origin_header_name="X-Easy-X-Origin-Key",
        origin_header_secret=SecretStr("origin-header-secret"),
    )
    assert distribution.distribution_id == "dist-1"
    assert distribution.etag == "E1"
    assert len(runner.calls) == 2


def test_aws_ensure_distribution_converges_drifted_policy_and_secret() -> None:
    drifted_config = _managed_distribution_config()
    drifted_config["Comment"] = "old-comment"
    drifted_config["Enabled"] = False
    drifted_config["HttpVersion"] = "http1.1"
    drifted_config["PriceClass"] = "PriceClass_All"
    drifted_config["ViewerCertificate"] = {
        "ACMCertificateArn": "arn:aws:acm:us-east-1:1:certificate/old"
    }
    origins = drifted_config["Origins"]
    assert isinstance(origins, dict)
    origin = origins["Items"][0]
    assert isinstance(origin, dict)
    origin["CustomHeaders"] = {"Quantity": 0, "Items": []}
    behavior = drifted_config["DefaultCacheBehavior"]
    assert isinstance(behavior, dict)
    behavior["CachePolicyId"] = "216adef6-5c7f-47e4-b989-5492eafa07d3"
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [_distribution_summary("dist-1", aliases=["cdn.example.com"])],
                        "IsTruncated": False,
                    }
                }
            ),
            _aws_result({"ETag": "E1", "DistributionConfig": drifted_config}),
            _aws_result(
                {
                    "Distribution": _distribution_description(
                        "dist-1", aliases=["cdn.example.com"]
                    ),
                    "ETag": "E2",
                }
            ),
        ]
    )
    distribution = AwsCloudFrontAdapter(runner, _FakeClock()).ensure_distribution(
        _ACCESS_KEY,
        _SECRET_KEY,
        alias="cdn.example.com",
        origin_domain="origin.example.com",
        acm_certificate_arn=_ACM_ARN,
        origin_header_name="X-Easy-X-Origin-Key",
        origin_header_secret=SecretStr("new-secret"),
    )
    assert distribution.etag == "E2"
    command, _, stdin, _ = runner.calls[-1]
    assert "update-distribution" in command
    updated_config = json.loads(stdin or b"{}")
    assert updated_config["Enabled"] is True
    assert updated_config["ViewerCertificate"]["ACMCertificateArn"] == _ACM_ARN
    assert (
        updated_config["DefaultCacheBehavior"]["OriginRequestPolicyId"]
        == "b689b0a8-53d0-40ab-baf2-68738e2966ac"
    )
    assert updated_config["Origins"]["Items"][0]["CustomHeaders"]["Items"][0]["HeaderValue"] == (
        "new-secret"
    )
    assert updated_config["HttpVersion"] == "http2"
    assert updated_config["IsIPV6Enabled"] is False
    assert updated_config["PriceClass"] == "PriceClass_All"
    assert updated_config["WebACLId"] == _WAF_ARN
    assert updated_config["DefaultCacheBehavior"]["CachePolicyId"] == (
        "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
    )
    # A non-managed leaf the user tuned must survive the converge write-back.
    assert updated_config["Origins"]["Items"][0]["CustomOriginConfig"]["OriginReadTimeout"] == 60


def test_aws_delete_distribution_redacts_the_origin_header_in_failures() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionConfig": {
                        "Enabled": True,
                        "Origins": {
                            "Items": [
                                {
                                    "CustomHeaders": {
                                        "Quantity": 1,
                                        "Items": [
                                            {
                                                "HeaderName": "X-Easy-X-Origin-Key",
                                                "HeaderValue": "header-secret-value",
                                            }
                                        ],
                                    }
                                }
                            ]
                        },
                    },
                    "ETag": "E1",
                }
            ),
            _aws_result({"subscriptionSummaries": []}),
            CommandResult(1, "", "validation failed for header-secret-value"),
        ]
    )
    with pytest.raises(CloudApiError) as excinfo:
        AwsCloudFrontAdapter(runner, _FakeClock()).delete_distribution(
            _ACCESS_KEY, _SECRET_KEY, "dist-1"
        )
    message = str(excinfo.value)
    assert "header-secret-value" not in message
    assert "***" in message


def test_aws_ensure_distribution_refuses_unmanaged_and_malformed_distribution() -> None:
    unmanaged_runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [
                            _distribution_summary(
                                "dist-1",
                                aliases=["cdn.example.com"],
                                comment="user-owned",
                            )
                        ],
                        "IsTruncated": False,
                    }
                }
            )
        ]
    )
    with pytest.raises(CloudApiError, match="not managed by easy_x"):
        AwsCloudFrontAdapter(unmanaged_runner, _FakeClock()).ensure_distribution(
            _ACCESS_KEY,
            _SECRET_KEY,
            alias="cdn.example.com",
            origin_domain="origin.example.com",
            acm_certificate_arn=_ACM_ARN,
            origin_header_name="X-Easy-X-Origin-Key",
            origin_header_secret=SecretStr("secret"),
        )
    assert len(unmanaged_runner.calls) == 1

    malformed_runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [_distribution_summary("dist-1", aliases=["cdn.example.com"])],
                        "IsTruncated": False,
                    }
                }
            ),
            _aws_result({"ETag": "E1", "DistributionConfig": {"Origins": {"Items": []}}}),
        ]
    )
    with pytest.raises(CloudApiError, match="malformed origins"):
        AwsCloudFrontAdapter(malformed_runner, _FakeClock()).ensure_distribution(
            _ACCESS_KEY,
            _SECRET_KEY,
            alias="cdn.example.com",
            origin_domain="origin.example.com",
            acm_certificate_arn=_ACM_ARN,
            origin_header_name="X-Easy-X-Origin-Key",
            origin_header_secret=SecretStr("secret"),
        )


def test_aws_ensure_distribution_refuses_an_alias_pointing_at_another_origin() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [
                            _distribution_summary(
                                "dist-1",
                                aliases=["cdn.example.com"],
                                origin_domain="other.example.com",
                            )
                        ],
                        "IsTruncated": False,
                    }
                }
            )
        ]
    )
    with pytest.raises(CloudApiError):
        AwsCloudFrontAdapter(runner, _FakeClock()).ensure_distribution(
            _ACCESS_KEY,
            _SECRET_KEY,
            alias="cdn.example.com",
            origin_domain="origin.example.com",
            acm_certificate_arn=_ACM_ARN,
            origin_header_name="X-Easy-X-Origin-Key",
            origin_header_secret=SecretStr("origin-header-secret"),
        )


def test_aws_delete_distribution_disables_waits_and_deletes() -> None:
    clock = _FakeClock()
    runner = _ScriptedRunner(
        [
            _aws_result({"DistributionConfig": {"Enabled": True}, "ETag": "E1"}),
            _aws_result({"subscriptionSummaries": []}),
            _aws_result(
                {"Distribution": _distribution_description("dist-1"), "ETag": "E2"}
            ),
            _aws_result({"Distribution": {"Status": "InProgress"}, "ETag": "E2"}),
            _aws_result({"Distribution": {"Status": "Deployed"}, "ETag": "E2"}),
            # delete-distribution 成功时没有任何输出（AWS CLI 的 Output 就是 None）。
            CommandResult(0, "", ""),
        ]
    )
    AwsCloudFrontAdapter(runner, clock).delete_distribution(
        _ACCESS_KEY, _SECRET_KEY, "dist-1", timeout_seconds=60.0
    )
    commands = [call[0] for call in runner.calls]
    assert "list-subscriptions" in commands[1]
    assert "update-distribution" in commands[2]
    disabled = json.loads(runner.calls[2][2] or b"{}")
    assert disabled == {"Enabled": False}
    assert "E1" in commands[2]
    assert "get-distribution" in commands[3]
    assert "get-distribution" in commands[4]
    assert "delete-distribution" in commands[5]
    assert "E2" in commands[5]
    assert clock.sleeps == [10.0]


def test_aws_delete_distribution_cancels_free_plan_and_cleans_managed_waf() -> None:
    clock = _FakeClock()
    dist_arn = "arn:aws:cloudfront::123456789012:distribution/dist-1"
    sub_arn = "arn:aws:pricingplanmanager:us-east-1:123456789012:subscription/sub-1"
    runner = _ScriptedRunner(
        [
            _aws_result(
                {"DistributionConfig": {"Enabled": True, "WebACLId": _WAF_ARN}, "ETag": "E1"}
            ),
            _aws_result(
                {
                    "subscriptionSummaries": [
                        {
                            "arn": sub_arn,
                            "eTag": "S1",
                            "status": "ACTIVE",
                            "resourceArns": [dist_arn, _WAF_ARN],
                        }
                    ]
                }
            ),
            _aws_result({"subscription": {"arn": sub_arn, "status": "CANCELED"}}),
            _aws_result({"subscriptionSummaries": []}),
            _aws_result(
                {"Distribution": _distribution_description("dist-1"), "ETag": "E2"}
            ),
            _aws_result({"Distribution": {"Status": "Deployed"}, "ETag": "E2"}),
            CommandResult(0, "", ""),
            _aws_result(
                {
                    "TagInfoForResource": {
                        "TagList": [{"Key": CF_MANAGED_COMMENT, "Value": CF_MANAGED_TAG_VALUE}]
                    }
                }
            ),
            _aws_result({"DistributionList": {"Quantity": 0, "Items": []}}),
            _aws_result({"LockToken": "L1"}),
            CommandResult(0, "", ""),
        ]
    )
    AwsCloudFrontAdapter(runner, clock).delete_distribution(
        _ACCESS_KEY, _SECRET_KEY, "dist-1", timeout_seconds=60.0
    )
    commands = [call[0] for call in runner.calls]
    assert "cancel-subscription" in commands[2]
    assert sub_arn in commands[2]
    assert "S1" in commands[2]
    # 取消订阅后必须等 AWS 解绑完（这里第二次 list 返回空）再改配置；Web ACL 全程保留。
    assert "list-subscriptions" in commands[3]
    assert clock.sleeps == [10.0]
    disabled = json.loads(runner.calls[4][2] or b"{}")
    assert disabled == {"Enabled": False, "WebACLId": _WAF_ARN}
    assert "delete-distribution" in commands[6]
    assert "list-distributions-by-web-acl-id" in commands[8]
    assert "delete-web-acl" in commands[-1]
    assert "L1" in commands[-1]


def test_aws_ensure_free_plan_subscription_creates_immediate_and_is_idempotent() -> None:
    dist_arn = "arn:aws:cloudfront::123456789012:distribution/dist-1"
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "subscriptionSummaries": [
                        {
                            "arn": "sub-failed",
                            "eTag": "S0",
                            "planFamily": "CloudFront",
                            "planTier": "FREE",
                            "status": "FAILED",
                            "resourceArns": [dist_arn, _WAF_ARN],
                        }
                    ]
                }
            ),
            _aws_result({"subscription": {"arn": "sub-1", "status": "ACTIVE"}, "eTag": "S1"}),
            _aws_result(
                {
                    "subscriptionSummaries": [
                        {
                            "arn": "sub-1",
                            "eTag": "S1",
                            "planFamily": " cloudfront ",
                            "planTier": " free ",
                            "status": " ACTIVE ",
                            "resourceArns": [dist_arn, _WAF_ARN],
                        }
                    ]
                }
            ),
        ]
    )
    adapter = AwsCloudFrontAdapter(runner, _FakeClock())
    adapter.ensure_free_plan_subscription(
        _ACCESS_KEY, _SECRET_KEY, distribution_arn=dist_arn, web_acl_arn=_WAF_ARN
    )
    adapter.ensure_free_plan_subscription(
        _ACCESS_KEY, _SECRET_KEY, distribution_arn=dist_arn, web_acl_arn=_WAF_ARN
    )
    assert len(runner.calls) == 3
    runner.assert_exhausted()
    create_cmd = runner.calls[1][0]
    assert "create-subscription" in create_cmd
    assert create_cmd[create_cmd.index("--plan-family") + 1] == "CloudFront"
    assert create_cmd[create_cmd.index("--plan-tier") + 1] == "FREE"
    assert create_cmd[create_cmd.index("--approval-mode") + 1] == "IMMEDIATE"
    arns_idx = create_cmd.index("--resource-arns")
    assert create_cmd[arns_idx + 1 : arns_idx + 3] == (dist_arn, _WAF_ARN)


def test_aws_verify_cli_version_enforces_v2_minimum() -> None:
    for valid in ("aws-cli/2.36.12", "aws-cli/2.100.3"):
        ok_runner = _ScriptedRunner([CommandResult(0, f"{valid} Python/3.12 Linux", "")])
        assert AwsCloudFrontAdapter(ok_runner, _FakeClock()).verify_cli_version() == valid
    for stale, pattern in (
        ("aws-cli/1.29.10 Python/3.11 Linux", r"当前为 aws-cli/1\.29\.10"),
        ("aws-cli/2.36.11 Python/3.12 Linux", r"当前为 aws-cli/2\.36\.11"),
    ):
        stale_runner = _ScriptedRunner([CommandResult(0, stale, "")])
        with pytest.raises(CloudApiError, match=pattern):
            AwsCloudFrontAdapter(stale_runner, _FakeClock()).verify_cli_version()
    failed_runner = _ScriptedRunner([CommandResult(2, "", "permission denied")])
    with pytest.raises(CloudApiError, match="退出码 2"):
        AwsCloudFrontAdapter(failed_runner, _FakeClock()).verify_cli_version()
    unknown_runner = _ScriptedRunner([CommandResult(0, "custom-wrapper 1.0", "")])
    with pytest.raises(CloudApiError, match="无法识别"):
        AwsCloudFrontAdapter(unknown_runner, _FakeClock()).verify_cli_version()
    missing_runner = _ScriptedRunner([ExternalCommandError("No such file: aws")])
    with pytest.raises(CloudApiError, match="未检测到"):
        AwsCloudFrontAdapter(missing_runner, _FakeClock()).verify_cli_version()


def test_aws_verify_cli_version_truncates_a_noisy_failure_to_one_line() -> None:
    noisy = "\n".join(
        [
            "HEADMARK Traceback (most recent call last):",
            *(f'  File "/usr/local/bin/aws", line {line}, in <module>' for line in range(1, 12)),
            "RuntimeError: TAILMARK broken wrapper",
        ]
    )
    assert len(noisy) > 400

    with pytest.raises(CloudApiError, match="退出码 2") as excinfo:
        AwsCloudFrontAdapter(
            _ScriptedRunner([CommandResult(2, noisy, "")]), _FakeClock()
        ).verify_cli_version()

    message = str(excinfo.value)
    assert "\n" not in message
    assert " | " in message
    # _tail 只保留末尾 300 字符：尾部摘要仍在，头部细节已被截掉。
    assert "TAILMARK" in message
    assert "HEADMARK" not in message
    assert len(message) < 400


def test_aws_verify_cli_version_keeps_unrecognised_help_output_on_one_line() -> None:
    help_text = "usage: aws [options] <command>\n\naws: error: unknown command\n"

    with pytest.raises(CloudApiError, match="无法识别") as excinfo:
        AwsCloudFrontAdapter(
            _ScriptedRunner([CommandResult(0, help_text, "")]), _FakeClock()
        ).verify_cli_version()

    message = str(excinfo.value)
    assert "\n" not in message
    assert " | " in message
    assert "unknown command" in message


def test_aws_ensure_cli_version_delegates_to_the_installer(tmp_path: Path) -> None:
    runner = _ScriptedRunner([CommandResult(0, "aws-cli/2.36.12 Python/3.12 Linux", "")])

    version = AwsCloudFrontAdapter(runner, _FakeClock(), work_root=tmp_path).ensure_cli_version(
        follow_latest=False
    )

    assert version == "aws-cli/2.36.12"
    # 达标且不跟随最新：委托 aws_cli 后立即短路，不碰 apt/下载/验签/安装。
    assert [call[0] for call in runner.calls] == [("aws", "--version")]
    runner.assert_exhausted()


def test_aws_ensure_distribution_preserves_price_class_and_attaches_missing_waf() -> None:
    legacy = _managed_distribution_config(PriceClass="PriceClass_100", WebACLId="")
    updated_dist = _distribution_description("dist-1", aliases=["cdn.example.com"])
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [_distribution_summary("dist-1", aliases=["cdn.example.com"])],
                        "IsTruncated": False,
                    }
                }
            ),
            _aws_result({"ETag": "E1", "DistributionConfig": legacy}),
            _aws_result(
                {
                    "WebACLs": [{"Name": "easy-x-cdn-example-com", "ARN": "arn:unmanaged"}],
                    "NextMarker": "m2",
                }
            ),
            _aws_result({"WebACLs": [{"Name": "easy-x-cdn-example-com-2", "ARN": _WAF_ARN}]}),
            _aws_result({"TagInfoForResource": {"TagList": []}}),
            _aws_result(
                {
                    "TagInfoForResource": {
                        "TagList": [{"Key": CF_MANAGED_COMMENT, "Value": CF_MANAGED_TAG_VALUE}]
                    }
                }
            ),
            _aws_result({"Distribution": updated_dist, "ETag": "E2"}),
        ]
    )
    AwsCloudFrontAdapter(runner, _FakeClock()).ensure_distribution(
        _ACCESS_KEY,
        _SECRET_KEY,
        alias="cdn.example.com",
        origin_domain="origin.example.com",
        acm_certificate_arn=_ACM_ARN,
        origin_header_name="X-Easy-X-Origin-Key",
        origin_header_secret=SecretStr("origin-header-secret"),
    )
    assert "--next-marker" in runner.calls[3][0]
    assert "m2" in runner.calls[3][0]
    assert not any("create-web-acl" in call[0] for call in runner.calls)
    written = json.loads(runner.calls[6][2] or b"{}")
    assert written["PriceClass"] == "PriceClass_100"
    assert written["WebACLId"] == _WAF_ARN
    runner.assert_exhausted()


def test_aws_delete_orphan_web_acls_respects_scope_and_skips_attached() -> None:
    in_scope_free = "arn:aws:wafv2:us-east-1:1:global/webacl/easy-x-sub-a-com-2/id-1"
    in_scope_busy = "arn:aws:wafv2:us-east-1:1:global/webacl/easy-x-cdn-a-com/id-2"
    in_scope_fail = "arn:aws:wafv2:us-east-1:1:global/webacl/easy-x-api-a-com/id-4"
    long_domain = f"{'a' * 60}.{'b' * 60}.com"
    long_acl_name = f"easy-x-{long_domain.replace('.', '-')}"[:126] + "-2"
    in_scope_long = f"arn:aws:wafv2:us-east-1:1:global/webacl/{long_acl_name}/id-5"
    sibling_domain = "arn:aws:wafv2:us-east-1:1:global/webacl/easy-x-my-a-com/id-3"
    managed_tags = _aws_result(
        {
            "TagInfoForResource": {
                "TagList": [{"Key": CF_MANAGED_COMMENT, "Value": CF_MANAGED_TAG_VALUE}]
            }
        }
    )
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "WebACLs": [
                        {"Name": "easy-x-sub-a-com-2", "ARN": in_scope_free},
                        {"Name": "easy-x-cdn-a-com", "ARN": in_scope_busy},
                        {"Name": "easy-x-api-a-com", "ARN": in_scope_fail},
                        {"Name": long_acl_name, "ARN": in_scope_long},
                        {"Name": "easy-x-my-a-com", "ARN": sibling_domain},
                    ]
                }
            ),
            managed_tags,
            _aws_result({"DistributionList": {"Quantity": 0, "Items": []}}),
            _aws_result({"LockToken": "L1"}),
            CommandResult(0, "", ""),
            managed_tags,
            _aws_result({"DistributionList": {"Quantity": 1, "Items": [{"Id": "dist-busy"}]}}),
            CommandResult(1, "", "An error occurred (AccessDeniedException)"),
            managed_tags,
            _aws_result({"DistributionList": {"Quantity": 0, "Items": [], "IsTruncated": False}}),
            _aws_result({"LockToken": "L5"}),
            CommandResult(0, "", ""),
        ]
    )
    adapter = AwsCloudFrontAdapter(runner, _FakeClock())
    with pytest.raises(ValidationError):
        adapter.delete_orphan_web_acls(_ACCESS_KEY, _SECRET_KEY, scope="sub.a.com")
    removed, errors = adapter.delete_orphan_web_acls(
        _ACCESS_KEY, _SECRET_KEY, scope=("sub.a.com", "cdn.a.com", "api.a.com", long_domain)
    )
    assert removed == (in_scope_free, in_scope_long)
    assert len(errors) == 1
    assert errors[0].startswith(f"aws:wafv2:{in_scope_fail}")
    runner.assert_exhausted()


def test_aws_delete_distribution_pages_subscriptions_and_fetches_missing_etag() -> None:
    dist_arn = "arn:aws:cloudfront::123456789012:distribution/dist-1"
    sub_arn = "arn:aws:pricingplanmanager:us-east-1:123456789012:subscription/sub-2"
    runner = _ScriptedRunner(
        [
            _aws_result({"DistributionConfig": {"Enabled": False}, "ETag": "E1"}),
            _aws_result(
                {
                    "subscriptionSummaries": [
                        {"arn": "sub-failed", "status": "FAILED", "resourceArns": [dist_arn]}
                    ],
                    "NextToken": "tok-2",
                }
            ),
            _aws_result(
                {
                    "subscriptionSummaries": [
                        {"arn": sub_arn, "status": " ACTIVE ", "resourceArns": [dist_arn]}
                    ]
                }
            ),
            _aws_result({"arn": sub_arn, "eTag": "ETAG-GET"}),
            _aws_result({"status": "CANCELED"}),
            _aws_result({"subscriptionSummaries": []}),
            _aws_result({"Distribution": {"Status": "Deployed"}, "ETag": "E1"}),
            CommandResult(0, "", ""),
        ]
    )
    AwsCloudFrontAdapter(runner, _FakeClock()).delete_distribution(
        _ACCESS_KEY, _SECRET_KEY, "dist-1"
    )
    assert "--starting-token" in runner.calls[2][0]
    assert "tok-2" in runner.calls[2][0]
    assert "get-subscription" in runner.calls[3][0]
    assert "ETAG-GET" in runner.calls[4][0]
    runner.assert_exhausted()


def test_aws_delete_distribution_keeps_the_web_acl_and_tolerates_waf_failure() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result(
                {"DistributionConfig": {"Enabled": True, "WebACLId": _WAF_ARN}, "ETag": "E1"}
            ),
            _aws_result({"subscriptionSummaries": []}),
            _aws_result({"Distribution": _distribution_description("dist-1"), "ETag": "E2"}),
            _aws_result({"Distribution": {"Status": "Deployed"}, "ETag": "E2"}),
            CommandResult(0, "", ""),
            CommandResult(1, "", "An error occurred (AccessDeniedException) on wafv2"),
        ]
    )
    AwsCloudFrontAdapter(runner, _FakeClock()).delete_distribution(
        _ACCESS_KEY, _SECRET_KEY, "dist-1"
    )
    assert "update-distribution" in runner.calls[2][0]
    assert json.loads(runner.calls[2][2] or b"{}") == {"Enabled": False, "WebACLId": _WAF_ARN}
    assert "delete-distribution" in runner.calls[4][0]
    runner.assert_exhausted()


def test_aws_delete_distribution_surfaces_a_failing_plan_lookup() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result({"DistributionConfig": {"Enabled": True}, "ETag": "E1"}),
            CommandResult(2, "", "aws: error: argument command: Invalid choice"),
        ]
    )
    with pytest.raises(CloudApiError, match="Invalid choice"):
        AwsCloudFrontAdapter(runner, _FakeClock()).delete_distribution(
            _ACCESS_KEY, _SECRET_KEY, "dist-1"
        )


def test_aws_delete_distribution_refuses_a_plan_awaiting_cycle_end() -> None:
    dist_arn = "arn:aws:cloudfront::123456789012:distribution/dist-1"
    runner = _ScriptedRunner(
        [
            _aws_result({"DistributionConfig": {"Enabled": True}, "ETag": "E1"}),
            _aws_result(
                {
                    "subscriptionSummaries": [
                        {
                            "arn": "arn:aws:pricingplanmanager:us-east-1:1:subscription/sub-1",
                            "status": "ACTIVE",
                            "resourceArns": [dist_arn],
                            "scheduledChange": {
                                "changeType": "CANCELLATION",
                                "effectiveDate": "2026-09-01T00:00:00Z",
                            },
                        }
                    ]
                }
            ),
        ]
    )
    with pytest.raises(CloudApiError, match="2026-09-01T00:00:00Z"):
        AwsCloudFrontAdapter(runner, _FakeClock()).delete_distribution(
            _ACCESS_KEY, _SECRET_KEY, "dist-1"
        )
    assert not any("cancel-subscription" in call[0] for call in runner.calls)


def test_aws_delete_distribution_times_out_when_the_plan_never_detaches() -> None:
    clock = _FakeClock()
    dist_arn = "arn:aws:cloudfront::123456789012:distribution/dist-1"
    syncing = _aws_result(
        {
            "subscriptionSummaries": [
                {
                    "arn": "arn:aws:pricingplanmanager:us-east-1:1:subscription/sub-1",
                    "status": "SYNC_IN_PROGRESS",
                    "resourceArns": [dist_arn],
                }
            ]
        }
    )
    runner = _ScriptedRunner(
        [
            _aws_result({"DistributionConfig": {"Enabled": True}, "ETag": "E1"}),
            syncing,
            syncing,
            syncing,
        ]
    )
    with pytest.raises(CloudApiError, match="still covered"):
        AwsCloudFrontAdapter(runner, clock).delete_distribution(
            _ACCESS_KEY, _SECRET_KEY, "dist-1", timeout_seconds=15.0
        )
    # 同步期间 AWS 不接受订阅改动，只能等；也不能带着套餐去改配置。
    assert not any("cancel-subscription" in call[0] for call in runner.calls)
    assert not any("update-distribution" in call[0] for call in runner.calls)
    assert clock.sleeps == [10.0, 10.0]


def test_aws_delete_distribution_times_out_waiting_for_deployment() -> None:
    clock = _FakeClock()
    in_progress = _aws_result({"Distribution": {"Status": "InProgress"}, "ETag": "E2"})
    runner = _ScriptedRunner(
        [
            _aws_result({"DistributionConfig": {"Enabled": True}, "ETag": "E1"}),
            _aws_result({"subscriptionSummaries": []}),
            _aws_result(
                {"Distribution": _distribution_description("dist-1"), "ETag": "E2"}
            ),
            in_progress,
            in_progress,
            in_progress,
        ]
    )
    with pytest.raises(CloudApiError):
        AwsCloudFrontAdapter(runner, clock).delete_distribution(
            _ACCESS_KEY, _SECRET_KEY, "dist-1", timeout_seconds=15.0
        )


def test_aws_delete_distribution_does_not_swallow_failures() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result({"DistributionConfig": {"Enabled": False}, "ETag": "E1"}),
            _aws_result({"subscriptionSummaries": []}),
            CommandResult(1, "", "distribution in use"),
        ]
    )
    with pytest.raises(CloudApiError):
        AwsCloudFrontAdapter(runner, _FakeClock()).delete_distribution(
            _ACCESS_KEY, _SECRET_KEY, "dist-1"
        )


def test_aws_delete_distribution_waits_when_already_disabled() -> None:
    clock = _FakeClock()
    runner = _ScriptedRunner(
        [
            _aws_result({"DistributionConfig": {"Enabled": False}, "ETag": "E1"}),
            _aws_result({"subscriptionSummaries": []}),
            _aws_result({"Distribution": {"Status": "InProgress"}, "ETag": "E1"}),
            _aws_result({"Distribution": {"Status": "Deployed"}, "ETag": "E1"}),
            CommandResult(0, "", ""),
        ]
    )
    AwsCloudFrontAdapter(runner, clock).delete_distribution(
        _ACCESS_KEY, _SECRET_KEY, "dist-1", timeout_seconds=60.0
    )
    commands = [call[0] for call in runner.calls]
    assert not any("update-distribution" in command for command in commands)
    assert "get-distribution" in commands[2]
    assert "delete-distribution" in commands[4]
    assert clock.sleeps == [10.0]


def test_aws_delete_distribution_treats_a_missing_distribution_as_deleted() -> None:
    runner = _ScriptedRunner(
        [
            CommandResult(
                1,
                "",
                "An error occurred (NoSuchDistribution) when calling the "
                "GetDistributionConfig operation",
            )
        ]
    )
    AwsCloudFrontAdapter(runner, _FakeClock()).delete_distribution(
        _ACCESS_KEY, _SECRET_KEY, "gone"
    )
    assert len(runner.calls) == 1


@pytest.mark.parametrize(("path", "wrong_value"), _MANAGED_DRIFT_PATHS)
def test_aws_ensure_distribution_converges_every_managed_field(
    path: str, wrong_value: object
) -> None:
    drifted = _managed_distribution_config()
    _set_path(drifted, path, wrong_value)
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [_distribution_summary("dist-1", aliases=["cdn.example.com"])],
                        "IsTruncated": False,
                    }
                }
            ),
            _aws_result({"ETag": "E1", "DistributionConfig": drifted}),
            _aws_result(
                {
                    "Distribution": _distribution_description(
                        "dist-1", aliases=["cdn.example.com"]
                    ),
                    "ETag": "E2",
                }
            ),
        ]
    )
    distribution = AwsCloudFrontAdapter(runner, _FakeClock()).ensure_distribution(
        _ACCESS_KEY,
        _SECRET_KEY,
        alias="cdn.example.com",
        origin_domain="origin.example.com",
        acm_certificate_arn=_ACM_ARN,
        origin_header_name="X-Easy-X-Origin-Key",
        origin_header_secret=SecretStr("origin-header-secret"),
    )
    assert distribution.etag == "E2"
    command, _, stdin, _ = runner.calls[-1]
    assert "update-distribution" in command
    written = json.loads(stdin or b"{}")
    assert _get_path(written, path) == _get_path(_managed_distribution_config(), path)


def test_aws_ensure_distribution_removes_the_default_certificate() -> None:
    drifted = _managed_distribution_config()
    viewer = drifted["ViewerCertificate"]
    assert isinstance(viewer, dict)
    viewer["CloudFrontDefaultCertificate"] = True
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [_distribution_summary("dist-1", aliases=["cdn.example.com"])],
                        "IsTruncated": False,
                    }
                }
            ),
            _aws_result({"ETag": "E1", "DistributionConfig": drifted}),
            _aws_result(
                {
                    "Distribution": _distribution_description(
                        "dist-1", aliases=["cdn.example.com"]
                    ),
                    "ETag": "E2",
                }
            ),
        ]
    )
    AwsCloudFrontAdapter(runner, _FakeClock()).ensure_distribution(
        _ACCESS_KEY,
        _SECRET_KEY,
        alias="cdn.example.com",
        origin_domain="origin.example.com",
        acm_certificate_arn=_ACM_ARN,
        origin_header_name="X-Easy-X-Origin-Key",
        origin_header_secret=SecretStr("origin-header-secret"),
    )
    written = json.loads(runner.calls[-1][2] or b"{}")
    assert "CloudFrontDefaultCertificate" not in written["ViewerCertificate"]


def test_aws_ensure_distribution_rejects_empty_target_origin_id() -> None:
    config = _managed_distribution_config()
    assert isinstance(config["DefaultCacheBehavior"], dict)
    config["DefaultCacheBehavior"]["TargetOriginId"] = ""
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [_distribution_summary("dist-1", aliases=["cdn.example.com"])],
                        "IsTruncated": False,
                    }
                }
            ),
            _aws_result({"ETag": "E1", "DistributionConfig": config}),
        ]
    )
    with pytest.raises(CloudApiError, match="malformed origins"):
        AwsCloudFrontAdapter(runner, _FakeClock()).ensure_distribution(
            _ACCESS_KEY,
            _SECRET_KEY,
            alias="cdn.example.com",
            origin_domain="origin.example.com",
            acm_certificate_arn=_ACM_ARN,
            origin_header_name="X-Easy-X-Origin-Key",
            origin_header_secret=SecretStr("origin-header-secret"),
        )


def test_aws_list_distributions_parses_a_flat_distribution_summary() -> None:
    summary = _distribution_summary("dist-1", aliases=["a.example.com"])
    assert "DistributionConfig" not in summary
    runner = _ScriptedRunner(
        [_aws_result({"DistributionList": {"Items": [summary], "IsTruncated": False}})]
    )
    (distribution,) = AwsCloudFrontAdapter(runner, _FakeClock()).list_distributions(
        _ACCESS_KEY, _SECRET_KEY
    )
    assert distribution.distribution_id == "dist-1"
    assert distribution.arn == "arn:aws:cloudfront::123456789012:distribution/dist-1"
    assert distribution.web_acl_arn == _WAF_ARN
    assert distribution.aliases == ("a.example.com",)
    assert distribution.origin_domain == "origin.example.com"
    assert distribution.acm_certificate_arn == _ACM_ARN
    assert distribution.comment == CF_MANAGED_COMMENT
    assert distribution.etag == ""


def test_aws_list_distributions_rejects_ambiguous_origins_without_target_origin_id() -> None:
    document = _distribution_summary("dist-1", aliases=["a.example.com"])
    document["Origins"] = {
        "Quantity": 2,
        "Items": [
            {"Id": "origin-a", "DomainName": "origin-a.example.com"},
            {"Id": "origin-b", "DomainName": "origin-b.example.com"},
        ],
    }
    runner = _ScriptedRunner(
        [_aws_result({"DistributionList": {"Items": [document], "IsTruncated": False}})]
    )
    with pytest.raises(CloudApiError, match="malformed origins"):
        AwsCloudFrontAdapter(runner, _FakeClock()).list_distributions(_ACCESS_KEY, _SECRET_KEY)


def test_aws_ensure_distribution_refuses_a_comment_that_only_starts_with_easy_x() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result(
                {
                    "DistributionList": {
                        "Items": [
                            _distribution_summary(
                                "dist-1",
                                aliases=["cdn.example.com"],
                                comment="easy_x-user",
                            )
                        ],
                        "IsTruncated": False,
                    }
                }
            )
        ]
    )
    with pytest.raises(CloudApiError, match="not managed by easy_x"):
        AwsCloudFrontAdapter(runner, _FakeClock()).ensure_distribution(
            _ACCESS_KEY,
            _SECRET_KEY,
            alias="cdn.example.com",
            origin_domain="origin.example.com",
            acm_certificate_arn=_ACM_ARN,
            origin_header_name="X-Easy-X-Origin-Key",
            origin_header_secret=SecretStr("origin-header-secret"),
        )


def test_aws_retries_a_throttled_read() -> None:
    runner = _ScriptedRunner(
        [
            CommandResult(
                1,
                "",
                "An error occurred (Throttling) when calling the "
                "ListDistributions operation (reached max retries: 2)",
            ),
            _aws_result({"DistributionList": {"Items": [], "IsTruncated": False}}),
        ]
    )
    clock = _FakeClock()

    distributions = AwsCloudFrontAdapter(runner, clock).list_distributions(
        _ACCESS_KEY, _SECRET_KEY
    )

    assert distributions == ()
    assert len(runner.calls) == 2
    assert clock.sleeps == [2.0]


def test_aws_does_not_retry_a_rejected_write() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result({"CertificateSummaryList": []}),
            CommandResult(
                1,
                "",
                "An error occurred (ServiceUnavailable) when calling the "
                "RequestCertificate operation",
            ),
        ]
    )

    with pytest.raises(CloudApiError, match="RequestCertificate"):
        AwsCloudFrontAdapter(runner, _FakeClock()).ensure_acm_certificate(
            _ACCESS_KEY, _SECRET_KEY, "sub.example.com"
        )

    assert len(runner.calls) == 2


def test_aws_waits_until_the_distribution_is_deployed() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result({"Distribution": {"Id": "dist-1", "Status": "InProgress"}}),
            _aws_result({"Distribution": {"Id": "dist-1", "Status": "Deployed"}}),
        ]
    )
    clock = _FakeClock()

    AwsCloudFrontAdapter(runner, clock).wait_distribution_deployed(
        _ACCESS_KEY, _SECRET_KEY, "dist-1"
    )

    assert len(runner.calls) == 2
    assert clock.sleeps == [10.0]


def test_aws_reports_a_distribution_that_never_deploys() -> None:
    runner = _ScriptedRunner(
        [
            _aws_result({"Distribution": {"Id": "dist-1", "Status": "InProgress"}}),
            _aws_result({"Distribution": {"Id": "dist-1", "Status": "InProgress"}}),
        ]
    )

    with pytest.raises(CloudApiError, match="did not reach Deployed"):
        AwsCloudFrontAdapter(runner, _FakeClock()).wait_distribution_deployed(
            _ACCESS_KEY, _SECRET_KEY, "dist-1", timeout_seconds=10.0
        )


def test_aws_picks_the_same_certificate_when_two_are_issued() -> None:
    def responder(
        summaries: list[dict[str, str]],
    ) -> Callable[[tuple[str, ...], bytes | None], CommandResult]:
        def answer(command: tuple[str, ...], _input: bytes | None) -> CommandResult:
            if "list-certificates" in command:
                return _aws_result({"CertificateSummaryList": list(summaries)})
            if "list-tags-for-certificate" in command:
                return _aws_result(
                    {"Tags": [{"Key": CF_MANAGED_COMMENT, "Value": CF_MANAGED_TAG_VALUE}]}
                )
            return _aws_result(
                {
                    "Certificate": {
                        "DomainValidationOptions": [
                            {
                                "ResourceRecord": {
                                    "Type": "CNAME",
                                    "Name": "_x.sub.example.com.",
                                    "Value": "_y.acm-validations.aws.",
                                }
                            }
                        ]
                    }
                }
            )

        return answer

    summaries = [
        {
            "CertificateArn": "arn:aws:acm:us-east-1:1:certificate/bbb",
            "DomainName": "sub.example.com",
            "Status": "ISSUED",
        },
        {
            "CertificateArn": "arn:aws:acm:us-east-1:1:certificate/aaa",
            "DomainName": "sub.example.com",
            "Status": "ISSUED",
        },
    ]
    picks = []
    for order in (summaries, list(reversed(summaries))):
        adapter = AwsCloudFrontAdapter(_RespondingRunner(responder(order)), _FakeClock())
        arn, _ = adapter.ensure_acm_certificate(_ACCESS_KEY, _SECRET_KEY, "sub.example.com")
        picks.append(arn)

    # 同域名两张 ISSUED 证书时选谁必须稳定，否则每轮 apply-cloud 都会改写分发并多一次部署等待。
    assert picks == [
        "arn:aws:acm:us-east-1:1:certificate/aaa",
        "arn:aws:acm:us-east-1:1:certificate/aaa",
    ]
