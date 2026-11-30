"""Tests split from orig_cli.py."""

import json
from pathlib import Path

from tests.cli.support import (
    _ALICE_TOKEN,
    _CF_TOKEN,
    _OWNER_TOKEN,
    _Host,
    _init_host,
    _install_argv,
    _install_env,
    _run,
)


def test_install_requires_tokens_without_prompting(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    code, out, _ = _run(
        _install_argv(
            "--protocol",
            "reality-cloudflare",
            "--direct-domain",
            "direct.example.com",
            "--direct-node-name",
            "direct-edge",
        ),
        host=host,
    )
    assert code == 2
    assert "非交互模式缺少必填项" in json.loads(out)["error"]
    assert not any(
        entry.startswith(("host.apt", "cloudflare", "certbot", "cores"))
        for entry in host.calls.entries
    )


def test_install_non_interactive_accepts_multi_user_owner_token_env(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    env = dict(_install_env())
    env["EASY_X_OWNER_TOKEN"] = json.dumps({"bob": _ALICE_TOKEN, "alice": _OWNER_TOKEN})
    code, out, err = _run(
        _install_argv(
            "--protocol",
            "reality-cloudflare",
            "--direct-domain",
            "direct.example.com",
            "--direct-node-name",
            "direct-edge",
        ),
        host=host,
        env=env,
    )
    assert code == 0, err or out
    state = host.state_store.load_state()
    assert set(state.subscription_config.allowed_tokens) == {"alice", "bob"}
    assert state.subscription_config.nodes == ()
    assert state.owner_token.reveal() == _OWNER_TOKEN
    assert json.loads(out)["subscription_urls"] == {
        "alice": f"https://node.example.com/subscribe?token={_OWNER_TOKEN}",
        "bob": f"https://node.example.com/subscribe?token={_ALICE_TOKEN}",
    }


def test_install_non_interactive_accepts_allowed_tokens_env(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    _init_host(host)
    env = {
        "EASY_X_CF_TOKEN": _CF_TOKEN,
        "EASY_X_ALLOWED_TOKENS": json.dumps({"bob": _ALICE_TOKEN, "alice": _OWNER_TOKEN}),
    }
    code, out, err = _run(
        _install_argv(
            "--protocol",
            "reality-cloudflare",
            "--direct-domain",
            "direct.example.com",
            "--direct-node-name",
            "direct-edge",
        ),
        host=host,
        env=env,
    )
    assert code == 0, err or out
    state = host.state_store.load_state()
    assert set(state.subscription_config.allowed_tokens) == {"alice", "bob"}
    assert state.owner_token.reveal() == _OWNER_TOKEN


def test_install_rejects_two_token_env_vars_without_leaking_values(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    code, out, err = _run(
        ["install", "--json"],
        host=host,
        env={
            "EASY_X_OWNER_TOKEN": _OWNER_TOKEN,
            "EASY_X_ALLOWED_TOKENS": json.dumps({"alice": _ALICE_TOKEN}),
        },
    )
    assert code == 2
    assert "不能同时设置" in json.loads(out)["error"]
    for secret in (_OWNER_TOKEN, _ALICE_TOKEN):
        assert secret not in out
        assert secret not in err


def test_install_rejects_single_token_in_allowed_tokens_env(tmp_path: Path) -> None:
    host = _Host(tmp_path / "root")
    code, out, err = _run(
        ["install", "--json"],
        host=host,
        env={"EASY_X_ALLOWED_TOKENS": _OWNER_TOKEN},
    )
    assert code == 2
    error = json.loads(out)["error"]
    assert "EASY_X_ALLOWED_TOKENS" in error
    assert _OWNER_TOKEN not in out
    assert _OWNER_TOKEN not in err
