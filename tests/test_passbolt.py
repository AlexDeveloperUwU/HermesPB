"""Hermes conformance kit plus Passbolt-specific checks, run against a fake CLI."""

import importlib.util
import json
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest
from agent.secret_sources.base import (
    ErrorKind,
    reset_source_environment,
    set_source_environment,
)
from tests.secret_sources.conformance import SecretSourceConformance

_spec = importlib.util.spec_from_file_location(
    "hermes_passbolt", Path(__file__).parents[1] / "__init__.py"
)
plugin = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(plugin)

GOOD = "11111111-1111-1111-1111-111111111111"
CUSTOM = "22222222-2222-2222-2222-222222222222"
MISSING_401 = "00000000-0000-0000-0000-000000000401"

RESOURCES = {
    GOOD: {"password": "s3cret", "username": "bob", "uri": "", "secret": {}},
    CUSTOM: {
        "password": "",
        "metadata": {
            "custom_fields": [
                {"id": "a", "metadata_key": "API Key"},
                {"id": "b", "metadata_key": "port", "metadata_value": 8080},
            ]
        },
        "secret": {
            "custom_fields": [
                {"id": "a", "secret_value": "k3y"},
                {"id": "b", "secret_value": ""},
            ]
        },
    },
}
NOT_FOUND = "getting resource: API error (code 404): The resource does not exist."


class TestConformance(SecretSourceConformance):
    @pytest.fixture
    def source(self):
        return plugin.PassboltSource()


@pytest.fixture
def cli(monkeypatch):
    """Replace the CLI; returns the recorded ``(argv, env)`` calls and a settable failure."""
    fake = SimpleNamespace(calls=[], error="")

    def run_cli(argv, *, env, **_):
        fake.calls.append((argv, env))
        resource = RESOURCES.get(argv[argv.index("--id") + 1])
        error = fake.error or ("" if resource else NOT_FOUND)
        return subprocess.CompletedProcess(
            argv,
            1 if error else 0,
            "" if error else json.dumps(resource),
            f"Warning: x\nError: {error}\n" if error else "",
        )

    monkeypatch.setattr(plugin, "run_cli", run_cli)
    return fake


def fetch(env, source=None, **cfg):
    cfg = {"enabled": True, "binary_path": sys.executable, "env": env, **cfg}
    return (source or plugin.PassboltSource()).fetch(cfg, Path("."))


def test_missing_resource_keeps_the_others(cli):
    result = fetch({"A": f"passbolt://{GOOD}", "B": f"passbolt://{MISSING_401}"})
    assert result.ok and result.secrets == {"A": "s3cret"}
    assert "404" in result.warnings[0]


def test_uuid_digits_do_not_look_like_an_auth_error(cli):
    assert fetch({"B": f"passbolt://{MISSING_401}"}).error_kind is ErrorKind.REF_INVALID


@pytest.mark.parametrize(
    ("error", "kind"),
    [
        (
            "creating Client: get Private Key: unlock Key: error in unlocking key",
            ErrorKind.AUTH_FAILED,
        ),
        ("reading Password: EOF", ErrorKind.AUTH_FAILED),
        ("getting resource: API error (code 401): x", ErrorKind.AUTH_FAILED),
        ("verifying Server: dial tcp: no such host", ErrorKind.NETWORK),
        ("serverAddress is not defined", ErrorKind.NOT_CONFIGURED),
        ("decrypting Resource: bad key", ErrorKind.REF_INVALID),
    ],
)
def test_error_kinds(cli, error, kind):
    cli.error = error
    result = fetch({"A": f"passbolt://{GOOD}"})
    assert result.error_kind is kind and not result.secrets


def test_fields_share_one_call_per_resource(cli):
    result = fetch(
        {
            "PW": f"passbolt://{GOOD}/password",
            "USER": f"passbolt://{GOOD}/username",
            "KEY": f"passbolt://{CUSTOM}/API Key",
            "PORT": f"passbolt://{CUSTOM}/port",
            "EMPTY": f"passbolt://{GOOD}/uri",
            "NOPE": f"passbolt://{GOOD}/nope",
        }
    )
    assert result.secrets == {
        "PW": "s3cret",
        "USER": "bob",
        "KEY": "k3y",
        "PORT": "8080",
    }
    assert len(cli.calls) == 2 and len(result.warnings) == 2


def test_credentials_come_from_the_active_profile(cli, monkeypatch):
    monkeypatch.setenv("USERPASSWORD", "other-profile")
    monkeypatch.setenv("SERVERADDRESS", "https://other-profile")
    token = set_source_environment({"MY_PASS": "mine", "UNRELATED_API_KEY": "x"})
    try:
        fetch({"A": f"passbolt://{GOOD}"}, passphrase_env="MY_PASS")
    finally:
        reset_source_environment(token)
    env = cli.calls[0][1]
    assert env["USERPASSWORD"] == "mine"
    assert "SERVERADDRESS" not in env and "UNRELATED_API_KEY" not in env


def test_resources_are_fetched_in_parallel(cli, monkeypatch):
    barrier = threading.Barrier(2, timeout=10)
    run_cli = plugin.run_cli

    def waiting(argv, **kwargs):
        barrier.wait()
        return run_cli(argv, **kwargs)

    monkeypatch.setattr(plugin, "run_cli", waiting)
    result = fetch({"A": f"passbolt://{GOOD}", "B": f"passbolt://{CUSTOM}/port"})
    assert len(result.secrets) == 2


def test_cache_is_opt_in(cli):
    source, env = plugin.PassboltSource(), {"A": f"passbolt://{GOOD}"}
    fetch(env, source)
    fetch(env, source)
    assert len(cli.calls) == 2
    fetch(env, source, cache_ttl_seconds=60)
    assert fetch(env, source, cache_ttl_seconds=60).secrets == {"A": "s3cret"}
    assert len(cli.calls) == 3
