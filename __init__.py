"""Passbolt secret source for Hermes.

Maps env-var names to ``passbolt://<resource-uuid>`` references in
``secrets.passbolt.env`` and resolves each with one
``passbolt get resource --id <uuid> -j`` call. Hermes never authenticates for
the user: the CLI uses its own config file and/or the ``USERPASSWORD`` env var.
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

from agent.secret_sources.base import (
    ErrorKind,
    FetchResult,
    SecretSource,
    classify_cli_error,
    coerce_float,
    get_source_environment,
    is_valid_env_name,
    run_secret_cli,
)

_REF_RE = re.compile(
    r"^passbolt://([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$"
)

# The CLI reads every setting from the upper-cased env var of the same name.
_CLI_ENV = ("USERPASSWORD", "SERVERADDRESS", "USERPRIVATEKEY", "MFAMODE", "MFATOTPTOKEN")

_ERROR_RULES = (
    (ErrorKind.TIMEOUT, ("timed out",)),
    (ErrorKind.BINARY_MISSING, ("failed to invoke",)),
    (ErrorKind.AUTH_FAILED, ("passphrase", "unauthorized", "authentication", "mfa", "401", "403", "decrypt")),
    (ErrorKind.REF_INVALID, ("not found", "404", "invalid id", "uuid")),
    (ErrorKind.NETWORK, ("connection", "no such host", "dial", "timeout", "tls")),
)


def _find_binary(binary_path: str) -> str | None:
    if binary_path:
        return shutil.which(binary_path)
    return shutil.which("passbolt") or shutil.which("go-passbolt-cli")


def _read_one(binary: str, uuid: str, config: str, mfa_mode: str, token_var: str, timeout: float) -> str:
    """Resolve one resource password; raises ``RuntimeError`` on any failure, empty value included."""
    argv = [binary]
    if config:
        argv += ["--config", config]
    argv += ["--mfaMode", mfa_mode, "get", "resource", "--id", uuid, "-j"]

    extra = {}
    if token_var != "USERPASSWORD":
        passphrase = get_source_environment().get(token_var, "")
        if passphrase:
            extra["USERPASSWORD"] = passphrase

    proc = run_secret_cli(argv, allow_env=_CLI_ENV, extra_env=extra, timeout=timeout)
    if proc.returncode != 0:
        err = proc.stderr.strip()[:200] or f"exit {proc.returncode}"
        raise RuntimeError(f"passbolt get resource failed for {uuid}: {err}")
    try:
        password = json.loads(proc.stdout).get("password") or ""
    except (ValueError, AttributeError):
        raise RuntimeError(f"passbolt returned unparseable output for {uuid}") from None
    if not password:
        raise RuntimeError(f"passbolt returned an empty value for {uuid}")
    return password


class PassboltSource(SecretSource):
    name = "passbolt"
    label = "Passbolt"
    shape = "mapped"
    scheme = "passbolt"
    token_env_key = "passphrase_env"
    default_token_env = "USERPASSWORD"
    override_existing_default = True
    remediation_hints = {
        ErrorKind.BINARY_MISSING: (
            "Install passbolt-cli (https://github.com/passbolt/go-passbolt-cli) "
            "or set secrets.passbolt.binary_path."
        ),
        ErrorKind.AUTH_FAILED: (
            "Check the passbolt CLI config (`passbolt configure`) and that {token_env} holds the key "
            "passphrase; MFA must be `none` or `noninteractive-totp`."
        ),
    }

    def config_schema(self) -> dict:
        return {
            "enabled": {"description": "Master switch", "default": False},
            "env": {"description": "Map of ENV_VAR -> passbolt://<resource-uuid>", "default": {}},
            "config": {"description": "passbolt CLI --config file (empty = CLI default)", "default": ""},
            "binary_path": {"description": "Pin the passbolt binary (empty = resolve via PATH)", "default": ""},
            "mfa_mode": {"description": "passbolt --mfaMode: none or noninteractive-totp", "default": "none"},
            "passphrase_env": {"description": "Env var holding the key passphrase", "default": "USERPASSWORD"},
            "override_existing": {"description": "Resolved values overwrite .env/shell values", "default": True},
        }

    def fetch(self, cfg: dict, home_path: Path) -> FetchResult:
        cfg = cfg if isinstance(cfg, dict) else {}
        result = FetchResult()

        env_map = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
        refs: dict[str, str] = {}
        for name, ref in env_map.items():
            match = _REF_RE.match(ref.strip()) if isinstance(ref, str) else None
            if not is_valid_env_name(name):
                result.warnings.append(f"Skipping {name!r}: not a valid env-var name")
            elif not match:
                result.warnings.append(f"Skipping {name!r}: not a passbolt://<uuid> reference")
            else:
                refs[name] = match.group(1)
        if not refs:
            if not result.warnings:
                result.fail(
                    "secrets.passbolt.enabled is true but the env: map is empty. "
                    "Add ENV_VAR: passbolt://<resource-uuid> entries.",
                    ErrorKind.NOT_CONFIGURED,
                )
            return result

        binary_path = str(cfg.get("binary_path") or "")
        binary = _find_binary(binary_path)
        if binary is None:
            return result.fail(
                "passbolt CLI not found on PATH (or binary_path is not executable).", ErrorKind.BINARY_MISSING
            )
        result.binary_path = Path(binary)

        config = str(cfg.get("config") or "")
        mfa_mode = str(cfg.get("mfa_mode") or "none")
        token_var = self.token_env(cfg)
        timeout = coerce_float(cfg.get("cli_timeout_seconds", 30), 30.0)

        for name in sorted(refs):
            try:
                result.secrets[name] = _read_one(binary, refs[name], config, mfa_mode, token_var, timeout)
            except RuntimeError as exc:
                kind = classify_cli_error(str(exc), _ERROR_RULES)
                if kind in (ErrorKind.BINARY_MISSING, ErrorKind.AUTH_FAILED, ErrorKind.NETWORK, ErrorKind.TIMEOUT):
                    # Systemic failure: the remaining refs would fail the same way.
                    result.secrets.clear()
                    return result.fail(str(exc), kind)
                result.warnings.append(str(exc))
        return result


def register(ctx) -> None:
    ctx.register_secret_source(PassboltSource())
