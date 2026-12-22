"""Passbolt secret source for Hermes.

Maps env-var names to ``passbolt://<resource-uuid>[/<field>]`` references in
``secrets.passbolt.env`` and resolves them with one
``passbolt get resource --id <uuid> -j`` call per resource. Hermes never
authenticates for the user: the CLI uses its own config file and/or the
``USERPASSWORD`` env var.
"""

from __future__ import annotations

import json
import re
import shutil
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import ClassVar

from agent.secret_sources.base import (
    ErrorKind,
    FetchResult,
    SecretSource,
    build_minimal_provider_env,
    classify_cli_error,
    coerce_float,
    get_source_environment,
    is_valid_env_name,
    run_cli,
    scrub_ansi,
)

_REF_RE = re.compile(
    r"passbolt://([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})(?:/(.+))?", re.IGNORECASE
)

_STANDARD_FIELDS = ("password", "username", "uri", "description")

_CLI_ENV = (
    "USERPASSWORD",
    "SERVERADDRESS",
    "USERPRIVATEKEY",
    "MFAMODE",
    "MFATOTPTOKEN",
)

_WORKERS = 4

_ERROR_RULES = (
    (ErrorKind.TIMEOUT, ("timed out", "deadline exceeded")),
    (ErrorKind.BINARY_MISSING, ("failed to invoke",)),
    (ErrorKind.EMPTY_VALUE, ("missing or empty",)),
    (ErrorKind.RATE_LIMITED, ("(code 429)",)),
    (ErrorKind.NOT_CONFIGURED, ("is not defined",)),
    (
        ErrorKind.NETWORK,
        ("dial tcp", "no such host", "connection", "x509", "tls:"),
    ),
    (
        ErrorKind.AUTH_FAILED,
        (
            "(code 401)",
            "mfa",
            "totp",
            "reading password",
            "creating client",
            "auth token",
        ),
    ),
    (
        ErrorKind.REF_INVALID,
        ("getting resource", "getting secret", "decrypting resource"),
    ),
)


class _CliError(RuntimeError):
    """A failed lookup; ``kind`` is classified from the CLI text alone, never from the UUID."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.kind = classify_cli_error(message, _ERROR_RULES)


def _find_binary(binary_path: str) -> str | None:
    if binary_path:
        return shutil.which(binary_path)
    return shutil.which("passbolt") or shutil.which("go-passbolt-cli")


def _parse_refs(env_map: object) -> tuple[dict[str, tuple[str, str]], list[str]]:
    """``({env_var: (uuid, field)}, warnings)``."""
    refs: dict[str, tuple[str, str]] = {}
    warnings: list[str] = []
    for name, ref in (env_map if isinstance(env_map, dict) else {}).items():
        match = _REF_RE.fullmatch(ref.strip()) if isinstance(ref, str) else None
        if not isinstance(name, str) or not is_valid_env_name(name):
            warnings.append(f"Skipping {name!r}: not a valid env-var name")
        elif not match:
            warnings.append(
                f"Skipping {name!r}: not a passbolt://<uuid>[/<field>] reference"
            )
        else:
            refs[name] = (match[1].lower(), match[2] or "password")
    return refs, warnings


def _read_resource(
    argv: list[str], uuid: str, env: dict[str, str], timeout: float
) -> dict:
    """Fetch one decrypted resource; raises :class:`_CliError` on any failure."""
    try:
        proc = run_cli(
            [*argv, "get", "resource", "--id", uuid, "-j"],
            env=env,
            timeout=timeout,
            label="passbolt",
            timeout_message=f"passbolt timed out after {timeout:.0f}s",
        )
    except RuntimeError as exc:
        raise _CliError(str(exc)) from exc
    if proc.returncode != 0:
        detail = scrub_ansi(proc.stderr or "").rpartition("Error:")[2].strip()[:200]
        raise _CliError(detail or f"passbolt exited {proc.returncode}")
    try:
        resource = json.loads(proc.stdout)
    except ValueError:
        resource = None
    if not isinstance(resource, dict):
        raise _CliError("passbolt returned unparseable output")
    return resource


def _custom_field(resource: dict, field: str) -> object:
    """Value of a v5 custom field, whose name and value may sit in ``metadata`` or ``secret``."""

    def entries(part: str) -> list[dict]:
        fields = (resource.get(part) or {}).get("custom_fields") or []
        return [f for f in fields if isinstance(f, dict)]

    secrets = {f.get("id"): f for f in entries("secret")}
    for meta in entries("metadata"):
        secret = secrets.get(meta.get("id"), {})
        if field == (meta.get("metadata_key") or secret.get("secret_key")):
            value = secret.get("secret_value")
            return meta.get("metadata_value") if value in (None, "") else value
    return None


def _field_value(resource: dict, field: str) -> str:
    """Read ``field`` as text; raises :class:`_CliError` rather than returning an empty value."""
    if field in _STANDARD_FIELDS:
        value = resource.get(field)
    else:
        value = _custom_field(resource, field)
    if value is None or not str(value).strip():
        raise _CliError(f"field {field!r} is missing or empty")
    return value if isinstance(value, str) else json.dumps(value)


class PassboltSource(SecretSource):
    name = "passbolt"
    label = "Passbolt"
    shape = "mapped"
    scheme = "passbolt"
    token_env_key = "passphrase_env"
    default_token_env = "USERPASSWORD"
    override_existing_default = True
    remediation_hints: ClassVar[dict[ErrorKind, str]] = {
        ErrorKind.NOT_CONFIGURED: (
            "Run `passbolt configure` and add ENV_VAR: passbolt://<resource-uuid> "
            "entries under secrets.passbolt.env."
        ),
        ErrorKind.BINARY_MISSING: (
            "Install passbolt-cli (https://github.com/passbolt/go-passbolt-cli) "
            "or set secrets.passbolt.binary_path."
        ),
        ErrorKind.AUTH_FAILED: (
            "Check the passbolt CLI config (`passbolt configure`), the key passphrase "
            "in {token_env}, and that MFA is off or `noninteractive-totp`."
        ),
        ErrorKind.REF_INVALID: (
            "Check that the resource UUID exists and is shared with this Passbolt user."
        ),
    }

    def __init__(self) -> None:
        self._cache: dict[tuple, tuple[float, dict[str, str]]] = {}

    def config_schema(self) -> dict:
        return {
            "enabled": {"description": "Master switch", "default": False},
            "env": {
                "description": "Map of ENV_VAR -> passbolt://<resource-uuid>[/<field>]",
                "default": {},
            },
            "config": {
                "description": "passbolt CLI --config file (empty = CLI default)",
                "default": "",
            },
            "binary_path": {
                "description": "Pin the passbolt binary (empty = resolve via PATH)",
                "default": "",
            },
            "mfa_mode": {
                "description": "passbolt --mfaMode (empty = CLI config)",
                "default": "",
            },
            "passphrase_env": {
                "description": "Env var holding the key passphrase",
                "default": "USERPASSWORD",
            },
            "cli_timeout_seconds": {
                "description": "Time limit for each passbolt call",
                "default": 30,
            },
            "cache_ttl_seconds": {
                "description": "In-memory cache lifetime; 0 disables, never on disk",
                "default": 0,
            },
            "override_existing": {
                "description": "Resolved values overwrite .env/shell values",
                "default": True,
            },
        }

    def fetch(self, cfg: dict, home_path: Path) -> FetchResult:
        cfg = cfg if isinstance(cfg, dict) else {}
        result = FetchResult()

        refs, warnings = _parse_refs(cfg.get("env"))
        result.warnings.extend(warnings)
        if not refs:
            if not warnings:
                result.fail(
                    "secrets.passbolt.enabled is true but the env: map is empty.",
                    ErrorKind.NOT_CONFIGURED,
                )
            return result

        binary = _find_binary(str(cfg.get("binary_path") or ""))
        if binary is None:
            return result.fail(
                "passbolt CLI not found on PATH (or binary_path is not executable).",
                ErrorKind.BINARY_MISSING,
            )
        result.binary_path = Path(binary)

        argv = [binary]
        for flag, key in (("--config", "config"), ("--mfaMode", "mfa_mode")):
            if cfg.get(key):
                argv += [flag, str(cfg[key])]
        timeout = coerce_float(cfg.get("cli_timeout_seconds"), 30.0)
        ttl = coerce_float(cfg.get("cache_ttl_seconds"), 0.0)

        passphrase = get_source_environment().get(self.token_env(cfg))
        env = build_minimal_provider_env(
            allow_env=_CLI_ENV,
            extra_env={"USERPASSWORD": passphrase} if passphrase else None,
        )

        cache_key = (*argv, *sorted(refs.items()), *sorted(env.items()))
        fetched_at, cached = self._cache.get(cache_key, (0.0, {}))
        if cached and time.monotonic() - fetched_at < ttl:
            result.secrets = dict(cached)
            return result

        def read(uuid: str) -> dict | _CliError:
            try:
                return _read_resource(argv, uuid, env, timeout)
            except _CliError as exc:
                return exc

        uuids = sorted({uuid for uuid, _ in refs.values()})
        with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
            resources = dict(zip(uuids, pool.map(read, uuids)))

        errors: list[tuple[str, ErrorKind]] = []
        for name, (uuid, field) in sorted(refs.items()):
            try:
                resource = resources[uuid]
                if isinstance(resource, _CliError):
                    raise resource
                result.secrets[name] = _field_value(resource, field)
            except _CliError as exc:
                errors.append((f"{name} ({uuid}): {exc}", exc.kind))

        if errors and not result.secrets:
            message, kind = errors.pop(0)
            result.fail(message, kind)
        result.warnings.extend(message for message, _ in errors)
        if ttl > 0 and not errors and result.ok:
            self._cache = {cache_key: (time.monotonic(), dict(result.secrets))}
        return result


def register(ctx) -> None:
    ctx.register_secret_source(PassboltSource())
