# Changelog

All notable changes to this project are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-22

### Added

- References can name a field: `passbolt://<uuid>/username`, `/uri`, `/description` or a custom field name.
- Optional in-memory cache (`cache_ttl_seconds`, off by default). Values are never written to disk.
- MIT license, tests and a CI workflow that runs the Hermes conformance kit.

### Changed

- Resources are fetched four at a time, with one CLI call per resource even when several variables use it.
- `mfa_mode` is empty by default, so the MFA mode saved in the passbolt CLI config is respected.
- The fetch fails only when no variable could be resolved; otherwise each problem is a warning.

### Fixed

- A resource UUID containing `401` or `403` was mistaken for an authentication error and discarded every secret.
- Credentials now come from the active Hermes profile instead of the process environment.
- `cli_timeout_seconds` is documented.
- The README now says that the plugin must be enabled in Hermes.

## [0.1.0] - 2026-12-14

### Added

- Passbolt secret source: maps env vars to `passbolt://<resource-uuid>` references and resolves them via passbolt-cli.
- AI-usage badge and disclosure in the README.
