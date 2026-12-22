# HermesPB

[Passbolt](https://www.passbolt.com) secret source plugin for [Hermes Agent](https://hermesagent.com). At startup it resolves env vars from Passbolt resources through [passbolt-cli](https://github.com/passbolt/go-passbolt-cli).

## Install

```
hermes plugins install AlexDeveloperUwU/HermesPB --enable
```

Install `passbolt` (or `go-passbolt-cli`) and run `passbolt configure` once. Hermes starts without a terminal, so the CLI cannot ask for anything: save the key passphrase in the CLI config (or export it as `USERPASSWORD`), and if your account uses MFA, set its mode to `noninteractive-totp`.

## Configure

Add this to `~/.hermes/config.yaml`:

```yaml
secrets:
  passbolt:
    enabled: true
    env:
      OPENAI_API_KEY: passbolt://<resource-uuid>
      DB_USER: passbolt://<resource-uuid>/username
      DB_TOKEN: passbolt://<resource-uuid>/My custom field
```

Without a field, the resource's `password` is used. You can also name `username`, `uri`, `description` or any custom field.

| Option | Default | Purpose |
|---|---|---|
| `config` | CLI default | passbolt CLI config file (`--config`) |
| `binary_path` | from `PATH` | Path to the passbolt binary |
| `mfa_mode` | from the CLI config | `none` or `noninteractive-totp` |
| `passphrase_env` | `USERPASSWORD` | Variable holding the key passphrase; no secret source can overwrite it |
| `cli_timeout_seconds` | `30` | Time limit for each passbolt call |
| `timeout_seconds` | `120` | Time limit for the whole fetch |
| `cache_ttl_seconds` | `0` (off) | Reuse values within the same Hermes process; never written to disk |
| `override_existing` | `true` | Passbolt values replace the ones in `.env` or the shell |

If some references fail, Hermes warns about them and still gets the rest.

## License

[MIT](LICENSE)

---

<a href="https://github.com/AlexDeveloperUwU#ai-usage"><img src="https://raw.githubusercontent.com/AlexDeveloperUwU/alexdeveloperuwu/main/assets/ai/generated.svg" alt="AI usage: Generated" width="360"/></a>

This project was fully generated with AI: I gave the orders and prompts, and I reviewed the result. / Este proyecto está generado íntegramente con IA: yo di las órdenes e indicaciones y revisé el resultado.
