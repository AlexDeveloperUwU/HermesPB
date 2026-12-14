# HermesPB

<a href="https://github.com/AlexDeveloperUwU#ai-usage"><img src="https://raw.githubusercontent.com/AlexDeveloperUwU/alexdeveloperuwu/main/assets/ai/generated.svg" alt="AI usage: Generated" width="360"/></a>

This project was fully generated with AI: I gave the orders and prompts, and I reviewed the result. / Este proyecto está generado íntegramente con IA: yo di las órdenes e indicaciones y revisé el resultado.

[Passbolt](https://www.passbolt.com) secret source plugin for [Hermes Agent](https://hermesagent.com). At startup it resolves env vars from Passbolt resources through [passbolt-cli](https://github.com/passbolt/go-passbolt-cli).

## Install

```
git clone https://github.com/AlexDeveloperUwU/HermesPB ~/.hermes/plugins/passbolt
```

Install `passbolt` (or `go-passbolt-cli`) and run `passbolt configure` once. Unattended use needs the key passphrase saved in the CLI config (or exported as `USERPASSWORD`) and MFA set to `none` or `noninteractive-totp`.

## Configure

```yaml
secrets:
  passbolt:
    enabled: true
    env:
      OPENAI_API_KEY: passbolt://<resource-uuid>
    # config: /path/to/go-passbolt-cli.toml   # passbolt --config
    # binary_path: ""                          # pin the binary
    # mfa_mode: none                           # or noninteractive-totp
    # passphrase_env: USERPASSWORD             # protected from being overwritten
    # override_existing: true
```

The value used is the resource's `password` field.
