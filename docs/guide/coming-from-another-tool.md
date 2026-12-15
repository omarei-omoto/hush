# Coming from another tool

`hush add` reads a `.env`. For everything else there is `hush import`, which
reads what your current tool already exports — no accounts, no API tokens, no
vendor SDK:

```bash
# Doppler (JSON shape is auto-detected)
doppler secrets download --format json --no-file | hush import - --as "Prod"

# AWS Secrets Manager (JSON SecretString unwrapped automatically; pass --key for plain strings)
aws secretsmanager get-secret-value --secret-id app/prod --query SecretString \
  --output text | hush import - --as "Prod"
aws secretsmanager get-secret-value --secret-id app/api-key --query SecretString \
  --output text | hush import - --format aws --key API_KEY --as "Prod"

# 1Password
op item get "Stripe" --format json | hush import - --format 1password --as "Work"

# Infisical
infisical export --format json | hush import - --format infisical --as "Prod"

# Bitwarden Secrets Manager
bws secret list | hush import - --format bitwarden --as "Prod"

# HashiCorp Vault (KV v1 & KV v2)
vault kv get -format=json secret/app | hush import - --format vault --as "Prod"

# any JSON file, checked before anything is stored
hush import secrets.json --format json --as "Prod" --dry-run
```

`--dry-run` lists the names it would write and stores nothing. Nothing prints a
value, in any mode. When `--format` is omitted, hush auto-detects JSON exports
(Doppler, AWS, 1Password, Infisical, Bitwarden, HashiCorp Vault) and falls back
to `dotenv`; explicit `--format` accepts `dotenv`, `json`, `1password`,
`infisical`, `bitwarden`, `vault`, or `aws`. A field whose value is not a string
is skipped and counted rather than stringified into a variable.
