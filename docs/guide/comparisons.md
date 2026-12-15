# How hush compares to Varlock, dotenvx, SOPS, Doppler, Infisical, and 1Password

**Short answer:** `hush` is the only open-source, zero-dependency, git-committed secrets manager built specifically so **AI coding agents (Claude Code, Cursor, Codex, Gemini CLI, Windsurf, VS Code, Zed) can run commands and API calls using your secrets without ever reading a plaintext value** — combined with **post-quantum hybrid `hush/v4` (X-Wing: `ML-KEM-768 + X25519`)**, **zero-app WebAuthn phone passkey approvals**, and **stdin-only secret pushing to 14 hosting providers**.

## Side-by-side comparison

| Capability | hush | Varlock | dotenvx | Mozilla SOPS | Doppler / Infisical | 1Password CLI |
|---|---|---|---|---|---|---|
| Git-committed encrypted vault | Yes (`.hush/vault.json`) | No (schema + external backends) | Yes (`.env` encrypted in place) | Yes (YAML/JSON/env) | No (hosted / self-hosted server) | No (cloud vault) |
| Zero runtime dependencies | Yes (single binary or 0-dep npm) | No | No | Yes (Go binary) | No / CLI + server | Yes (binary + account) |
| Blind AI agent execution via MCP | Built-in (`hush_run`, `hush_request`, `hush_push`, `hush_add_secret`) + signed per-set `--only-hosts` | Schema & redaction focus | No native MCP | No | Separate MCP / server | No native blind MCP |
| Pre-execution human approval & multi-device unlock | Touch ID, Windows Hello, zero-app phone WebAuthn (`UV=1`), bio-auth once across LAN/Tailnet (`hush devices`) | No | No | No | Web RBAC | Touch ID / system prompt |
| Post-quantum hybrid encryption | Yes (`hush/v4` X-Wing: `ML-KEM-768 + X25519`) | Via external backend | No (secp256k1 ECIES) | Via `age` PQ plugin | TLS / server KMS | Cloud SRP / AES |
| Signed vault membership & folder rules | Yes (Ed25519 admin header + rollback pinning) | No | No | Partial (MAC over values) | Server-side audit | Server-side RBAC |
| Push secrets to hosting CLIs on stdin | Built-in (14 hosts, stale-push tracking) | No | No | No | Cloud sync integrations | No |
| Hardware-backed non-extractable keys | macOS Secure Enclave (CryptoKit) + `age` (YubiKey / TPM) | Via backend | No | KMS / PGP / `age` | Cloud KMS | Biometric unlock |
| Free & MIT open source | Yes (MIT, no account) | MIT | BSD-3 (paid Ops tier) | MPL-2.0 | Paid / source-available | Proprietary paid SaaS |

## hush vs Varlock

Both `hush` and Varlock understand `.env.schema` (`@env-spec` syntax: `@required`, `@type=url|port|email|enum|string(...)`, `@pattern`, `@sensitive=false`). A team with an existing `.env.schema` can drop `hush` in without rewriting rules — or generate one without decrypting values using `hush schema init`.

Where they differ:

- **Storage and sharing:** Varlock focuses on schema-driven config loading and plugging into external secret providers. `hush` is a complete git-backed encrypted vault with per-member key wrapping (`hush team add`), admin-signed membership headers, anti-rollback pinning, and post-quantum `hush/v4` encryption — with no external backend required.
- **AI agent guardrails:** `hush` enforces a user-level policy floor (`~/.hush/policy.json`) that a repo cannot weaken, runs `.env.schema` validation *after* human approval (preventing pre-approval value-oracle attacks), and exposes blind MCP tools so agents never see secret values or paste them into chat transcripts.
- **When to pick Varlock instead:** If your organization already standardizes on an external KMS/vault and you only want a typed `.env.schema` loader with plugin resolvers.

## hush vs dotenvx

`dotenvx` encrypts `.env` values in place using a single shared private key (`.env.keys`) per environment.

- **Team offboarding:** With `dotenvx`, everyone who had `DOTENV_PRIVATE_KEY` shares the same key — rotating offboarding requires re-distributing a shared secret out of band. With `hush`, every developer and CI runner has their own key pair (`hush_pk_…` / `hush_pq_…`); `hush team rm <name>` mints a fresh data key, re-seals every secret, and tracks exposed keys (`hush exposed`, `hush rotate-secret`).
- **Quantum & tamper resistance:** `hush/v4` uses hybrid X-Wing (`ML-KEM-768 + X25519`) and Ed25519 admin signatures over membership and folder rules (`onlyIn`).
- **AI agents & approvals:** `dotenvx` has no MCP server, no command deny-list, no Touch ID / phone WebAuthn approval gate, and no output redaction.
- **When to pick dotenvx instead:** If you only want a drop-in `dotenv` replacement for a solo project and do not need per-member keys, AI agent isolation, or biometric approvals.

## hush vs Mozilla SOPS

SOPS is a battle-tested encrypted file editor backed by AWS KMS, GCP KMS, Azure Key Vault, PGP, or `age`.

- **Zero infrastructure & daily DX:** `hush` requires no cloud KMS, no GPG keyring, and no manual decrypt/edit/re-encrypt loop. It adds named cross-project libraries, `hush dev`, `hush run` with output redaction, `hush push` to 14 hosts on stdin, `hush diff-driver` for readable git diffs, and `hush merge-driver` for key-by-key git conflict resolution.
- **AI coding agents:** SOPS decrypts whole files to stdout or disk; `hush` keeps secrets off disk and puts human biometric approval in front of every agent run or HTTP request.
- **When to pick SOPS instead:** If your compliance regime mandates AWS/GCP/Azure KMS envelope encryption over Kubernetes YAML/Helm manifests.

## hush vs Doppler and Infisical

Doppler and Infisical are centralized secret platforms with web dashboards, RBAC, and cloud sync.

- **No server, no vendor outage, no per-seat bill:** `hush` keeps ciphertext in your git repo and your private key in macOS Keychain, Windows DPAPI, Linux Secret Service, macOS Secure Enclave, or a YubiKey. It works offline on a plane and never sends plaintext secrets to a third-party SaaS.
- **Migration is one pipe:** Already on Doppler or Infisical? `hush import` auto-detects their JSON exports (`doppler secrets download --format json --no-file | hush import - --as Prod` or `infisical export --format json | hush import - --format infisical --as Prod`). See [Coming from another tool](coming-from-another-tool.md).
- **When to pick Doppler or Infisical instead:** If you need centralized web RBAC, audit logs across hundreds of non-git microservices, or automated dynamic vendor token rotation.

## hush vs 1Password CLI

1Password CLI (`op run`) is great when an entire company already pays for 1Password Business.

- **Built for git repos and coding agents:** `hush` needs no paid account, commits cleanly per branch alongside code, supports scoped CI identities (`hush ci create`), enforces agent-specific policies (`denyCommands`, `allowHosts`, `denyKeys`), and works headlessly with zero-app WebAuthn phone passkeys over Tailscale.
- **Easy import:** Pull existing 1Password items straight into a set with `op item get "Stripe" --format json | hush import - --format 1password --as Work`.
