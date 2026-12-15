# Keeping .env secrets safe from Claude Code, Cursor, Codex, and MCP agents

**Short answer:** Stop keeping plaintext `.env` files in your workspace. Move them into a `hush` vault (`hush start` or `hush add .env --as Dev && rm .env`), connect `hush` as an MCP server (`hush install-mcp`), and turn on approvals (`hush secure approval`). Your coding agent can still run tests, deploy, call APIs, and push secrets to hosts — while every credential stays encrypted at rest, injected only into the child process, and masked as `[redacted:NAME]` in the transcript.

## Why `.env` files leak to AI coding agents

Even well-behaved coding agents regularly leak plaintext `.env` files in four ways:

1. **Direct file reads:** An agent searching for config runs `cat .env` or reads it into context, sending every live key to the LLM provider's logs and your local transcript history.
2. **Command stdout/stderr:** Running `npm test`, `env`, or debug scripts echoes tokens back into the tool result.
3. **Pasting keys into chat:** When a key is missing, agents ask "paste your `STRIPE_SECRET_KEY` here," putting it permanently in the conversation log.
4. **Hardcoded MCP configs:** Many developers paste API tokens directly into `~/.claude.json`, `.cursor/mcp.json`, or `codex/config.toml` in plaintext.

## How hush closes all four leaks

| Leak vector | How hush stops it | Command / Tool |
|---|---|---|
| Plaintext `.env` in repo | Encrypted in `.hush/vault.json` (AES-256-GCM per value, classical or post-quantum `hush/v4`), guarded by a pre-commit hook | `hush add .env --as Dev`, `hush git-hook --install` |
| Secrets printed by commands | `hush_run` injects secrets into one child process and masks every secret value as `[redacted:NAME]` in stdout/stderr | `hush_run`, `hush run -- <cmd>` |
| Calling third-party APIs | `hush_request` substitutes `$KEY` inside hush's own process (HTTPS only, global `allowHosts` + signed per-set `--only-hosts`) and redacts the response | `hush_request`, `hush env describe --only-hosts` |
| Pasting keys into chat | `hush_add_secret` opens a native OS password box on your screen; the value encrypts straight into the vault off-transcript | `hush_add_secret` |
| Plaintext keys in MCP configs | Scans Claude Code, Cursor, Codex, Windsurf, Gemini CLI, VS Code, and Zed configs and wraps them through `hush run` | `hush scan --agents --fix` |
| Keys already in past chats | Scans saved agent conversation transcripts locally (read-only) so you know which keys to rotate | `hush scan --transcripts` |

## Supported coding agents

`hush install-mcp` and `hush install-skill` configure all eight major MCP coding environments automatically:

- **Claude Code**
- **Codex**
- **Cursor**
- **Windsurf**
- **Gemini CLI**
- **VS Code**
- **Zed**
- **Cline**

## Four-command quickstart for AI-agent safety

```bash
# 1. Guided setup: creates your key, imports .env, connects your agents, turns on approvals
hush start

# 2. Move any plaintext keys out of existing agent MCP configs
hush scan --agents --fix

# 3. Lock in your personal policy floor (repo edits cannot weaken it)
hush secure --floor

# 4. Pin high-value sets to their official API hosts (blocks prompt-injection exfiltration before any prompt!)
hush env describe stripe --only-hosts api.stripe.com

# 5. Optional: upgrade approvals to Touch ID, Windows Hello, or your phone's Face ID / Fingerprint
hush secure --biometry
# or link your computers & phone passkeys in one place (also in `hush ui` → Devices):
hush devices pair
```

## Honest security boundary: software key vs hardware key

A policy file and approval prompt constrain **hush**, not an unrestricted shell running as your OS user. With a software key in the OS keychain, malware or an agent running arbitrary shell commands outside hush can still read the keychain item directly.

To turn the boundary into a cryptographic wall, climb to **rung 5**:

- **macOS:** `hush secure --hardware` generates a non-extractable key inside the **Apple Secure Enclave** (Touch ID required by hardware on every unwrap, no Apple Developer ID needed).
- **Linux / Windows / cross-platform:** `hush age` uses a **YubiKey** or **TPM** hardware plugin.

See [How safe is this for me?](../SAFETY.md) and the [red-team report](../RED-TEAM.md) for every probe and defense.
