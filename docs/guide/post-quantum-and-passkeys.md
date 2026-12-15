# Post-quantum hush/v4 (X-Wing) and zero-app phone passkey approvals

**Short answer:** `hush 0.14` adds two security controls rarely found together in developer secret tools — **post-quantum hybrid key wrapping (`hush/v4`, IETF X-Wing: `ML-KEM-768 + X25519`)** to protect git-committed vaults against harvest-now-decrypt-later attacks, and **zero-app WebAuthn passkey approvals** so you can approve commands or Tailnet leases with **iPhone Face ID, Android Fingerprint, or another Mac's Touch ID** straight from Safari or Chrome.

## Why post-quantum matters specifically for git-committed vaults

Unlike an ephemeral TLS session, an encrypted `.hush/vault.json` committed to Git lives in repository history forever. Anyone who clones or archives the repo today can hold onto the ciphertext and wait until a cryptographically relevant quantum computer can break classical X25519 key agreement ("harvest now, decrypt later").

`hush/v4` solves this without sacrificing classical security or adding any dependencies:

- **IETF X-Wing hybrid KEM (`ML-KEM-768 + X25519`):** combines NIST FIPS 203 `ML-KEM-768` (implemented in pure zero-dependency TypeScript using `node:crypto` SHA3/SHAKE primitives) with classical `X25519` via the X-Wing combiner (`\./\^\\`). An attacker must break *both* classical elliptic-curve crypto *and* lattice-based ML-KEM-768 to unwrap a vault data key.
- **Verified against OpenSSL 3.6:** `test/pq-conformance.test.ts` cross-checks encapsulation and decapsulation in both directions against OpenSSL's native `ml-kem-768` implementation and enforces FIPS 203 Section 7.2 modulus validation and constant-time implicit rejection.
- **Signed folder restrictions & anti-downgrade:** `hush/v4` brings `onlyIn` and `project` folder restrictions inside the Ed25519 admin signature so a repo edit cannot widen where a secret set may run, and every machine refuses `v4 → v3 → v2` scheme downgrades.
- **Mixed teams work seamlessly:** classical `hush_pk_…`, hardware Secure Enclave `hush_se_…`, `age`, and post-quantum `hush_pq_…` recipients can coexist in the same `hush/v4` vault.

### Enabling post-quantum `hush/v4`

```bash
# Create your post-quantum X-Wing identity (stored in your OS keychain beside your X25519 key)
hush id --pq

# New project: start directly on hush/v4
hush init my-app --pq

# Existing project: add your PQ key as admin, upgrade to hush/v4, and rotate the DEK
hush secure --pq

# Confirm post-quantum status
hush status
hush doctor
```

## Zero-app phone & cross-Mac biometric approvals (WebAuthn Passkeys)

Approving commands on a headless Linux box, a Mac mini in a closet, or a shared Tailnet broker used to require either an SSH tunnel or a custom mobile app. With WebAuthn passkeys, your existing iPhone (Face ID), Android phone (Fingerprint), or second Mac (Touch ID) becomes a hardware-verified approver in the browser — with zero App Store install and zero third-party cloud relay owning your keys.

### Cryptographic guarantees

- **No secret values ever leave your machine:** `/approve` only streams non-secret prompt metadata (`code`, `action`, `summary`, `detail`, `expires`) over an authenticated SSE stream.
- **Hardware biometric verification (`UP=1` and `UV=1`):** every **Approve Once** or **Allow Session** triggers `navigator.credentials.get({ userVerification: "required" })`. The server verifies the P-256 ECDSA-SHA256 (`ES256`) signature in `node:crypto`, requiring both `UP` (User Present) and `UV` (User Verified), exact `origin` and `rpIdHash`, monotonic `signCount`, and a single-use challenge hashed over the exact command, sets, verification code, chosen decision (`once` vs `session`), and 256-bit server nonce.
- **Single-use pairing link:** `hush approvals pair --phone` mints a 256-bit one-time pairing token carried in the URL hash fragment (`#pair=…`) so it never lands in HTTP server logs.

### Pairing a phone or another Mac

```bash
# 1. Pair your iPhone, Android phone, or second Mac (prints a QR code; pass --qr-invert on light terminals)
hush approvals pair --phone

# 2. Keep approvals listening locally (optional push ping via ntfy/webhook, never containing secrets)
hush approvals listen --web --notify-url https://ntfy.sh/your-private-topic

# 3. Or install as a background service (macOS launchd / Linux systemd --user)
hush approvals listen --web --install
```

When running a **Tailnet broker** (`hush serve --tailnet --sets …`) with Tailscale HTTPS certificates enabled, `/approve` is mounted automatically on the broker's HTTPS endpoint for admitted tailnet peers — while `/mcp` and `/lease` continue to block browser `Origin` headers. See [hush on a tailnet](../TAILNET.md).

## Global trusted devices (sync & bio-auth once across LAN or Tailnet)

If you work across multiple computers (for example, a MacBook with Touch ID plus a Linux or Windows desktop) and want one global list of trusted devices:

- **Manage everything in `hush ui` → Devices** (or from the CLI via `hush devices`).
- **One-step computer pairing & encrypted library sync:** Click **Add device** (or run `hush devices pair`) on one computer, then **Join with code** (or `hush devices join <hushdev1:…>`) on the other. Pairing uses a zero-knowledge HMAC-SHA256 handshake (the pairing secret never crosses the wire), Ed25519 proof-of-possession, a matching 6-digit safety code, and explicit host approval. When Tailscale is running, the server binds strictly to the Tailnet WireGuard interface and pins your peer's immutable `tailscale whois` StableID; over plain LAN Wi-Fi, payloads are sealed end-to-end with ephemeral X25519 + AES-256-GCM so even key names stay hidden. Global key edits auto-sync in the background, and in `hush ui → Team` you can add your trusted computers to any project repo in one click.
- **Bio-auth once to unlock your added devices:** Click **Unlock devices** (or `hush devices unlock --for 15m`) on any trusted Mac (Touch ID), Windows PC (Windows Hello), or paired Android/iPhone passkey (`UV=1`). hush mints a short-lived (max 1 hour) Ed25519-signed unlock grant that lets your other trusted devices on the same LAN or Tailnet run commands and API calls (`run` / `request`) seamlessly. Plaintext reveals (`hush get`, `hush export`, UI Reveal) and membership changes still ask fresh, headless machines can enable **Require remote unlock** (`hush devices policy --remote-unlock on`), and **Lock all** (`hush devices lock`) revokes the grant immediately across your mesh.

```bash
# Pair another computer or scan a QR code for Android/iPhone passkeys (also in `hush ui` → Devices)
hush devices pair
hush devices pair --phone

# On the second computer
hush devices join hushdev1:...

# Bio-auth once to unlock all added devices on the same LAN/Tailnet (or lock immediately)
hush devices unlock --for 15m
hush devices lock

# Keep encrypted library sync & cross-device unlock running in the background
hush devices serve --install
```
