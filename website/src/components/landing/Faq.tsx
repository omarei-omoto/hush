export interface FaqItem {
  q: string;
  a: string;
}

/**
 * Shared by both the visible FAQ section and the FAQPage JSON-LD schema on index.astro
 * so structured data and visible HTML are guaranteed identical.
 */
export const FAQ_ITEMS: FaqItem[] = [
  {
    q: "How does hush let Claude Code, Cursor, or Codex use API keys without reading them?",
    a: "hush connects to your coding agent through MCP and exposes blind tools (hush_run, hush_request, hush_push, hush_add_secret) with no tool that returns a secret value. Secrets stay encrypted in .hush/vault.json, are injected only into the single child process or HTTPS request inside hush, and every secret value is masked as [redacted:NAME] before output returns to the agent.",
  },
  {
    q: "How is hush different from Varlock, dotenvx, SOPS, or Doppler?",
    a: "Unlike Doppler or Infisical, hush needs no server, account, or paid seat — your encrypted vault lives right in Git with zero runtime dependencies. Unlike dotenvx, every teammate and CI runner has their own key pair (not one shared private key) so removing someone re-keys every secret. Unlike Varlock or SOPS, hush ships built-in blind MCP tools for AI coding agents, Touch ID / Windows Hello / zero-app phone WebAuthn approvals, post-quantum hush/v4 (X-Wing), and stdin-only pushing to 14 hosting CLIs.",
  },
  {
    q: "Is it safe to commit .hush/vault.json to a Git repository?",
    a: "Yes. .hush/vault.json contains only AES-256-GCM ciphertexts, per-member wrapped data keys, public keys, and key names — never plaintext values or private keys. Each ciphertext's AAD binds its set name, variable name, and key generation, and an Ed25519 admin signature covers membership, key commitments, and (in hush/v4) folder restrictions.",
  },
  {
    q: "How does post-quantum hush/v4 protect encrypted vaults in Git history?",
    a: "Git history is permanent, so classical-only vaults are vulnerable to harvest-now, decrypt-later quantum attacks. Running hush init --pq or hush secure --pq upgrades a vault to hush/v4 using IETF X-Wing hybrid encryption (NIST FIPS 203 ML-KEM-768 combined with X25519) in pure zero-dependency TypeScript cross-checked against OpenSSL 3.6, while refusing v4-to-v3 downgrades.",
  },
  {
    q: "How do trusted devices, multi-PC sync, and phone passkey unlock work?",
    a: "Open hush ui → Devices (or run hush devices pair) to pair your Mac, Linux/Windows PC, and iPhone/Android passkey. Pairing uses a zero-knowledge HMAC handshake with a 6-digit safety code and auto-syncs your encrypted global library over Tailnet (Tailnet-only binding with StableID verification) or E2E-encrypted LAN. Bio-auth once with Touch ID, Windows Hello, or your phone's fingerprint (WebAuthn UV=1) to unlock all added computers for 15–60 minutes, while plaintext reveals still ask fresh and Lock all revokes immediately.",
  },
  {
    q: "How does hush stop prompt injection from exfiltrating an API key through hush_request?",
    a: "Pin any secret set to its official API hosts with hush env describe stripe --only-hosts api.stripe.com (or one click in hush ui using built-in provider suggestions). On hush/v4 vaults, onlyHosts is signed by an admin's Ed25519 key alongside folder restrictions, and hush_request refuses any mismatched destination before an approval dialog opens or a single byte leaves your machine.",
  },
  {
    q: "What happens when a teammate or CI runner is removed?",
    a: "Running hush team rm <name> (or hush ci rm <name>) removes their key wrap, generates a fresh data key, re-seals every secret they could read, marks those keys as exposed until replaced, and points you to the provider's rotation page. hush rotate-secret <KEY> then guides replacement and re-pushes the updated value to your hosting providers.",
  },
  {
    q: "Where is my private key stored, and can it be hardware-backed?",
    a: "Software identities live in macOS Keychain, Windows DPAPI, or Linux Secret Service (secret-tool). For a true non-extractable hardware boundary (rung 5), run hush secure --hardware on a Mac to generate an Apple Secure Enclave key (no Apple Developer ID required), or use hush age with a YubiKey or TPM plugin.",
  },
  {
    q: "What are hush's honest security limitations?",
    a: "With a software key, anything running as your OS user outside hush can still read the keychain — only a hardware key (rung 5) prevents direct key extraction. Output redaction stops accidents, not an adversary that encodes a secret before printing, and Git history remains permanent so revoked secrets must still be rotated at the provider.",
  },
];

export function Faq() {
  return (
    <section id="faq" className="mx-auto max-w-4xl scroll-mt-20 px-4 py-20 sm:px-6 sm:py-24" aria-labelledby="faq-heading">
      <div className="text-center">
        <p className="text-[13px] font-semibold tracking-[0.12em] text-ok uppercase">Questions</p>
        <h2 id="faq-heading" className="mx-auto mt-3 max-w-2xl font-display text-[clamp(1.8rem,4vw,2.8rem)] leading-[1.06] font-semibold tracking-[-0.04em] text-balance">
          Plain answers, no hand-waving.
        </h2>
      </div>

      <div className="mt-10 divide-y divide-border overflow-hidden rounded-3xl border border-border bg-card">
        {FAQ_ITEMS.map((item, i) => (
          <details key={item.q} open={i < 2} className="group px-6 py-5 sm:px-7">
            <summary className="flex cursor-pointer list-none items-center justify-between gap-4 text-left text-[15.5px] font-semibold tracking-[-0.015em] text-foreground marker:content-none">
              <span>{item.q}</span>
              <svg
                viewBox="0 0 24 24"
                className="size-4 shrink-0 text-muted-foreground transition-transform duration-200 group-open:rotate-45"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                strokeLinecap="round"
                aria-hidden="true"
              >
                <path d="M12 5v14M5 12h14" />
              </svg>
            </summary>
            <p className="mt-3 pr-6 text-[14.5px] leading-relaxed text-ink-2">{item.a}</p>
          </details>
        ))}
      </div>

      <p className="mt-6 text-center text-[13.5px] text-muted-foreground">
        Evaluating alternatives?{" "}
        <a href="/guide/comparisons/" className="font-medium text-foreground underline decoration-border-strong underline-offset-4 hover:decoration-foreground">
          Compare hush to Varlock, dotenvx, SOPS, Doppler &amp; 1Password
        </a>
        {" · "}
        <a href="/llms.txt" className="font-medium text-foreground underline decoration-border-strong underline-offset-4 hover:decoration-foreground">
          llms.txt
        </a>
      </p>
    </section>
  );
}
