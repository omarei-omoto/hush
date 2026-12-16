package dev.tryhush.app.data

data class PairedMac(
    val id: String,               // credentialId (`native_...`)
    val hostName: String,         // e.g. "Omars-Mac-mini"
    val rpId: String,             // e.g. "omars-mac-mini.tail0f78a.ts.net" or "localhost"
    val deviceName: String,       // e.g. "Pixel 9"
    val deviceToken: String,      // per-device Bearer token
    val keyAlias: String,         // AndroidKeyStore EC P-256 alias
    val urls: List<String>,       // ordered candidate endpoints (Tailnet + LAN + tunnel)
    val activeUrl: String,        // last working endpoint
    val pairedAtMs: Long,
)

data class PendingApproval(
    val id: String,
    val macId: String,            // matches PairedMac.id
    val hostName: String,
    val rpId: String,
    val action: String,
    val summary: String,
    val detail: List<String>,
    val code: String,
    val ttlSeconds: Int?,
    val expiresAtMs: Long,
    val challengeOnce: String,
    val challengeSession: String?,
)

data class PeerComputerInfo(
    val name: String,
    val state: String,            // "synced" | "out-of-sync" | "offline" | "needs-url"
    val via: String?,
    val remoteKeyCount: Int?,
    val unlocked: Boolean,
)

data class UnlockInfo(
    val active: Boolean,
    val by: String,
    val via: String,
    val expiresAtMs: Long,
    val remainingMs: Long,
)

data class MacLiveStatus(
    val macId: String,
    val hostName: String,
    val connected: Boolean,
    val viaLabel: String,         // "Tailnet" | "LAN" | "Tunnel" | "Offline"
    val activeUrl: String?,
    val lastError: String? = null,
    val unpaired: Boolean = false,
    val keyCount: Int? = null,
    val setCount: Int? = null,
    val unlock: UnlockInfo? = null,
    val computers: List<PeerComputerInfo> = emptyList(),
    val updatedAtMs: Long = System.currentTimeMillis(),
)

data class ParsedPairingLink(
    val token: String,
    val candidateUrls: List<String>,
)
