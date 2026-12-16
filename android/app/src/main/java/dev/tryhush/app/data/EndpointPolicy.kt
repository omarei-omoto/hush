package dev.tryhush.app.data

import java.net.URI
import java.net.URLDecoder

object EndpointPolicy {

    private val privateSuffixes = listOf(
        ".local", ".internal", ".lan", ".home.arpa", ".corp",
        ".private", ".int", ".zt", ".twingate", ".nebula", ".wg",
    )

    private val metadataHosts = setOf(
        "metadata.google.internal", "metadata.goog", "metadata", "instance-data",
    )

    fun classify(rawUrl: String): String {
        val uri = runCatching { URI(rawUrl.trim()) }.getOrNull() ?: return "invalid"
        val host = (uri.host ?: return "invalid").lowercase().trim('[', ']')
        if (host.endsWith(".ts.net")) return "Tailnet"
        if (isTailnetIp(host)) return "Tailnet"
        if (isPrivateLanIp(host) || privateSuffixes.any { host.endsWith(it) && host.length > it.length }) {
            return "LAN"
        }
        if (host == "localhost" || host == "127.0.0.1" || host == "::1") return "Local"
        if (uri.scheme.equals("https", ignoreCase = true)) return "Tunnel"
        return "invalid"
    }

    /**
     * Allow only Tailnet, RFC1918 private LAN/overlay, or explicit HTTPS tunnel URLs.
     * Refuses public cleartext HTTP, embedded credentials, and cloud metadata IPs.
     */
    fun sanitizeUrl(raw: String): String? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        val uri = runCatching { URI(trimmed) }.getOrNull() ?: return null
        val scheme = uri.scheme?.lowercase() ?: return null
        if (scheme != "http" && scheme != "https") return null
        if (!uri.userInfo.isNullOrEmpty()) return null
        val host = uri.host?.lowercase()?.trim('[', ']') ?: return null
        if (host.isEmpty() || isMetadataOrLinkLocal(host)) return null

        val portPart = if (uri.port > 0) ":${uri.port}" else ""
        val cleanHost = if (host.contains(':')) "[$host]" else host
        val origin = "$scheme://$cleanHost$portPart"

        // Skip phone-unreachable loopback unless explicitly testing on emulator
        if (host == "localhost" || host == "127.0.0.1" || host == "::1") return null

        val isPrivate = host.endsWith(".ts.net") ||
            isTailnetIp(host) ||
            isPrivateLanIp(host) ||
            privateSuffixes.any { host.endsWith(it) && host.length > it.length }

        if (scheme == "http" && !isPrivate) return null
        return origin
    }

    /**
     * Order endpoints for fastest connection: activeUrl first, then LAN (instant on Wi-Fi)
     * and Tailnet HTTPS, then tunnels.
     */
    fun orderEndpoints(urls: List<String>, preferUrl: String? = null): List<String> {
        val clean = urls.mapNotNull { sanitizeUrl(it) }.distinct()
        if (clean.size <= 1) return clean
        val rank: (String) -> Int = { u ->
            when {
                preferUrl != null && u == preferUrl -> 0
                classify(u) == "Tailnet" -> 1
                classify(u) == "LAN" -> 2
                else -> 3
            }
        }
        return clean.sortedBy(rank)
    }

    /**
     * Parse a QR / pasted pairing URL emitted by `hush devices pair --phone` or `hush ui`:
     *   https://mac.ts.net:8790/approve#pair=<token>&lan=http%3A%2F%2F192.168.1.5%3A8791
     */
    fun parsePairingLink(rawInput: String): ParsedPairingLink? {
        val cleaned = rawInput.trim().trim('"', '\'', '`', ' ')
        val uri = runCatching { URI(cleaned) }.getOrNull() ?: return null
        val fragment = uri.rawFragment ?: return null

        var token: String? = null
        var lanHint: String? = null
        for (part in fragment.split('&')) {
            val idx = part.indexOf('=')
            if (idx <= 0) continue
            val k = part.substring(0, idx)
            val v = part.substring(idx + 1)
            when (k) {
                "pair" -> token = URLDecoder.decode(v, "UTF-8").trim()
                "lan" -> lanHint = URLDecoder.decode(v, "UTF-8").trim()
            }
        }
        if (token.isNullOrEmpty() || !Regex("^[A-Za-z0-9_-]{16,128}$").matches(token)) return null

        val candidates = mutableListOf<String>()
        val primaryOrigin = buildString {
            val scheme = uri.scheme?.lowercase() ?: return null
            val host = uri.host ?: return null
            append(scheme).append("://").append(host)
            if (uri.port > 0) append(':').append(uri.port)
        }
        sanitizeUrl(primaryOrigin)?.let { candidates.add(it) }
        lanHint?.let { sanitizeUrl(it) }?.let { if (it !in candidates) candidates.add(it) }
        if (candidates.isEmpty()) return null

        return ParsedPairingLink(token = token, candidateUrls = candidates)
    }

    private fun isMetadataOrLinkLocal(host: String): Boolean {
        if (host in metadataHosts || host.endsWith(".metadata.google.internal")) return true
        if (host.startsWith("169.254.") || host.startsWith("fd00:ec2::254")) return true
        return false
    }

    private fun parseIpv4(host: String): IntArray? {
        val parts = host.split('.')
        if (parts.size != 4) return null
        val nums = IntArray(4)
        for (i in 0 until 4) {
            val n = parts[i].toIntOrNull() ?: return null
            if (n !in 0..255) return null
            nums[i] = n
        }
        return nums
    }

    private fun isTailnetIp(host: String): Boolean {
        if (host.startsWith("fd7a:115c:a1e0:")) return true
        val v4 = parseIpv4(host) ?: return false
        return v4[0] == 100 && v4[1] in 64..127
    }

    private fun isPrivateLanIp(host: String): Boolean {
        val v4 = parseIpv4(host)
        if (v4 != null) {
            if (v4[0] == 10) return true
            if (v4[0] == 172 && v4[1] in 16..31) return true
            if (v4[0] == 192 && v4[1] == 168) return true
            return false
        }
        return Regex("^f[cd][0-9a-f]{2}:", RegexOption.IGNORE_CASE).containsMatchIn(host)
    }
}
