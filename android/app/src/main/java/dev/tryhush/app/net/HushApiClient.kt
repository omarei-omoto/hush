package dev.tryhush.app.net

import dev.tryhush.app.data.EndpointPolicy
import dev.tryhush.app.data.MacLiveStatus
import dev.tryhush.app.data.PairedMac
import dev.tryhush.app.data.PeerComputerInfo
import dev.tryhush.app.data.UnlockInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.TimeUnit

data class PairInfoResponse(
    val rpId: String,
    val hostName: String,
    val challenge: String,
    val defaultName: String,
    val urls: List<String>,
    val usedUrl: String,
)

data class RegisterNativeResponse(
    val credentialId: String,
    val deviceName: String,
    val deviceToken: String,
    val rpId: String,
    val hostName: String,
    val urls: List<String>,
    val usedUrl: String,
)

data class UnlockChallengeResponse(
    val challengeId: String,
    val challenge: String,
    val ttlSeconds: Int,
    val rpId: String,
    val usedUrl: String,
)

data class UnlockResultResponse(
    val expiresAtMs: Long,
    val remainingMs: Long,
    val notified: List<String>,
    val unreachable: List<String>,
)

object HushApiClient {

    private val JSON_MEDIA = "application/json; charset=utf-8".toMediaType()

    val httpClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(4, TimeUnit.SECONDS)
        .readTimeout(12, TimeUnit.SECONDS)
        .writeTimeout(8, TimeUnit.SECONDS)
        .retryOnConnectionFailure(true)
        .build()

    val sseClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(4, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.SECONDS) // infinite read timeout for live SSE stream
        .writeTimeout(8, TimeUnit.SECONDS)
        .pingInterval(20, TimeUnit.SECONDS)
        .retryOnConnectionFailure(true)
        .build()

    private fun parseJson(text: String): JSONObject =
        if (text.isBlank()) JSONObject() else runCatching { JSONObject(text) }.getOrDefault(JSONObject())

    private fun jsonStringList(obj: JSONObject, key: String): List<String> {
        val arr = obj.optJSONArray(key) ?: return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                val s = arr.optString(i)
                if (s.isNotBlank()) add(s)
            }
        }
    }

    /** Try candidate URLs in order with automatic Tailnet <-> LAN failover. */
    private suspend fun <T> withFailover(
        urls: List<String>,
        preferUrl: String? = null,
        block: (baseUrl: String) -> T,
    ): T = withContext(Dispatchers.IO) {
        val ordered = EndpointPolicy.orderEndpoints(urls, preferUrl)
        if (ordered.isEmpty()) throw IOException("No valid LAN or Tailnet URL for this Mac.")
        var lastError: Throwable? = null
        for (url in ordered) {
            try {
                return@withContext block(url)
            } catch (e: HttpStatusException) {
                // 4xx from an actual Hush server should be surfaced immediately (except 403 LAN refusal when another URL exists).
                if (e.code != 403 || url == ordered.last()) throw e
                lastError = e
            } catch (e: Throwable) {
                lastError = e
            }
        }
        throw lastError ?: IOException("Could not reach Mac on Tailnet or Wi-Fi LAN.")
    }

    class HttpStatusException(val code: Int, message: String) : IOException(message)

    private fun executeJson(
        baseUrl: String,
        method: String,
        path: String,
        body: JSONObject? = null,
        bearerToken: String? = null,
    ): JSONObject {
        val reqBuilder = Request.Builder()
            .url("$baseUrl$path")
            .header("Accept", "application/json")
        if (!bearerToken.isNullOrEmpty()) {
            reqBuilder.header("Authorization", "Bearer $bearerToken")
        }
        if (method == "POST") {
            val payload = (body ?: JSONObject()).toString().toRequestBody(JSON_MEDIA)
            reqBuilder.post(payload)
        } else {
            reqBuilder.get()
        }
        httpClient.newCall(reqBuilder.build()).execute().use { res ->
            val text = res.body?.string().orEmpty()
            val json = parseJson(text)
            if (!res.isSuccessful) {
                val errMsg = json.optString("error").ifBlank { "HTTP ${res.code}" }
                throw HttpStatusException(res.code, errMsg)
            }
            return json
        }
    }

    suspend fun fetchPairInfo(candidateUrls: List<String>, token: String): PairInfoResponse {
        return withFailover(candidateUrls) { baseUrl ->
            val json = executeJson(baseUrl, "POST", "/approve/pair-info", JSONObject().put("token", token))
            val discovered = jsonStringList(json, "urls")
            val merged = EndpointPolicy.orderEndpoints(listOf(baseUrl) + discovered + candidateUrls, preferUrl = baseUrl)
            PairInfoResponse(
                rpId = json.getString("rpId"),
                hostName = json.optString("hostName").ifBlank { json.getString("rpId").substringBefore('.') },
                challenge = json.getString("challenge"),
                defaultName = json.optString("defaultName", "Android"),
                urls = merged,
                usedUrl = baseUrl,
            )
        }
    }

    suspend fun registerNative(
        candidateUrls: List<String>,
        preferUrl: String,
        token: String,
        deviceName: String,
        publicKeyBase64Url: String,
        signatureBase64Url: String,
    ): RegisterNativeResponse {
        val body = JSONObject()
            .put("token", token)
            .put("name", deviceName)
            .put("platform", "android")
            .put("publicKey", publicKeyBase64Url)
            .put("signature", signatureBase64Url)
        return withFailover(candidateUrls, preferUrl) { baseUrl ->
            val json = executeJson(baseUrl, "POST", "/approve/register-native", body)
            val discovered = jsonStringList(json, "urls")
            val merged = EndpointPolicy.orderEndpoints(listOf(baseUrl) + discovered + candidateUrls, preferUrl = baseUrl)
            RegisterNativeResponse(
                credentialId = json.getString("credentialId"),
                deviceName = json.getString("deviceName"),
                deviceToken = json.getString("deviceToken"),
                rpId = json.getString("rpId"),
                hostName = json.optString("hostName").ifBlank { json.getString("rpId").substringBefore('.') },
                urls = merged,
                usedUrl = baseUrl,
            )
        }
    }

    suspend fun respondApproval(
        mac: PairedMac,
        approvalId: String,
        decision: String,
        nativeSignature: String?,
    ): String {
        val body = JSONObject()
            .put("id", approvalId)
            .put("decision", decision)
            .put("credentialId", mac.id)
        if (nativeSignature != null) {
            body.put("nativeSignature", nativeSignature)
        }
        return withFailover(mac.urls, mac.activeUrl) { baseUrl ->
            executeJson(baseUrl, "POST", "/approve/respond", body, mac.deviceToken)
            baseUrl
        }
    }

    suspend fun fetchStatus(mac: PairedMac): Pair<MacLiveStatus, List<String>> {
        return withFailover(mac.urls, mac.activeUrl) { baseUrl ->
            val json = executeJson(baseUrl, "GET", "/approve/status", null, mac.deviceToken)
            val vault = json.optJSONObject("vault")
            val unlockObj = json.optJSONObject("unlock")
            val unlock = if (unlockObj != null && unlockObj.optBoolean("active", false)) {
                UnlockInfo(
                    active = true,
                    by = unlockObj.optString("by", "device"),
                    via = unlockObj.optString("via", "biometry"),
                    expiresAtMs = unlockObj.optLong("expiresAt", 0L),
                    remainingMs = unlockObj.optLong("remainingMs", 0L),
                )
            } else null

            val compsArr = json.optJSONArray("computers")
            val computers = buildList {
                if (compsArr != null) {
                    for (i in 0 until compsArr.length()) {
                        val c = compsArr.optJSONObject(i) ?: continue
                        add(
                            PeerComputerInfo(
                                name = c.optString("name", "peer"),
                                state = c.optString("state", "offline"),
                                via = c.optString("via").takeIf { it.isNotBlank() && it != "null" },
                                remoteKeyCount = if (c.isNull("remoteKeyCount")) null else c.optInt("remoteKeyCount"),
                                unlocked = c.optBoolean("unlocked", false),
                            ),
                        )
                    }
                }
            }

            val discovered = jsonStringList(json, "urls")
            val status = MacLiveStatus(
                macId = mac.id,
                hostName = json.optString("hostName").ifBlank { mac.hostName },
                connected = true,
                viaLabel = EndpointPolicy.classify(baseUrl),
                activeUrl = baseUrl,
                keyCount = vault?.optInt("keyCount"),
                setCount = vault?.optInt("setCount"),
                unlock = unlock,
                computers = computers,
                updatedAtMs = System.currentTimeMillis(),
            )
            status to discovered
        }
    }

    suspend fun requestUnlockChallenge(mac: PairedMac, ttlSeconds: Int = 900): UnlockChallengeResponse {
        return withFailover(mac.urls, mac.activeUrl) { baseUrl ->
            val json = executeJson(
                baseUrl,
                "POST",
                "/approve/unlock/challenge",
                JSONObject().put("ttlSeconds", ttlSeconds),
                mac.deviceToken,
            )
            UnlockChallengeResponse(
                challengeId = json.getString("challengeId"),
                challenge = json.getString("challenge"),
                ttlSeconds = json.getInt("ttlSeconds"),
                rpId = json.optString("rpId", mac.rpId),
                usedUrl = baseUrl,
            )
        }
    }

    suspend fun submitUnlock(
        mac: PairedMac,
        preferUrl: String,
        challengeId: String,
        nativeSignature: String,
    ): UnlockResultResponse {
        val body = JSONObject()
            .put("challengeId", challengeId)
            .put("credentialId", mac.id)
            .put("nativeSignature", nativeSignature)
        return withFailover(mac.urls, preferUrl) { baseUrl ->
            val json = executeJson(baseUrl, "POST", "/approve/unlock", body, mac.deviceToken)
            UnlockResultResponse(
                expiresAtMs = json.optLong("expiresAt", 0L),
                remainingMs = json.optLong("remainingMs", 0L),
                notified = jsonStringList(json, "notified"),
                unreachable = jsonStringList(json, "unreachable"),
            )
        }
    }

    suspend fun lockMesh(mac: PairedMac): List<String> {
        return withFailover(mac.urls, mac.activeUrl) { baseUrl ->
            val json = executeJson(baseUrl, "POST", "/approve/lock", JSONObject(), mac.deviceToken)
            jsonStringList(json, "notified")
        }
    }

    suspend fun triggerTestPrompt(mac: PairedMac): String {
        return withFailover(mac.urls, mac.activeUrl) { baseUrl ->
            val json = executeJson(baseUrl, "POST", "/approve/test", JSONObject(), mac.deviceToken)
            json.optString("code", "")
        }
    }
}
