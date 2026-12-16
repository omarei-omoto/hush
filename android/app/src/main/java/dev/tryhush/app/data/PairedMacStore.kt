package dev.tryhush.app.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-keystore AES-256-GCM encrypted persistence for paired Macs and their bearer tokens.
 * Zero plaintext tokens are ever written to disk.
 */
class PairedMacStore(context: Context) {

    private val file = File(context.filesDir, "paired_macs_v1.enc")
    private val lock = Any()

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val STORE_KEY_ALIAS = "hush_store_aes_v1"
        private const val GCM_IV_LEN = 12
        private const val GCM_TAG_BITS = 128
    }

    private fun getOrCreateAesKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = ks.getKey(STORE_KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        gen.init(
            KeyGenParameterSpec.Builder(
                STORE_KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return gen.generateKey()
    }

    fun list(): List<PairedMac> = synchronized(lock) {
        if (!file.exists()) return emptyList()
        return runCatching {
            val raw = file.readBytes()
            if (raw.size <= GCM_IV_LEN) return emptyList()
            val iv = raw.copyOfRange(0, GCM_IV_LEN)
            val ct = raw.copyOfRange(GCM_IV_LEN, raw.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateAesKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
            val jsonStr = String(cipher.doFinal(ct), Charsets.UTF_8)
            val arr = JSONArray(jsonStr)
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    val urlsArr = o.optJSONArray("urls")
                    val urls = buildList {
                        if (urlsArr != null) {
                            for (j in 0 until urlsArr.length()) {
                                val u = urlsArr.optString(j)
                                if (u.isNotBlank()) add(u)
                            }
                        }
                    }
                    add(
                        PairedMac(
                            id = o.getString("id"),
                            hostName = o.getString("hostName"),
                            rpId = o.getString("rpId"),
                            deviceName = o.getString("deviceName"),
                            deviceToken = o.getString("deviceToken"),
                            keyAlias = o.getString("keyAlias"),
                            urls = urls,
                            activeUrl = o.optString("activeUrl", urls.firstOrNull().orEmpty()),
                            pairedAtMs = o.optLong("pairedAtMs", 0L),
                        ),
                    )
                }
            }
        }.getOrDefault(emptyList())
    }

    fun find(macId: String): PairedMac? = list().firstOrNull { it.id == macId }

    fun save(mac: PairedMac) = synchronized(lock) {
        val updated = list().filterNot { it.id == mac.id || it.rpId == mac.rpId && it.hostName == mac.hostName } + mac
        writeAll(updated)
    }

    fun updateUrls(macId: String, activeUrl: String, discoveredUrls: List<String>) = synchronized(lock) {
        val all = list()
        val target = all.firstOrNull { it.id == macId } ?: return
        val merged = EndpointPolicy.orderEndpoints(listOf(activeUrl) + discoveredUrls + target.urls, preferUrl = activeUrl)
        if (merged == target.urls && activeUrl == target.activeUrl) return
        writeAll(all.map { if (it.id == macId) it.copy(activeUrl = activeUrl, urls = merged) else it })
    }

    fun remove(macId: String): PairedMac? = synchronized(lock) {
        val all = list()
        val gone = all.firstOrNull { it.id == macId } ?: return null
        writeAll(all.filterNot { it.id == macId })
        gone
    }

    private fun writeAll(list: List<PairedMac>) {
        val arr = JSONArray()
        for (m in list) {
            val o = JSONObject()
            o.put("id", m.id)
            o.put("hostName", m.hostName)
            o.put("rpId", m.rpId)
            o.put("deviceName", m.deviceName)
            o.put("deviceToken", m.deviceToken)
            o.put("keyAlias", m.keyAlias)
            o.put("urls", JSONArray(m.urls))
            o.put("activeUrl", m.activeUrl)
            o.put("pairedAtMs", m.pairedAtMs)
            arr.put(o)
        }
        val plaintext = arr.toString().toByteArray(Charsets.UTF_8)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateAesKey())
        val iv = cipher.iv
        val ct = cipher.doFinal(plaintext)
        val tmp = File(file.parentFile, "${file.name}.tmp")
        tmp.writeBytes(iv + ct)
        tmp.renameTo(file)
    }
}
