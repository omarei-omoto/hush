package dev.tryhush.app.crypto

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/**
 * Hardware-backed Android Keystore ECDSA P-256 signing enforced per-use by Android Fingerprint
 * (`BiometricPrompt` + `CryptoObject`). The private key never leaves the TEE/StrongBox and the
 * hardware physically refuses to sign without a fresh biometric verification.
 */
object HushKeystore {

    private const val ANDROID_KEYSTORE = "AndroidKeyStore"

    fun canUseStrongBiometric(activity: FragmentActivity): Boolean {
        val bm = BiometricManager.from(activity)
        return bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }

    fun generateHardwareKey(alias: String): String {
        deleteKey(alias)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                try {
                    generateInternal(alias, strongBox = true)
                    return exportUncompressedP256Base64Url(alias)
                } catch (_: Throwable) {
                    // StrongBox unavailable on this handset — fall back cleanly to TEE-backed keystore.
                    deleteKey(alias)
                }
            }
            generateInternal(alias, strongBox = false)
            return exportUncompressedP256Base64Url(alias)
        } catch (e: Throwable) {
            deleteKey(alias)
            throw IllegalStateException("Could not create hardware-backed biometric key: ${e.message}", e)
        }
    }

    private fun generateInternal(alias: String, strongBox: Boolean) {
        val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            // 0 seconds => requires a fresh BiometricPrompt CryptoObject scan for EVERY signature!
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }

        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        kpg.initialize(builder.build())
        kpg.generateKeyPair()
    }

    fun deleteKey(alias: String) {
        runCatching {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(alias)) ks.deleteEntry(alias)
        }
    }

    /** Export 65-byte uncompressed NIST P-256 point (`0x04 || x(32) || y(32)`) as base64url. */
    fun exportUncompressedP256Base64Url(alias: String): String {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val cert = ks.getCertificate(alias) ?: error("Missing key alias $alias")
        val ecPub = cert.publicKey as? ECPublicKey ?: error("Key is not EC P-256")
        val x = bigIntToFixed32(ecPub.w.affineX)
        val y = bigIntToFixed32(ecPub.w.affineY)
        val raw65 = ByteArray(65)
        raw65[0] = 0x04
        System.arraycopy(x, 0, raw65, 1, 32)
        System.arraycopy(y, 0, raw65, 33, 32)
        return base64Url(raw65)
    }

    fun prepareSignature(alias: String): Signature {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val priv = ks.getKey(alias, null) as? PrivateKey
            ?: throw IllegalStateException("Hardware key not found — please re-pair this Mac.")
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(priv)
        return sig
    }

    /**
     * Launch Android's native Fingerprint `BiometricPrompt` bound to the hardware key via
     * `CryptoObject(Signature)`. Calls `onSigned` with the base64url ASN.1 DER signature ONLY
     * after the hardware TEE confirms a fresh biometric match.
     */
    fun promptAndSign(
        activity: FragmentActivity,
        keyAlias: String,
        title: String,
        subtitle: String,
        negativeButtonText: String,
        payloadBytes: ByteArray,
        onSigned: (signatureBase64Url: String) -> Unit,
        onCancelled: () -> Unit,
        onError: (String) -> Unit,
    ) {
        val signature = try {
            prepareSignature(keyAlias)
        } catch (_: KeyPermanentlyInvalidatedException) {
            onError("Your phone fingerprints changed — please remove and re-pair this Mac.")
            return
        } catch (e: Throwable) {
            onError(e.message ?: "Hardware biometric key unavailable.")
            return
        }

        val executor = ContextCompat.getMainExecutor(activity)
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                try {
                    val unlockedSig = result.cryptoObject?.signature
                        ?: throw IllegalStateException("Missing hardware CryptoObject signature")
                    unlockedSig.update(payloadBytes)
                    val der = unlockedSig.sign()
                    onSigned(base64Url(der))
                } catch (e: Throwable) {
                    onError("Hardware signing failed: ${e.message}")
                }
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                when (errorCode) {
                    BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                    BiometricPrompt.ERROR_USER_CANCELED,
                    BiometricPrompt.ERROR_CANCELED -> onCancelled()
                    else -> onError(errString.toString())
                }
            }

            override fun onAuthenticationFailed() {
                // System prompt stays open and lets user retry their finger.
            }
        }

        val prompt = BiometricPrompt(activity, executor, callback)
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButtonText(negativeButtonText)
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setConfirmationRequired(false)
            .build()

        prompt.authenticate(info, BiometricPrompt.CryptoObject(signature))
    }

    fun registrationPayload(rpId: String, challenge: String): ByteArray =
        "hush/native-register/v1\n$rpId\n$challenge".toByteArray(Charsets.UTF_8)

    fun approvalPayload(rpId: String, challenge: String): ByteArray =
        "hush/native-approval/v1\n$rpId\n$challenge".toByteArray(Charsets.UTF_8)

    fun unlockPayload(rpId: String, challenge: String, ttlSeconds: Int): ByteArray =
        "hush/native-unlock/v1\n$rpId\n$challenge\n$ttlSeconds".toByteArray(Charsets.UTF_8)

    private fun bigIntToFixed32(n: BigInteger): ByteArray {
        val raw = n.toByteArray()
        val out = ByteArray(32)
        if (raw.size == 32) return raw
        if (raw.size > 32) {
            // Drop leading zero sign byte(s)
            System.arraycopy(raw, raw.size - 32, out, 0, 32)
        } else {
            // Left-pad with zeros
            System.arraycopy(raw, 0, out, 32 - raw.size, raw.size)
        }
        return out
    }

    private fun base64Url(bytes: ByteArray): String =
        Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
}
