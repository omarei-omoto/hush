# Hush Android Companion App

Native Kotlin + Jetpack Compose companion app for [Hush](https://tryhush.dev) that delivers **instant Android Fingerprint (`BiometricPrompt`) approval popups** and **mesh status / one-tap biometric unlock** directly from your phone — over both **Tailscale HTTPS** and **plain home Wi-Fi LAN**.

## Install

- **GitHub Releases (direct APK + Sigstore provenance):** Download [`hush-android.apk`](https://github.com/omarei-omoto/hush/releases/latest/download/hush-android.apk) from the [latest release](https://github.com/omarei-omoto/hush/releases/latest) (SHA-256 verified in `SHA256SUMS`).
- **Obtainium (automatic GitHub Release updates):** Add `https://github.com/omarei-omoto/hush` in [Obtainium](https://obtainium.imranr.dev/) — it automatically tracks `hush-android.apk` on every release.
- **IzzyOnDroid / F-Droid:** Built with 100% FOSS dependencies (zero Google Play Services / ML Kit / analytics), stripped `dependenciesInfo` and `vcsInfo`, Fastlane metadata at [`fastlane/metadata/android/en-US/`](../fastlane/metadata/android/en-US/), and a ready-to-submit F-Droid recipe at [`android/fdroid/dev.tryhush.app.yml`](fdroid/dev.tryhush.app.yml).

## Security model

- **Hardware-backed signing:** Generates a NIST P-256 (`secp256r1`) key inside `AndroidKeyStore` (StrongBox when available, TEE fallback) with `AUTH_BIOMETRIC_STRONG`, `validityDurationSeconds = 0`, and `setInvalidatedByBiometricEnrollment(true)`. Every approval or mesh unlock requires a live hardware-enforced `BiometricPrompt.CryptoObject(Signature)` scan.
- **Zero secret values on the phone:** Only the command/URL summary, secret *names*, and 4-digit verification code travel over SSE. Plaintext secret values never leave your Mac.
- **Encrypted local token store:** Paired Mac bearer tokens are stored AES-256-GCM encrypted under a hardware `AndroidKeyStore` key (`allowBackup="false"`).
- **Private-network only:** Refuses public cleartext HTTP and cloud metadata IPs; auto-fails over across Tailnet HTTPS, RFC1918 LAN, private overlays, and explicit HTTPS tunnels.

## Building from source

### F-Droid / unsigned reproducible release build (default)

```bash
cd android
./gradlew assembleRelease
# -> app/build/outputs/apk/release/app-release-unsigned.apk
```

### Signed release build (persistent keystore)

```bash
# Generate a persistent release keystore once (keep OUTSIDE git and back it up safely!):
keytool -genkeypair -v -storetype PKCS12 \
  -keystore ~/.hush/hush-android-release.p12 \
  -alias hush -keyalg RSA -keysize 4096 -validity 10000 \
  -dname "CN=Hush, O=tryhush.dev, L=Internet"

cd android
HUSH_ANDROID_KEYSTORE_PATH=~/.hush/hush-android-release.p12 \
HUSH_ANDROID_KEYSTORE_PASSWORD='...' \
HUSH_ANDROID_KEY_ALIAS=hush \
HUSH_ANDROID_KEY_PASSWORD='...' \
./gradlew assembleRelease
# -> app/build/outputs/apk/release/app-release.apk
```

For quick local sideloading without a release keystore:

```bash
cd android
HUSH_ANDROID_DEBUG_SIGN=1 ./gradlew assembleRelease
```

## Publishing to IzzyOnDroid & Official F-Droid

1. **Configure persistent signing on GitHub Releases (once):**
   Upload `ANDROID_KEYSTORE_B64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, and `ANDROID_KEY_PASSWORD` as GitHub repository secrets on `omarei-omoto/hush` (see [`RELEASING.md`](../RELEASING.md)).
2. **Cut a release tag** (e.g. `v0.15.4`): `.github/workflows/release.yml` automatically builds, signs, checksums, Sigstore-attests, and attaches `hush-android.apk`.
3. **IzzyOnDroid (fast, ~1–3 days):** Open a new app submission issue at https://gitlab.com/IzzyOnDroid/repo/-/issues pointing to `https://github.com/omarei-omoto/hush` (`dev.tryhush.app`). Fastlane metadata in `fastlane/metadata/android/en-US/` is picked up automatically.
4. **Official F-Droid (`fdroiddata`):** Fork https://gitlab.com/fdroid/fdroiddata, copy [`android/fdroid/dev.tryhush.app.yml`](fdroid/dev.tryhush.app.yml) to `metadata/dev.tryhush.app.yml`, and open a Merge Request (or submit an RFP issue at https://gitlab.com/fdroid/rfp/-/issues).

## Pairing with your Mac

1. Install the APK on your Android phone.
2. Enable the instant-popup permissions shown in the app banner (Notifications, Lock-Screen Full-Screen Popups, Appear on Top, Unrestricted Battery).
3. On your Mac, run:
   ```bash
   hush devices pair --phone
   ```
   (or click **Add device** in `hush ui → Devices`).
4. Tap **Pair Mac** in the Hush Android app, scan the QR code, and touch your fingerprint.
