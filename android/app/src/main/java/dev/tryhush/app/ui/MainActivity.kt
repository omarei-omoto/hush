package dev.tryhush.app.ui

import android.Manifest
import android.annotation.SuppressLint
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Computer
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import dev.tryhush.app.HushApp
import dev.tryhush.app.crypto.HushKeystore
import dev.tryhush.app.data.EndpointPolicy
import dev.tryhush.app.data.MacLiveStatus
import dev.tryhush.app.data.PairedMac
import dev.tryhush.app.data.PendingApproval
import dev.tryhush.app.net.HushApiClient
import dev.tryhush.app.net.PairInfoResponse
import dev.tryhush.app.service.ApprovalBus
import dev.tryhush.app.service.HushMeshService
import kotlinx.coroutines.launch
import java.util.UUID

class MainActivity : AppCompatActivity() {

    private var showQrScanner by mutableStateOf(false)
    private var showManualLinkDialog by mutableStateOf(false)
    private var pairingStage by mutableStateOf<PairingStage?>(null)
    private var permissionRefreshTick by mutableIntStateOf(0)
    private val snackbarHostState = SnackbarHostState()

    private val cameraPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        if (granted) {
            showQrScanner = true
        } else {
            showManualLinkDialog = true
            showMessage("Camera permission denied — paste the pairing link instead.")
        }
    }

    private val notifPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) {
        permissionRefreshTick++
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val initial = HushApp.instance.macStore.list()
        ApprovalBus.setPairedMacs(initial)
        if (initial.isNotEmpty()) {
            HushMeshService.ensureStarted(this)
        }

        setContent {
            HushTheme {
                val macs by ApprovalBus.pairedMacs.collectAsState()
                val statuses by ApprovalBus.statuses.collectAsState()
                val pending by ApprovalBus.pending.collectAsState()
                val scope = rememberCoroutineScope()

                // Recompute permission state whenever user returns from Settings
                val readiness = remember(permissionRefreshTick) { computeReadiness() }

                if (showQrScanner) {
                    QrScannerView(
                        onQrScanned = { raw ->
                            showQrScanner = false
                            beginPairingFromRawLink(raw)
                        },
                        onPasteManual = {
                            showQrScanner = false
                            showManualLinkDialog = true
                        },
                        onClose = { showQrScanner = false },
                    )
                } else {
                    Scaffold(
                        containerColor = HushColors.Bg,
                        snackbarHost = { SnackbarHost(snackbarHostState) },
                        floatingActionButton = {
                            FloatingActionButton(
                                onClick = { openScannerOrAskCamera() },
                                containerColor = HushColors.Emerald,
                                contentColor = Color(0xFF08140C),
                                shape = RoundedCornerShape(18.dp),
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 16.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Icon(Icons.Rounded.QrCodeScanner, contentDescription = "Pair Mac")
                                    Spacer(Modifier.width(8.dp))
                                    Text("Pair Mac", fontWeight = FontWeight.Bold)
                                }
                            }
                        },
                    ) { pad ->
                        DashboardContent(
                            modifier = Modifier.padding(pad),
                            macs = macs,
                            statuses = statuses,
                            pending = pending,
                            readiness = readiness,
                            onGrantNotif = { requestNotifPermission() },
                            onGrantFullScreen = { openFullScreenIntentSettings() },
                            onGrantOverlay = { openOverlaySettings() },
                            onGrantBattery = { requestIgnoreBatteryOptimizations() },
                            onOpenPending = { openApprovalActivity(it.id) },
                            onRefreshAll = {
                                HushMeshService.ensureStarted(this@MainActivity, HushMeshService.ACTION_REFRESH)
                                showMessage("Refreshing Mac status…")
                            },
                            onUnlockAll = { mac, ttlSecs -> triggerBiometricUnlock(mac, ttlSecs) },
                            onLockAll = { mac ->
                                scope.launch {
                                    runCatching {
                                        val notified = HushApiClient.lockMesh(mac)
                                        HushMeshService.ensureStarted(this@MainActivity, HushMeshService.ACTION_REFRESH)
                                        val suffix = if (notified.isNotEmpty()) " (+ ${notified.joinToString(", ")})" else ""
                                        showMessage("Locked ${mac.hostName}$suffix")
                                    }.onFailure { showMessage("Lock failed: ${it.message}") }
                                }
                            },
                            onTestPrompt = { mac ->
                                scope.launch {
                                    runCatching {
                                        HushApiClient.triggerTestPrompt(mac)
                                    }.onFailure { showMessage("Test failed: ${it.message}") }
                                }
                            },
                            onRemoveMac = { mac ->
                                HushKeystore.deleteKey(mac.keyAlias)
                                HushApp.instance.macStore.remove(mac.id)
                                val remaining = HushApp.instance.macStore.list()
                                ApprovalBus.setPairedMacs(remaining)
                                if (remaining.isEmpty()) {
                                    HushMeshService.stop(this@MainActivity)
                                } else {
                                    HushMeshService.ensureStarted(this@MainActivity, HushMeshService.ACTION_RELOAD)
                                }
                                showMessage("Removed ${mac.hostName}")
                            },
                            onPairClick = { openScannerOrAskCamera() },
                            onPasteClick = { showManualLinkDialog = true },
                        )
                    }
                }

                if (showManualLinkDialog) {
                    ManualLinkDialog(
                        onDismiss = { showManualLinkDialog = false },
                        onSubmit = { raw ->
                            showManualLinkDialog = false
                            beginPairingFromRawLink(raw)
                        },
                    )
                }

                pairingStage?.let { stage ->
                    PairingFlowDialog(
                        stage = stage,
                        onDismiss = { pairingStage = null },
                        onConfirmPair = { info, token, devName ->
                            completeNativeRegistration(info, token, devName)
                        },
                    )
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        ApprovalBus.isAppForeground = true
        permissionRefreshTick++
        if (HushApp.instance.macStore.list().isNotEmpty()) {
            HushMeshService.ensureStarted(this, HushMeshService.ACTION_REFRESH)
        }
    }

    override fun onPause() {
        ApprovalBus.isAppForeground = false
        super.onPause()
    }

    private fun openScannerOrAskCamera() {
        val granted = ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        if (granted) {
            showQrScanner = true
        } else {
            cameraPermLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    private fun requestNotifPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun openFullScreenIntentSettings() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val intent = Intent(Settings.ACTION_MANAGE_APP_USE_FULL_SCREEN_INTENT).apply {
                data = Uri.parse("package:$packageName")
            }
            runCatching { startActivity(intent) }
        }
    }

    private fun openOverlaySettings() {
        val intent = Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:$packageName"))
        runCatching { startActivity(intent) }
    }

    @SuppressLint("BatteryLife")
    private fun requestIgnoreBatteryOptimizations() {
        val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
            data = Uri.parse("package:$packageName")
        }
        runCatching { startActivity(intent) }
    }

    private fun openApprovalActivity(approvalId: String) {
        val intent = Intent(this, ApprovalActivity::class.java).apply {
            putExtra(ApprovalActivity.EXTRA_APPROVAL_ID, approvalId)
            addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        startActivity(intent)
    }

    private fun computeReadiness(): ReadinessState {
        val notifOk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) ==
                PackageManager.PERMISSION_GRANTED
        } else true
        val fullScreenOk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            getSystemService(NotificationManager::class.java)?.canUseFullScreenIntent() ?: true
        } else true
        val overlayOk = Settings.canDrawOverlays(this)
        val pm = getSystemService(PowerManager::class.java)
        val batteryOk = pm?.isIgnoringBatteryOptimizations(packageName) ?: true
        val bioOk = HushKeystore.canUseStrongBiometric(this)
        return ReadinessState(notifOk, fullScreenOk, overlayOk, batteryOk, bioOk)
    }

    private fun beginPairingFromRawLink(raw: String) {
        if (!HushKeystore.canUseStrongBiometric(this)) {
            showMessage("Please enroll a Fingerprint in Android Settings first.")
            return
        }
        val parsed = EndpointPolicy.parsePairingLink(raw)
        if (parsed == null) {
            showMessage("Not a valid Hush pairing QR/link. Run `hush devices pair --phone` on your Mac.")
            return
        }
        pairingStage = PairingStage.Fetching(parsed.candidateUrls.first())
        lifecycleScope.launch {
            try {
                val info = HushApiClient.fetchPairInfo(parsed.candidateUrls, parsed.token)
                pairingStage = PairingStage.ReadyToSign(
                    info = info,
                    token = parsed.token,
                    suggestedDeviceName = Build.MODEL?.take(32)?.ifBlank { "Android" } ?: "Android",
                )
            } catch (e: Throwable) {
                pairingStage = PairingStage.Error(
                    "Could not reach Mac (${parsed.candidateUrls.joinToString(", ")}): ${e.message}\n\nMake sure your phone is on the same Wi-Fi or Tailnet.",
                )
            }
        }
    }

    private fun completeNativeRegistration(info: PairInfoResponse, token: String, deviceName: String) {
        val keyAlias = "hush_ec_${UUID.randomUUID().toString().replace("-", "").take(16)}"
        val pubKeyBase64Url = try {
            HushKeystore.generateHardwareKey(keyAlias)
        } catch (e: Throwable) {
            pairingStage = PairingStage.Error(e.message ?: "Could not generate Android Keystore key.")
            return
        }

        val payload = HushKeystore.registrationPayload(info.rpId, info.challenge)
        HushKeystore.promptAndSign(
            activity = this,
            keyAlias = keyAlias,
            title = "Pair with ${info.hostName}",
            subtitle = "Touch fingerprint to bind hardware key",
            negativeButtonText = "Cancel",
            payloadBytes = payload,
            onSigned = { signature ->
                pairingStage = PairingStage.Submitting(info.hostName)
                lifecycleScope.launch {
                    try {
                        val reg = HushApiClient.registerNative(
                            candidateUrls = info.urls,
                            preferUrl = info.usedUrl,
                            token = token,
                            deviceName = deviceName.trim().ifBlank { "Android" },
                            publicKeyBase64Url = pubKeyBase64Url,
                            signatureBase64Url = signature,
                        )
                        val mac = PairedMac(
                            id = reg.credentialId,
                            hostName = reg.hostName,
                            rpId = reg.rpId,
                            deviceName = reg.deviceName,
                            deviceToken = reg.deviceToken,
                            keyAlias = keyAlias,
                            urls = reg.urls,
                            activeUrl = reg.usedUrl,
                            pairedAtMs = System.currentTimeMillis(),
                        )
                        HushApp.instance.macStore.save(mac)
                        ApprovalBus.setPairedMacs(HushApp.instance.macStore.list())
                        HushMeshService.ensureStarted(this@MainActivity, HushMeshService.ACTION_RELOAD)
                        pairingStage = null
                        showMessage("Paired with ${mac.hostName} (${EndpointPolicy.classify(mac.activeUrl)})")
                    } catch (e: Throwable) {
                        HushKeystore.deleteKey(keyAlias)
                        pairingStage = PairingStage.Error("Pairing failed: ${e.message}")
                    }
                }
            },
            onCancelled = {
                HushKeystore.deleteKey(keyAlias)
            },
            onError = { err ->
                HushKeystore.deleteKey(keyAlias)
                pairingStage = PairingStage.Error(err)
            },
        )
    }

    private fun triggerBiometricUnlock(mac: PairedMac, ttlSeconds: Int) {
        lifecycleScope.launch {
            try {
                val ch = HushApiClient.requestUnlockChallenge(mac, ttlSeconds)
                val payload = HushKeystore.unlockPayload(ch.rpId, ch.challenge, ch.ttlSeconds)
                val mins = (ch.ttlSeconds / 60).coerceAtLeast(1)
                HushKeystore.promptAndSign(
                    activity = this@MainActivity,
                    keyAlias = mac.keyAlias,
                    title = "Unlock all Macs (${mins}m)",
                    subtitle = "Via ${mac.hostName} · broadcasts to paired computers",
                    negativeButtonText = "Cancel",
                    payloadBytes = payload,
                    onSigned = { sig ->
                        lifecycleScope.launch {
                            try {
                                val res = HushApiClient.submitUnlock(mac, ch.usedUrl, ch.challengeId, sig)
                                HushMeshService.ensureStarted(this@MainActivity, HushMeshService.ACTION_REFRESH)
                                val extra = if (res.notified.isNotEmpty()) " + ${res.notified.joinToString(", ")}" else ""
                                showMessage("Unlocked ${mac.hostName}$extra for ${mins}m")
                            } catch (e: Throwable) {
                                showMessage("Unlock failed: ${e.message}")
                            }
                        }
                    },
                    onCancelled = {},
                    onError = { err -> showMessage(err) },
                )
            } catch (e: Throwable) {
                showMessage("Could not start unlock: ${e.message}")
            }
        }
    }

    private fun showMessage(msg: String) {
        lifecycleScope.launch { snackbarHostState.showSnackbar(msg) }
    }
}

data class ReadinessState(
    val notifOk: Boolean,
    val fullScreenOk: Boolean,
    val overlayOk: Boolean,
    val batteryOk: Boolean,
    val bioOk: Boolean,
)

sealed interface PairingStage {
    data class Fetching(val url: String) : PairingStage
    data class ReadyToSign(
        val info: PairInfoResponse,
        val token: String,
        val suggestedDeviceName: String,
    ) : PairingStage
    data class Submitting(val hostName: String) : PairingStage
    data class Error(val message: String) : PairingStage
}

@Composable
private fun DashboardContent(
    modifier: Modifier,
    macs: List<PairedMac>,
    statuses: Map<String, MacLiveStatus>,
    pending: List<PendingApproval>,
    readiness: ReadinessState,
    onGrantNotif: () -> Unit,
    onGrantFullScreen: () -> Unit,
    onGrantOverlay: () -> Unit,
    onGrantBattery: () -> Unit,
    onOpenPending: (PendingApproval) -> Unit,
    onRefreshAll: () -> Unit,
    onUnlockAll: (PairedMac, Int) -> Unit,
    onLockAll: (PairedMac) -> Unit,
    onTestPrompt: (PairedMac) -> Unit,
    onRemoveMac: (PairedMac) -> Unit,
    onPairClick: () -> Unit,
    onPasteClick: () -> Unit,
) {
    val liveCount = macs.count { statuses[it.id]?.connected == true }
    var selectedTtl by remember { mutableIntStateOf(900) }
    var macToDelete by remember { mutableStateOf<PairedMac?>(null) }

    val primaryMac = macs.firstOrNull { statuses[it.id]?.connected == true } ?: macs.firstOrNull()
    val activeUnlock = statuses.values.firstOrNull { it.unlock?.active == true }?.unlock

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .background(HushColors.Bg),
        contentPadding = PaddingValues(start = 18.dp, end = 18.dp, top = 20.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Header
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(34.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(HushColors.EmeraldDim)
                            .border(1.dp, HushColors.Emerald.copy(alpha = 0.5f), RoundedCornerShape(10.dp)),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text("H", color = HushColors.Emerald, fontWeight = FontWeight.Black, fontSize = 18.sp)
                    }
                    Spacer(Modifier.width(10.dp))
                    Column {
                        Text("hush", color = HushColors.Text, fontSize = 20.sp, fontWeight = FontWeight.Bold)
                        Text(
                            text = when {
                                macs.isEmpty() -> "Biometric Approver"
                                liveCount == macs.size -> "$liveCount ${if (liveCount == 1) "Mac" else "Macs"} live"
                                liveCount > 0 -> "$liveCount/${macs.size} Macs live"
                                else -> "Reconnecting…"
                            },
                            color = if (liveCount > 0) HushColors.Emerald else HushColors.TextMuted,
                            fontSize = 12.sp,
                        )
                    }
                }
                if (macs.isNotEmpty()) {
                    IconButton(onClick = onRefreshAll) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "Refresh", tint = HushColors.TextMuted)
                    }
                }
            }
        }

        // Instant pending approvals banner
        items(pending, key = { it.id }) { ap ->
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(18.dp))
                    .background(HushColors.EmeraldDim)
                    .border(1.5.dp, HushColors.Emerald, RoundedCornerShape(18.dp))
                    .clickable { onOpenPending(ap) }
                    .padding(16.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(Icons.Rounded.Fingerprint, contentDescription = null, tint = HushColors.Emerald, modifier = Modifier.size(30.dp))
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "APPROVAL WAITING · [${ap.code}]",
                        color = HushColors.Emerald,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = 0.8.sp,
                    )
                    Text(
                        text = ap.summary,
                        color = HushColors.Text,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Text("TAP", color = HushColors.Emerald, fontWeight = FontWeight.Bold, fontSize = 13.sp)
            }
        }

        // Instant-popup readiness tips (auto-hides completely once granted!)
        val missingAny = !readiness.notifOk || !readiness.fullScreenOk || !readiness.overlayOk || !readiness.batteryOk || !readiness.bioOk
        if (missingAny) {
            item {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(18.dp))
                        .background(HushColors.Card)
                        .border(1.dp, HushColors.Border, RoundedCornerShape(18.dp))
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Rounded.Bolt, contentDescription = null, tint = HushColors.Amber, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Enable instant fingerprint popups", color = HushColors.Text, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                    }
                    if (!readiness.bioOk) {
                        Text(
                            "No strong biometric enrolled on this phone yet. Add a Fingerprint in Android Settings.",
                            color = HushColors.Danger,
                            fontSize = 12.sp,
                        )
                    }
                    if (!readiness.notifOk) {
                        PermissionPill("Allow approval notifications", "Required so prompts arrive immediately", onGrantNotif)
                    }
                    if (!readiness.fullScreenOk) {
                        PermissionPill("Allow lock-screen full-screen popups", "Wakes screen directly into Fingerprint prompt", onGrantFullScreen)
                    }
                    if (!readiness.overlayOk) {
                        PermissionPill("Allow instant popup over other apps", "Pops fingerprint even while using other apps", onGrantOverlay)
                    }
                    if (!readiness.batteryOk) {
                        PermissionPill("Unrestricted background connection", "Prevents Android from sleeping the Mac link", onGrantBattery)
                    }
                }
            }
        }

        // Mesh Unlock Hero Card
        if (primaryMac != null) {
            item {
                val unlocked = activeUnlock?.active == true
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(20.dp))
                        .background(if (unlocked) HushColors.EmeraldDim else HushColors.Card)
                        .border(
                            1.dp,
                            if (unlocked) HushColors.Emerald.copy(alpha = 0.5f) else HushColors.Border,
                            RoundedCornerShape(20.dp),
                        )
                        .padding(18.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                if (unlocked) Icons.Rounded.LockOpen else Icons.Rounded.Lock,
                                contentDescription = null,
                                tint = if (unlocked) HushColors.Emerald else HushColors.TextMuted,
                                modifier = Modifier.size(22.dp),
                            )
                            Spacer(Modifier.width(10.dp))
                            Column {
                                Text(
                                    text = if (unlocked) "Mesh Unlocked" else "Mesh Locked",
                                    color = HushColors.Text,
                                    fontSize = 17.sp,
                                    fontWeight = FontWeight.Bold,
                                )
                                Text(
                                    text = if (activeUnlock != null && activeUnlock.active) {
                                        val mins = ((activeUnlock.remainingMs + 59_999L) / 60_000L).coerceAtLeast(1L)
                                        "Via ${activeUnlock.by} · ${mins}m remaining"
                                    } else {
                                        "Touch fingerprint once to unlock all paired Macs"
                                    },
                                    color = HushColors.TextMuted,
                                    fontSize = 12.sp,
                                )
                            }
                        }
                    }

                    Spacer(Modifier.height(14.dp))

                    if (unlocked) {
                        OutlinedButton(
                            onClick = { onLockAll(primaryMac) },
                            modifier = Modifier.fillMaxWidth().height(46.dp),
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, HushColors.Danger.copy(alpha = 0.6f)),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = HushColors.Danger),
                        ) {
                            Icon(Icons.Rounded.Lock, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text("Lock all Macs now", fontWeight = FontWeight.SemiBold)
                        }
                    } else {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            listOf(900 to "15m", 1800 to "30m", 3600 to "1h").forEach { (secs, label) ->
                                val selected = selectedTtl == secs
                                Box(
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(10.dp))
                                        .background(if (selected) HushColors.EmeraldDim else HushColors.Bg)
                                        .border(
                                            1.dp,
                                            if (selected) HushColors.Emerald else HushColors.Border,
                                            RoundedCornerShape(10.dp),
                                        )
                                        .clickable { selectedTtl = secs }
                                        .padding(horizontal = 14.dp, vertical = 8.dp),
                                ) {
                                    Text(
                                        text = label,
                                        color = if (selected) HushColors.Emerald else HushColors.TextMuted,
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                }
                            }
                        }
                        Spacer(Modifier.height(12.dp))
                        Button(
                            onClick = { onUnlockAll(primaryMac, selectedTtl) },
                            modifier = Modifier.fillMaxWidth().height(50.dp),
                            shape = RoundedCornerShape(14.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = HushColors.Emerald,
                                contentColor = Color(0xFF08140C),
                            ),
                        ) {
                            Icon(Icons.Rounded.Fingerprint, contentDescription = null, modifier = Modifier.size(20.dp))
                            Spacer(Modifier.width(8.dp))
                            Text("Unlock all Macs with Fingerprint", fontWeight = FontWeight.Bold)
                        }
                    }
                }
            }
        }

        // Empty state or paired Macs list
        if (macs.isEmpty()) {
            item {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(20.dp))
                        .background(HushColors.Card)
                        .border(1.dp, HushColors.Border, RoundedCornerShape(20.dp))
                        .padding(24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Icon(
                        Icons.Rounded.Fingerprint,
                        contentDescription = null,
                        tint = HushColors.Emerald,
                        modifier = Modifier.size(48.dp),
                    )
                    Spacer(Modifier.height(14.dp))
                    Text("Pair your first Mac", color = HushColors.Text, fontSize = 19.sp, fontWeight = FontWeight.Bold)
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "Run `hush devices pair --phone` on your Mac (or click Add device in `hush ui → Devices`), then scan the QR code.\n\nWorks over Tailscale HTTPS AND plain home Wi-Fi LAN.",
                        color = HushColors.TextMuted,
                        fontSize = 13.sp,
                        lineHeight = 19.sp,
                    )
                    Spacer(Modifier.height(18.dp))
                    Button(
                        onClick = onPairClick,
                        modifier = Modifier.fillMaxWidth().height(50.dp),
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = HushColors.Emerald,
                            contentColor = Color(0xFF08140C),
                        ),
                    ) {
                        Icon(Icons.Rounded.QrCodeScanner, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text("Scan QR code", fontWeight = FontWeight.Bold)
                    }
                    Spacer(Modifier.height(8.dp))
                    TextButton(onClick = onPasteClick) {
                        Text("Paste pairing link manually", color = HushColors.Emerald)
                    }
                }
            }
        } else {
            item {
                Text(
                    text = "PAIRED COMPUTERS",
                    color = HushColors.TextMuted,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = 1.1.sp,
                    modifier = Modifier.padding(top = 4.dp, start = 4.dp),
                )
            }

            items(macs, key = { it.id }) { mac ->
                val st = statuses[mac.id]
                PairedMacCard(
                    mac = mac,
                    status = st,
                    onTest = { onTestPrompt(mac) },
                    onRemove = { macToDelete = mac },
                )
            }
        }
    }

    macToDelete?.let { target ->
        AlertDialog(
            onDismissRequest = { macToDelete = null },
            containerColor = HushColors.Card,
            titleContentColor = HushColors.Text,
            textContentColor = HushColors.TextMuted,
            title = { Text("Remove ${target.hostName}?") },
            text = { Text("This deletes the hardware biometric key from this phone and disconnects instant approvals for ${target.hostName}.") },
            confirmButton = {
                TextButton(
                    onClick = {
                        macToDelete = null
                        onRemoveMac(target)
                    },
                ) {
                    Text("Remove", color = HushColors.Danger, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { macToDelete = null }) {
                    Text("Cancel", color = HushColors.TextMuted)
                }
            },
        )
    }
}

@Composable
private fun PermissionPill(title: String, subtitle: String, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(HushColors.Bg)
            .border(1.dp, HushColors.Border, RoundedCornerShape(12.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(title, color = HushColors.Text, fontSize = 13.sp, fontWeight = FontWeight.Medium)
            Text(subtitle, color = HushColors.TextMuted, fontSize = 11.sp)
        }
        Text("Enable", color = HushColors.Emerald, fontSize = 12.sp, fontWeight = FontWeight.Bold)
    }
}

@Composable
private fun PairedMacCard(
    mac: PairedMac,
    status: MacLiveStatus?,
    onTest: () -> Unit,
    onRemove: () -> Unit,
) {
    val connected = status?.connected == true
    val unpaired = status?.unpaired == true
    val dotColor = when {
        connected -> HushColors.Emerald
        unpaired -> HushColors.Danger
        else -> HushColors.Amber
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .background(HushColors.Card)
            .border(1.dp, HushColors.Border, RoundedCornerShape(18.dp))
            .padding(16.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(Icons.Rounded.Computer, contentDescription = null, tint = HushColors.Text, modifier = Modifier.size(22.dp))
            Spacer(Modifier.width(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(mac.hostName, color = HushColors.Text, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(7.dp)
                            .clip(CircleShape)
                            .background(dotColor),
                    )
                    Spacer(Modifier.width(6.dp))
                    val via = status?.viaLabel ?: "Connecting"
                    val keyInfo = if (status?.keyCount != null) " · ${status.keyCount} keys" else ""
                    Text(
                        text = if (connected) "Live via $via$keyInfo" else status?.lastError ?: via,
                        color = if (connected) HushColors.Emerald else HushColors.TextMuted,
                        fontSize = 12.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
            IconButton(onClick = onRemove) {
                Icon(Icons.Rounded.DeleteOutline, contentDescription = "Remove", tint = HushColors.TextMuted)
            }
        }

        // Sibling computers on the mesh
        val peers = status?.computers.orEmpty()
        if (peers.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(HushColors.Bg)
                    .border(1.dp, HushColors.Border, RoundedCornerShape(12.dp))
                    .padding(10.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                for (peer in peers) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                if (peer.state == "synced") Icons.Rounded.CheckCircle else Icons.Rounded.WarningAmber,
                                contentDescription = null,
                                tint = if (peer.state == "synced") HushColors.Emerald else HushColors.Amber,
                                modifier = Modifier.size(14.dp),
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(peer.name, color = HushColors.Text, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                        }
                        val detail = buildList {
                            when (peer.state) {
                                "synced" -> add("In sync")
                                "out-of-sync" -> add("Out of sync")
                                else -> add("Offline")
                            }
                            if (peer.remoteKeyCount != null) add("${peer.remoteKeyCount} keys")
                            if (!peer.via.isNullOrBlank()) add(peer.via)
                        }.joinToString(" · ")
                        Text(detail, color = HushColors.TextMuted, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    }
                }
            }
        }

        Spacer(Modifier.height(10.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = (status?.activeUrl ?: mac.activeUrl).removePrefix("https://").removePrefix("http://"),
                color = HushColors.TextMuted,
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(8.dp))
            OutlinedButton(
                onClick = onTest,
                enabled = connected,
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, HushColors.Emerald.copy(alpha = if (connected) 0.5f else 0.2f)),
            ) {
                Icon(Icons.Rounded.Fingerprint, contentDescription = null, tint = HushColors.Emerald, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Test popup", color = HushColors.Emerald, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@Composable
private fun ManualLinkDialog(
    onDismiss: () -> Unit,
    onSubmit: (String) -> Unit,
) {
    var link by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = HushColors.Card,
        titleContentColor = HushColors.Text,
        textContentColor = HushColors.TextMuted,
        title = { Text("Paste pairing link") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    "Paste the URL printed by `hush devices pair --phone` or copied from `hush ui → Devices → Add device`.",
                    fontSize = 13.sp,
                )
                OutlinedTextField(
                    value = link,
                    onValueChange = { link = it },
                    placeholder = { Text("https://…/approve#pair=…", fontSize = 12.sp) },
                    singleLine = false,
                    maxLines = 4,
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = HushColors.Emerald,
                        unfocusedBorderColor = HushColors.Border,
                        focusedTextColor = HushColors.Text,
                        unfocusedTextColor = HushColors.Text,
                    ),
                )
            }
        },
        confirmButton = {
            TextButton(
                onClick = { onSubmit(link) },
                enabled = link.isNotBlank(),
            ) {
                Text("Continue", color = HushColors.Emerald, fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel", color = HushColors.TextMuted)
            }
        },
    )
}

@Composable
private fun PairingFlowDialog(
    stage: PairingStage,
    onDismiss: () -> Unit,
    onConfirmPair: (PairInfoResponse, String, String) -> Unit,
) {
    when (stage) {
        is PairingStage.Fetching -> AlertDialog(
            onDismissRequest = onDismiss,
            containerColor = HushColors.Card,
            titleContentColor = HushColors.Text,
            textContentColor = HushColors.TextMuted,
            title = { Text("Connecting to Mac…") },
            text = {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    CircularProgressIndicator(modifier = Modifier.size(22.dp), color = HushColors.Emerald, strokeWidth = 2.dp)
                    Text(stage.url, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                }
            },
            confirmButton = {},
        )

        is PairingStage.ReadyToSign -> {
            var name by remember(stage.token) { mutableStateOf(stage.suggestedDeviceName) }
            AlertDialog(
                onDismissRequest = onDismiss,
                containerColor = HushColors.Card,
                titleContentColor = HushColors.Text,
                textContentColor = HushColors.TextMuted,
                title = { Text("Pair with ${stage.info.hostName}") },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text(
                            "Connected via ${EndpointPolicy.classify(stage.info.usedUrl)} (${stage.info.urls.size} ${if (stage.info.urls.size == 1) "path" else "failover paths"}). Touch your fingerprint next to bind a hardware Android Keystore key.",
                            fontSize = 13.sp,
                        )
                        OutlinedTextField(
                            value = name,
                            onValueChange = { name = it.take(40) },
                            label = { Text("This phone's name") },
                            singleLine = true,
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = HushColors.Emerald,
                                unfocusedBorderColor = HushColors.Border,
                                focusedTextColor = HushColors.Text,
                                unfocusedTextColor = HushColors.Text,
                            ),
                        )
                    }
                },
                confirmButton = {
                    Button(
                        onClick = { onConfirmPair(stage.info, stage.token, name) },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = HushColors.Emerald,
                            contentColor = Color(0xFF08140C),
                        ),
                    ) {
                        Icon(Icons.Rounded.Fingerprint, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Pair with Fingerprint", fontWeight = FontWeight.Bold)
                    }
                },
                dismissButton = {
                    TextButton(onClick = onDismiss) {
                        Text("Cancel", color = HushColors.TextMuted)
                    }
                },
            )
        }

        is PairingStage.Submitting -> AlertDialog(
            onDismissRequest = {},
            containerColor = HushColors.Card,
            titleContentColor = HushColors.Text,
            textContentColor = HushColors.TextMuted,
            title = { Text("Finishing pairing…") },
            text = {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    CircularProgressIndicator(modifier = Modifier.size(22.dp), color = HushColors.Emerald, strokeWidth = 2.dp)
                    Text("Registering hardware key on ${stage.hostName}")
                }
            },
            confirmButton = {},
        )

        is PairingStage.Error -> AlertDialog(
            onDismissRequest = onDismiss,
            containerColor = HushColors.Card,
            titleContentColor = HushColors.Danger,
            textContentColor = HushColors.TextMuted,
            title = { Text("Pairing failed") },
            text = { Text(stage.message, fontSize = 13.sp) },
            confirmButton = {
                TextButton(onClick = onDismiss) {
                    Text("Close", color = HushColors.Text)
                }
            },
        )
    }
}
