package dev.tryhush.app.ui

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.lifecycleScope
import dev.tryhush.app.HushApp
import dev.tryhush.app.crypto.HushKeystore
import dev.tryhush.app.data.PendingApproval
import dev.tryhush.app.net.HushApiClient
import dev.tryhush.app.service.ApprovalBus
import dev.tryhush.app.service.HushMeshService
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

class ApprovalActivity : AppCompatActivity() {

    private var requestedApprovalId by mutableStateOf<String?>(null)
    private var busy by mutableStateOf(false)
    private var statusMessage by mutableStateOf<String?>(null)
    private var errorMessage by mutableStateOf<String?>(null)
    private val autoPromptedIds = mutableSetOf<String>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        configureLockscreenDisplay()
        requestedApprovalId = intent.getStringExtra(EXTRA_APPROVAL_ID)

        setContent {
            HushTheme {
                val pendingList by ApprovalBus.pending.collectAsState()
                val active = remember(pendingList, requestedApprovalId) {
                    val byId = requestedApprovalId?.let { id -> pendingList.firstOrNull { it.id == id } }
                    byId ?: pendingList.firstOrNull()
                }

                // Dismiss automatically the moment the request is resolved elsewhere (e.g. MacBook Touch ID) or expires.
                LaunchedEffect(active?.id, busy) {
                    if (active == null && !busy) {
                        finish()
                    }
                }

                // INSTANT auto-launch of Android Fingerprint BiometricPrompt when a new approval arrives!
                LaunchedEffect(active?.id) {
                    val item = active ?: return@LaunchedEffect
                    if (autoPromptedIds.add(item.id)) {
                        delay(180)
                        if (!isFinishing && !isDestroyed && !busy) {
                            launchBiometricDecision(item, "once")
                        }
                    }
                }

                if (active != null) {
                    ApprovalScreen(
                        approval = active,
                        busy = busy,
                        statusMessage = statusMessage,
                        errorMessage = errorMessage,
                        onApproveOnce = { launchBiometricDecision(active, "once") },
                        onApproveSession = { launchBiometricDecision(active, "session") },
                        onDeny = { submitDeny(active) },
                    )
                } else {
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .background(HushColors.Bg),
                    )
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        requestedApprovalId = intent.getStringExtra(EXTRA_APPROVAL_ID)
        errorMessage = null
        statusMessage = null
    }

    private fun configureLockscreenDisplay() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            setShowWhenLocked(true)
            setTurnScreenOn(true)
        } else {
            @Suppress("DEPRECATION")
            window.addFlags(
                WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED or
                    WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON,
            )
        }
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
    }

    private fun launchBiometricDecision(approval: PendingApproval, decision: String) {
        if (busy) return
        val mac = HushApp.instance.macStore.find(approval.macId)
        if (mac == null) {
            errorMessage = "Paired Mac no longer exists on this phone."
            return
        }
        val challenge = if (decision == "session") approval.challengeSession else approval.challengeOnce
        if (challenge.isNullOrBlank()) {
            errorMessage = "Session grant is not offered for this request."
            return
        }

        errorMessage = null
        val actionTitle = if (decision == "session") {
            val mins = ((approval.ttlSeconds ?: 900) / 60).coerceAtLeast(1)
            "Allow ${mins}m · [${approval.code}]"
        } else {
            "Approve [${approval.code}] · ${approval.hostName}"
        }
        val payload = HushKeystore.approvalPayload(approval.rpId, challenge)

        HushKeystore.promptAndSign(
            activity = this,
            keyAlias = mac.keyAlias,
            title = actionTitle,
            subtitle = approval.summary,
            negativeButtonText = "Inspect / Cancel",
            payloadBytes = payload,
            onSigned = { signature ->
                submitSignedDecision(approval, decision, signature)
            },
            onCancelled = {
                // Keep card open so user can inspect details, tap Allow 15m, or Deny.
            },
            onError = { err ->
                errorMessage = err
            },
        )
    }

    private fun submitSignedDecision(approval: PendingApproval, decision: String, signature: String) {
        val mac = HushApp.instance.macStore.find(approval.macId) ?: return
        busy = true
        statusMessage = "Sending signed biometric proof…"
        errorMessage = null
        lifecycleScope.launch {
            try {
                HushApiClient.respondApproval(mac, approval.id, decision, signature)
                ApprovalBus.removePending(approval.id)
                HushMeshService.cancelApprovalNotification(this@ApprovalActivity, approval.id)
                statusMessage = "Approved"
                delay(220)
                finish()
            } catch (e: Throwable) {
                busy = false
                statusMessage = null
                errorMessage = e.message ?: "Failed to send approval"
            }
        }
    }

    private fun submitDeny(approval: PendingApproval) {
        if (busy) return
        val mac = HushApp.instance.macStore.find(approval.macId)
        busy = true
        statusMessage = "Denying…"
        errorMessage = null
        lifecycleScope.launch {
            runCatching {
                if (mac != null) HushApiClient.respondApproval(mac, approval.id, "deny", null)
            }
            ApprovalBus.removePending(approval.id)
            HushMeshService.cancelApprovalNotification(this@ApprovalActivity, approval.id)
            finish()
        }
    }

    companion object {
        const val EXTRA_APPROVAL_ID = "approval_id"
    }
}

@Composable
private fun ApprovalScreen(
    approval: PendingApproval,
    busy: Boolean,
    statusMessage: String?,
    errorMessage: String?,
    onApproveOnce: () -> Unit,
    onApproveSession: () -> Unit,
    onDeny: () -> Unit,
) {
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(approval.id) {
        while (true) {
            nowMs = System.currentTimeMillis()
            delay(1_000)
        }
    }
    val secsLeft = ((approval.expiresAtMs - nowMs) / 1000L).coerceAtLeast(0L)

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(HushColors.Bg)
            .padding(horizontal = 20.dp, vertical = 40.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.SpaceBetween,
    ) {
        Column {
            // Header pill
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .clip(RoundedCornerShape(999.dp))
                        .background(HushColors.EmeraldDim)
                        .border(1.dp, HushColors.Emerald.copy(alpha = 0.45f), RoundedCornerShape(999.dp))
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(8.dp)
                            .clip(CircleShape)
                            .background(HushColors.Emerald),
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = approval.hostName,
                        color = HushColors.Emerald,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }

                Text(
                    text = "${secsLeft}s left",
                    color = if (secsLeft <= 15) HushColors.Amber else HushColors.TextMuted,
                    fontSize = 13.sp,
                    fontFamily = FontFamily.Monospace,
                )
            }

            Spacer(Modifier.height(24.dp))

            // Verification code card
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(20.dp))
                    .background(HushColors.Card)
                    .border(1.dp, HushColors.Border, RoundedCornerShape(20.dp))
                    .padding(20.dp),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        Icons.Rounded.Shield,
                        contentDescription = null,
                        tint = HushColors.Emerald,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = "VERIFY CODE MATCHES TERMINAL",
                        color = HushColors.TextMuted,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        letterSpacing = 1.2.sp,
                    )
                }

                Spacer(Modifier.height(8.dp))

                Text(
                    text = approval.code,
                    color = HushColors.Emerald,
                    fontSize = 44.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace,
                    letterSpacing = 8.sp,
                )

                Spacer(Modifier.height(14.dp))

                Text(
                    text = approval.summary,
                    color = HushColors.Text,
                    fontSize = 19.sp,
                    fontWeight = FontWeight.SemiBold,
                    lineHeight = 25.sp,
                )

                if (approval.detail.isNotEmpty()) {
                    Spacer(Modifier.height(14.dp))
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(HushColors.Bg)
                            .border(1.dp, HushColors.Border, RoundedCornerShape(12.dp))
                            .padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        for (line in approval.detail) {
                            Text(
                                text = line,
                                color = HushColors.TextMuted,
                                fontSize = 12.sp,
                                fontFamily = FontFamily.Monospace,
                                lineHeight = 17.sp,
                            )
                        }
                    }
                }

                Spacer(Modifier.height(12.dp))
                Text(
                    text = "Hardware-enforced Android Keystore P-256 signature · Zero secret values leave your Mac.",
                    color = HushColors.TextMuted,
                    fontSize = 11.sp,
                )
            }

            if (errorMessage != null) {
                Spacer(Modifier.height(14.dp))
                Text(
                    text = errorMessage,
                    color = HushColors.Danger,
                    fontSize = 13.sp,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(HushColors.DangerDim)
                        .border(1.dp, HushColors.Danger.copy(alpha = 0.4f), RoundedCornerShape(12.dp))
                        .padding(12.dp),
                )
            }

            if (statusMessage != null) {
                Spacer(Modifier.height(14.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    if (busy) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            color = HushColors.Emerald,
                            strokeWidth = 2.dp,
                        )
                    }
                    Text(text = statusMessage, color = HushColors.Emerald, fontSize = 14.sp)
                }
            }
        }

        Spacer(Modifier.height(24.dp))

        // Action buttons
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Button(
                onClick = onApproveOnce,
                enabled = !busy,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(58.dp),
                shape = RoundedCornerShape(16.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = HushColors.Emerald,
                    contentColor = Color(0xFF08140C),
                ),
            ) {
                Icon(Icons.Rounded.Fingerprint, contentDescription = null, modifier = Modifier.size(22.dp))
                Spacer(Modifier.width(10.dp))
                Text("Approve once", fontSize = 16.sp, fontWeight = FontWeight.Bold)
            }

            if (approval.challengeSession != null) {
                val mins = ((approval.ttlSeconds ?: 900) / 60).coerceAtLeast(1)
                Button(
                    onClick = onApproveSession,
                    enabled = !busy,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(52.dp),
                    shape = RoundedCornerShape(16.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = HushColors.CardElevated,
                        contentColor = HushColors.Text,
                    ),
                ) {
                    Icon(Icons.Rounded.Fingerprint, contentDescription = null, tint = HushColors.Emerald, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Allow for ${mins}m", fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                }
            }

            OutlinedButton(
                onClick = onDeny,
                enabled = !busy,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp),
                shape = RoundedCornerShape(16.dp),
                border = androidx.compose.foundation.BorderStroke(1.dp, HushColors.Danger.copy(alpha = 0.55f)),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = HushColors.Danger),
            ) {
                Icon(Icons.Rounded.Close, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("Deny", fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}
