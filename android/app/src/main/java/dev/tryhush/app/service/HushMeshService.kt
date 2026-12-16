package dev.tryhush.app.service

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import android.provider.Settings
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import dev.tryhush.app.HushApp
import dev.tryhush.app.R
import dev.tryhush.app.data.EndpointPolicy
import dev.tryhush.app.data.PairedMac
import dev.tryhush.app.data.PendingApproval
import dev.tryhush.app.net.HushApiClient
import dev.tryhush.app.ui.ApprovalActivity
import dev.tryhush.app.ui.MainActivity
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import okhttp3.Request
import okhttp3.Response
import okhttp3.sse.EventSource
import okhttp3.sse.EventSourceListener
import okhttp3.sse.EventSources
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap

class HushMeshService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val workers = ConcurrentHashMap<String, Job>()
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        startForegroundCompat(buildServiceNotification("Connecting to your Macs…"))
        registerNetworkWatcher()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopAllWorkers()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_REFRESH -> {
                scope.launch { refreshAllStatuses() }
            }
            ACTION_RELOAD, null -> {
                syncWorkers()
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        unregisterNetworkWatcher()
        stopAllWorkers()
        scope.cancel()
        super.onDestroy()
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIF_ID_SERVICE,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
            )
        } else {
            startForeground(NOTIF_ID_SERVICE, notification)
        }
    }

    private fun syncWorkers() {
        val macs = HushApp.instance.macStore.list()
        ApprovalBus.setPairedMacs(macs)
        if (macs.isEmpty()) {
            stopAllWorkers()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        val currentIds = macs.map { it.id }.toSet()
        for ((id, job) in workers.entries.toList()) {
            if (id !in currentIds) {
                job.cancel()
                workers.remove(id)
            }
        }
        for (mac in macs) {
            if (workers[mac.id]?.isActive != true) {
                workers[mac.id] = scope.launch { runSseLoop(mac.id) }
            }
        }
        updateServiceNotification()
    }

    private fun stopAllWorkers() {
        for ((_, job) in workers) job.cancel()
        workers.clear()
    }

    private suspend fun runSseLoop(macId: String) {
        var backoffMs = 1_200L
        while (scope.isActive) {
            val mac = HushApp.instance.macStore.find(macId) ?: return
            val endpoints = EndpointPolicy.orderEndpoints(mac.urls, mac.activeUrl)
            if (endpoints.isEmpty()) {
                ApprovalBus.markConnection(mac, false, "Offline", null, "No valid LAN/Tailnet endpoints")
                updateServiceNotification()
                delay(5_000)
                continue
            }

            var anyOpened = false
            for (baseUrl in endpoints) {
                if (!scope.isActive) return
                val result = connectSingleSse(mac, baseUrl)
                if (result == SseOutcome.UNPAIRED) {
                    ApprovalBus.markConnection(
                        mac,
                        connected = false,
                        viaLabel = "Unpaired",
                        activeUrl = baseUrl,
                        error = "Device was removed on ${mac.hostName}",
                        unpaired = true,
                    )
                    updateServiceNotification()
                    return
                }
                if (result == SseOutcome.CONNECTED_THEN_CLOSED) {
                    anyOpened = true
                    backoffMs = 1_200L
                    break
                }
            }

            val freshMac = HushApp.instance.macStore.find(macId) ?: return
            ApprovalBus.markConnection(
                freshMac,
                connected = false,
                viaLabel = "Reconnecting",
                activeUrl = freshMac.activeUrl,
                error = if (anyOpened) "Connection interrupted — reconnecting…" else "Unreachable on Tailnet & Wi-Fi LAN",
            )
            updateServiceNotification()
            delay(backoffMs)
            backoffMs = (backoffMs * 2).coerceAtMost(10_000L)
        }
    }

    private enum class SseOutcome { CONNECTED_THEN_CLOSED, FAILED_BEFORE_OPEN, UNPAIRED }

    private suspend fun connectSingleSse(mac: PairedMac, baseUrl: String): SseOutcome {
        val done = CompletableDeferred<SseOutcome>()
        var opened = false
        val req = Request.Builder()
            .url("$baseUrl/approve/events")
            .header("Authorization", "Bearer ${mac.deviceToken}")
            .header("Accept", "text/event-stream")
            .header("Cache-Control", "no-cache")
            .build()

        val factory = EventSources.createFactory(HushApiClient.sseClient)
        var esRef: EventSource? = null
        val listener = object : EventSourceListener() {
            override fun onOpen(eventSource: EventSource, response: Response) {
                opened = true
                val via = EndpointPolicy.classify(baseUrl)
                ApprovalBus.markConnection(mac, connected = true, viaLabel = via, activeUrl = baseUrl, error = null)
                updateServiceNotification()
                scope.launch { refreshSingleStatus(mac.id) }
            }

            override fun onEvent(eventSource: EventSource, id: String?, type: String?, data: String) {
                when (type) {
                    "hello" -> handleHello(mac, baseUrl, data)
                    "approval" -> handleApprovalEvent(mac, data)
                    "resolved" -> handleResolvedEvent(data)
                }
            }

            override fun onClosed(eventSource: EventSource) {
                done.complete(if (opened) SseOutcome.CONNECTED_THEN_CLOSED else SseOutcome.FAILED_BEFORE_OPEN)
            }

            override fun onFailure(eventSource: EventSource, t: Throwable?, response: Response?) {
                val code = response?.code
                if (code == 401) {
                    done.complete(SseOutcome.UNPAIRED)
                } else {
                    done.complete(if (opened) SseOutcome.CONNECTED_THEN_CLOSED else SseOutcome.FAILED_BEFORE_OPEN)
                }
            }
        }

        esRef = factory.newEventSource(req, listener)
        return try {
            done.await()
        } catch (ce: CancellationException) {
            esRef.cancel()
            throw ce
        } finally {
            esRef.cancel()
        }
    }

    private fun handleHello(mac: PairedMac, activeUrl: String, rawJson: String) {
        val obj = runCatching { JSONObject(rawJson) }.getOrNull() ?: return
        val arr = obj.optJSONArray("urls")
        val discovered = buildList {
            if (arr != null) {
                for (i in 0 until arr.length()) {
                    val u = arr.optString(i)
                    if (u.isNotBlank()) add(u)
                }
            }
        }
        HushApp.instance.macStore.updateUrls(mac.id, activeUrl, discovered)
        ApprovalBus.setPairedMacs(HushApp.instance.macStore.list())
    }

    private fun handleApprovalEvent(mac: PairedMac, rawJson: String) {
        val obj = runCatching { JSONObject(rawJson) }.getOrNull() ?: return
        val id = obj.optString("id")
        val challenges = obj.optJSONObject("challenges") ?: return
        val once = challenges.optString("once")
        if (id.isBlank() || once.isBlank()) return

        val expires = obj.optLong("expires", System.currentTimeMillis() + 120_000L)
        if (expires <= System.currentTimeMillis()) return

        val detailArr = obj.optJSONArray("detail")
        val detail = buildList {
            if (detailArr != null) {
                for (i in 0 until detailArr.length()) {
                    val line = detailArr.optString(i)
                    if (line.isNotBlank()) add(line)
                }
            }
        }
        val ttl = if (obj.isNull("ttlSeconds")) null else obj.optInt("ttlSeconds")
        val session = challenges.optString("session").takeIf { it.isNotBlank() }

        val approval = PendingApproval(
            id = id,
            macId = mac.id,
            hostName = obj.optString("hostName").ifBlank { mac.hostName },
            rpId = mac.rpId,
            action = obj.optString("action", "run"),
            summary = obj.optString("summary", "Approve hush request"),
            detail = detail,
            code = obj.optString("code", "----"),
            ttlSeconds = ttl,
            expiresAtMs = expires,
            challengeOnce = once,
            challengeSession = session,
        )

        val newlyAdded = ApprovalBus.addPending(approval)
        if (newlyAdded) {
            triggerInstantFingerprintPrompt(approval)
        }
    }

    private fun handleResolvedEvent(rawJson: String) {
        val obj = runCatching { JSONObject(rawJson) }.getOrNull() ?: return
        val id = obj.optString("id")
        if (id.isBlank()) return
        ApprovalBus.removePending(id)
        cancelApprovalNotification(this, id)
    }

    private fun triggerInstantFingerprintPrompt(approval: PendingApproval) {
        pulseWakeAndVibrate()

        val approvalIntent = Intent(this, ApprovalActivity::class.java).apply {
            action = "dev.tryhush.app.APPROVE_${approval.id}"
            putExtra(ApprovalActivity.EXTRA_APPROVAL_ID, approval.id)
            addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP or
                    Intent.FLAG_ACTIVITY_CLEAR_TOP or
                    Intent.FLAG_ACTIVITY_NO_USER_ACTION,
            )
        }
        val fullScreenPi = PendingIntent.getActivity(
            this,
            approval.id.hashCode(),
            approvalIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val denyIntent = Intent(this, ApprovalActionReceiver::class.java).apply {
            action = ApprovalActionReceiver.ACTION_DENY
            putExtra(ApprovalActivity.EXTRA_APPROVAL_ID, approval.id)
        }
        val denyPi = PendingIntent.getBroadcast(
            this,
            approval.id.hashCode() xor 0x5A5A,
            denyIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val bodyText = buildString {
            append(approval.summary)
            val secretsLine = approval.detail.firstOrNull {
                it.startsWith("Injects:") || it.startsWith("Sends:") || it.startsWith("Using sets:")
            }
            if (secretsLine != null) {
                append("\n")
                append(secretsLine)
            }
        }

        val notif = NotificationCompat.Builder(this, HushApp.CHANNEL_APPROVALS)
            .setSmallIcon(R.drawable.ic_hush_notif)
            .setContentTitle("Hush [${approval.code}] · ${approval.hostName}")
            .setContentText(approval.summary)
            .setStyle(NotificationCompat.BigTextStyle().bigText(bodyText))
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setAutoCancel(true)
            .setOngoing(true)
            .setTimeoutAfter((approval.expiresAtMs - System.currentTimeMillis()).coerceIn(5_000L, 180_000L))
            .setContentIntent(fullScreenPi)
            .setFullScreenIntent(fullScreenPi, true)
            .addAction(0, "Approve", fullScreenPi)
            .addAction(0, "Deny", denyPi)
            .build()

        val nm = getSystemService(NotificationManager::class.java)
        nm?.notify(notifIdForApproval(approval.id), notif)

        // If Hush is in foreground OR "Appear on top" overlay permission is granted,
        // launch ApprovalActivity immediately so BiometricPrompt pops up even over other apps!
        val canLaunchDirectly = ApprovalBus.isAppForeground || Settings.canDrawOverlays(this)
        if (canLaunchDirectly) {
            runCatching { startActivity(approvalIntent) }
        }
    }

    private fun pulseWakeAndVibrate() {
        runCatching {
            val pm = getSystemService(PowerManager::class.java)
            @Suppress("DEPRECATION")
            val wl = pm?.newWakeLock(
                PowerManager.PARTIAL_WAKE_LOCK or PowerManager.ACQUIRE_CAUSES_WAKEUP,
                "hush:approval-wakeup",
            )
            wl?.acquire(4_000L)
        }
        runCatching {
            val effect = VibrationEffect.createWaveform(longArrayOf(0, 50, 60, 80), -1)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val vm = getSystemService(VibratorManager::class.java)
                vm?.defaultVibrator?.vibrate(effect)
            } else {
                @Suppress("DEPRECATION")
                val v = getSystemService(Vibrator::class.java)
                v?.vibrate(effect)
            }
        }
    }

    private suspend fun refreshAllStatuses() {
        val macs = HushApp.instance.macStore.list()
        for (mac in macs) {
            refreshSingleStatus(mac.id)
        }
    }

    private suspend fun refreshSingleStatus(macId: String) {
        val mac = HushApp.instance.macStore.find(macId) ?: return
        runCatching {
            val (status, discovered) = HushApiClient.fetchStatus(mac)
            if (status.activeUrl != null) {
                HushApp.instance.macStore.updateUrls(mac.id, status.activeUrl, discovered)
                ApprovalBus.setPairedMacs(HushApp.instance.macStore.list())
            }
            ApprovalBus.updateStatus(status)
        }
    }

    private fun updateServiceNotification() {
        val macs = HushApp.instance.macStore.list()
        val statuses = ApprovalBus.statuses.value
        val live = macs.filter { statuses[it.id]?.connected == true }
        val text = when {
            macs.isEmpty() -> "No paired Macs"
            live.size == macs.size -> {
                val names = live.joinToString(", ") { it.hostName }
                val via = statuses[live.first().id]?.viaLabel ?: "Live"
                "Instant approvals ready · $names ($via)"
            }
            live.isNotEmpty() -> "${live.size}/${macs.size} Macs live · ${live.first().hostName}"
            else -> "Reconnecting to ${macs.first().hostName}…"
        }
        val nm = getSystemService(NotificationManager::class.java)
        nm?.notify(NOTIF_ID_SERVICE, buildServiceNotification(text))
    }

    private fun buildServiceNotification(text: String): Notification {
        val openPi = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, HushApp.CHANNEL_SERVICE)
            .setSmallIcon(R.drawable.ic_hush_notif)
            .setContentTitle("Hush")
            .setContentText(text)
            .setOngoing(true)
            .setSilent(true)
            .setContentIntent(openPi)
            .build()
    }

    private fun registerNetworkWatcher() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                // Immediately retry any Mac that is currently offline when Wi-Fi or Tailscale connects.
                val macs = HushApp.instance.macStore.list()
                val statuses = ApprovalBus.statuses.value
                for (mac in macs) {
                    if (statuses[mac.id]?.connected != true && statuses[mac.id]?.unpaired != true) {
                        workers[mac.id]?.cancel()
                        workers[mac.id] = scope.launch { runSseLoop(mac.id) }
                    }
                }
            }
        }
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
            .build()
        runCatching {
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        }
    }

    private fun unregisterNetworkWatcher() {
        val cb = networkCallback ?: return
        networkCallback = null
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        runCatching { cm.unregisterNetworkCallback(cb) }
    }

    companion object {
        const val ACTION_RELOAD = "dev.tryhush.app.ACTION_RELOAD"
        const val ACTION_REFRESH = "dev.tryhush.app.ACTION_REFRESH"
        const val ACTION_STOP = "dev.tryhush.app.ACTION_STOP"
        private const val NOTIF_ID_SERVICE = 1001

        fun notifIdForApproval(approvalId: String): Int = 2000 + (approvalId.hashCode() and 0x7FFF)

        fun cancelApprovalNotification(context: Context, approvalId: String) {
            val nm = context.getSystemService(NotificationManager::class.java)
            nm?.cancel(notifIdForApproval(approvalId))
        }

        fun ensureStarted(context: Context, action: String = ACTION_RELOAD) {
            val intent = Intent(context, HushMeshService::class.java).setAction(action)
            runCatching { ContextCompat.startForegroundService(context, intent) }
        }

        fun stop(context: Context) {
            val intent = Intent(context, HushMeshService::class.java).setAction(ACTION_STOP)
            runCatching { context.startService(intent) }
        }
    }
}
