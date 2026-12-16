package dev.tryhush.app

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.media.AudioAttributes
import android.media.RingtoneManager
import dev.tryhush.app.data.PairedMacStore
import dev.tryhush.app.service.HushMeshService

class HushApp : Application() {

    lateinit var macStore: PairedMacStore
        private set

    override fun onCreate() {
        super.onCreate()
        instance = this
        macStore = PairedMacStore(this)
        createNotificationChannels()
        if (macStore.list().isNotEmpty()) {
            HushMeshService.ensureStarted(this)
        }
    }

    private fun createNotificationChannels() {
        val nm = getSystemService(NotificationManager::class.java) ?: return

        val bgChannel = NotificationChannel(
            CHANNEL_SERVICE,
            "Hush Background Link",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Keeps an instant encrypted approval link open to your Macs."
            setShowBadge(false)
        }

        val approvalChannel = NotificationChannel(
            CHANNEL_APPROVALS,
            "Instant Fingerprint Approvals",
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = "Full-screen instant fingerprint prompts when an AI agent requests a secret."
            enableVibration(true)
            vibrationPattern = longArrayOf(0, 60, 70, 90)
            lockscreenVisibility = android.app.Notification.VISIBILITY_PUBLIC
            setBypassDnd(true)
            val sound = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION)
            setSound(
                sound,
                AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_NOTIFICATION_EVENT)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                    .build(),
            )
        }

        nm.createNotificationChannel(bgChannel)
        nm.createNotificationChannel(approvalChannel)
    }

    companion object {
        const val CHANNEL_SERVICE = "hush_mesh_service"
        const val CHANNEL_APPROVALS = "hush_approvals_v1"

        @Volatile
        lateinit var instance: HushApp
            private set
    }
}
