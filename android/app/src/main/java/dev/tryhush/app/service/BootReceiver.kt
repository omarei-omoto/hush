package dev.tryhush.app.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import dev.tryhush.app.HushApp

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (HushApp.instance.macStore.list().isNotEmpty()) {
            HushMeshService.ensureStarted(context)
        }
    }
}
