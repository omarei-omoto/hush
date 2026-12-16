package dev.tryhush.app.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import dev.tryhush.app.HushApp
import dev.tryhush.app.net.HushApiClient
import dev.tryhush.app.ui.ApprovalActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

class ApprovalActionReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != ACTION_DENY) return
        val approvalId = intent.getStringExtra(ApprovalActivity.EXTRA_APPROVAL_ID) ?: return
        val approval = ApprovalBus.findPending(approvalId)
        ApprovalBus.removePending(approvalId)
        HushMeshService.cancelApprovalNotification(context, approvalId)
        if (approval == null) return
        val mac = HushApp.instance.macStore.find(approval.macId) ?: return

        val pendingResult = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                HushApiClient.respondApproval(mac, approval.id, "deny", null)
            } catch (_: Throwable) {
                // Best effort; server also times out safely.
            } finally {
                pendingResult.finish()
            }
        }
    }

    companion object {
        const val ACTION_DENY = "dev.tryhush.app.ACTION_DENY"
    }
}
