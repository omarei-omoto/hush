package dev.tryhush.app.service

import dev.tryhush.app.data.MacLiveStatus
import dev.tryhush.app.data.PairedMac
import dev.tryhush.app.data.PendingApproval
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

object ApprovalBus {

    private val _pairedMacs = MutableStateFlow<List<PairedMac>>(emptyList())
    val pairedMacs: StateFlow<List<PairedMac>> = _pairedMacs.asStateFlow()

    private val _statuses = MutableStateFlow<Map<String, MacLiveStatus>>(emptyMap())
    val statuses: StateFlow<Map<String, MacLiveStatus>> = _statuses.asStateFlow()

    private val _pending = MutableStateFlow<List<PendingApproval>>(emptyList())
    val pending: StateFlow<List<PendingApproval>> = _pending.asStateFlow()

    @Volatile
    var isAppForeground: Boolean = false

    fun setPairedMacs(list: List<PairedMac>) {
        _pairedMacs.value = list
        val ids = list.map { it.id }.toSet()
        _statuses.update { map -> map.filterKeys { it in ids } }
        _pending.update { items -> items.filter { it.macId in ids } }
    }

    fun updateStatus(status: MacLiveStatus) {
        _statuses.update { it + (status.macId to status) }
    }

    fun markConnection(mac: PairedMac, connected: Boolean, viaLabel: String, activeUrl: String?, error: String? = null, unpaired: Boolean = false) {
        _statuses.update { map ->
            val prev = map[mac.id]
            val next = (prev ?: MacLiveStatus(
                macId = mac.id,
                hostName = mac.hostName,
                connected = connected,
                viaLabel = viaLabel,
                activeUrl = activeUrl,
            )).copy(
                hostName = mac.hostName,
                connected = connected,
                viaLabel = viaLabel,
                activeUrl = activeUrl ?: prev?.activeUrl,
                lastError = error,
                unpaired = unpaired,
                updatedAtMs = System.currentTimeMillis(),
            )
            map + (mac.id to next)
        }
    }

    fun addPending(approval: PendingApproval): Boolean {
        var added = false
        _pending.update { list ->
            if (list.any { it.id == approval.id }) {
                list
            } else {
                added = true
                list + approval
            }
        }
        return added
    }

    fun removePending(approvalId: String) {
        _pending.update { list -> list.filterNot { it.id == approvalId } }
    }

    fun findPending(approvalId: String): PendingApproval? =
        _pending.value.firstOrNull { it.id == approvalId }

    fun nextPending(): PendingApproval? {
        val now = System.currentTimeMillis()
        return _pending.value.firstOrNull { it.expiresAtMs > now }
    }
}
