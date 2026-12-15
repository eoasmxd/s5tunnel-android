package cn.eoas.mxd.s5tunnel

import android.os.Handler
import android.os.Looper
import org.json.JSONArray
import java.util.concurrent.CopyOnWriteArraySet

enum class StatusCode {
    STOPPED,
    STARTING,
    RUNNING,
    CONNECTED,
    ERR_AUTH,
    ERR_CERT,
    ERR_TLS,
    ERR_TIMEOUT,
    ERR_CONNECT,
    ERR_NO_SERVERS,
    ERR_INVALID_SERVER,
    ERR_INVALID_CONFIG,
    ERR_INVALID_DNS,
    ERR_LOCAL_RULES,
    ERR_EMPTY_ROUTES,
    ERR_VPN_PERMISSION,
    ERR_TUN_CREATE,
    ERR_CORE_START
}

data class ServerRuntimeStatus(
    val name: String,
    val serverAddr: String,
    val alive: Boolean,
    val probed: Boolean,
    val errorCode: String
)

object TunnelState {

    data class Snapshot(
        val running: Boolean,
        val statusCode: StatusCode,
        val serverStatuses: List<ServerRuntimeStatus> = emptyList()
    )

    fun interface Listener {
        fun onChanged(snapshot: Snapshot)
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private val listeners = CopyOnWriteArraySet<Listener>()

    @Volatile
    private var snapshot = Snapshot(running = false, statusCode = StatusCode.STOPPED)

    fun current(): Snapshot = snapshot

    fun update(
        running: Boolean,
        statusCode: StatusCode,
        serverStatuses: List<ServerRuntimeStatus> = emptyList()
    ) {
        val next = Snapshot(running = running, statusCode = statusCode, serverStatuses = serverStatuses)
        synchronized(this) {
            snapshot = next
        }
        mainHandler.post {
            for (listener in listeners) {
                listener.onChanged(next)
            }
        }
    }

    fun updateServerStatusesIfEmpty(serverStatuses: List<ServerRuntimeStatus>) {
        if (serverStatuses.isEmpty()) {
            return
        }
        val next = synchronized(this) {
            val current = snapshot
            if (!current.running || current.statusCode == StatusCode.STARTING || current.serverStatuses.isNotEmpty()) {
                return
            }
            current.copy(serverStatuses = serverStatuses).also { snapshot = it }
        }
        mainHandler.post {
            for (listener in listeners) {
                listener.onChanged(next)
            }
        }
    }

    fun addListener(listener: Listener) {
        listeners.add(listener)
        val currentSnapshot = snapshot
        mainHandler.post {
            listener.onChanged(currentSnapshot)
        }
    }

    fun removeListener(listener: Listener) {
        listeners.remove(listener)
    }

    fun parseServerStatuses(rawJson: String?): List<ServerRuntimeStatus> {
        if (rawJson.isNullOrBlank()) {
            return emptyList()
        }
        return try {
            val jsonArray = JSONArray(rawJson)
            val statuses = ArrayList<ServerRuntimeStatus>(jsonArray.length())
            for (index in 0 until jsonArray.length()) {
                val statusJson = jsonArray.optJSONObject(index) ?: continue
                statuses.add(
                    ServerRuntimeStatus(
                        name = statusJson.optString("name"),
                        serverAddr = statusJson.optString("server_addr"),
                        alive = statusJson.optBoolean("alive", false),
                        probed = statusJson.optBoolean("probed", false),
                        errorCode = statusJson.optString("error_code", "")
                    )
                )
            }
            statuses
        } catch (_: Exception) {
            emptyList()
        }
    }
}
