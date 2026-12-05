package cn.eoas.mxd.s5tunnel

import android.os.Handler
import android.os.Looper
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
    ERR_INVALID_SERVER,
    ERR_INVALID_DNS,
    ERR_LOCAL_RULES,
    ERR_EMPTY_ROUTES,
    ERR_VPN_PERMISSION,
    ERR_TUN_CREATE,
    ERR_CORE_START
}

object TunnelState {

    data class Snapshot(
        val running: Boolean,
        val statusCode: StatusCode
    )

    fun interface Listener {
        fun onChanged(snapshot: Snapshot)
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private val listeners = CopyOnWriteArraySet<Listener>()

    @Volatile
    private var snapshot = Snapshot(running = false, statusCode = StatusCode.STOPPED)

    fun current(): Snapshot = snapshot

    fun update(running: Boolean, statusCode: StatusCode) {
        val next = Snapshot(running = running, statusCode = statusCode)
        snapshot = next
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
}
