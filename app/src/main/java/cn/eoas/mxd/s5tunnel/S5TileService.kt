package cn.eoas.mxd.s5tunnel

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log
import androidx.core.content.ContextCompat
import s5core.S5core

class S5TileService : TileService() {

    private val stateListener = TunnelState.Listener { snapshot ->
        updateTile(snapshot)
    }

    override fun onStartListening() {
        super.onStartListening()
        syncCoreState()
        TunnelState.addListener(stateListener)
    }

    override fun onStopListening() {
        TunnelState.removeListener(stateListener)
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        unlockAndRun {
            handleTileClick()
        }
    }

    private fun handleTileClick() {
        if (TunnelState.current().running) {
            Log.i(TAG, "Tile clicked: stopping tunnel")
            startService(S5VpnService.stopIntent(this))
            return
        }

        val config = ConfigStore(this).load()
        val enabledServers = config.servers.filter { it.enabled }
        val customDns = ConfigValidator.normalizeDnsServers(config.customDns)
        val probeIntervalValid = ConfigValidator.normalizeProbeInterval(config.probeInterval) != null
        val serversValid = enabledServers.isNotEmpty() &&
            hasValidUniqueServers(enabledServers)
        if (!serversValid || config.failThreshold < 1 || !probeIntervalValid || customDns == null || (config.forceCustomDns && customDns.isEmpty())) {
            Log.i(TAG, "Tile clicked: incomplete config, opening MainActivity")
            openMainActivity(autoConnect = false)
            return
        }

        if (VpnService.prepare(this) != null) {
            Log.i(TAG, "Tile clicked: VPN permission required, opening MainActivity")
            openMainActivity(autoConnect = true)
            return
        }

        Log.i(TAG, "Tile clicked: starting tunnel")
        ContextCompat.startForegroundService(this, S5VpnService.startIntent(this))
    }

    private fun syncCoreState() {
        val coreRunning = try {
            S5core.isRunning()
        } catch (e: Throwable) {
            Log.w(TAG, "Failed to query s5core running state", e)
            false
        }
        val current = TunnelState.current()
        if (!coreRunning && current.running && current.statusCode != StatusCode.STARTING) {
            TunnelState.update(false, StatusCode.STOPPED)
        }
    }

    private fun hasValidUniqueServers(servers: List<ServerConfig>): Boolean {
        val seenNames = HashSet<String>(servers.size)
        for (server in servers) {
            val trimmedName = server.name.trim()
            if (!ConfigValidator.isValidServerName(trimmedName) || !seenNames.add(trimmedName)) {
                return false
            }
            if (ConfigValidator.normalizeServerAddr(server.serverAddr) == null || server.serverPort !in 1..65535) {
                return false
            }
            if (ConfigValidator.normalizeServerSni(server.serverSni) == null) {
                return false
            }
        }
        return true
    }

    private fun openMainActivity(autoConnect: Boolean) {
        val intent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            if (autoConnect) {
                putExtra(MainActivity.EXTRA_AUTO_CONNECT, true)
            }
        }

        // Android 14+ 移除了 startActivityAndCollapse(Intent)，必须传入 PendingIntent。
        // Android 14+ removed startActivityAndCollapse(Intent) and requires a PendingIntent.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pendingIntent = PendingIntent.getActivity(
                this,
                REQUEST_OPEN_CODE,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            startActivityAndCollapse(pendingIntent)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }

    private fun updateTile(snapshot: TunnelState.Snapshot) {
        val tile = qsTile ?: return
        tile.icon = Icon.createWithResource(this, R.drawable.ic_vpn_notification)
        tile.label = getString(R.string.app_name)
        tile.state = if (snapshot.running) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.updateTile()
    }

    companion object {
        private const val TAG = "S5TileService"
        private const val REQUEST_OPEN_CODE = 10

        fun requestUpdate(context: Context) {
            try {
                requestListeningState(context, ComponentName(context, S5TileService::class.java))
            } catch (e: Exception) {
                Log.w(TAG, "Failed to request tile listening state", e)
            }
        }
    }
}

