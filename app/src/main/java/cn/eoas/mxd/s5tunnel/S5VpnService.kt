package cn.eoas.mxd.s5tunnel

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import org.json.JSONArray
import org.json.JSONObject
import s5core.S5core
import s5core.StatusCallback
import java.net.Inet4Address
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

class S5VpnService : VpnService() {

    private val tunnelExecutor: ExecutorService = Executors.newSingleThreadExecutor()
    private lateinit var configStore: ConfigStore
    private lateinit var notificationManager: NotificationManager
    private lateinit var connectivityManager: ConnectivityManager

    @Volatile
    private var stopping = false
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    private val statusCallback = StatusCallback { running, message, serversJson ->
        if (!running) {
            if (!stopping) {
                publishState(false, StatusCode.STOPPED)
            }
            return@StatusCallback
        }

        val statusCode = mapCoreStatusCode(message, fallback = StatusCode.RUNNING)
        val serverStatuses = TunnelState.parseServerStatuses(serversJson)
        Log.i(TAG, "Core state changed: running=true status=${statusCode.name} servers=${serverStatuses.size}")
        publishState(true, statusCode, serverStatuses)
        notificationManager.notify(NOTIFICATION_ID, buildNotification(TunnelState.current()))
    }

    override fun onCreate() {
        super.onCreate()
        configStore = ConfigStore(this)
        notificationManager = getSystemService(NotificationManager::class.java)
        connectivityManager = getSystemService(ConnectivityManager::class.java)
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            Log.i(TAG, "Received stop command")
            tunnelExecutor.execute {
                stopTunnel()
            }
            return START_NOT_STICKY
        }

        Log.i(TAG, "Received start command")
        stopping = false
        publishState(true, StatusCode.STARTING)
        startForegroundCompat(buildNotification(TunnelState.current()))

        tunnelExecutor.execute {
            startTunnel()
        }
        return START_STICKY
    }

    override fun onRevoke() {
        Log.w(TAG, "VPN permission revoked by system")
        publishState(false, StatusCode.STOPPED)
        tunnelExecutor.execute {
            stopTunnel()
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        stopping = true
        unregisterNetworkCallback()
        S5core.stop()
        if (TunnelState.current().running) {
            publishState(false, StatusCode.STOPPED)
        }
        tunnelExecutor.shutdown()
        Log.i(TAG, "VPN service destroyed")
        super.onDestroy()
    }

    private fun startTunnel() {
        val config = configStore.load()
        val enabledServers = config.servers.filter { it.enabled }
        if (enabledServers.isEmpty()) {
            Log.e(TAG, "No enabled server configured")
            failStart(StatusCode.ERR_NO_SERVERS)
            return
        }

        val serverArray = JSONArray()
        val seenNames = HashSet<String>(enabledServers.size)
        for ((index, server) in enabledServers.withIndex()) {
            val trimmedName = server.name.trim()
            if (!ConfigValidator.isValidServerName(trimmedName) || !seenNames.add(trimmedName)) {
                Log.e(TAG, "Invalid or duplicate server name in stored config: ${server.name}")
                failStart(StatusCode.ERR_INVALID_SERVER)
                return
            }
            val normalizedAddr = ConfigValidator.normalizeServerAddr(server.serverAddr)
            if (normalizedAddr == null || server.serverPort !in 1..65535) {
                Log.e(TAG, "Invalid server addr or port in stored config: ${server.serverAddr}:${server.serverPort}")
                failStart(StatusCode.ERR_INVALID_SERVER)
                return
            }
            val normalizedSni = ConfigValidator.normalizeServerSni(server.serverSni)
            if (normalizedSni == null) {
                Log.e(TAG, "Invalid server SNI in stored config: ${server.serverSni}")
                failStart(StatusCode.ERR_INVALID_SERVER)
                return
            }
            serverArray.put(
                JSONObject()
                    .put("name", trimmedName)
                    .put("server_addr", normalizedAddr)
                    .put("server_port", server.serverPort)
                    .put("server_sni", normalizedSni)
                    .put("token", server.token)
                    .put("tls_verify", server.tlsVerify)
                    .put("priority", index)
            )
        }

        val normalizedProbeInterval = ConfigValidator.normalizeProbeInterval(config.probeInterval)
        if (config.failThreshold < 1 || normalizedProbeInterval == null) {
            Log.e(TAG, "Invalid health check config")
            failStart(StatusCode.ERR_INVALID_CONFIG)
            return
        }

        val customDns = ConfigValidator.normalizeDnsServers(config.customDns)
        if (customDns == null || (config.forceCustomDns && customDns.isEmpty())) {
            Log.e(TAG, "Invalid custom DNS configuration")
            failStart(StatusCode.ERR_INVALID_DNS)
            return
        }

        val configJson = JSONObject()
            .put("servers", serverArray)
            .put("local_rules", config.localRules)
            .put("fail_threshold", config.failThreshold)
            .put("probe_interval", normalizedProbeInterval)
            .toString()

        val plan = try {
            S5core.preparePlan(configJson)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to prepare tunnel route plan", e)
            failStart(StatusCode.ERR_CONNECT)
            return
        }

        val preparedServerStatuses = TunnelState.parseServerStatuses(plan.serversJson)
        if (plan.statusCode.isNotEmpty()) {
            val statusCode = mapCoreStatusCode(plan.statusCode, fallback = StatusCode.ERR_CONNECT)
            Log.e(TAG, "Prepare plan rejected: code=${plan.statusCode}")
            failStart(statusCode, preparedServerStatuses)
            return
        }

        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(TUN_MTU)
            .addAddress(TUN_LOCAL_ADDRESS, TUN_PREFIX_LENGTH)
            .setConfigureIntent(createMainActivityPendingIntent())

        for (cidr in splitRoutes(plan.routes)) {
            addCidrRoute(builder, cidr)
        }

        if (plan.enableDns) {
            builder.addDnsServer(plan.dnsServer)
            builder.addRoute(plan.dnsServer, 32)
            addCidrRoute(builder, plan.fakeIpCidr)
        }

        try {
            builder.addDisallowedApplication(packageName)
        } catch (e: Exception) {
            Log.w(TAG, "Failed to exclude self package from VPN routes", e)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        val tunInterface = try {
            builder.establish()
        } catch (e: Exception) {
            Log.e(TAG, "Failed to establish TUN interface", e)
            failStart(StatusCode.ERR_TUN_CREATE, preparedServerStatuses)
            return
        }

        if (tunInterface == null) {
            Log.e(TAG, "VpnService.Builder.establish returned null")
            failStart(StatusCode.ERR_VPN_PERMISSION, preparedServerStatuses)
            return
        }

        val upstreamDns = resolveUpstreamDns(customDns, config.forceCustomDns)

        // 将 TUN 文件描述符的单一所有权移交 Go 核心，此后 Kotlin 侧不得再关闭它。
        // Transfer sole ownership of the TUN file descriptor to Go core; Kotlin must not close it afterward.
        val tunFd = tunInterface.detachFd()
        try {
            S5core.start(tunFd, TUN_MTU, upstreamDns, statusCallback)
            if (plan.enableDns && !config.forceCustomDns) {
                registerNetworkCallback(customDns)
            }
            Log.i(
                TAG,
                "Tunnel started: servers=${enabledServers.size} enableDns=${plan.enableDns} forceCustomDns=${config.forceCustomDns}"
            )
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start s5core", e)
            failStart(StatusCode.ERR_CORE_START, preparedServerStatuses)
        }
    }

    private fun stopTunnel() {
        stopping = true
        unregisterNetworkCallback()
        S5core.stop()
        publishState(false, StatusCode.STOPPED)
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
        Log.i(TAG, "Tunnel stopped")
    }

    private fun failStart(code: StatusCode, serverStatuses: List<ServerRuntimeStatus> = emptyList()) {
        stopping = true
        unregisterNetworkCallback()
        S5core.stop()
        publishState(false, code, serverStatuses)
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun publishState(
        running: Boolean,
        statusCode: StatusCode,
        serverStatuses: List<ServerRuntimeStatus> = emptyList()
    ) {
        TunnelState.update(running, statusCode, serverStatuses)
        S5TileService.requestUpdate(this)
    }

    private fun resolveUpstreamDns(customDns: String, forceCustomDns: Boolean): String {
        if (forceCustomDns) {
            return customDns
        }
        val systemDns = querySystemIpv4Dns()
        return if (systemDns.isNotEmpty()) systemDns else customDns
    }

    private fun querySystemIpv4Dns(): String {
        val activeNetwork = connectivityManager.activeNetwork
        if (activeNetwork != null) {
            val capabilities = connectivityManager.getNetworkCapabilities(activeNetwork)
            if (capabilities != null && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                val dns = extractIpv4Dns(connectivityManager.getLinkProperties(activeNetwork))
                if (dns.isNotEmpty()) {
                    return dns
                }
            }
        }

        @Suppress("DEPRECATION")
        for (network in connectivityManager.allNetworks) {
            val capabilities = connectivityManager.getNetworkCapabilities(network) ?: continue
            if (!capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
                !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            ) {
                continue
            }
            val dns = extractIpv4Dns(connectivityManager.getLinkProperties(network))
            if (dns.isNotEmpty()) {
                return dns
            }
        }
        return ""
    }

    private fun extractIpv4Dns(linkProperties: LinkProperties?): String {
        if (linkProperties == null) {
            return ""
        }
        return linkProperties.dnsServers
            .filterIsInstance<Inet4Address>()
            .mapNotNull { it.hostAddress }
            .distinct()
            .joinToString(",")
    }

    private fun registerNetworkCallback(fallbackDns: String) {
        unregisterNetworkCallback()
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()

        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                refreshSystemDns(network, fallbackDns)
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                val dns = extractIpv4Dns(linkProperties).ifEmpty { fallbackDns }
                if (dns.isNotEmpty()) {
                    S5core.updateUpstreamDns(dns)
                }
            }
        }
        networkCallback = callback
        try {
            connectivityManager.registerNetworkCallback(request, callback)
        } catch (e: Exception) {
            Log.w(TAG, "Failed to register network callback", e)
            networkCallback = null
        }
    }

    private fun refreshSystemDns(network: Network, fallbackDns: String) {
        val dns = extractIpv4Dns(connectivityManager.getLinkProperties(network)).ifEmpty { fallbackDns }
        if (dns.isNotEmpty()) {
            S5core.updateUpstreamDns(dns)
        }
    }

    private fun unregisterNetworkCallback() {
        val callback = networkCallback ?: return
        networkCallback = null
        try {
            connectivityManager.unregisterNetworkCallback(callback)
        } catch (_: Exception) {
        }
    }

    private fun addCidrRoute(builder: Builder, cidr: String) {
        val parts = cidr.split('/')
        if (parts.size != 2) {
            return
        }
        val prefix = parts[1].toIntOrNull() ?: return
        builder.addRoute(parts[0], prefix)
    }

    private fun splitRoutes(csv: String): List<String> {
        if (csv.isBlank()) {
            return emptyList()
        }
        return csv.split(',').map { it.trim() }.filter { it.isNotEmpty() }
    }

    private fun mapCoreStatusCode(code: String, fallback: StatusCode): StatusCode {
        return when (code) {
            CORE_STATUS_OK -> StatusCode.CONNECTED
            CORE_STATUS_ERR_AUTH -> StatusCode.ERR_AUTH
            CORE_STATUS_ERR_CERT -> StatusCode.ERR_CERT
            CORE_STATUS_ERR_TLS -> StatusCode.ERR_TLS
            CORE_STATUS_ERR_TIMEOUT -> StatusCode.ERR_TIMEOUT
            CORE_STATUS_ERR_CONNECT -> StatusCode.ERR_CONNECT
            CORE_STATUS_ERR_INVALID_SERVER -> StatusCode.ERR_INVALID_SERVER
            CORE_STATUS_ERR_INVALID_CONFIG -> StatusCode.ERR_INVALID_CONFIG
            CORE_STATUS_ERR_LOCAL_RULES -> StatusCode.ERR_LOCAL_RULES
            CORE_STATUS_ERR_EMPTY_ROUTES -> StatusCode.ERR_EMPTY_ROUTES
            else -> fallback
        }
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceCompat.startForeground(
                this,
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun ensureNotificationChannel() {
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notification_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = getString(R.string.notification_channel_desc)
            setShowBadge(false)
        }
        notificationManager.createNotificationChannel(channel)
    }

    private fun buildNotification(snapshot: TunnelState.Snapshot): Notification {
        val statusText = when (snapshot.statusCode) {
            StatusCode.STARTING -> getString(R.string.status_starting)
            StatusCode.CONNECTED -> {
                if (snapshot.serverStatuses.size > 1) {
                    val onlineCount = snapshot.serverStatuses.count { it.alive }
                    getString(R.string.status_connected_summary, onlineCount, snapshot.serverStatuses.size)
                } else {
                    getString(R.string.status_connected)
                }
            }
            StatusCode.ERR_AUTH -> getString(R.string.err_auth_short)
            StatusCode.ERR_CERT -> getString(R.string.err_cert_short)
            StatusCode.ERR_TLS -> getString(R.string.err_tls_short)
            StatusCode.ERR_TIMEOUT -> getString(R.string.err_timeout_short)
            StatusCode.ERR_CONNECT -> getString(R.string.err_connect_short)
            else -> getString(R.string.status_running)
        }

        val stopIntent = PendingIntent.getService(
            this,
            REQUEST_STOP_CODE,
            stopIntent(this),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vpn_notification)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(statusText)
            .setContentIntent(createMainActivityPendingIntent())
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(0, getString(R.string.action_disconnect), stopIntent)
            .build()
    }

    private fun createMainActivityPendingIntent(): PendingIntent {
        val intent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        return PendingIntent.getActivity(
            this,
            REQUEST_OPEN_CODE,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
    }

    companion object {
        private const val TAG = "S5VpnService"

        const val ACTION_START = "cn.eoas.mxd.s5tunnel.action.START"
        const val ACTION_STOP = "cn.eoas.mxd.s5tunnel.action.STOP"

        private const val CORE_STATUS_OK = "ok"
        private const val CORE_STATUS_ERR_AUTH = "err_auth"
        private const val CORE_STATUS_ERR_CERT = "err_cert"
        private const val CORE_STATUS_ERR_TLS = "err_tls"
        private const val CORE_STATUS_ERR_TIMEOUT = "err_timeout"
        private const val CORE_STATUS_ERR_CONNECT = "err_connect"
        private const val CORE_STATUS_ERR_INVALID_SERVER = "err_invalid_server"
        private const val CORE_STATUS_ERR_INVALID_CONFIG = "err_invalid_config"
        private const val CORE_STATUS_ERR_LOCAL_RULES = "err_local_rules"
        private const val CORE_STATUS_ERR_EMPTY_ROUTES = "err_empty_routes"

        private const val CHANNEL_ID = "s5tunnel_vpn"
        private const val NOTIFICATION_ID = 1001
        private const val REQUEST_OPEN_CODE = 1
        private const val REQUEST_STOP_CODE = 2

        private const val TUN_MTU = 1500
        private const val TUN_LOCAL_ADDRESS = "10.254.0.2"
        private const val TUN_PREFIX_LENGTH = 30

        fun startIntent(context: Context): Intent {
            return Intent(context, S5VpnService::class.java).setAction(ACTION_START)
        }

        fun stopIntent(context: Context): Intent {
            return Intent(context, S5VpnService::class.java).setAction(ACTION_STOP)
        }
    }
}
