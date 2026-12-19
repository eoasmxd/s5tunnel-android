package cn.eoas.mxd.s5tunnel

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.view.View
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import cn.eoas.mxd.s5tunnel.databinding.ActivityMainBinding
import cn.eoas.mxd.s5tunnel.databinding.DialogServerEditBinding
import cn.eoas.mxd.s5tunnel.databinding.ItemServerBinding
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import s5core.S5core

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var configStore: ConfigStore
    private val servers = mutableListOf<ServerConfig>()
    private var latestSnapshot = TunnelState.current()
    private var serverEditDialog: AlertDialog? = null
    private var advancedExpanded = false
    private var defaultToggleBgTint: ColorStateList? = null
    private var defaultToggleTextColors: ColorStateList? = null

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ ->
        prepareAndStartVpn()
    }

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startVpnService()
        } else {
            Log.w(TAG, "VPN permission denied by user")
            TunnelState.update(false, StatusCode.ERR_VPN_PERMISSION)
        }
    }

    private val stateListener = TunnelState.Listener { snapshot ->
        renderState(snapshot)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        applySystemInsets()

        defaultToggleBgTint = binding.btnToggle.backgroundTintList
        defaultToggleTextColors = binding.btnToggle.textColors

        configStore = ConfigStore(this)
        val saved = configStore.load()
        servers.clear()
        servers.addAll(saved.servers)
        binding.etLocalRules.setText(saved.localRules)
        binding.etCustomDns.setText(saved.customDns)
        binding.etFailThreshold.setText(saved.failThreshold.toString())
        binding.etProbeInterval.setText(saved.probeInterval)
        binding.switchForceCustomDns.isChecked = saved.forceCustomDns

        binding.tvVersion.text = getString(R.string.version_only, BuildConfig.VERSION_NAME)

        binding.btnAddServer.setOnClickListener {
            showServerEditDialog(null)
        }

        binding.layoutAdvancedHeader.setOnClickListener {
            setAdvancedExpanded(!advancedExpanded)
        }

        binding.btnToggle.setOnClickListener {
            if (TunnelState.current().running) {
                stopVpnService()
            } else {
                handleConnectClick()
            }
        }

        renderServerList()
        handleAutoConnect(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleAutoConnect(intent)
    }

    override fun onStart() {
        super.onStart()
        syncTunnelState()
        TunnelState.addListener(stateListener)
    }

    override fun onStop() {
        TunnelState.removeListener(stateListener)
        super.onStop()
    }

    override fun onDestroy() {
        serverEditDialog?.dismiss()
        serverEditDialog = null
        super.onDestroy()
    }

    // 适配 Android 15 强制 Edge-to-Edge 安全区域，避免状态栏、导航栏与软键盘遮挡内容
    // Apply Android 15 Edge-to-Edge system bar and IME safe-area padding
    private fun applySystemInsets() {
        val baseLeft = binding.contentContainer.paddingLeft
        val baseTop = binding.contentContainer.paddingTop
        val baseRight = binding.contentContainer.paddingRight
        val baseBottom = binding.contentContainer.paddingBottom

        ViewCompat.setOnApplyWindowInsetsListener(binding.contentContainer) { view, windowInsets ->
            val insets = windowInsets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.ime()
            )
            view.setPadding(
                baseLeft + insets.left,
                baseTop + insets.top,
                baseRight + insets.right,
                baseBottom + insets.bottom
            )
            windowInsets
        }
    }

    private fun setAdvancedExpanded(expanded: Boolean) {
        advancedExpanded = expanded
        binding.layoutAdvancedContent.visibility = if (expanded) View.VISIBLE else View.GONE
        binding.ivAdvancedArrow.rotation = if (expanded) 180f else 0f
    }

    private fun handleAutoConnect(launchIntent: Intent?) {
        if (launchIntent == null || !launchIntent.getBooleanExtra(EXTRA_AUTO_CONNECT, false)) {
            return
        }
        launchIntent.removeExtra(EXTRA_AUTO_CONNECT)
        if (!TunnelState.current().running) {
            handleConnectClick()
        }
    }

    private fun syncTunnelState() {
        val coreRunning = try {
            S5core.isRunning()
        } catch (e: Throwable) {
            Log.w(TAG, "Failed to query s5core running state", e)
            false
        }
        val current = TunnelState.current()
        if (!coreRunning && current.running && current.statusCode != StatusCode.STARTING) {
            TunnelState.update(false, StatusCode.STOPPED)
        } else if (coreRunning && current.running && current.statusCode != StatusCode.STARTING && current.serverStatuses.isEmpty()) {
            val serverStatuses = try {
                TunnelState.parseServerStatuses(S5core.getServerStatusesJson())
            } catch (_: Throwable) {
                emptyList()
            }
            TunnelState.updateServerStatusesIfEmpty(serverStatuses)
        }
    }

    private fun showServerEditDialog(existing: ServerConfig?) {
        if (latestSnapshot.running) {
            return
        }
        val dialogBinding = DialogServerEditBinding.inflate(layoutInflater)
        if (existing != null) {
            dialogBinding.etDialogName.setText(existing.name)
            dialogBinding.etDialogServerAddr.setText(existing.serverAddr)
            dialogBinding.etDialogServerPort.setText(existing.serverPort.toString())
            dialogBinding.etDialogServerSni.setText(existing.serverSni)
            dialogBinding.etDialogToken.setText(existing.token)
            dialogBinding.switchDialogTlsVerify.isChecked = existing.tlsVerify
        } else {
            dialogBinding.etDialogServerPort.setText(ConfigStore.DEFAULT_SERVER_PORT.toString())
        }

        val builder = MaterialAlertDialogBuilder(this)
            .setTitle(if (existing == null) R.string.dialog_add_server_title else R.string.dialog_edit_server_title)
            .setView(dialogBinding.root)
            .setPositiveButton(R.string.action_save, null)
            .setNegativeButton(R.string.action_cancel, null)

        if (existing != null) {
            builder.setNeutralButton(R.string.action_delete) { _, _ ->
                if (latestSnapshot.running) {
                    return@setNeutralButton
                }
                servers.removeAll { it.id == existing.id }
                configStore.saveServers(servers.toList())
                renderServerList()
            }
        }

        val dialog = builder.create()
        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                if (latestSnapshot.running) {
                    dialog.dismiss()
                    return@setOnClickListener
                }
                dialogBinding.tilDialogName.error = null
                dialogBinding.tilDialogServerAddr.error = null
                dialogBinding.tilDialogServerPort.error = null
                dialogBinding.tilDialogServerSni.error = null

                val rawName = dialogBinding.etDialogName.text?.toString().orEmpty()
                val trimmedName = rawName.trim()
                if (!ConfigValidator.isValidServerName(trimmedName)) {
                    dialogBinding.tilDialogName.error = getString(R.string.error_server_name)
                    return@setOnClickListener
                }
                if (servers.any { it.id != existing?.id && it.name.trim() == trimmedName }) {
                    dialogBinding.tilDialogName.error = getString(R.string.error_duplicate_server_name)
                    return@setOnClickListener
                }

                val rawAddr = dialogBinding.etDialogServerAddr.text?.toString().orEmpty()
                val normalizedAddr = ConfigValidator.normalizeServerAddr(rawAddr)
                if (normalizedAddr == null) {
                    dialogBinding.tilDialogServerAddr.error = getString(R.string.error_server_addr)
                    return@setOnClickListener
                }

                val rawPort = dialogBinding.etDialogServerPort.text?.toString().orEmpty()
                val normalizedPort = ConfigValidator.normalizeServerPort(rawPort)
                if (normalizedPort == null) {
                    dialogBinding.tilDialogServerPort.error = getString(R.string.error_server_port)
                    return@setOnClickListener
                }

                val rawSni = dialogBinding.etDialogServerSni.text?.toString().orEmpty()
                val normalizedSni = ConfigValidator.normalizeServerSni(rawSni)
                if (normalizedSni == null) {
                    dialogBinding.tilDialogServerSni.error = getString(R.string.error_server_sni)
                    return@setOnClickListener
                }

                val updated = ServerConfig(
                    id = existing?.id ?: ServerConfig(
                        name = trimmedName,
                        serverAddr = normalizedAddr,
                        serverPort = normalizedPort
                    ).id,
                    enabled = existing?.enabled ?: true,
                    name = trimmedName,
                    serverAddr = normalizedAddr,
                    serverPort = normalizedPort,
                    serverSni = normalizedSni,
                    token = dialogBinding.etDialogToken.text?.toString().orEmpty(),
                    tlsVerify = dialogBinding.switchDialogTlsVerify.isChecked
                )

                if (existing == null) {
                    servers.add(updated)
                } else {
                    val index = servers.indexOfFirst { it.id == existing.id }
                    if (index >= 0) {
                        servers[index] = updated
                    } else {
                        servers.add(updated)
                    }
                }

                binding.tvServerListError.visibility = View.GONE
                configStore.saveServers(servers.toList())
                renderServerList()
                dialog.dismiss()
            }
        }
        serverEditDialog?.dismiss()
        serverEditDialog = dialog
        dialog.setOnDismissListener {
            if (serverEditDialog === dialog) {
                serverEditDialog = null
            }
        }
        dialog.show()
    }

    private fun renderServerList() {
        val editable = !latestSnapshot.running
        binding.btnAddServer.isEnabled = editable
        binding.tvEmptyServers.visibility = if (servers.isEmpty()) View.VISIBLE else View.GONE

        val statusByName = latestSnapshot.serverStatuses.associateBy { it.name }
        binding.layoutServerList.removeAllViews()

        val showMoveActions = editable && servers.size > 1
        for ((index, server) in servers.withIndex()) {
            val itemBinding = ItemServerBinding.inflate(layoutInflater, binding.layoutServerList, false)
            itemBinding.tvServerTitle.text = server.name

            val runtimeStatus = statusByName[server.name]
            val (dotColorRes, subtitle) = resolveServerDisplay(server, runtimeStatus)
            itemBinding.viewServerDot.backgroundTintList = ContextCompat.getColorStateList(this, dotColorRes)
            itemBinding.tvServerSubtitle.text = subtitle

            if (showMoveActions) {
                val canMoveUp = index > 0
                val canMoveDown = index < servers.lastIndex
                itemBinding.layoutMoveActions.visibility = View.VISIBLE
                itemBinding.btnMoveUp.isEnabled = canMoveUp
                itemBinding.btnMoveUp.alpha = if (canMoveUp) 1f else 0.3f
                itemBinding.btnMoveUp.setOnClickListener {
                    moveServer(index, index - 1)
                }
                itemBinding.btnMoveDown.isEnabled = canMoveDown
                itemBinding.btnMoveDown.alpha = if (canMoveDown) 1f else 0.3f
                itemBinding.btnMoveDown.setOnClickListener {
                    moveServer(index, index + 1)
                }
            } else {
                itemBinding.layoutMoveActions.visibility = View.GONE
            }

            itemBinding.switchServerEnabled.setOnCheckedChangeListener(null)
            itemBinding.switchServerEnabled.isChecked = server.enabled
            itemBinding.switchServerEnabled.isEnabled = editable
            itemBinding.switchServerEnabled.setOnCheckedChangeListener { _, isChecked ->
                val currentIndex = servers.indexOfFirst { it.id == server.id }
                if (currentIndex >= 0) {
                    servers[currentIndex] = servers[currentIndex].copy(enabled = isChecked)
                    binding.tvServerListError.visibility = View.GONE
                    configStore.saveServers(servers.toList())
                    renderServerList()
                }
            }

            itemBinding.root.isEnabled = editable
            itemBinding.root.isClickable = editable
            if (editable) {
                itemBinding.root.setOnClickListener {
                    showServerEditDialog(server)
                }
            } else {
                itemBinding.root.setOnClickListener(null)
            }

            binding.layoutServerList.addView(itemBinding.root)
        }
    }

    private fun moveServer(fromIndex: Int, toIndex: Int) {
        if (latestSnapshot.running || fromIndex !in servers.indices || toIndex !in servers.indices || fromIndex == toIndex) {
            return
        }
        val item = servers.removeAt(fromIndex)
        servers.add(toIndex, item)
        configStore.saveServers(servers.toList())
        renderServerList()
    }

    private fun resolveServerDisplay(
        server: ServerConfig,
        runtimeStatus: ServerRuntimeStatus?
    ): Pair<Int, String> {
        val displayEndpoint = server.endpoint()
        if (!server.enabled || runtimeStatus == null) {
            return R.color.status_stopped to displayEndpoint
        }
        if (runtimeStatus.alive) {
            val text = "$displayEndpoint · ${getString(R.string.server_status_online)}"
            return R.color.status_connected to text
        }
        if (!runtimeStatus.probed) {
            val text = "$displayEndpoint · ${getString(R.string.server_status_checking)}"
            return R.color.status_connecting to text
        }
        val errorText = resolveRuntimeErrorShort(runtimeStatus.errorCode).ifEmpty { getString(R.string.server_status_offline) }
        return R.color.status_error to "$displayEndpoint · $errorText"
    }

    private fun resolveRuntimeErrorShort(errorCode: String): String {
        return when (errorCode) {
            "err_auth" -> getString(R.string.err_auth_short)
            "err_cert" -> getString(R.string.err_cert_short)
            "err_tls" -> getString(R.string.err_tls_short)
            "err_timeout" -> getString(R.string.err_timeout_short)
            "err_connect" -> getString(R.string.err_connect_short)
            else -> ""
        }
    }

    private fun handleConnectClick() {
        binding.tvServerListError.visibility = View.GONE
        binding.tilLocalRules.error = null
        binding.tilCustomDns.error = null
        binding.tilFailThreshold.error = null
        binding.tilProbeInterval.error = null

        val enabledServers = servers.filter { it.enabled }
        if (enabledServers.isEmpty()) {
            binding.tvServerListError.text = getString(R.string.error_no_servers)
            binding.tvServerListError.visibility = View.VISIBLE
            return
        }

        val failThreshold = ConfigValidator.normalizeFailThreshold(binding.etFailThreshold.text?.toString().orEmpty())
        if (failThreshold == null) {
            setAdvancedExpanded(true)
            binding.tilFailThreshold.error = getString(R.string.error_fail_threshold)
            return
        }

        val probeInterval = ConfigValidator.normalizeProbeInterval(binding.etProbeInterval.text?.toString().orEmpty())
        if (probeInterval == null) {
            setAdvancedExpanded(true)
            binding.tilProbeInterval.error = getString(R.string.error_probe_interval)
            return
        }

        val forceCustomDns = binding.switchForceCustomDns.isChecked
        val rawCustomDns = binding.etCustomDns.text?.toString().orEmpty()
        val normalizedCustomDns = ConfigValidator.normalizeDnsServers(rawCustomDns)
        if (normalizedCustomDns == null || (forceCustomDns && normalizedCustomDns.isEmpty())) {
            setAdvancedExpanded(true)
            binding.tilCustomDns.error = getString(R.string.error_custom_dns)
            return
        }

        val config = TunnelConfig(
            servers = servers.toList(),
            localRules = binding.etLocalRules.text?.toString().orEmpty(),
            customDns = normalizedCustomDns,
            forceCustomDns = forceCustomDns,
            failThreshold = failThreshold,
            probeInterval = probeInterval
        )
        configStore.save(config)
        binding.etFailThreshold.setText(failThreshold.toString())
        binding.etProbeInterval.setText(probeInterval)
        binding.etCustomDns.setText(normalizedCustomDns)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            return
        }

        prepareAndStartVpn()
    }

    private fun prepareAndStartVpn() {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
            return
        }
        startVpnService()
    }

    private fun startVpnService() {
        ContextCompat.startForegroundService(this, S5VpnService.startIntent(this))
    }

    private fun stopVpnService() {
        startService(S5VpnService.stopIntent(this))
    }

    private fun renderState(snapshot: TunnelState.Snapshot) {
        latestSnapshot = snapshot
        val editable = !snapshot.running
        if (!editable) {
            serverEditDialog?.dismiss()
        }
        binding.etLocalRules.isEnabled = editable
        binding.etCustomDns.isEnabled = editable
        binding.etFailThreshold.isEnabled = editable
        binding.etProbeInterval.isEnabled = editable
        binding.switchForceCustomDns.isEnabled = editable

        when {
            snapshot.statusCode == StatusCode.STARTING -> {
                binding.btnToggle.isEnabled = false
                binding.btnToggle.text = getString(R.string.action_connecting)
                binding.btnToggle.backgroundTintList = defaultToggleBgTint
                defaultToggleTextColors?.let { binding.btnToggle.setTextColor(it) }
            }
            snapshot.running -> {
                binding.btnToggle.isEnabled = true
                binding.btnToggle.text = getString(R.string.action_disconnect)
                binding.btnToggle.backgroundTintList = ContextCompat.getColorStateList(this, R.color.button_disconnect)
                binding.btnToggle.setTextColor(Color.WHITE)
            }
            else -> {
                binding.btnToggle.isEnabled = true
                binding.btnToggle.text = getString(R.string.action_connect)
                binding.btnToggle.backgroundTintList = defaultToggleBgTint
                defaultToggleTextColors?.let { binding.btnToggle.setTextColor(it) }
            }
        }

        if (snapshot.statusCode == StatusCode.ERR_INVALID_DNS ||
            snapshot.statusCode == StatusCode.ERR_LOCAL_RULES ||
            snapshot.statusCode == StatusCode.ERR_INVALID_CONFIG
        ) {
            setAdvancedExpanded(true)
        }

        val (title, detail, dotColorRes) = when (snapshot.statusCode) {
            StatusCode.STOPPED -> Triple(
                getString(R.string.status_stopped),
                "",
                R.color.status_stopped
            )
            StatusCode.STARTING -> Triple(
                getString(R.string.status_starting),
                "",
                R.color.status_connecting
            )
            StatusCode.RUNNING -> Triple(
                getString(R.string.status_running),
                getString(R.string.status_checking),
                R.color.status_connecting
            )
            StatusCode.CONNECTED -> {
                val connectedTitle = if (snapshot.serverStatuses.size > 1) {
                    val onlineCount = snapshot.serverStatuses.count { it.alive }
                    getString(R.string.status_connected_summary, onlineCount, snapshot.serverStatuses.size)
                } else {
                    getString(R.string.status_connected)
                }
                Triple(connectedTitle, "", R.color.status_connected)
            }
            StatusCode.ERR_AUTH -> Triple(
                getString(R.string.err_auth_short),
                getString(R.string.err_auth_detail),
                R.color.status_error
            )
            StatusCode.ERR_CERT -> Triple(
                getString(R.string.err_cert_short),
                getString(R.string.err_cert_detail),
                R.color.status_error
            )
            StatusCode.ERR_TLS -> Triple(
                getString(R.string.err_tls_short),
                getString(R.string.err_tls_detail),
                R.color.status_error
            )
            StatusCode.ERR_TIMEOUT -> Triple(
                getString(R.string.err_timeout_short),
                getString(R.string.err_timeout_detail),
                R.color.status_error
            )
            StatusCode.ERR_CONNECT -> Triple(
                getString(R.string.err_connect_short),
                getString(R.string.err_connect_detail),
                R.color.status_error
            )
            StatusCode.ERR_NO_SERVERS -> Triple(
                getString(R.string.status_error),
                getString(R.string.error_no_servers),
                R.color.status_error
            )
            StatusCode.ERR_INVALID_SERVER -> Triple(
                getString(R.string.status_error),
                getString(R.string.error_invalid_server_config),
                R.color.status_error
            )
            StatusCode.ERR_INVALID_CONFIG -> Triple(
                getString(R.string.status_error),
                getString(R.string.error_invalid_config),
                R.color.status_error
            )
            StatusCode.ERR_INVALID_DNS -> Triple(
                getString(R.string.status_error),
                getString(R.string.error_custom_dns),
                R.color.status_error
            )
            StatusCode.ERR_LOCAL_RULES -> Triple(
                getString(R.string.status_error),
                getString(R.string.error_local_rules),
                R.color.status_error
            )
            StatusCode.ERR_EMPTY_ROUTES -> Triple(
                getString(R.string.status_error),
                getString(R.string.error_empty_routes),
                R.color.status_error
            )
            StatusCode.ERR_VPN_PERMISSION -> Triple(
                getString(R.string.status_error),
                getString(R.string.error_vpn_permission),
                R.color.status_error
            )
            StatusCode.ERR_TUN_CREATE -> Triple(
                getString(R.string.status_error),
                getString(R.string.error_tun_create),
                R.color.status_error
            )
            StatusCode.ERR_CORE_START -> Triple(
                getString(R.string.status_error),
                getString(R.string.error_core_start),
                R.color.status_error
            )
        }

        binding.tvStatusTitle.text = title
        binding.viewStatusDot.backgroundTintList = ContextCompat.getColorStateList(this, dotColorRes)
        if (detail.isEmpty()) {
            binding.tvStatusDetail.visibility = View.GONE
            binding.tvStatusDetail.text = ""
        } else {
            binding.tvStatusDetail.visibility = View.VISIBLE
            binding.tvStatusDetail.text = detail
        }

        renderServerList()
    }

    companion object {
        private const val TAG = "MainActivity"
        const val EXTRA_AUTO_CONNECT = "cn.eoas.mxd.s5tunnel.extra.AUTO_CONNECT"
    }
}
