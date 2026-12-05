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
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import cn.eoas.mxd.s5tunnel.databinding.ActivityMainBinding
import s5core.S5core

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var configStore: ConfigStore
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
        binding.etServerAddr.setText(saved.serverAddr)
        binding.etToken.setText(saved.token)
        binding.etLocalRules.setText(saved.localRules)
        binding.etCustomDns.setText(saved.customDns)
        binding.switchForceCustomDns.isChecked = saved.forceCustomDns
        binding.switchTlsVerify.isChecked = saved.tlsVerify

        val coreVersion = try {
            S5core.version()
        } catch (e: Throwable) {
            Log.w(TAG, "Failed to read s5core version", e)
            ""
        }
        binding.tvVersion.text = if (coreVersion.isNotEmpty()) {
            getString(R.string.version_with_core, BuildConfig.VERSION_NAME, coreVersion)
        } else {
            getString(R.string.version_only, BuildConfig.VERSION_NAME)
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
        }
    }

    private fun handleConnectClick() {
        binding.tilServerAddr.error = null
        binding.tilLocalRules.error = null
        binding.tilCustomDns.error = null

        val rawServerAddr = binding.etServerAddr.text?.toString().orEmpty()
        val normalizedServerAddr = ConfigValidator.normalizeServerAddr(rawServerAddr)
        if (normalizedServerAddr == null) {
            binding.tilServerAddr.error = getString(R.string.error_server_addr)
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
            serverAddr = normalizedServerAddr,
            token = binding.etToken.text?.toString().orEmpty(),
            localRules = binding.etLocalRules.text?.toString().orEmpty(),
            tlsVerify = binding.switchTlsVerify.isChecked,
            customDns = normalizedCustomDns,
            forceCustomDns = forceCustomDns
        )
        configStore.save(config)
        binding.etServerAddr.setText(normalizedServerAddr)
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
        val editable = !snapshot.running
        binding.etServerAddr.isEnabled = editable
        binding.etToken.isEnabled = editable
        binding.etLocalRules.isEnabled = editable
        binding.etCustomDns.isEnabled = editable
        binding.switchForceCustomDns.isEnabled = editable
        binding.switchTlsVerify.isEnabled = editable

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
            snapshot.statusCode == StatusCode.ERR_LOCAL_RULES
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
            StatusCode.CONNECTED -> Triple(
                getString(R.string.status_connected),
                "",
                R.color.status_connected
            )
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
            StatusCode.ERR_INVALID_SERVER -> Triple(
                getString(R.string.status_error),
                getString(R.string.error_server_addr),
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
    }

    companion object {
        private const val TAG = "MainActivity"
        const val EXTRA_AUTO_CONNECT = "cn.eoas.mxd.s5tunnel.extra.AUTO_CONNECT"
    }
}
