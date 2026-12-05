package cn.eoas.mxd.s5tunnel

import android.content.Context
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

data class TunnelConfig(
    val serverAddr: String,
    val token: String,
    val localRules: String,
    val tlsVerify: Boolean,
    val customDns: String,
    val forceCustomDns: Boolean
)

object ConfigValidator {

    fun normalizeServerAddr(raw: String): String? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            return null
        }

        val host: String
        val portStr: String
        if (trimmed.startsWith("[")) {
            val closeIdx = trimmed.indexOf(']')
            if (closeIdx <= 1 || closeIdx + 2 > trimmed.length || trimmed[closeIdx + 1] != ':') {
                return null
            }
            host = trimmed.substring(1, closeIdx)
            portStr = trimmed.substring(closeIdx + 2)
            if (!isValidIpv6Literal(host)) {
                return null
            }
            val port = portStr.toIntOrNull() ?: return null
            if (port !in 1..65535) {
                return null
            }
            return "[$host]:$port"
        }

        val colonIdx = trimmed.lastIndexOf(':')
        if (colonIdx <= 0 || colonIdx == trimmed.length - 1) {
            return null
        }
        host = trimmed.substring(0, colonIdx).trim()
        portStr = trimmed.substring(colonIdx + 1).trim()
        if (host.isEmpty() || host.contains(':') || host.any { it.isWhitespace() }) {
            return null
        }

        val port = portStr.toIntOrNull() ?: return null
        if (port !in 1..65535) {
            return null
        }
        return "$host:$port"
    }

    fun normalizeDnsServers(raw: String): String? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            return ""
        }

        val normalized = linkedSetOf<String>()
        val items = trimmed.split(',', ';', ' ', '\t', '\n', '\r')
        for (item in items) {
            val entry = item.trim()
            if (entry.isEmpty()) {
                continue
            }
            val parsed = normalizeSingleDnsServer(entry) ?: return null
            normalized.add(parsed)
        }
        return normalized.joinToString(", ")
    }

    private fun normalizeSingleDnsServer(rawServer: String): String? {
        val colonIdx = rawServer.indexOf(':')
        val ipPart: String
        val portPart: Int?
        if (colonIdx < 0) {
            ipPart = rawServer
            portPart = null
        } else {
            if (rawServer.indexOf(':', colonIdx + 1) >= 0) {
                return null
            }
            ipPart = rawServer.substring(0, colonIdx)
            val port = rawServer.substring(colonIdx + 1).toIntOrNull() ?: return null
            if (port !in 1..65535) {
                return null
            }
            portPart = port
        }

        if (!isValidIpv4Literal(ipPart)) {
            return null
        }
        return if (portPart == null) ipPart else "$ipPart:$portPart"
    }

    private fun isValidIpv4Literal(ip: String): Boolean {
        val parts = ip.split('.')
        if (parts.size != 4) {
            return false
        }
        for (part in parts) {
            if (part.isEmpty() || part.length > 3 || !part.all { it.isDigit() }) {
                return false
            }
            val value = part.toIntOrNull() ?: return false
            if (value !in 0..255) {
                return false
            }
        }
        return true
    }

    private fun isValidIpv6Literal(host: String): Boolean {
        if (!host.contains(':')) {
            return false
        }
        return try {
            val addr = InetAddress.getByName(host)
            addr is Inet6Address && addr !is Inet4Address
        } catch (_: Exception) {
            false
        }
    }
}

class ConfigStore(context: Context) {

    private val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun load(): TunnelConfig {
        return TunnelConfig(
            serverAddr = prefs.getString(KEY_SERVER_ADDR, "") ?: "",
            token = prefs.getString(KEY_TOKEN, "") ?: "",
            localRules = prefs.getString(KEY_LOCAL_RULES, "") ?: "",
            tlsVerify = prefs.getBoolean(KEY_TLS_VERIFY, false),
            customDns = prefs.getString(KEY_CUSTOM_DNS, DEFAULT_DNS) ?: DEFAULT_DNS,
            forceCustomDns = prefs.getBoolean(KEY_FORCE_CUSTOM_DNS, false)
        )
    }

    fun save(config: TunnelConfig) {
        prefs.edit()
            .putString(KEY_SERVER_ADDR, config.serverAddr.trim())
            .putString(KEY_TOKEN, config.token)
            .putString(KEY_LOCAL_RULES, config.localRules.trim())
            .putBoolean(KEY_TLS_VERIFY, config.tlsVerify)
            .putString(KEY_CUSTOM_DNS, config.customDns.trim())
            .putBoolean(KEY_FORCE_CUSTOM_DNS, config.forceCustomDns)
            .apply()
    }

    companion object {
        private const val PREFS_NAME = "s5tunnel_prefs"
        private const val KEY_SERVER_ADDR = "server_addr"
        private const val KEY_TOKEN = "token"
        private const val KEY_LOCAL_RULES = "local_rules"
        private const val KEY_TLS_VERIFY = "tls_verify"
        private const val KEY_CUSTOM_DNS = "custom_dns"
        private const val KEY_FORCE_CUSTOM_DNS = "force_custom_dns"
        const val DEFAULT_DNS = "223.5.5.5, 8.8.8.8"
    }
}
