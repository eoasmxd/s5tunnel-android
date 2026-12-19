package cn.eoas.mxd.s5tunnel

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.UUID

data class ServerConfig(
    val id: String = UUID.randomUUID().toString(),
    val enabled: Boolean = true,
    val name: String,
    val serverAddr: String,
    val serverPort: Int = ConfigStore.DEFAULT_SERVER_PORT,
    val serverSni: String = "",
    val token: String = "",
    val tlsVerify: Boolean = false
) {
    fun endpoint(): String = ConfigValidator.formatServerEndpoint(serverAddr, serverPort)
}

data class TunnelConfig(
    val servers: List<ServerConfig>,
    val localRules: String,
    val customDns: String,
    val forceCustomDns: Boolean,
    val failThreshold: Int,
    val probeInterval: String
)

object ConfigValidator {

    private const val MIN_PROBE_INTERVAL_SECONDS = 10L
    private const val MAX_PROBE_INTERVAL_SECONDS = 86400L
    private const val MAX_DOMAIN_LABEL_LENGTH = 63
    private val durationSegmentRegex = Regex("(\\d+)([smh])")

    fun isValidServerName(raw: String): Boolean {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            return false
        }
        return !trimmed.any { it.isWhitespace() || it == '/' || it == '[' || it == ']' }
    }

    fun normalizeFailThreshold(raw: String): Int? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            return ConfigStore.DEFAULT_FAIL_THRESHOLD
        }
        val value = trimmed.toIntOrNull() ?: return null
        return if (value >= 1) value else null
    }

    fun normalizeProbeInterval(raw: String): String? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            return ConfigStore.DEFAULT_PROBE_INTERVAL
        }
        val pureSeconds = trimmed.toLongOrNull()
        if (pureSeconds != null) {
            return if (pureSeconds in MIN_PROBE_INTERVAL_SECONDS..MAX_PROBE_INTERVAL_SECONDS) trimmed else null
        }

        var position = 0
        var totalSeconds = 0L
        while (position < trimmed.length) {
            val match = durationSegmentRegex.matchAt(trimmed, position) ?: return null
            val amount = match.groupValues[1].toLongOrNull() ?: return null
            val multiplier = when (match.groupValues[2]) {
                "s" -> 1L
                "m" -> 60L
                "h" -> 3600L
                else -> return null
            }
            if (amount > MAX_PROBE_INTERVAL_SECONDS / multiplier) {
                return null
            }
            totalSeconds += amount * multiplier
            if (totalSeconds > MAX_PROBE_INTERVAL_SECONDS) {
                return null
            }
            position = match.range.last + 1
        }
        return if (totalSeconds in MIN_PROBE_INTERVAL_SECONDS..MAX_PROBE_INTERVAL_SECONDS) trimmed else null
    }

    fun normalizeServerAddr(raw: String): String? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() }) {
            return null
        }
        if (trimmed.startsWith("[")) {
            if (!trimmed.endsWith("]")) {
                return null
            }
            val inner = trimmed.substring(1, trimmed.length - 1)
            return if (isValidIpv6Literal(inner)) inner else null
        }
        if (trimmed.contains(':')) {
            return if (isValidIpv6Literal(trimmed)) trimmed else null
        }
        return trimmed
    }

    fun normalizeServerPort(raw: String): Int? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            return ConfigStore.DEFAULT_SERVER_PORT
        }
        val port = trimmed.toIntOrNull() ?: return null
        return if (port in 1..65535) port else null
    }

    // normalizeServerSni 校验并归一化单个精确 SNI 主机名，禁止通配符与字面 IP。
    // normalizeServerSni validates and normalizes a single exact SNI hostname, rejecting wildcards and literal IPs.
    fun normalizeServerSni(raw: String): String? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            return ""
        }
        val normalized = trimmed.lowercase().removeSuffix(".")
        if (normalized.isEmpty() || normalized.any { it.isWhitespace() || it == ',' || it == '*' || it == ':' }) {
            return null
        }
        if (isValidIpv4Literal(normalized)) {
            return null
        }
        val labels = normalized.split('.')
        for (label in labels) {
            if (label.isEmpty() || label.length > MAX_DOMAIN_LABEL_LENGTH) {
                return null
            }
            if (label.first() == '-' || label.last() == '-') {
                return null
            }
            if (!label.all { it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' }) {
                return null
            }
        }
        return normalized
    }

    fun formatServerEndpoint(host: String, port: Int): String {
        val cleanHost = host.trim().removePrefix("[").removeSuffix("]")
        return if (cleanHost.contains(':')) "[$cleanHost]:$port" else "$cleanHost:$port"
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
        val servers = parseServers(prefs.getString(KEY_SERVERS_JSON, "[]") ?: "[]")
        val failThreshold = prefs.getInt(KEY_FAIL_THRESHOLD, DEFAULT_FAIL_THRESHOLD)
            .let { if (it >= 1) it else DEFAULT_FAIL_THRESHOLD }
        val probeInterval = prefs.getString(KEY_PROBE_INTERVAL, DEFAULT_PROBE_INTERVAL)
            ?.takeIf { ConfigValidator.normalizeProbeInterval(it) != null }
            ?: DEFAULT_PROBE_INTERVAL

        return TunnelConfig(
            servers = servers,
            localRules = prefs.getString(KEY_LOCAL_RULES, "") ?: "",
            customDns = prefs.getString(KEY_CUSTOM_DNS, DEFAULT_DNS) ?: DEFAULT_DNS,
            forceCustomDns = prefs.getBoolean(KEY_FORCE_CUSTOM_DNS, false),
            failThreshold = failThreshold,
            probeInterval = probeInterval
        )
    }

    fun save(config: TunnelConfig) {
        prefs.edit()
            .putString(KEY_SERVERS_JSON, encodeServersJson(config.servers))
            .putString(KEY_LOCAL_RULES, config.localRules.trim())
            .putString(KEY_CUSTOM_DNS, config.customDns.trim())
            .putBoolean(KEY_FORCE_CUSTOM_DNS, config.forceCustomDns)
            .putInt(KEY_FAIL_THRESHOLD, config.failThreshold.coerceAtLeast(1))
            .putString(KEY_PROBE_INTERVAL, config.probeInterval.trim().ifEmpty { DEFAULT_PROBE_INTERVAL })
            .apply()
    }

    fun saveServers(servers: List<ServerConfig>) {
        prefs.edit()
            .putString(KEY_SERVERS_JSON, encodeServersJson(servers))
            .apply()
    }

    private fun encodeServersJson(servers: List<ServerConfig>): String {
        val jsonArray = JSONArray()
        for (server in servers) {
            val serverJson = JSONObject()
                .put("id", server.id)
                .put("enabled", server.enabled)
                .put("name", server.name.trim())
                .put("server_addr", server.serverAddr.trim())
                .put("server_port", server.serverPort)
                .put("server_sni", server.serverSni.trim())
                .put("token", server.token)
                .put("tls_verify", server.tlsVerify)
            jsonArray.put(serverJson)
        }
        return jsonArray.toString()
    }

    private fun parseServers(rawJson: String): List<ServerConfig> {
        return try {
            val jsonArray = JSONArray(rawJson)
            val servers = ArrayList<ServerConfig>(jsonArray.length())
            for (index in 0 until jsonArray.length()) {
                val serverJson = jsonArray.optJSONObject(index) ?: continue
                val id = serverJson.optString("id").ifBlank { UUID.randomUUID().toString() }
                val name = serverJson.optString("name")
                val serverAddr = serverJson.optString("server_addr")
                val serverPort = serverJson.optInt("server_port", DEFAULT_SERVER_PORT)
                servers.add(
                    ServerConfig(
                        id = id,
                        enabled = serverJson.optBoolean("enabled", true),
                        name = name,
                        serverAddr = serverAddr,
                        serverPort = serverPort,
                        serverSni = serverJson.optString("server_sni"),
                        token = serverJson.optString("token"),
                        tlsVerify = serverJson.optBoolean("tls_verify", false)
                    )
                )
            }
            servers
        } catch (_: Exception) {
            emptyList()
        }
    }

    companion object {
        private const val PREFS_NAME = "s5tunnel_prefs"
        private const val KEY_SERVERS_JSON = "servers_json"
        private const val KEY_LOCAL_RULES = "local_rules"
        private const val KEY_CUSTOM_DNS = "custom_dns"
        private const val KEY_FORCE_CUSTOM_DNS = "force_custom_dns"
        private const val KEY_FAIL_THRESHOLD = "fail_threshold"
        private const val KEY_PROBE_INTERVAL = "probe_interval"
        const val DEFAULT_SERVER_PORT = 3017
        const val DEFAULT_DNS = "223.5.5.5, 8.8.8.8"
        const val DEFAULT_FAIL_THRESHOLD = 10
        const val DEFAULT_PROBE_INTERVAL = "5m"
    }
}
