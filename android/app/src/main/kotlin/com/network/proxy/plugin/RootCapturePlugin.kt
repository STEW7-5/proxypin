package com.network.proxy.plugin

import android.content.Context
import android.content.pm.PackageManager
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.util.Log
import com.network.proxy.RootCaptureForegroundService
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayOutputStream
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Root-based transparent traffic capture plugin using iptables REDIRECT (no VpnService).
 *
 * Common root capture problems addressed:
 * 1. Prevents proxy loops by excluding ProxyPin's own UID (`-m owner --uid-owner`).
 * 2. Bypasses loopback and private LAN subnets (127.0.0.0/8, 10/8, 172.16/12, 192.168/16, etc.).
 * 3. Uses isolated chains (`PROXYPIN_NAT`, `PROXYPIN_FILTER`, `PROXYPIN_FILTER6`) so other
 *    root tools / firewall rules are never wiped.
 * 4. Optional QUIC (UDP 443) rejection forces HTTP/3 apps to fall back to capturable TCP HTTPS.
 * 5. Optional IPv6 443 leak blocking prevents apps from bypassing IPv4 NAT capture.
 * 6. Resolves package allow/deny lists to Android UIDs.
 * 7. Optional global `http_proxy` fallback with backup & clean restore on stop.
 * 8. All `su` commands execute asynchronously with strict timeouts so UI never freezes.
 * 9. Crash-safe flag in SharedPreferences enables stale rule cleanup on restart.
 * 10. Provides standalone PARTIAL_WAKE_LOCK control for scripts/repeat (issue #1062).
 */
class RootCapturePlugin : AndroidFlutterPlugin(), MethodChannel.MethodCallHandler {
    private var appContext: Context? = null
    private var channel: MethodChannel? = null
    private val executor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())
    private var manualWakeLock: PowerManager.WakeLock? = null

    companion object {
        private const val TAG = "RootCapturePlugin"
        const val CHANNEL = "com.proxy/rootCapture"

        private const val PREFS_NAME = "proxypin_root_capture"
        private const val KEY_ACTIVE = "root_capture_active"
        private const val KEY_PREV_PROXY = "prev_global_http_proxy"
        private const val KEY_PREV_PROXY_HOST = "prev_global_http_proxy_host"
        private const val KEY_PREV_PROXY_PORT = "prev_global_http_proxy_port"
        private const val KEY_PREV_PROXY_EXCL = "prev_global_http_proxy_exclusion_list"
        private const val KEY_PROXY_TOUCHED = "http_proxy_touched"
        private const val KEY_LAST_SET_PORT = "last_set_http_proxy_port"

        private const val NAT_CHAIN = "PROXYPIN_NAT"
        private const val FILTER_CHAIN = "PROXYPIN_FILTER"
        private const val FILTER6_CHAIN = "PROXYPIN_FILTER6"

        private const val CMD_TIMEOUT_SECONDS = 10L

        @Volatile
        var isRunning: Boolean = false

        @Volatile
        var proxyPort: Int = 9099

        private val DEFAULT_REDIRECT_PORTS = listOf(80, 443, 8080, 8443, 8000, 8008, 8888, 9443, 4443, 3000, 5000)
        private val QUIC_PORTS = listOf(443, 8443)
    }

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        appContext = binding.applicationContext
        channel = MethodChannel(binding.binaryMessenger, CHANNEL).also {
            it.setMethodCallHandler(this)
        }
        // Crash-safe recovery: if previous process died while root capture was active or left a global proxy behind, clean it.
        val ctx = appContext
        if (ctx != null && !isRunning) {
            val prefs = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val wasActive = prefs.getBoolean(KEY_ACTIVE, false)
            val proxyTouched = prefs.getBoolean(KEY_PROXY_TOUCHED, false)
            if (wasActive || proxyTouched || prefs.contains(KEY_ACTIVE)) {
                executor.execute {
                    if (isRunning) return@execute
                    if (wasActive) {
                        cleanupRulesInternal()
                    }
                    if (proxyTouched) {
                        restoreHttpProxyIfTouched(ctx)
                    }
                    cleanupOrphanedLocalProxy(ctx, proxyPort)
                    if (wasActive) {
                        setPrefsActive(ctx, false)
                    }
                }
            }
        }
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel?.setMethodCallHandler(null)
        channel = null
        releaseManualWakeLock()
        executor.shutdownNow()
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "checkRoot" -> runAsync(result) { checkRootAccess() }
            "isRunning" -> runAsync(result) { checkActualRunning() }
            "startRootCapture" -> {
                val port = call.argument<Int>("proxyPort") ?: 9099
                val allowApps = call.argument<List<String>>("allowApps") ?: emptyList()
                val disallowApps = call.argument<List<String>>("disallowApps") ?: emptyList()
                val blockQuic = call.argument<Boolean>("blockQuic") ?: true
                val blockIpv6 = call.argument<Boolean>("blockIpv6") ?: true
                val captureLan = call.argument<Boolean>("captureLan") ?: false
                val setHttpProxyFallback = call.argument<Boolean>("setHttpProxyFallback") ?: false
                runAsync(result) {
                    startCapture(port, allowApps, disallowApps, blockQuic, blockIpv6, captureLan, setHttpProxyFallback)
                }
            }
            "stopRootCapture" -> runAsync(result) { stopCapture() }
            "cleanupStaleRules" -> runAsync(result) {
                cleanupRulesInternal()
                isRunning = false
                appContext?.let {
                    restoreHttpProxyIfTouched(it)
                    cleanupOrphanedLocalProxy(it, proxyPort)
                    setPrefsActive(it, false)
                    RootCaptureForegroundService.stop(it)
                }
                true
            }
            "getDiagnostics" -> runAsync(result) { buildDiagnostics() }
            "setWakeLock" -> {
                val enabled = call.argument<Boolean>("enabled") ?: false
                result.success(setManualWakeLock(enabled))
            }
            else -> result.notImplemented()
        }
    }

    private fun runAsync(result: MethodChannel.Result, block: () -> Any?) {
        executor.execute {
            try {
                val value = block()
                mainHandler.post { result.success(value) }
            } catch (e: Exception) {
                Log.e(TAG, "Root capture async call failed", e)
                mainHandler.post {
                    result.success(mapOf("success" to false, "message" to (e.message ?: "Unknown error")))
                }
            }
        }
    }

    private data class ShellResult(val exitCode: Int, val output: String)

    private fun execSu(script: String, timeoutSeconds: Long = CMD_TIMEOUT_SECONDS): ShellResult {
        var process: Process? = null
        return try {
            process = ProcessBuilder("su", "-c", script)
                .redirectErrorStream(true)
                .start()
            val outStream = ByteArrayOutputStream()
            val readerThread = Thread {
                try {
                    process!!.inputStream.copyTo(outStream)
                } catch (_: Exception) {
                }
            }
            readerThread.isDaemon = true
            readerThread.start()

            val finished = process.waitFor(timeoutSeconds, TimeUnit.SECONDS)
            if (!finished) {
                process.destroyForcibly()
                readerThread.join(500)
                return ShellResult(-1, "Command timed out after ${timeoutSeconds}s")
            }
            readerThread.join(1000)
            ShellResult(process.exitValue(), outStream.toString(Charsets.UTF_8.name()).trim())
        } catch (e: Exception) {
            try {
                process?.destroyForcibly()
            } catch (_: Exception) {
            }
            ShellResult(-1, e.message ?: "Failed to invoke su")
        }
    }

    private fun checkRootAccess(): Boolean {
        val res = execSu("id -u", 6)
        return res.exitCode == 0 && res.output.lines().any { it.trim() == "0" }
    }

    private fun resolveUids(context: Context, packages: List<String>): List<Int> {
        val targets = packages.filter { it.isNotBlank() && it != context.packageName }.toSet()
        if (targets.isEmpty()) return emptyList()
        val pm = context.packageManager
        val uids = LinkedHashSet<Int>()
        for (pkg in targets) {
            try {
                val info = pm.getApplicationInfo(pkg, 0)
                if (info.uid > 0) uids.add(info.uid)
            } catch (_: PackageManager.NameNotFoundException) {
            }
        }
        // Also resolve cloned / work-profile multi-user UIDs via root (#636)
        // Android 12-16 prints comma-separated UIDs across profiles: package:com.foo uid:10234,99910234
        val res = execSu("cmd package list packages -U --user all 2>/dev/null; pm list packages -U 2>/dev/null", 10)
        if (res.output.isNotBlank()) {
            val lineRegex = Regex("""package:([^\s]+)\s+uid:([\d,]+)""")
            for (line in res.output.lineSequence()) {
                val m = lineRegex.find(line) ?: continue
                val pkg = m.groupValues[1]
                if (pkg !in targets) continue
                for (rawUid in m.groupValues[2].split(',')) {
                    val uid = rawUid.toIntOrNull() ?: continue
                    if (uid > 0) uids.add(uid)
                }
            }
        } else if (res.exitCode != 0) {
            Log.w(TAG, "resolveUids root query failed (exit=${res.exitCode}): ${res.output}")
        }
        return uids.toList()
    }

    private val iptSetupShell = """
        IPT='iptables'
        if iptables -w 5 -n -L OUTPUT >/dev/null 2>&1; then
            IPT='iptables -w 5'
        elif command -v iptables-legacy >/dev/null 2>&1 && iptables-legacy -w 5 -n -L OUTPUT >/dev/null 2>&1; then
            IPT='iptables-legacy -w 5'
        elif command -v iptables-nft >/dev/null 2>&1 && iptables-nft -w 5 -n -L OUTPUT >/dev/null 2>&1; then
            IPT='iptables-nft -w 5'
        fi
        IP6T='ip6tables'
        if ip6tables -w 5 -n -L OUTPUT >/dev/null 2>&1; then
            IP6T='ip6tables -w 5'
        elif command -v ip6tables-legacy >/dev/null 2>&1 && ip6tables-legacy -w 5 -n -L OUTPUT >/dev/null 2>&1; then
            IP6T='ip6tables-legacy -w 5'
        elif command -v ip6tables-nft >/dev/null 2>&1 && ip6tables-nft -w 5 -n -L OUTPUT >/dev/null 2>&1; then
            IP6T='ip6tables-nft -w 5'
        fi
    """.trimIndent()

    private fun checkActualRunning(): Boolean {
        if (!isRunning) return false
        val res = execSu("$iptSetupShell\n\$IPT -t nat -C OUTPUT -j $NAT_CHAIN 2>/dev/null", 5)
        val active = res.exitCode == 0
        if (!active) isRunning = false
        return active
    }

    private fun startCapture(
        port: Int,
        allowApps: List<String>,
        disallowApps: List<String>,
        blockQuic: Boolean,
        blockIpv6: Boolean,
        captureLan: Boolean,
        setHttpProxyFallback: Boolean
    ): Map<String, Any> {
        val ctx = appContext ?: return mapOf("success" to false, "message" to "Context unavailable")

        if (!checkRootAccess()) {
            return mapOf(
                "success" to false,
                "message" to "Root access denied or su not found. Grant root in Magisk / KernelSU / APatch."
            )
        }

        // Clean any leftover rules first so enabling is completely idempotent.
        cleanupRulesInternal()

        val myUid = ctx.applicationInfo.uid
        val allowUids = resolveUids(ctx, allowApps)
        val disallowUids = if (allowUids.isEmpty()) resolveUids(ctx, disallowApps) else emptyList()
        if (allowApps.isNotEmpty() && allowUids.isEmpty()) {
            return mapOf(
                "success" to false,
                "message" to "Whitelist contains no installed apps in current/cloned profiles."
            )
        }

        val script = StringBuilder()
        script.appendLine(iptSetupShell)
        script.appendLine("\$IPT -t nat -N $NAT_CHAIN 2>/dev/null || \$IPT -t nat -F $NAT_CHAIN || exit 10")
        // Exclude ProxyPin itself (FAIL FAST if xt_owner missing -> prevents infinite proxy loop!)
        script.appendLine("\$IPT -t nat -A $NAT_CHAIN -m owner --uid-owner $myUid -j RETURN || exit 11")
        val bypassCidrs = mutableListOf("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4")
        if (!captureLan) {
            bypassCidrs.addAll(listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
        }
        for (cidr in bypassCidrs) {
            script.appendLine("\$IPT -t nat -A $NAT_CHAIN -d $cidr -j RETURN || exit 12")
        }

        val portArg = DEFAULT_REDIRECT_PORTS.joinToString(",")
        script.appendLine("USE_MP=0; \$IPT -t nat -C $NAT_CHAIN -p tcp -m multiport --dports $portArg -j RETURN 2>/dev/null; [ \$? -ne 2 ] && USE_MP=1")

        if (allowUids.isNotEmpty()) {
            for (uid in allowUids) {
                script.appendLine(
                    "if [ \"\$USE_MP\" = 1 ]; then " +
                    "\$IPT -t nat -A $NAT_CHAIN -p tcp -m multiport --dports $portArg -m owner --uid-owner $uid -j REDIRECT --to-ports $port || exit 13; " +
                    "else " +
                    DEFAULT_REDIRECT_PORTS.joinToString(" && ") { p ->
                        "\$IPT -t nat -A $NAT_CHAIN -p tcp --dport $p -m owner --uid-owner $uid -j REDIRECT --to-ports $port"
                    } + " || exit 13; fi"
                )
            }
        } else {
            for (uid in disallowUids) {
                script.appendLine("\$IPT -t nat -A $NAT_CHAIN -m owner --uid-owner $uid -j RETURN || exit 14")
            }
            script.appendLine(
                "if [ \"\$USE_MP\" = 1 ]; then " +
                "\$IPT -t nat -A $NAT_CHAIN -p tcp -m multiport --dports $portArg -j REDIRECT --to-ports $port || exit 15; " +
                "else " +
                DEFAULT_REDIRECT_PORTS.joinToString(" && ") { p ->
                    "\$IPT -t nat -A $NAT_CHAIN -p tcp --dport $p -j REDIRECT --to-ports $port"
                } + " || exit 15; fi"
            )
        }
        script.appendLine("\$IPT -t nat -I OUTPUT 1 -j $NAT_CHAIN || exit 16")

        // Optional QUIC (UDP 443,8443) rejection -> forces HTTP/3 apps to fall back to TCP HTTPS
        if (blockQuic) {
            script.appendLine("\$IPT -N $FILTER_CHAIN 2>/dev/null || \$IPT -F $FILTER_CHAIN")
            script.appendLine("\$IPT -A $FILTER_CHAIN -m owner --uid-owner $myUid -j RETURN || exit 13")
            if (allowUids.isNotEmpty()) {
                for (uid in allowUids) {
                    for (qp in QUIC_PORTS) {
                        script.appendLine("\$IPT -A $FILTER_CHAIN -p udp --dport $qp -m owner --uid-owner $uid -j REJECT --reject-with icmp-port-unreachable || \$IPT -A $FILTER_CHAIN -p udp --dport $qp -m owner --uid-owner $uid -j DROP")
                    }
                }
            } else {
                for (uid in disallowUids) {
                    script.appendLine("\$IPT -A $FILTER_CHAIN -m owner --uid-owner $uid -j RETURN")
                }
                for (qp in QUIC_PORTS) {
                    script.appendLine("\$IPT -A $FILTER_CHAIN -p udp --dport $qp -j REJECT --reject-with icmp-port-unreachable || \$IPT -A $FILTER_CHAIN -p udp --dport $qp -j DROP")
                }
            }
            script.appendLine("\$IPT -I OUTPUT 1 -j $FILTER_CHAIN || exit 17")
        }

        // Optional IPv6 leak guard so apps fall back to IPv4 captured path
        if (blockIpv6) {
            script.appendLine("if command -v ip6tables >/dev/null 2>&1; then")
            script.appendLine("  \$IP6T -N $FILTER6_CHAIN 2>/dev/null || \$IP6T -F $FILTER6_CHAIN")
            script.appendLine("  \$IP6T -A $FILTER6_CHAIN -m owner --uid-owner $myUid -j RETURN || exit 14")
            script.appendLine("  \$IP6T -A $FILTER6_CHAIN -d ::1/128 -j RETURN")
            script.appendLine("  \$IP6T -A $FILTER6_CHAIN -d fe80::/10 -j RETURN")
            script.appendLine("  \$IP6T -A $FILTER6_CHAIN -d fc00::/7 -j RETURN")
            if (allowUids.isNotEmpty()) {
                for (uid in allowUids) {
                    script.appendLine("  \$IP6T -A $FILTER6_CHAIN -p tcp --dport 80 -m owner --uid-owner $uid -j REJECT 2>/dev/null || \$IP6T -A $FILTER6_CHAIN -p tcp --dport 80 -m owner --uid-owner $uid -j DROP")
                    script.appendLine("  \$IP6T -A $FILTER6_CHAIN -p tcp --dport 443 -m owner --uid-owner $uid -j REJECT 2>/dev/null || \$IP6T -A $FILTER6_CHAIN -p tcp --dport 443 -m owner --uid-owner $uid -j DROP")
                    script.appendLine("  \$IP6T -A $FILTER6_CHAIN -p udp --dport 443 -m owner --uid-owner $uid -j REJECT 2>/dev/null || \$IP6T -A $FILTER6_CHAIN -p udp --dport 443 -m owner --uid-owner $uid -j DROP")
                }
            } else {
                for (uid in disallowUids) {
                    script.appendLine("  \$IP6T -A $FILTER6_CHAIN -m owner --uid-owner $uid -j RETURN")
                }
                script.appendLine("  \$IP6T -A $FILTER6_CHAIN -p tcp --dport 80 -j REJECT 2>/dev/null || \$IP6T -A $FILTER6_CHAIN -p tcp --dport 80 -j DROP")
                script.appendLine("  \$IP6T -A $FILTER6_CHAIN -p tcp --dport 443 -j REJECT 2>/dev/null || \$IP6T -A $FILTER6_CHAIN -p tcp --dport 443 -j DROP")
                script.appendLine("  \$IP6T -A $FILTER6_CHAIN -p udp --dport 443 -j REJECT 2>/dev/null || \$IP6T -A $FILTER6_CHAIN -p udp --dport 443 -j DROP")
            }
            script.appendLine("  \$IP6T -I OUTPUT 1 -j $FILTER6_CHAIN")
            script.appendLine("fi")
        }

        // Verify jump in OUTPUT, own-UID exclusion, AND NAT redirect rule
        script.appendLine("\$IPT -t nat -C OUTPUT -j $NAT_CHAIN && \$IPT -t nat -S $NAT_CHAIN | grep -q -- '--uid-owner $myUid' && \$IPT -t nat -S $NAT_CHAIN | grep -q REDIRECT || exit 19")

        val timeout = (15L + (allowUids.size + disallowUids.size) / 10L).coerceAtMost(45L)
        val res = execSu(script.toString(), timeout)
        if (res.exitCode != 0) {
            cleanupRulesInternal()
            return mapOf(
                "success" to false,
                "message" to "Failed to apply iptables rules: ${res.output}"
            )
        }

        // Optional fallback global http_proxy setting (skip when whitelist active so global proxy never leaks other apps)
        if (setHttpProxyFallback && allowUids.isEmpty()) {
            val prefs = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            if (!prefs.getBoolean(KEY_PROXY_TOUCHED, false)) {
                val prev = readGlobalProxyState()
                if (prev != null) {
                    // Never back up our own orphaned loopback proxy as the original setting.
                    val isOwnLeftover = (prev.host == "127.0.0.1" || prev.host == "localhost") &&
                        (prev.port == port.toString() || prev.port == proxyPort.toString() || prev.port == "9099")
                    prefs.edit()
                        .putString(KEY_PREV_PROXY, if (isOwnLeftover) "" else prev.httpProxy)
                        .putString(KEY_PREV_PROXY_HOST, if (isOwnLeftover) "" else prev.host)
                        .putString(KEY_PREV_PROXY_PORT, if (isOwnLeftover) "" else prev.port)
                        .putString(KEY_PREV_PROXY_EXCL, if (isOwnLeftover) "" else prev.exclusionList)
                        .putBoolean(KEY_PROXY_TOUCHED, true)
                        .apply()
                }
            }
            prefs.edit().putInt(KEY_LAST_SET_PORT, port).apply()
            execSu(
                "settings put global http_proxy 127.0.0.1:$port; " +
                "settings put global global_http_proxy_host 127.0.0.1; " +
                "settings put global global_http_proxy_port $port",
                6
            )
        } else {
            restoreHttpProxyIfTouched(ctx)
            cleanupOrphanedLocalProxy(ctx, port)
        }

        proxyPort = port
        isRunning = true
        com.network.proxy.vpn.util.ProcessInfoManager.instance.clearRootCaches()
        setPrefsActive(ctx, true)
        try {
            RootCaptureForegroundService.start(ctx, port)
        } catch (e: Exception) {
            Log.w(TAG, "Foreground service start failed", e)
        }
        val filterDesc = when {
            allowUids.isNotEmpty() -> "Whitelist: ${allowApps.size} app(s) / ${allowUids.size} UID(s)"
            disallowUids.isNotEmpty() -> "Blacklist: ${disallowUids.size} UID(s) excluded"
            else -> "All apps"
        }
        return mapOf(
            "success" to true,
            "message" to "Root capture active on :$port ($filterDesc)"
        )
    }

    private fun stopCapture(): Map<String, Any> {
        val ctx = appContext
        cleanupRulesInternal()
        if (ctx != null) {
            restoreHttpProxyIfTouched(ctx)
            cleanupOrphanedLocalProxy(ctx, proxyPort)
            setPrefsActive(ctx, false)
            RootCaptureForegroundService.stop(ctx)
        }
        isRunning = false
        com.network.proxy.vpn.util.ProcessInfoManager.instance.clearRootCaches()
        return mapOf("success" to true, "message" to "Root capture stopped and rules cleaned")
    }

    private fun cleanupRulesInternal() {
        val script = """
            for BIN in iptables iptables-legacy iptables-nft; do
                command -v ${'$'}BIN >/dev/null 2>&1 || continue
                W=""
                ${'$'}BIN -w 5 -n -L OUTPUT >/dev/null 2>&1 && W="-w 5"
                while ${'$'}BIN ${'$'}W -t nat -D OUTPUT -j $NAT_CHAIN 2>/dev/null; do :; done
                ${'$'}BIN ${'$'}W -t nat -F $NAT_CHAIN 2>/dev/null || true
                ${'$'}BIN ${'$'}W -t nat -X $NAT_CHAIN 2>/dev/null || true
                while ${'$'}BIN ${'$'}W -D OUTPUT -j $FILTER_CHAIN 2>/dev/null; do :; done
                ${'$'}BIN ${'$'}W -F $FILTER_CHAIN 2>/dev/null || true
                ${'$'}BIN ${'$'}W -X $FILTER_CHAIN 2>/dev/null || true
            done
            for BIN6 in ip6tables ip6tables-legacy ip6tables-nft; do
                command -v ${'$'}BIN6 >/dev/null 2>&1 || continue
                W=""
                ${'$'}BIN6 -w 5 -n -L OUTPUT >/dev/null 2>&1 && W="-w 5"
                while ${'$'}BIN6 ${'$'}W -D OUTPUT -j $FILTER6_CHAIN 2>/dev/null; do :; done
                ${'$'}BIN6 ${'$'}W -F $FILTER6_CHAIN 2>/dev/null || true
                ${'$'}BIN6 ${'$'}W -X $FILTER6_CHAIN 2>/dev/null || true
            done
            exit 0
        """.trimIndent()
        execSu(script, 15)
    }

    private data class GlobalProxyState(
        val httpProxy: String,
        val host: String,
        val port: String,
        val exclusionList: String
    )

    private fun normalizeSetting(raw: String): String {
        val v = raw.trim()
        return if (v.isEmpty() || v == "null") "" else v
    }

    private fun shellQuote(value: String): String = "'${value.replace("'", "'\"'\"'")}'"

    private fun readGlobalProxyState(): GlobalProxyState? {
        val script = """
            printf 'HP=%s\n' "${'$'}(settings get global http_proxy 2>/dev/null)"
            printf 'HOST=%s\n' "${'$'}(settings get global global_http_proxy_host 2>/dev/null)"
            printf 'PORT=%s\n' "${'$'}(settings get global global_http_proxy_port 2>/dev/null)"
            printf 'EXCL=%s\n' "${'$'}(settings get global global_http_proxy_exclusion_list 2>/dev/null)"
        """.trimIndent()
        val res = execSu(script, 6)
        if (res.exitCode != 0) return null
        var hp = ""
        var host = ""
        var port = ""
        var excl = ""
        for (line in res.output.lineSequence()) {
            when {
                line.startsWith("HP=") -> hp = normalizeSetting(line.removePrefix("HP="))
                line.startsWith("HOST=") -> host = normalizeSetting(line.removePrefix("HOST="))
                line.startsWith("PORT=") -> port = normalizeSetting(line.removePrefix("PORT="))
                line.startsWith("EXCL=") -> excl = normalizeSetting(line.removePrefix("EXCL="))
            }
        }
        return GlobalProxyState(hp, host, port, excl)
    }

    private fun clearGlobalProxy() {
        // Put ":0" first so ConnectivityService/ProxyTracker clears the in-memory global proxy,
        // then delete all 4 keys so host/port never linger in Settings.Global.
        val script = """
            settings put global http_proxy :0 >/dev/null 2>&1 || true
            sleep 0.1 2>/dev/null || true
            settings delete global http_proxy >/dev/null 2>&1 || true
            settings delete global global_http_proxy_host >/dev/null 2>&1 || true
            settings delete global global_http_proxy_port >/dev/null 2>&1 || true
            settings delete global global_http_proxy_exclusion_list >/dev/null 2>&1 || true
            exit 0
        """.trimIndent()
        execSu(script, 8)
    }

    private fun restoreHttpProxyIfTouched(ctx: Context) {
        val prefs = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        if (!prefs.getBoolean(KEY_PROXY_TOUCHED, false)) return
        val prevProxy = prefs.getString(KEY_PREV_PROXY, "") ?: ""
        val prevHost = prefs.getString(KEY_PREV_PROXY_HOST, "") ?: ""
        val prevPort = prefs.getString(KEY_PREV_PROXY_PORT, "") ?: ""
        val prevExcl = prefs.getString(KEY_PREV_PROXY_EXCL, "") ?: ""
        val hasPrevProxy = (prevProxy.isNotEmpty() && prevProxy != ":0") ||
            (prevHost.isNotEmpty() && prevPort.isNotEmpty() && prevPort != "0")

        if (!hasPrevProxy) {
            clearGlobalProxy()
        } else {
            val cmds = mutableListOf<String>()
            if (prevProxy.isNotEmpty() && prevProxy != ":0") {
                cmds.add("settings put global http_proxy ${shellQuote(prevProxy)}")
            } else {
                cmds.add("settings delete global http_proxy")
            }
            if (prevHost.isNotEmpty()) {
                cmds.add("settings put global global_http_proxy_host ${shellQuote(prevHost)}")
            } else {
                cmds.add("settings delete global global_http_proxy_host")
            }
            if (prevPort.isNotEmpty()) {
                cmds.add("settings put global global_http_proxy_port ${shellQuote(prevPort)}")
            } else {
                cmds.add("settings delete global global_http_proxy_port")
            }
            if (prevExcl.isNotEmpty()) {
                cmds.add("settings put global global_http_proxy_exclusion_list ${shellQuote(prevExcl)}")
            } else {
                cmds.add("settings delete global global_http_proxy_exclusion_list")
            }
            execSu(cmds.joinToString("; "), 8)
        }
        prefs.edit()
            .putBoolean(KEY_PROXY_TOUCHED, false)
            .remove(KEY_PREV_PROXY)
            .remove(KEY_PREV_PROXY_HOST)
            .remove(KEY_PREV_PROXY_PORT)
            .remove(KEY_PREV_PROXY_EXCL)
            .remove(KEY_LAST_SET_PORT)
            .apply()
    }

    private fun cleanupOrphanedLocalProxy(ctx: Context, targetPort: Int) {
        val prefs = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val lastSetPort = prefs.getInt(KEY_LAST_SET_PORT, -1)
        val candidatePorts = buildSet {
            if (targetPort > 0) add(targetPort.toString())
            if (proxyPort > 0) add(proxyPort.toString())
            if (lastSetPort > 0) add(lastSetPort.toString())
            add("9099")
        }
        val state = readGlobalProxyState() ?: return
        val matchesHostPort = (state.host == "127.0.0.1" || state.host == "localhost") &&
            state.port in candidatePorts
        val matchesHttpProxy = candidatePorts.any { p ->
            state.httpProxy == "127.0.0.1:$p" || state.httpProxy == "localhost:$p"
        }
        if (matchesHostPort || matchesHttpProxy) {
            Log.i(TAG, "Clearing orphaned global proxy: host=${state.host} port=${state.port} http_proxy=${state.httpProxy}")
            clearGlobalProxy()
            prefs.edit().remove(KEY_LAST_SET_PORT).apply()
        }
    }

    private fun setPrefsActive(ctx: Context, active: Boolean) {
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_ACTIVE, active)
            .apply()
    }

    private fun buildDiagnostics(): String {
        val sb = StringBuilder()
        val hasRoot = checkRootAccess()
        sb.appendLine("Root (su): ${if (hasRoot) "GRANTED" else "DENIED / NOT FOUND"}")
        sb.appendLine("Root Capture Active: $isRunning")
        if (hasRoot) {
            val info = execSu(
                """
                echo "UID: $(id -u)"
                echo "iptables: $(command -v iptables || echo MISSING)"
                echo "ip6tables: $(command -v ip6tables || echo MISSING)"
                echo "System CA count (/system): $(ls /system/etc/security/cacerts 2>/dev/null | wc -l)"
                echo "Apex CA count (/apex): $(ls /apex/com.android.conscrypt/cacerts 2>/dev/null | wc -l)"
                echo "iptables version: $(iptables -V 2>&1 || echo MISSING)"
                echo "Global http_proxy: $(settings get global http_proxy 2>/dev/null)"
                echo "Global proxy host: $(settings get global global_http_proxy_host 2>/dev/null)"
                echo "Global proxy port: $(settings get global global_http_proxy_port 2>/dev/null)"
                echo "nat OUTPUT:"
                iptables -w 5 -t nat -S OUTPUT 2>/dev/null || echo "  (error)"
                echo "Active NAT chain:"
                iptables -w 5 -t nat -S $NAT_CHAIN 2>/dev/null || echo "  (none)"
                """.trimIndent(),
                8
            )
            sb.appendLine(info.output)
        }
        return sb.toString().trim()
    }

    private fun setManualWakeLock(enabled: Boolean): Boolean {
        return if (enabled) {
            try {
                val ctx = appContext ?: return false
                if (manualWakeLock?.isHeld == true) return true
                val pm = ctx.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return false
                manualWakeLock = pm.newWakeLock(
                    PowerManager.PARTIAL_WAKE_LOCK,
                    "ProxyPin::TaskWakeLock"
                ).apply {
                    setReferenceCounted(false)
                    acquire(6 * 60 * 60 * 1000L)
                }
                true
            } catch (e: Exception) {
                Log.w(TAG, "Failed to acquire manual wakelock", e)
                false
            }
        } else {
            releaseManualWakeLock()
            true
        }
    }

    private fun releaseManualWakeLock() {
        try {
            manualWakeLock?.let {
                if (it.isHeld) it.release()
            }
        } catch (e: Exception) {
            Log.w(TAG, "Failed to release manual wakelock", e)
        } finally {
            manualWakeLock = null
        }
    }
}
