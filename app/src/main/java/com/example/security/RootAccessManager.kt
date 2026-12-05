package com.example.security

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.concurrent.TimeUnit

data class RootProbeResult(
    val suBinaryPresent: Boolean,
    val rootGranted: Boolean,
    val uidOutput: String,
    val note: String
)

/**
 * Privileged Root (su) helper allowing NetGuard Pro to unlock kernel-level telemetry
 * on rooted Android devices when explicitly enabled by the user:
 * - Full /proc/net/arp + ip neigh hardware MAC table (bypasses Android 10+ SELinux block)
 * - Kernel ICMP ping TTL extraction for accurate OS fingerprinting
 * - Active socket table count via /proc/net/tcp & ss
 */
object RootAccessManager {

    private val knownSuPaths = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/su/bin/su",
        "/data/local/xbin/su",
        "/data/local/bin/su",
        "/data/local/su",
        "/debug_ramdisk/su"
    )

    fun isSuBinaryPresent(): Boolean {
        return knownSuPaths.any { path ->
            runCatching { File(path).exists() }.getOrDefault(false)
        } || runCatching {
            val proc = ProcessBuilder("which", "su").redirectErrorStream(true).start()
            try {
                val future = java.util.concurrent.CompletableFuture.supplyAsync {
                    runCatching { proc.inputStream.bufferedReader().use { it.readText() }.trim() }.getOrDefault("")
                }
                val finished = proc.waitFor(800, TimeUnit.MILLISECONDS)
                if (!finished) {
                    proc.destroyForcibly()
                    false
                } else {
                    val out = runCatching { future.get(300, TimeUnit.MILLISECONDS) }.getOrDefault("")
                    proc.exitValue() == 0 && out.isNotBlank()
                }
            } finally {
                runCatching { proc.inputStream.close() }
                runCatching { proc.destroyForcibly() }
            }
        }.getOrDefault(false)
    }

    suspend fun probeRootAccess(): RootProbeResult = withContext(Dispatchers.IO) {
        val suPresent = isSuBinaryPresent()
        val idOut = runAsRoot("id", timeoutMs = 4000L).orEmpty().trim()
        val granted = idOut.contains("uid=0")
        val note = when {
            granted -> "Root granted ($idOut). Full ARP MAC table, raw ICMP TTL, and kernel socket telemetry active."
            suPresent -> "su binary detected, but superuser permission not yet granted (tap Grant in Magisk/KernelSU)."
            else -> "Device is not rooted. Standard Android networking APIs active."
        }
        RootProbeResult(
            suBinaryPresent = suPresent,
            rootGranted = granted,
            uidOutput = idOut.ifBlank { "No root shell response" },
            note = note
        )
    }

    fun runAsRoot(command: String, timeoutMs: Long = 3500L): String? = runCatching {
        val proc = ProcessBuilder("su", "-c", command)
            .redirectErrorStream(true)
            .start()
        try {
            val outputFuture = java.util.concurrent.CompletableFuture.supplyAsync {
                runCatching {
                    proc.inputStream.bufferedReader().use { it.readText() }
                }.getOrDefault("")
            }
            val finished = proc.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            if (!finished) {
                proc.destroyForcibly()
                outputFuture.cancel(true)
                null
            } else {
                val output = runCatching { outputFuture.get(500, TimeUnit.MILLISECONDS) }.getOrDefault("")
                if (proc.exitValue() == 0 || output.isNotBlank()) output else null
            }
        } finally {
            runCatching { proc.inputStream.close() }
            runCatching { proc.destroyForcibly() }
        }
    }.getOrNull()

    fun readKernelArpAndNeighbors(): Map<String, String> {
        val out = runAsRoot("cat /proc/net/arp 2>/dev/null; ip -4 neigh show 2>/dev/null", timeoutMs = 2500L)
            ?: return emptyMap()
        val map = mutableMapOf<String, String>()
        val macRegex = Regex("([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")
        val ipRegex = Regex("^(\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})\\b")

        out.lines().forEach { line ->
            val trimmed = line.trim()
            val ipMatch = ipRegex.find(trimmed)?.groupValues?.getOrNull(1) ?: return@forEach
            val macMatch = macRegex.find(trimmed)?.value?.uppercase()
            if (!macMatch.isNullOrBlank() && macMatch != "00:00:00:00:00:00") {
                map[ipMatch] = macMatch
            }
        }
        return map
    }

    fun pingHostAsRoot(ip: String): Pair<Boolean, Int?> {
        val safeIp = ip.trim()
        if (!safeIp.matches(Regex("^[0-9a-zA-Z.\\-:]+$"))) return false to null
        val out = runAsRoot("ping -c 1 -W 1 $safeIp", timeoutMs = 2000L) ?: return false to null
        val received = out.contains("1 received", ignoreCase = true) ||
            out.contains("bytes from", ignoreCase = true)
        val ttl = Regex("ttl=(\\d+)", RegexOption.IGNORE_CASE)
            .find(out)?.groupValues?.getOrNull(1)?.toIntOrNull()
        return received to ttl
    }

    fun readActiveKernelSocketCount(): Int? {
        val out = runAsRoot("ss -tun 2>/dev/null | wc -l || cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | wc -l", timeoutMs = 2000L)
            ?: return null
        return out.trim().toIntOrNull()?.let { (it - 1).coerceAtLeast(0) }
    }
}
