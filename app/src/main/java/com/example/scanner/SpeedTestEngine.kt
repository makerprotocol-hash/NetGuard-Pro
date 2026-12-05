package com.example.scanner

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.isActive
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okio.BufferedSink
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit
import kotlin.math.abs

enum class SpeedTestPhase {
    IDLE, PING, DOWNLOAD, UPLOAD, COMPLETED, ERROR
}

data class SpeedTestResult(
    val timestampMillis: Long,
    val connectionType: String,
    val serverLabel: String,
    val pingMs: Long,
    val jitterMs: Long,
    val packetLossPct: Int,
    val downloadMbps: Double,
    val uploadMbps: Double,
    val downloadedMb: Double,
    val uploadedMb: Double,
    val downloadCurve: List<Double>,
    val uploadCurve: List<Double>
)

data class SpeedTestProgress(
    val phase: SpeedTestPhase,
    val statusText: String,
    val progress: Float,
    val currentMbps: Double,
    val pingMs: Long = 0L,
    val jitterMs: Long = 0L,
    val downloadMbps: Double = 0.0,
    val uploadMbps: Double = 0.0,
    val liveCurve: List<Double> = emptyList(),
    val finalResult: SpeedTestResult? = null,
    val errorMessage: String? = null
)

object SpeedTestEngine {

    private const val PREFS_SPEED = "netguard_speed_history"
    private const val KEY_HISTORY = "speed_runs_v1"

    private val client = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(25, TimeUnit.SECONDS)
        .writeTimeout(25, TimeUnit.SECONDS)
        .build()

    fun runSpeedTest(
        context: Context,
        payloadMb: Int = 10
    ): Flow<SpeedTestProgress> = flow {
        val appContext = context.applicationContext
        val connType = detectConnectionType(appContext)
        val clampedMb = payloadMb.coerceIn(5, 25)
        val downBytesTarget = clampedMb * 1_000_000L
        val upBytesTarget = (clampedMb.coerceAtMost(10)) * 512_000L

        emit(
            SpeedTestProgress(
                phase = SpeedTestPhase.PING,
                statusText = "Measuring latency & jitter on $connType...",
                progress = 0.05f,
                currentMbps = 0.0
            )
        )

        // 1. Multi-sample Latency + Jitter Probe
        val rtts = mutableListOf<Long>()
        val probeTargets = listOf("speed.cloudflare.com" to 443, "1.1.1.1" to 443, "8.8.8.8" to 443)
        var selectedProbe = probeTargets.first()
        for (i in 0 until 6) {
            val target = probeTargets[i % probeTargets.size]
            val rtt = measureTcpRtt(target.first, target.second)
            if (rtt != null) {
                rtts += rtt
                if (i == 0) selectedProbe = target
            }
            emit(
                SpeedTestProgress(
                    phase = SpeedTestPhase.PING,
                    statusText = "Latency probe ${i + 1}/6 (${target.first})...",
                    progress = 0.05f + (i + 1) * 0.025f,
                    currentMbps = 0.0,
                    pingMs = if (rtts.isNotEmpty()) rtts.average().toLong() else 0L
                )
            )
        }

        if (rtts.isEmpty()) {
            emit(
                SpeedTestProgress(
                    phase = SpeedTestPhase.ERROR,
                    statusText = "No internet reachability for speed test",
                    progress = 0f,
                    currentMbps = 0.0,
                    errorMessage = "Unable to reach speed test servers. Check Wi-Fi or mobile data."
                )
            )
            return@flow
        }

        val avgPing = rtts.average().toLong().coerceAtLeast(1L)
        val jitter = if (rtts.size >= 2) {
            rtts.zipWithNext { a, b -> abs(a - b) }.average().toLong()
        } else 0L
        val lossPct = (((6 - rtts.size) * 100) / 6).coerceIn(0, 100)

        // 2. Download Speed Measurement
        emit(
            SpeedTestProgress(
                phase = SpeedTestPhase.DOWNLOAD,
                statusText = "Testing download throughput ($clampedMb MB)...",
                progress = 0.22f,
                currentMbps = 0.0,
                pingMs = avgPing,
                jitterMs = jitter
            )
        )

        val downUrls = listOf(
            "https://speed.cloudflare.com/__down?bytes=$downBytesTarget" to "Cloudflare Edge",
            "https://ash-speed.hetzner.com/10MB.bin" to "Hetzner Mirror",
            "https://proof.ovh.net/files/10Mb.dat" to "OVH Mirror"
        )

        var serverLabel = "Cloudflare Edge"
        var downloadMbps = 0.0
        var totalDownloaded = 0L
        val downCurve = mutableListOf<Double>()

        for ((url, label) in downUrls) {
            val attempt = runCatching {
                val req = Request.Builder()
                    .url(url)
                    .header("User-Agent", "NetGuardPro/1.0")
                    .header("Cache-Control", "no-store")
                    .build()
                client.newCall(req).execute().use { resp ->
                    check(resp.isSuccessful && resp.body != null) { "HTTP ${resp.code}" }
                    val stream = resp.body!!.byteStream()
                    val buf = ByteArray(32 * 1024)
                    val startNs = System.nanoTime()
                    var lastEmitNs = startNs
                    var windowBytes = 0L
                    var downloaded = 0L
                    val maxDurationNs = TimeUnit.SECONDS.toNanos(8)

                    while (currentCoroutineContext().isActive) {
                        val read = stream.read(buf)
                        if (read <= 0) break
                        downloaded += read
                        windowBytes += read
                        val nowNs = System.nanoTime()
                        val windowNs = nowNs - lastEmitNs
                        if (windowNs >= TimeUnit.MILLISECONDS.toNanos(250)) {
                            val instantMbps = (windowBytes * 8.0) / (windowNs / 1_000_000_000.0) / 1_000_000.0
                            val elapsedNs = (nowNs - startNs).coerceAtLeast(1L)
                            val avgMbps = (downloaded * 8.0) / (elapsedNs / 1_000_000_000.0) / 1_000_000.0
                            if (downCurve.size >= 60) downCurve.removeAt(0)
                            downCurve += instantMbps
                            val dlFrac = (downloaded.toFloat() / downBytesTarget.toFloat()).coerceIn(0f, 1f)
                            val timeFrac = (elapsedNs.toFloat() / maxDurationNs.toFloat()).coerceIn(0f, 1f)
                            val stageFrac = maxOf(dlFrac, timeFrac)
                            emit(
                                SpeedTestProgress(
                                    phase = SpeedTestPhase.DOWNLOAD,
                                    statusText = "Downloading • ${String.format("%.1f", downloaded / 1_000_000.0)} MB",
                                    progress = 0.22f + stageFrac * 0.40f,
                                    currentMbps = instantMbps,
                                    pingMs = avgPing,
                                    jitterMs = jitter,
                                    downloadMbps = avgMbps,
                                    liveCurve = downCurve.toList()
                                )
                            )
                            windowBytes = 0L
                            lastEmitNs = nowNs
                        }
                        if (nowNs - startNs >= maxDurationNs || downloaded >= downBytesTarget) break
                    }

                    val totalSec = ((System.nanoTime() - startNs).coerceAtLeast(1_000_000L)) / 1_000_000_000.0
                    val finalDlMbps = (downloaded * 8.0) / totalSec / 1_000_000.0
                    Triple(finalDlMbps, downloaded, label)
                }
            }.getOrNull()

            if (attempt != null && attempt.second > 32_768L) {
                downloadMbps = attempt.first
                totalDownloaded = attempt.second
                serverLabel = attempt.third
                break
            }
        }

        if (totalDownloaded == 0L) {
            emit(
                SpeedTestProgress(
                    phase = SpeedTestPhase.ERROR,
                    statusText = "Download probe failed",
                    progress = 0f,
                    currentMbps = 0.0,
                    errorMessage = "Could not download test payload from speed endpoints (${selectedProbe.first})."
                )
            )
            return@flow
        }

        // 3. Upload Speed Measurement
        emit(
            SpeedTestProgress(
                phase = SpeedTestPhase.UPLOAD,
                statusText = "Testing upload throughput...",
                progress = 0.64f,
                currentMbps = 0.0,
                pingMs = avgPing,
                jitterMs = jitter,
                downloadMbps = downloadMbps,
                liveCurve = emptyList()
            )
        )

        var uploadMbps = 0.0
        var totalUploaded = 0L
        val uploadCurve = mutableListOf<Double>()

        val uploadUrls = listOf(
            "https://speed.cloudflare.com/__up",
            "https://httpbin.org/post"
        )

        for (upUrl in uploadUrls) {
            val upRes = runCatching {
                val startNs = System.nanoTime()
                var sentBytes = 0L
                val maxUpNs = TimeUnit.SECONDS.toNanos(6)
                val chunk = ByteArray(32 * 1024) { (it and 0x7F).toByte() }

                val job = currentCoroutineContext()[kotlinx.coroutines.Job]
                val body = object : RequestBody() {
                    override fun contentType() = "application/octet-stream".toMediaType()
                    override fun writeTo(sink: BufferedSink) {
                        var lastSampleNs = System.nanoTime()
                        var windowSent = 0L
                        while ((job == null || job.isActive) && sentBytes < upBytesTarget && (System.nanoTime() - startNs) < maxUpNs) {
                            sink.write(chunk)
                            sink.flush()
                            sentBytes += chunk.size
                            windowSent += chunk.size
                            val nowNs = System.nanoTime()
                            if (nowNs - lastSampleNs >= TimeUnit.MILLISECONDS.toNanos(250)) {
                                val sec = (nowNs - lastSampleNs) / 1_000_000_000.0
                                if (uploadCurve.size >= 60) uploadCurve.removeAt(0)
                                uploadCurve += (windowSent * 8.0) / sec / 1_000_000.0
                                windowSent = 0L
                                lastSampleNs = nowNs
                            }
                        }
                    }
                }

                val req = Request.Builder()
                    .url(upUrl)
                    .post(body)
                    .header("User-Agent", "NetGuardPro/1.0")
                    .build()

                client.newCall(req).execute().use { resp ->
                    check(resp.isSuccessful) { "Upload HTTP ${resp.code}" }
                }
                val totalSec = ((System.nanoTime() - startNs).coerceAtLeast(1_000_000L)) / 1_000_000_000.0
                val mbps = (sentBytes * 8.0) / totalSec / 1_000_000.0
                mbps to sentBytes
            }.getOrNull()

            if (upRes != null && upRes.second > 0L) {
                uploadMbps = upRes.first
                totalUploaded = upRes.second
                break
            }
        }

        val finalResult = SpeedTestResult(
            timestampMillis = System.currentTimeMillis(),
            connectionType = connType,
            serverLabel = serverLabel,
            pingMs = avgPing,
            jitterMs = jitter,
            packetLossPct = lossPct,
            downloadMbps = downloadMbps,
            uploadMbps = uploadMbps,
            downloadedMb = totalDownloaded / 1_000_000.0,
            uploadedMb = totalUploaded / 1_000_000.0,
            downloadCurve = downCurve.toList(),
            uploadCurve = uploadCurve.toList()
        )
        saveHistoryEntry(appContext, finalResult)

        emit(
            SpeedTestProgress(
                phase = SpeedTestPhase.COMPLETED,
                statusText = "Speed test complete ($serverLabel)",
                progress = 1f,
                currentMbps = downloadMbps,
                pingMs = avgPing,
                jitterMs = jitter,
                downloadMbps = downloadMbps,
                uploadMbps = uploadMbps,
                liveCurve = uploadCurve.ifEmpty { downCurve },
                finalResult = finalResult
            )
        )
    }.flowOn(Dispatchers.IO)

    fun loadHistory(context: Context): List<SpeedTestResult> {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_SPEED, Context.MODE_PRIVATE)
        val raw = prefs.getString(KEY_HISTORY, "[]") ?: "[]"
        val arr = runCatching { JSONArray(raw) }.getOrElse { return emptyList() }
        val list = mutableListOf<SpeedTestResult>()
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            list += SpeedTestResult(
                timestampMillis = o.optLong("ts"),
                connectionType = o.optString("conn", "Network"),
                serverLabel = o.optString("server", "Cloudflare Edge"),
                pingMs = o.optLong("ping"),
                jitterMs = o.optLong("jitter"),
                packetLossPct = o.optInt("loss"),
                downloadMbps = o.optDouble("down"),
                uploadMbps = o.optDouble("up"),
                downloadedMb = o.optDouble("downMb"),
                uploadedMb = o.optDouble("upMb"),
                downloadCurve = emptyList(),
                uploadCurve = emptyList()
            )
        }
        return list
    }

    fun clearHistory(context: Context) {
        context.applicationContext.getSharedPreferences(PREFS_SPEED, Context.MODE_PRIVATE)
            .edit().clear().apply()
    }

    private fun saveHistoryEntry(context: Context, res: SpeedTestResult) {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_SPEED, Context.MODE_PRIVATE)
        val existing = runCatching { JSONArray(prefs.getString(KEY_HISTORY, "[]") ?: "[]") }
            .getOrElse { JSONArray() }
        val newArr = JSONArray()
        newArr.put(
            JSONObject().apply {
                put("ts", res.timestampMillis)
                put("conn", res.connectionType)
                put("server", res.serverLabel)
                put("ping", res.pingMs)
                put("jitter", res.jitterMs)
                put("loss", res.packetLossPct)
                put("down", res.downloadMbps)
                put("up", res.uploadMbps)
                put("downMb", res.downloadedMb)
                put("upMb", res.uploadedMb)
            }
        )
        for (i in 0 until minOf(existing.length(), 14)) {
            newArr.put(existing.optJSONObject(i))
        }
        prefs.edit().putString(KEY_HISTORY, newArr.toString()).apply()
    }

    private fun measureTcpRtt(host: String, port: Int): Long? = runCatching {
        val start = System.nanoTime()
        Socket().use { sock ->
            sock.connect(InetSocketAddress(host, port), 1800)
        }
        TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start).coerceAtLeast(1L)
    }.getOrNull()

    private fun detectConnectionType(context: Context): String {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return "Unknown"
        val caps = cm.activeNetwork?.let { cm.getNetworkCapabilities(it) } ?: return "Offline"
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Cellular"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN Tunnel"
            else -> "Network"
        }
    }
}
