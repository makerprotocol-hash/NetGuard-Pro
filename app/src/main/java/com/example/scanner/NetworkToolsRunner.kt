package com.example.scanner

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import com.example.security.RootAccessManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.net.URLEncoder
import java.security.cert.X509Certificate
import java.util.Date
import java.util.Locale
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class PingSample(
    val seq: Int,
    val host: String,
    val resolvedIp: String,
    val rttMs: Long,
    val reachable: Boolean,
    val method: String
)

data class RdapWhoisInfo(
    val queryTarget: String,
    val ip: String,
    val reverseDns: String,
    val handle: String,
    val name: String,
    val cidr: String,
    val country: String,
    val organization: String,
    val abuseContacts: List<String>,
    val status: List<String>,
    val registrationDate: String,
    val lastChangedDate: String
)

data class RedirectHop(
    val url: String,
    val statusCode: Int,
    val location: String?
)

data class HttpEndpointProbe(
    val initialUrl: String,
    val finalUrl: String,
    val statusCode: Int,
    val latencyMs: Long,
    val tlsInfo: String,
    val redirects: List<RedirectHop>,
    val headers: List<Pair<String, String>>
)

data class PortKnockResult(
    val host: String,
    val ip: String,
    val reverseDns: String,
    val port: Int,
    val open: Boolean,
    val rttMs: Long,
    val banner: String
)

data class TracerouteHop(
    val hop: Int,
    val ip: String,
    val hostname: String,
    val rttMs: Long?,
    val reachedTarget: Boolean,
    val timedOut: Boolean
)

data class SubnetInfo(
    val cidrNormalized: String,
    val networkIp: String,
    val broadcastIp: String,
    val netmask: String,
    val wildcardMask: String,
    val firstHostIp: String,
    val lastHostIp: String,
    val totalAddresses: Long,
    val usableHosts: Long,
    val prefixLength: Int,
    val scopeLabel: String,
    val binaryMask: String
)

data class DnsDohAnswer(
    val name: String,
    val type: String,
    val ttl: Int,
    val data: String
)

data class PublicIpInfo(
    val ip: String,
    val city: String,
    val region: String,
    val country: String,
    val org: String,
    val timezone: String,
    val hostname: String
)

data class SslQuickInfo(
    val host: String,
    val port: Int,
    val subject: String,
    val issuer: String,
    val protocol: String,
    val cipherSuite: String,
    val daysRemaining: Long,
    val validUntil: String,
    val sanList: List<String>
)

object NetworkToolsRunner {

    private val httpClient = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(12, TimeUnit.SECONDS)
        .followRedirects(true)
        .build()

    private val noRedirectClient = httpClient.newBuilder()
        .followRedirects(false)
        .followSslRedirects(false)
        .build()

    suspend fun detectActiveLanSubnet(context: Context? = null): String? = withContext(Dispatchers.IO) {
        runCatching {
            if (context != null) {
                val cm = context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                if (cm != null) {
                    @Suppress("DEPRECATION")
                    val candidateNetworks = buildList {
                        cm.activeNetwork?.let { add(it) }
                        cm.allNetworks.forEach { if (it !in this) add(it) }
                    }
                    for (network in candidateNetworks) {
                        val caps = cm.getNetworkCapabilities(network) ?: continue
                        val isLanTransport = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
                        if (!isLanTransport) continue
                        val lp = cm.getLinkProperties(network) ?: continue
                        for (linkAddr in lp.linkAddresses) {
                            val addr = linkAddr.address
                            if (addr is Inet4Address && !addr.isLoopbackAddress && addr.isSiteLocalAddress) {
                                return@withContext formatSubnetCidr(addr, linkAddr.prefixLength)
                            }
                        }
                    }
                }
            }

            val excludedPrefixes = listOf("tun", "ppp", "rmnet", "ccmni", "v4-rmnet", "dummy", "sit", "lo")
            val interfaces = NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
                .filter { iface ->
                    val name = iface.name.orEmpty().lowercase()
                    iface.isUp && !iface.isLoopback && !iface.isVirtual &&
                        excludedPrefixes.none { name.startsWith(it) }
                }
                .sortedBy { iface ->
                    val name = iface.name.orEmpty().lowercase()
                    when {
                        name.startsWith("wlan") || name.startsWith("wifi") -> 0
                        name.startsWith("eth") || name.startsWith("en") -> 1
                        else -> 2
                    }
                }

            for (iface in interfaces) {
                for (ifAddr in iface.interfaceAddresses) {
                    val addr = ifAddr.address
                    if (addr is Inet4Address && !addr.isLoopbackAddress && addr.isSiteLocalAddress) {
                        return@withContext formatSubnetCidr(addr, ifAddr.networkPrefixLength.toInt())
                    }
                }
            }
            null
        }.getOrNull()
    }

    private fun formatSubnetCidr(addr: Inet4Address, rawPrefix: Int): String {
        val prefix = rawPrefix.coerceIn(24, 30)
        val bytes = addr.address
        val ipInt = ((bytes[0].toInt() and 0xFF) shl 24) or
            ((bytes[1].toInt() and 0xFF) shl 16) or
            ((bytes[2].toInt() and 0xFF) shl 8) or
            (bytes[3].toInt() and 0xFF)
        val mask = -1 shl (32 - prefix)
        val net = ipInt and mask
        return "${(net ushr 24) and 0xFF}.${(net ushr 16) and 0xFF}.${(net ushr 8) and 0xFF}.${net and 0xFF}/$prefix"
    }

    suspend fun pingOnce(
        host: String,
        seq: Int,
        tcpPort: Int = 443,
        timeoutMs: Int = 1500
    ): PingSample = withContext(Dispatchers.IO) {
        val clean = host.trim().removePrefix("https://").removePrefix("http://").substringBefore("/").substringBefore(":")
        val resolved = runCatching { InetAddress.getByName(clean).hostAddress ?: clean }.getOrDefault(clean)

        val sysStartNs = System.nanoTime()
        val sysOut = runCatching {
            var proc: Process? = null
            try {
                proc = ProcessBuilder("/system/bin/ping", "-c", "1", "-W", "2", resolved)
                    .redirectErrorStream(true)
                    .start()
                val out = proc.inputStream.bufferedReader().use { it.readText() }
                proc.waitFor(2000, TimeUnit.MILLISECONDS)
                out
            } finally {
                runCatching { proc?.destroyForcibly() }
            }
        }.getOrDefault("")
        if (sysOut.contains("1 received", ignoreCase = true) || sysOut.contains("bytes from", ignoreCase = true)) {
            val rtt = Regex("""time=([0-9.]+)\s*ms""").find(sysOut)?.groupValues?.getOrNull(1)?.toDoubleOrNull()?.toLong()
                ?: TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - sysStartNs).coerceAtLeast(1L)
            return@withContext PingSample(seq, clean, resolved, rtt.coerceAtLeast(1L), true, "ICMP")
        }

        val startNs = System.nanoTime()
        val icmpOk = runCatching { InetAddress.getByName(resolved).isReachable(timeoutMs) }.getOrDefault(false)
        if (icmpOk) {
            val ms = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNs).coerceAtLeast(1L)
            return@withContext PingSample(seq, clean, resolved, ms, true, "ICMP")
        }

        val tcpStartNs = System.nanoTime()
        val tcpOk = runCatching {
            Socket().use { s ->
                s.connect(InetSocketAddress(resolved, tcpPort), timeoutMs)
                true
            }
        }.getOrDefault(false)
        val ms = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - tcpStartNs).coerceAtLeast(1L)
        PingSample(seq, clean, resolved, ms, tcpOk, if (tcpOk) "TCP/$tcpPort" else "Timeout")
    }

    suspend fun lookupRdapWhois(target: String): Result<RdapWhoisInfo> = withContext(Dispatchers.IO) {
        runCatching {
            val clean = target.trim().removePrefix("https://").removePrefix("http://").substringBefore("/").substringBefore(":")
            require(clean.isNotBlank()) { "Enter an IP address or domain name" }
            val inet = InetAddress.getByName(clean)
            val ip = inet.hostAddress ?: clean
            val rdns = inet.canonicalHostName ?: ip

            val req = Request.Builder()
                .url("https://rdap.arin.net/registry/ip/$ip")
                .header("Accept", "application/rdap+json, application/json")
                .build()

            httpClient.newCall(req).execute().use { resp ->
                check(resp.isSuccessful) { "RDAP lookup returned HTTP ${resp.code}" }
                val json = JSONObject(resp.body?.string().orEmpty())

                val cidrArr = json.optJSONArray("cidr0_cidrs")
                val cidr = buildString {
                    if (cidrArr != null && cidrArr.length() > 0) {
                        val first = cidrArr.optJSONObject(0)
                        val v4 = first?.optString("v4prefix").orEmpty()
                        val v6 = first?.optString("v6prefix").orEmpty()
                        val len = first?.optInt("length", 0) ?: 0
                        if (v4.isNotBlank()) append("$v4/$len")
                        else if (v6.isNotBlank()) append("$v6/$len")
                    }
                    if (isEmpty()) {
                        val start = json.optString("startAddress")
                        val end = json.optString("endAddress")
                        if (start.isNotBlank()) append("$start - $end")
                    }
                }.ifBlank { "N/A" }

                val statusList = buildList {
                    val arr = json.optJSONArray("status")
                    if (arr != null) {
                        for (i in 0 until arr.length()) add(arr.optString(i))
                    }
                }

                var regDate = ""
                var changedDate = ""
                val events = json.optJSONArray("events")
                if (events != null) {
                    for (i in 0 until events.length()) {
                        val ev = events.optJSONObject(i) ?: continue
                        when (ev.optString("eventAction")) {
                            "registration" -> regDate = ev.optString("eventDate").take(10)
                            "last changed" -> changedDate = ev.optString("eventDate").take(10)
                        }
                    }
                }

                var orgName = ""
                val abuseList = mutableListOf<String>()
                val entities = json.optJSONArray("entities")
                if (entities != null) {
                    for (i in 0 until entities.length()) {
                        val ent = entities.optJSONObject(i) ?: continue
                        val vcard = ent.optJSONArray("vcardArray")?.optJSONArray(1)
                        if (vcard != null) {
                            for (j in 0 until vcard.length()) {
                                val prop = vcard.optJSONArray(j) ?: continue
                                val key = prop.optString(0)
                                val value = prop.optString(3)
                                if (key == "fn" && orgName.isBlank()) orgName = value
                                if (key == "email" && value.isNotBlank()) abuseList += value
                            }
                        }
                        val subEntities = ent.optJSONArray("entities")
                        if (subEntities != null) {
                            for (k in 0 until subEntities.length()) {
                                val subVcard = subEntities.optJSONObject(k)?.optJSONArray("vcardArray")?.optJSONArray(1) ?: continue
                                for (m in 0 until subVcard.length()) {
                                    val prop = subVcard.optJSONArray(m) ?: continue
                                    if (prop.optString(0) == "email") {
                                        val mail = prop.optString(3)
                                        if (mail.isNotBlank()) abuseList += mail
                                    }
                                }
                            }
                        }
                    }
                }

                RdapWhoisInfo(
                    queryTarget = clean,
                    ip = ip,
                    reverseDns = rdns,
                    handle = json.optString("handle", "N/A"),
                    name = json.optString("name", "N/A"),
                    cidr = cidr,
                    country = json.optString("country", "N/A"),
                    organization = orgName.ifBlank { json.optString("name", "Undisclosed") },
                    abuseContacts = abuseList.distinct(),
                    status = statusList,
                    registrationDate = regDate.ifBlank { "N/A" },
                    lastChangedDate = changedDate.ifBlank { "N/A" }
                )
            }
        }
    }

    suspend fun inspectHttpEndpoint(
        rawUrl: String,
        userAgent: String = "NetGuardPro/1.0"
    ): Result<HttpEndpointProbe> = withContext(Dispatchers.IO) {
        runCatching {
            val normalized = rawUrl.trim().let {
                if (it.startsWith("http://", true) || it.startsWith("https://", true)) it else "https://$it"
            }
            val hops = mutableListOf<RedirectHop>()
            var currentUrl = normalized
            var finalCode = 0
            var finalTls = "Plaintext HTTP"
            val finalHeaders = mutableListOf<Pair<String, String>>()
            val startNs = System.nanoTime()

            for (hop in 0 until 6) {
                require(currentUrl.startsWith("http://", true) || currentUrl.startsWith("https://", true)) {
                    "Unsupported redirect scheme"
                }
                val req = Request.Builder()
                    .url(currentUrl)
                    .header("User-Agent", userAgent)
                    .build()
                noRedirectClient.newCall(req).execute().use { resp ->
                    val location = resp.header("Location")
                    hops += RedirectHop(currentUrl, resp.code, location)
                    finalCode = resp.code
                    resp.handshake?.let { hs ->
                        finalTls = "${hs.tlsVersion.javaName} • ${hs.cipherSuite.javaName}"
                    }
                    if (resp.isRedirect && !location.isNullOrBlank()) {
                        val resolved = resp.request.url.resolve(location)?.toString() ?: location
                        require(resolved.startsWith("http://", true) || resolved.startsWith("https://", true)) {
                            "Blocked non-HTTP redirect scheme"
                        }
                        currentUrl = resolved
                    } else {
                        for (i in 0 until resp.headers.size) {
                            finalHeaders += resp.headers.name(i) to resp.headers.value(i)
                        }
                        return@use
                    }
                }
                if (hops.lastOrNull()?.statusCode !in listOf(301, 302, 303, 307, 308)) break
            }

            val latencyMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNs)
            HttpEndpointProbe(
                initialUrl = normalized,
                finalUrl = currentUrl,
                statusCode = finalCode,
                latencyMs = latencyMs,
                tlsInfo = finalTls,
                redirects = hops,
                headers = finalHeaders
            )
        }
    }

    suspend fun sendWakeOnLan(
        macAddress: String,
        broadcastIp: String = "255.255.255.255"
    ): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val cleanHex = macAddress.replace(Regex("[^0-9A-Fa-f]"), "")
            require(cleanHex.length == 12) { "Enter a valid 6-byte MAC address (e.g. AA:BB:CC:DD:EE:FF)" }
            val macBytes = ByteArray(6) { i ->
                cleanHex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
            }
            val packet = ByteArray(6 + 16 * 6)
            for (i in 0 until 6) packet[i] = 0xFF.toByte()
            for (i in 0 until 16) {
                System.arraycopy(macBytes, 0, packet, 6 + i * 6, 6)
            }
            val address = InetAddress.getByName(broadcastIp.ifBlank { "255.255.255.255" })
            DatagramSocket().use { socket ->
                socket.broadcast = true
                socket.send(DatagramPacket(packet, packet.size, address, 9))
            }
            "Magic packet (102 bytes) sent to ${macBytes.joinToString(":") { "%02X".format(it) }} via $broadcastIp:9"
        }
    }

    suspend fun probeSinglePort(
        host: String,
        port: Int,
        timeoutMs: Int = 1500
    ): PortKnockResult = withContext(Dispatchers.IO) {
        val clean = host.trim().removePrefix("https://").removePrefix("http://").substringBefore("/").substringBefore(":")
        val inet = runCatching { InetAddress.getByName(clean) }.getOrNull()
        val ip = inet?.hostAddress ?: clean
        val rdns = runCatching { inet?.canonicalHostName ?: ip }.getOrDefault(ip)

        val startNs = System.nanoTime()
        var open = false
        var banner = ""
        runCatching {
            Socket().use { sock ->
                sock.connect(InetSocketAddress(ip, port.coerceIn(1, 65535)), timeoutMs)
                open = true
                sock.soTimeout = 900
                if (port == 80 || port == 8080) {
                    sock.getOutputStream().write("HEAD / HTTP/1.1\r\nHost: $clean\r\nConnection: close\r\n\r\n".toByteArray())
                    sock.getOutputStream().flush()
                }
                val buf = ByteArray(256)
                val read = sock.getInputStream().read(buf)
                if (read > 0) {
                    banner = String(buf, 0, read, Charsets.UTF_8).replace(Regex("[\\r\\n]+"), " ").trim()
                }
            }
        }
        val rtt = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNs)
        PortKnockResult(clean, ip, rdns, port, open, rtt, banner)
    }

    fun runTraceroute(
        host: String,
        maxHops: Int = 16,
        useRoot: Boolean = false
    ): Flow<TracerouteHop> = flow {
        val clean = host.trim().removePrefix("https://").removePrefix("http://").substringBefore("/").substringBefore(":")
        val targetIp = runCatching { InetAddress.getByName(clean).hostAddress ?: clean }.getOrDefault(clean)
        val ipRegex = Regex("""(\d{1,3}(?:\.\d{1,3}){3})""")
        val timeRegex = Regex("""time=([0-9.]+)\s*ms""")

        for (ttl in 1..maxHops.coerceIn(1, 30)) {
            val startNs = System.nanoTime()
            val cmdOut = if (useRoot) {
                RootAccessManager.runAsRoot("ping -c 1 -W 1 -t $ttl $targetIp", timeoutMs = 2200L).orEmpty()
            } else {
                runCatching {
                    var proc: Process? = null
                    try {
                        proc = ProcessBuilder("/system/bin/ping", "-c", "1", "-W", "1", "-t", "$ttl", targetIp)
                            .redirectErrorStream(true)
                            .start()
                        val text = proc.inputStream.bufferedReader().use { it.readText() }
                        proc.waitFor(2200, TimeUnit.MILLISECONDS)
                        text
                    } finally {
                        runCatching { proc?.destroyForcibly() }
                    }
                }.getOrDefault("")
            }
            val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNs).coerceAtLeast(1L)

            val fromLine = cmdOut.lines().firstOrNull {
                it.contains("From ", ignoreCase = true) ||
                    it.contains("bytes from ", ignoreCase = true) ||
                    it.contains("ttl exceeded", ignoreCase = true)
            }.orEmpty()

            val hopIp = ipRegex.findAll(fromLine)
                .map { it.groupValues[1] }
                .firstOrNull { it != "0.0.0.0" }

            if (hopIp.isNullOrBlank()) {
                emit(TracerouteHop(ttl, "*", "* * *", null, reachedTarget = false, timedOut = true))
            } else {
                val rtt = timeRegex.find(cmdOut)?.groupValues?.getOrNull(1)?.toDoubleOrNull()?.toLong() ?: elapsedMs
                val hostname = runCatching {
                    val canonical = InetAddress.getByName(hopIp).canonicalHostName
                    if (canonical == hopIp) "" else canonical
                }.getOrDefault("")
                val reached = hopIp == targetIp || cmdOut.contains("1 received", ignoreCase = true)
                emit(
                    TracerouteHop(
                        hop = ttl,
                        ip = hopIp,
                        hostname = hostname,
                        rttMs = rtt,
                        reachedTarget = reached,
                        timedOut = false
                    )
                )
                if (reached) break
            }
        }
    }.flowOn(Dispatchers.IO)

    fun calculateSubnet(rawInput: String): Result<SubnetInfo> = runCatching {
        val trimmed = rawInput.trim()
        require(trimmed.isNotBlank()) { "Enter valid IPv4 CIDR (e.g. 192.168.1.0/24)" }
        val parts = trimmed.split("/")
        require(parts.size <= 2) { "Enter valid IPv4 CIDR (e.g. 192.168.1.0/24)" }
        val ipStr = parts[0].trim()
        val prefix = if (parts.size == 2) {
            val rawPrefix = parts[1].trim()
            val parsed = rawPrefix.toIntOrNull()
            require(parsed != null && parsed in 0..32) {
                "CIDR prefix must be between 0 and 32"
            }
            parsed
        } else {
            24
        }
        val octetStrings = ipStr.split(".")
        require(octetStrings.size == 4 && octetStrings.all { it.matches(Regex("^\\d{1,3}$")) }) {
            "Enter valid IPv4 CIDR (e.g. 192.168.1.0/24 or 10.0.0.1/16)"
        }
        val octets = octetStrings.map { it.toInt() }
        require(octets.all { it in 0..255 }) {
            "IPv4 octets must be between 0 and 255"
        }
        val ipLong = ((octets[0].toLong() shl 24) or
            (octets[1].toLong() shl 16) or
            (octets[2].toLong() shl 8) or
            octets[3].toLong()) and 0xFFFFFFFFL

        val maskLong = if (prefix == 0) 0L else (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
        val wildcardLong = maskLong xor 0xFFFFFFFFL
        val networkLong = ipLong and maskLong
        val broadcastLong = networkLong or wildcardLong
        val total = (1L shl (32 - prefix).coerceAtMost(31))
        val usable = when {
            prefix == 32 -> 1L
            prefix == 31 -> 2L
            else -> (wildcardLong - 1L).coerceAtLeast(0L)
        }
        val firstHost = if (prefix >= 31) networkLong else networkLong + 1L
        val lastHost = if (prefix >= 31) broadcastLong else broadcastLong - 1L

        val firstOctet = (networkLong ushr 24) and 0xFF
        val secondOctet = (networkLong ushr 16) and 0xFF
        val scope = when {
            firstOctet == 10L -> "Private (RFC 1918 Class A)"
            firstOctet == 172L && secondOctet in 16..31 -> "Private (RFC 1918 Class B)"
            firstOctet == 192L && secondOctet == 168L -> "Private (RFC 1918 Class C)"
            firstOctet == 100L && secondOctet in 64..127 -> "Carrier-Grade NAT (RFC 6598)"
            firstOctet == 127L -> "Loopback (RFC 1122)"
            firstOctet == 169L && secondOctet == 254L -> "Link-Local (APIPA)"
            else -> "Public Routable IPv4"
        }

        val binaryMask = listOf(24, 16, 8, 0).joinToString(".") { shift ->
            ((maskLong ushr shift) and 0xFF).toString(2).padStart(8, '0')
        }

        SubnetInfo(
            cidrNormalized = "${formatIpv4(networkLong)}/$prefix",
            networkIp = formatIpv4(networkLong),
            broadcastIp = formatIpv4(broadcastLong),
            netmask = formatIpv4(maskLong),
            wildcardMask = formatIpv4(wildcardLong),
            firstHostIp = formatIpv4(firstHost),
            lastHostIp = formatIpv4(lastHost),
            totalAddresses = if (prefix == 0) 4294967296L else (wildcardLong + 1L),
            usableHosts = usable,
            prefixLength = prefix,
            scopeLabel = scope,
            binaryMask = binaryMask
        )
    }

    private fun formatIpv4(ip: Long): String =
        "${(ip ushr 24) and 0xFF}.${(ip ushr 16) and 0xFF}.${(ip ushr 8) and 0xFF}.${ip and 0xFF}"

    suspend fun queryDnsDoh(
        domain: String,
        recordType: String,
        provider: String = "Cloudflare (1.1.1.1)"
    ): Result<List<DnsDohAnswer>> = withContext(Dispatchers.IO) {
        runCatching {
            val clean = domain.trim().removePrefix("https://").removePrefix("http://").substringBefore("/").substringBefore("?")
            require(clean.isNotBlank() && !clean.any { it.isWhitespace() }) { "Enter a valid domain name" }
            val normalizedType = recordType.trim().uppercase(Locale.US)
            val allowedTypes = setOf("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR", "CAA", "SRV", "DNSKEY")
            require(normalizedType in allowedTypes) { "Unsupported DNS record type: $normalizedType" }
            val encodedDomain = URLEncoder.encode(clean, "UTF-8")
            val endpoint = when {
                provider.contains("Google", ignoreCase = true) ->
                    "https://dns.google/resolve?name=$encodedDomain&type=$normalizedType"
                provider.contains("Quad9", ignoreCase = true) ->
                    "https://dns.quad9.net:5053/dns-query?name=$encodedDomain&type=$normalizedType"
                else ->
                    "https://cloudflare-dns.com/dns-query?name=$encodedDomain&type=$normalizedType"
            }
            val req = Request.Builder()
                .url(endpoint)
                .header("Accept", "application/dns-json")
                .header("User-Agent", "NetGuardPro/1.0")
                .build()
            httpClient.newCall(req).execute().use { resp ->
                check(resp.isSuccessful) { "DoH HTTP ${resp.code}" }
                val json = JSONObject(resp.body?.string().orEmpty())
                val arr = json.optJSONArray("Answer") ?: return@use emptyList()
                buildList {
                    for (i in 0 until arr.length()) {
                        val item = arr.optJSONObject(i) ?: continue
                        add(
                            DnsDohAnswer(
                                name = item.optString("name", clean),
                                type = normalizedType,
                                ttl = item.optInt("TTL", 0),
                                data = item.optString("data", "")
                            )
                        )
                    }
                }
            }
        }
    }

    suspend fun fetchPublicIpInfo(): Result<PublicIpInfo> = withContext(Dispatchers.IO) {
        runCatching {
            val req = Request.Builder()
                .url("https://ipinfo.io/json")
                .header("User-Agent", "NetGuardPro/1.0")
                .build()
            val primary = runCatching {
                httpClient.newCall(req).execute().use { resp ->
                    check(resp.isSuccessful) { "HTTP ${resp.code}" }
                    val j = JSONObject(resp.body?.string().orEmpty())
                    PublicIpInfo(
                        ip = j.optString("ip"),
                        city = j.optString("city", "Unknown"),
                        region = j.optString("region", ""),
                        country = j.optString("country", ""),
                        org = j.optString("org", "ISP Undisclosed"),
                        timezone = j.optString("timezone", ""),
                        hostname = j.optString("hostname", "")
                    )
                }
            }.getOrNull()

            if (primary != null && primary.ip.isNotBlank()) return@runCatching primary

            val fallbackReq = Request.Builder().url("https://api.ipify.org?format=json").build()
            httpClient.newCall(fallbackReq).execute().use { resp ->
                check(resp.isSuccessful) { "HTTP ${resp.code}" }
                val ip = JSONObject(resp.body?.string().orEmpty()).optString("ip")
                PublicIpInfo(ip = ip, city = "Unknown", region = "", country = "", org = "Public ISP", timezone = "", hostname = "")
            }
        }
    }

    suspend fun inspectSslCertificate(host: String, port: Int = 443): Result<SslQuickInfo> = withContext(Dispatchers.IO) {
        runCatching {
            val clean = host.trim().removePrefix("https://").removePrefix("http://").substringBefore("/").substringBefore(":")
            require(clean.isNotBlank()) { "Enter hostname" }
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            (factory.createSocket() as SSLSocket).use { sock ->
                sock.connect(InetSocketAddress(clean, port.coerceIn(1, 65535)), 4000)
                sock.soTimeout = 4000
                sock.startHandshake()
                val session = sock.session
                val cert = session.peerCertificates.firstOrNull() as? X509Certificate
                    ?: error("No X.509 certificate presented")
                val daysLeft = ((cert.notAfter.time - Date().time) / 86_400_000L)
                val sans = runCatching {
                    cert.subjectAlternativeNames?.mapNotNull { it.getOrNull(1)?.toString() }.orEmpty()
                }.getOrDefault(emptyList())
                SslQuickInfo(
                    host = clean,
                    port = port,
                    subject = cert.subjectX500Principal.name,
                    issuer = cert.issuerX500Principal.name,
                    protocol = session.protocol.orEmpty(),
                    cipherSuite = session.cipherSuite.orEmpty(),
                    daysRemaining = daysLeft,
                    validUntil = cert.notAfter.toString(),
                    sanList = sans
                )
            }
        }
    }
}
