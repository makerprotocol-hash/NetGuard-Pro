package com.example.data.remote

import com.example.data.local.CveEntity
import com.example.model.DnsRecordEntry
import com.example.model.DnsRecordsResult
import com.example.model.ExternalIntelResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetAddress
import java.net.URLEncoder
import java.util.concurrent.TimeUnit

data class CtLogSummary(
    val entriesCount: Int,
    val issuers: List<String>
)

class ExternalIntelClient {

    private val client = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .followRedirects(true)
        .build()

    private fun sanitizeErrorMessage(raw: String?): String {
        if (raw.isNullOrBlank()) return "Lookup failed"
        return raw
            .replace(Regex("(?i)key=[^&\\s]+"), "key=REDACTED")
            .replace(Regex("(?i)(Bearer|Basic)\\s+[A-Za-z0-9._\\-+/=]+"), "$1 REDACTED")
    }

    suspend fun resolveDnsOverHttps(target: String): DnsRecordsResult = withContext(Dispatchers.IO) {
        val cleanHost = target.trim().removePrefix("https://").removePrefix("http://")
            .substringBefore("/").substringBefore(":")
        val isIp = cleanHost.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$"))
        val resolvedIps = runCatching {
            InetAddress.getAllByName(cleanHost).mapNotNull { it.hostAddress }.distinct()
        }.getOrDefault(emptyList())

        if (isIp) {
            return@withContext DnsRecordsResult(
                domain = cleanHost,
                records = resolvedIps.map { DnsRecordEntry("PTR/IP", cleanHost, it, 0) },
                dnssecValidated = false,
                dohCrossVerified = true,
                resolvedIps = resolvedIps
            )
        }

        val recordTypes = listOf("A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA")
        val collected = mutableListOf<DnsRecordEntry>()
        var dnssecValidated = false
        var dohVerified = false

        for (type in recordTypes) {
            runCatching {
                val encoded = URLEncoder.encode(cleanHost, "UTF-8")
                val url = "https://dns.google/resolve?name=$encoded&type=$type&do=1"
                val req = Request.Builder().url(url).header("Accept", "application/dns-json").build()
                client.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) return@use
                    val body = resp.body?.string().orEmpty()
                    if (body.isBlank()) return@use
                    dohVerified = true
                    val json = JSONObject(body)
                    if (json.optBoolean("AD", false)) {
                        dnssecValidated = true
                    }
                    val answers = json.optJSONArray("Answer") ?: return@use
                    for (i in 0 until answers.length()) {
                        val ans = answers.optJSONObject(i) ?: continue
                        val ansType = ans.optInt("type", -1)
                        val typeLabel = dnsTypeToName(ansType, type)
                        if (typeLabel == "RRSIG") {
                            dnssecValidated = true
                        } else {
                            collected += DnsRecordEntry(
                                type = typeLabel,
                                name = ans.optString("name", cleanHost),
                                value = ans.optString("data", ""),
                                ttl = ans.optInt("TTL", 0)
                            )
                        }
                    }
                }
            }
        }

        DnsRecordsResult(
            domain = cleanHost,
            records = collected.distinctBy { "${it.type}:${it.value}" },
            dnssecValidated = dnssecValidated,
            dohCrossVerified = dohVerified,
            resolvedIps = resolvedIps
        )
    }

    suspend fun queryCertificateTransparency(domain: String): CtLogSummary = withContext(Dispatchers.IO) {
        val clean = domain.trim().substringBefore(":")
        if (clean.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$"))) {
            return@withContext CtLogSummary(0, emptyList())
        }
        runCatching {
            val encoded = URLEncoder.encode(clean, "UTF-8")
            val req = Request.Builder()
                .url("https://crt.sh/?q=$encoded&output=json")
                .header("User-Agent", "NetGuardPro/1.0")
                .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@runCatching CtLogSummary(0, emptyList())
                val raw = resp.body?.string().orEmpty()
                if (!raw.trimStart().startsWith("[")) return@runCatching CtLogSummary(0, emptyList())
                val arr = JSONArray(raw)
                val issuers = mutableSetOf<String>()
                for (i in 0 until minOf(arr.length(), 40)) {
                    val obj = arr.optJSONObject(i) ?: continue
                    val issuerName = obj.optString("issuer_name")
                    if (issuerName.isNotBlank()) {
                        val cn = issuerName.substringAfter("O=", issuerName).substringBefore(",").trim()
                        if (cn.isNotBlank()) issuers += cn
                    }
                }
                CtLogSummary(entriesCount = arr.length(), issuers = issuers.take(6))
            }
        }.getOrDefault(CtLogSummary(0, emptyList()))
    }

    suspend fun queryShodan(ip: String, apiKey: String): ExternalIntelResult = withContext(Dispatchers.IO) {
        val reportUrl = "https://www.shodan.io/host/$ip"
        if (apiKey.isBlank()) {
            return@withContext ExternalIntelResult(
                provider = "Shodan",
                ip = ip,
                openPorts = emptyList(),
                vulns = emptyList(),
                tags = emptyList(),
                org = "",
                lastSeen = "",
                reportUrl = reportUrl,
                error = "API key not configured in Settings"
            )
        }
        runCatching {
            val url = "https://api.shodan.io/shodan/host/$ip?key=${URLEncoder.encode(apiKey, "UTF-8")}"
            val req = Request.Builder().url(url).build()
            client.newCall(req).execute().use { resp ->
                val body = resp.body?.string().orEmpty()
                    if (!resp.isSuccessful) {
                        return@runCatching ExternalIntelResult(
                            provider = "Shodan",
                            ip = ip,
                            openPorts = emptyList(),
                            vulns = emptyList(),
                            tags = emptyList(),
                            org = "",
                            lastSeen = "",
                            reportUrl = reportUrl,
                            error = "HTTP ${resp.code}: ${sanitizeErrorMessage(body.take(120))}"
                        )
                    }
                    val json = JSONObject(body)
                    val ports = json.optJSONArray("ports")?.let { arr ->
                        (0 until arr.length()).map { arr.optInt(it) }
                    } ?: emptyList()
                    val vulns = json.optJSONArray("vulns")?.let { arr ->
                        (0 until arr.length()).map { arr.optString(it) }
                    } ?: emptyList()
                    val tags = json.optJSONArray("tags")?.let { arr ->
                        (0 until arr.length()).map { arr.optString(it) }
                    } ?: emptyList()
                    ExternalIntelResult(
                        provider = "Shodan",
                        ip = ip,
                        openPorts = ports,
                        vulns = vulns,
                        tags = tags,
                        org = json.optString("org", json.optString("isp", "")),
                        lastSeen = json.optString("last_update", ""),
                        reportUrl = reportUrl
                    )
                }
            }.getOrElse { e ->
                ExternalIntelResult(
                    provider = "Shodan",
                    ip = ip,
                    openPorts = emptyList(),
                    vulns = emptyList(),
                    tags = emptyList(),
                    org = "",
                    lastSeen = "",
                    reportUrl = reportUrl,
                    error = sanitizeErrorMessage(e.localizedMessage)
                )
            }
        }

    suspend fun queryCensys(ip: String, apiKey: String): ExternalIntelResult = withContext(Dispatchers.IO) {
        val reportUrl = "https://search.censys.io/hosts/$ip"
        if (apiKey.isBlank()) {
            return@withContext ExternalIntelResult(
                provider = "Censys",
                ip = ip,
                openPorts = emptyList(),
                vulns = emptyList(),
                tags = emptyList(),
                org = "",
                lastSeen = "",
                reportUrl = reportUrl,
                error = "API key not configured in Settings"
            )
        }
        runCatching {
            val authHeader = if (apiKey.contains(":")) {
                "Basic " + android.util.Base64.encodeToString(apiKey.toByteArray(), android.util.Base64.NO_WRAP)
            } else {
                "Bearer $apiKey"
            }
            val req = Request.Builder()
                .url("https://search.censys.io/api/v2/hosts/$ip")
                .header("Authorization", authHeader)
                .header("Accept", "application/json")
                .build()
            client.newCall(req).execute().use { resp ->
                val body = resp.body?.string().orEmpty()
                if (!resp.isSuccessful) {
                    return@runCatching ExternalIntelResult(
                        provider = "Censys",
                        ip = ip,
                        openPorts = emptyList(),
                        vulns = emptyList(),
                        tags = emptyList(),
                        org = "",
                        lastSeen = "",
                        reportUrl = reportUrl,
                        error = "HTTP ${resp.code}: ${sanitizeErrorMessage(body.take(120))}"
                    )
                }
                val result = JSONObject(body).optJSONObject("result") ?: JSONObject()
                val services = result.optJSONArray("services")
                val ports = mutableListOf<Int>()
                val tags = mutableSetOf<String>()
                if (services != null) {
                    for (i in 0 until services.length()) {
                        val svc = services.optJSONObject(i) ?: continue
                        val p = svc.optInt("port", -1)
                        if (p > 0) ports += p
                        val name = svc.optString("service_name")
                        if (name.isNotBlank()) tags += name
                    }
                }
                val asn = result.optJSONObject("autonomous_system")?.optString("name").orEmpty()
                ExternalIntelResult(
                    provider = "Censys",
                    ip = ip,
                    openPorts = ports.distinct().sorted(),
                    vulns = emptyList(),
                    tags = tags.toList(),
                    org = asn,
                    lastSeen = result.optString("last_updated_at", ""),
                    reportUrl = reportUrl
                )
            }
        }.getOrElse { e ->
            ExternalIntelResult(
                provider = "Censys",
                ip = ip,
                openPorts = emptyList(),
                vulns = emptyList(),
                tags = emptyList(),
                org = "",
                lastSeen = "",
                reportUrl = reportUrl,
                error = sanitizeErrorMessage(e.localizedMessage)
            )
        }
    }

    suspend fun fetchCisaKevUpdates(): Result<List<CveEntity>> = withContext(Dispatchers.IO) {
        runCatching {
            val req = Request.Builder()
                .url("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
                .build()
            client.newCall(req).execute().use { resp ->
                check(resp.isSuccessful) { "CISA KEV feed HTTP ${resp.code}" }
                val raw = resp.body?.string().orEmpty()
                val vulns = JSONObject(raw).optJSONArray("vulnerabilities") ?: JSONArray()
                val mapped = mutableListOf<CveEntity>()
                val limit = minOf(vulns.length(), 150)
                for (i in 0 until limit) {
                    val v = vulns.optJSONObject(i) ?: continue
                    val cveId = v.optString("cveID")
                    if (cveId.isBlank()) continue
                    val product = v.optString("product", "network")
                    val inferredPort = inferPortFromProduct(product)
                    mapped += CveEntity(
                        cveId = cveId,
                        service = product.lowercase().take(40),
                        port = inferredPort,
                        cvss = 8.5,
                        description = v.optString("shortDescription", v.optString("vulnerabilityName")),
                        affected = "${v.optString("vendorProject")} $product".trim(),
                        patchUrl = "https://nvd.nist.gov/vuln/detail/$cveId"
                    )
                }
                mapped
            }
        }
    }

    private fun inferPortFromProduct(product: String): Int {
        val p = product.lowercase()
        return when {
            "ssh" in p -> 22
            "smb" in p || "windows" in p -> 445
            "http" in p || "apache" in p || "nginx" in p || "iis" in p -> 80
            "ssl" in p || "tls" in p || "vpn" in p -> 443
            "rdp" in p -> 3389
            "mysql" in p -> 3306
            "redis" in p -> 6379
            "dns" in p -> 53
            "ftp" in p -> 21
            else -> 443
        }
    }

    private fun dnsTypeToName(typeInt: Int, fallback: String): String = when (typeInt) {
        1 -> "A"
        2 -> "NS"
        5 -> "CNAME"
        6 -> "SOA"
        12 -> "PTR"
        15 -> "MX"
        16 -> "TXT"
        28 -> "AAAA"
        46 -> "RRSIG"
        257 -> "CAA"
        else -> fallback
    }

    data class OuiApiLookupResult(
        val prefix6: String,
        val company: String,
        val country: String,
        val blockType: String,
        val source: String
    )

    suspend fun lookupMacVendorOnline(mac: String): OuiApiLookupResult? = withContext(Dispatchers.IO) {
        val hex = mac.replace(Regex("[^0-9A-Fa-f]"), "").uppercase(java.util.Locale.US)
        if (hex.length < 6) return@withContext null
        val prefix6 = hex.take(6)

        // Primary structured JSON IEEE OUI API (no API key needed, free tier)
        val primary = runCatching {
            val quickClient = client.newBuilder()
                .connectTimeout(3, TimeUnit.SECONDS)
                .readTimeout(3, TimeUnit.SECONDS)
                .build()
            val req = Request.Builder()
                .url("https://api.maclookup.app/v2/macs/$prefix6")
                .header("Accept", "application/json")
                .header("User-Agent", "NetGuardPro/1.0")
                .build()
            quickClient.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use null
                val body = resp.body?.string().orEmpty()
                if (body.isBlank()) return@use null
                val json = JSONObject(body)
                if (!json.optBoolean("found", false)) return@use null
                val company = json.optString("company", "").trim()
                if (company.isBlank() || company.equals("* PRIVATE *", ignoreCase = true)) return@use null
                OuiApiLookupResult(
                    prefix6 = prefix6,
                    company = company,
                    country = json.optString("country", "").trim(),
                    blockType = json.optString("blockType", "MA-L").trim(),
                    source = "MACLOOKUP_API"
                )
            }
        }.getOrNull()
        if (primary != null) return@withContext primary

        // Secondary fallback: api.macvendors.com plain-text vendor response
        val colonMac = prefix6.chunked(2).joinToString(":")
        runCatching {
            val quickClient = client.newBuilder()
                .connectTimeout(3, TimeUnit.SECONDS)
                .readTimeout(3, TimeUnit.SECONDS)
                .build()
            val req = Request.Builder()
                .url("https://api.macvendors.com/$colonMac")
                .header("User-Agent", "NetGuardPro/1.0")
                .build()
            quickClient.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use null
                val vendor = resp.body?.string().orEmpty().trim()
                if (vendor.isBlank() || vendor.contains("errors", ignoreCase = true) || vendor.contains("Not Found", ignoreCase = true)) {
                    return@use null
                }
                OuiApiLookupResult(
                    prefix6 = prefix6,
                    company = vendor,
                    country = "",
                    blockType = "MA-L",
                    source = "MACVENDORS_API"
                )
            }
        }.getOrNull()
    }
}
