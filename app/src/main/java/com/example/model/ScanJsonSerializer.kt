package com.example.model

import org.json.JSONArray
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object ScanJsonSerializer {

    fun toAiPromptJson(report: ScanReport): String {
        val sdf = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US)
        val root = JSONObject().apply {
            put("target", report.target)
            put("resolved_ip", report.resolvedTargetIp)
            put("timestamp", sdf.format(Date(report.timestampMillis)))
            put("threat_score", report.threatScore)
            put("risk_level", report.riskLevel.name)
            put("smbv1_exposed", report.smbV1Exposed)
            put("os_guess", report.osGuess)

            val openPortsArr = JSONArray()
            val servicesArr = JSONArray()
            val cveArr = JSONArray()
            report.openPorts.take(80).forEach { p ->
                openPortsArr.put(p.port)
                servicesArr.put(JSONObject().apply {
                    put("port", p.port)
                    put("host", p.hostIp)
                    put("service", p.service)
                    put("banner", p.banner.take(180))
                    put("rtt_ms", p.responseTimeMs)
                })
                p.cveMatches.take(10).forEach { c ->
                    cveArr.put(JSONObject().apply {
                        put("cve_id", c.cveId)
                        put("cvss", c.cvss)
                        put("port", c.port)
                        put("service", c.service)
                        put("description", c.description.take(240))
                    })
                }
            }
            put("open_ports", openPortsArr)
            put("services", servicesArr)
            put("cve_matches", cveArr)

            val sslArr = JSONArray()
            report.sslFindings.take(15).forEach { s ->
                sslArr.put(JSONObject().apply {
                    put("port", s.port)
                    put("subject", s.subject)
                    put("issuer", s.issuer)
                    put("days_remaining", s.daysRemaining)
                    put("self_signed", s.selfSigned)
                    put("expired", s.expired)
                    put("hostname_match", s.hostnameMatch)
                    put("weak_protocols", JSONArray(s.weakProtocols))
                    put("weak_ciphers", JSONArray(s.weakCiphers))
                })
            }
            put("ssl_findings", sslArr)

            val headersObj = JSONObject()
            report.httpHeadersAudits.firstOrNull()?.let { audit ->
                headersObj.put("url", audit.url)
                headersObj.put("score", audit.score)
                val checksObj = JSONObject()
                audit.checks.forEach { ch ->
                    checksObj.put(ch.headerName, "${ch.status.name}: ${ch.value ?: "missing"}")
                }
                headersObj.put("checks", checksObj)
            }
            put("http_headers", headersObj)

            val dnsObj = JSONObject()
            report.dnsResult?.let { dns ->
                dnsObj.put("domain", dns.domain)
                dnsObj.put("dnssec_validated", dns.dnssecValidated)
                val recs = JSONArray()
                dns.records.take(25).forEach { r ->
                    recs.put("${r.type} ${r.value}")
                }
                dnsObj.put("records", recs)
            }
            put("dns_records", dnsObj)

            val wifiObj = JSONObject()
            report.wifiFingerprint?.let { w ->
                wifiObj.put("ssid", w.ssid)
                wifiObj.put("security", w.securityType)
                wifiObj.put("band", w.bandLabel)
                wifiObj.put("rssi_dbm", w.rssiDbm)
                wifiObj.put("risk_flag", w.riskFlag ?: "NONE")
            }
            put("wifi", wifiObj)

            val localDevs = JSONArray()
            report.discoveredHosts.take(40).forEach { h ->
                localDevs.put(JSONObject().apply {
                    put("type", "host")
                    put("ip", h.ip)
                    put("hostname", h.hostname)
                    put("os_guess", h.osGuess)
                })
            }
            report.upnpDevices.take(25).forEach { u ->
                localDevs.put(JSONObject().apply {
                    put("type", "upnp")
                    put("name", u.friendlyName)
                    put("model", u.modelName)
                    put("ip", u.ip)
                })
            }
            report.mdnsServices.take(25).forEach { m ->
                localDevs.put(JSONObject().apply {
                    put("type", "mdns")
                    put("name", m.serviceName)
                    put("service", m.serviceType)
                    put("ip", m.hostIp)
                })
            }
            put("local_devices", localDevs)

            val extObj = JSONObject()
            report.externalIntel.forEach { ext ->
                extObj.put(ext.provider, JSONObject().apply {
                    put("open_ports", JSONArray(ext.openPorts))
                    put("vulns", JSONArray(ext.vulns))
                    put("tags", JSONArray(ext.tags))
                })
            }
            put("external_intel", extObj)
        }
        return root.toString(2)
    }

    fun serializeFull(report: ScanReport): String {
        val root = JSONObject().apply {
            put("localId", report.localId)
            put("cloudId", report.cloudId ?: "")
            put("target", report.target)
            put("resolvedTargetIp", report.resolvedTargetIp)
            put("profile", report.profile.name)
            put("timestampMillis", report.timestampMillis)
            put("durationMillis", report.durationMillis)
            put("threatScore", report.threatScore)
            put("riskLevel", report.riskLevel.name)
            put("summary", report.summary)
            put("osGuess", report.osGuess)
            put("smbV1Exposed", report.smbV1Exposed)
            put("rootPrivilegedUsed", report.rootPrivilegedUsed)
            put("aiReport", report.aiReport ?: "")
            put("threatBreakdown", JSONArray(report.threatBreakdown))

            put("discoveredHosts", JSONArray().apply {
                report.discoveredHosts.forEach { h ->
                    put(JSONObject().apply {
                        put("ip", h.ip)
                        put("hostname", h.hostname)
                        put("mac", h.mac)
                        put("reachableVia", h.reachableVia)
                        put("ttl", h.ttl ?: -1)
                        put("rttMs", h.rttMs)
                        put("openPorts", JSONArray(h.openPorts))
                        put("osGuess", h.osGuess)
                        put("riskScore", h.riskScore)
                    })
                }
            })

            put("ports", JSONArray().apply {
                report.ports.forEach { p ->
                    put(JSONObject().apply {
                        put("port", p.port)
                        put("hostIp", p.hostIp)
                        put("state", p.state.name)
                        put("service", p.service)
                        put("banner", p.banner)
                        put("responseTimeMs", p.responseTimeMs)
                        put("cves", JSONArray().apply {
                            p.cveMatches.forEach { c ->
                                put(JSONObject().apply {
                                    put("cveId", c.cveId)
                                    put("cvss", c.cvss)
                                    put("service", c.service)
                                    put("port", c.port)
                                    put("description", c.description)
                                    put("affected", c.affected)
                                    put("patchUrl", c.patchUrl)
                                })
                            }
                        })
                    })
                }
            })

            put("sslFindings", JSONArray().apply {
                report.sslFindings.forEach { s ->
                    put(JSONObject().apply {
                        put("port", s.port)
                        put("host", s.host)
                        put("subject", s.subject)
                        put("issuer", s.issuer)
                        put("sanList", JSONArray(s.sanList))
                        put("validFrom", s.validFrom)
                        put("validUntil", s.validUntil)
                        put("daysRemaining", s.daysRemaining)
                        put("serialNumber", s.serialNumber)
                        put("signatureAlgorithm", s.signatureAlgorithm)
                        put("supportedProtocols", JSONArray(s.supportedProtocols))
                        put("weakProtocols", JSONArray(s.weakProtocols))
                        put("cipherSuites", JSONArray(s.cipherSuites))
                        put("weakCiphers", JSONArray(s.weakCiphers))
                        put("selfSigned", s.selfSigned)
                        put("expired", s.expired)
                        put("hostnameMatch", s.hostnameMatch)
                        put("ctLogEntriesCount", s.ctLogEntriesCount)
                        put("ctIssuers", JSONArray(s.ctIssuers))
                    })
                }
            })

            put("httpHeadersAudits", JSONArray().apply {
                report.httpHeadersAudits.forEach { a ->
                    put(JSONObject().apply {
                        put("url", a.url)
                        put("statusCode", a.statusCode)
                        put("serverBanner", a.serverBanner)
                        put("score", a.score)
                        put("checks", JSONArray().apply {
                            a.checks.forEach { ch ->
                                put(JSONObject().apply {
                                    put("headerName", ch.headerName)
                                    put("value", ch.value ?: "")
                                    put("status", ch.status.name)
                                    put("recommendation", ch.recommendation)
                                })
                            }
                        })
                    })
                }
            })

            report.dnsResult?.let { d ->
                put("dnsResult", JSONObject().apply {
                    put("domain", d.domain)
                    put("dnssecValidated", d.dnssecValidated)
                    put("dohCrossVerified", d.dohCrossVerified)
                    put("resolvedIps", JSONArray(d.resolvedIps))
                    put("records", JSONArray().apply {
                        d.records.forEach { r ->
                            put(JSONObject().apply {
                                put("type", r.type)
                                put("name", r.name)
                                put("value", r.value)
                                put("ttl", r.ttl)
                            })
                        }
                    })
                })
            }

            report.wifiFingerprint?.let { w ->
                put("wifiFingerprint", JSONObject().apply {
                    put("connected", w.connected)
                    put("ssid", w.ssid)
                    put("bssid", w.bssid)
                    put("securityType", w.securityType)
                    put("rssiDbm", w.rssiDbm)
                    put("frequencyMhz", w.frequencyMhz)
                    put("bandLabel", w.bandLabel)
                    put("channel", w.channel)
                    put("linkSpeedMbps", w.linkSpeedMbps)
                    put("localIp", w.localIp)
                    put("gatewayIp", w.gatewayIp)
                    put("riskFlag", w.riskFlag ?: "")
                    put("dnsServers", JSONArray(w.dnsServers))
                    put("subnetMask", w.subnetMask)
                    put("estimatedDistanceMeters", w.estimatedDistanceMeters)
                    put("localRxBytesPerSec", w.localRxBytesPerSec)
                    put("localTxBytesPerSec", w.localTxBytesPerSec)
                })
            }

            put("connectedDevices", JSONArray().apply {
                report.connectedDevices.forEach { d ->
                    put(JSONObject().apply {
                        put("ip", d.ip)
                        put("mac", d.mac)
                        put("deviceName", d.deviceName)
                        put("vendor", d.vendor)
                        put("deviceType", d.deviceType)
                        put("osGuess", d.osGuess)
                        put("reachableVia", d.reachableVia)
                        put("firstSeenMillis", d.firstSeenMillis)
                        put("lastSeenMillis", d.lastSeenMillis)
                        put("rttMs", d.rttMs)
                        put("estimatedDistanceMeters", d.estimatedDistanceMeters)
                        put("distanceSource", d.distanceSource)
                        put("connectionEatLevel", d.connectionEatLevel)
                        put("connectionEatScore", d.connectionEatScore)
                        put("estimatedActivityNote", d.estimatedActivityNote)
                        put("potentialThreats", JSONArray(d.potentialThreats))
                        put("riskScore", d.riskScore)
                        put("isRouter", d.isRouter)
                        put("isThisDevice", d.isThisDevice)
                        put("modelGuess", d.modelGuess)
                        put("isRandomizedMac", d.isRandomizedMac)
                        put("openPorts", JSONArray().apply {
                            d.openPorts.forEach { p ->
                                put(JSONObject().apply {
                                    put("port", p.port)
                                    put("hostIp", p.hostIp)
                                    put("state", p.state.name)
                                    put("service", p.service)
                                    put("banner", p.banner)
                                    put("responseTimeMs", p.responseTimeMs)
                                })
                            }
                        })
                    })
                }
            })

            put("bluetoothDevices", JSONArray().apply {
                report.bluetoothDevices.forEach { b ->
                    put(JSONObject().apply {
                        put("name", b.name)
                        put("address", b.address)
                        put("rssi", b.rssi)
                        put("serviceUuids", JSONArray(b.serviceUuids))
                        put("paired", b.paired)
                    })
                }
            })

            put("upnpDevices", JSONArray().apply {
                report.upnpDevices.forEach { u ->
                    put(JSONObject().apply {
                        put("friendlyName", u.friendlyName)
                        put("modelName", u.modelName)
                        put("manufacturer", u.manufacturer)
                        put("ip", u.ip)
                        put("serverHeader", u.serverHeader)
                        put("locationUrl", u.locationUrl)
                        put("advertisedPorts", JSONArray(u.advertisedPorts))
                    })
                }
            })

            put("mdnsServices", JSONArray().apply {
                report.mdnsServices.forEach { m ->
                    put(JSONObject().apply {
                        put("serviceName", m.serviceName)
                        put("serviceType", m.serviceType)
                        put("hostIp", m.hostIp)
                        put("port", m.port)
                    })
                }
            })

            report.routerAudit?.let { r ->
                put("routerAudit", JSONObject().apply {
                    put("gatewayIp", r.gatewayIp)
                    put("adminReachable", r.adminReachable)
                    put("serverBanner", r.serverBanner)
                    put("pageTitle", r.pageTitle)
                    put("vendorGuess", r.vendorGuess)
                    put("firmwareHint", r.firmwareHint)
                    put("upnpEnabled", r.upnpEnabled)
                    put("wanAdminExposed", r.wanAdminExposed)
                    put("credentialAuditAdvisory", r.credentialAuditAdvisory)
                })
            }

            put("externalIntel", JSONArray().apply {
                report.externalIntel.forEach { e ->
                    put(JSONObject().apply {
                        put("provider", e.provider)
                        put("ip", e.ip)
                        put("openPorts", JSONArray(e.openPorts))
                        put("vulns", JSONArray(e.vulns))
                        put("tags", JSONArray(e.tags))
                        put("org", e.org)
                        put("lastSeen", e.lastSeen)
                        put("reportUrl", e.reportUrl)
                        put("error", e.error ?: "")
                    })
                }
            })
        }
        return root.toString()
    }

    fun deserializeFull(rawJson: String, fallbackId: String = ""): ScanReport? {
        return runCatching {
            val o = JSONObject(rawJson)
            val profileName = o.optString("profile", ScanProfile.STANDARD.name)
            val profile = ScanProfile.entries.firstOrNull { it.name == profileName } ?: ScanProfile.STANDARD
            val score = o.optInt("threatScore", 0)

            val hosts = o.optJSONArray("discoveredHosts")?.toList { h ->
                DiscoveredHost(
                    ip = h.optString("ip"),
                    hostname = h.optString("hostname"),
                    mac = h.optString("mac"),
                    reachableVia = h.optString("reachableVia"),
                    ttl = h.optInt("ttl", -1).takeIf { it > 0 },
                    rttMs = h.optLong("rttMs", 0L),
                    openPorts = h.optJSONArray("openPorts").toIntList(),
                    osGuess = h.optString("osGuess", "Unknown"),
                    riskScore = h.optInt("riskScore", 0)
                )
            } ?: emptyList()

            val ports = o.optJSONArray("ports")?.toList { p ->
                PortResult(
                    port = p.optInt("port"),
                    hostIp = p.optString("hostIp"),
                    state = PortState.entries.firstOrNull { it.name == p.optString("state") } ?: PortState.CLOSED,
                    service = p.optString("service"),
                    banner = p.optString("banner"),
                    responseTimeMs = p.optLong("responseTimeMs", 0L),
                    cveMatches = p.optJSONArray("cves")?.toList { c ->
                        CveMatch(
                            cveId = c.optString("cveId"),
                            cvss = c.optDouble("cvss", 0.0),
                            service = c.optString("service"),
                            port = c.optInt("port"),
                            description = c.optString("description"),
                            affected = c.optString("affected"),
                            patchUrl = c.optString("patchUrl")
                        )
                    } ?: emptyList()
                )
            } ?: emptyList()

            val sslFindings = o.optJSONArray("sslFindings")?.toList { s ->
                SslInfo(
                    port = s.optInt("port"),
                    host = s.optString("host"),
                    subject = s.optString("subject"),
                    issuer = s.optString("issuer"),
                    sanList = s.optJSONArray("sanList").toStringList(),
                    validFrom = s.optString("validFrom"),
                    validUntil = s.optString("validUntil"),
                    daysRemaining = s.optLong("daysRemaining", 0L),
                    serialNumber = s.optString("serialNumber"),
                    signatureAlgorithm = s.optString("signatureAlgorithm"),
                    supportedProtocols = s.optJSONArray("supportedProtocols").toStringList(),
                    weakProtocols = s.optJSONArray("weakProtocols").toStringList(),
                    cipherSuites = s.optJSONArray("cipherSuites").toStringList(),
                    weakCiphers = s.optJSONArray("weakCiphers").toStringList(),
                    selfSigned = s.optBoolean("selfSigned", false),
                    expired = s.optBoolean("expired", false),
                    hostnameMatch = s.optBoolean("hostnameMatch", true),
                    ctLogEntriesCount = s.optInt("ctLogEntriesCount", 0),
                    ctIssuers = s.optJSONArray("ctIssuers").toStringList()
                )
            } ?: emptyList()

            val headers = o.optJSONArray("httpHeadersAudits")?.toList { a ->
                HttpHeadersAudit(
                    url = a.optString("url"),
                    statusCode = a.optInt("statusCode"),
                    serverBanner = a.optString("serverBanner"),
                    score = a.optInt("score"),
                    checks = a.optJSONArray("checks")?.toList { ch ->
                        HttpHeaderCheck(
                            headerName = ch.optString("headerName"),
                            value = ch.optString("value").ifBlank { null },
                            status = HeaderStatus.entries.firstOrNull { it.name == ch.optString("status") } ?: HeaderStatus.FAIL,
                            recommendation = ch.optString("recommendation")
                        )
                    } ?: emptyList()
                )
            } ?: emptyList()

            val dns = o.optJSONObject("dnsResult")?.let { d ->
                DnsRecordsResult(
                    domain = d.optString("domain"),
                    dnssecValidated = d.optBoolean("dnssecValidated", false),
                    dohCrossVerified = d.optBoolean("dohCrossVerified", false),
                    resolvedIps = d.optJSONArray("resolvedIps").toStringList(),
                    records = d.optJSONArray("records")?.toList { r ->
                        DnsRecordEntry(
                            type = r.optString("type"),
                            name = r.optString("name"),
                            value = r.optString("value"),
                            ttl = r.optInt("ttl", 0)
                        )
                    } ?: emptyList()
                )
            }

            val wifi = o.optJSONObject("wifiFingerprint")?.let { w ->
                WifiFingerprint(
                    connected = w.optBoolean("connected", false),
                    ssid = w.optString("ssid"),
                    bssid = w.optString("bssid"),
                    securityType = w.optString("securityType"),
                    rssiDbm = w.optInt("rssiDbm", 0),
                    frequencyMhz = w.optInt("frequencyMhz", 0),
                    bandLabel = w.optString("bandLabel"),
                    channel = w.optInt("channel", 0),
                    linkSpeedMbps = w.optInt("linkSpeedMbps", 0),
                    localIp = w.optString("localIp"),
                    gatewayIp = w.optString("gatewayIp"),
                    riskFlag = w.optString("riskFlag").ifBlank { null },
                    dnsServers = w.optJSONArray("dnsServers").toStringList(),
                    subnetMask = w.optString("subnetMask", ""),
                    estimatedDistanceMeters = w.optDouble("estimatedDistanceMeters", 0.0),
                    localRxBytesPerSec = w.optLong("localRxBytesPerSec", 0L),
                    localTxBytesPerSec = w.optLong("localTxBytesPerSec", 0L)
                )
            }

            val connectedDevices = o.optJSONArray("connectedDevices")?.toList { d ->
                ConnectedDeviceDetail(
                    ip = d.optString("ip"),
                    mac = d.optString("mac"),
                    deviceName = d.optString("deviceName"),
                    vendor = d.optString("vendor"),
                    deviceType = d.optString("deviceType"),
                    osGuess = d.optString("osGuess", "Unknown"),
                    reachableVia = d.optString("reachableVia"),
                    firstSeenMillis = d.optLong("firstSeenMillis", System.currentTimeMillis()),
                    lastSeenMillis = d.optLong("lastSeenMillis", System.currentTimeMillis()),
                    rttMs = d.optLong("rttMs", 0L),
                    estimatedDistanceMeters = d.optDouble("estimatedDistanceMeters", 0.0),
                    distanceSource = d.optString("distanceSource"),
                    connectionEatLevel = d.optString("connectionEatLevel", "Light"),
                    connectionEatScore = d.optInt("connectionEatScore", 10),
                    estimatedActivityNote = d.optString("estimatedActivityNote"),
                    potentialThreats = d.optJSONArray("potentialThreats").toStringList(),
                    riskScore = d.optInt("riskScore", 0),
                    isRouter = d.optBoolean("isRouter", false),
                    isThisDevice = d.optBoolean("isThisDevice", false),
                    modelGuess = d.optString("modelGuess", ""),
                    isRandomizedMac = d.optBoolean("isRandomizedMac", false),
                    openPorts = d.optJSONArray("openPorts")?.toList { p ->
                        PortResult(
                            port = p.optInt("port"),
                            hostIp = p.optString("hostIp"),
                            state = PortState.entries.firstOrNull { it.name == p.optString("state") } ?: PortState.OPEN,
                            service = p.optString("service"),
                            banner = p.optString("banner"),
                            responseTimeMs = p.optLong("responseTimeMs", 0L)
                        )
                    } ?: emptyList()
                )
            } ?: emptyList()

            val bt = o.optJSONArray("bluetoothDevices")?.toList { b ->
                BluetoothDeviceInfo(
                    name = b.optString("name"),
                    address = b.optString("address"),
                    rssi = b.optInt("rssi"),
                    serviceUuids = b.optJSONArray("serviceUuids").toStringList(),
                    paired = b.optBoolean("paired", false)
                )
            } ?: emptyList()

            val upnp = o.optJSONArray("upnpDevices")?.toList { u ->
                UpnpDeviceInfo(
                    friendlyName = u.optString("friendlyName"),
                    modelName = u.optString("modelName"),
                    manufacturer = u.optString("manufacturer"),
                    ip = u.optString("ip"),
                    serverHeader = u.optString("serverHeader"),
                    locationUrl = u.optString("locationUrl"),
                    advertisedPorts = u.optJSONArray("advertisedPorts").toIntList()
                )
            } ?: emptyList()

            val mdns = o.optJSONArray("mdnsServices")?.toList { m ->
                MdnsServiceInfo(
                    serviceName = m.optString("serviceName"),
                    serviceType = m.optString("serviceType"),
                    hostIp = m.optString("hostIp"),
                    port = m.optInt("port")
                )
            } ?: emptyList()

            val router = o.optJSONObject("routerAudit")?.let { r ->
                RouterAuditInfo(
                    gatewayIp = r.optString("gatewayIp"),
                    adminReachable = r.optBoolean("adminReachable"),
                    serverBanner = r.optString("serverBanner"),
                    pageTitle = r.optString("pageTitle"),
                    vendorGuess = r.optString("vendorGuess"),
                    firmwareHint = r.optString("firmwareHint"),
                    upnpEnabled = r.optBoolean("upnpEnabled"),
                    wanAdminExposed = r.optBoolean("wanAdminExposed"),
                    credentialAuditAdvisory = r.optString("credentialAuditAdvisory")
                )
            }

            val ext = o.optJSONArray("externalIntel")?.toList { e ->
                ExternalIntelResult(
                    provider = e.optString("provider"),
                    ip = e.optString("ip"),
                    openPorts = e.optJSONArray("openPorts").toIntList(),
                    vulns = e.optJSONArray("vulns").toStringList(),
                    tags = e.optJSONArray("tags").toStringList(),
                    org = e.optString("org"),
                    lastSeen = e.optString("lastSeen"),
                    reportUrl = e.optString("reportUrl"),
                    error = e.optString("error").ifBlank { null }
                )
            } ?: emptyList()

            ScanReport(
                localId = o.optString("localId").ifBlank { fallbackId },
                cloudId = o.optString("cloudId").ifBlank { null },
                target = o.optString("target"),
                resolvedTargetIp = o.optString("resolvedTargetIp"),
                profile = profile,
                timestampMillis = o.optLong("timestampMillis", System.currentTimeMillis()),
                durationMillis = o.optLong("durationMillis", 0L),
                threatScore = score,
                riskLevel = RiskLevel.safeParse(o.optString("riskLevel")),
                summary = o.optString("summary"),
                osGuess = o.optString("osGuess", "Unknown"),
                smbV1Exposed = o.optBoolean("smbV1Exposed", false),
                discoveredHosts = hosts,
                ports = ports,
                sslFindings = sslFindings,
                httpHeadersAudits = headers,
                dnsResult = dns,
                wifiFingerprint = wifi,
                bluetoothDevices = bt,
                upnpDevices = upnp,
                mdnsServices = mdns,
                routerAudit = router,
                externalIntel = ext,
                threatBreakdown = o.optJSONArray("threatBreakdown").toStringList(),
                connectedDevices = connectedDevices,
                rootPrivilegedUsed = o.optBoolean("rootPrivilegedUsed", false),
                aiReport = o.optString("aiReport").ifBlank { null }
            )
        }.getOrNull()
    }

    fun compareScans(first: ScanReport, second: ScanReport): ScanDiffResult {
        val (older, newer) = if (first.timestampMillis <= second.timestampMillis) first to second else second to first
        val olderPorts = older.openPorts.map { it.port }.toSet()
        val newerPorts = newer.openPorts.map { it.port }.toSet()

        val oldHeaders = older.httpHeadersAudits.firstOrNull()?.checks?.associate { it.headerName to it.status } ?: emptyMap()
        val newHeaders = newer.httpHeadersAudits.firstOrNull()?.checks?.associate { it.headerName to it.status } ?: emptyMap()
        val headerChanges = (oldHeaders.keys + newHeaders.keys).mapNotNull { key ->
            val oldStatus = oldHeaders[key]
            val newStatus = newHeaders[key]
            if (oldStatus != newStatus) {
                "$key: ${oldStatus?.name ?: "N/A"} -> ${newStatus?.name ?: "N/A"}"
            } else null
        }

        val oldCves = older.allCves.map { it.cveId }.toSet()
        val newCves = newer.allCves.map { it.cveId }.toSet()

        return ScanDiffResult(
            olderTarget = older.target,
            newerTarget = newer.target,
            olderTimestamp = older.timestampMillis,
            newerTimestamp = newer.timestampMillis,
            scoreDelta = newer.threatScore - older.threatScore,
            newOpenPorts = (newerPorts - olderPorts).sorted(),
            closedPorts = (olderPorts - newerPorts).sorted(),
            headerChanges = headerChanges,
            newCves = (newCves - oldCves).sorted(),
            resolvedCves = (oldCves - newCves).sorted()
        )
    }

    private inline fun <T> JSONArray.toList(mapper: (JSONObject) -> T): List<T> =
        (0 until length()).mapNotNull { idx -> optJSONObject(idx)?.let(mapper) }

    private fun JSONArray?.toStringList(): List<String> =
        if (this == null) emptyList() else (0 until length()).map { optString(it) }

    private fun JSONArray?.toIntList(): List<Int> =
        if (this == null) emptyList() else (0 until length()).map { optInt(it) }
}
