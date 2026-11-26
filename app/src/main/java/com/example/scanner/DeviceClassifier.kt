package com.example.scanner

import android.os.Build
import com.example.model.BluetoothDeviceInfo
import com.example.model.MdnsServiceInfo
import com.example.model.PortResult
import com.example.model.PortState
import com.example.model.RouterAuditInfo
import com.example.model.UpnpDeviceInfo
import com.example.model.WifiFingerprint
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

data class RichDeviceIdentity(
    val displayName: String,
    val vendor: String,
    val modelGuess: String,
    val osGuess: String,
    val deviceType: String,
    val isRandomizedMac: Boolean
)

/**
 * Advanced LAN device identification engine:
 * - Maps Apple hardware identifiers (iPhone17,1 -> iPhone 16 Pro, iPhone10,6 -> iPhone X, etc.)
 * - Probes raw NetBIOS (UDP/137 NBSTAT) to extract Windows/Android/NAS computer names
 * - Sends raw multicast mDNS PTR queries (224.0.0.251:5353) to capture iOS/macOS/Cast/Printer names
 * - Enriches vendor using expanded MAC OUI database + randomized MAC detection
 */
object DeviceClassifier {

    private val appleHardwareModels = mapOf(
        "iPhone18," to "Apple iPhone 17 Series",
        "iPhone17,1" to "Apple iPhone 16 Pro",
        "iPhone17,2" to "Apple iPhone 16 Pro Max",
        "iPhone17,3" to "Apple iPhone 16",
        "iPhone17,4" to "Apple iPhone 16 Plus",
        "iPhone17,5" to "Apple iPhone 16e",
        "iPhone16,1" to "Apple iPhone 15 Pro",
        "iPhone16,2" to "Apple iPhone 15 Pro Max",
        "iPhone15,4" to "Apple iPhone 15",
        "iPhone15,5" to "Apple iPhone 15 Plus",
        "iPhone15,2" to "Apple iPhone 14 Pro",
        "iPhone15,3" to "Apple iPhone 14 Pro Max",
        "iPhone14,7" to "Apple iPhone 14",
        "iPhone14,8" to "Apple iPhone 14 Plus",
        "iPhone14,6" to "Apple iPhone SE (3rd Gen)",
        "iPhone14,2" to "Apple iPhone 13 Pro",
        "iPhone14,3" to "Apple iPhone 13 Pro Max",
        "iPhone14,5" to "Apple iPhone 13",
        "iPhone14,4" to "Apple iPhone 13 mini",
        "iPhone13,2" to "Apple iPhone 12",
        "iPhone13,3" to "Apple iPhone 12 Pro",
        "iPhone13,4" to "Apple iPhone 12 Pro Max",
        "iPhone13,1" to "Apple iPhone 12 mini",
        "iPhone12,8" to "Apple iPhone SE (2nd Gen)",
        "iPhone12,1" to "Apple iPhone 11",
        "iPhone12,3" to "Apple iPhone 11 Pro",
        "iPhone12,5" to "Apple iPhone 11 Pro Max",
        "iPhone11,2" to "Apple iPhone XS",
        "iPhone11,6" to "Apple iPhone XS Max",
        "iPhone11,8" to "Apple iPhone XR",
        "iPhone10,3" to "Apple iPhone X",
        "iPhone10,6" to "Apple iPhone X",
        "iPhone10,1" to "Apple iPhone 8",
        "iPhone10,4" to "Apple iPhone 8",
        "iPhone10,2" to "Apple iPhone 8 Plus",
        "iPhone10,5" to "Apple iPhone 8 Plus",
        "iPad16," to "Apple iPad Pro M4",
        "iPad14," to "Apple iPad Pro / Air",
        "iPad13," to "Apple iPad",
        "MacBookPro" to "Apple MacBook Pro",
        "MacBookAir" to "Apple MacBook Air",
        "Macmini" to "Apple Mac mini",
        "iMac" to "Apple iMac",
        "AppleTV" to "Apple TV"
    )

    private val ouiDatabase = mapOf(
        // Apple
        "00:1B:63" to "Apple", "00:1C:B3" to "Apple", "00:1E:52" to "Apple", "00:25:00" to "Apple",
        "04:0C:CE" to "Apple", "14:98:77" to "Apple", "28:CF:E9" to "Apple", "3C:15:C2" to "Apple",
        "40:CB:C0" to "Apple", "58:55:CA" to "Apple", "60:F8:1D" to "Apple", "70:56:81" to "Apple",
        "84:38:35" to "Apple", "A4:83:E7" to "Apple", "AC:BC:32" to "Apple", "BC:52:B7" to "Apple",
        "D0:03:4B" to "Apple", "F0:18:98" to "Apple", "F4:5C:89" to "Apple", "F8:FF:C2" to "Apple",
        // Samsung
        "00:12:FB" to "Samsung", "00:16:32" to "Samsung", "10:1D:C0" to "Samsung", "24:4B:81" to "Samsung",
        "34:23:BA" to "Samsung", "50:01:BB" to "Samsung", "5C:0A:5B" to "Samsung", "78:47:1D" to "Samsung",
        "84:25:DB" to "Samsung", "8C:77:12" to "Samsung", "A0:CC:2B" to "Samsung", "BC:14:EF" to "Samsung",
        "CC:07:AB" to "Samsung", "E4:7C:F9" to "Samsung", "F4:7B:5E" to "Samsung",
        // Google / Pixel / Nest
        "18:B4:30" to "Google Nest", "3C:5A:B4" to "Google", "54:60:09" to "Google Cast",
        "94:EB:2C" to "Google", "A4:77:33" to "Google", "D8:6C:63" to "Google Pixel",
        "F4:F5:D8" to "Google Cast", "F8:8F:CA" to "Google",
        // Xiaomi / Redmi / POCO
        "04:CF:8C" to "Xiaomi", "14:F6:5A" to "Xiaomi", "28:6C:07" to "Xiaomi", "34:CE:00" to "Xiaomi",
        "50:64:2B" to "Xiaomi", "64:09:80" to "Xiaomi", "74:23:44" to "Xiaomi", "78:11:DC" to "Xiaomi",
        "8C:BE:BE" to "Xiaomi", "98:FA:E3" to "Xiaomi", "F8:A4:5F" to "Xiaomi",
        // OnePlus / OPPO / Realme / Vivo
        "1C:77:F6" to "OnePlus", "94:65:2D" to "OnePlus", "C0:EE:FB" to "OnePlus",
        "18:01:F1" to "OPPO", "A4:3B:FA" to "OPPO", "E4:58:B8" to "Realme", "FC:1A:11" to "Vivo",
        // Huawei / Honor
        "00:0F:E2" to "Huawei", "00:E0:FC" to "Huawei", "24:69:68" to "Huawei", "48:46:FB" to "Huawei",
        "70:8A:09" to "Huawei", "AC:E2:D3" to "Huawei", "E0:24:7F" to "Huawei",
        // Routers & Network Infrastructure
        "1C:3B:F3" to "TP-Link", "50:C7:BF" to "TP-Link", "60:32:B1" to "TP-Link", "98:DA:C4" to "TP-Link",
        "B0:BE:76" to "TP-Link", "D8:07:B6" to "TP-Link", "E8:48:B8" to "TP-Link", "F4:F2:6D" to "TP-Link",
        "04:D4:C4" to "ASUS", "10:7B:44" to "ASUS", "2C:FD:A1" to "ASUS", "38:D5:47" to "ASUS",
        "AC:9E:17" to "ASUS", "B0:6E:BF" to "ASUS",
        "00:14:6C" to "Netgear", "20:4E:7F" to "Netgear", "28:C6:8E" to "Netgear", "44:94:FC" to "Netgear",
        "9C:3D:CF" to "Netgear", "A4:2B:8C" to "Netgear",
        "18:E8:29" to "Ubiquiti", "24:5A:4C" to "Ubiquiti", "44:D9:E7" to "Ubiquiti", "74:83:C2" to "Ubiquiti",
        "80:2A:A8" to "Ubiquiti", "FC:EC:DA" to "Ubiquiti",
        "4C:5E:0C" to "MikroTik", "64:D1:54" to "MikroTik", "B8:69:F4" to "MikroTik", "CC:2D:E0" to "MikroTik",
        "D4:CA:6D" to "MikroTik",
        "00:18:E7" to "D-Link", "1C:7E:E5" to "D-Link", "C8:BE:19" to "D-Link",
        "00:1A:70" to "Linksys", "20:AA:4B" to "Linksys", "C0:56:27" to "Linksys",
        "00:1A:2B" to "Ayecom / Gateway",
        // PC / Laptop / Server NICs
        "00:0C:29" to "VMware", "00:50:56" to "VMware ESXi", "08:00:27" to "VirtualBox",
        "0C:8B:FD" to "Intel", "34:13:E8" to "Intel", "48:51:B7" to "Intel", "8C:EC:4B" to "Dell",
        "00:1E:C9" to "Dell", "D4:BE:D9" to "Dell", "3C:97:0E" to "Lenovo", "00:E0:4C" to "Realtek",
        "B8:27:EB" to "Raspberry Pi", "DC:A6:32" to "Raspberry Pi", "E4:5F:01" to "Raspberry Pi",
        "2C:CF:67" to "Raspberry Pi", "D8:3A:DD" to "Raspberry Pi",
        // IoT / Smart Home / Printers / Consoles / Cameras
        "00:17:88" to "Philips Hue", "14:91:82" to "Belkin Wemo", "24:0A:C4" to "Espressif IoT",
        "30:AE:A4" to "Espressif IoT", "3C:71:BF" to "Espressif IoT", "84:CC:A8" to "Espressif IoT",
        "A0:20:A6" to "Espressif IoT", "B4:E6:2D" to "Espressif IoT", "DC:4F:22" to "Espressif IoT",
        "00:17:C4" to "HP", "3C:D9:2B" to "HP", "48:BA:4E" to "HP Printer",
        "00:1E:8F" to "Canon", "00:26:AB" to "Epson", "00:1B:A9" to "Brother",
        "44:65:0D" to "Amazon Echo", "68:37:E9" to "Amazon", "F0:27:2D" to "Amazon",
        "B0:A7:37" to "Roku", "DC:3A:5E" to "Roku", "00:0E:58" to "Sonos", "5C:AA:FD" to "Sonos",
        "00:D9:D1" to "Sony PlayStation", "28:3F:69" to "Sony", "7C:BB:8A" to "Nintendo",
        "98:B6:E9" to "Nintendo", "7C:ED:8D" to "Microsoft Xbox", "28:18:78" to "Microsoft",
        "44:19:B6" to "Hikvision Camera", "BC:AD:28" to "Hikvision Camera", "E0:50:8B" to "Dahua Camera"
    )

    private val dynamicOuiMap = ConcurrentHashMap<String, String>()

    fun registerDynamicOuis(entries: Map<String, String>) {
        entries.forEach { (prefix, vendor) ->
            val hex = prefix.replace(Regex("[^0-9A-Fa-f]"), "").uppercase(Locale.US).take(6)
            if (hex.length == 6 && vendor.isNotBlank()) {
                dynamicOuiMap[hex] = vendor
            }
        }
    }

    fun lookupBuiltinVendorOrNull(mac: String): String? {
        val hex = mac.replace(Regex("[^0-9A-Fa-f]"), "").uppercase(Locale.US)
        if (hex.length < 6) return null
        val colonPrefix = hex.take(6).chunked(2).joinToString(":")
        return ouiDatabase[colonPrefix]
    }

    fun lookupVendor(mac: String): String {
        val hex = mac.replace(Regex("[^0-9A-Fa-f]"), "").uppercase(Locale.US)
        if (hex.length < 6) return "Unknown Vendor"
        val prefix6 = hex.take(6)
        val colonPrefix = prefix6.chunked(2).joinToString(":")
        dynamicOuiMap[prefix6]?.let { return it }
        ouiDatabase[colonPrefix]?.let { return it }
        if (isRandomizedMac(colonPrefix)) return "Private Wi-Fi MAC (Phone/Tablet)"
        return "Network Device"
    }

    fun isRandomizedMac(mac: String): Boolean {
        val hex = mac.replace(Regex("[^0-9A-Fa-f]"), "").uppercase(Locale.US)
        if (hex.length < 2) return false
        return hex[1] in setOf('2', '6', 'A', 'E')
    }

    fun mapHardwareModel(rawHint: String): String? {
        if (rawHint.isBlank()) return null
        appleHardwareModels.entries.firstOrNull { rawHint.contains(it.key, ignoreCase = true) }?.let {
            return it.value
        }
        val upper = rawHint.uppercase(Locale.US)
        return when {
            "SM-S938" in upper -> "Samsung Galaxy S25 Ultra"
            "SM-S936" in upper -> "Samsung Galaxy S25+"
            "SM-S931" in upper -> "Samsung Galaxy S25"
            "SM-S928" in upper -> "Samsung Galaxy S24 Ultra"
            "SM-S926" in upper -> "Samsung Galaxy S24+"
            "SM-S921" in upper -> "Samsung Galaxy S24"
            "SM-S918" in upper -> "Samsung Galaxy S23 Ultra"
            "SM-S916" in upper -> "Samsung Galaxy S23+"
            "SM-S911" in upper -> "Samsung Galaxy S23"
            "SM-S908" in upper -> "Samsung Galaxy S22 Ultra"
            "SM-S901" in upper -> "Samsung Galaxy S22"
            "SM-G998" in upper -> "Samsung Galaxy S21 Ultra"
            "SM-A556" in upper -> "Samsung Galaxy A55"
            "SM-A546" in upper -> "Samsung Galaxy A54"
            "SM-A356" in upper -> "Samsung Galaxy A35"
            "SM-F956" in upper -> "Samsung Galaxy Z Fold6"
            "SM-F741" in upper -> "Samsung Galaxy Z Flip6"
            "GALAXY S25" in upper -> "Samsung Galaxy S25"
            "GALAXY S24" in upper -> "Samsung Galaxy S24"
            "GALAXY S23" in upper -> "Samsung Galaxy S23"
            "PIXEL 9 PRO" in upper -> "Google Pixel 9 Pro"
            "PIXEL 9" in upper -> "Google Pixel 9"
            "PIXEL 8 PRO" in upper -> "Google Pixel 8 Pro"
            "PIXEL 8" in upper -> "Google Pixel 8"
            "PIXEL 7" in upper -> "Google Pixel 7"
            "IPHONE 16 PRO MAX" in upper -> "Apple iPhone 16 Pro Max"
            "IPHONE 16 PRO" in upper -> "Apple iPhone 16 Pro"
            "IPHONE 16" in upper -> "Apple iPhone 16"
            "IPHONE 15 PRO" in upper -> "Apple iPhone 15 Pro"
            "IPHONE 15" in upper -> "Apple iPhone 15"
            "IPHONE 14" in upper -> "Apple iPhone 14"
            "IPHONE 13" in upper -> "Apple iPhone 13"
            "IPHONE 12" in upper -> "Apple iPhone 12"
            "IPHONE 11" in upper -> "Apple iPhone 11"
            "IPHONE XR" in upper -> "Apple iPhone XR"
            "IPHONE XS" in upper -> "Apple iPhone XS"
            "IPHONE X" in upper -> "Apple iPhone X"
            "REDMI NOTE" in upper -> "Xiaomi Redmi Note"
            "XIAOMI 14" in upper -> "Xiaomi 14"
            "POCO" in upper -> "Xiaomi POCO Phone"
            "ONEPLUS" in upper -> "OnePlus Smartphone"
            else -> null
        }
    }

    /**
     * Queries a LAN IP on UDP port 137 (NetBIOS Name Service NBSTAT) to get exact hostnames
     * for Windows PCs, NAS appliances, macOS Samba shares, and some Android/Linux hosts.
     */
    fun queryNetbiosName(ip: String, timeoutMs: Int = 260): String? = runCatching {
        val nbstatReq = byteArrayOf(
            0x82.toByte(), 0x28, // Transaction ID
            0x00, 0x00, // Flags
            0x00, 0x01, // Questions: 1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x20, // Length 32
            0x43, 0x4b, // '*'
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x41, // Padding 'A'
            0x00, // End of name
            0x00, 0x21, // Type: NBSTAT
            0x00, 0x01  // Class: IN
        )
        DatagramSocket().use { sock ->
            sock.soTimeout = timeoutMs
            sock.send(DatagramPacket(nbstatReq, nbstatReq.size, InetAddress.getByName(ip), 137))
            val buf = ByteArray(1024)
            val resp = DatagramPacket(buf, buf.size)
            sock.receive(resp)
            if (resp.length < 58) return@runCatching null
            val numNames = buf[56].toInt() and 0xFF
            var offset = 57
            for (i in 0 until minOf(numNames, 10)) {
                if (offset + 18 > resp.length) break
                val rawName = String(buf, offset, 15, Charsets.US_ASCII).trim()
                val suffix = buf[offset + 15].toInt() and 0xFF
                val flags = ((buf[offset + 16].toInt() and 0xFF) shl 8) or (buf[offset + 17].toInt() and 0xFF)
                val isGroup = (flags and 0x8000) != 0
                if (!isGroup && rawName.isNotBlank() && (suffix == 0x00 || suffix == 0x20)) {
                    return@runCatching rawName
                }
                offset += 18
            }
            null
        }
    }.getOrNull()

    /**
     * Raw mDNS multicast DNS-SD query (224.0.0.251:5353) to capture real device names
     * & Apple/Google model strings (`_companion-link._tcp.local`, `_airplay._tcp.local`,
     * `_googlecast._tcp.local`, `_device-info._tcp.local`).
     */
    fun queryMdnsMulticast(timeoutMs: Int = 1200): List<MdnsServiceInfo> {
        val found = linkedMapOf<String, MdnsServiceInfo>()
        val queries = listOf(
            "_companion-link._tcp.local",
            "_airplay._tcp.local",
            "_googlecast._tcp.local",
            "_device-info._tcp.local",
            "_ipp._tcp.local",
            "_workstation._tcp.local"
        )
        runCatching {
            DatagramSocket().use { sock ->
                sock.soTimeout = 350
                val group = InetAddress.getByName("224.0.0.251")
                queries.forEach { qName ->
                    val pkt = buildMdnsPtrQuery(qName)
                    runCatching { sock.send(DatagramPacket(pkt, pkt.size, group, 5353)) }
                }
                val deadline = System.currentTimeMillis() + timeoutMs
                val buf = ByteArray(4096)
                while (System.currentTimeMillis() < deadline) {
                    val dp = DatagramPacket(buf, buf.size)
                    try {
                        sock.receive(dp)
                        val hostIp = dp.address.hostAddress ?: continue
                        val strings = extractReadableLabels(dp.data, dp.length)
                        val bestLabel = strings.firstOrNull { label ->
                            label.length in 3..48 &&
                                !label.startsWith("_") &&
                                !label.equals("local", true) &&
                                !label.equals("tcp", true) &&
                                !label.equals("udp", true)
                        }.orEmpty()
                        val modelHint = strings.firstOrNull {
                            it.contains("model=", true) ||
                                it.contains("iPhone", true) ||
                                it.contains("iPad", true) ||
                                it.contains("MacBook", true) ||
                                it.contains("Galaxy", true) ||
                                it.contains("Pixel", true) ||
                                it.contains("md=", true) ||
                                it.contains("fn=", true)
                        }.orEmpty()

                        val display = when {
                            modelHint.startsWith("fn=", true) -> modelHint.substringAfter("=").trim()
                            modelHint.isNotBlank() && bestLabel.isNotBlank() -> "$bestLabel ($modelHint)"
                            modelHint.isNotBlank() -> modelHint
                            bestLabel.isNotBlank() -> bestLabel
                            else -> continue
                        }
                        val key = "$hostIp|$display"
                        if (!found.containsKey(key)) {
                            found[key] = MdnsServiceInfo(
                                serviceName = display,
                                serviceType = strings.firstOrNull { it.startsWith("_") } ?: "_mdns._tcp",
                                hostIp = hostIp,
                                port = 5353
                            )
                        }
                    } catch (_: Exception) {
                        break
                    }
                }
            }
        }
        return found.values.toList()
    }

    private fun buildMdnsPtrQuery(fqdn: String): ByteArray {
        val out = ByteArrayOutputStream()
        // Header: ID=0, Flags=0, QDCOUNT=1, AN/NS/AR=0
        out.write(byteArrayOf(0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        fqdn.split(".").filter { it.isNotBlank() }.forEach { label ->
            val bytes = label.toByteArray(Charsets.UTF_8)
            out.write(bytes.size and 0xFF)
            out.write(bytes)
        }
        out.write(0x00) // Root terminator
        out.write(byteArrayOf(0x00, 0x0C)) // QTYPE PTR (12)
        out.write(byteArrayOf(0x00, 0x01)) // QCLASS IN (1)
        return out.toByteArray()
    }

    private fun extractReadableLabels(data: ByteArray, length: Int): List<String> {
        val tokens = mutableListOf<String>()
        val cur = StringBuilder()
        for (i in 12 until length) {
            val b = data[i].toInt() and 0xFF
            if (b in 32..126) {
                cur.append(b.toChar())
            } else {
                if (cur.length >= 3) tokens += cur.toString().trim()
                cur.clear()
            }
        }
        if (cur.length >= 3) tokens += cur.toString().trim()
        return tokens.distinct()
    }

    fun resolveRichDeviceIdentity(
        ip: String,
        mac: String,
        isRouter: Boolean,
        isThisDevice: Boolean,
        wifi: WifiFingerprint?,
        routerAudit: RouterAuditInfo?,
        upnpList: List<UpnpDeviceInfo>,
        mdnsList: List<MdnsServiceInfo>,
        netbiosName: String?,
        rdnsHostname: String?,
        hostPorts: List<PortResult>,
        hostOsHint: String?,
        bleDevices: List<BluetoothDeviceInfo>,
        resolvedVendorOverride: String? = null
    ): RichDeviceIdentity {
        val cleanOverride = resolvedVendorOverride?.takeIf {
            it.isNotBlank() && it != "Unknown Vendor" && it != "Network Device"
        }
        val vendor = when {
            isRouter && !routerAudit?.vendorGuess.isNullOrBlank() && routerAudit?.vendorGuess != "Generic Embedded Gateway" ->
                routerAudit!!.vendorGuess
            isRouter && cleanOverride != null && !cleanOverride.startsWith("Private Wi-Fi") ->
                cleanOverride
            isThisDevice -> Build.MANUFACTURER.replaceFirstChar { it.uppercase() }
            cleanOverride != null -> cleanOverride
            else -> lookupVendor(mac)
        }
        val randomized = isRandomizedMac(mac) && !isRouter && !isThisDevice

        val openNums = hostPorts.filter { it.state == PortState.OPEN }.map { it.port }.toSet()
        val upnpFriendly = upnpList.firstOrNull()?.friendlyName?.takeIf { it.isNotBlank() }
        val upnpModel = upnpList.firstOrNull()?.modelName?.takeIf { it.isNotBlank() && it != "UPnP Service" }
        val mdnsNames = mdnsList.map { it.serviceName }.filter { it.isNotBlank() }
        val mdnsTypes = mdnsList.map { it.serviceType }.joinToString(" ").lowercase(Locale.US)
        val combinedHints = (mdnsNames + listOfNotNull(upnpFriendly, upnpModel, netbiosName, rdnsHostname)).joinToString(" ")

        val mappedModel = mapHardwareModel(combinedHints)

        val isAppleHost = 62078 in openNums ||
            548 in openNums ||
            "apple" in vendor.lowercase(Locale.US) ||
            "companion-link" in mdnsTypes ||
            "apple-mobdev" in mdnsTypes ||
            "airplay" in mdnsTypes ||
            "raop" in mdnsTypes ||
            "iphone" in combinedHints.lowercase(Locale.US) ||
            "ipad" in combinedHints.lowercase(Locale.US) ||
            "macbook" in combinedHints.lowercase(Locale.US)

        val isAndroidHost = 5555 in openNums ||
            "adb-tls" in mdnsTypes ||
            "samsung" in vendor.lowercase(Locale.US) ||
            "google" in vendor.lowercase(Locale.US) ||
            "xiaomi" in vendor.lowercase(Locale.US) ||
            "oneplus" in vendor.lowercase(Locale.US) ||
            "oppo" in vendor.lowercase(Locale.US) ||
            "realme" in vendor.lowercase(Locale.US) ||
            "vivo" in vendor.lowercase(Locale.US) ||
            "huawei" in vendor.lowercase(Locale.US) ||
            listOf("android", "galaxy", "pixel", "redmi", "poco", "oneplus", "xiaomi").any { it in combinedHints.lowercase(Locale.US) }

        val cleanRdns = rdnsHostname?.takeIf { it.isNotBlank() && it != ip && !it.endsWith(".in-addr.arpa") }
        val cleanMdns = mdnsNames.firstOrNull { !it.startsWith("_") }?.substringBefore(" (")

        val bleMatch = bleDevices.firstOrNull { b ->
            val bn = b.name
            bn.isNotBlank() && bn != "Unknown BLE" && bn != "BLE Device" &&
                (combinedHints.contains(bn, true) || (!randomized && bn.contains(vendor, true)))
        }

        val displayName = when {
            isRouter -> {
                val ssid = wifi?.ssid?.takeIf { it.isNotBlank() && !it.contains("Permission", true) }
                val base = routerAudit?.vendorGuess?.takeIf { it != "Generic Embedded Gateway" } ?: "Wi-Fi Router"
                if (ssid != null) "$base ($ssid)" else "$base ($ip)"
            }
            isThisDevice -> "${Build.MANUFACTURER.replaceFirstChar { it.uppercase() }} ${Build.MODEL} (This Phone)"
            mappedModel != null && cleanMdns != null && !cleanMdns.equals(mappedModel, true) -> "$cleanMdns • $mappedModel"
            mappedModel != null -> mappedModel
            upnpFriendly != null && upnpModel != null -> "$upnpFriendly ($upnpModel)"
            upnpFriendly != null -> upnpFriendly
            cleanMdns != null -> cleanMdns
            !netbiosName.isNullOrBlank() -> netbiosName
            cleanRdns != null -> cleanRdns.substringBefore(".local").substringBefore(".lan")
            isAppleHost -> "Apple iPhone / iOS Device (${ip.substringAfterLast(".")})"
            isAndroidHost -> "$vendor Android Phone (${ip.substringAfterLast(".")})"
            bleMatch != null -> "${bleMatch.name} (${ip.substringAfterLast(".")})"
            vendor != "Unknown Vendor" && vendor != "Network Device" && !vendor.startsWith("Private Wi-Fi") ->
                "$vendor Device (${ip.substringAfterLast(".")})"
            randomized -> "Mobile Phone / Private MAC (${ip.substringAfterLast(".")})"
            else -> "LAN Device ($ip)"
        }

        val osGuess = when {
            isThisDevice -> "Android ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})"
            isRouter -> routerAudit?.vendorGuess?.let { "$it Firmware" } ?: "Router Firmware"
            "iphone" in displayName.lowercase() || "ipad" in displayName.lowercase() || 62078 in openNums -> "Apple iOS / iPadOS"
            "macbook" in displayName.lowercase() || "imac" in displayName.lowercase() || 548 in openNums -> "Apple macOS"
            isAndroidHost -> "Android OS"
            445 in openNums || 3389 in openNums || !netbiosName.isNullOrBlank() -> "Windows / SMB"
            !hostOsHint.isNullOrBlank() && hostOsHint != "Unknown" -> hostOsHint
            else -> "Embedded / Linux"
        }

        val modelGuess = mappedModel
            ?: upnpModel
            ?: cleanMdns
            ?: netbiosName
            ?: if (isThisDevice) Build.MODEL else if (isAppleHost) "Apple iOS / macOS Hardware" else if (isAndroidHost) "$vendor Android" else vendor

        val deviceType = when {
            isRouter -> "Gateway Router"
            isThisDevice -> "This Android Phone"
            631 in openNums || 9100 in openNums || "printer" in displayName.lowercase() -> "Network Printer"
            isAppleHost && "mac" !in displayName.lowercase() -> "Apple iPhone / iPad"
            isAndroidHost || randomized -> "Android Phone / Mobile"
            8008 in openNums || 8009 in openNums || "tv" in displayName.lowercase() || "cast" in displayName.lowercase() || "roku" in displayName.lowercase() -> "Smart TV / Media"
            554 in openNums || "camera" in displayName.lowercase() || "espressif" in vendor.lowercase() -> "IoT / Smart Camera"
            445 in openNums || 3389 in openNums || 22 in openNums -> "PC / Workstation / NAS"
            else -> "Connected LAN Device"
        }

        return RichDeviceIdentity(
            displayName = displayName,
            vendor = vendor,
            modelGuess = modelGuess,
            osGuess = osGuess,
            deviceType = deviceType,
            isRandomizedMac = randomized
        )
    }
}
