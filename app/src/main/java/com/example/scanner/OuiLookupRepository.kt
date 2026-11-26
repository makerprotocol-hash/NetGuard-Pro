package com.example.scanner

import android.content.Context
import com.example.data.local.AssetCatalogSeeder
import com.example.data.local.NetGuardDatabase
import com.example.data.local.OuiDao
import com.example.data.local.OuiVendorEntity
import com.example.data.remote.ExternalIntelClient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

data class OuiResolution(
    val macNormalized: String,
    val prefix6: String,
    val vendor: String,
    val country: String = "",
    val source: String = "IEEE_LOCAL",
    val isRandomized: Boolean = false
)

/**
 * Hybrid MAC OUI Manufacturer Lookup Repository:
 * 1. Detects locally administered / randomized Wi-Fi MACs (LAA bit) without leaking to external APIs.
 * 2. Consults in-memory + Room SQLite `oui_database` seeded from bundled IEEE OUI JSON (`assets/oui_database.json`).
 * 3. Falls back to live IEEE OUI APIs (`maclookup.app` / `macvendors.com`) for unknown OUIs and persists
 *    newly discovered manufacturers back into Room for offline reuse across future scans.
 */
class OuiLookupRepository(
    private val ouiDao: OuiDao,
    private val seeder: AssetCatalogSeeder,
    private val intelClient: ExternalIntelClient
) {
    val cachedEntryCountFlow: Flow<Int> = ouiDao.observeCount()

    suspend fun ensureInitialized() = withContext(Dispatchers.IO) {
        seeder.ensureOuiSeeded(ouiDao)
        if (runtimeCache.isEmpty()) {
            val all = ouiDao.getAllOnce()
            all.forEach { entity ->
                runtimeCache[entity.prefix] = entity
            }
            DeviceClassifier.registerDynamicOuis(all.associate { it.prefix to it.vendor })
        }
    }

    suspend fun getCachedCount(): Int = withContext(Dispatchers.IO) {
        ensureInitialized()
        ouiDao.count()
    }

    suspend fun resolveVendorAccurate(
        mac: String,
        allowOnlineFallback: Boolean = true
    ): OuiResolution = withContext(Dispatchers.IO) {
        val hex = normalizeMacHex(mac)
        if (hex.length < 6) {
            return@withContext OuiResolution(
                macNormalized = mac.trim().uppercase(Locale.US),
                prefix6 = "",
                vendor = "Unknown Vendor",
                source = "INVALID_MAC"
            )
        }
        val prefix6 = hex.take(6)
        val macFormatted = hex.chunked(2).joinToString(":")

        // Check in-memory / Room IEEE database first
        ensureInitialized()
        val local = runtimeCache[prefix6] ?: ouiDao.findByPrefix(prefix6)?.also {
            runtimeCache[prefix6] = it
        }
        if (local != null) {
            return@withContext OuiResolution(
                macNormalized = macFormatted,
                prefix6 = prefix6,
                vendor = local.vendor,
                country = local.country,
                source = local.source,
                isRandomized = false
            )
        }

        // LAA randomized / private Wi-Fi MAC (2nd hex digit 2, 6, A, E) - never assigned by IEEE
        if (DeviceClassifier.isRandomizedMac(macFormatted)) {
            return@withContext OuiResolution(
                macNormalized = macFormatted,
                prefix6 = prefix6,
                vendor = "Private Wi-Fi MAC (Phone/Tablet)",
                source = "LAA_RANDOMIZED",
                isRandomized = true
            )
        }

        // Fallback to DeviceClassifier built-in fast map
        val fallbackBuiltin = DeviceClassifier.lookupBuiltinVendorOrNull(macFormatted)
        if (fallbackBuiltin != null) {
            return@withContext OuiResolution(
                macNormalized = macFormatted,
                prefix6 = prefix6,
                vendor = fallbackBuiltin,
                source = "BUILTIN_FAST_OUI"
            )
        }

        // Live API fallback + Room cache persistence
        if (allowOnlineFallback && negativeCache[prefix6] == null) {
            val apiResult = intelClient.lookupMacVendorOnline(macFormatted)
            if (apiResult != null) {
                val entity = OuiVendorEntity(
                    prefix = prefix6,
                    vendor = apiResult.company,
                    country = apiResult.country,
                    source = apiResult.source,
                    updatedAtMillis = System.currentTimeMillis()
                )
                ouiDao.upsert(entity)
                runtimeCache[prefix6] = entity
                DeviceClassifier.registerDynamicOuis(mapOf(prefix6 to entity.vendor))
                return@withContext OuiResolution(
                    macNormalized = macFormatted,
                    prefix6 = prefix6,
                    vendor = apiResult.company,
                    country = apiResult.country,
                    source = apiResult.source,
                    isRandomized = false
                )
            } else {
                negativeCache[prefix6] = System.currentTimeMillis()
            }
        }

        OuiResolution(
            macNormalized = macFormatted,
            prefix6 = prefix6,
            vendor = "Network Device",
            source = "UNASSIGNED"
        )
    }

    suspend fun batchResolveVendors(
        macs: Collection<String>,
        allowOnlineFallback: Boolean = true
    ): Map<String, OuiResolution> = coroutineScope {
        ensureInitialized()
        val uniqueMacs = macs.map { it.trim().uppercase(Locale.US) }
            .filter { normalizeMacHex(it).length >= 6 }
            .distinct()
            .take(40)
        val sem = Semaphore(4)
        var onlineBudget = 12
        val lock = Any()
        uniqueMacs.map { mac ->
            async(Dispatchers.IO) {
                val hex = normalizeMacHex(mac).take(6)
                val needsOnline = runtimeCache[hex] == null &&
                    !DeviceClassifier.isRandomizedMac(mac) &&
                    DeviceClassifier.lookupBuiltinVendorOrNull(mac) == null &&
                    negativeCache[hex] == null
                val canOnline = if (allowOnlineFallback && needsOnline) {
                    synchronized(lock) {
                        if (onlineBudget > 0) {
                            onlineBudget--
                            true
                        } else false
                    }
                } else false
                sem.withPermit {
                    mac to resolveVendorAccurate(mac, allowOnlineFallback = canOnline)
                }
            }
        }.awaitAll().toMap()
    }

    companion object {
        private val runtimeCache = ConcurrentHashMap<String, OuiVendorEntity>()
        private val negativeCache = ConcurrentHashMap<String, Long>()

        fun normalizeMacHex(mac: String): String =
            mac.replace(Regex("[^0-9A-Fa-f]"), "").uppercase(Locale.US)

        fun createFromContext(context: Context): OuiLookupRepository {
            val appCtx = context.applicationContext
            val db = NetGuardDatabase.getInstance(appCtx)
            val seeder = AssetCatalogSeeder(appCtx, db.cveDao(), db.ouiDao())
            return OuiLookupRepository(db.ouiDao(), seeder, ExternalIntelClient())
        }
    }
}
