package com.example.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

@Database(
    entities = [LocalScanEntity::class, CveEntity::class, OuiVendorEntity::class],
    version = 2,
    exportSchema = false
)
abstract class NetGuardDatabase : RoomDatabase() {
    abstract fun scanDao(): ScanDao
    abstract fun cveDao(): CveDao
    abstract fun ouiDao(): OuiDao

    companion object {
        @Volatile
        private var INSTANCE: NetGuardDatabase? = null

        private val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `oui_database` (
                        `prefix` TEXT NOT NULL,
                        `vendor` TEXT NOT NULL,
                        `country` TEXT NOT NULL,
                        `source` TEXT NOT NULL,
                        `updatedAtMillis` INTEGER NOT NULL,
                        PRIMARY KEY(`prefix`)
                    )
                    """.trimIndent()
                )
            }
        }

        fun getInstance(context: Context): NetGuardDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    NetGuardDatabase::class.java,
                    "netguard_pro.db"
                )
                    .addMigrations(MIGRATION_1_2)
                    .build()
                    .also { INSTANCE = it }
            }
        }
    }
}

class AssetCatalogSeeder(
    private val context: Context,
    private val cveDao: CveDao,
    private val ouiDao: OuiDao? = null
) {
    private val appContext = context.applicationContext

    @Volatile
    private var cachedServices: Map<Int, String>? = null

    suspend fun ensureCveSeeded() = withContext(Dispatchers.IO) {
        if (cveDao.count() > 0) return@withContext
        val raw = appContext.assets.open("cve_database.json").bufferedReader().use { it.readText() }
        val arr = JSONArray(raw)
        val entities = (0 until arr.length()).mapNotNull { i ->
            val obj = arr.optJSONObject(i) ?: return@mapNotNull null
            CveEntity(
                cveId = obj.optString("cve_id"),
                service = obj.optString("service"),
                port = obj.optInt("port"),
                cvss = obj.optDouble("cvss", 0.0),
                description = obj.optString("description"),
                affected = obj.optString("affected"),
                patchUrl = obj.optString("patch_url")
            )
        }
        if (entities.isNotEmpty()) {
            cveDao.insertAll(entities)
        }
    }

    suspend fun ensureOuiSeeded(targetOuiDao: OuiDao = ouiDao ?: NetGuardDatabase.getInstance(appContext).ouiDao()) =
        withContext(Dispatchers.IO) {
            if (targetOuiDao.count() > 0) return@withContext
            val raw = runCatching {
                appContext.assets.open("oui_database.json").bufferedReader().use { it.readText() }
            }.getOrNull() ?: return@withContext
            val arr = JSONArray(raw)
            val now = System.currentTimeMillis()
            val entities = (0 until arr.length()).mapNotNull { i ->
                val obj = arr.optJSONObject(i) ?: return@mapNotNull null
                val prefix = obj.optString("p")
                    .replace(Regex("[^0-9A-Fa-f]"), "")
                    .uppercase(Locale.US)
                val vendor = obj.optString("v").trim()
                if (prefix.length < 6 || vendor.isBlank()) return@mapNotNull null
                OuiVendorEntity(
                    prefix = prefix,
                    vendor = vendor,
                    country = obj.optString("c", "").trim(),
                    source = "IEEE_LOCAL",
                    updatedAtMillis = now
                )
            }
            if (entities.isNotEmpty()) {
                targetOuiDao.insertAll(entities)
            }
        }

    suspend fun getServiceMap(): Map<Int, String> = withContext(Dispatchers.IO) {
        cachedServices?.let { return@withContext it }
        val raw = appContext.assets.open("services.json").bufferedReader().use { it.readText() }
        val obj = JSONObject(raw)
        val map = buildMap {
            obj.keys().forEach { key ->
                key.toIntOrNull()?.let { port ->
                    put(port, obj.optString(key, "unknown"))
                }
            }
        }
        cachedServices = map
        map
    }
}
