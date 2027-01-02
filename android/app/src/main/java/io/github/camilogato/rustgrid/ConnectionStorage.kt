package io.github.camilogato.rustgrid

import android.content.SharedPreferences
import android.util.Base64
import androidx.core.content.edit
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.util.UUID

enum class AppScreen { CONNECTIONS, EDIT_CONNECTION, PHONE_KEY, WORKSPACE }

data class ConnectionConfig(
    val id: String = UUID.randomUUID().toString(),
    val name: String = "",
    val sshHost: String = "",
    val sshPort: String = "22",
    val sshUser: String = "",
    val engineId: String = "",
    val dbHost: String = "127.0.0.1",
    val dbPort: String = "",
    val dbUser: String = "",
    val database: String = "",
    val readOnly: Boolean = true,
    val savePassword: Boolean = false,
)

interface AppStorage {
    fun loadConnections(): List<ConnectionConfig>
    fun saveConnections(configs: List<ConnectionConfig>)
    fun loadSecret(name: String): String?
    fun saveSecret(name: String, value: String?)
    fun loadKey(): Pair<String, String>?
    fun saveKey(privateKey: String, publicKey: String)
}

class PreferencesStorage(
    private val prefs: SharedPreferences,
    private val secureStore: SecureStore,
) : AppStorage {
    override fun loadConnections(): List<ConnectionConfig> {
        val raw = prefs.getString(CONNECTIONS_KEY, null)
        if (raw != null) {
            return try {
                parse(raw)
            } catch (error: JSONException) {
                // Saving a connection would replace it; keep the original for recovery.
                prefs.edit { putString(UNREADABLE_KEY, raw) }
                throw error
            }
        }
        return migratePrototype()
    }

    private fun parse(raw: String): List<ConnectionConfig> {
        val array = JSONArray(raw)
        return (0 until array.length()).map { index ->
            val item = array.getJSONObject(index)
            ConnectionConfig(
                id = item.getString("id"), name = item.getString("name"),
                sshHost = item.getString("sshHost"), sshPort = item.getString("sshPort"),
                sshUser = item.getString("sshUser"), engineId = item.getString("engineId"),
                dbHost = item.getString("dbHost"), dbPort = item.getString("dbPort"),
                dbUser = item.getString("dbUser"), database = item.getString("database"),
                readOnly = item.getBoolean("readOnly"), savePassword = item.getBoolean("savePassword"),
            )
        }
    }

    /** The prototype kept a single connection in separate preferences. */
    private fun migratePrototype(): List<ConnectionConfig> {
        if (!prefs.contains("ssh_host")) return emptyList()
        val migrated = ConnectionConfig(
            name = prefs.getString("ssh_host", "").orEmpty(),
            sshHost = prefs.getString("ssh_host", "").orEmpty(),
            sshPort = prefs.getString("ssh_port", "22").orEmpty(),
            sshUser = prefs.getString("ssh_user", "").orEmpty(),
            engineId = prefs.getString("engine_id", "").orEmpty(),
            dbHost = prefs.getString("db_host", "127.0.0.1").orEmpty(),
            dbPort = prefs.getString("db_port", "").orEmpty(),
            dbUser = prefs.getString("db_user", "").orEmpty(),
            database = prefs.getString("database", "").orEmpty(),
            readOnly = prefs.getBoolean("read_only", true),
            savePassword = prefs.getBoolean("save_password", false),
        )
        // An unreadable password is asked for again; it must not block the connection.
        val oldPassword = runCatching { loadSecret("database-password") }.getOrNull()
        saveConnections(listOf(migrated))
        if (oldPassword != null) saveSecret(secretKey(migrated.id), oldPassword)
        prefs.edit { remove("database-password") }
        return listOf(migrated)
    }

    override fun saveConnections(configs: List<ConnectionConfig>) {
        val array = JSONArray()
        configs.forEach { c ->
            array.put(JSONObject().apply {
                put("id", c.id); put("name", c.name); put("sshHost", c.sshHost)
                put("sshPort", c.sshPort); put("sshUser", c.sshUser); put("engineId", c.engineId)
                put("dbHost", c.dbHost); put("dbPort", c.dbPort); put("dbUser", c.dbUser)
                put("database", c.database); put("readOnly", c.readOnly); put("savePassword", c.savePassword)
            })
        }
        prefs.edit { putString(CONNECTIONS_KEY, array.toString()) }
    }

    override fun loadSecret(name: String): String? = prefs.getString(name, null)?.let {
        secureStore.decrypt(Base64.decode(it, Base64.NO_WRAP))
    }

    override fun saveSecret(name: String, value: String?) {
        prefs.edit {
            if (value == null) remove(name)
            else putString(name, Base64.encodeToString(secureStore.encrypt(value), Base64.NO_WRAP))
        }
    }

    override fun loadKey(): Pair<String, String>? = loadSecret("ssh_key")?.let(::splitKey)
    override fun saveKey(privateKey: String, publicKey: String) = saveSecret("ssh_key", joinKey(privateKey, publicKey))

    companion object {
        const val CONNECTIONS_KEY = "connections_json"
        private const val UNREADABLE_KEY = "connections_json_unreadable"
        fun secretKey(id: String) = "database-password:$id"
    }
}
