package io.github.camilogato.rustgrid

import android.content.Context
import android.util.Base64
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import androidx.core.content.edit
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.rustgrid_mobile.DatabaseProfile
import uniffi.rustgrid_mobile.Engine
import uniffi.rustgrid_mobile.MobileException
import uniffi.rustgrid_mobile.ResultTable
import uniffi.rustgrid_mobile.SshHost
import uniffi.rustgrid_mobile.Table

data class ConnectionConfig(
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
    fun loadConfig(): ConnectionConfig
    fun saveConfig(config: ConnectionConfig)
    /** Null when nothing is stored; throws when the stored value can no longer be decrypted. */
    fun loadSecret(name: String): String?
    fun saveSecret(name: String, value: String?)
    /** Private and public key. Null when none is stored; throws when it cannot be decrypted. */
    fun loadKey(): Pair<String, String>?
    fun saveKey(privateKey: String, publicKey: String)
}

class AppState {
    var screen by mutableStateOf("connection")
    var sshHost by mutableStateOf("")
    var sshPort by mutableStateOf("22")
    var sshUser by mutableStateOf("")
    var publicKey by mutableStateOf("")
    var engineId by mutableStateOf("")
    var dbHost by mutableStateOf("127.0.0.1")
    var dbPort by mutableStateOf("")
    var dbUser by mutableStateOf("")
    var database by mutableStateOf("")
    var selectedDatabase by mutableStateOf("")
    var openTables by mutableStateOf(true)
    var readOnly by mutableStateOf(true)
    var engines by mutableStateOf<List<Engine>>(emptyList())
    var databases by mutableStateOf<List<String>>(emptyList())
    var tables by mutableStateOf<List<Table>>(emptyList())
    var displayedTable by mutableStateOf("")
    var tableRows by mutableStateOf<ResultTable?>(null)
    var tableOffset by mutableStateOf(0uL)
    var tableLoading by mutableStateOf(false)
    var sql by mutableStateOf("")
    var results by mutableStateOf<List<ResultTable>>(emptyList())
    var selectedResult by mutableIntStateOf(0)
    var error by mutableStateOf("")
    var fingerprint by mutableStateOf("")
    var keyDialog by mutableStateOf(false)
    var changedKey by mutableStateOf(false)
    var readOnlyPrompt by mutableStateOf(false)
    var running by mutableStateOf(false)
    var connecting by mutableStateOf(false)
    var configLoaded by mutableStateOf(false)
    var savePassword by mutableStateOf(false)
    var keyRecovery by mutableStateOf(false)
    internal var privateKey: String = ""
    internal var password by mutableStateOf("")
    override fun toString() = "AppState(screen=$screen, host=$sshHost, readOnly=$readOnly, running=$running)"
}

class AppViewModel(
    private val backend: Backend,
    private val storage: AppStorage,
    private val dataDir: String,
    private val passwordDecryptError: String = "Saved password could not be decrypted. Enter it again.",
    private val keyDecryptError: String = "Stored SSH key could not be decrypted. Generate a new key and add it to authorized_keys.",
    private val cancelledMessage: String = "Operation cancelled.",
    private val invalidPortMessage: String = "Enter valid ports from 1 to 65535.",
    private val invalidSshPortMessage: String = "Enter a valid SSH port from 1 to 65535.",
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) : ViewModel() {
    val state = AppState()
    private var session: DbSession? = null
    private var connectJob: Job? = null
    private var queryJob: Job? = null
    private var tableJob: Job? = null
    private var queryGeneration = 0
    private var tableGeneration = 0

    init {
        viewModelScope.launch {
            val (engines, config, storedKey) = withContext(ioDispatcher) {
                Triple(backend.engines(), storage.loadConfig(), runCatching { storage.loadKey() })
            }
            state.engines = engines
            state.sshHost = config.sshHost
            state.sshPort = config.sshPort
            state.sshUser = config.sshUser
            state.engineId = config.engineId.ifBlank { engines.firstOrNull()?.id.orEmpty() }
            state.dbHost = config.dbHost
            state.dbPort = config.dbPort.ifBlank { engines.firstOrNull { it.id == state.engineId }?.defaultPort?.toString().orEmpty() }
            state.dbUser = config.dbUser
            state.database = config.database
            state.selectedDatabase = config.database
            state.readOnly = config.readOnly
            state.savePassword = config.savePassword
            if (config.savePassword) {
                withContext(ioDispatcher) { runCatching { storage.loadSecret("database-password") } }
                    .onSuccess { state.password = it.orEmpty() }
                    .onFailure { state.error = passwordDecryptError }
            }
            val key = storedKey.getOrNull()
            if (storedKey.isFailure) {
                // Never replace the key silently: the host only knows the old one.
                state.keyRecovery = true
                state.error = keyDecryptError
            } else if (key == null) {
                try {
                    val generated = withContext(ioDispatcher) { backend.generateKey() }
                    withContext(ioDispatcher) { storage.saveKey(generated.privateKey, generated.publicKey) }
                    state.privateKey = generated.privateKey
                    state.publicKey = generated.publicKey
                } catch (error: Exception) {
                    state.keyRecovery = true
                    state.error = describe(error)
                }
            } else {
                state.privateKey = key.first
                state.publicKey = key.second
            }
            state.configLoaded = true
        }
    }

    private fun config() = ConnectionConfig(
        state.sshHost, state.sshPort, state.sshUser, state.engineId, state.dbHost,
        state.dbPort, state.dbUser, state.database, state.readOnly, state.savePassword,
    )

    private suspend fun saveConfig() {
        val snapshot = config()
        withContext(ioDispatcher) { storage.saveConfig(snapshot) }
    }

    fun regenerateKey() = viewModelScope.launch {
        try {
            val key = withContext(ioDispatcher) { backend.generateKey() }
            withContext(ioDispatcher) { storage.saveKey(key.privateKey, key.publicKey) }
            state.privateKey = key.privateKey
            state.publicKey = key.publicKey
            state.keyRecovery = false
            state.error = ""
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            state.error = describe(error)
        }
    }

    fun connect() {
        if (state.connecting) return
        val engine = state.engines.firstOrNull { it.id == state.engineId }
        val sshPort = state.sshPort.toIntOrNull()?.takeIf { it in 1..65535 }
        val dbPort = state.dbPort.toIntOrNull()?.takeIf { it in 1..65535 }
        if (engine == null || sshPort == null || (!engine.fileBased && dbPort == null)) {
            state.error = invalidPortMessage
            return
        }
        val ssh = SshHost(state.sshHost, sshPort.toUShort(), state.sshUser, state.privateKey)
        val profile = DatabaseProfile(
            engine.id, state.dbHost, (dbPort ?: engine.defaultPort.toInt()).toUShort(), state.dbUser,
            state.password.takeIf { it.isNotEmpty() }, state.database.takeIf { it.isNotEmpty() }, state.readOnly,
        )
        state.connecting = true
        connectJob = viewModelScope.launch {
            state.error = ""
            var unused: DbSession? = null
            try {
                saveConfig()
                val old = session
                session = null
                old?.let { release(it) }
                // Assigned inside the block: a cancelled withContext discards its result.
                withContext(ioDispatcher) { unused = backend.connect(dataDir, ssh, profile) }
                unused?.let { opened ->
                    val dbs = withContext(ioDispatcher) { opened.databases() }
                    val chosen = state.database.takeIf { it.isNotBlank() && it in dbs } ?: dbs.firstOrNull().orEmpty()
                    val tables = if (state.database.isNotBlank()) withContext(ioDispatcher) { opened.tables(state.database) } else emptyList()
                    withContext(ioDispatcher) {
                        if (state.savePassword && state.password.isNotEmpty()) storage.saveSecret("database-password", state.password)
                    }
                    session = opened
                    unused = null
                    state.databases = dbs
                    state.selectedDatabase = chosen
                    state.tables = tables
                    state.screen = "workspace"
                    state.error = ""
                }
            } catch (cancelled: CancellationException) {
                state.error = cancelledMessage
                throw cancelled
            } catch (error: MobileException.HostKeyUnknown) {
                state.fingerprint = error.fingerprint
                state.keyDialog = true
                state.changedKey = false
            } catch (error: MobileException.HostKeyChanged) {
                state.fingerprint = error.fingerprint
                state.changedKey = true
                state.keyDialog = true
            } catch (error: Exception) {
                state.error = describe(error)
            } finally {
                unused?.let { release(it) }
                state.connecting = false
            }
        }
    }

    /** Ends a session even when the calling coroutine was cancelled, and lets its caller finish. */
    private suspend fun release(session: DbSession) = withContext(NonCancellable) {
        withContext(ioDispatcher) {
            try {
                session.disconnect()
            } catch (_: Exception) {
                // The link is already gone.
            }
        }
    }

    fun cancelConnect() { connectJob?.cancel() }

    fun trustAndConnect() {
        if (state.changedKey || state.connecting) return
        viewModelScope.launch {
            try {
                val port = state.sshPort.toIntOrNull()?.takeIf { it in 1..65535 }
                    ?: throw IllegalArgumentException(invalidSshPortMessage)
                withContext(ioDispatcher) { backend.trust(dataDir, state.sshHost, port.toUShort(), state.fingerprint) }
                state.keyDialog = false
                connect()
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                state.error = describe(error)
            }
        }
    }

    fun loadTables(database: String) = viewModelScope.launch {
        try {
            val loaded = withContext(ioDispatcher) { session?.tables(database).orEmpty() }
            state.tables = loaded
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            state.error = describe(error)
        }
    }

    fun loadTablePage(database: String, table: String, append: Boolean = false) = viewModelScope.launch {
        val active = session ?: return@launch
        tableJob?.cancel()
        val generation = ++tableGeneration
        val offset = if (append && state.displayedTable == table) state.tableOffset + 200uL else 0uL
        tableJob = viewModelScope.launch {
            state.tableLoading = true
            try {
                val page = withContext(ioDispatcher) { active.tablePage(database, table, offset, 200u) }
                state.tableRows = if (offset == 0uL) page else state.tableRows?.let { prior ->
                    page.copy(rows = prior.rows + page.rows, truncated = page.truncated)
                } ?: page
                state.results = emptyList()
                state.displayedTable = table
                state.tableOffset = offset
                state.selectedDatabase = database
                state.error = ""
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                state.error = describe(error)
            } finally {
                if (generation == tableGeneration) state.tableLoading = false
            }
        }
    }

    fun runQuery() {
        queryJob?.cancel()
        val generation = ++queryGeneration
        val database = state.selectedDatabase.takeIf { it.isNotBlank() }
        val sql = state.sql
        queryJob = viewModelScope.launch {
            state.running = true
            state.error = ""
            state.results = emptyList()
            state.tableRows = null
            try {
                val active = session ?: return@launch
                val result = withContext(ioDispatcher) { active.query(database, sql) }
                if (generation == queryGeneration) {
                    state.results = result
                    state.selectedResult = 0
                    state.error = ""
                }
            } catch (cancelled: CancellationException) {
                if (generation == queryGeneration) state.error = cancelledMessage
                throw cancelled
            } catch (error: Exception) {
                if (generation == queryGeneration) state.error = describe(error)
            } finally {
                if (generation == queryGeneration) state.running = false
            }
        }
    }

    fun cancelQuery() { queryJob?.cancel() }

    fun disconnect() = viewModelScope.launch {
        queryGeneration++
        queryJob?.cancel()
        tableJob?.cancel()
        val current = session
        session = null
        try {
            current?.let { release(it) }
        } finally {
            state.screen = "connection"
            state.results = emptyList()
            state.tableRows = null
        }
    }

    fun setSavePassword(enabled: Boolean) {
        state.savePassword = enabled
        val snapshot = config()
        viewModelScope.launch(ioDispatcher) {
            storage.saveConfig(snapshot)
            if (!enabled) storage.saveSecret("database-password", null)
        }
    }

    fun saveCurrentConfig() = viewModelScope.launch { saveConfig() }
    fun confirmReadOnlyOff() { state.readOnly = false; state.readOnlyPrompt = false }

    override fun onCleared() {
        queryJob?.cancel()
        tableJob?.cancel()
        connectJob?.cancel()
        val current = session
        session = null
        if (current != null) CoroutineScope(SupervisorJob() + ioDispatcher).launch { current.disconnect() }
    }
}

/** UniFFI prefixes the message of its errors with the field name. */
private fun describe(error: Exception): String = when (error) {
    is MobileException.Connection -> error.reason
    is MobileException.Authentication -> error.reason
    is MobileException.Query -> error.reason
    else -> error.message ?: error.javaClass.simpleName
}

class PreferencesStorage(
    private val prefs: android.content.SharedPreferences,
    private val secureStore: SecureStore,
) : AppStorage {
    override fun loadConfig() = ConnectionConfig(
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

    override fun saveConfig(config: ConnectionConfig) {
        prefs.edit {
            putString("ssh_host", config.sshHost)
            putString("ssh_port", config.sshPort)
            putString("ssh_user", config.sshUser)
            putString("engine_id", config.engineId)
            putString("db_host", config.dbHost)
            putString("db_port", config.dbPort)
            putString("db_user", config.dbUser)
            putString("database", config.database)
            putBoolean("read_only", config.readOnly)
            putBoolean("save_password", config.savePassword)
        }
    }

    override fun loadSecret(name: String): String? =
        prefs.getString(name, null)?.let { secureStore.decrypt(Base64.decode(it, Base64.NO_WRAP)) }

    override fun saveSecret(name: String, value: String?) {
        prefs.edit {
            if (value == null) remove(name)
            else putString(name, Base64.encodeToString(secureStore.encrypt(value), Base64.NO_WRAP))
        }
    }

    override fun loadKey(): Pair<String, String>? = loadSecret("ssh_key")?.let(::splitKey)

    override fun saveKey(privateKey: String, publicKey: String) =
        saveSecret("ssh_key", joinKey(privateKey, publicKey))
}

/** The public key goes first: it is one line, while the private key has many. */
internal fun joinKey(privateKey: String, publicKey: String) = "$publicKey\n$privateKey"

internal fun splitKey(stored: String): Pair<String, String> {
    val (publicKey, privateKey) = stored.split("\n", limit = 2)
    return privateKey to publicKey
}
