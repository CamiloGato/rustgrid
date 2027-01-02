package io.github.camilogato.rustgrid

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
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
import java.util.UUID

class AppState {
    var screen by mutableStateOf(AppScreen.CONNECTIONS)
    var connections by mutableStateOf<List<ConnectionConfig>>(emptyList())
    var editing by mutableStateOf(ConnectionConfig())
    var active by mutableStateOf<ConnectionConfig?>(null)
    var publicKey by mutableStateOf("")
    var password by mutableStateOf("")
    var passwordPrompt by mutableStateOf(false)
    var engines by mutableStateOf<List<Engine>>(emptyList())
    var databases by mutableStateOf<List<String>>(emptyList())
    var selectedDatabase by mutableStateOf("")
    var tables by mutableStateOf<List<Table>>(emptyList())
    var displayedTable by mutableStateOf("")
    var tableRows by mutableStateOf<ResultTable?>(null)
    var tableOffset by mutableStateOf(0uL)
    var tableLoading by mutableStateOf(false)
    var tableFilter by mutableStateOf("")
    var sql by mutableStateOf("")
    var results by mutableStateOf<List<ResultTable>>(emptyList())
    var selectedResult by mutableIntStateOf(0)
    var history by mutableStateOf<List<String>>(emptyList())
    var error by mutableStateOf("")
    var fingerprint by mutableStateOf("")
    var keyDialog by mutableStateOf(false)
    var changedKey by mutableStateOf(false)
    var readOnlyPrompt by mutableStateOf(false)
    var running by mutableStateOf(false)
    var connecting by mutableStateOf(false)
    var installProgress by mutableStateOf<Pair<ULong, ULong>?>(null)
    var configLoaded by mutableStateOf(false)
    var keyRecovery by mutableStateOf(false)
    internal var privateKey: String = ""
    override fun toString() = "AppState(screen=$screen, running=$running)"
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
    private val unreadableMessage: String = "Saved connections could not be read.",
    private val copyName: (String) -> String = { "$it copy" },
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) : ViewModel() {
    val state = AppState()
    private var session: DbSession? = null
    private var connectJob: Job? = null
    private var queryJob: Job? = null
    private var tableJob: Job? = null
    private var queryGeneration = 0
    private var tableGeneration = 0

    init { viewModelScope.launch { loadInitial() } }

    private suspend fun loadInitial() {
        state.engines = withContext(ioDispatcher) { backend.engines() }
        try {
            state.connections = withContext(ioDispatcher) { storage.loadConnections() }
        } catch (error: Exception) {
            state.error = "$unreadableMessage ${describe(error)}"
        }
        try {
            val key = withContext(ioDispatcher) { storage.loadKey() }
            if (key == null) {
                val generated = withContext(ioDispatcher) { backend.generateKey() }
                withContext(ioDispatcher) { storage.saveKey(generated.privateKey, generated.publicKey) }
                state.privateKey = generated.privateKey
                state.publicKey = generated.publicKey
            } else {
                state.privateKey = key.first
                state.publicKey = key.second
            }
        } catch (error: Exception) {
            state.keyRecovery = true
            state.error = listOf(state.error, keyDecryptError).filter { it.isNotBlank() }.joinToString("\n")
        }
        state.configLoaded = true
    }

    fun edit(config: ConnectionConfig = ConnectionConfig(engineId = state.engines.firstOrNull()?.id.orEmpty(), dbPort = state.engines.firstOrNull()?.defaultPort?.toString().orEmpty())) {
        state.editing = config
        state.password = ""
        state.screen = AppScreen.EDIT_CONNECTION
        state.error = ""
    }

    fun saveEditing() = viewModelScope.launch {
        val config = state.editing.copy(name = state.editing.name.ifBlank { state.editing.sshHost })
        val next = if (state.connections.any { it.id == config.id }) {
            state.connections.map { if (it.id == config.id) config else it }
        } else {
            state.connections + config
        }
        try {
            withContext(ioDispatcher) { storage.saveConnections(next) }
            if (state.password.isNotEmpty() && config.savePassword) withContext(ioDispatcher) {
                storage.saveSecret(PreferencesStorage.secretKey(config.id), state.password)
            }
            if (!config.savePassword) withContext(ioDispatcher) { storage.saveSecret(PreferencesStorage.secretKey(config.id), null) }
            state.connections = next
            state.screen = AppScreen.CONNECTIONS
        } catch (error: Exception) { state.error = describe(error) }
    }

    fun duplicate(config: ConnectionConfig) = edit(config.copy(id = UUID.randomUUID().toString(), name = copyName(config.name), savePassword = false))

    fun delete(config: ConnectionConfig) = viewModelScope.launch {
        try {
            withContext(ioDispatcher) {
                storage.saveSecret(PreferencesStorage.secretKey(config.id), null)
                storage.saveConnections(state.connections.filterNot { it.id == config.id })
            }
            state.connections = state.connections.filterNot { it.id == config.id }
        } catch (error: Exception) { state.error = describe(error) }
    }

    fun beginConnect(config: ConnectionConfig) = viewModelScope.launch {
        if (state.connecting) return@launch
        state.error = ""
        try {
            state.password = if (config.savePassword) withContext(ioDispatcher) { storage.loadSecret(PreferencesStorage.secretKey(config.id)) }.orEmpty() else ""
            state.editing = config
            state.passwordPrompt = state.password.isEmpty() && state.engines.firstOrNull { it.id == config.engineId }?.fileBased != true
            if (!state.passwordPrompt) connect()
        } catch (error: Exception) {
            state.error = passwordDecryptError
            state.password = ""
            state.editing = config
            state.passwordPrompt = true
        }
    }

    fun submitPassword() {
        state.passwordPrompt = false
        connect()
    }
    fun regenerateKey() = viewModelScope.launch {
        try {
            val key = withContext(ioDispatcher) { backend.generateKey() }
            withContext(ioDispatcher) { storage.saveKey(key.privateKey, key.publicKey) }
            state.privateKey = key.privateKey
            state.publicKey = key.publicKey
            state.keyRecovery = false
            state.error = ""
        } catch (error: Exception) { state.error = describe(error) }
    }

    fun connect() {
        if (state.connecting) return
        val c = state.editing
        val engine = state.engines.firstOrNull { it.id == c.engineId }
        val sshPort = c.sshPort.toIntOrNull()?.takeIf { it in 1..65535 }
        val dbPort = c.dbPort.toIntOrNull()?.takeIf { it in 1..65535 }
        if (engine == null || sshPort == null || (!engine.fileBased && dbPort == null)) {
            state.error = invalidPortMessage
            return
        }
        val ssh = SshHost(c.sshHost, sshPort.toUShort(), c.sshUser, state.privateKey)
        val profile = DatabaseProfile(engine.id, c.dbHost, (dbPort ?: engine.defaultPort.toInt()).toUShort(), c.dbUser, state.password.takeIf { it.isNotEmpty() }, c.database.takeIf { it.isNotEmpty() }, c.readOnly)
        state.connecting = true
        state.installProgress = null
        connectJob = viewModelScope.launch {
            state.error = ""
            var unused: DbSession? = null
            try {
                val opened = withContext(ioDispatcher) {
                    backend.connect(dataDir, ssh, profile) { sent, total ->
                        viewModelScope.launch { state.installProgress = sent to total }
                    }.also { unused = it }
                }
                val dbs = withContext(ioDispatcher) { opened.databases() }
                val chosen = c.database.takeIf { it.isNotBlank() && it in dbs } ?: dbs.firstOrNull().orEmpty()
                val tables = if (chosen.isNotBlank()) withContext(ioDispatcher) { opened.tables(chosen) } else emptyList()
                if (c.savePassword && state.password.isNotEmpty()) withContext(ioDispatcher) { storage.saveSecret(PreferencesStorage.secretKey(c.id), state.password) }
                session = opened
                unused = null
                state.active = c
                state.password = ""
                state.databases = dbs
                state.selectedDatabase = chosen
                state.tables = tables
                state.screen = AppScreen.WORKSPACE
                state.history = emptyList()
                state.tableFilter = ""
                state.displayedTable = ""
                state.error = ""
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
            } catch (error: Exception) { state.error = describe(error)
            } finally {
                unused?.let { release(it) }
                state.connecting = false
            }
        }
    }

    private suspend fun release(active: DbSession) = withContext(NonCancellable) { withContext(ioDispatcher) { runCatching { active.disconnect() } } }
    fun cancelConnect() { connectJob?.cancel() }
    fun trustAndConnect() {
        if (state.changedKey || state.connecting) return
        viewModelScope.launch {
            try {
                val c = state.editing
                val port = c.sshPort.toIntOrNull()?.takeIf { it in 1..65535 } ?: throw IllegalArgumentException(invalidSshPortMessage)
                withContext(ioDispatcher) { backend.trust(dataDir, c.sshHost, port.toUShort(), state.fingerprint) }
                state.keyDialog = false
                connect()
            } catch (error: Exception) { state.error = describe(error) }
        }
    }

    fun loadTables(database: String) = viewModelScope.launch {
        state.tables = emptyList()
        state.tableRows = null
        state.displayedTable = ""
        try {
            val tables = withContext(ioDispatcher) { session?.tables(database).orEmpty() }
            // Another database may have been chosen meanwhile.
            if (state.selectedDatabase == database) state.tables = tables
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            state.error = describe(error)
        }
    }

    /** Back from a table's data to the list of tables. */
    fun closeTable() {
        tableGeneration++
        tableJob?.cancel()
        state.tableLoading = false
        state.tableRows = null
        state.displayedTable = ""
    }

    fun loadTablePage(database: String, table: String, append: Boolean = false) {
        val active = session ?: return
        tableJob?.cancel()
        val generation = ++tableGeneration
        val offset = if (append && state.displayedTable == table) state.tableOffset + 200uL else 0uL
        tableJob = viewModelScope.launch {
            state.tableLoading = true
            try {
                val page = withContext(ioDispatcher) { active.tablePage(database, table, offset, 200u) }
                if (generation == tableGeneration) {
                    state.tableRows = if (offset == 0uL) page else state.tableRows?.let { old -> page.copy(rows = old.rows + page.rows) } ?: page
                    state.displayedTable = table
                    state.tableOffset = offset
                    state.selectedDatabase = database
                    state.error = ""
                }
            } catch (cancelled: CancellationException) { throw cancelled } catch (error: Exception) { if (generation == tableGeneration) state.error = describe(error) }
            finally { if (generation == tableGeneration) state.tableLoading = false }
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
            state.history = (listOf(sql) + state.history.filterNot { it == sql }).take(20)
            try {
                val result = withContext(ioDispatcher) { (session ?: return@withContext emptyList()).query(database, sql) }
                if (generation == queryGeneration) {
                    state.results = result
                    state.selectedResult = 0
                    state.error = ""
                }
            } catch (cancelled: CancellationException) {
                if (generation == queryGeneration) state.error = cancelledMessage
                throw cancelled
            } catch (error: Exception) { if (generation == queryGeneration) state.error = describe(error)
            } finally { if (generation == queryGeneration) state.running = false }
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
            state.screen = AppScreen.CONNECTIONS
            state.active = null
            state.results = emptyList()
            state.tableRows = null
            state.displayedTable = ""
        }
    }
    fun confirmReadOnlyOff() {
        state.editing = state.editing.copy(readOnly = false)
        state.readOnlyPrompt = false
    }
    override fun onCleared() {
        queryJob?.cancel()
        tableJob?.cancel()
        connectJob?.cancel()
        val current = session
        session = null
        if (current != null) CoroutineScope(SupervisorJob() + ioDispatcher).launch { current.disconnect() }
    }
}

private fun describe(error: Throwable): String = when (error) {
    is MobileException.Connection -> error.reason
    is MobileException.Authentication -> error.reason
    is MobileException.Query -> error.reason
    else -> error.message ?: error.javaClass.simpleName
}

internal fun joinKey(privateKey: String, publicKey: String) = "$publicKey\n$privateKey"
internal fun splitKey(stored: String): Pair<String, String> {
    val (publicKey, privateKey) = stored.split("\n", limit = 2)
    return privateKey to publicKey
}
