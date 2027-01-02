package io.github.camilogato.rustgrid

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import uniffi.rustgrid_mobile.DatabaseProfile
import uniffi.rustgrid_mobile.Engine
import uniffi.rustgrid_mobile.MobileException
import uniffi.rustgrid_mobile.ResultTable
import uniffi.rustgrid_mobile.SshHost
import uniffi.rustgrid_mobile.SshKey
import uniffi.rustgrid_mobile.Table

@OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
class AppStateTest {
    private val dispatcher = StandardTestDispatcher()
    @Before fun setup() { Dispatchers.setMain(dispatcher) }
    @After fun tearDown() { Dispatchers.resetMain() }

    @Test fun unknownHostTrustReconnectsAndProgressUpdates() = runTest(dispatcher) {
        val backend = FakeBackend().apply { unknownOnce = true }
        val vm = create(backend)
        runCurrent()
        vm.edit(sample())
        vm.connect()
        advanceUntilIdle()
        assertTrue(vm.state.keyDialog)
        assertEquals("SHA256:test", vm.state.fingerprint)
        assertEquals(4uL to 10uL, vm.state.installProgress)
        vm.trustAndConnect(); advanceUntilIdle()
        assertEquals(2, backend.connectCalls)
        assertEquals(AppScreen.WORKSPACE, vm.state.screen)
    }

    @Test fun changedHostKeyNeverOffersTrust() = runTest(dispatcher) {
        val backend = FakeBackend().apply { changedAlways = true }
        val vm = create(backend); runCurrent(); vm.edit(sample()); vm.connect(); advanceUntilIdle()
        assertTrue(vm.state.changedKey); vm.trustAndConnect(); advanceUntilIdle()
        assertTrue(backend.trustCalls.isEmpty())
    }

    @Test fun passwordPromptAppearsForUnsavedPassword() = runTest(dispatcher) {
        val vm = create(FakeBackend()); runCurrent(); vm.beginConnect(sample()); advanceUntilIdle()
        assertTrue(vm.state.passwordPrompt)
    }

    @Test fun cancellationIsNeutralAndClearsRunning() = runTest(dispatcher) {
        val backend = FakeBackend().apply { queryAction = { _, _ -> awaitCancellation() } }
        val vm = connected(backend); vm.runQuery(); runCurrent(); vm.cancelQuery(); advanceUntilIdle()
        assertFalse(vm.state.running); assertEquals("Operation cancelled.", vm.state.error)
    }

    @Test fun staleQueryCannotReplaceNewerResultsAndHistoryIsLimited() = runTest(dispatcher) {
        var count = 0
        val backend = FakeBackend().apply { queryAction = { _, sql ->
            count++
            if (count == 1) { withContext(NonCancellable) { delay(100) }; listOf(result("stale")) }
            else listOf(result(sql))
        } }
        val vm = connected(backend)
        vm.state.sql = "old"; vm.runQuery(); runCurrent()
        vm.state.sql = "new"; vm.runQuery(); advanceUntilIdle()
        assertEquals("new", vm.state.results.single().columns.single())
        repeat(22) { vm.state.sql = "query-$it"; vm.runQuery(); advanceUntilIdle() }
        assertEquals(20, vm.state.history.size)
        assertEquals("query-21", vm.state.history.first())
    }

    @Test fun corruptConnectionDataSurfacesError() = runTest(dispatcher) {
        val storage = FakeStorage().apply { connectionFailure = true }
        val vm = create(FakeBackend(), storage); advanceUntilIdle()
        assertTrue(vm.state.error.contains("Saved connections could not be read"))
    }

    @Test fun connectionStorageRoundTripsEveryNonSecretField() {
        val storage = FakeStorage()
        val config = sample().copy(name = "Analytics", dbHost = "db.internal", dbUser = "reader", database = "warehouse", readOnly = false, savePassword = true)
        storage.saveConnections(listOf(config))
        assertEquals(listOf(config), storage.loadConnections())
    }

    @Test fun duplicateGetsFreshIdAndDoesNotSavePassword() = runTest(dispatcher) {
        val vm = create(FakeBackend()); runCurrent()
        vm.duplicate(sample().copy(savePassword = true))
        assertFalse(vm.state.editing.savePassword)
        assertTrue(vm.state.editing.id != sample().id)
    }

    @Test fun deleteErasesStoredPassword() = runTest(dispatcher) {
        val storage = FakeStorage(); val vm = create(FakeBackend(), storage); runCurrent()
        vm.state.connections = listOf(sample()); vm.delete(sample()); advanceUntilIdle()
        assertTrue(storage.deletedSecrets.contains(PreferencesStorage.secretKey(sample().id)))
    }

    @Test fun secretValuesNeverAppearInStateString() {
        val state = AppState(); state.password = "db-secret"; state.privateKey = "ssh-private"
        assertFalse(state.toString().contains("db-secret")); assertFalse(state.toString().contains("ssh-private"))
    }

    @Test fun keySplitRoundTripsMultiLinePrivateKey() {
        val privateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\ndef\n-----END OPENSSH PRIVATE KEY-----\n"
        assertEquals(privateKey to "ssh-ed25519 AAAA phone", splitKey(joinKey(privateKey, "ssh-ed25519 AAAA phone")))
    }

    private fun create(backend: FakeBackend, storage: FakeStorage = FakeStorage()) = AppViewModel(backend, storage, "/test", ioDispatcher = dispatcher)
    private suspend fun TestScope.connected(backend: FakeBackend): AppViewModel {
        val vm = create(backend); runCurrent(); vm.edit(sample()); vm.connect(); advanceUntilIdle(); return vm
    }
    private fun sample() = ConnectionConfig(id = "id-1", name = "Test", sshHost = "db-host", sshUser = "ssh-user", engineId = "postgres", dbPort = "5432")

    private class FakeStorage : AppStorage {
        var connectionFailure = false
        val secrets = mutableMapOf<String, String>()
        val deletedSecrets = mutableListOf<String>()
        var savedConnections = emptyList<ConnectionConfig>()
        override fun loadConnections(): List<ConnectionConfig> { if (connectionFailure) error("bad json"); return savedConnections }
        override fun saveConnections(configs: List<ConnectionConfig>) { savedConnections = configs }
        override fun loadSecret(name: String) = secrets[name]
        override fun saveSecret(name: String, value: String?) { if (value == null) deletedSecrets += name else secrets[name] = value }
        override fun loadKey() = "private" to "public"
        override fun saveKey(privateKey: String, publicKey: String) = Unit
    }
    private class FakeBackend : Backend {
        var unknownOnce = false; var changedAlways = false; var connectCalls = 0
        val trustCalls = mutableListOf<String>()
        var progress: ((ULong, ULong) -> Unit)? = null
        var queryAction: suspend (String?, String) -> List<ResultTable> = { _, sql -> listOf(result(sql)) }
        override fun engines() = listOf(Engine("postgres", "PostgreSQL", 5432u.toUShort(), false))
        override fun generateKey() = SshKey("private", "public")
        override suspend fun trust(dataDir: String, host: String, port: UShort, fingerprint: String) { trustCalls += fingerprint }
        override suspend fun connect(dataDir: String, ssh: SshHost, profile: DatabaseProfile, progress: (ULong, ULong) -> Unit): DbSession {
            connectCalls++; this.progress = progress; progress(4u, 10u)
            if (changedAlways) throw MobileException.HostKeyChanged("SHA256:changed")
            if (unknownOnce) { unknownOnce = false; throw MobileException.HostKeyUnknown("SHA256:test") }
            return FakeSession(queryAction)
        }
    }
    private class FakeSession(private val queryAction: suspend (String?, String) -> List<ResultTable>) : DbSession {
        override suspend fun databases() = listOf("test")
        override suspend fun tables(database: String) = listOf(Table("items", false))
        override suspend fun tablePage(database: String, table: String, offset: ULong, limit: UInt) = result("id")
        override suspend fun query(database: String?, sql: String) = queryAction(database, sql)
        override suspend fun disconnect() = Unit
    }
    companion object { private fun result(column: String) = ResultTable(listOf(column), emptyList(), 0uL, false) }
}
