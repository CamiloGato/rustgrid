package io.github.camilogato.rustgrid

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.withContext
import kotlinx.coroutines.delay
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

@OptIn(ExperimentalCoroutinesApi::class)
class AppStateTest {
    private val mainDispatcher = StandardTestDispatcher()

    @Before fun setup() { Dispatchers.setMain(mainDispatcher) }
    @After fun tearDown() { Dispatchers.resetMain() }

    @Test fun unknownHostCanBeTrustedAndReconnects() = runTest(mainDispatcher) {
        val backend = FakeBackend().apply { unknownOnce = true }
        val vm = createViewModel(backend)
        runCurrent()
        vm.connect()
        advanceUntilIdle()
        assertTrue(vm.state.keyDialog)
        assertFalse(vm.state.changedKey)
        assertEquals("SHA256:test", vm.state.fingerprint)

        vm.trustAndConnect()
        advanceUntilIdle()
        assertEquals(listOf("db-host:22:SHA256:test"), backend.trustCalls)
        assertEquals(2, backend.connectCalls)
        assertEquals("workspace", vm.state.screen)
    }

    @Test fun changedHostKeyCanNeverBeTrusted() = runTest(mainDispatcher) {
        val backend = FakeBackend().apply { changedAlways = true }
        val vm = createViewModel(backend)
        runCurrent()
        vm.connect()
        advanceUntilIdle()
        assertTrue(vm.state.changedKey)
        vm.trustAndConnect()
        advanceUntilIdle()
        assertTrue(backend.trustCalls.isEmpty())
        assertEquals(1, backend.connectCalls)
    }

    @Test fun cancelledQueryShowsNeutralMessageAndClearsRunning() = runTest(mainDispatcher) {
        val backend = FakeBackend().apply { queryAction = { _, _ -> kotlinx.coroutines.awaitCancellation() } }
        val vm = connectedViewModel(backend)
        vm.runQuery()
        runCurrent()
        assertTrue(vm.state.running)
        vm.cancelQuery()
        advanceUntilIdle()
        assertFalse(vm.state.running)
        assertEquals("Operation cancelled.", vm.state.error)
    }

    @Test fun staleQueryCannotReplaceNewerResults() = runTest(mainDispatcher) {
        var count = 0
        val backend = FakeBackend().apply {
            queryAction = { _, _ ->
                count++
                if (count == 1) {
                    withContext(NonCancellable) { delay(100) }
                    listOf(result("stale"))
                } else listOf(result("fresh"))
            }
        }
        val vm = connectedViewModel(backend)
        vm.runQuery()
        runCurrent()
        vm.runQuery()
        advanceUntilIdle()
        assertEquals("fresh", vm.state.results.single().columns.single())
        assertFalse(vm.state.running)
    }

    @Test fun failedPostConnectStepDisconnectsNewSession() = runTest(mainDispatcher) {
        val backend = FakeBackend().apply { failDatabases = true }
        val vm = createViewModel(backend)
        runCurrent()
        vm.connect()
        advanceUntilIdle()
        assertEquals(1, backend.session.disconnectCalls)
        assertEquals("connection", vm.state.screen)
    }

    @Test fun cancelledConnectDisconnectsTheOpenedSession() = runTest(mainDispatcher) {
        val backend = FakeBackend().apply { session.databasesAction = { kotlinx.coroutines.awaitCancellation() } }
        val vm = createViewModel(backend)
        runCurrent()
        vm.connect()
        runCurrent()
        assertTrue(vm.state.connecting)
        vm.cancelConnect()
        advanceUntilIdle()
        assertEquals(1, backend.session.disconnectCalls)
        assertFalse(vm.state.connecting)
        assertEquals("Operation cancelled.", vm.state.error)
    }

    @Test fun anUnreadableKeyIsNotReplacedSilently() = runTest(mainDispatcher) {
        val storage = FakeStorage().apply { keyFailure = true }
        val vm = createViewModel(FakeBackend(), storage)
        runCurrent()
        assertTrue(vm.state.keyRecovery)
        assertEquals(0, storage.savedKeys)
    }

    @Test fun multiLinePrivateKeySurvivesStorage() {
        val privateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\ndef\n-----END OPENSSH PRIVATE KEY-----\n"
        assertEquals(privateKey to "ssh-ed25519 AAAA phone", splitKey(joinKey(privateKey, "ssh-ed25519 AAAA phone")))
    }

    @Test fun reconnectDisconnectsPreviousSession() = runTest(mainDispatcher) {
        val backend = FakeBackend()
        val vm = connectedViewModel(backend)
        vm.connect()
        advanceUntilIdle()
        assertEquals(2, backend.connectCalls)
        assertEquals(1, backend.session.disconnectCalls)
        assertEquals("workspace", vm.state.screen)
    }

    @Test fun secretValuesNeverAppearInStateString() {
        val state = AppState()
        state.password = "db-secret-example"
        state.privateKey = "ssh-private-example"
        val rendered = state.toString()
        assertFalse(rendered.contains("db-secret-example"))
        assertFalse(rendered.contains("ssh-private-example"))
        assertTrue(rendered.startsWith("AppState("))
    }

    private fun createViewModel(backend: FakeBackend, storage: AppStorage = FakeStorage()) = AppViewModel(
        backend = backend,
        storage = storage,
        dataDir = "/test",
        ioDispatcher = mainDispatcher,
    ).also { vm ->
        vm.state.sshHost = "db-host"
        vm.state.sshUser = "ssh-user"
        vm.state.sshPort = "22"
        vm.state.dbPort = "5432"
    }

    private suspend fun TestScope.connectedViewModel(backend: FakeBackend): AppViewModel {
        val vm = createViewModel(backend)
        runCurrent()
        vm.connect()
        advanceUntilIdle()
        assertEquals("workspace", vm.state.screen)
        return vm
    }

    private class FakeStorage : AppStorage {
        var keyFailure = false
        var savedKeys = 0
        override fun loadConfig() = ConnectionConfig(
            sshHost = "db-host",
            sshUser = "ssh-user",
            engineId = "postgres",
            dbPort = "5432",
        )
        override fun saveConfig(config: ConnectionConfig) = Unit
        override fun loadSecret(name: String): String? = null
        override fun saveSecret(name: String, value: String?) = Unit
        override fun loadKey() = if (keyFailure) error("unreadable") else "private" to "public"
        override fun saveKey(privateKey: String, publicKey: String) { savedKeys++ }
    }

    private class FakeBackend : Backend {
        var unknownOnce = false
        var changedAlways = false
        var failDatabases = false
        var connectCalls = 0
        val trustCalls = mutableListOf<String>()
        var queryAction: suspend (String?, String) -> List<ResultTable> = { _, _ -> listOf(result("fresh")) }
        val session = FakeSession { failDatabases }

        override fun engines() = listOf(Engine("postgres", "PostgreSQL", 5432u.toUShort(), false))
        override fun generateKey() = SshKey("private", "public")
        override suspend fun trust(dataDir: String, host: String, port: UShort, fingerprint: String) {
            trustCalls += "$host:$port:$fingerprint"
        }
        override suspend fun connect(dataDir: String, ssh: SshHost, profile: DatabaseProfile): DbSession {
            connectCalls++
            if (changedAlways) throw MobileException.HostKeyChanged("SHA256:changed")
            if (unknownOnce) {
                unknownOnce = false
                throw MobileException.HostKeyUnknown("SHA256:test")
            }
            return session.also { it.queryAction = queryAction }
        }
    }

    private class FakeSession(private val failDatabases: () -> Boolean) : DbSession {
        var disconnectCalls = 0
        var queryAction: suspend (String?, String) -> List<ResultTable> = { _, _ -> emptyList() }
        var databasesAction: suspend () -> List<String> = { listOf("test") }
        override suspend fun databases(): List<String> {
            if (failDatabases()) error("database list failed")
            return databasesAction()
        }
        override suspend fun tables(database: String) = listOf(Table("items", false))
        override suspend fun tablePage(database: String, table: String, offset: ULong, limit: UInt) = result("id")
        override suspend fun query(database: String?, sql: String) = queryAction(database, sql)
        override suspend fun disconnect() { disconnectCalls++ }
    }

    companion object {
        private fun result(column: String) = ResultTable(listOf(column), emptyList(), 0uL, false)
    }
}
