package io.github.camilogato.rustgrid

import android.content.Context
import uniffi.rustgrid_mobile.*

interface Backend {
    fun engines(): List<Engine>
    fun generateKey(): SshKey
    suspend fun trust(dataDir: String, host: String, port: UShort, fingerprint: String)
    suspend fun connect(dataDir: String, ssh: SshHost, profile: DatabaseProfile, progress: (ULong, ULong) -> Unit): DbSession
}
interface DbSession {
    suspend fun databases(): List<String>
    suspend fun tables(database: String): List<Table>
    suspend fun tablePage(database: String, table: String, offset: ULong, limit: UInt): ResultTable
    suspend fun query(database: String?, sql: String): List<ResultTable>
    suspend fun disconnect()
}

class NativeBackend(private val context: Context) : Backend {
    override fun engines() = uniffi.rustgrid_mobile.engines()
    override fun generateKey() = generateSshKey("RustGrid Android")
    override suspend fun trust(dataDir: String, host: String, port: UShort, fingerprint: String) = trustHost(dataDir, host, port, fingerprint)
    override suspend fun connect(dataDir: String, ssh: SshHost, profile: DatabaseProfile, progress: (ULong, ULong) -> Unit): DbSession {
        val programs = object : ServerPrograms {
            override fun linuxProgram(arch: String): ByteArray? = try {
                context.assets.open("servers/rustgrid-server-linux-$arch").use { it.readBytes() }
            } catch (_: Exception) { null }
        }
        val session = Session.connect(dataDir, ssh, profile, programs, object : InstallProgress {
            override fun uploaded(sent: ULong, total: ULong) = progress(sent, total)
        })
        return object : DbSession {
            override suspend fun databases() = session.databases()
            override suspend fun tables(database: String) = session.tables(database)
            override suspend fun tablePage(database: String, table: String, offset: ULong, limit: UInt) = session.tablePage(database, table, offset, limit)
            override suspend fun query(database: String?, sql: String) = session.query(database, sql, 1000u)
            override suspend fun disconnect() {
                try {
                    session.disconnect()
                } finally {
                    session.destroy()
                }
            }
        }
    }
}
