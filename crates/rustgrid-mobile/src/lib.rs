//! What the Android application calls: run a database connection on a remote Linux host over SSH.
//!
//! The phone never talks to the database. It opens SSH with the built-in client, starts
//! `rustgrid-server` on the host and sends it every operation (see `rustgrid-remote`).
//! Secrets are only held for the life of a session; storing them is the application's job.

mod session;

use std::sync::Arc;

uniffi::setup_scaffolding!();

/// An SSH host that runs `rustgrid-server`.
#[derive(Clone, uniffi::Record)]
pub struct SshHost {
    pub host: String,
    pub port: u16,
    pub username: String,
    /// The phone's private key in OpenSSH format, as returned by [`generate_ssh_key`].
    pub private_key: String,
}

/// A database as seen from the SSH host.
#[derive(Clone, uniffi::Record)]
pub struct DatabaseProfile {
    /// An [`Engine::id`].
    pub engine: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
    pub database: Option<String>,
    /// Refuse statements that change data. This guards against mistakes; it is not a permission.
    pub read_only: bool,
}

#[derive(uniffi::Record)]
pub struct Engine {
    pub id: String,
    pub name: String,
    pub default_port: u16,
    pub file_based: bool,
}

#[derive(uniffi::Record)]
pub struct SshKey {
    /// Keep encrypted; never show or log it.
    pub private_key: String,
    /// The line to add to `~/.ssh/authorized_keys` on the host.
    pub public_key: String,
}

#[derive(uniffi::Record)]
pub struct Table {
    /// Schema-qualified for engines with schemas.
    pub name: String,
    pub is_view: bool,
}

/// One result set. `None` is SQL `NULL`.
#[derive(uniffi::Record)]
pub struct ResultTable {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
    pub rows_affected: u64,
    /// Rows beyond the limit were dropped.
    pub truncated: bool,
}

#[derive(Debug, uniffi::Error)]
pub enum MobileError {
    /// First contact with this host. Show the fingerprint; on approval call [`trust_host`] and
    /// connect again.
    HostKeyUnknown { fingerprint: String },
    /// The host's key is not the one that was trusted. Never offer to continue.
    HostKeyChanged { fingerprint: String },
    /// SSH or the link failed.
    Connection { reason: String },
    /// The host refused the key, or the database refused the credentials.
    Authentication { reason: String },
    /// The application carries no `rustgrid-server` for the host's platform.
    ServerMissing { platform: String },
    /// The database rejected the operation.
    Query { reason: String },
}

impl std::fmt::Display for MobileError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HostKeyUnknown { fingerprint } => {
                write!(formatter, "unknown host key {fingerprint}")
            }
            Self::HostKeyChanged { fingerprint } => {
                write!(formatter, "host key changed: {fingerprint}")
            }
            Self::ServerMissing { platform } => write!(formatter, "no server for {platform}"),
            Self::Connection { reason }
            | Self::Authentication { reason }
            | Self::Query { reason } => formatter.write_str(reason),
        }
    }
}

impl std::error::Error for MobileError {}

/// Gives the `rustgrid-server` program to install on a host.
#[uniffi::export(with_foreign)]
pub trait ServerPrograms: Send + Sync {
    /// The program for `x86_64` or `aarch64` Linux, or `None` when the application has none.
    fn linux_program(&self, arch: String) -> Option<Vec<u8>>;
}

/// Told how far the installation of the server program is. Called from a background thread.
#[uniffi::export(with_foreign)]
pub trait InstallProgress: Send + Sync {
    /// `sent` of `total` bytes are on the host. Never called when the program is already installed.
    fn uploaded(&self, sent: u64, total: u64);
}

/// The engines `rustgrid-server` can open.
#[uniffi::export]
pub fn engines() -> Vec<Engine> {
    session::engines()
}

/// A new Ed25519 key for this phone.
#[uniffi::export]
pub fn generate_ssh_key(comment: String) -> Result<SshKey, MobileError> {
    session::generate_ssh_key(&comment)
}

/// Remember the key whose fingerprint the user approved. `data_dir` is the application's private
/// directory. Fails if the host answers with another key than the approved one.
#[uniffi::export(async_runtime = "tokio")]
pub async fn trust_host(
    data_dir: String,
    host: String,
    port: u16,
    fingerprint: String,
) -> Result<(), MobileError> {
    session::trust_host(data_dir, host, port, fingerprint).await
}

/// A database connection that runs on the SSH host. Methods can be cancelled.
#[derive(uniffi::Object)]
pub struct Session {
    inner: session::Inner,
}

#[uniffi::export(async_runtime = "tokio")]
impl Session {
    /// Connect to the host, install the server program if needed and open the database.
    #[uniffi::constructor]
    pub async fn connect(
        data_dir: String,
        ssh: SshHost,
        profile: DatabaseProfile,
        programs: Arc<dyn ServerPrograms>,
        progress: Arc<dyn InstallProgress>,
    ) -> Result<Arc<Self>, MobileError> {
        let _ = progress;
        let inner = session::Inner::connect(data_dir, ssh, profile, programs).await?;
        Ok(Arc::new(Self { inner }))
    }

    pub async fn databases(&self) -> Result<Vec<String>, MobileError> {
        self.inner.databases().await
    }

    pub async fn tables(&self, database: String) -> Result<Vec<Table>, MobileError> {
        self.inner.tables(&database).await
    }

    /// One page of a table or view. Only the requested rows leave the host.
    /// `offset` must be a multiple of `limit`.
    pub async fn table_page(
        &self,
        database: String,
        table: String,
        offset: u64,
        limit: u32,
    ) -> Result<ResultTable, MobileError> {
        self.inner
            .table_page(&database, &table, offset, limit)
            .await
    }

    /// Run a script and return at most `row_limit` rows of each result set.
    pub async fn query(
        &self,
        database: Option<String>,
        sql: String,
        row_limit: u32,
    ) -> Result<Vec<ResultTable>, MobileError> {
        self.inner.query(database.as_deref(), &sql, row_limit).await
    }

    /// End the session. Named so that it does not clash with Kotlin's `AutoCloseable.close`.
    pub async fn disconnect(&self) {
        self.inner.disconnect().await;
    }
}
