use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustgrid_core::{
    Connection, ConnectionConfig, ConnectionOptions, DriverId, Error, ObjectKind, PageRequest,
};
use rustgrid_tunnel::host_key::{HostKeyRefusal, HostKeyVerifier, KnownHosts};
use rustgrid_tunnel::remote::{BuiltinLogin, ProgramSource};

use crate::{
    DatabaseProfile, Engine, MobileError, ResultTable, ServerPrograms, SshHost, SshKey, Table,
};

const TIMEOUT: Duration = Duration::from_secs(30);

pub fn engines() -> Vec<Engine> {
    [
        ("mysql", "MySQL", 3306, false),
        ("mariadb", "MariaDB", 3306, false),
        ("sqlite", "SQLite", 0, true),
        ("sqlserver", "SQL Server", 1433, false),
        ("postgresql", "PostgreSQL", 5432, false),
        ("oracle", "Oracle", 1521, false),
        ("clickhouse", "ClickHouse", 8123, false),
        ("redis", "Redis", 6379, false),
        ("mongodb", "MongoDB", 27017, false),
    ]
    .into_iter()
    .map(|(id, name, default_port, file_based)| Engine {
        id: id.into(),
        name: name.into(),
        default_port,
        file_based,
    })
    .collect()
}

fn connection_error(reason: impl ToString) -> MobileError {
    MobileError::Connection {
        reason: reason.to_string(),
    }
}
fn map_error(error: Error) -> MobileError {
    match error {
        Error::Authentication(reason) => MobileError::Authentication { reason },
        Error::AuthenticationRequired => MobileError::Authentication {
            reason: "authentication required".into(),
        },
        Error::RemoteServerMissing { os, arch } => MobileError::ServerMissing {
            platform: format!("{os} {arch}"),
        },
        Error::Query(reason) => MobileError::Query { reason },
        error => connection_error(error),
    }
}

pub fn generate_ssh_key(comment: &str) -> Result<SshKey, MobileError> {
    let mut key =
        russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
            .map_err(connection_error)?;
    let comment: String = comment
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    key.set_comment(comment);
    let public_key = key.public_key().to_openssh().map_err(connection_error)?;
    let private_key = key
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .map_err(connection_error)?
        .to_string();
    Ok(SshKey {
        private_key,
        public_key,
    })
}

struct Verifier {
    known: KnownHosts,
    approved: Option<String>,
    refusal: Mutex<Option<HostKeyRefusal>>,
}
impl Verifier {
    fn new(data_dir: String, approved: Option<String>) -> Self {
        Self {
            known: KnownHosts::new(
                PathBuf::from(data_dir).join("known_hosts"),
                approved.is_some(),
            ),
            approved,
            refusal: Mutex::new(None),
        }
    }
    fn error(&self, fallback: Error) -> MobileError {
        match self.refusal.lock().ok().and_then(|mut slot| slot.take()) {
            Some(HostKeyRefusal::Unknown { fingerprint }) => {
                MobileError::HostKeyUnknown { fingerprint }
            }
            Some(HostKeyRefusal::Changed { fingerprint }) => {
                MobileError::HostKeyChanged { fingerprint }
            }
            Some(HostKeyRefusal::Other(reason)) => connection_error(reason),
            None => map_error(fallback),
        }
    }
}
impl HostKeyVerifier for Verifier {
    fn verify(
        &self,
        host: &str,
        port: u16,
        key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<(), HostKeyRefusal> {
        let offered = key
            .public_key()
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string();
        let result = if self
            .approved
            .as_ref()
            .is_some_and(|approved| approved != &offered)
        {
            Err(HostKeyRefusal::Changed {
                fingerprint: offered,
            })
        } else {
            self.known.verify(host, port, key)
        };
        if let Err(refusal) = &result
            && let Ok(mut slot) = self.refusal.lock()
        {
            *slot = Some(refusal.clone());
        }
        result
    }
    fn recorded_algorithms(&self, host: &str, port: u16) -> Vec<String> {
        self.known.recorded_algorithms(host, port)
    }
}

pub async fn trust_host(
    data_dir: String,
    host: String,
    port: u16,
    fingerprint: String,
) -> Result<(), MobileError> {
    let verifier = Arc::new(Verifier::new(data_dir, Some(fingerprint)));
    rustgrid_tunnel::remote::check_builtin_host(&host, port, verifier.clone(), TIMEOUT)
        .await
        .map_err(|e| verifier.error(e))
}

struct Programs(Arc<dyn ServerPrograms>, Arc<dyn crate::InstallProgress>);
impl ProgramSource for Programs {
    fn program(&self, os: &str, arch: &str) -> std::io::Result<Option<Vec<u8>>> {
        if os != "Linux" {
            return Ok(None);
        }
        let arch = match arch {
            "amd64" => "x86_64",
            "arm64" => "aarch64",
            value => value,
        };
        Ok(self.0.linux_program(arch.to_owned()))
    }
    fn uploaded(&self, sent: u64, total: u64) {
        self.1.uploaded(sent, total);
    }
}

pub struct Inner {
    connection: Mutex<Option<Arc<rustgrid_remote::RemoteConnection>>>,
    verifier: Arc<Verifier>,
}
impl Inner {
    pub async fn connect(
        data_dir: String,
        ssh: SshHost,
        profile: DatabaseProfile,
        programs: Arc<dyn ServerPrograms>,
        progress: Arc<dyn crate::InstallProgress>,
    ) -> Result<Self, MobileError> {
        let verifier = Arc::new(Verifier::new(data_dir, None));
        let config = ConnectionConfig {
            driver: DriverId::new(&profile.engine),
            host: profile.host,
            port: profile.port,
            username: profile.username,
            password: profile.password,
            database: profile.database,
            options: Default::default(),
            settings: ConnectionOptions {
                read_only: profile.read_only,
                ..Default::default()
            },
        };
        let login = BuiltinLogin {
            host: ssh.host,
            port: ssh.port,
            username: ssh.username,
            private_key: ssh.private_key,
        };
        let connection = rustgrid_remote::connect_builtin(
            &config,
            login,
            verifier.clone(),
            Arc::new(Programs(programs, progress)),
        )
        .await
        .map_err(|e| verifier.error(e))?;
        Ok(Self {
            connection: Mutex::new(Some(Arc::new(connection))),
            verifier,
        })
    }
    fn connection(&self) -> Result<Arc<rustgrid_remote::RemoteConnection>, MobileError> {
        self.connection
            .lock()
            .map_err(connection_error)?
            .clone()
            .ok_or_else(|| connection_error("session is disconnected"))
    }
    pub async fn databases(&self) -> Result<Vec<String>, MobileError> {
        Ok(self
            .connection()?
            .list_databases()
            .await
            .map_err(|error| self.verifier.error(error))?
            .into_iter()
            .map(|db| db.name)
            .collect())
    }
    pub async fn tables(&self, database: &str) -> Result<Vec<Table>, MobileError> {
        Ok(self
            .connection()?
            .list_tables(database)
            .await
            .map_err(|error| self.verifier.error(error))?
            .into_iter()
            .map(|table| Table {
                name: table.name,
                is_view: matches!(table.kind, ObjectKind::View),
            })
            .collect())
    }
    pub async fn table_page(
        &self,
        database: &str,
        table: &str,
        offset: u64,
        limit: u32,
    ) -> Result<ResultTable, MobileError> {
        let size = u64::from(limit);
        if size == 0 || !offset.is_multiple_of(size) {
            return Err(MobileError::Query {
                reason: "limit must be positive and offset a multiple of limit".into(),
            });
        }
        let page = self
            .connection()?
            .fetch_page(
                database,
                table,
                PageRequest::new(offset / size, size).with_skip_total(true),
            )
            .await
            .map_err(|error| self.verifier.error(error))?;
        let truncated = page.rows.len() as u64 == size;
        Ok(ResultTable {
            columns: page.columns.into_iter().map(|c| c.name).collect(),
            rows: rows(page.rows),
            rows_affected: 0,
            truncated,
        })
    }
    pub async fn query(
        &self,
        database: Option<&str>,
        sql: &str,
        limit: u32,
    ) -> Result<Vec<ResultTable>, MobileError> {
        Ok(self
            .connection()?
            .execute_query_many_limited(database, sql, limit)
            .await
            .map_err(|error| self.verifier.error(error))?
            .into_iter()
            .map(|(result, truncated)| ResultTable {
                columns: result.columns.into_iter().map(|c| c.name).collect(),
                rows: rows(result.rows),
                rows_affected: result.rows_affected,
                truncated,
            })
            .collect())
    }
    pub async fn disconnect(&self) {
        let connection = self.connection.lock().ok().and_then(|mut slot| slot.take());
        if let Some(connection) = connection {
            let _ = connection.close().await;
        }
    }
}
fn rows(rows: Vec<Vec<rustgrid_core::CellValue>>) -> Vec<Vec<Option<String>>> {
    rows.into_iter()
        .map(|row| row.into_iter().map(|cell| cell.as_edit_value()).collect())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::{Algorithm, PrivateKey};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn path() -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "rustgrid-mobile-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn host_trust_requires_the_approved_key_and_never_replaces_it() {
        let dir = path();
        let first = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let second = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let offered = first.public_key().clone().into();
        let other = second.public_key().clone().into();
        let fingerprint = first
            .public_key()
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string();
        let unknown = Verifier::new(dir.to_string_lossy().into_owned(), None);
        assert!(matches!(
            unknown.verify("host", 22, &offered),
            Err(HostKeyRefusal::Unknown { .. })
        ));
        assert!(!dir.exists());
        let wrong = Verifier::new(dir.to_string_lossy().into_owned(), Some("wrong".into()));
        assert!(matches!(
            wrong.verify("host", 22, &offered),
            Err(HostKeyRefusal::Changed { .. })
        ));
        assert!(!dir.exists());
        let trust = Verifier::new(dir.to_string_lossy().into_owned(), Some(fingerprint));
        trust.verify("host", 22, &offered).unwrap();
        let before = std::fs::read(dir.join("known_hosts")).unwrap();
        let changed = Verifier::new(
            dir.to_string_lossy().into_owned(),
            Some(
                second
                    .public_key()
                    .fingerprint(russh::keys::HashAlg::Sha256)
                    .to_string(),
            ),
        );
        assert!(matches!(
            changed.verify("host", 22, &other),
            Err(HostKeyRefusal::Changed { .. })
        ));
        assert_eq!(before, std::fs::read(dir.join("known_hosts")).unwrap());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn generated_key_has_a_single_line_comment_and_matches_public_key() {
        let generated = generate_ssh_key("phone\nsecond\rline").unwrap();
        assert!(!generated.public_key.contains('\n'));
        let key = russh::keys::decode_secret_key(&generated.private_key, None).unwrap();
        assert_eq!(key.public_key().to_openssh().unwrap(), generated.public_key);
    }

    #[test]
    fn engines_match_server_driver_descriptors() {
        use rustgrid_core::Driver;
        let drivers: Vec<Box<dyn Driver>> = vec![
            Box::new(rustgrid_mysql::MysqlDriver::new()),
            Box::new(rustgrid_mysql::MariaDbDriver::new()),
            Box::new(rustgrid_sqlite::SqliteDriver::new()),
            Box::new(rustgrid_sqlserver::SqlServerDriver::new()),
            Box::new(rustgrid_postgresql::PostgresDriver::new()),
            Box::new(rustgrid_oracle::OracleDriver::new()),
            Box::new(rustgrid_clickhouse::ClickHouseDriver::new()),
            Box::new(rustgrid_redis::RedisDriver::new()),
            Box::new(rustgrid_mongodb::MongoDriver::new()),
        ];
        let actual = engines();
        assert_eq!(actual.len(), drivers.len());
        for (engine, driver) in actual.iter().zip(drivers) {
            let descriptor = driver.descriptor();
            assert_eq!(
                (
                    &engine.id,
                    &engine.name,
                    engine.default_port,
                    engine.file_based
                ),
                (
                    &descriptor.id.0,
                    &descriptor.display_name,
                    descriptor.default_port,
                    descriptor.is_file_based
                )
            );
        }
    }

    #[test]
    fn values_preserve_null_and_use_core_display() {
        use rustgrid_core::CellValue;
        assert_eq!(
            rows(vec![vec![
                CellValue::Null,
                CellValue::Bytes(vec![0, 255]),
                CellValue::Text("secret".into())
            ]]),
            vec![vec![None, Some("00ff".into()), Some("secret".into())]]
        );
    }
}

#[cfg(all(test, unix))]
mod live_test {
    use super::*;
    use russh::keys::{Algorithm, PrivateKey, PublicKey};
    use russh::server::{Auth, Msg, Session};
    use std::process::Stdio;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio::process::Command;

    struct Host {
        key: PublicKey,
        home: PathBuf,
        channel: Option<russh::Channel<Msg>>,
    }
    impl russh::server::Handler for Host {
        type Error = russh::Error;
        async fn auth_publickey(&mut self, _: &str, key: &PublicKey) -> Result<Auth, Self::Error> {
            Ok(if key == &self.key {
                Auth::Accept
            } else {
                Auth::reject()
            })
        }
        async fn channel_open_session(
            &mut self,
            channel: russh::Channel<Msg>,
            reply: russh::server::ChannelOpenHandle,
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            self.channel = Some(channel);
            reply.accept().await;
            Ok(())
        }
        async fn exec_request(
            &mut self,
            id: russh::ChannelId,
            command: &[u8],
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            let Some(channel) = self.channel.take() else {
                return Ok(());
            };
            let command = String::from_utf8_lossy(command).into_owned();
            let mut process = Command::new("sh")
                .args(["-c", &command])
                .env("HOME", &self.home)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .map_err(russh::Error::IO)?;
            let (Some(mut stdin), Some(mut stdout), Some(mut stderr)) = (
                process.stdin.take(),
                process.stdout.take(),
                process.stderr.take(),
            ) else {
                return Ok(());
            };
            session.channel_success(id)?;
            let handle = session.handle();
            tokio::spawn(async move {
                let (mut input, mut output) = tokio::io::split(channel.into_stream());
                let errors = tokio::spawn(async move {
                    let mut buf = [0; 1024];
                    while let Ok(n @ 1..) = stderr.read(&mut buf).await {
                        if handle
                            .extended_data(id, 1, buf[..n].to_vec())
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
                tokio::select! { _ = tokio::io::copy(&mut input, &mut stdin) => {}, _ = tokio::io::copy(&mut stdout, &mut output) => {} }
                drop(stdin);
                let _ = process.kill().await;
                let _ = errors.await;
            });
            Ok(())
        }
    }
    struct Programs(Vec<u8>);
    impl ServerPrograms for Programs {
        fn linux_program(&self, _: String) -> Option<Vec<u8>> {
            Some(self.0.clone())
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "requires RUSTGRID_TEST_SERVER pointing to the local rustgrid-server binary"]
    async fn sqlite_round_trip_over_builtin_ssh() {
        let binary =
            std::fs::read(std::env::var_os("RUSTGRID_TEST_SERVER").expect("server path")).unwrap();
        let dir = std::env::temp_dir().join(format!("rustgrid-mobile-live-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("test.db");
        std::fs::File::create(&db).unwrap();
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let fingerprint = host_key
            .public_key()
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string();
        let client = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let config = Arc::new(russh::server::Config {
            keys: vec![host_key],
            auth_rejection_time: Duration::ZERO,
            ..Default::default()
        });
        let home = dir.clone();
        let public = client.public_key().clone();
        let server = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let config = config.clone();
                let handler = Host {
                    key: public.clone(),
                    home: home.clone(),
                    channel: None,
                };
                tokio::spawn(async move {
                    if let Ok(session) = russh::server::run_stream(config, socket, handler).await {
                        let _ = session.await;
                    }
                });
            }
        });
        let data = dir.to_string_lossy().into_owned();
        let ssh = SshHost {
            host: "127.0.0.1".into(),
            port,
            username: "test".into(),
            private_key: client
                .to_openssh(russh::keys::ssh_key::LineEnding::LF)
                .unwrap()
                .to_string(),
        };
        let mut profile = DatabaseProfile {
            engine: "sqlite".into(),
            host: String::new(),
            port: 0,
            username: String::new(),
            password: None,
            database: Some(db.to_string_lossy().into_owned()),
            read_only: false,
        };
        let programs: Arc<dyn ServerPrograms> = Arc::new(Programs(binary));
        #[derive(Default)]
        struct Progress(std::sync::Mutex<Vec<(u64, u64)>>);
        impl crate::InstallProgress for Progress {
            fn uploaded(&self, sent: u64, total: u64) {
                self.0.lock().unwrap().push((sent, total));
            }
        }
        let progress = Arc::new(Progress::default());
        assert!(matches!(
            Inner::connect(
                data.clone(),
                ssh.clone(),
                profile.clone(),
                programs.clone(),
                progress.clone()
            )
            .await,
            Err(MobileError::HostKeyUnknown { .. })
        ));
        assert!(!dir.join("known_hosts").exists());
        assert!(matches!(
            trust_host(data.clone(), ssh.host.clone(), port, "SHA256:wrong".into()).await,
            Err(MobileError::HostKeyChanged { .. })
        ));
        assert!(!dir.join("known_hosts").exists());
        trust_host(data.clone(), ssh.host.clone(), port, fingerprint)
            .await
            .unwrap();
        let connection = Inner::connect(
            data.clone(),
            ssh.clone(),
            profile.clone(),
            programs.clone(),
            progress.clone(),
        )
        .await
        .unwrap();
        let events = progress.0.lock().unwrap().clone();
        assert!(!events.is_empty());
        assert_eq!(events.last().unwrap().0, events.last().unwrap().1);
        assert!(events.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert!(events.len() <= 100);
        connection
            .query(
                None,
                "CREATE TABLE t (v TEXT); INSERT INTO t VALUES (NULL), ('two')",
                10,
            )
            .await
            .unwrap();
        let result = connection
            .query(None, "SELECT v FROM t ORDER BY rowid", 1)
            .await
            .unwrap();
        assert_eq!(result[0].rows, vec![vec![None]]);
        assert!(result[0].truncated);
        let page = connection.table_page("main", "t", 1, 1).await.unwrap();
        assert_eq!(page.rows, vec![vec![Some("two".into())]]);
        connection.disconnect().await;
        connection.disconnect().await;
        profile.read_only = true;
        let readonly = Inner::connect(data, ssh, profile, programs, progress)
            .await
            .unwrap();
        assert!(
            readonly
                .query(None, "INSERT INTO t VALUES ('forbidden')", 10)
                .await
                .is_err()
        );
        readonly.disconnect().await;
        server.abort();
        let _ = std::fs::remove_dir_all(dir);
    }
}
