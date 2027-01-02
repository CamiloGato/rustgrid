//! SSH host-key verification for tunnel connections.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64::Engine as _;
use hmac::{Hmac, KeyInit as _, Mac as _};
use russh::keys::{HashAlg, PublicKey};
use sha1::Sha1;

/// A reason a host key was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyRefusal {
    /// The host has no matching known-hosts entry and the verifier will not learn keys.
    Unknown { fingerprint: String },
    /// The host is recorded, but none of its recorded keys matches.
    Changed { fingerprint: String },
    /// Verification or persistence failed.
    Other(String),
}

/// Decides whether an SSH server key can be trusted.
pub trait HostKeyVerifier: Send + Sync {
    fn verify(
        &self,
        host: &str,
        port: u16,
        key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<(), HostKeyRefusal>;

    /// Algorithms already recorded for this host, in file order, for negotiation preference.
    fn recorded_algorithms(&self, _host: &str, _port: u16) -> Vec<String> {
        Vec::new()
    }
}

/// OpenSSH `known_hosts` verifier. New hosts are learned when `accept_new` is true.
pub struct KnownHosts {
    path: PathBuf,
    accept_new: bool,
}

static FILE_LOCK: Mutex<()> = Mutex::new(());

impl KnownHosts {
    pub fn new(path: impl Into<PathBuf>, accept_new: bool) -> Self {
        Self {
            path: path.into(),
            accept_new,
        }
    }

    pub fn user() -> Result<Self, HostKeyRefusal> {
        let home = std::env::home_dir()
            .filter(|home| !home.as_os_str().is_empty())
            .ok_or_else(|| HostKeyRefusal::Other("home directory is unavailable".into()))?;
        Ok(Self::new(home.join(".ssh/known_hosts"), true))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn records(&self, host: &str, port: u16) -> Result<Vec<Record>, HostKeyRefusal> {
        let data = match fs::read(&self.path) {
            Ok(data) => data,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => {
                return Err(HostKeyRefusal::Other(format!(
                    "could not read {}: {error}",
                    self.path.display()
                )));
            }
        };
        let target = host_port(host, port);
        let mut records = Vec::new();
        for line in String::from_utf8_lossy(&data).lines() {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.first().is_none_or(|f| f.starts_with('#')) {
                continue;
            }
            let (marker, patterns, kind, encoded) = if fields[0].starts_with('@') {
                if fields.len() < 4 {
                    continue;
                }
                (Some(fields[0]), fields[1], fields[2], fields[3])
            } else {
                if fields.len() < 3 {
                    continue;
                }
                (None, fields[0], fields[1], fields[2])
            };
            if marker == Some("@cert-authority") {
                continue;
            }
            let Ok(key) = russh::keys::parse_public_key_base64(encoded) else {
                continue;
            };
            // Skip unsupported or mismatched key type fields rather than allowing malformed lines
            // to become a match. The decoded key's algorithm is authoritative.
            if key.algorithm().to_string() != kind {
                continue;
            }
            if !patterns_match(&target, patterns) {
                continue;
            }
            records.push(Record {
                key,
                revoked: marker == Some("@revoked"),
            });
        }
        Ok(records)
    }
}

struct Record {
    key: PublicKey,
    revoked: bool,
}

impl HostKeyVerifier for KnownHosts {
    fn verify(
        &self,
        host: &str,
        port: u16,
        offered: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<(), HostKeyRefusal> {
        // Certificates need CA, principal and validity verification. Do not accept one based only
        // on its embedded key, since that would bypass OpenSSH certificate trust semantics.
        if offered.certificate().is_some() {
            return Err(HostKeyRefusal::Other(
                "SSH host certificates are not supported by the tunnel verifier".into(),
            ));
        }
        let key = offered.public_key();
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let _guard = FILE_LOCK
            .lock()
            .map_err(|_| HostKeyRefusal::Other("known_hosts lock was poisoned".into()))?;
        let records = self.records(host, port)?;
        if records
            .iter()
            .any(|record| record.revoked && record.key == key)
        {
            return Err(HostKeyRefusal::Other(format!(
                "SSH host key {fingerprint} is marked @revoked"
            )));
        }
        if records.iter().any(|record| record.key == key) {
            return Ok(());
        }
        if !records.is_empty() {
            return Err(HostKeyRefusal::Changed { fingerprint });
        }
        if !self.accept_new {
            return Err(HostKeyRefusal::Unknown { fingerprint });
        }
        self.learn(host, port, &key).map_err(HostKeyRefusal::Other)
    }

    fn recorded_algorithms(&self, host: &str, port: u16) -> Vec<String> {
        self.records(host, port)
            .unwrap_or_default()
            .into_iter()
            .filter(|r| !r.revoked)
            .map(|r| r.key.algorithm().to_string())
            .collect()
    }
}

impl KnownHosts {
    fn learn(&self, host: &str, port: u16, key: &PublicKey) -> Result<(), String> {
        if !is_recordable_host(host) {
            return Err("the host name contains characters that cannot be recorded".into());
        }
        let parent = self
            .path
            .parent()
            .ok_or_else(|| "known_hosts path has no parent directory".to_string())?;
        #[cfg(unix)]
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        #[cfg(unix)]
        if !parent.exists() {
            let mut builder = fs::DirBuilder::new();
            builder
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|e| format!("could not create {}: {e}", parent.display()))?;
        }
        #[cfg(not(unix))]
        fs::create_dir_all(parent)
            .map_err(|e| format!("could not create {}: {e}", parent.display()))?;
        let fresh = !self.path.exists();
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        if fresh {
            options.mode(0o600);
        }
        let mut file = options
            .open(&self.path)
            .map_err(|e| format!("could not write {}: {e}", self.path.display()))?;
        let existing = fs::read(&self.path).unwrap_or_default();
        if !existing.is_empty() && !existing.ends_with(b"\n") {
            file.write_all(b"\n").map_err(|e| e.to_string())?;
        }
        writeln!(
            file,
            "{} {}",
            host_port(&host.to_lowercase(), port),
            key.to_openssh().map_err(|e| e.to_string())?
        )
        .map_err(|e| format!("could not write {}: {e}", self.path.display()))
    }
}

fn host_port(host: &str, port: u16) -> String {
    if port == 22 {
        host.to_owned()
    } else {
        format!("[{host}]:{port}")
    }
}

fn patterns_match(host: &str, patterns: &str) -> bool {
    let mut positive = false;
    for pattern in patterns.split(',') {
        let (negated, pattern) = pattern
            .strip_prefix('!')
            .map_or((false, pattern), |p| (true, p));
        let matches = if pattern.starts_with("|1|") {
            hashed_match(host, pattern)
        } else {
            glob_match(host, pattern)
        };
        if matches && negated {
            return false;
        }
        positive |= matches;
    }
    positive
}

fn glob_match(value: &str, pattern: &str) -> bool {
    let v: Vec<char> = value.to_lowercase().chars().collect();
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let (mut i, mut j, mut star, mut retry) = (0, 0, None, 0);
    while i < v.len() {
        if j < p.len() && (p[j] == '?' || p[j] == v[i]) {
            i += 1;
            j += 1;
        } else if j < p.len() && p[j] == '*' {
            star = Some(j);
            j += 1;
            retry = i;
        } else if let Some(s) = star {
            retry += 1;
            i = retry;
            j = s + 1;
        } else {
            return false;
        }
    }
    while j < p.len() && p[j] == '*' {
        j += 1;
    }
    j == p.len()
}

/// Match an OpenSSH hashed entry, `|1|<base64 salt>|<base64 HMAC-SHA1(salt, host)>`.
///
/// It is computed in memory so that no I/O failure can make a recorded host look unknown, which
/// would let a new key be learned for it.
fn hashed_match(host: &str, pattern: &str) -> bool {
    let Some((salt, hash)) = pattern
        .strip_prefix("|1|")
        .and_then(|rest| rest.split_once('|'))
    else {
        return false;
    };
    let engine = base64::engine::general_purpose::STANDARD;
    let (Ok(salt), Ok(hash)) = (engine.decode(salt), engine.decode(hash)) else {
        return false;
    };
    let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(&salt) else {
        return false;
    };
    mac.update(host.to_lowercase().as_bytes());
    mac.verify_slice(&hash).is_ok()
}

/// Whether `host` can be written to `known_hosts` as a literal name. Connections can come from an
/// imported file, so spaces, line breaks, commas or wildcards must not reach the trust store.
fn is_recordable_host(host: &str) -> bool {
    !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '%'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    const ED: &str = "AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti";
    const ED_OTHER: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ";
    const RSA: &str = "AAAAB3NzaC1yc2EAAAADAQABAAACAQC0WRHtxuxefSJhpIxGq4ibGFgwYnESPm8C3JFM88A1JJLoprenklrd7VJ+VH3Ov/bQwZwLyRU5dRmfR/SWTtIPWs7tToJVayKKDB+/qoXmM5ui/0CU2U4rCdQ6PdaCJdC7yFgpPL8WexjWN06+eSIKYz1AAXbx9rRv1iasslK/KUqtsqzVliagI6jl7FPO2GhRZMcso6LsZGgSxuYf/Lp0D/FcBU8GkeOo1Sx5xEt8H8bJcErtCe4Blb8JxcW6EXO3sReb4z+zcR07gumPgFITZ6hDA8sSNuvo/AlWg0IKTeZSwHHVknWdQqDJ0uczE837caBxyTZllDNIGkBjCIIOFzuTT76HfYc/7CTTGk07uaNkUFXKN79xDiFOX8JQ1ZZMZvGOTwWjuT9CqgdTvQRORbRWwOYv3MH8re9ykw3Ip6lrPifY7s6hOaAKry/nkGPMt40m1TdiW98MTIpooE7W+WXu96ax2l2OJvxX8QR7l+LFlKnkIEEJd/ItF1G22UmOjkVwNASTwza/hlY+8DoVvEmwum/nMgH2TwQT3bTQzF9s9DOJkH4d8p4Mw4gEDjNx0EgUFA91ysCAeUMQQyIvuR8HXXa+VcvhOOO5mmBcVhxJ3qUOJTyDBsT0932Zb4mNtkxdigoVxu+iiwk0vwtvKwGVDYdyMP5EAQeEIP1t0w==";
    static NEXT: AtomicU64 = AtomicU64::new(0);
    fn path() -> PathBuf {
        std::env::temp_dir().join(format!(
            "rustgrid-host-keys-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }
    fn key(raw: &str) -> PublicKey {
        russh::keys::parse_public_key_base64(raw).unwrap()
    }
    fn presented(key: PublicKey) -> russh::keys::PublicKeyOrCertificate {
        key.into()
    }

    #[test]
    fn records_first_use_then_rejects_changed_and_other_algorithm_keys() {
        let path = path();
        let verifier = KnownHosts::new(&path, true);
        let first = key(ED);
        verifier
            .verify("db.example", 22, &presented(first.clone()))
            .unwrap();
        verifier
            .verify("db.example", 22, &presented(first))
            .unwrap();
        let before = fs::read(&path).unwrap();
        assert!(matches!(
            verifier.verify("db.example", 22, &presented(key(ED_OTHER))),
            Err(HostKeyRefusal::Changed { .. })
        ));
        assert!(matches!(
            verifier.verify("db.example", 22, &presented(key(RSA))),
            Err(HostKeyRefusal::Changed { .. })
        ));
        assert_eq!(before, fs::read(&path).unwrap());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn refuses_unknown_without_learning_and_missing_file_is_unknown() {
        let path = path();
        let verifier = KnownHosts::new(&path, false);
        assert!(matches!(
            verifier.verify("unknown", 22, &presented(key(ED))),
            Err(HostKeyRefusal::Unknown { .. })
        ));
        assert!(!path.exists());
    }

    #[test]
    fn parses_markers_spacing_ports_patterns_and_skips_bad_lines() {
        let path = path();
        fs::write(&path, format!("@cert-authority *.example ssh-ed25519 {ED}\n@revoked revoked.example ssh-ed25519 {ED}\nalpha.example,[db.example]:2200   ssh-ed25519   {ED} note\nbad.example ssh-ed25519 not-base64\n")).unwrap();
        let verifier = KnownHosts::new(&path, false);
        assert!(matches!(
            verifier.verify("revoked.example", 22, &presented(key(ED))),
            Err(HostKeyRefusal::Other(_))
        ));
        assert!(matches!(
            verifier.verify("db.example", 2200, &presented(key(ED))),
            Ok(())
        ));
        assert!(matches!(
            verifier.verify("bad.example", 22, &presented(key(ED))),
            Err(HostKeyRefusal::Unknown { .. })
        ));
        assert!(patterns_match("not.db.example", "*.db.example"));
        assert!(!patterns_match(
            "blocked.example",
            "*.example,!blocked.example"
        ));
        assert!(patterns_match("one.db.example", "*.db.example"));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn hashed_host_patterns_match() {
        let path = path();
        fs::write(&path, "|1|O33ESRMWPVkMYIwJ1Uw+n877jTo=|nuuC5vEqXlEZ/8BXQR7m619W6Ak= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILIG2T/B0l0gaqj3puu510tu9N1OkQ4znY3LYuEm5zCF\n").unwrap();
        let verifier = KnownHosts::new(&path, false);
        let hashed_key =
            key("AAAAC3NzaC1lZDI1NTE5AAAAILIG2T/B0l0gaqj3puu510tu9N1OkQ4znY3LYuEm5zCF");
        assert!(
            verifier
                .verify("example.com", 22, &presented(hashed_key))
                .is_ok()
        );
        let _ = fs::remove_file(path);
    }

    #[test]
    fn a_recorded_hashed_host_with_another_key_is_changed_not_learned() {
        let path = path();
        let line = format!(
            "|1|O33ESRMWPVkMYIwJ1Uw+n877jTo=|nuuC5vEqXlEZ/8BXQR7m619W6Ak= ssh-ed25519 {ED}\n"
        );
        fs::write(&path, &line).unwrap();
        let verifier = KnownHosts::new(&path, true);
        assert!(matches!(
            verifier.verify("EXAMPLE.com", 22, &presented(key(ED_OTHER))),
            Err(HostKeyRefusal::Changed { .. })
        ));
        assert_eq!(fs::read_to_string(&path).unwrap(), line);
        assert!(!hashed_match("example.com", "|1|not base64|x"));
        assert!(!hashed_match("example.com", "|2|aaaa|aaaa"));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn never_writes_a_host_that_would_alter_known_hosts() {
        let path = path();
        let verifier = KnownHosts::new(&path, true);
        for host in [
            "", "*", "a,b", "a b", "a\nb", "!a", "@revoked", "#a", "|1|a", "a?",
        ] {
            assert!(
                matches!(
                    verifier.verify(host, 22, &presented(key(ED))),
                    Err(HostKeyRefusal::Other(_))
                ),
                "{host:?} was recorded"
            );
        }
        assert!(!path.exists());
        for host in ["db-1.example_x", "10.0.0.5", "fe80::1%eth0"] {
            verifier.verify(host, 2200, &presented(key(ED))).unwrap();
            verifier.verify(host, 2200, &presented(key(ED))).unwrap();
        }
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 3);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn an_unreadable_file_refuses_the_connection() {
        let path = path();
        fs::create_dir(&path).unwrap();
        assert!(matches!(
            KnownHosts::new(&path, true).verify("db", 22, &presented(key(ED))),
            Err(HostKeyRefusal::Other(_))
        ));
        let _ = fs::remove_dir(path);
    }

    #[test]
    fn simultaneous_first_connections_record_the_host_once() {
        let path = path();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    KnownHosts::new(&path, true)
                        .verify("db", 22, &presented(key(ED)))
                        .unwrap();
                });
            }
        });
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 1);
        let _ = fs::remove_file(path);
    }
}
