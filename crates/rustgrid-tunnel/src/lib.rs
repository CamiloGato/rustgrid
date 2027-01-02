//! Local port forwarding through a chain of tunnel/proxy layers.
//!
//! The driver dials the database through a tunnel by starting a listener on `127.0.0.1:<port>` and
//! pointing the connection at it. Each accepted connection is forwarded through the configured
//! chain: the client connects to the first layer, which forwards to the second, and so on, with the
//! last layer forwarding to the real database server.
//!
//! The SSH layer is a real SSH client (password or private-key authentication) using
//! `direct-tcpip`; the proxy/HTTP layers speak an HTTP `CONNECT` handshake.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rustgrid_core::{TunnelAuth, TunnelKind, TunnelLayer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

pub mod host_key;
pub mod remote;
use host_key::{HostKeyRefusal, HostKeyVerifier, KnownHosts};

/// A boxed, bidirectional byte stream (a TCP socket, an SSH channel, or a proxied socket).
trait ByteStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ByteStream for T {}
type Stream = Box<dyn ByteStream>;

/// A running tunnel: a local listener plus the task that accepts and forwards connections. Dropping
/// it stops the listener, so it must be kept alive for as long as the database connection is.
pub struct Tunnel {
    local_port: u16,
    task: JoinHandle<()>,
}

impl Tunnel {
    /// Start forwarding `127.0.0.1:<ephemeral>` to `target` through `layers` (outermost first).
    pub async fn start(
        layers: Vec<TunnelLayer>,
        target_host: String,
        target_port: u16,
    ) -> Result<Self, String> {
        let verifier = KnownHosts::user()
            .map_err(|e| format!("could not configure SSH host-key verification: {e:?}"))?;
        Self::start_with_verifier(layers, target_host, target_port, Arc::new(verifier)).await
    }

    /// Start a tunnel with a caller-provided SSH host-key policy.
    pub async fn start_with_verifier(
        layers: Vec<TunnelLayer>,
        target_host: String,
        target_port: u16,
        verifier: Arc<dyn HostKeyVerifier>,
    ) -> Result<Self, String> {
        // Open the first remote stream eagerly so handshake/proxy errors (bad credentials,
        // unsupported algorithms, unreachable target) reach the user instead of surfacing later as
        // a generic EOF from the database driver. The stream is reused by the first local client.
        let first_stream =
            open_stream(&layers, (&target_host, target_port), verifier.clone()).await?;
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|error| format!("could not start the tunnel listener: {error}"))?;
        let local_port = listener
            .local_addr()
            .map_err(|error| format!("could not read the tunnel port: {error}"))?
            .port();

        let task = tokio::spawn(async move {
            let mut first_stream = Some(first_stream);
            loop {
                let Ok((mut client, _peer)) = listener.accept().await else {
                    break;
                };
                let layers = layers.clone();
                let target_host = target_host.clone();
                let verifier = verifier.clone();
                let stream = first_stream.take();
                tokio::spawn(async move {
                    let remote = match stream {
                        Some(stream) => Ok(stream),
                        None => open_stream(&layers, (&target_host, target_port), verifier).await,
                    };
                    if let Ok(mut remote) = remote {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
                    }
                });
            }
        });

        Ok(Self { local_port, task })
    }

    /// The local port the connection should point at.
    pub fn local_port(&self) -> u16 {
        self.local_port
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Dial the first layer, then hand the socket off through every layer until it reaches `target`.
async fn open_stream(
    layers: &[TunnelLayer],
    target: (&str, u16),
    verifier: Arc<dyn HostKeyVerifier>,
) -> Result<Stream, String> {
    let first = &layers[0];
    let tcp = TcpStream::connect((first.host.as_str(), first.port))
        .await
        .map_err(|error| {
            format!(
                "could not reach the tunnel server {}:{}: {error}",
                first.host, first.port
            )
        })?;
    let _ = tcp.set_nodelay(true);

    let mut stream: Stream = Box::new(tcp);
    for (index, layer) in layers.iter().enumerate() {
        let next = layers
            .get(index + 1)
            .map(|next| (next.host.as_str(), next.port))
            .unwrap_or(target);
        stream = match layer.kind {
            TunnelKind::Ssh => ssh_handshake(stream, layer, next, verifier.clone()).await?,
            TunnelKind::Socks5 => socks5_connect(stream, layer, next).await?,
            TunnelKind::Http => http_connect(stream, layer, next).await?,
        };
    }
    Ok(stream)
}

struct Client {
    verifier: Arc<dyn HostKeyVerifier>,
    host: String,
    port: u16,
    refusal: Arc<std::sync::Mutex<Option<HostKeyRefusal>>>,
}

impl russh::client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        match self
            .verifier
            .verify(&self.host, self.port, server_public_key)
        {
            Ok(()) => Ok(true),
            Err(refusal) => {
                if let Ok(mut slot) = self.refusal.lock() {
                    *slot = Some(refusal);
                }
                Ok(false)
            }
        }
    }
}

/// A stream produced by an SSH `direct-tcpip` channel. It keeps the session handle alive alongside
/// the channel stream, because dropping the handle would tear the session (and the channel) down.
struct SshStream {
    stream: russh::ChannelStream<russh::client::Msg>,
    _session: russh::client::Handle<Client>,
}

impl AsyncRead for SshStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for SshStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Build an SSH config. Legacy SHA-1 and CBC fallbacks can be retained after russh defaults for
/// older SSH servers; disable them when a caller requires modern algorithms only.
pub fn ssh_client_config(
    legacy_algorithms: bool,
    recorded: &[String],
) -> Arc<russh::client::Config> {
    let mut preferred = russh::Preferred::default();
    if !recorded.is_empty() {
        let mut keys = preferred.key.to_vec();
        keys.sort_by_key(|algorithm| {
            let name = algorithm.to_string();
            recorded
                .iter()
                .position(|saved| {
                    saved == &name || (saved == "ssh-rsa" && name.starts_with("rsa-sha2-"))
                })
                .unwrap_or(usize::MAX)
        });
        preferred.key = std::borrow::Cow::Owned(keys);
    }
    if legacy_algorithms {
        preferred.kex.to_mut().extend([
            russh::kex::ECDH_SHA2_NISTP256,
            russh::kex::ECDH_SHA2_NISTP384,
            russh::kex::ECDH_SHA2_NISTP521,
            russh::kex::DH_G14_SHA1,
            russh::kex::DH_GEX_SHA1,
            russh::kex::DH_G1_SHA1,
        ]);
        preferred.cipher.to_mut().extend([
            russh::cipher::AES_128_CBC,
            russh::cipher::AES_192_CBC,
            russh::cipher::AES_256_CBC,
        ]);
        preferred
            .mac
            .to_mut()
            .extend([russh::mac::HMAC_SHA1, russh::mac::HMAC_SHA1_ETM]);
    }
    Arc::new(russh::client::Config {
        inactivity_timeout: Some(Duration::from_secs(30)),
        preferred,
        ..Default::default()
    })
}

/// Authenticate an SSH session over `stream` and open a `direct-tcpip` channel to `target`.
async fn ssh_handshake(
    stream: Stream,
    layer: &TunnelLayer,
    target: (&str, u16),
    verifier: Arc<dyn HostKeyVerifier>,
) -> Result<Stream, String> {
    let config = ssh_client_config(true, &verifier.recorded_algorithms(&layer.host, layer.port));
    let refusal = Arc::new(std::sync::Mutex::new(None));
    let handler = Client {
        verifier: verifier.clone(),
        host: layer.host.clone(),
        port: layer.port,
        refusal: refusal.clone(),
    };
    let mut session = russh::client::connect_stream(config, stream, handler)
        .await
        .map_err(|error| {
            let refusal = refusal.lock().ok().and_then(|mut r| r.take());
            refusal.map_or_else(
                || format!("SSH handshake failed: {error}"),
                |r| host_key_error(&layer.host, layer.port, r),
            )
        })?;

    let auth = if layer.auth == TunnelAuth::KeyFile {
        // Try without the passphrase first: a saved password must not break an unencrypted key.
        let path = layer.key_path.trim();
        let key = russh::keys::load_secret_key(path, None)
            .or_else(|error| match layer.password.as_str() {
                "" => Err(error),
                passphrase => russh::keys::load_secret_key(path, Some(passphrase)),
            })
            .map_err(|error| format!("could not read the SSH key {}: {error}", layer.key_path))?;
        let hash = session
            .best_supported_rsa_hash()
            .await
            .map_err(|error| format!("SSH negotiation failed: {error}"))?
            .flatten();
        session
            .authenticate_publickey(
                layer.username.clone(),
                russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key), hash),
            )
            .await
    } else {
        session
            .authenticate_password(layer.username.clone(), layer.password.clone())
            .await
    }
    .map_err(|error| format!("SSH authentication failed: {error}"))?;

    if !auth.success() {
        return Err("SSH authentication was rejected".to_string());
    }

    let channel = session
        .channel_open_direct_tcpip(target.0.to_string(), u32::from(target.1), "127.0.0.1", 0)
        .await
        .map_err(|error| {
            format!(
                "SSH could not forward to {}:{}: {error}",
                target.0, target.1
            )
        })?;

    Ok(Box::new(SshStream {
        stream: channel.into_stream(),
        _session: session,
    }))
}

fn host_key_error(host: &str, port: u16, refusal: HostKeyRefusal) -> String {
    match refusal {
        HostKeyRefusal::Unknown { fingerprint } => format!(
            "unknown SSH host key for {host}:{port} ({fingerprint}); the key could not be trusted"
        ),
        HostKeyRefusal::Changed { fingerprint } => format!(
            "SSH host key changed for {host}:{port}: offered {fingerprint}. If this change is expected, remove the recorded line for this host from known_hosts and reconnect."
        ),
        HostKeyRefusal::Other(reason) => {
            format!("SSH host-key verification failed for {host}:{port}: {reason}")
        }
    }
}

/// Perform an HTTP `CONNECT` handshake through an HTTP proxy / tunnel.
async fn http_connect(
    mut stream: Stream,
    layer: &TunnelLayer,
    target: (&str, u16),
) -> Result<Stream, String> {
    let authority = format!("{}:{}", target.0, target.1);
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if !layer.username.is_empty() {
        let credentials = BASE64.encode(format!("{}:{}", layer.username, layer.password));
        request.push_str(&format!("Proxy-Authorization: Basic {credentials}\r\n"));
    }
    request.push_str("\r\n");

    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|error| format!("could not send the proxy request: {error}"))?;
    let _ = stream.flush().await;

    // Read the response head (up to the blank line). The proxy may send extra bytes afterwards that
    // belong to the tunnelled stream, so read one byte at a time and stop exactly at the CRLFCRLF.
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let read = stream
            .read(&mut byte)
            .await
            .map_err(|error| format!("could not read the proxy response: {error}"))?;
        if read == 0 {
            return Err("the proxy closed the connection".to_string());
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() > 16 * 1024 {
            return Err("the proxy response header is too large".to_string());
        }
    }

    let status = String::from_utf8_lossy(&head);
    let status_line = status.lines().next().unwrap_or_default();
    if !status_line.contains(" 200") {
        return Err(format!("the proxy refused the connection: {status_line}"));
    }

    Ok(stream)
}

/// Perform a SOCKS5 handshake (no-auth or username/password) and CONNECT to `target`.
async fn socks5_connect(
    mut stream: Stream,
    layer: &TunnelLayer,
    target: (&str, u16),
) -> Result<Stream, String> {
    let use_auth = !layer.username.is_empty();

    // Method negotiation: offer no-auth, plus username/password when credentials are set.
    let greeting: &[u8] = if use_auth {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    stream
        .write_all(greeting)
        .await
        .map_err(|error| format!("SOCKS5: could not send the greeting: {error}"))?;

    let mut method = [0u8; 2];
    stream
        .read_exact(&mut method)
        .await
        .map_err(|error| format!("SOCKS5: could not read the greeting reply: {error}"))?;
    if method[0] != 0x05 {
        return Err("SOCKS5: unexpected protocol version".to_string());
    }
    match method[1] {
        0x00 => {}
        0x02 => {
            let user = layer.username.as_bytes();
            let password = layer.password.as_bytes();
            if user.len() > 255 || password.len() > 255 {
                return Err("SOCKS5: credentials are too long".to_string());
            }
            let mut auth = vec![0x01, user.len() as u8];
            auth.extend_from_slice(user);
            auth.push(password.len() as u8);
            auth.extend_from_slice(password);
            stream
                .write_all(&auth)
                .await
                .map_err(|error| format!("SOCKS5: could not send credentials: {error}"))?;
            let mut reply = [0u8; 2];
            stream
                .read_exact(&mut reply)
                .await
                .map_err(|error| format!("SOCKS5: could not read the auth reply: {error}"))?;
            if reply[1] != 0x00 {
                return Err("SOCKS5: authentication failed".to_string());
            }
        }
        other => {
            return Err(format!("SOCKS5: unsupported auth method {other:#04x}"));
        }
    }

    // CONNECT with a domain name.
    let host = target.0.as_bytes();
    if host.len() > 255 {
        return Err("SOCKS5: host name is too long".to_string());
    }
    let mut request = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    request.extend_from_slice(host);
    request.push((target.1 >> 8) as u8);
    request.push((target.1 & 0xff) as u8);
    stream
        .write_all(&request)
        .await
        .map_err(|error| format!("SOCKS5: could not send the connect request: {error}"))?;

    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|error| format!("SOCKS5: could not read the connect reply: {error}"))?;
    if head[0] != 0x05 {
        return Err("SOCKS5: unexpected reply version".to_string());
    }
    if head[1] != 0x00 {
        return Err(format!(
            "SOCKS5: the proxy refused the connection (code {})",
            head[1]
        ));
    }

    // Skip the bound address that follows the reply header.
    let skip = match head[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut length = [0u8; 1];
            stream
                .read_exact(&mut length)
                .await
                .map_err(|error| format!("SOCKS5: could not read the bound address: {error}"))?;
            usize::from(length[0]) + 2
        }
        other => return Err(format!("SOCKS5: unexpected address type {other:#04x}")),
    };
    let mut discard = vec![0u8; skip];
    stream
        .read_exact(&mut discard)
        .await
        .map_err(|error| format!("SOCKS5: could not read the bound address: {error}"))?;

    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_config_keeps_modern_algorithms_first_and_appends_legacy_fallbacks() {
        let config = ssh_client_config(true, &[]);
        let defaults = russh::Preferred::default();

        assert_eq!(
            &config.preferred.kex[..defaults.kex.len()],
            &defaults.kex[..]
        );
        assert_eq!(
            &config.preferred.cipher[..defaults.cipher.len()],
            &defaults.cipher[..]
        );
        assert_eq!(
            &config.preferred.mac[..defaults.mac.len()],
            &defaults.mac[..]
        );

        for name in [
            russh::kex::ECDH_SHA2_NISTP256,
            russh::kex::DH_G14_SHA1,
            russh::kex::DH_GEX_SHA1,
            russh::kex::DH_G1_SHA1,
        ] {
            assert!(config.preferred.kex.contains(&name), "missing kex {name:?}");
        }
        for name in [
            russh::cipher::AES_128_CBC,
            russh::cipher::AES_192_CBC,
            russh::cipher::AES_256_CBC,
        ] {
            assert!(
                config.preferred.cipher.contains(&name),
                "missing cipher {name:?}"
            );
        }
        for name in [russh::mac::HMAC_SHA1, russh::mac::HMAC_SHA1_ETM] {
            assert!(config.preferred.mac.contains(&name), "missing mac {name:?}");
        }
    }

    #[test]
    fn ssh_config_can_disable_legacy_algorithms() {
        let config = ssh_client_config(false, &[]);
        let defaults = russh::Preferred::default();
        assert_eq!(config.preferred.kex, defaults.kex);
        assert_eq!(config.preferred.cipher, defaults.cipher);
        assert_eq!(config.preferred.mac, defaults.mac);
    }

    use russh::keys::ssh_key::LineEnding;
    use russh::keys::{Algorithm, EcdsaCurve, PrivateKey, PublicKey};
    use russh::server::{Auth, Msg, Session};

    /// Accepts the password `secret` or one public key, and echoes every forwarded connection.
    struct EchoServer(Option<PublicKey>);

    impl russh::server::Handler for EchoServer {
        type Error = russh::Error;

        async fn auth_password(&mut self, _: &str, password: &str) -> Result<Auth, Self::Error> {
            Ok(if password == "secret" {
                Auth::Accept
            } else {
                Auth::reject()
            })
        }

        async fn auth_publickey(&mut self, _: &str, key: &PublicKey) -> Result<Auth, Self::Error> {
            let allowed = self.0.as_ref().map(PublicKey::key_data) == Some(key.key_data());
            Ok(if allowed {
                Auth::Accept
            } else {
                Auth::reject()
            })
        }

        async fn channel_open_direct_tcpip(
            &mut self,
            channel: russh::Channel<Msg>,
            _: &str,
            _: u32,
            _: &str,
            _: u32,
            reply: russh::server::ChannelOpenHandle,
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            tokio::spawn(async move {
                let (mut reader, mut writer) = tokio::io::split(channel.into_stream());
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
            Ok(())
        }
    }

    fn random_key(algorithm: Algorithm) -> PrivateKey {
        PrivateKey::random(&mut rand::rng(), algorithm).unwrap()
    }

    async fn serve(listener: TcpListener, keys: Vec<PrivateKey>, client: Option<PublicKey>) {
        let config = Arc::new(russh::server::Config {
            keys,
            auth_rejection_time: Duration::ZERO,
            ..Default::default()
        });
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let (config, client) = (config.clone(), client.clone());
            tokio::spawn(async move {
                if let Ok(session) =
                    russh::server::run_stream(config, socket, EchoServer(client)).await
                {
                    let _ = session.await;
                }
            });
        }
    }

    /// Listen again on a port whose previous listener is just being dropped.
    async fn rebind(port: u16) -> TcpListener {
        for _ in 0..100 {
            if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await {
                return listener;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("port {port} is still in use");
    }

    fn layer(port: u16) -> TunnelLayer {
        TunnelLayer {
            kind: TunnelKind::Ssh,
            host: "127.0.0.1".into(),
            port,
            username: "tester".into(),
            password: "secret".into(),
            key_path: String::new(),
            auth: TunnelAuth::Password,
        }
    }

    async fn echo(layer: TunnelLayer, known_hosts: &std::path::Path) -> Result<(), String> {
        let verifier = Arc::new(KnownHosts::new(known_hosts, true));
        let tunnel = Tunnel::start_with_verifier(vec![layer], "db".into(), 1, verifier).await?;
        let mut client = TcpStream::connect(("127.0.0.1", tunnel.local_port()))
            .await
            .unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut answer = [0; 4];
        client.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"ping");
        Ok(())
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("rustgrid-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn a_tunnel_learns_the_host_and_refuses_it_when_its_key_changes() {
        let dir = scratch("host-key");
        let known_hosts = dir.join("known_hosts");
        let ecdsa = Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        };
        let first = random_key(ecdsa.clone());

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(serve(listener, vec![first.clone()], None));
        echo(layer(port), &known_hosts).await.unwrap();
        let recorded = std::fs::read_to_string(&known_hosts).unwrap();
        assert!(recorded.starts_with(&format!("[127.0.0.1]:{port} ecdsa-sha2-nistp256 ")));
        echo(layer(port), &known_hosts).await.unwrap();
        server.abort();
        let _ = server.await;

        // A server that adds a more preferred algorithm is still recognised by the recorded one.
        let listener = rebind(port).await;
        let keys = vec![random_key(Algorithm::Ed25519), first];
        let server = tokio::spawn(serve(listener, keys, None));
        echo(layer(port), &known_hosts).await.unwrap();
        server.abort();
        let _ = server.await;

        for algorithm in [ecdsa, Algorithm::Ed25519] {
            let listener = rebind(port).await;
            let server = tokio::spawn(serve(listener, vec![random_key(algorithm)], None));
            let error = echo(layer(port), &known_hosts).await.unwrap_err();
            assert!(error.contains("SSH host key changed"), "{error}");
            server.abort();
            let _ = server.await;
        }
        assert_eq!(std::fs::read_to_string(&known_hosts).unwrap(), recorded);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn key_files_work_with_and_without_a_passphrase() {
        let dir = scratch("key-file");
        let known_hosts = dir.join("known_hosts");
        let client = random_key(Algorithm::Ed25519);
        let plain = dir.join("plain");
        let encrypted = dir.join("encrypted");
        std::fs::write(&plain, client.to_openssh(LineEnding::LF).unwrap()).unwrap();
        let locked = client.encrypt(&mut rand::rng(), "secret").unwrap();
        std::fs::write(&encrypted, locked.to_openssh(LineEnding::LF).unwrap()).unwrap();

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let allowed = client.public_key().clone();
        let host = vec![random_key(Algorithm::Ed25519)];
        let server = tokio::spawn(serve(listener, host, Some(allowed)));

        for (path, password, works) in [
            (&plain, "", true),
            (&plain, "unrelated", true),
            (&encrypted, "secret", true),
            (&encrypted, "wrong", false),
            (&encrypted, "", false),
        ] {
            let mut layer = layer(port);
            layer.auth = TunnelAuth::KeyFile;
            layer.key_path = path.display().to_string();
            layer.password = password.into();
            let result = echo(layer, &known_hosts).await;
            assert_eq!(result.is_ok(), works, "{path:?} {password:?}: {result:?}");
        }
        server.abort();
        let _ = std::fs::remove_dir_all(dir);
    }
}
