#![allow(dead_code)]
use smb::*;
use std::env::var;

pub struct TestEnv;

impl TestEnv {
    pub const SERVER: &'static str = "SMB_RUST_TESTS_SERVER";
    pub const USER: &'static str = "SMB_RUST_TESTS_USER_NAME";
    pub const DEFAULT_USER: &'static str = "LocalAdmin";
    pub const PASSWORD: &'static str = "SMB_RUST_TESTS_PASSWORD";
    pub const DEFAULT_PASSWORD: &'static str = "123456";

    /// The only authentication method the tests use: `ntlm` (the default) or `kerberos`.
    /// Never both, since SSPI may fall back from Kerberos to NTLM.
    pub const AUTH: &'static str = "SMB_RUST_TESTS_AUTH";
    pub const AUTH_NTLM: &'static str = "ntlm";
    pub const AUTH_KERBEROS: &'static str = "kerberos";
    /// The default user with Kerberos, which needs the realm.
    pub const DEFAULT_KERBEROS_USER: &'static str = "LocalAdmin@SMB.TEST";

    /// Set to `windows` if the server is Windows; otherwise it is Samba.
    pub const SERVER_TYPE: &'static str = "SMB_RUST_TESTS_SERVER_TYPE";

    pub const GUEST_USER: &'static str = "/GUEST";
    pub const GUEST_PASSWORD: &'static str = "";

    pub fn is_kerberos() -> bool {
        match var(Self::AUTH).as_deref() {
            Err(_) | Ok(Self::AUTH_NTLM) => false,
            Ok(Self::AUTH_KERBEROS) => true,
            Ok(other) => panic!("{}: unknown value {other:?}", Self::AUTH),
        }
    }

    pub fn is_windows_server() -> bool {
        var(Self::SERVER_TYPE).is_ok_and(|server| server == "windows")
    }

    /// The user name and the password to log on with.
    pub fn credentials() -> (String, String) {
        let default_user = if Self::is_kerberos() {
            Self::DEFAULT_KERBEROS_USER
        } else {
            Self::DEFAULT_USER
        };
        (
            var(Self::USER).unwrap_or(default_user.to_string()),
            var(Self::PASSWORD).unwrap_or(Self::DEFAULT_PASSWORD.to_string()),
        )
    }
}

pub struct TestConstants;

impl TestConstants {
    pub const DEFAULT_SHARE: &'static str = "MyShare";
    pub const PUBLIC_GUEST_SHARE: &'static str = "PublicShare";
}

pub fn default_connection_config() -> ConnectionConfig {
    ConnectionConfig::default().with_timeout(Some(std::time::Duration::from_secs(10)))
}

/// Creates a new SMB client and connects to the specified share on the server.
/// Returns the client and the UNC path used for the connection's share.
#[maybe_async::maybe_async]
pub async fn make_server_connection(
    share: &str,
    config: Option<ConnectionConfig>,
) -> smb::Result<(Client, UncPath)> {
    make_server_connection_ex(
        share,
        ClientConfig::default().with_connection(config.unwrap_or(default_connection_config())),
    )
    .await
}

/// Returns the server address for the tests connection.
pub fn smb_tests_server() -> String {
    var(TestEnv::SERVER).unwrap_or("localhost".to_string())
}

#[maybe_async::maybe_async]
pub async fn make_server_connection_ex(
    share: &str,
    config: ClientConfig,
) -> smb::Result<(Client, UncPath)> {
    make_connection_to(&smb_tests_server(), share, config).await
}

/// Like [`make_server_connection_ex`], but connects to `server` instead of the tests server,
/// with the authentication method that [`TestEnv::AUTH`] selects.
#[maybe_async::maybe_async]
pub async fn make_connection_to(
    server: &str,
    share: &str,
    mut config: ClientConfig,
) -> smb::Result<(Client, UncPath)> {
    let kerberos = TestEnv::is_kerberos();
    config.connection_mut().set_auth_methods(
        connection::AuthMethodsConfig::default()
            .with_kerberos(kerberos)
            .with_ntlm(!kerberos),
    );
    connect_with(server, share, config).await
}

/// Connects to `server` with the authentication methods in `config`, as the tests' user.
#[maybe_async::maybe_async]
pub async fn connect_with(
    server: &str,
    share: &str,
    config: ClientConfig,
) -> smb::Result<(Client, UncPath)> {
    let (user, password) = TestEnv::credentials();
    connect_as(
        server,
        share,
        Credentials::password(&user, password)?,
        config,
    )
    .await
}

/// Like [`connect_with`], with other credentials.
#[maybe_async::maybe_async]
pub async fn connect_as(
    server: &str,
    share: &str,
    credentials: Credentials,
    mut config: ClientConfig,
) -> smb::Result<(Client, UncPath)> {
    // The server's name is part of its Kerberos service principal, and the port isn't.
    let server = match server.rsplit_once(':') {
        Some((host, port)) => {
            let port = port.parse().expect("invalid port of the tests server");
            config.connection_mut().set_port(Some(port));
            host
        }
        None => server,
    };
    let smb = Client::new(config);
    log::info!("Connecting to {server}");

    let unc_path = UncPath::new(server)?.with_share(share)?;
    // Connect & Authenticate
    smb.share_connect_with(&unc_path, credentials).await?;
    log::info!("Connected to {unc_path}");
    Ok((smb, unc_path))
}

/// Writes, reads and deletes a file.
#[maybe_async::maybe_async]
pub async fn use_file(client: &Client, path: &UncPath) -> smb::Result<()> {
    let file = client
        .create_file(
            path,
            &FileCreateArgs::make_create_new(Default::default(), Default::default()),
        )
        .await?
        .unwrap_file();

    file.set_info(smb_fscc::FileDispositionInformation::default())
        .await?;

    const DATA: &[u8] = b"Hello, World!";
    file.write_at(DATA, 0).await?;
    let mut buf = [0u8; DATA.len()];
    let read_length = file.read_at(&mut buf, 0).await?;
    assert_eq!(&buf[..read_length], DATA);

    file.close().await
}

// Re-Export correct version for async or sync

#[cfg(feature = "async")]
#[macro_export]
macro_rules! with_temp_env {
    (
        [
            $(
                ($name:expr, $value:expr),
            )*
        ],
        $body:expr
    ) => {
        temp_env::async_with_vars(
            [
                $(($name, $value)),*
            ],
            $body
        ).await
    };
}
#[cfg(not(feature = "async"))]
#[macro_export]
macro_rules! with_temp_env {
    (
        [
            $(
                ($name:expr, $value:expr),
            )*
        ],
        $body:expr
    ) => {
        temp_env::with_vars(
            [
                $(($name, $value)),*
            ],
            move || { $body }
        )
    };
}
