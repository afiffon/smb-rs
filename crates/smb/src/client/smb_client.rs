use crate::ConnectionConfig;
use crate::{Connection, Error, FileCreateArgs, Pipe, Resource, Session, Tree, sync_helpers::*};
use maybe_async::maybe_async;
use secrecy::ExposeSecret;
use smb_msg::{
    EntryV3Value, NetworkInterfaceInfo, ReferralEntry, ReferralEntryValue, ReferralEntryValueV3,
    Status,
};
use smb_rpc::interface::{ShareInfo1, SrvSvc};
use smb_transport::TransportConfig;
use smb_transport::utils::TransportUtils;
use sspi::AuthIdentity;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::{collections::HashMap, str::FromStr};

use super::{config::ClientConfig, unc_path::UncPath};

/*
    Note:
    - Most of the operations here are not especially high-performance critical,
        especially the ones tied to creating connection/sessions/trees - those are limited and slow anyway.
        Therefore, the wide use of Mutex/RwLock is acceptable here, for code simplicity.
*/

/// This struct represents a high-level SMB client, and it is highly encouraged to use it
/// for interacting with SMB servers, instead of manually creating connections.
///
/// ## General usage
/// When connecting to a new share, even if it's on the same server,
/// you must always connect to the share using [`Client::share_connect`].
///
/// ## Drop behavior
/// When the client drops, the held connections are not forcibly closed, but rather
/// kept alive until all their references are dropped.
/// For example, if a file is opened from the client, and the client is dropped,
/// the connection, session and tree of the opened file, will still be alive, but you will not be able
/// to use the client to interact with them.
///
/// To force a closure of all connections and their managed resources,
/// use the [`Client::close`] method.
///
/// ## Example
///
/// ```no_run
/// use smb::{Client, ClientConfig, UncPath, FileCreateArgs, FileAccessMask};
/// use std::str::FromStr;
/// # #[cfg(not(feature = "async"))] fn main() {}
/// #[cfg(feature = "async")]
/// #[tokio::main]
/// async fn main() -> Result<(), Box<dyn std::error::Error>> {
///     // instantiate the client
///     let client = Client::new(ClientConfig::default());
///
///     // Connect to a share
///     let target_path = UncPath::from_str(r"\\server\share").unwrap();
///     client.share_connect(&target_path, "username", "password".to_string()).await?;
///
///     // And open a file on the server
///     let file_to_open = target_path.with_path("file.txt");
///     let file_open_args = FileCreateArgs::make_open_existing(FileAccessMask::new().with_generic_read(true));
///     let file = client.create_file(&file_to_open, &file_open_args).await?;
///     // now, you can do a bunch of operations against `file`, and close it at the end.
///     Ok(())
/// }
/// ```
pub struct Client {
    config: ClientConfig,
    /// The primary connections, by server name, address and transport.
    /// Alternate channels (multichannel) are not here: each session holds its own.
    connections: RwLock<HashMap<ConnectionKey, ClientConnectionInfo>>,
    /// Makes looking up, connecting and adding a connection one step per key.
    connection_locks: KeyedLocks<ConnectionKey>,
    /// shares (trees) that are currently connected.
    share_connects: Mutex<HashMap<UncPath, ClientConectedTree>>,
    /// Makes looking up, connecting and adding a share one step per share.
    share_locks: KeyedLocks<UncPath>,
}

/// (Internal)
///
/// What makes two connections the same, so that the client reuses one: the server name
/// (ASCII case ignored), the address with the configured port, and the transport with its
/// settings. A connection is reused only when all three match. The name matters because
/// sessions authenticate to it (for example, it is the Kerberos SPN), and the transport
/// because each one secures the connection differently (QUIC uses TLS).
#[derive(Debug, Clone, PartialEq, Eq)]
struct ConnectionKey {
    server_name: String,
    address: SocketAddr,
    transport: TransportConfig,
}

impl ConnectionKey {
    fn new(server: &str, address: SocketAddr, config: &ConnectionConfig) -> Self {
        let mut address = address;
        // Port 0 connects to the configured port, or else to the transport's default
        // port, which the transport in the key determines.
        if address.port() == 0
            && let Some(port) = config.port
        {
            address.set_port(port);
        }
        ConnectionKey {
            server_name: server.to_ascii_lowercase(),
            address,
            transport: config.transport.clone(),
        }
    }
}

// `TransportConfig` doesn't implement `Hash`. Hashing only the other fields keeps equal
// keys hashing alike.
impl Hash for ConnectionKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.server_name.hash(state);
        self.address.hash(state);
    }
}

/// (Internal)
///
/// One lock per key: work on a key runs one at a time, and work on other keys runs in
/// parallel. Get the key's lock with [`KeyedLocks::get`], hold its guard for the work, and
/// then pass it to [`KeyedLocks::forget`].
struct KeyedLocks<K> {
    locks: Mutex<HashMap<K, Arc<Mutex<()>>>>,
}

impl<K> Default for KeyedLocks<K> {
    fn default() -> Self {
        KeyedLocks {
            locks: Default::default(),
        }
    }
}

#[maybe_async]
impl<K: Hash + Eq + Clone> KeyedLocks<K> {
    async fn get(&self, key: &K) -> crate::Result<Arc<Mutex<()>>> {
        let mut locks = self.locks.lock().await?;
        Ok(locks.entry(key.clone()).or_default().clone())
    }

    /// Drops the key's lock from the map once no other caller holds it or waits for it.
    async fn forget(&self, key: &K, lock: Arc<Mutex<()>>) -> crate::Result<()> {
        let mut locks = self.locks.lock().await?;
        // One reference is the map's, and one is `lock`.
        if Arc::strong_count(&lock) == 2 {
            locks.remove(key);
        }
        Ok(())
    }
}

/// (Internal)
///
/// Holds information for a connection, held by the client.
/// This is most useful to avoid creating multiple connections to the same server,
struct ClientConnectionInfo {
    connection: Arc<Connection>,
    /// Sessions owned by the connection
    sessions: HashMap<u64, ClientSessionInfo>,
}

struct ClientSessionInfo {
    session: Arc<Session>,
    /// alternate channels established for this session
    session_alt_channels: Option<HashMap<u32, AltChannelInfo>>,
}

struct ClientConectedTree {
    /// The connection of `session`.
    connection: ConnectionKey,
    session: Arc<Session>,
    tree: Arc<Tree>,
    /// The identity that connected the tree. Only this identity may use the tree
    /// (MS-SMB2 3.2.4.2), and DFS referrals from it connect with it.
    identity: AuthIdentity,
}

impl ClientConectedTree {
    /// Whether `identity` is the one that connected the tree: the same user name
    /// (ASCII case ignored, as Windows does) and the same password.
    fn is_connected_as(&self, identity: &AuthIdentity) -> bool {
        self.identity
            .username
            .eq_ignore_ascii_case(&identity.username)
            && self.identity.password.expose_secret() == identity.password.expose_secret()
    }
}

#[derive(Clone)]
pub struct AltChannelInfo {
    connection: Arc<Connection>,
}

#[maybe_async(AFIT)]
impl Client {
    /// Creates a new `Client` instance with the given configuration.
    pub fn new(config: ClientConfig) -> Self {
        Client {
            config,
            connections: Default::default(),
            connection_locks: Default::default(),
            share_connects: Default::default(),
            share_locks: Default::default(),
        }
    }

    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    /// Shuts down the client, and all its managed connections.
    ///
    /// Any resource held by the client will not be accessible after calling this method,
    /// directly or indirectly.
    ///
    /// See [Drop behavior][Client#drop-behavior] for more information.
    pub async fn close(&self) -> crate::Result<()> {
        // Close all opened shares. A failure doesn't stop the teardown: the error is
        // returned once the sessions and connections are closed too.
        let mut trees = self.share_connects.lock().await?;
        let result = Self::_disconnect_trees(trees.values().map(|t| t.tree.as_ref())).await;
        trees.clear();

        let mut connections = self.connections.write().await?;
        // Close sessions
        for conn in connections.values_mut() {
            for session in conn.sessions.values_mut() {
                // First close alternate channels
                if let Some(alt_channels) = &mut session.session_alt_channels {
                    for alt_conn in alt_channels.values() {
                        alt_conn.connection.close().await.ok();
                    }
                    alt_channels.clear();
                }
                // Close primary session
                session.session.logoff().await.ok();
            }
        }
        // Close connections
        for conn in connections.values() {
            conn.connection.close().await.ok();
        }
        connections.clear();

        result
    }

    /// Disconnects every tree in `trees`, also after one fails, and returns the first error.
    async fn _disconnect_trees<'t>(trees: impl Iterator<Item = &'t Tree>) -> crate::Result<()> {
        let mut result = Ok(());
        for tree in trees {
            if let Err(e) = tree.disconnect().await {
                log::warn!("Failed to disconnect a tree while closing the client: {e}");
                if result.is_ok() {
                    result = Err(e);
                }
            }
        }
        result
    }

    /// Lists all shares on the specified server.
    ///
    /// Binds the server's `srvsvc` pipe with the transfer syntaxes in
    /// [`ClientConfig::rpc_syntaxes`].
    pub async fn list_shares(&self, server: &str) -> crate::Result<Vec<ShareInfo1>> {
        let srvsvc_pipe_name: &str = "srvsvc";
        let srvsvc_pipe = self.open_pipe(server, srvsvc_pipe_name).await?;

        let mut srvsvc_pipe: SrvSvc<_> = srvsvc_pipe.bind(self.config.rpc_syntaxes).await?;
        let shares = srvsvc_pipe.netr_share_enum(server).await?;

        Ok(shares)
    }

    /// Connects to a share on the specified server.
    ///
    /// This method is the equivalent for executing a `net use` command on a local windows machine.
    ///
    /// Once the connection completes, the client will be able to access resource under the specified share,
    /// without needing to re-authenticate.
    ///
    /// If the share is already connected with the same user name and password, this method does nothing.
    /// If it is connected with another identity, this method returns [`Error::CredentialConflict`]:
    /// the existing connection is never reused for another identity (MS-SMB2 3.2.4.2).
    ///
    /// ## Arguments
    /// * `target` - The UNC path of the share to connect to. The method refers to the server and share components in this path.
    /// * `user_name` - The username to use for authentication.
    /// * `password` - The password to use for authentication.
    ///
    /// ## Returns
    /// The connected share - a [`Tree`] instance.
    ///
    /// ## Notes
    /// This is the best high-level method that performs share connection, but it might not suit advanced use cases.
    ///
    /// You can replace calls to this method by performing the connection, session and share setup manually, just like it does,
    /// using the [`Client::connect`] method:
    /// ```no_run
    /// # use smb::{Client, ClientConfig, UncPath, FileCreateArgs, FileAccessMask};
    /// # use std::str::FromStr;
    /// # #[cfg(not(feature = "async"))] fn main() {}
    /// # #[cfg(feature = "async")]
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// // instantiate the client
    /// # let client = Client::new(ClientConfig::default());
    /// // Connect to a share
    /// let target_path = UncPath::from_str(r"\\server\share").unwrap();
    /// let connection = client.share_connect(&target_path, "username", "password".to_string()).await?;
    /// #   Ok(()) }
    pub async fn share_connect(
        &self,
        target: &UncPath,
        user_name: &str,
        password: String,
    ) -> crate::Result<()> {
        let identity = AuthIdentity {
            username: sspi::Username::parse(user_name).map_err(|e| Error::SspiError(e.into()))?,
            password: password.into(),
        };

        let (_, connected_now) = self._share_connect(target, &identity).await?;
        if !connected_now {
            return Ok(());
        }

        // Establish an additional channel if multi-channel is enabled.
        let mchannel_map = match self._setup_multi_channel(target, &identity).await {
            Ok(mchannel_map) => mchannel_map,
            Err(e) => {
                log::warn!("Failed to establish multi-channel connections: {e}");
                return Ok(());
            }
        };

        let (connection, session) = self._tree_session(target).await?;
        log::debug!(
            "Established {} multi-channel connections",
            mchannel_map.as_ref().map(|m| m.len()).unwrap_or(0)
        );

        // The session may have been removed meanwhile (e.g. by `close`),
        // so a missing entry is an error, not a broken invariant.
        self._with_connection(&connection, |f| {
            let session_info = f.sessions.get_mut(&session.session_id()).ok_or_else(|| {
                Error::NotFound(format!(
                    "No session found for session ID: {} on connection to {}",
                    session.session_id(),
                    connection.address
                ))
            })?;
            if session_info.session_alt_channels.is_none() {
                session_info.session_alt_channels = mchannel_map;
            }
            Ok(())
        })
        .await?;

        Ok(())
    }

    /// (Internal)
    ///
    /// Performs the actual share connection logic,
    /// without setting up multi-channel.
    ///
    /// Returns the share's tree, and whether this call connected it. A share that is
    /// already connected is returned only to the identity that connected it.
    async fn _share_connect(
        &self,
        target: &UncPath,
        identity: &AuthIdentity,
    ) -> crate::Result<(Arc<Tree>, bool)> {
        if target.share().is_none() {
            return Err(crate::Error::InvalidArgument(
                "UNC path does not contain a share name.".to_string(),
            ));
        }

        let target = target.clone().with_no_path();

        let lock = self.share_locks.get(&target).await?;
        let result = {
            let _guard = lock.lock().await?;
            self._share_connect_locked(&target, identity).await
        };
        self.share_locks.forget(&target, lock).await?;
        result
    }

    /// [`Client::_share_connect`], for a `target` with no path, while holding its lock.
    async fn _share_connect_locked(
        &self,
        target: &UncPath,
        identity: &AuthIdentity,
    ) -> crate::Result<(Arc<Tree>, bool)> {
        let connected = self
            .share_connects
            .lock()
            .await?
            .get(target)
            .map(|connected| (connected.tree.clone(), connected.is_connected_as(identity)));
        if let Some((tree, same_identity)) = connected {
            if !same_identity {
                return Err(Error::CredentialConflict(target.clone()));
            }
            log::debug!("Share {target} is already connected with this identity.");
            return Ok((tree, false));
        }

        let (connection_key, connection) = self._connect(target.server()).await?;

        let session = {
            let session = connection.authenticate(identity.clone()).await?;
            log::debug!(
                "Successfully authenticated to {} as {}",
                target.server(),
                identity.username.account_name()
            );
            let session = Arc::new(session);

            self._with_connection(&connection_key, |f| {
                f.sessions.insert(
                    session.session_id(),
                    ClientSessionInfo {
                        session: session.clone(),
                        session_alt_channels: None,
                    },
                );
                Ok(())
            })
            .await?;

            session
        };

        let tree = Arc::new(session.tree_connect(target).await?);

        let connect_share_info = ClientConectedTree {
            connection: connection_key,
            session,
            tree: tree.clone(),
            identity: identity.to_owned(),
        };

        self.share_connects
            .lock()
            .await?
            .insert(target.clone(), connect_share_info);

        log::debug!("Successfully connected to share: {target}");

        Ok((tree, true))
    }

    async fn _get_credentials(&self, target: &UncPath) -> crate::Result<AuthIdentity> {
        self._with_tree(target, |tree| Ok(tree.identity.clone()))
            .await
    }

    async fn _create_file(&self, path: &UncPath, args: &FileCreateArgs) -> crate::Result<Resource> {
        let tree = self.get_tree(path).await?;
        let resource = tree.create(path.path().unwrap_or(""), args).await?;
        Ok(resource)
    }

    /// Makes a connection to the specified server.
    /// If a matching connection already exists, returns it: one to the same server name
    /// (ASCII case ignored), at the same address and port, over the same transport.
    ///
    /// _Note:_ You should usually connect the client through the [`Client::share_connect`] method.
    /// Using this method, for example, will require you to hold a reference to trees, or otherwise
    /// they will disconnect (as opposed to the `share_connect` method, which assures keeping the tree alive!)
    ///
    /// See [`Client::connect_to_address`] to connect to a server using a specific socket address.
    ///
    /// ## Arguments
    /// * `server` - The target server to make the connection for.
    ///
    /// ## Returns
    /// The connected connection, if succeeded. Error if failed to make the connection,
    pub async fn connect(&self, server: &str) -> crate::Result<Arc<Connection>> {
        Ok(self._connect(server).await?.1)
    }

    /// [`Client::connect`], that also returns the connection's key.
    async fn _connect(&self, server: &str) -> crate::Result<(ConnectionKey, Arc<Connection>)> {
        let server_address = TransportUtils::parse_socket_address(server)?;
        self._connect_with_config(server, server_address, self.config.connection.clone())
            .await
    }

    /// Makes a connection to the specified server and address.
    /// If a matching connection already exists, returns it: one to the same server name
    /// (ASCII case ignored), at the same address and port, over the same transport.
    ///
    /// _Note:_ You should usually connect the client through the [`Client::share_connect`] method.
    /// Using this method, for example, will require you to hold a reference to trees, or otherwise
    /// they will disconnect (as opposed to the `share_connect` method, which assures keeping the tree alive!)
    ///
    /// See [`Client::connect`] to connect to a server using DNS resolution.
    ///
    /// ## Arguments
    /// * `server` - The target server to make the connection for.
    /// * `server_address` - An optional socket address to connect to.
    ///     If the port is set to 0, the default port will be used according to the transport that is used.
    ///
    /// ## Returns
    /// The connected connection, if succeeded. Error if failed to make the connection,
    /// or failed to connect the remote.
    pub async fn connect_to_address(
        &self,
        server: &str,
        server_address: SocketAddr,
    ) -> crate::Result<Arc<Connection>> {
        let config = self.config.connection.clone();
        Ok(self
            ._connect_with_config(server, server_address, config)
            .await?
            .1)
    }

    /// Just like [`Client::connect_to_address`], but allows specifying a custom transport configuration.
    pub async fn connect_transport_to_address(
        &self,
        server: &str,
        server_address: SocketAddr,
        transport: TransportConfig,
    ) -> crate::Result<Arc<Connection>> {
        let config = ConnectionConfig {
            transport,
            ..self.config.connection.clone()
        };
        Ok(self
            ._connect_with_config(server, server_address, config)
            .await?
            .1)
    }

    /// Returns the client's connection to `server` at `server_address` with `config`'s
    /// transport, and its key. Makes and adds the connection if there is none.
    async fn _connect_with_config(
        &self,
        server: &str,
        server_address: SocketAddr,
        config: ConnectionConfig,
    ) -> crate::Result<(ConnectionKey, Arc<Connection>)> {
        let key = ConnectionKey::new(server, server_address, &config);

        let lock = self.connection_locks.get(&key).await?;
        let result = {
            let _guard = lock.lock().await?;
            self._connect_locked(&key, server, server_address, config)
                .await
        };
        self.connection_locks.forget(&key, lock).await?;
        Ok((key, result?))
    }

    /// [`Client::_connect_with_config`], while holding the lock of `key`.
    async fn _connect_locked(
        &self,
        key: &ConnectionKey,
        server: &str,
        server_address: SocketAddr,
        config: ConnectionConfig,
    ) -> crate::Result<Arc<Connection>> {
        if let Some(existing) = self.connections.read().await?.get(key) {
            log::debug!("Reusing existing connection to {server}");
            return Ok(existing.connection.clone());
        }

        let connection = self._new_connection(server, server_address, config).await?;
        self.connections.write().await?.insert(
            key.clone(),
            ClientConnectionInfo {
                connection: connection.clone(),
                sessions: Default::default(),
            },
        );
        Ok(connection)
    }

    /// Makes and connects a new connection, which the client does not keep.
    #[maybe_async]
    async fn _new_connection(
        &self,
        server: &str,
        server_address: SocketAddr,
        config: ConnectionConfig,
    ) -> crate::Result<Arc<Connection>> {
        log::debug!("Creating new connection to {server}");
        let connection = Arc::new(Connection::build(
            server,
            server_address,
            self.config.client_guid,
            config,
        )?);
        connection.connect().await?;
        log::debug!("Successfully connected to {server}");
        Ok(connection)
    }

    /// Returns the underlying [`Connection`] for the specified server,
    /// after a successful call to [`Client::connect`] or [`Client::share_connect`].
    ///
    /// `server` is matched by name (ASCII case ignored) on the configured transport, without
    /// resolving it again. Fails if no connection matches, or if more than one does (when
    /// [`Client::connect_to_address`] connected the name to several addresses).
    pub async fn get_connection(&self, server: &str) -> crate::Result<Arc<Connection>> {
        let server_name = server.to_ascii_lowercase();
        let transport = &self.config.connection.transport;
        self._find_connection(server, |key| {
            key.server_name == server_name && &key.transport == transport
        })
        .await
    }

    /// Returns the client's connection to `ip`. Fails if there is none, or if there is more
    /// than one (to several server names, ports or transports at that address).
    pub async fn get_connection_ip(&self, ip: IpAddr) -> crate::Result<Arc<Connection>> {
        self._find_connection(&ip.to_string(), |key| key.address.ip() == ip)
            .await
    }

    /// Returns the one connection whose key `matches`. `server` names it in errors.
    #[maybe_async]
    async fn _find_connection(
        &self,
        server: &str,
        matches: impl Fn(&ConnectionKey) -> bool,
    ) -> crate::Result<Arc<Connection>> {
        let connections = self.connections.read().await?;
        let mut found = connections.iter().filter(|(key, _)| matches(key));
        match (found.next(), found.next()) {
            (Some((_, info)), None) => Ok(info.connection.clone()),
            (None, _) => Err(Error::NotFound(format!(
                "No connection found for server: {server}"
            ))),
            (Some(_), Some(_)) => Err(Error::InvalidArgument(format!(
                "More than one connection matches server {server}"
            ))),
        }
    }

    pub async fn get_session(&self, path: &UncPath) -> crate::Result<Arc<Session>> {
        self._with_tree(path, |tree| Ok(tree.session.clone())).await
    }

    /// Returns the session of the share of `path`, and the key of its connection.
    #[maybe_async]
    async fn _tree_session(&self, path: &UncPath) -> crate::Result<(ConnectionKey, Arc<Session>)> {
        self._with_tree(path, |tree| {
            Ok((tree.connection.clone(), tree.session.clone()))
        })
        .await
    }

    /// Returns a map of channel IDs to their corresponding connections for the specified session,
    pub async fn get_channels(
        &self,
        path: &UncPath,
    ) -> crate::Result<HashMap<u32, AltChannelInfo>> {
        let (connection, session) = self._tree_session(path).await?;
        let channels = self
            ._with_connection(&connection, |c| {
                let session_info = c.sessions.get(&session.session_id()).ok_or_else(|| {
                    Error::NotFound(format!(
                        "No session found for session ID: {}",
                        session.session_id()
                    ))
                })?;

                let mut alt_channels = session_info
                    .session_alt_channels
                    .as_ref()
                    .map(|m| {
                        m.iter()
                            .map(|(&k, v)| (k, v.clone()))
                            .collect::<HashMap<u32, AltChannelInfo>>()
                    })
                    .unwrap_or_default();

                alt_channels.insert(
                    session.channel_id(),
                    AltChannelInfo {
                        connection: c.connection.clone(),
                    },
                );
                Ok(alt_channels)
            })
            .await?;

        Ok(channels)
    }

    /// Returns the underlying [`Tree`] for the specified UNC path,
    /// after a successful call to [`Client::share_connect`].
    pub async fn get_tree(&self, path: &UncPath) -> crate::Result<Arc<Tree>> {
        self._with_tree(path, |tree| Ok(tree.tree.clone())).await
    }

    #[maybe_async]
    async fn _with_connection<F, R>(&self, key: &ConnectionKey, f: F) -> crate::Result<R>
    where
        F: FnOnce(&mut ClientConnectionInfo) -> crate::Result<R>,
    {
        let mut connections = self.connections.write().await?;
        let conn = connections.get_mut(key).ok_or_else(|| {
            Error::NotFound(format!(
                "No connection found for server: {} at {}",
                key.server_name, key.address
            ))
        })?;
        f(conn)
    }

    /// Locks `share_connects`, locates the tree for the specified path,
    /// and calls the specified closure with the tree.
    #[maybe_async]
    async fn _with_tree<F, R>(&self, path: &UncPath, f: F) -> crate::Result<R>
    where
        F: FnOnce(&mut ClientConectedTree) -> crate::Result<R>,
    {
        let tree_path = path.clone().with_no_path();
        let mut sc = self.share_connects.lock().await?;
        let sc = sc.get_mut(&tree_path).ok_or_else(|| {
            Error::NotFound(format!("No connected share found for path: {path}",))
        })?;
        f(sc)
    }

    /// Creates (or opens) a file on the specified path, using the specified args.
    ///
    /// See [`FileCreateArgs`] for detailed information regarding the file open options.
    ///
    /// The function also handles DFS resolution if it is enabled in the client configuration.
    ///
    /// ## Arguments
    /// * `path` - The UNC path of the file to create or open.
    /// * `args` - The arguments to use when creating or opening the file.
    ///
    /// ## Returns
    /// A result containing the created or opened file resource, or an error.
    pub async fn create_file(
        &self,
        path: &UncPath,
        args: &FileCreateArgs,
    ) -> crate::Result<Resource> {
        let file_result = self._create_file(path, args).await;

        let resource = match file_result {
            Ok(file) => Ok(file),
            Err(Error::ReceivedErrorMessage(Status::U32_PATH_NOT_COVERED, _)) => {
                if self.config.dfs {
                    DfsResolver::new(self).resolve_to_dfs_file(path, args).await
                } else {
                    Err(Error::UnsupportedOperation(
                        "DFS is not enabled, but the server returned path not covered (dfs must be enabled in config to resolve the path!).".to_string(),
                    ))
                }
            }
            x => x,
        }?;

        Ok(resource)
    }

    /// Similar [`Client::share_connect`], but connects to the SMB pipes share (IPC$).
    ///
    /// After calling this method, the [`Client::open_pipe`] method can be used to open named pipes.
    pub async fn ipc_connect(
        &self,
        server: &str,
        username: &str,
        password: String,
    ) -> crate::Result<()> {
        let ipc_share = UncPath::ipc_share(server)?;
        let identity = AuthIdentity {
            username: sspi::Username::parse(username).map_err(|e| Error::SspiError(e.into()))?,
            password: password.into(),
        };
        self._share_connect(&ipc_share, &identity).await?;
        Ok(())
    }

    pub async fn _ipc_connect(&self, server: &str, identity: &AuthIdentity) -> crate::Result<()> {
        let ipc_share = UncPath::ipc_share(server)?;
        self._share_connect(&ipc_share, identity).await?;
        Ok(())
    }

    /// Opens a named pipe on the specified server.
    /// Use this when intending to communicate with a service using a named pipe, for convenience.
    ///
    /// ## Arguments
    /// * `server` - The name of the server hosting the pipe.
    /// * `pipe_name` - The name of the pipe to open.
    ///
    /// ## Returns
    /// A result containing the opened [`Pipe`] resource, or an error.
    ///
    /// ## Notes
    /// before calling this method, you MUST call the [`Client::ipc_connect`] method,
    /// that connects to the IPC$ share on the server, which then allows for communication with the named pipe.
    pub async fn open_pipe(&self, server: &str, pipe_name: &str) -> crate::Result<Pipe> {
        let path = UncPath::ipc_share(server)?.with_path(pipe_name);
        let pipe = self
            ._create_file(&path, &FileCreateArgs::make_pipe())
            .await?;
        match pipe {
            Resource::Pipe(file) => {
                log::info!("Successfully opened pipe: {pipe_name}",);
                Ok(file)
            }
            _ => crate::Result::Err(Error::InvalidMessage(
                "Expected a pipe resource, but got something else.".to_string(),
            )),
        }
    }

    /// If multi-channel is enabled in the client configuration, and the server supports it,
    /// this method will attempt to establish an additional channel to the server,
    /// using a different network interface, if available.
    ///
    /// This method returns a map of channel IDs to their corresponding connections.
    #[maybe_async]
    async fn _setup_multi_channel(
        &self,
        unc: &UncPath,
        identity: &AuthIdentity,
    ) -> crate::Result<Option<HashMap<u32, AltChannelInfo>>> {
        if unc.is_ipc_share() {
            return Err(Error::InvalidArgument(
                "Cannot setup multi-channel for IPC$ share.".to_string(),
            ));
        }

        if !self.config.connection.multichannel.is_enabled() {
            log::debug!("Multi-channel is not enabled in client configuration. Skipping setup.");
            return Ok(None);
        }

        let (primary_key, session) = self._tree_session(unc).await?;
        let primary_conn_info = {
            let primary = self
                ._with_connection(&primary_key, |c| Ok(c.connection.clone()))
                .await?;
            primary.conn_info().cloned().ok_or_else(|| {
                Error::InvalidState(format!(
                    "Primary connection to {} is not negotiated yet.",
                    unc.server()
                ))
            })?
        };

        if !primary_conn_info.negotiation.caps.multi_channel() {
            log::debug!("Multi-channel is not enabled for connection to {unc}. Skipping setup.");
            return Ok(None);
        }

        log::debug!(
            "Multi-channel is enabled for connection to {unc}. Scanning for alternate channels."
        );

        // Connect IPC and query network interfaces.
        let ipc_share = UncPath::ipc_share(unc.server())?;
        self._ipc_connect(ipc_share.server(), identity).await?;
        let ipc_tree = self.get_tree(&ipc_share).await?;
        // The server picks the share type of IPC$ (MS-SMB2 2.2.10), so it may
        // not be a pipe share; `as_ipc_tree` returns an error in that case.
        let network_interfaces = ipc_tree.as_ipc_tree()?.query_network_interfaces().await?;

        let mut result = HashMap::new();

        // Bind to other, non-rdma network interfaces.
        let other_interfaces = MultiChannelUtils::get_alt_interface_addresses(
            &network_interfaces,
            primary_conn_info.server_address.ip(),
            self.config.connection.multichannel.is_rdma_only(),
        )?;

        if other_interfaces.is_empty() {
            log::warn!(
                "Multi-channel setup failed: unable to determine the current primary network interface.
                This usually means the SMB server is not on the same local network as the client, and multi-channel cannot be used.
                Available interfaces: {network_interfaces:?}",
            );
            return Ok(None);
        }

        for (if_index, &interface) in other_interfaces.iter() {
            log::debug!(
                "Found alternate interface for multi-channel: {if_index} => {}",
                interface.sockaddr.socket_addr()
            );

            let channel = self
                ._bind_alt_channel(
                    unc,
                    interface,
                    primary_conn_info.server_address.port(),
                    &session,
                    identity,
                )
                .await;
            match channel {
                Ok((channel, connection)) => {
                    result.insert(channel, AltChannelInfo { connection });
                }
                Err(e) => {
                    // Nothing keeps the channels made so far: close them.
                    for alt_channel in result.values() {
                        alt_channel.connection.close().await.ok();
                    }
                    return Err(e);
                }
            }
        }

        Ok(Some(result))
    }

    /// Connects to the server's `interface`, and binds `session` to that connection as a
    /// new channel. Returns the channel's ID and its connection, which the client does not
    /// keep in its connections: the session's [`ClientSessionInfo`] does. Closes the
    /// connection if binding fails.
    ///
    /// Only the interface's IP address is used. A TCP channel connects to `primary_port`,
    /// the port of the session's connection, and an RDMA channel to the configured port,
    /// or else to the SMB Direct default.
    #[maybe_async]
    async fn _bind_alt_channel(
        &self,
        unc: &UncPath,
        interface: &NetworkInterfaceInfo,
        primary_port: u16,
        session: &Session,
        identity: &AuthIdentity,
    ) -> crate::Result<(u32, Arc<Connection>)> {
        let mut address = interface.sockaddr.socket_addr();
        address.set_port(primary_port);
        #[cfg_attr(not(feature = "rdma"), allow(unused_mut))]
        let mut config = self.config.connection.clone();
        #[cfg(feature = "rdma")]
        if interface.capability.rdma() {
            address.set_port(0);
            config.transport = TransportConfig::Rdma(crate::transport::RdmaConfig {
                rdma_type: self.config.rdma_type.ok_or_else(|| {
                    Error::InvalidConfiguration(
                        "RDMA transport type is not specified in client configuration.".to_string(),
                    )
                })?,
            });
        }

        let connection = self._new_connection(unc.server(), address, config).await?;
        match connection.bind_session(session, identity.clone()).await {
            Ok(channel) => Ok((channel, connection)),
            Err(e) => {
                connection.close().await.ok();
                Err(e)
            }
        }
    }
}

impl Default for Client {
    /// Starts the client with default configuration.
    fn default() -> Self {
        Client::new(ClientConfig::default())
    }
}

/// Internal helper struct for implementing DFS referral resolution simply and easily.
struct DfsResolver<'a> {
    client: &'a Client,
}

impl<'a> DfsResolver<'a> {
    fn new(client: &'a Client) -> Self {
        DfsResolver { client }
    }

    /// Resolves the DFS referral for the given UNC path and re-creates a file on the resolved path.
    #[maybe_async]
    async fn resolve_to_dfs_file(
        &self,
        dfs_path: &UncPath,
        args: &FileCreateArgs,
    ) -> crate::Result<Resource> {
        let dfs_ref_paths = self.get_dfs_refs(dfs_path).await?;

        // Re-use the same credentials for the DFS referral.
        let dfs_creds = self.client._get_credentials(dfs_path).await?;

        self.create_on_referrals(dfs_path, &dfs_ref_paths, &dfs_creds, args)
            .await
    }

    /// Creates the file on the first of `dfs_ref_paths` that works, as `dfs_creds`.
    #[maybe_async]
    async fn create_on_referrals(
        &self,
        dfs_path: &UncPath,
        dfs_ref_paths: &[UncPath],
        dfs_creds: &AuthIdentity,
        args: &FileCreateArgs,
    ) -> crate::Result<Resource> {
        // Open the next DFS referral. Try each referral path, since some may be down.
        for ref_unc_path in dfs_ref_paths.iter() {
            // Try opening the share. Log failure, and try next ref.
            // A share that another identity connected is a failure too: its tree must not
            // open files for this caller.
            let tree = match self.client._share_connect(ref_unc_path, dfs_creds).await {
                Ok((tree, _)) => tree,
                Err(e) => {
                    log::error!("Failed to open DFS referral: {e}",);
                    continue;
                }
            };

            let resource = tree
                .create(ref_unc_path.path().unwrap_or(""), args)
                .await
                .map_err(|e| {
                    log::error!("Failed to create file on DFS referral: {e}",);
                    e
                })?;
            log::info!("Successfully created file on DFS referral: {ref_unc_path}",);
            return Ok(resource);
        }
        Err(Error::DfsError(dfs_path.clone()))
    }

    /// Returns a list of DFS referral paths for the given input UNC path.
    #[maybe_async]
    async fn get_dfs_refs(&self, unc: &UncPath) -> crate::Result<Vec<UncPath>> {
        log::debug!("Resolving DFS referral for {unc}");
        // One leading backslash, unlike a UNC path. PathConsumed counts from it.
        let dfs_path_string = unc.to_string()[1..].to_string();

        let dfs_refs = {
            let dfs_root = &self.client.get_tree(unc).await?;
            dfs_root
                .as_dfs_tree()?
                .dfs_get_referrals(&dfs_path_string)
                .await?
        };
        if !dfs_refs.referral_header_flags.storage_servers() {
            return Err(Error::InvalidMessage(
                "DFS referral does not contain storage servers".to_string(),
            ));
        }

        let mut paths = vec![];
        // Resolve the DFS referral entries.
        for (indx, curr_referral) in dfs_refs.referral_entries.iter().enumerate() {
            let is_first = indx == 0;
            paths.push(self.ref_entry_to_dfs_target(
                curr_referral,
                dfs_refs.path_consumed as usize,
                &dfs_path_string,
                is_first,
            )?);
        }
        Ok(paths)
    }

    /// Given a [`ReferralEntry`] result from a DFS referral query, returns a ready UNC path for the DFS target.
    fn ref_entry_to_dfs_target(
        &self,
        entry: &ReferralEntry,
        path_consumed: usize,
        dfs_path_string: &str,
        is_first: bool,
    ) -> crate::Result<UncPath> {
        // A server may answer with a lower version than requested: Samba sends V3.
        let network_address = match &entry.value {
            ReferralEntryValue::V4(v4) => {
                // First? verify flags.
                if v4.referral_entry_flags == 0 && is_first {
                    return Err(Error::InvalidMessage(
                        "First DFS Referral is not primary one, invalid message!".to_string(),
                    ));
                }
                &v4.refs.network_address
            }
            ReferralEntryValue::V3(ReferralEntryValueV3 {
                value: EntryV3Value::DfsPath(paths),
                ..
            }) => &paths.network_address,
            _ => {
                return Err(Error::UnsupportedOperation(
                    "Unsupported DFS referral entry type".to_string(),
                ));
            }
        };
        let suffix = Self::_dfs_suffix_start(dfs_path_string, path_consumed)?;
        let unc_path = UncPath::from_str(&format!(
            "\\{network_address}{}",
            &dfs_path_string[suffix..]
        ))?;
        log::debug!("Resolved DFS referral to {unc_path}");
        Ok(unc_path)
    }

    /// Returns the byte index in `dfs_path` where the part the server didn't resolve
    /// starts. `path_consumed` is the referral's PathConsumed: a length in bytes of the
    /// UTF-16 path (MS-DFSC 2.2.5), so it counts UTF-16 code units, not chars.
    fn _dfs_suffix_start(dfs_path: &str, path_consumed: usize) -> crate::Result<usize> {
        let out_of_bounds =
            || Error::InvalidMessage("DFS path consumed is out of bounds".to_string());
        let units = path_consumed / std::mem::size_of::<u16>();
        let mut consumed = 0;
        for (index, c) in dfs_path.char_indices() {
            if consumed == units {
                return Ok(index);
            }
            consumed += c.len_utf16();
        }
        // Past the last char: an exact cover, unless the count ends beyond the path
        // or inside a surrogate pair.
        if consumed == units {
            Ok(dfs_path.len())
        } else {
            Err(out_of_bounds())
        }
    }
}

struct MultiChannelUtils;
impl MultiChannelUtils {
    /// Given the list of network interfaces on the client machine,
    /// this returns a map of relevant interface indexes to their IP addresses,
    /// which are relevant for multi-channel connections.
    fn get_alt_interface_addresses(
        network_interfaces: &[NetworkInterfaceInfo],
        current_server_address: IpAddr,
        rdma_only: bool,
    ) -> crate::Result<HashMap<u32, &NetworkInterfaceInfo>> {
        let current_primary_interface = network_interfaces
            .iter()
            .find(|iface| iface.sockaddr.socket_addr().ip() == current_server_address);

        let Some(current_primary_interface) = current_primary_interface else {
            return Ok(HashMap::new());
        };

        let index_to_address = network_interfaces
            .iter()
            .filter(|iface| {
                iface.sockaddr.socket_addr().is_ipv4()
                    && iface.if_index != current_primary_interface.if_index
            }) // TODO: IPv6; RDMA
            .filter(|iface| {
                if rdma_only {
                    iface.capability.rdma()
                } else {
                    true
                }
            })
            .map(|iface| (iface.if_index, iface))
            .collect();

        Ok(index_to_address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::worker::tests::{frame, message, response};
    use crate::session::tests::{session_for_test, tree_on_session_for_test};
    use crate::{FileAccessMask, connection::SigningMode};
    use smb_dtyp::{Guid, binrw_util::prelude::FileTime};
    use smb_msg::{
        Command, Dialect, GlobalCapabilities, NegotiateDialect, NegotiateResponse,
        NegotiateSecurityMode,
    };
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;

    fn identity(user_name: &str, password: &str) -> AuthIdentity {
        AuthIdentity {
            username: sspi::Username::parse(user_name).unwrap(),
            password: password.to_string().into(),
        }
    }

    /// A client whose connections negotiate only SMB 2.0.2, as [`serve_negotiates`] does,
    /// and give up after 2 seconds.
    fn smb202_client() -> Client {
        let mut config = ClientConfig::default();
        let connection = config.connection_mut();
        connection.smb2_only_negotiate = true;
        connection.min_dialect = Some(Dialect::Smb0202);
        connection.max_dialect = Some(Dialect::Smb0202);
        // SMB 2.0.2 can be unsigned, so the tests also run in builds that can't sign.
        connection.signing_mode = SigningMode::Disabled;
        connection.timeout = Some(Duration::from_secs(2));
        Client::new(config)
    }

    /// Starts a server that answers the SMB2 NEGOTIATE request of each connection with
    /// SMB 2.0.2, then keeps the connection open until the client closes it.
    fn serve_negotiates() -> SocketAddr {
        let negotiate = NegotiateResponse {
            security_mode: NegotiateSecurityMode::new().with_signing_enabled(true),
            dialect_revision: NegotiateDialect::Smb0202,
            server_guid: Guid::MAX,
            capabilities: GlobalCapabilities::new(),
            max_transact_size: 0x10000,
            max_read_size: 0x10000,
            max_write_size: 0x10000,
            system_time: FileTime::ZERO,
            server_start_time: FileTime::ZERO,
            buffer: vec![],
            negotiate_context_list: None,
        };
        let negotiate = frame(message(&response(Command::Negotiate, 0, 0, negotiate)));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for socket in listener.incoming() {
                let Ok(mut socket) = socket else { return };
                let negotiate = negotiate.clone();
                std::thread::spawn(move || {
                    let mut length = [0; 4];
                    if socket.read_exact(&mut length).is_err() {
                        return;
                    }
                    let mut request = vec![0; u32::from_be_bytes(length) as usize];
                    if socket.read_exact(&mut request).is_err() {
                        return;
                    }
                    socket.write_all(&negotiate).ok();
                    std::io::copy(&mut socket, &mut std::io::sink()).ok();
                });
            }
        });
        addr
    }

    /// Adds a connection that isn't connected to the client's connections, as `connect`
    /// would add a connected one.
    #[maybe_async]
    async fn add_connection(client: &Client, server: &str, address: SocketAddr) -> Arc<Connection> {
        let config = client.config.connection.clone();
        let key = ConnectionKey::new(server, address, &config);
        let connection = Arc::new(
            Connection::build(server, address, client.config.client_guid, config).unwrap(),
        );
        client.connections.write().await.unwrap().insert(
            key,
            ClientConnectionInfo {
                connection: connection.clone(),
                sessions: Default::default(),
            },
        );
        connection
    }

    /// Adds `share` to the client's connected shares, as connected by `identity`. Its tree
    /// is disconnected and its connection has no worker, so nothing can be sent on them.
    #[maybe_async]
    async fn add_connected_share(
        client: &Client,
        share: &UncPath,
        identity: &AuthIdentity,
    ) -> Arc<Tree> {
        let session = Arc::new(session_for_test(1).await);
        let tree = Arc::new(tree_on_session_for_test(&session));
        let address = "127.0.0.1:1".parse().unwrap();
        let connected = ClientConectedTree {
            connection: ConnectionKey::new(share.server(), address, &client.config.connection),
            session,
            tree: tree.clone(),
            identity: identity.clone(),
        };
        client
            .share_connects
            .lock()
            .await
            .unwrap()
            .insert(share.clone(), connected);
        tree
    }

    /// A connection is reused only for the same server name (ASCII case ignored) and
    /// port: another name or port gets its own connection.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn connection_is_reused_only_for_the_same_name_and_port() {
        let client = smb202_client();
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let first = add_connection(&client, "server-e", SocketAddr::from((ip, 1))).await;

        // Nothing listens on these ports, so a new connection fails.
        for (server, port) in [("server-t", 1), ("server-e", 2)] {
            let got = client
                .connect_to_address(server, SocketAddr::from((ip, port)))
                .await;
            assert!(
                !matches!(&got, Ok(c) if Arc::ptr_eq(c, &first)),
                "{server} at port {port} reused the connection to server-e at port 1"
            );
        }

        let got = client
            .connect_to_address("SERVER-E", SocketAddr::from((ip, 1)))
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&first, &got));
    }

    /// Two names for one address get two connections, each negotiated under its own name,
    /// so sessions on each authenticate to their own server name.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn two_names_for_one_address_keep_their_server_names() {
        let client = smb202_client();
        let address = serve_negotiates();

        let a = client.connect_to_address("name-a", address).await.unwrap();
        let b = client.connect_to_address("name-b", address).await.unwrap();

        assert_eq!(a.conn_info().unwrap().server_name, "name-a");
        assert_eq!(b.conn_info().unwrap().server_name, "name-b");
        let got_a = client.get_connection("NAME-A").await.unwrap();
        let got_b = client.get_connection("name-b").await.unwrap();
        assert!(Arc::ptr_eq(&a, &got_a) && Arc::ptr_eq(&b, &got_b));
        client.close().await.unwrap();
    }

    /// A request for another transport never returns the TCP connection to the same name
    /// and address.
    #[cfg(any(feature = "netbios-transport", feature = "quic"))]
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn other_transport_never_reuses_a_tcp_connection() {
        let client = smb202_client();
        // Nothing listens there, so a new connection fails at once. A server that only
        // answers SMB2 NEGOTIATE would leave the NetBIOS session request unanswered.
        let address = {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap()
        };
        let tcp = add_connection(&client, "server", address).await;

        let transports = [
            #[cfg(feature = "netbios-transport")]
            TransportConfig::NetBios,
            #[cfg(feature = "quic")]
            TransportConfig::Quic(Default::default()),
        ];
        for transport in transports {
            let got = client
                .connect_transport_to_address("server", address, transport.clone())
                .await;
            assert!(
                !matches!(&got, Ok(c) if Arc::ptr_eq(c, &tcp)),
                "a {transport:?} request returned the TCP connection"
            );
        }
        client.close().await.unwrap();
    }

    /// A share connected by one identity is not reused for another one, or for the same
    /// user with another password (MS-SMB2 3.2.4.2). The same identity gets the same tree.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn connected_share_is_an_error_for_another_identity() {
        let client = Client::default();
        let share = UncPath::from_str(r"\\server\share").unwrap();
        let tree = add_connected_share(&client, &share, &identity("alice", "alice-pass")).await;

        let (got, connected_now) = client
            ._share_connect(&share, &identity("ALICE", "alice-pass"))
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&got, &tree) && !connected_now);

        for other in [identity("bob", "bob-pass"), identity("alice", "wrong")] {
            let result = client._share_connect(&share, &other).await;
            assert!(
                matches!(&result, Err(Error::CredentialConflict(s)) if *s == share),
                "{:?}",
                result.err()
            );
        }
        let result = client
            .share_connect(&share.clone().with_path("dir"), "bob", "bob-pass".into())
            .await;
        assert!(
            matches!(result, Err(Error::CredentialConflict(_))),
            "{result:?}"
        );
    }

    /// A DFS referral to a share that another identity connected never uses that
    /// identity's tree: the referral fails, and so does the DFS open.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn dfs_referral_never_uses_a_tree_of_another_identity() {
        let client = Client::default();
        let admin_share = UncPath::from_str(r"\\files\admin").unwrap();
        add_connected_share(&client, &admin_share, &identity("admin", "admin-pass")).await;

        let dfs_path = UncPath::from_str(r"\\dfs\root\file.txt").unwrap();
        let referral = admin_share.clone().with_path("file.txt");
        let args =
            FileCreateArgs::make_open_existing(FileAccessMask::new().with_generic_read(true));
        let result = DfsResolver::new(&client)
            .create_on_referrals(
                &dfs_path,
                &[referral],
                &identity("user", "user-pass"),
                &args,
            )
            .await;

        // Only a failure of every referral is a `DfsError`. A CREATE on the admin's tree
        // would fail with another error, since that tree can't send.
        assert!(
            matches!(&result, Err(Error::DfsError(p)) if *p == dfs_path),
            "{:?}",
            result.err()
        );
    }
}

#[cfg(test)]
mod close_tests {
    use super::Client;
    use crate::{
        msg_handler::HandlerReference,
        session::{ChannelMessageHandler, SessionAndChannel, SessionInfo, SessionMessageHandler},
        sync_helpers::RwLock,
        tree::tests::{is_disconnected, tree_for_test},
    };
    use std::sync::Arc;

    /// A tree that fails to disconnect doesn't keep the others connected.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn test_disconnect_trees_continues_after_failure() {
        // No worker: every TREE_DISCONNECT fails to send.
        let connection = crate::connection::tests::handler_without_worker();
        let session_info = Arc::new(RwLock::new(SessionInfo::new(1)));
        let setup = Arc::new(RwLock::new(SessionAndChannel::new(1, session_info)));
        let channel = ChannelMessageHandler::make_for_setup(&setup, &connection, false)
            .await
            .expect("session info is readable");
        let session =
            HandlerReference::new(SessionMessageHandler::new(HandlerReference::new(channel)));
        let trees = (1..=3)
            .map(|id| tree_for_test(&session, id))
            .collect::<Vec<_>>();

        let result = Client::_disconnect_trees(trees.iter()).await;
        assert!(result.is_err(), "the failed disconnects must be reported");
        for (i, tree) in trees.iter().enumerate() {
            assert!(is_disconnected(tree), "tree {i} is still connected");
        }
    }
}

#[cfg(test)]
mod dfs_tests {
    use super::DfsResolver;

    /// PathConsumed counts UTF-16 units, so a char outside the BMP counts twice.
    #[test]
    fn test_dfs_suffix_start_counts_utf16_units() {
        let path = "\\\\dom\\r\u{1F600}\\dir\\file";
        let units = |s: &str| s.encode_utf16().count() * 2;
        let root = "\\\\dom\\r\u{1F600}";
        for (consumed, expected) in [
            (0, Ok(0)),
            (units(root), Ok(root.len())),
            (units(path), Ok(path.len())),
            // Ends inside the surrogate pair of U+1F600.
            (units("\\\\dom\\r") + 2, Err(())),
            (units(path) + 2, Err(())),
        ] {
            let result = DfsResolver::_dfs_suffix_start(path, consumed).map_err(|_| ());
            assert_eq!(result, expected, "PathConsumed {consumed}");
        }
    }
}
