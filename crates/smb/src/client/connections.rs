//! The connections a [`Client`](super::Client) keeps, and the per-key locks it uses.

use crate::{Connection, ConnectionConfig, Error, Session, sync_helpers::*};
use maybe_async::maybe_async;
use smb_dtyp::Guid;
use smb_transport::TransportConfig;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;

use super::config::ClientConfig;

/// (Internal)
///
/// What makes two connections the same, so that the client reuses one: the server name
/// (ASCII case ignored), the address with the configured port, and the transport with its
/// settings. A connection is reused only when all three match. The name matters because
/// sessions authenticate to it (for example, it is the Kerberos SPN), and the transport
/// because each one secures the connection differently (QUIC uses TLS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ConnectionKey {
    /// Lowercased with ASCII rules, as `UncPath` compares servers. DNS names compare
    /// case-insensitively only for ASCII (RFC 4343; IDNs travel as `xn--` labels), so a
    /// non-ASCII name in two casings just gets two connections.
    pub(super) server_name: String,
    pub(super) address: SocketAddr,
    pub(super) transport: TransportConfig,
}

impl ConnectionKey {
    /// The key of a connection to `server` at `address` over `transport`. Port 0 in
    /// `address` means `port`, the configured port, if there is one.
    pub(super) fn new(
        server: &str,
        address: SocketAddr,
        transport: &TransportConfig,
        port: Option<u16>,
    ) -> Self {
        let mut address = address;
        // Port 0 connects to the configured port, or else to the transport's default
        // port, which the transport in the key determines.
        if address.port() == 0
            && let Some(port) = port
        {
            address.set_port(port);
        }
        ConnectionKey {
            server_name: server.to_ascii_lowercase(),
            address,
            transport: transport.clone(),
        }
    }
}

// This impl exists only because `TransportConfig` doesn't implement `Hash`. Hashing only
// the other fields keeps equal keys hashing alike.
impl Hash for ConnectionKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.server_name.hash(state);
        self.address.hash(state);
    }
}

/// (Internal)
///
/// One lock per key: work on a key runs one at a time, and work on other keys runs in
/// parallel. Get the key's lock with [`KeyedLocks::get`] and hold its guard for the work.
/// The map holds only weak references, so a lock lives as long as its callers hold it.
pub(super) struct KeyedLocks<K> {
    locks: Mutex<HashMap<K, Weak<Mutex<()>>>>,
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
    /// Returns the lock of `key`, the one every other caller for `key` gets while any
    /// of them holds it. Drops the entries of locks nobody holds any more.
    pub(super) async fn get(&self, key: &K) -> crate::Result<Arc<Mutex<()>>> {
        let mut locks = self.locks.lock().await?;
        locks.retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = locks.get(key).and_then(Weak::upgrade) {
            return Ok(lock);
        }
        let lock = Arc::<Mutex<()>>::default();
        locks.insert(key.clone(), Arc::downgrade(&lock));
        Ok(lock)
    }
}

/// (Internal)
///
/// A connection the client keeps, and the sessions it owns.
pub(super) struct ConnectionEntry {
    pub(super) connection: Arc<Connection>,
    /// Sessions owned by the connection, by session ID.
    sessions: HashMap<u64, SessionEntry>,
}

/// (Internal)
///
/// A session the client keeps, and its alternate channels.
pub(super) struct SessionEntry {
    session: Arc<Session>,
    /// Alternate channels established for this session.
    pub(super) alt_channels: Option<HashMap<u32, AltChannelInfo>>,
}

#[derive(Clone)]
pub struct AltChannelInfo {
    pub(super) connection: Arc<Connection>,
}

/// (Internal)
///
/// The primary connections of a client, by server name, address and transport.
/// Alternate channels (multichannel) are not here: each session holds its own.
#[derive(Default)]
pub(super) struct ConnectionPool {
    map: RwLock<HashMap<ConnectionKey, ConnectionEntry>>,
    /// Makes looking up, connecting and adding a connection one step per key.
    locks: KeyedLocks<ConnectionKey>,
}

#[maybe_async]
impl ConnectionPool {
    /// Returns the connection of `key`, to `server` at `address`. Opens and adds it with
    /// `client`'s connection settings and the key's transport if there is none.
    pub(super) async fn get_or_connect(
        &self,
        key: &ConnectionKey,
        server: &str,
        address: SocketAddr,
        client: &ClientConfig,
    ) -> crate::Result<Arc<Connection>> {
        let lock = self.locks.get(key).await?;
        let _guard = lock.lock().await?;

        if let Some(existing) = self.map.read().await?.get(key) {
            log::debug!("Reusing existing connection to {server}");
            return Ok(existing.connection.clone());
        }

        let config = ConnectionConfig {
            transport: key.transport.clone(),
            ..client.connection.clone()
        };
        let connection = Self::open(server, address, client.client_guid, config).await?;
        self.map.write().await?.insert(
            key.clone(),
            ConnectionEntry {
                connection: connection.clone(),
                sessions: Default::default(),
            },
        );
        Ok(connection)
    }

    /// Makes and connects a new connection, which the pool does not keep.
    pub(super) async fn open(
        server: &str,
        address: SocketAddr,
        client_guid: Guid,
        config: ConnectionConfig,
    ) -> crate::Result<Arc<Connection>> {
        log::debug!("Creating new connection to {server}");
        let connection = Arc::new(Connection::build(server, address, client_guid, config)?);
        connection.connect().await?;
        log::debug!("Successfully connected to {server}");
        Ok(connection)
    }

    /// Returns the one connection whose key `matches`. `label` names it in errors.
    pub(super) async fn find(
        &self,
        label: &str,
        matches: impl Fn(&ConnectionKey) -> bool,
    ) -> crate::Result<Arc<Connection>> {
        let connections = self.map.read().await?;
        let mut found = connections.iter().filter(|(key, _)| matches(key));
        match (found.next(), found.next()) {
            (Some((_, entry)), None) => Ok(entry.connection.clone()),
            (None, _) => Err(Error::NotFound(format!(
                "No connection found for server: {label}"
            ))),
            (Some(_), Some(_)) => Err(Error::InvalidArgument(format!(
                "More than one connection matches server {label}"
            ))),
        }
    }

    /// Adds `session` to the sessions of the connection of `key`.
    pub(super) async fn add_session(
        &self,
        key: &ConnectionKey,
        session: Arc<Session>,
    ) -> crate::Result<()> {
        let mut connections = self.map.write().await?;
        let entry = connections.get_mut(key).ok_or_else(|| {
            Error::NotFound(format!(
                "No connection found for server: {} at {}",
                key.server_name, key.address
            ))
        })?;
        entry.sessions.insert(
            session.session_id(),
            SessionEntry {
                session,
                alt_channels: None,
            },
        );
        Ok(())
    }

    /// Calls `f` with the connection of `key` and its session `session_id`.
    ///
    /// The session may have been removed meanwhile (e.g. by `close`), so a missing
    /// entry is an error, not a broken invariant.
    pub(super) async fn with_session<R>(
        &self,
        key: &ConnectionKey,
        session_id: u64,
        f: impl FnOnce(&ConnectionEntry, &SessionEntry) -> R,
    ) -> crate::Result<R> {
        let connections = self.map.read().await?;
        let (entry, session) = connections
            .get(key)
            .and_then(|entry| Some((entry, entry.sessions.get(&session_id)?)))
            .ok_or_else(|| {
                Error::NotFound(format!(
                    "No session found for session ID: {session_id} on connection to {}",
                    key.address
                ))
            })?;
        Ok(f(entry, session))
    }

    /// Sets the alternate channels of the session `session_id` of the connection of
    /// `key`, unless it has them already. Fails like [`ConnectionPool::with_session`].
    pub(super) async fn set_alt_channels(
        &self,
        key: &ConnectionKey,
        session_id: u64,
        alt_channels: Option<HashMap<u32, AltChannelInfo>>,
    ) -> crate::Result<()> {
        let mut connections = self.map.write().await?;
        let session = connections
            .get_mut(key)
            .and_then(|entry| entry.sessions.get_mut(&session_id))
            .ok_or_else(|| {
                Error::NotFound(format!(
                    "No session found for session ID: {session_id} on connection to {}",
                    key.address
                ))
            })?;
        if session.alt_channels.is_none() {
            session.alt_channels = alt_channels;
        }
        Ok(())
    }

    /// Logs off every session, closes every connection and its alternate channels, and
    /// forgets them. Failures are ignored.
    pub(super) async fn close_all(&self) -> crate::Result<()> {
        let mut connections = self.map.write().await?;
        // Close sessions
        for entry in connections.values_mut() {
            for session in entry.sessions.values_mut() {
                // First close alternate channels
                if let Some(alt_channels) = &mut session.alt_channels {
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
        for entry in connections.values() {
            entry.connection.close().await.ok();
        }
        connections.clear();
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    #[maybe_async]
    impl ConnectionPool {
        /// Adds `connection` under `key`, as [`ConnectionPool::get_or_connect`] adds a
        /// connected one.
        pub(in crate::client) async fn insert_for_test(
            &self,
            key: ConnectionKey,
            connection: Arc<Connection>,
        ) {
            self.map.write().await.unwrap().insert(
                key,
                ConnectionEntry {
                    connection,
                    sessions: Default::default(),
                },
            );
        }
    }

    /// Callers for one key share its lock, callers for another key get another one, and
    /// the entry of a lock goes once nobody holds it.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn keyed_locks_share_a_lock_per_key_while_held() {
        let locks = KeyedLocks::<u32>::default();
        let first = locks.get(&1).await.unwrap();
        let second = locks.get(&1).await.unwrap();
        let other = locks.get(&2).await.unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert!(!Arc::ptr_eq(&first, &other));

        drop((first, second, other));
        let _third = locks.get(&3).await.unwrap();
        let keys = locks
            .locks
            .lock()
            .await
            .unwrap()
            .keys()
            .copied()
            .collect::<Vec<_>>();
        assert_eq!(keys, [3]);
    }
}
