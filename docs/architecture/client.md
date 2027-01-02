# Client: what it reuses

`Client` (`crates/smb/src/client/smb_client.rs`) keeps the connections and
shares it opens, so later calls reuse them. This page says how they are
kept, when the client reuses one, and why each rule exists.

## Layout

- `Client` has three fields: `config`, `connections` (a `ConnectionPool`)
  and `shares` (a `Shares`).
- `client/connections.rs`: `ConnectionKey`, `KeyedLocks`, and
  `ConnectionPool`, a map from `ConnectionKey` to `ConnectionEntry` (the
  connection and its `SessionEntry`s, each with its alternate channels as
  `AltChannelInfo`). `get_or_connect` looks a key up and opens the
  connection on a miss; `open` makes a connection the pool does not keep
  (alternate channels use it too); `find`, `add_session`, `with_session`,
  `set_alt_channels` and `close_all` do the rest.
- `client/shares.rs`: `Shares`, a map from share path to `ShareEntry`: a
  `ConnectedShare` (connection key, session, tree) and the identity that
  connected it. `reuse`, `insert`, `with` and `disconnect_all` work on it.
- All connects go through one private `Client::_connect(server, address,
  transport)`, which builds the key and calls `get_or_connect`. `connect`,
  `connect_to_address` and `connect_transport_to_address` differ only in
  the address and transport they pass. The full `ConnectionConfig` is
  cloned only when a connection is opened.
- `Client::_share_connect` connects a share in one function: it takes the
  share's lock, reuses the share or fails with `CredentialConflict`,
  connects, authenticates, adds the session, connects the tree and adds
  the share. It returns the `ConnectedShare`, so `share_connect` and
  multichannel setup use it without looking it up again.
- `KeyedLocks<K>` keeps a `Weak` to each key's lock. `get` drops entries
  nobody holds any more and returns the live lock, or a new one. A caller
  holds the lock and its guard in the function that does the work, and the
  entry goes when the last holder drops it.

## Connections

- **Key:** `ConnectionKey`, which holds the server name (ASCII case
  ignored), the socket address and the transport with its settings
  (`TransportConfig`). Port 0 in the address means the configured port, or
  the transport's default.
- **Reuse only on an exact match.** The server name is what sessions
  authenticate to (the Kerberos SPN comes from it), so two names for one
  address get two connections. The transport decides how the connection is
  secured (QUIC uses TLS), so it is part of the key too.
- **Callers keep the key.** A connected share stores its connection's key,
  so later calls (`get_channels`, multichannel setup) find the connection
  without resolving the server name again.
- **One connect per key at a time.** `KeyedLocks` serializes lookup,
  connect and insert for a key. Connections to other keys run in parallel.
- **Alternate channels are not in the map.** A multichannel connection is
  stored only in its session's `SessionEntry`. It is closed if binding
  fails. It connects to the interface's IP address, with the primary
  connection's port (TCP) or the configured port (RDMA), and binding checks
  that the server reports the session's ServerGuid (only a warning under
  `minimal-security-checks`).

## Shares

- **Key:** the UNC path without its file path. Each connected share stores
  the identity (user name and password) that connected it.
- **One identity per share.** Connecting again with the same identity
  returns the existing tree. Another identity gets
  `Error::CredentialConflict`: a session must not be reused for other
  credentials (MS-SMB2 3.2.4.2). The user name is compared ignoring ASCII
  case, as Windows does.
- **One connect per share at a time,** through `KeyedLocks`, so two
  concurrent connects can't replace each other's tree.

## DFS

- A referral is followed with the identity that connected the DFS root.
  `DfsResolver::resolve_to_dfs_file` reads the root's tree and identity in
  one lookup, asks that tree for the referrals, and then
  `DfsResolver::create_on_referrals` connects to each target share with that
  identity, and opens the file on the tree it gets back. A target share that
  another identity holds fails like an unreachable target, so a tree is
  never used for another identity's request.
- The client authenticates to whatever target servers the DFS server names.
  `ClientConfig::dfs` documents this.
