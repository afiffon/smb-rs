# Client: what it reuses

`Client` (`crates/smb/src/client/smb_client.rs`) keeps the connections and
shares it opens, so later calls reuse them. This page says when it reuses
one, and why each rule exists.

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
  stored only in its session's `ClientSessionInfo`. It is closed if binding
  fails. It connects to the interface's IP address, with the primary
  connection's port (TCP) or the configured port (RDMA), and binding checks
  that the server reports the session's ServerGuid.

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
  `DfsResolver::create_on_referrals` connects to each target share with that
  identity, and opens the file on the tree it gets back. A target share that
  another identity holds fails like an unreachable target, so a tree is
  never used for another identity's request.
- The client authenticates to whatever target servers the DFS server names.
  `ClientConfig::dfs` documents this.
