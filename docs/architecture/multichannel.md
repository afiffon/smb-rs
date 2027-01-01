# Multichannel

How a session gets more channels, and how I/O picks one.

## Binding

- `Connection::bind_session(&session, identity)` binds the session on a new,
  negotiated connection, and returns the new channel's ID. It checks what
  MS-SMB2 3.3.5.5 requires first: SMB 3.x, the multichannel capability, the
  same dialect and client GUID as the session's connection, a non-guest
  session, and a signing mode that signs (see `Session::bind`).
- The server grants the capability only if the client asked for it in its
  NEGOTIATE, which it does when `ConnectionConfig::multichannel` is enabled.
  A bound connection needs the primary connection's client GUID; copying the
  primary's `ConnectionInfo` (`server_name`, `server_address`, `client_guid`,
  `config`) gives a matching one.
- `Client::share_connect` binds by itself when multichannel is enabled: it
  queries the server's interfaces over `IPC$`, and binds a channel for each
  IPv4 interface other than the one the primary connection uses. If the
  primary's address isn't one of the server's interfaces (a server reached
  through NAT, or `localhost`), it finds none and binds nothing.
- `Client` keeps one connection per server IP address, so it can't bind a
  second channel to the same address. Bind such a channel with
  `Connection::build`, `connect` and `bind_session` directly, as
  `crates/smb/tests/channel_binding.rs` does.

## Routing I/O to a channel

- `OutgoingMessage::channel_id` (`with_channel_id`) and
  `ReceiveOptions::channel_id` name the channel. `File::read_block`,
  `write_block`, `ReadAtChannel` and `WriteAtChannel` set them.
- `SessionMessageHandler::_with_channel` sends on the primary channel for
  `None` or the primary's ID, and on the bound channel's handler otherwise,
  which goes to that channel's connection. An unknown ID is
  `Error::ChannelNotFound`.
- Opens belong to the session, so a file opened on one channel can be read
  and written on any other.

## Block copy

- `block_copy_channel` (`async`, `multi_threaded`) takes a job count per
  channel ID, and runs that many jobs on each channel. The jobs take blocks
  from one shared counter, so a faster channel copies more blocks.
- `single_threaded` has one job: `block_copy_channel_progress` copies over the
  one channel it is given.
- A copy's length is the source's `GetLen`. For `File`, that is the length
  when the file was opened, so copy from a handle opened after the last write.

## Tests

See the Multichannel section of `crates/smb/tests/README.md`: which tests run
in CI, and the copy throughput test.
