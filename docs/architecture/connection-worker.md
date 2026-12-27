# Connection worker and transport subsystem

This document describes how `smb-rs` moves SMB2 messages between the
connection layer and the network: the `Worker` implementations, the
send/receive loops, how responses are routed back to the requests that wait
for them, the transport traits, framing, timeouts, shutdown, and error kinds.

Line references (`path:line`) were taken at commit `87c5e68`, before the
fixes for #207/#208. Those fixes moved some lines, so search for the function
name when a line no longer matches. Sections 5, 6, 7, 9, 11 and 12 describe
the behaviour after the fixes, and section 5 names functions instead of lines.

See also: [overview.md](overview.md) and the older design note in
`crates/smb/src/connection/README.md`.

## 1. Build modes

The `smb` crate needs exactly one of three threading-model features. The
check is a pair of `compile_error!`s at `crates/smb/src/lib.rs:4-19`.

| Feature | Defined at | What it turns on | Worker | Backend |
| --- | --- | --- | --- | --- |
| `async` (default) | `crates/smb/Cargo.toml` `[features]` | tokio, tokio-util, futures; `smb-transport/async` | `ParallelWorker<AsyncBackend>` | tokio tasks |
| `multi_threaded` | same | `__is_sync` | `ParallelWorker<ThreadingBackend>` | two `std::thread`s |
| `single_threaded` | same | `__is_sync` | `SingleWorker` | none (calls the transport inline) |

`__is_sync` turns on `maybe-async/is_sync`, `smb-rpc/is_sync`,
`reqwest?/blocking`, and `smb-transport/is_sync`.

### How code is selected

- **`maybe_async`**. Most of the code is written as `async fn` and annotated
  with `#[maybe_async]` or `#[maybe_async(AFIT)]`. With `maybe-async/is_sync`
  on, the macro removes `async` and `.await`, so the same source compiles to
  blocking code. Tests use
  `#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]`
  (for example `crates/smb/src/connection/worker/parallel/base.rs:352`).
- **`cfg` on the feature**. Where the two worlds differ structurally:
  - Worker choice: `crates/smb/src/connection/worker.rs:4-12`
    (`single_threaded` gives `SingleWorker as WorkerImpl`, otherwise
    `ParallelWorker as WorkerImpl`).
  - Backend choice: `crates/smb/src/connection/worker/parallel.rs:12-22`
    (`multi_threaded` gives `ThreadingBackend`, `async` gives `AsyncBackend`;
    `pub type ParallelWorker = base::ParallelWorker<Backend>`).
  - Sync primitives: `crates/smb/src/sync_helpers.rs`. Without `async` you get
    `std::sync::{Mutex, RwLock, OnceLock as OnceCell}` plus a hand-written
    `Semaphore`. `multi_threaded` adds `std::sync::mpsc` and
    `std::thread::JoinHandle`. With `async` you get tokio's `mpsc`,
    `OnceCell`, `Semaphore`, `JoinHandle`, `CancellationToken`, and thin
    `Mutex`/`RwLock` wrappers that return `LockResult`, so `.lock().await?`
    compiles the same way in both modes.
- **The transport crate has two modes only**: `async` (default) and
  `is_sync`. Its traits and their impls use `#[maybe_async::maybe_async]` in
  its default (`Send`) mode, so each method is written once as `async fn`
  (see section 7). `quic` and `rdma` refuse to compile together with
  `is_sync` (`crates/smb-transport/src/lib.rs:61-71`).

Notes:

- `single_threaded` has no `mpsc`/`JoinHandle` in `sync_helpers`, and no
  notification job: `NotificationJobImpl` is `NoNotificationJob`, whose
  `SUPPORTED` is `false` (see [Notifications](#notifications)).
- `smb-cli` has its own `async` / `single_threaded` / `multi_threaded`
  features (`smb-cli/Cargo.toml`). Its sync features only enable
  `maybe-async/is_sync` and do not forward a threading feature to `smb`, which
  is pulled in with `default-features = false` from the workspace.

## 2. Layering

```text
Client / Tree / Session / Resource  (MessageHandler chain, crates/smb/src/msg_handler.rs)
        |  sendo()/recvo()
ConnectionMessageHandler            (crates/smb/src/connection.rs:548)
        |  credits + message ids; then worker.send()/worker.receive()
Worker trait                        (crates/smb/src/connection/worker/worker_trait.rs:24)
   |-- SingleWorker                 (single_worker.rs)
   `-- ParallelWorker<B>            (parallel/base.rs:25)
          |-- B = ThreadingBackend  (parallel/threading_backend.rs)
          `-- B = AsyncBackend      (parallel/async_backend.rs)
        |  Transformer: sign/verify, encrypt/decrypt, compress (connection/transformer.rs)
SmbTransport / SmbTransportRead / SmbTransportWrite  (crates/smb-transport/src/traits.rs)
   |-- TcpTransport      (tcp/transport.rs)
   |-- NetBiosTransport  (netbios/transport.rs; wraps TcpTransport)
   |-- QuicTransport     (quic/transport.rs; async only)
   `-- RdmaTransport     (rdma/transport.rs; async only)
```

### Connection setup

1. `Connection::connect` (`crates/smb/src/connection.rs:105`) calls
   `make_transport(&config.transport, config.timeout())`
   (`crates/smb-transport/src/lib.rs:39`), then `transport.connect(...)`.
   `Connection::from_transport` (`connection.rs:160`) skips this step and
   takes an already connected `Box<dyn SmbTransport>`. This is the public
   hook for custom transports.
2. `_negotiate` (`connection.rs:471`) calls `_negotiate_switch_to_smb2`
   (`connection.rs:188`). That function optionally does the SMB1-to-SMB2
   multi-protocol negotiate directly on the unsplit transport
   (`transport.send` / `transport.receive`), then calls
   `WorkerImpl::start(transport, self.config.timeout())` (`connection.rs:233`).
   From here on the worker owns the transport.
3. The worker is stored in `ConnectionMessageHandler.worker`
   (`OnceCell<Arc<WorkerImpl>>`, `connection.rs:555`). `connect` takes
   `&self`, so concurrent calls can all pass its "Already connected" check;
   the first to set the cell keeps its worker, and the others stop theirs and
   return `InvalidState`. SMB2 negotiate runs through it. Then
   `negotaite_complete` (sic) configures the `Transformer`,
   and if `NotificationJobImpl::SUPPORTED` (not `single_threaded`) and
   notifications were negotiated, the notification job is started
   (`ConnectionMessageHandler::start_notify`).

## 3. The `Worker` trait

`crates/smb/src/connection/worker/worker_trait.rs:24`, `#[maybe_async(AFIT)]`.

| Method | Line | Notes |
| --- | --- | --- |
| `start(transport, timeout) -> Arc<Self>` | 26 | Takes ownership of the transport. |
| `stop()` | 29 | Shuts the worker down. |
| `send(OutgoingMessage) -> SendMessageResult` | 31 | Transforms the message, then writes it or queues it for the send loop. |
| `receive_next(&ReceiveOptions)` | 43 | Implementor hook. Returns the next message for `options.msg_id`. |
| `receive_next_cancellable` | 45-82 | Async: `tokio::select!` against `options.async_cancel` (`CancellationToken`). Sync: checks an `AtomicBool` once before calling `receive_next`. |
| `receive(&ReceiveOptions)` | 86-175 | Provided method. Handles STATUS_PENDING (below). |
| `transformer()` | 178 | |
| `negotaite_complete`, `session_started`, `session_ended` | 180-193 | Forward to the `Transformer`. |

### STATUS_PENDING / async responses (`Worker::receive`, `worker_trait.rs:86-175`)

1. Rejects `msg_id == u64::MAX` (`:87`).
2. Calls `receive_next` once. If the header does not have the
   `async_command` flag, it returns that message (`:96`).
3. If the flag is set but `options.allow_async` is false, it returns
   `InvalidArgument` (`:101`).
4. If the status is not `Pending`, it returns the message as the final
   response (`:108`).
5. Otherwise it reads `async_id`, and returns `InvalidMessage` if the async flag
   is set but `async_id` is `None`. If `async_id` is 0, it returns the message.
   It records `msg_id -> async_id` in `options.async_msg_ids` so the request
   can be cancelled with SMB2 CANCEL (`:127-129`).
6. It loops on `receive_next_cancellable` with the **same `msg_id`**
   (`:139-174`). Each interim response must carry the same `async_id`.
   Credits granted on interim responses (MS-SMB2 3.3.4.2) are added when they
   arrive, like any other (see *Credits* below).

Each `receive_next` call in this loop is a new wait with a fresh timeout. In
parallel mode, each call registers a new waiter for the same `msg_id`.

### The caller side (`ConnectionMessageHandler`)

- `sendo` sets the priority mask, then calls `process_sequence_outgoing`. That
  function takes credits from the worker's `Credits` (which blocks until enough
  are available) and assigns `message_id` from `curr_msg_id`. Then it calls
  `worker.send(msg)`, wrapped in `finish_on_drop` (see *Dropped futures*).
  CANCEL requests skip the sequencing step.
- `recvo` calls `worker.receive(&options)` and checks the command, the
  server-to-redir flag and the status. It does not touch credits.
- Without large MTU, the connection has exactly 1 credit, so requests are
  serialized. With large MTU, many requests can be in flight at once, and
  responses can arrive out of order. That is why the parallel worker needs
  routing by message id.

### Credits

`Credits` (`crates/smb/src/connection/credits.rs`) belongs to the worker
(`Worker::credits`). The worker calls `Credits::response_received` for every
response it receives, interim or final, before it looks for a waiter
(MS-SMB2 3.2.5.1.4). So a caller that timed out or was dropped doesn't take
its credits with it. Interim and final responses carry the same
`CreditCharge`; it is subtracted from the pool size once, on the final one.
Without large MTU there is a single credit, which the first response that
grants credits returns.

### Credits when a call fails

**The connection stopped.** No response can bring credits any more.
The worker's `StopState` shares the semaphore inside `Credits`, and recording
the stop reason closes it, whatever the reason: `stop()`, a server close, or a
violation. Calls waiting for credits and later calls then fail at once with
`stop_state().error()`, so they get the violation if there was one.

**The connection is still open.** A credit is permission to use one message
ID, and the server accepts only the IDs it granted (MS-SMB2 3.2.4.1.6,
3.3.5.2.3). So the client gets back only what it really has:

| Failure | Credits |
| --- | --- |
| The request was never sent (it can't be signed or encrypted, or it is too large for the transport) | Returned, together with the message ID, by `UnsentRequest`'s `Drop`. If a later request already took the next ID, neither is returned: the skipped ID stays unused. |
| A response arrived and was rejected (wrong command, not a response) | Returned: the server granted them. The worker adds them before the checks. |
| The receive failed after an interim response (a timeout, a cancelled watch) | What the interim response granted. It was added when that response arrived. |
| No response has arrived (timeout), or the response was discarded (a bad signature under `minimal-security-checks`) | **Not returned**: the server may still hold them, and grants in a discarded response can't be trusted. |
| The transport failed halfway through a write (`single_threaded`) | Not returned: the server may have the request. |

The last two rows leave a connection without large MTU with no credit, so the
next call waits until the connection stops, or until a late response arrives:
in the parallel workers, the response to a request that timed out still brings
its credits.

### Dropped futures (`async`)

A caller can drop a request future at any `.await`. What happens depends on
where it was:

| Dropped while | Result |
| --- | --- |
| waiting for credits | Nothing was taken and nothing is sent (except CREATE and CLOSE, below). |
| between getting a message id and queueing the message | The message is still sent. A lost id would stay a hole in the server's window (MS-SMB2 3.3.5.2.3): Samba stops granting credits and closes the connection about 8192 ids later. |
| waiting for the response | The response's credits are added when it arrives, and the response is discarded. |

- `sync_helpers::finish_on_drop(future)` runs a future in the caller's task,
  and moves the rest of it to a new task if the caller is dropped. It costs
  one allocation and no spawn when nothing is dropped. In the sync modes it
  returns its argument.
- `Resource::create` runs wholly under it. Only the response has the file id,
  so a dropped create finishes, and dropping the `Resource` closes the open.
  `ResourceHandle::close` sends its CLOSE under it, because the handle is
  already marked closed.
- `SendMessageResult` holds an `InFlightRequest`, which keeps the message id in
  `WorkerAwaitState::in_flight`. Dropping it removes everything the worker
  keeps for the request. Code that calls `sendo` and `recvo` separately must
  keep the result until it has the response, as the session setup does.
- No SMB2 CANCEL is sent for a dropped request.

## 4. `SingleWorker` (`single_threaded`)

`crates/smb/src/connection/worker/single_worker.rs`

- State: `transport: Mutex<OnceLock<Box<dyn SmbTransport>>>`, `connection`
  (the transport's shutdown handle), `transformer`, `stop_state`
  (`StopState`, section 5), and `timeout`.
- `start`: `transport.set_read_timeout(..)` with the connection
  timeout, so the connection timeout **is** the socket read timeout, and
  `transport.shutdown_handle()`.
  `socket_read_timeout` maps `Duration::ZERO` and `Duration::MAX` to `None`
  (no timeout); a receive with its own timeout maps it the same way. It does not split the transport and
  starts no threads.
- `send` (`:43-61`): transforms, locks the transport, and calls
  `transport.send()` inline.
- `receive_next` (`:63-100`): locks the transport and calls
  `transport.receive()` inline. Transport errors convert with
  `Error::from` (section 10): a read timeout becomes
  `Error::OperationTimeout(ReceiveNextMessage, timeout)`, and a closed
  connection becomes `ConnectionStopped`, after which the transport is
  dropped so later calls fail at once. The received `message_id` **must equal**
  `options.msg_id`, otherwise it returns
  `Error::UnexpectedMessageId(got, expected)` (`:93-98`). There is no
  pending/awaiting map, so out-of-order responses are an error.
- A receive with its own `options.timeout` (`Directory::watch*`) goes through
  `receive_with_timeout`, which sets the socket read timeout for that receive
  and then sets the connection's back.
- `stop` and `disconnect_on` first close the connection through the shutdown
  handle (`_close`), without the transport lock: a call on another thread
  blocked in `receive()` holds that lock, and the close wakes it. Then they
  take the lock and drop the transport. `_on_error`, which a call that sees a
  closed connection or a violation runs under the lock, ends the connection
  the same way and returns `stop_state.error()`, so a call that `stop` or
  `disconnect_on` woke reports why. A second stop returns the stopped
  connection's error, as do later `send` or `receive_next` calls.
- Server notifications (msg id `u64::MAX`) are not routed in this mode.
  `receive_next` returns them as `UnexpectedMessageId`.

## 5. `ParallelWorker<B>` (`async` and `multi_threaded`)

`crates/smb/src/connection/worker/parallel/base.rs`

### State (`ParallelWorker`, `WorkerAwaitState`)

| Field | Purpose |
| --- | --- |
| `state: Arc<std::sync::Mutex<WorkerAwaitState<B>>>` | `in_flight: HashSet<u64>`: requests whose caller may still want the response. `awaiting: HashMap<u64, B::AwaitingNotifier>`: callers blocked on a message id. `pending: HashMap<u64, Result<IncomingMessage>>`: responses that arrived before anyone waited for them. |
| `backend_impl: Mutex<Option<Arc<B>>>` | The running backend. `stop()` takes it. |
| `transformer` | Signing, encryption, and compression. |
| `credits` | The connection's credits (section 3). |
| `notify_messages_channel: std::sync::Mutex<Option<mpsc::Sender<IncomingMessage>>>` | Destination for msg id `u64::MAX` (oplock break and server-to-client notifications): the notification job's channel. `start_notify_channel` sets it, and refuses once the connection stopped. `stop_and_fail_waiters` drops it, which ends the job. A `std` mutex in both modes: it is never held across an `.await`. |
| `sender: mpsc::Sender<B::SendMessage>` | User threads push serialized messages here. The send loop drains it. |
| `stop_state: StopState` | Whether the connection stopped, and why (`StopReason`: `Requested`, `ConnectionClosed`, or `SecurityViolation(v)`; the first reason wins). Set by `stop_and_fail_waiters(reason)`, which `ParallelWorker::stop()`, `disconnect_on` and the backends' receive-loop exit call, and by `incoming_data_callback` for a violation. `stopped()` reads it in `send` and `receive_next`, and `error()` gives callers `ConnectionStopped` or the violation. Recording the reason also closes the connection's credits (section 3). |
| `timeout: AtomicU64` (ms) | Connection timeout, used as the default per-receive wait. |

Ownership: `ParallelWorker.backend_impl -> Arc<Backend>`. The backend does
not own the worker: `ThreadingBackend.worker` is a `Weak`, and
`AsyncBackend` keeps none. The loop threads and tasks each hold an
`Arc<ParallelWorker>` (and an `Arc<Backend>`) while they run, so there is no
reference cycle: a worker dropped without `stop()` is freed, with its backend
and the connection the backend holds, once both loops end
(`drop_without_stop`). Because a running loop keeps the worker, and with it
`sender`, alive, the send channel's receiver never sees "all senders
dropped" while the loops run.

### Backend abstraction (`backend_trait.rs`, `MultiWorkerBackend`)

| Item | `AsyncBackend` | `ThreadingBackend` |
| --- | --- | --- |
| `SendMessage` | `IoVec` | `SendLoopMessage`: `Send(IoVec)` or `Stop` |
| send channel (`make_send_channel_pair`) | `tokio::sync::mpsc::channel(100)` (bounded) | `std::sync::mpsc::channel()` (unbounded) |
| `AwaitingNotifier` / `AwaitingWaiter` | `tokio::sync::oneshot` | `std::sync::mpsc::{Sender, Receiver}` |
| `wait_on_waiter(rx, timeout)` | `select!` of the receiver and a sleep | `recv_timeout` |
| loops | tokio tasks | `std::thread::spawn` |
| loop cancellation | `CancellationToken` + `select!` over each whole loop step | `AtomicBool stopped`, `SendLoopMessage::Stop`, and a transport shutdown handle that closes the connection to end blocked reads and writes |

### Sending

1. `ParallelWorker::send` runs
   `transformer.transform_outgoing(msg)` (signing, compression, and
   encryption, in the caller's thread or task), then
   `B::wrap_msg_to_send(iovec)`, then `self.sender.send(...)`. A closed
   channel is mapped to the stopped connection's error. The test
   `closed_send_channel_is_a_typed_disconnect` covers this.
2. The backend's send loop receives from the channel and calls
   `ParallelWorker::outgoing_data_callback(IoVec, wtransport)`, which calls
   `wtransport.send(&m)` (writes the framing header and the iovec, see
   section 7). The loops handle their own stop signals: the threaded send
   loop turns `SendLoopMessage::Stop` into `ConnectionStopped`, and the
   async send loop does the same for a closed channel, which only happens
   once the worker is gone. Both loops exit on `ConnectionStopped`, and log
   and continue on other errors.

`send()` returns once the message is **queued**, not once it is written.
Write errors on the send loop are only logged, except a closed connection
(see below). A request whose write failed is never answered, so its waiter waits
for the full timeout.

### Receiving and routing

The receive loop calls `rtransport.receive()` and passes the result to
`ParallelWorker::incoming_data_callback`:

1. `message?`: a transport error is returned as `Error::TransportError(_)`,
   and the loop decides what to do with it.
2. `transformer.transform_incoming` decrypts, decompresses, and verifies the
   signature. A `SecurityViolation` that should end the connection
   (`should_disconnect`: by default every violation) is recorded in
   `stop_state`, and the callback returns `ConnectionStopped`: the loop ends as
   on a server close, and its cleanup fails every waiter with the violation.
   Any other error goes to the waiter of the message it is about
   (`Error::associated_msg_id`): a `TranformFailed` (sic) with a message id, or
   an `InvalidSignature` under `minimal-security-checks`. Without an id, the
   error goes back to the loop, which logs it.
3. `msg_id == UNSOLICITED_MESSAGE_ID` (`u64::MAX`): only `OplockBreakNotify` or
   `ServerToClientNotification` are accepted. They are forwarded to
   `notify_messages_channel` if one is set (the sender is cloned out of the
   lock first), otherwise they are dropped with a log line.
4. Otherwise it adds the response's credits (section 3). Then, under the state
   lock: if `awaiting` has a waiter for `msg_id`, it is removed and signalled
   with `B::send_notify(tx, msg)`. If not, the message goes into `pending` if
   its request is still in `in_flight`, and is discarded otherwise.

`ParallelWorker::receive_next`:

1. Under the state lock: if `pending` has the id, it removes and returns that
   entry, also after the connection stopped. Otherwise, if `self.stopped()`, it
   returns the stopped connection's error (`stop_state.error()`). Otherwise it
   creates a notifier/waiter pair and inserts the notifier into `awaiting`.
2. Outside the lock: `B::wait_on_waiter(rx, timeout)`, where `timeout` is
   `options.timeout` or, if unset, the connection timeout.
   - `Duration::ZERO` means wait forever.
   - On timeout it returns `Error::OperationTimeout(ReceiveNextMessage, t)`.
   - If the notifier is dropped, it returns `Error::ConnectionStopped`. The
     tests `closed_response_channel_is_a_typed_disconnect` and
     `response_timeout_is_distinct_from_disconnect` check this in both
     backends.
   - After a timeout, the entry in `awaiting` is removed when the request's
     `InFlightRequest` is dropped. A late response is then discarded.

`ParallelWorker::stop()` calls `ParallelWorker::stop_and_fail_waiters()`
(`base.rs`) before it stops the backend, and the backend calls it again
when a receive loop exits, for any reason. Releasing waiters in `stop()`
first means they never wait for the backend's loops to end. Under the `state`
lock, it records its reason in `ParallelWorker.stop_state` (unless one is
recorded already) and sends the stopped connection's error to every
registered waiter. Because `receive_next` checks `stopped()` under the same
lock, a racing call either sees it or is drained, and later `send()` calls
fail at once with the same error. Then it drops the notification channel's
sender, which ends the notification job. See section 9.

### Notifications

The notification job receives what the worker forwards to
`notify_messages_channel` and hands each message to
`ConnectionMessageHandler::notify`, which routes it to its session by
session id. The path does not use `awaiting` or `pending`.

Code: `crates/smb/src/connection/notification_job.rs`, with one
implementation per threading model, picked by `cfg` as `NotificationJobImpl`
the way `WorkerImpl` is:

| Mode | Type | Runs on | Channel |
| --- | --- | --- | --- |
| `async` | `AsyncNotificationJob` (`notification_job/async_job.rs`) | a tokio task | tokio `mpsc`, bounded to 10 |
| `multi_threaded` | `ThreadingNotificationJob` (`notification_job/threading_job.rs`) | a `std::thread` | std `mpsc`, unbounded |
| `single_threaded` | `NoNotificationJob` (`notification_job/no_job.rs`) | none | none |

The `NotificationJob` trait has two items:

- `SUPPORTED`: whether the mode runs a job. Negotiation asks the server for
  notifications, and `Connection::connect` starts the job, only if it is
  `true`. `NoNotificationJob::start` returns `InvalidState`.
- `start(handler: Weak<ConnectionMessageHandler>, worker, label)`: creates
  the channel, gives its sender to `worker.start_notify_channel`, and spawns
  the loop. `label` is `ConnectionInfo::endpoint_label()` (server name and
  address), used in the job's log lines. The handler doesn't store the job.
  The `async` job gets the runtime from `sync_helpers::with_current_runtime`
  before it registers the channel, so without a runtime it returns
  `InvalidState` and the channel stays unset.

The loop blocks on the channel with no timeout. For each message it upgrades
the `Weak`; if the handler is gone it ends, otherwise it calls `notify` and
logs a failure with the label and session id
(`NotificationJob::handle_notification`).

How the job ends: the worker drops its sender in `stop_and_fail_waiters`,
which runs on `stop()`, on `disconnect_on`, and when the receive loop exits
(server close). The channel then closes and the loop's receive returns. A
handler dropped without `close()` stops its worker in `Drop`, so this covers
it too. The job has no stop method of its own.

Ownership: the job holds only a `Weak` to the handler, and the handler
holds the worker, which holds the sender. While the job handles a message it
holds a strong reference; if the user drops the connection then, the
handler's `Drop` runs on the job's thread or task. Before #218 both jobs
held an `Arc` to the handler, whose `Drop` was what stopped them. That cycle
meant a connection dropped without `close()` was never freed, and the
`multi_threaded` job polled a stop flag every 100 ms.

## 6. Backends in detail

### `ThreadingBackend` (`multi_threaded`): `parallel/threading_backend.rs`

- `start`: takes `transport.shutdown_handle()` (section 7), then
  `transport.split()`, then spawns two threads: `loop_receive` and
  `loop_send`. No read timeout is set on the socket: the receive thread
  blocks in `receive()` until a message arrives or the connection closes,
  like the async backend's receive task.
- `loop_receive`:

  ```rust
  while !self.is_cancelled() {
      let next = rtransport.receive(); // blocks; no read timeout
      match worker.incoming_data_callback(next) {
          Ok(_) => {}
          // A closed connection: our own shutdown, or the server closed it.
          Err(Error::ConnectionStopped) => { closed_by_server = self.on_connection_stopped(); break; }
          Err(e) => log::error!(...),
      }
  }
  worker.stop_and_fail_waiters(StopReason::ConnectionClosed); // fail waiters
  if closed_by_server {
      worker.sender.send(SendLoopMessage::Stop); // wake a send thread waiting for a message
      self.disconnect(); // close the connection: ends a send thread blocked in a write
  }
  ```

  `worker` is the loop's own `Arc<ParallelWorker>`, passed in by `start`.
  `on_connection_stopped` sets the backend's `stopped` and reports whether
  it was already set, that is, whether `stop()` caused this.

- `loop_send`: `send_channel.recv()` (blocking), then `loop_send_next`:
  `Send(m)` goes to `outgoing_data_callback`, and `Stop` is
  `ConnectionStopped`. It breaks on `ConnectionStopped` (and sets the
  backend's own `stopped`). Other errors are logged and the loop continues.
  **When it exits, for any reason, it calls `wtransport.shutdown()`**. Both
  halves share one OS socket, so when the loop ended on its own (a send
  failed) this wakes the receive thread's blocked read, which returns
  `ConnectionStopped`. When the loop breaks, the `mpsc::Receiver` is
  dropped, and every later `sender.send` returns `Err`.
- `stop`: sets `self.stopped`, `take()`s the join handles
  (`ConnectionStopped` if they are already gone), sends `Stop` (through the
  upgraded `Weak` worker) to wake a
  send thread that waits for a message, and then **closes the connection
  through the shutdown handle**. That ends the receive thread's blocked read,
  and also a send thread blocked in `write_all` because the peer stopped
  reading, which would never see `Stop`. So `stop` does not depend on either
  loop making progress: the handle is the threaded counterpart of the async
  backend cancelling its tasks' futures. If the send loop already exited
  (the connection died), the channel is closed, and the failed send is
  logged at debug level. It then joins both threads.
- The backend has its **own** `stopped: AtomicBool`, separate from
  `ParallelWorker.stop_state`. The receive loop's exit sets
  `ParallelWorker.stop_state` through `stop_and_fail_waiters()`.

### `AsyncBackend` (`async`): `parallel/async_backend.rs`

- `start`: takes `transport.shutdown_handle()` (section 7), then
  `transport.split()`, then spawns `loop_receive` and `loop_send` with
  `tokio::spawn`, each with its own `Arc<ParallelWorker>`. There is no read
  timeout: the async transport has no `set_read_timeout`.
- Each loop step is one future raced against the token:
  `select! { <whole step> => result, token.cancelled() => Err(ConnectionStopped) }`.
  For the receive loop the step is `rtransport.receive()` followed by
  `incoming_data_callback`; for the send loop it is `send_channel.recv()`
  followed by `outgoing_data_callback`. Racing the whole step, not only its
  first await, means cancelling also drops a write blocked on a peer that
  stopped reading. A step is dropped halfway only on cancellation, which is
  shutdown, so the framing desync in section 11.1 does not occur here.
- `loop_receive` / `loop_send`: on `ConnectionStopped` (the token was
  cancelled, or the server closed the connection) they call
  `on_connection_stopped`, which swaps the backend's `stopped` flag. Only
  the first loop to see a server close logs it and cancels the token, which
  stops the other loop. The receive loop then calls
  `stop_and_fail_waiters()`. The send loop calls `send_channel.close()`, so
  later `ParallelWorker::send` calls fail fast with `ConnectionStopped`, and
  then `wtransport.shutdown()`, as the threaded backend does.
- `stop`: sets `stopped`, `token.cancel()`, closes the connection through
  the shutdown handle, takes the handles (or returns `ConnectionStopped`),
  and awaits both. Cancelling alone ends the loops; the handle closes the
  connection at once, as in the threaded backend, instead of when the send
  loop next runs. It does not use a sentinel message and has no `unwrap`.
- `cancel`: the plain (non-async) first half of `stop`: sets `stopped`,
  cancels the token and closes the connection, without joining the loops.
  `ParallelWorker::stop_without_runtime` (`async_backend.rs`) calls it when
  `ConnectionMessageHandler` is dropped where there is no Tokio runtime
  (`sync_helpers::with_current_runtime` fails), since spawning `stop()` there panics. The
  loops end when their runtime next runs them, or are dropped with it.

## 7. Transport layer: `crates/smb-transport`

### Traits (`src/traits.rs`)

Each trait and each impl carries `#[maybe_async::maybe_async]` (default
`Send` mode), and each I/O method is written once as `async fn`:

- In async builds the macro adds `#[async_trait::async_trait]`, so a method
  returns `Pin<Box<dyn Future + Send + '_>>`. The traits stay dyn-compatible,
  and `Box<dyn SmbTransport>` works as before. Implementors outside the crate
  must put `#[maybe_async::maybe_async]` (or `#[async_trait::async_trait]` in
  async-only code) on their impls too.
- Under `is_sync` the macro strips `async` and `.await`, giving plain `fn`s.
- The `#[maybe_async(AFIT)]` mode the `smb` crate uses is not an option here:
  native `async fn` in traits is not dyn-compatible.

The traits:

- `SmbTransport: Send + SmbTransportRead + SmbTransportWrite`:
  `connect`, `default_port`, `split(self: Box<Self>) -> Result<(Box<dyn SmbTransportRead>, Box<dyn SmbTransportWrite>)>`,
  `remote_address`, and `shutdown_handle() -> Result<Box<dyn SmbTransportShutdown>>`,
  a plain (non-async) method in both modes. Take the handle before `split`.
  Its `shutdown(&self)` closes the connection in both directions from any
  thread or task, also after `split`, never blocks, and is idempotent, so a
  read or write blocked on either half fails with `NotConnected`. Both
  backends' `stop` use it (section 6).
- `SmbTransportWrite`: the required methods are `send_raw(&[u8])` and
  `shutdown()`. The provided `send(&IoVec)` writes a 4-byte
  `SmbTcpMessageHeader` (`stream_protocol_length = data.total_size()`), then
  each iovec buffer. A message larger than `SmbTcpMessageHeader::MAX_LENGTH`
  (16 MiB - 1, the 24-bit field) is `TransportError::MessageTooLarge`.
- `SmbTransportRead`: the required method is `receive_exact(&mut [u8])`.
  The provided `receive()` reads the 4-byte header with `receive_exact`,
  then `receive_exact`s the body into a buffer that starts at 1 MiB
  (`PREALLOC_LIMIT`, from smb-dtyp) and at most doubles per read, so a bogus
  length doesn't allocate 16 MiB up front. The sync-only required method is
  `set_read_timeout(Option<Duration>)`, after the shared methods: `None` is no
  timeout and `Some(Duration::ZERO)` an error, as for `std::net::TcpStream`.
- `SmbTransportReadExt` provides `receive` on `dyn SmbTransportRead` and
  `dyn SmbTransport` objects. `SmbTransportWriteExt` declares
  `send(&[u8])`, which sends a message with its transport header.

### Framing (`src/tcp/msg.rs`)

`SmbTcpMessageHeader` is big-endian: a magic `0x00` byte followed by a 24-bit
length. `SIZE = 4`. There is no resynchronization marker. If the reader loses
its place in the stream, the next 4 bytes it reads are interpreted as a
length, and all later messages are misparsed.

### `TcpTransport` (`src/tcp/transport.rs`)

- Async: `tokio::net::TcpStream` split into `OwnedReadHalf` /
  `OwnedWriteHalf`. Sync: `std::net::TcpStream`, which `split_socket`
  duplicates with `try_clone()`, so both halves share one OS socket.
- `connect_timeout` (one version per mode) uses the connection
  timeout. `Duration::ZERO` means no timeout. A connect timeout becomes
  `TransportError::ConnectTimeout`.
- Async `receive_exact` is `reader.read_exact(buf)` with errors mapped by
  `map_read_error`. There is no read timeout in async mode.
- Sync `receive_exact` is `read_exact` too. Sync `receive()` is the trait's
  default (header, then body). It is only safe to stop a sync read on a
  timeout between messages: a timeout in the middle of `read_exact` loses the
  bytes read so far. That is why `multi_threaded` sets no read timeout (see
  section 11.1).
- `map_read_error` (reads) and `map_io_error` (writes and shutdowns; it is
  also `map_read_error`'s fallback) are the only places the TCP transport
  inspects I/O error kinds. A closed connection (`ConnectionAborted`,
  `ConnectionReset`, `BrokenPipe`, `NotConnected`, `UnexpectedEof`,
  `TimedOut`) becomes `TransportError::NotConnected`. On a read only, a
  socket read timeout (`WouldBlock` on Unix, `TimedOut` on Windows; sync
  only) becomes `TransportError::ReadTimeout(read_timeout)`, but only when a
  read timeout is set: Windows also reports a connection dropped by the
  network as `TimedOut`, and `multi_threaded` sets no read timeout. A
  write's `TimedOut` is always `NotConnected`, even with a read timeout set
  (`single_threaded`). Everything else stays
  `TransportError::IoError(e)`. Connect errors go through
  `map_connect_error`, which gives `ConnectTimeout(timeout)`.
- `shutdown` (both modes): shuts down both directions of the socket. Sync
  uses `TcpStream::shutdown(Shutdown::Both)`; async uses
  `socket2::SockRef` on the tokio write half, because tokio only offers a
  write-side shutdown. Both halves share the socket, so a read blocked on
  the read half ends. A socket the peer already closed is not an error.
- `shutdown_handle` (both modes): a handle that owns a duplicate of the
  socket (a second descriptor for the same connection) as a
  `std::net::TcpStream`, and shuts it down in both directions. Sync
  duplicates the write half with `try_clone()`; async duplicates the tokio
  write half's socket with `socket2::SockRef::try_clone()`, which needs no
  `unsafe`. Backends take the handle before `SmbTransport::split`. The handle doesn't
  register with tokio: it only calls `shutdown`, and tokio's reactor then
  wakes the pending read and write. NetBIOS delegates to it.
- `set_read_timeout` (sync) calls
  `reader.set_read_timeout(timeout)` on the read half. Because of
  `try_clone`, this is the same socket as the write half.
- `split` moves `reader` and `writer` into two new
  `TcpTransport`s.

### `NetBiosTransport` (`src/netbios/transport.rs`, feature `netbios-transport`, default on)

It wraps a `TcpTransport`. `connect` does the NBSS session request and
response, then all I/O is delegated to the TCP transport. NBSS session
message framing is wire-compatible with the SMB TCP header. `split`
returns the inner TCP halves, and `shutdown_handle` is the inner TCP
transport's. Default port is 139.

### `QuicTransport` (`src/quic/`, feature `quic`, async only)

`receive_exact` is `recv_stream.read_exact`.
`From<QuicError> for TransportError` maps a lost connection or a
finished/closed/reset stream to `TransportError::NotConnected`, like TCP,
so the worker loops end. Other QUIC errors are
`TransportError::QuicError(_)`. `shutdown` finishes the send stream and
closes the endpoint, which ends a read on the other half. `shutdown_handle`
returns a handle on a clone of the endpoint, and its `shutdown` closes the
endpoint the same way. There are no sync methods: the module has a
`compile_error!` without `async`.

### `RdmaTransport` (`src/rdma/`, feature `rdma`, async only)

It overrides `receive()` and `send()` directly. `shutdown` and
`shutdown_handle` do nothing: the RDMA connection closes when the transport
is dropped. `receive_exact` and `send_raw` are
`unimplemented!`. The `async-rdma` dependency is commented out in
`crates/smb-transport/Cargo.toml`. Errors surface as
`TransportError::RdmaError(_)`.

## 8. Timeouts

| Timeout | Source | Where it applies |
| --- | --- | --- |
| Connection timeout | `ConnectionConfig.timeout`, default `DEFAULT_TIMEOUT = 10 s` (`crates/smb/src/connection/config.rs:107-111`, `:181`, `:223-225`). `0` means wait forever. | (1) TCP/QUIC connect (`make_transport(..., timeout)`). (2) Worker default per-receive wait: `ParallelWorker.timeout` (`base.rs:225`, used at `:306-308`). (3) `single_threaded`: the socket read timeout (`single_worker.rs:27`). |
| Per-receive timeout | `ReceiveOptions.timeout` (`crates/smb/src/msg_handler.rs:224-226`) | Overrides (2) in parallel mode. In `SingleWorker` it is the socket read timeout for that receive, and the connection timeout is set back afterwards. `Directory::watch*` sets it, sometimes to `Duration::MAX`. |

Note: `std::net::TcpStream::set_read_timeout(Some(Duration::ZERO))` returns an
`InvalidInput` error (documented `std` behavior). `SingleWorker` maps a `0`
("forever") or `Duration::MAX` timeout to `None` before it reaches the socket
(`socket_read_timeout`); `worker/tests.rs`'s
`receive_with_timeout_overrides_the_connection_timeout` covers both in every
mode.

## 9. Shutdown, stop, and Drop

Entry points:

- `Connection::close()` (`connection.rs:178-183`) calls `worker.stop()`.
- `Drop for ConnectionMessageHandler`:
  - sync: `worker.stop()` **inline in `drop`**, logging an error.
  - async: through `sync_helpers::with_current_runtime`, spawns `stop()` on a
    clone of the worker `Arc`. Where there is no runtime it keeps the original
    `Arc` and calls `stop_without_runtime()` instead, which cancels the loops
    without awaiting them.
  - The worker's stop closes the notification channel, which ends the
    notification job (see [Notifications](#notifications)). After
    `stop_without_runtime()`, the receive loop closes it as it ends.
- `ParallelWorker::stop` (`base.rs`): calls
  `stop_and_fail_waiters(StopReason::Requested)` (records the reason and
  fails every waiter), `take()`s the backend (a second call returns
  `InvalidState("No backend present for worker.")`), then calls
  `backend.stop()`.

Order of events on a user-initiated stop. Neither backend depends on a
loop making progress: a loop blocked in a read or a write (the peer stopped
reading) is ended from outside.

`ThreadingBackend`:

1. `ParallelWorker.stop_state` records `Requested`, unless it was already
   stopped, and every waiter gets the stopped connection's error.
2. `ThreadingBackend.stopped = true`. The handles are taken.
3. `sender.send(SendLoopMessage::Stop)`, which ends a send thread that
   waits for a message.
4. The shutdown handle closes the connection. A blocked `write_all` and the
   receive thread's blocked read both return `NotConnected`, that is,
   `ConnectionStopped`. The backend was already stopped, so the loops exit
   quietly; the receive loop calls `stop_and_fail_waiters()`, and the send
   loop calls `wtransport.shutdown()`, which is a no-op now.
5. Both threads are joined with `sync_helpers::join_all`, which joins the
   send thread even if the receive thread panicked.

`AsyncBackend`:

1. As above.
2. `AsyncBackend.stopped = true`, then `token.cancel()`. Each loop's current
   step, including a blocked write, is dropped, and the loop exits.
3. The shutdown handle closes the connection at once.
4. The send loop closes the channel and calls `wtransport.shutdown()`, which
   is a no-op now.
5. Both tasks are awaited.

Stop caused by the connection dying (no user stop):

- **multi_threaded**: on `ConnectionStopped`, the receive loop sets
  `ThreadingBackend.stopped`, exits, and calls
  `stop_and_fail_waiters(StopReason::ConnectionClosed)`, which fails all
  waiters. Later `send()` and `receive_next()` calls fail at once. It then
  sends `Stop` to wake a send thread waiting on the channel, and closes the
  connection through the shutdown handle, which ends a send thread blocked in
  `write_all`. That matters when the receive loop ended on a security
  violation: the server is still connected and may not be reading. So no
  thread is left waiting for `stop()`. If the **send** loop
  sees the closed connection first, it sets `ThreadingBackend.stopped`,
  shuts the connection down (which ends the receive loop), and drops the
  channel receiver. A later `stop()` logs the closed channel at debug level.
- **single_threaded**: a closed connection converts to `ConnectionStopped`;
  `SingleWorker` then drops the transport, so later calls fail at once.
- **async**: `ConnectionStopped` in either loop cancels the shared token
  (once: the first loop to see it swaps `stopped`), so both loops exit. The receive loop calls `stop_and_fail_waiters()`. The
  send loop closes the channel and shuts the connection down.

## 10. Error kinds

`crates/smb/src/error.rs`:

| Error | Meaning / producer |
| --- | --- |
| `Error::ConnectionStopped` | The connection is gone: stopped by the user, or closed by the peer. **Every worker reports a dead connection to callers this way.** Produced by `From<TransportError>` for `NotConnected`, by `receive_next` when the worker is stopped (or the violation it was dropped for, see [signing.md](signing.md) section 6), by `send()` when stopped or on a closed channel, by dropped waiters, by the loop-exit drain, by `SingleWorker` after `stop`, and by a backend `stop()` called twice. It is the only error that ends the worker loops. |
| `TransportError::NotConnected` | Transport-level: the connection is closed (TCP reset/abort/broken pipe/EOF, QUIC connection lost or stream closed) or a half that is `None` is used. It lives in `smb-transport`, which cannot use `smb::Error`, and converts to `ConnectionStopped`. |
| `TransportError::ReadTimeout(d)` | A socket read timeout (sync only). Converts to `OperationTimeout(ReceiveNextMessage, d)`. |
| `Error::TransportError(TransportError::ConnectTimeout(d))` | Connecting timed out. |
| `Error::TransportError(TransportError::IoError(e))` | Any other socket error. |
| `Error::OperationTimeout(TimedOutTask::ReceiveNextMessage, d)` | A response wait timed out (`wait_on_waiter`, or a socket read timeout in `SingleWorker`). |
| `Error::JoinError` | tokio `JoinError` (async) from joining loop tasks, or (sync) `{ threads: sync_helpers::ThreadGroupTag::WorkerThreads, failed, total }` from `sync_helpers::join_all`, which joins every thread before it reports how many panicked. |
| `Error::UnexpectedMessageId(got, exp)` | `SingleWorker` received a response other than the one it expected. |
| `Error::MessageProcessingError(_)` | Includes "Failed to send message to awaiting task" (waiter already gone) and "Empty message cannot be sent". |

`impl From<TransportError> for Error` is the one place transport errors are
converted; nothing else re-maps them. `impl From<Error> for std::io::Error`
maps `ConnectionStopped` to `ErrorKind::NotConnected`, and
`OperationTimeout` and `ConnectTimeout` to `ErrorKind::TimedOut`. This is what
`Read`/`Write` adapters expose.

## 11. Known pitfalls

### 11.1 Issue #207 (fixed): read timeout tore SMB framing (`multi_threaded`)

- **Cause.** `ThreadingBackend` polled the receive socket with a 100 ms read
  timeout, only so its receive thread could check the stop flag. The sync
  `receive()` reads the header and body with two `read_exact` calls. When the
  timeout fired in the middle of a message, `read_exact` dropped the bytes it
  had already read. The next `receive()` then parsed a "header" from the
  middle of the body ("bad magic"), and the waiting request timed out.
- On Windows the read timeout is `ErrorKind::TimedOut`, not `WouldBlock`.
  The loop only checked `WouldBlock`, so every idle poll was logged as an
  error.
- **Fix.** The poll timeout is gone. The receive thread blocks in `receive()`
  like the async backend's receive task, and stop wakes it with a signal:
  it closes the connection through the transport's shutdown handle, which
  ends the blocked read (sections 6 and 9). The transport keeps no per-mode state. Socket read
  timeouts, still used by `single_threaded` as its response deadline, map to
  the explicit `TransportError::ReadTimeout` on every platform.
- **Remaining.** `single_threaded` still loses a partly read message if its
  read timeout (the full connection timeout) fires mid-message. That
  predates this fix and only happens after a real timeout.
- **Tests.** `worker::tests::slow_responses_keep_framing` (all three modes;
  real ECHO responses arriving with 300 ms pauses mid-body and mid-header;
  fails with the old poll timeout), `worker::tests::stop_on_an_idle_connection_returns_promptly`
  (all modes), and in `smb-transport`: `pauses_keep_message_framing` (sync
  and async), `shutdown_wakes_a_blocked_read` (sync and async), and
  `read_timeout_maps_to_read_timeout`.

### 11.2 Issue #208 (fixed): `ThreadingBackend::stop` panicked; waiters were not failed fast

- **Panic.** `stop()` called `self.worker.sender.send(None).unwrap()`. After
  the send loop exited on `NotConnected`, the channel was closed and the
  `unwrap` panicked. This could happen inside `Drop for
  ConnectionMessageHandler`. **Fix:** the send result is ignored.
- **Slow failure.** When a loop exited by itself, it drained only the waiters
  registered at that moment. `ParallelWorker.stopped` stayed `false`, so a
  later `receive_next` waited the full timeout, and in `multi_threaded`
  `send()` still succeeded. **Fix:** `stop_and_fail_waiters()` sets
  `ParallelWorker.stopped` and drains under the `state` lock, and `send()`
  checks `stopped` first. `receive_next` still returns a response that was
  buffered in `pending` before the stop, and fails only waits with nothing
  buffered.
- **Tests.** `worker::tests::closed_connection_fails_fast_and_stops_cleanly`,
  which runs in all three modes, and the server-close cases of
  `parallel::tests::stop_and_close_release_waiters_and_end_both_loops`,
  which call `stop()` after both loops have exited.

### 11.3 Stop hung on a blocked send (fixed, #212)

- **Cause.** When the peer stopped reading, the send loop blocked in a
  write and `stop()` waited for it forever, in both parallel backends. The
  async send loop raced only `send_channel.recv()` against the token, not
  the write after it. The threaded `stop()` relied on the send thread
  reading the stop message and shutting the socket down, and the receive
  thread on that shutdown.
- **Fix.** The async loops race each whole step against the token. The
  threaded `stop()` closes the connection itself through
  `SmbTransport::shutdown_handle`, and the async `stop()` does too
  (sections 6, 7 and 9).
- **Tests.** The "send blocked" case of
  `parallel::tests::stop_and_close_release_waiters_and_end_both_loops`
  (async and multi_threaded; failed in both before the fix), and
  `shutdown_handle_wakes_a_blocked_read_and_write` in `smb-transport`
  (sync and async).

### 11.4 Other observations

- Loop error policy: only `ConnectionStopped` ends a loop. Transports map
  every closed-connection error to `NotConnected` (which converts to it),
  but an unexpected `IoError` or RDMA error is logged and the loop keeps
  calling `receive()`. If such an error repeats, this can be a hot loop of
  error logs.
- The `connection/README.md` diagram names methods (`do_send`, `do_receive`)
  that do not exist. The real names are listed in this document.

## 12. Tests

### Existing unit tests (no server needed)

| Test | Location | Modes |
| --- | --- | --- |
| `closed_send_channel_is_a_typed_disconnect`: builds a `ParallelWorker` with `base::tests::worker_for_test` and a dropped channel receiver, and expects `send()` to return `ConnectionStopped` | `parallel/base.rs` | async + multi_threaded (the `Backend` alias is picked by `cfg`) |
| `buffered_response_is_returned_after_stop` (#208), `stop_releases_waiters_before_stopping_the_backend` | `parallel/base.rs` | async + multi_threaded |
| `slow_responses_keep_framing` (#207), `stop_on_an_idle_connection_returns_promptly`, `closed_connection_fails_fast_and_stops_cleanly` (#208): a real worker over a loopback socket | `connection/worker/tests.rs` | all three |
| `stop_and_close_release_waiters_and_end_both_loops`: a table of cases over a loopback socket. User stop when idle, mid-header, mid-body, and with a send blocked on a peer that doesn't read (several messages, each below the transport's 16 MiB limit); a violation reported or received, idle and with a blocked send; server FIN mid-header, mid-body, and later; server RST. Each case checks that a waiting request gets `ConnectionStopped` or the violation, that `stop()` and the waiting request return within 2 s (the initial send and `queue_blocking_send` are awaited without that deadline), and that both loops end (before `stop()` when the server closed) | `parallel/tests.rs` | async + multi_threaded |
| `late_response_returns_its_credit`: a request times out, and its response arrives later. `dropped_send_does_not_skip_a_message_id` (async): a request dropped while the send queue is full is still sent. `interim_response_lets_a_waiting_request_through` (#198) | `parallel/tests.rs` | async + multi_threaded |
| `concurrent_stops` (two `stop()`s at once, on an open connection and racing a server close: one `Ok`, one `InvalidState`), `drop_without_stop` (the loops still end once the server closes, and the worker and backend are freed: no reference cycle) | `parallel/tests.rs` | async + multi_threaded |
| `test_concurrent_connect_is_invalid_state` (#215): two concurrent `connect()` calls against a loopback server that answers the SMB1 negotiate only after both arrive; one gets `InvalidState`, neither panics | `connection.rs` | all three |
| `closed_response_channel_is_a_typed_disconnect`, `response_timeout_is_distinct_from_disconnect` | `parallel/tests.rs` | async + multi_threaded |
| `job_ends_when_the_connection_stops`: after a user stop and after a server close, the notification job ends and releases the handler (strong count 1, weak count 0) within 2 s | `connection/notification_job.rs` | async + multi_threaded |
| `start_without_a_runtime_is_an_error`: starting the job on a plain thread is `InvalidState`, not a panic, and the job can still be started afterwards | `connection/notification_job.rs` | async |
| `handler_with_a_job_is_freed_when_dropped`: a handler with a running job is freed once the user drops it (`Weak::upgrade` fails within 2 s) | `connection/notification_job.rs` | all three (`single_threaded` starts no job) |
| `calls_without_credits_fail_when_the_connection_stops`: with the only credit taken, a waiting call and a later one fail within 2 s with the violation or `ConnectionStopped`, after a violation, a server close and `close()`; `close()` returns | `connection.rs` | all three |
| `unsent_request_returns_its_credit_and_message_id`, `failed_receive_returns_only_granted_credits`: the table in [Credits when a call fails](#credits-when-a-call-fails) | `connection.rs` | all three |
| `notifications_are_delivered_and_dont_stall_receive`: notifications reach the session, and more than the async channel holds don't stall the receive loop | `connection.rs` | async + multi_threaded |
| `pauses_keep_message_framing`, `shutdown_wakes_a_blocked_read`, `io_error_kinds_map_to_explicit_errors`, `read_timeout_needs_a_configured_timeout` (sync), `shutdown_handle_wakes_a_blocked_read_and_write` | `crates/smb-transport/src/tcp/transport.rs` | transport sync / async |
| `transport_errors_convert_to_one_error_per_condition`, `io_adapters_preserve_categories_and_typed_causes` | `crates/smb/src/error.rs` | all |
| `SmbTcpMessageHeader` binrw round-trip | `crates/smb-transport/src/tcp/msg.rs:19-30` | transport |
| QUIC fingerprint handshake against a loopback `quinn` server | `crates/smb-transport/tests/quic_fingerprint.rs` | transport `quic` |

For worker-level unit tests, `base::tests::worker_for_test(sender)` builds a
worker with no backend, and `base::tests::backend(worker)` returns its
backend, whose test-only `loops_finished()` reports whether both loops
ended. `connection/worker/tests.rs` has `echo_response(msg_id)`,
which builds a plain SMB2 ECHO response that the transformer accepts,
`serve(script)`, a loopback server that runs a script of `Step`s (write
bytes, pause, wait for client data; it closes at the end, with RST if the
client sent data it never read), `start_worker(addr)`, and `spawn!` and
`finish`, which run a call in a task or thread and fail the test if it takes
longer than `LIMIT` (2 s; the tests use them for `stop()`, for reported
violations and for waiting requests), so a hang fails instead of stalling
the run.

### No mock transport exists

The loopback-TCP approach below is the one the current tests use.

No test double implements `SmbTransport`, `SmbTransportRead`, or
`SmbTransportWrite` (the only impls are TCP, NetBIOS, QUIC, and RDMA).
Options for writing one:

- **Implement the traits in a test module.** A mock must implement
  `receive_exact` (scripted chunks, injecting `WouldBlock`/`TimedOut` errors
  or `NotConnected`), `send_raw`, `split`, `connect`, `default_port`,
  `remote_address`, `shutdown_handle`, and in sync mode `set_read_timeout`. Because `receive()`
  and `send()` are provided methods built on these, a mock that returns
  `WouldBlock` in the middle of the body reproduces #207 directly against
  `SmbTransportRead::receive()`. Write the impl once with `async fn` and
  `#[maybe_async::maybe_async]` on the `impl` block, as the real transports
  do.
- **Loopback TCP.** `std::net::TcpListener` / `tokio::net::TcpListener` on
  `127.0.0.1:0`, with `TcpTransport::new(..)` + `connect`. For #207, the
  server pauses in the middle of a message (see `serve` in
  `connection/worker/tests.rs`).
- **Driving the worker.** `<WorkerImpl as Worker>::start(Box::new(mock), timeout)`
  starts the real loops. The receive path needs bytes that
  `Transformer::transform_incoming` accepts. A plain (unsigned,
  unencrypted) SMB2 response serialized from `smb-msg` types works before
  `negotaite_complete`. For #208, have the mock's write half return
  `NotConnected`, call `send()` to make the send loop exit, then call
  `stop()` and assert it does not panic. For fast-fail, have the read half
  return `NotConnected`, then call `receive_next` with a long timeout and
  assert `ConnectionStopped` comes back quickly.
- **Full stack.** `Connection::from_transport(Box<dyn SmbTransport>, ...)`
  (`connection.rs:160`) accepts any transport. This needs a scripted
  NEGOTIATE exchange.

### Integration tests (need a Samba server)

`crates/smb/tests/*.rs` (for example `closes.rs`, which covers
client/connection/session/tree close followed by expected errors, and
`security.rs`, which corrupts a signed response through a proxy, and
`cancellation.rs`, which drops creates, reads and writes in `async`). Start
`docker compose up -d tests` (it publishes ports 445/139) and set
`SMB_RUST_TESTS_SERVER` if you don't use `127.0.0.1`. See
`crates/smb/tests/README.md`. They use
`#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test(flavor = "multi_thread")))]`
and `#[serial]`.

### Commands

Unit tests only (`--lib`, no server), one mode per run.

```sh
cargo test -p smb --no-default-features --features async --lib
cargo test -p smb --no-default-features --features multi_threaded --lib
cargo test -p smb --no-default-features --features single_threaded --lib
# narrow to the worker:  ... --lib connection::worker
# transport crate:
cargo test -p smb-transport --lib                                                    # async (default)
cargo test -p smb-transport --no-default-features --features is_sync,netbios-transport --lib
```

Full CI-equivalent run (needs Samba; see `.github/workflows/build.yml`):

```sh
cargo test --no-default-features --features "<async|multi_threaded|single_threaded>,sign,encrypt,compress,kerberos,posix,std-fs-impls,netbios-transport" -- --nocapture
```
