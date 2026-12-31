use crate::SecurityViolation;
use crate::connection::credits::Credits;
use crate::connection::transformer::Transformer;
use crate::connection::worker::{StopReason, StopState, Worker};
use crate::msg_handler::{ReceiveOptions, UNSOLICITED_MESSAGE_ID};
use crate::sync_helpers::*;
use maybe_async::*;
use smb_msg::ResponseContent;
use smb_transport::{IoVec, SmbTransport, SmbTransportWrite, TransportError};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use std::{
    collections::HashMap,
    sync::{Arc, PoisonError},
};

use crate::{
    Error,
    msg_handler::{IncomingMessage, OutgoingMessage, SendMessageResult},
};

use super::backend_trait::MultiWorkerBackend;

/// SMB2 base parallel transport worker (multi-threaded or async).
///
/// This struct is responsible for handling the transport to the server,
/// sending messages from SMB2 messages, and redirecting correct messages when received,
/// if using async, to the correct pending task.
/// One-per transport connection, hence takes ownership of the [SmbTransport] on [ParallelWorker::start].
pub struct ParallelWorker<BackendImplT>
where
    BackendImplT: MultiWorkerBackend + std::fmt::Debug,
    BackendImplT::AwaitingNotifier: std::fmt::Debug,
{
    /// The state of the worker, regarding messages to be received.
    /// See [`WorkerAwaitState`] for more details.
    ///
    /// A `std` mutex in every mode, never held across an `await`, so that
    /// [`InFlightRequest`]'s drop can lock it.
    pub(crate) state: Arc<std::sync::Mutex<WorkerAwaitState<BackendImplT>>>,

    /// The backend implementation of the worker -
    /// multi-threaded or async, depending on the crate configuration.
    pub(super) backend_impl: Mutex<Option<Arc<BackendImplT>>>,

    transformer: Transformer,

    credits: Credits,

    /// The notification job's channel, for messages that the server sends with no associated
    /// message ID (message id -1: oplock break, server to client notification). Dropped when
    /// the connection stops, which ends the job.
    ///
    /// A `std` mutex in every mode: it is never held across an `.await`.
    notify_messages_channel: std::sync::Mutex<Option<mpsc::Sender<IncomingMessage>>>,

    /// The channel that is being used to pass on messages that are being sent to the server,
    /// from user threads to the worker send thread.
    pub(crate) sender: mpsc::Sender<BackendImplT::SendMessage>,

    /// Whether the connection stopped, and why.
    stop_state: StopState,
    /// The current timeout configured for the worker.
    timeout: AtomicU64,
}

/// Holds state for the worker, regarding messages to be received:
/// - in_flight: requests whose caller may still want the response.
/// - awaiting: tasks that are waiting for a specific message ID.
/// - pending: messages that are waiting to be receive()-d.
#[derive(Debug)]
pub struct WorkerAwaitState<T>
where
    T: MultiWorkerBackend,
    T::AwaitingNotifier: std::fmt::Debug,
{
    /// The message IDs of requests whose caller hasn't finished or given up, with the
    /// session ID each was sent on. A response to any other ID is dropped when it arrives.
    pub in_flight: HashMap<u64, u64>,
    /// Stores the awaiting tasks that are waiting for a specific message ID.
    pub awaiting: HashMap<u64, T::AwaitingNotifier>,
    /// Stores the pending messages, waiting to be receive()-d.
    pub pending: HashMap<u64, crate::Result<IncomingMessage>>,
}

impl<T> WorkerAwaitState<T>
where
    T: MultiWorkerBackend,
    T::AwaitingNotifier: std::fmt::Debug,
{
    fn new() -> Self {
        Self {
            in_flight: HashMap::new(),
            awaiting: HashMap::new(),
            pending: HashMap::new(),
        }
    }
}

/// Keeps a request in [`WorkerAwaitState::in_flight`]. Dropping it, when the caller got its
/// final response, failed or was itself dropped, forgets the request, so nothing is kept for
/// a response that nobody will ask for.
struct InFlightRequest<T>
where
    T: MultiWorkerBackend,
    T::AwaitingNotifier: std::fmt::Debug,
{
    state: Arc<std::sync::Mutex<WorkerAwaitState<T>>>,
    msg_id: u64,
}

impl<T> InFlightRequest<T>
where
    T: MultiWorkerBackend,
    T::AwaitingNotifier: std::fmt::Debug,
{
    fn new(
        state: &Arc<std::sync::Mutex<WorkerAwaitState<T>>>,
        msg_id: u64,
        session_id: u64,
    ) -> crate::Result<Self> {
        state.lock()?.in_flight.insert(msg_id, session_id);
        Ok(Self {
            state: Arc::clone(state),
            msg_id,
        })
    }
}

impl<T> Drop for InFlightRequest<T>
where
    T: MultiWorkerBackend,
    T::AwaitingNotifier: std::fmt::Debug,
{
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.in_flight.remove(&self.msg_id);
        state.awaiting.remove(&self.msg_id);
        state.pending.remove(&self.msg_id);
    }
}

#[maybe_async(AFIT)]
impl<T> ParallelWorker<T>
where
    T: MultiWorkerBackend + std::fmt::Debug,
    T::AwaitingNotifier: std::fmt::Debug,
{
    /// Returns whether the worker is stopped.
    pub fn stopped(&self) -> bool {
        self.stop_state.is_stopped()
    }

    /// Whether the connection stopped, and why.
    pub(crate) fn stop_state(&self) -> &StopState {
        &self.stop_state
    }

    /// This is a function that should be used by multi worker implementations (async/mtd),
    /// after gettting a messages from the server, this function processes it and
    /// notifies the awaiting tasks.
    pub(crate) async fn incoming_data_callback(
        self: &Arc<Self>,
        message: Result<Vec<u8>, TransportError>,
    ) -> crate::Result<()> {
        log::trace!("Received message from server.");
        let message = message?;

        // Tranform the message and verify it.
        let (msg, msg_id) = match self.transformer.transform_incoming(message).await {
            Ok(msg) => {
                let msg_id = msg.message.header.message_id;
                (Ok(msg), msg_id)
            }
            // End the receive loop as if the server had closed the connection. Its cleanup
            // fails every waiter, including the one for this message, with the violation.
            Err(Error::SecurityViolation(violation)) if violation.should_disconnect() => {
                self.stop_state
                    .stop(StopReason::SecurityViolation(violation));
                return Err(Error::ConnectionStopped);
            }
            // Fail only the request this message answers (for an invalid signature,
            // MS-SMB2 3.2.5.1.3: discard it).
            Err(e) => match e.associated_msg_id() {
                Some(msg_id) => (Err(e), msg_id),
                None => {
                    log::error!("Failed to transform message: {e:?}");
                    return Err(e);
                }
            },
        };

        // Only unsolicited messages, OPLOCK_BREAK or SERVER_TO_CLIENT_NOTIFICATION,
        // use this message ID.
        if msg_id == UNSOLICITED_MESSAGE_ID {
            // Nothing's waiting, so if there was an error, return it --
            // no need to notify anyone else.
            let msg = msg?;

            // Server-to-client commands check.
            // allow only oplock break and server to client notification.
            if !matches!(
                msg.message.content,
                ResponseContent::OplockBreakNotify(_)
                    | ResponseContent::ServerToClientNotification(_)
            ) {
                return Err(Error::MessageProcessingError(
                    "Received notification message, but not an OPLOCK_BREAK or SERVER_TO_CLIENT_NOTIFICATION.".to_string(),
                ));
            }

            // Clone the sender, so the lock isn't held while the send waits for room.
            let s2c_channel = self
                .notify_messages_channel
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if let Some(s2c_channel) = s2c_channel {
                log::trace!("Sending notification message to notify channel.");
                s2c_channel.send(msg).await.map_err(|_| {
                    Error::MessageProcessingError(
                        "Failed to send notification message to notify channel.".to_string(),
                    )
                })?;
            } else if self.stopped() {
                log::debug!("Connection stopped; dropping a notification message.");
            } else {
                log::warn!("Received notification message, but no notify channel is set.");
            }
            return Ok(());
        }

        if let Ok(msg) = &msg {
            self.credits.response_received(&msg.message.header);
        }

        // Update the state: If awaited, wake up the task. Else, store it if it may still be.
        let mut state = self.state.lock()?;
        let message_waiter = state.awaiting.remove(&msg_id);
        match message_waiter {
            Some(tx) => {
                log::trace!("Waking up awaiting task for key {msg_id}.");
                T::send_notify(tx, msg)?;
            }
            None if !state.in_flight.contains_key(&msg_id) => {
                log::debug!("Dropping a response nobody waits for: {msg_id}.");
            }
            None => {
                log::trace!("Storing message until awaited: {msg_id}.",);
                state.pending.insert(msg_id, msg);
            }
        }
        Ok(())
    }

    /// Marks the worker as stopped for `reason`, unless it already was, and fails every
    /// waiting receiver with the stopped connection's error: [`Error::ConnectionStopped`],
    /// or the [`SecurityViolation`] the connection was dropped for. Also closes the
    /// notification channel, which ends the connection's notification job.
    ///
    /// Called by [`stop`][Worker::stop] before it stops the backend, so waiters are released
    /// even if a backend thread is stuck (e.g. a send blocked on a peer that stopped reading),
    /// by [`disconnect_on`][Worker::disconnect_on], and by the backends when their receive
    /// loop exits, after which no response can arrive. All happen under the state lock, so a
    /// [`receive_next`][Worker::receive_next] call either sees the worker stopped or is woken
    /// here, and never waits for its full timeout on a dead connection.
    pub(crate) async fn stop_and_fail_waiters(&self, reason: StopReason) {
        match self.state.lock() {
            Ok(mut state) => {
                self.stop_state.stop(reason);
                for (msg_id, tx) in state.awaiting.drain() {
                    if let Err(e) = T::send_notify(tx, Err(self.stop_state.error())) {
                        log::debug!("Waiter for message {msg_id} already gone: {e}");
                    }
                }
            }
            Err(_) => {
                self.stop_state.stop(reason);
            }
        }
        // After the stop is recorded, so `start_notify_channel` either sees it or its
        // channel is closed here.
        drop(
            self.notify_messages_channel
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
    }

    /// Sets the channel that notifications are passed to, until the connection stops.
    /// Fails if the connection already stopped, or a channel is already set.
    pub fn start_notify_channel(
        self: &Arc<Self>,
        notify_channel: mpsc::Sender<IncomingMessage>,
    ) -> crate::Result<()> {
        let mut channel = self
            .notify_messages_channel
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.stopped() {
            return Err(self.stop_state.error());
        }
        if channel.is_some() {
            return Err(Error::InvalidState(
                "Notify channel is already set.".to_string(),
            ));
        }
        *channel = Some(notify_channel);
        Ok(())
    }

    /// This is a function that should be used by multi worker implementations (async/mtd),
    /// to send a message to the server.
    pub async fn outgoing_data_callback(
        self: &Arc<Self>,
        message: IoVec,
        wtransport: &mut dyn SmbTransportWrite,
    ) -> crate::Result<()> {
        wtransport.send(&message).await?;

        Ok(())
    }
}

#[maybe_async(AFIT)]
impl<T> Worker for ParallelWorker<T>
where
    T: MultiWorkerBackend + std::fmt::Debug,
    T::AwaitingNotifier: std::fmt::Debug,
{
    async fn start(
        transport: Box<dyn SmbTransport>,
        timeout: Duration,
    ) -> crate::Result<Arc<Self>> {
        // Build the worker
        let (tx, rx) = T::make_send_channel_pair();
        let credits = Credits::default();
        let worker = Arc::new(ParallelWorker::<T> {
            state: Arc::new(std::sync::Mutex::new(WorkerAwaitState::new())),
            backend_impl: Default::default(),
            transformer: Transformer::default(),
            stop_state: StopState::new(&credits),
            credits,
            notify_messages_channel: Default::default(),
            sender: tx,
            timeout: AtomicU64::new(u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX)),
        });

        worker
            .backend_impl
            .lock()
            .await?
            .replace(T::start(transport, worker.clone(), rx).await?);

        Ok(worker)
    }

    async fn stop(&self) -> crate::Result<()> {
        self.stop_and_fail_waiters(StopReason::Requested).await;
        {
            self.backend_impl
                .lock()
                .await?
                .take()
                .ok_or(Error::InvalidState(
                    "No backend present for worker.".to_string(),
                ))?
        }
        .stop()
        .await
    }

    async fn disconnect_on(&self, violation: SecurityViolation) {
        self.stop_and_fail_waiters(StopReason::SecurityViolation(violation))
            .await;
        // Close the connection as a server would: the loops then end on their own, and
        // `stop` still joins them.
        match self.backend_impl.lock().await {
            Ok(backend) => match backend.as_ref() {
                Some(backend) => backend.disconnect(),
                None => log::debug!("Worker already stopped; nothing to disconnect."),
            },
            Err(e) => log::debug!("Backend lock poisoned while disconnecting: {e}"),
        }
    }

    async fn send(&self, msg: OutgoingMessage) -> crate::Result<SendMessageResult> {
        log::trace!("ParallelWorker::send({msg:?}) called");
        if self.stopped() {
            return Err(self.stop_state.error());
        }
        let return_raw_data = msg.return_raw_data;

        let id = msg.message.header.message_id;
        let session_id = msg.message.header.session_id;
        // A CANCEL carries the ID of the request it cancels, and gets no response of its own.
        let in_flight = match msg.message.content.as_cancel() {
            Ok(_) => None,
            Err(_) => Some(InFlightRequest::new(&self.state, id, session_id)?),
        };
        let message = { self.transformer.transform_outgoing(msg).await? };

        log::trace!("Message with ID {id} is passed to the worker for sending",);

        let raw_message_copy = if return_raw_data {
            Some(message.clone())
        } else {
            None
        };

        let message = T::wrap_msg_to_send(message);

        self.sender
            .send(message)
            .await
            .map_err(|_| self.stop_state.error())?;

        let result = SendMessageResult::new(id, raw_message_copy);
        Ok(match in_flight {
            Some(in_flight) => result.with_in_flight(Box::new(in_flight)),
            None => result,
        })
    }

    async fn fail_session_requests(&self, session_id: u64) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let ended: Vec<u64> = state
            .in_flight
            .iter()
            .filter(|&(_, &request_session)| request_session == session_id)
            .map(|(&msg_id, _)| msg_id)
            .collect();
        for msg_id in ended {
            // No longer in flight: a response that arrives for it is dropped.
            state.in_flight.remove(&msg_id);
            let error = Error::InvalidState(format!("Session {session_id:#x} has ended"));
            match state.awaiting.remove(&msg_id) {
                Some(tx) => {
                    if let Err(e) = T::send_notify(tx, Err(error)) {
                        log::debug!("Waiter for message {msg_id} already gone: {e}");
                    }
                }
                // Not waiting yet: its `receive_next` returns the error.
                None => {
                    state.pending.insert(msg_id, Err(error));
                }
            }
        }
    }

    async fn receive_next<'a>(
        &self,
        options: &'a ReceiveOptions<'a>,
    ) -> crate::Result<IncomingMessage> {
        let wait_for_receive = {
            let mut state = self.state.lock()?;
            // A response that arrived before the connection stopped is still returned.
            if let Some(data) = state.pending.remove(&options.msg_id) {
                log::trace!(
                    "Message with ID {} is already received, remove from pending.",
                    options.msg_id
                );
                return data;
            }
            if self.stopped() {
                log::trace!("Connection is closed, avoid receiving.");
                return Err(self.stop_state.error());
            }

            log::trace!(
                "Message with ID {} is not received yet, insert channel and await.",
                options.msg_id
            );

            let (tx, rx) = T::make_notifier_awaiter_pair();
            state.awaiting.insert(options.msg_id, tx);
            rx
        };

        let timeout = options
            .timeout
            .unwrap_or_else(|| Duration::from_millis(self.timeout.load(Ordering::Relaxed)));
        // A waiter released by a stop already carries the error; a dropped one doesn't.
        let result = T::wait_on_waiter(wait_for_receive, timeout)
            .await
            .map_err(|e| match e {
                Error::ConnectionStopped => self.stop_state.error(),
                e => e,
            })?;

        log::trace!("Received message {result:?}");

        Ok(result)
    }

    fn transformer(&self) -> &Transformer {
        &self.transformer
    }

    fn credits(&self) -> &Credits {
        &self.credits
    }
}

impl<T> std::fmt::Debug for ParallelWorker<T>
where
    T: MultiWorkerBackend + std::fmt::Debug,
    T::AwaitingNotifier: std::fmt::Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParallelWorker")
            .field("state", &self.state)
            .field("backend", &self.backend_impl)
            .field("sender", &self.sender)
            .field("stop_state", &self.stop_state)
            .finish()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #[cfg(feature = "async")]
    use super::super::async_backend::AsyncBackend as Backend;
    use super::super::backend_trait::MultiWorkerBackend;
    #[cfg(not(feature = "async"))]
    use super::super::threading_backend::ThreadingBackend as Backend;
    use super::{ParallelWorker, WorkerAwaitState};
    use crate::{
        Error,
        connection::{
            credits::Credits,
            transformer::Transformer,
            worker::{StopState, Worker},
        },
        msg_handler::{OutgoingMessage, ReceiveOptions},
        sync_helpers::mpsc,
    };
    use std::sync::{Arc, atomic::AtomicU64};

    /// Builds a worker with no backend, for unit tests of the worker and its backends.
    pub(crate) fn worker_for_test<T>(sender: mpsc::Sender<T::SendMessage>) -> ParallelWorker<T>
    where
        T: MultiWorkerBackend + std::fmt::Debug,
        T::AwaitingNotifier: std::fmt::Debug,
    {
        let credits = Credits::default();
        ParallelWorker {
            state: Arc::new(std::sync::Mutex::new(WorkerAwaitState::new())),
            backend_impl: Default::default(),
            transformer: Transformer::default(),
            stop_state: StopState::new(&credits),
            credits,
            notify_messages_channel: Default::default(),
            sender,
            timeout: AtomicU64::new(0),
        }
    }

    /// The worker's backend, until `stop()` takes it.
    #[maybe_async::maybe_async]
    pub(crate) async fn backend<T>(worker: &ParallelWorker<T>) -> Option<Arc<T>>
    where
        T: MultiWorkerBackend + std::fmt::Debug,
        T::AwaitingNotifier: std::fmt::Debug,
    {
        worker.backend_impl.lock().await.unwrap().clone()
    }

    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn closed_send_channel_is_a_typed_disconnect() {
        let (sender, receiver) = Backend::make_send_channel_pair();
        drop(receiver);
        let worker = worker_for_test::<Backend>(sender);
        let result = worker
            .send(OutgoingMessage::new(smb_msg::EchoRequest::default().into()))
            .await;
        assert!(matches!(result, Err(Error::ConnectionStopped)));
    }

    /// A response buffered before the receive loop ended is still returned; only waits
    /// with nothing buffered fail with `ConnectionStopped`.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn buffered_response_is_returned_after_stop() {
        let (sender, _receiver) = Backend::make_send_channel_pair();
        let worker = worker_for_test::<Backend>(sender);
        // Any buffered result will do; an error is the easiest to build.
        worker
            .state
            .lock()
            .unwrap()
            .pending
            .insert(1, Err(Error::InvalidState("buffered".to_string())));
        worker
            .stop_and_fail_waiters(crate::connection::worker::StopReason::ConnectionClosed)
            .await;

        let options = |msg_id| ReceiveOptions {
            msg_id,
            ..Default::default()
        };
        let buffered = worker.receive_next(&options(1)).await;
        assert!(matches!(buffered, Err(Error::InvalidState(ref m)) if m == "buffered"));
        let missing = worker.receive_next(&options(2)).await;
        assert!(matches!(missing, Err(Error::ConnectionStopped)));
    }
    /// `stop()` releases waiters itself, before stopping the backend, so a backend thread
    /// that is stuck (here: no backend at all) cannot keep them waiting.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn stop_releases_waiters_before_stopping_the_backend() {
        let (sender, _receiver) = Backend::make_send_channel_pair();
        let worker = worker_for_test::<Backend>(sender);
        let (notifier, waiter) = Backend::make_notifier_awaiter_pair();
        worker.state.lock().unwrap().awaiting.insert(1, notifier);

        // Fails with no backend to stop, after releasing the waiter.
        let stop = worker.stop().await;
        assert!(stop.is_err());
        let result = Backend::wait_on_waiter(waiter, std::time::Duration::from_secs(5)).await;
        assert!(
            matches!(result, Err(Error::ConnectionStopped)),
            "{result:?}"
        );
    }
}
