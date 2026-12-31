use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};

use crate::{
    Error, SecurityViolation, connection::connection_info::ConnectionInfo,
    msg_handler::ReceiveOptions, session::SessionAndChannel, sync_helpers::*,
};
use smb_transport::SmbTransport;

use maybe_async::*;
use smb_msg::Status;

use crate::{
    connection::{credits::Credits, transformer::Transformer},
    msg_handler::{
        AsyncIds, IncomingMessage, OutgoingMessage, SendMessageResult, UNSOLICITED_MESSAGE_ID,
    },
};

/// SMB2 connection worker.
///
/// Each Implementation of this trait is responsible for handling the connection to the server,
/// sending messages, and redirecting correct messages when received,
/// if using async, to the correct pending task.
#[maybe_async(AFIT)]
#[allow(async_fn_in_trait)]
pub trait Worker: Sized + std::fmt::Debug {
    /// Instantiates a new connection worker.
    async fn start(transport: Box<dyn SmbTransport>, timeout: Duration)
    -> crate::Result<Arc<Self>>;
    /// Stops the worker, shutting down the connection.
    async fn stop(&self) -> crate::Result<()>;

    async fn send(&self, msg: OutgoingMessage) -> crate::Result<SendMessageResult>;

    /// Drops the connection for `violation`, without waiting for the worker's loops;
    /// [`Worker::stop`] still has to be called to release them. Pending and later calls
    /// fail with [`Error::SecurityViolation`] carrying `violation`.
    ///
    /// Called only by [`Worker::security_violation`], which decides whether a violation
    /// needs it.
    async fn disconnect_on(&self, violation: SecurityViolation);

    /// Fails every request of session `session_id` that is still waiting for its response,
    /// with [`Error::InvalidState`]: the session ended (logged off, or closed by the
    /// server), so it accepts none of them. A response that arrives for them later is
    /// dropped.
    ///
    /// `SingleWorker` has nothing to do: its one caller receives while it holds the
    /// connection, so no request of the session can be waiting meanwhile.
    async fn fail_session_requests(&self, _session_id: u64) {}

    /// Handles a [`SecurityViolation`] found above the worker, in a session (for example an
    /// unsigned message on a session that requires signing), and returns the error for the
    /// caller. Drops the connection first if the violation should end it (see
    /// `SecurityViolation::should_disconnect`).
    ///
    /// Violations the worker finds itself, in the transformer, don't come here: the worker
    /// ends its connection the way a server close does, recording the violation in its
    /// `StopState`.
    async fn security_violation(&self, violation: SecurityViolation) -> Error {
        if violation.should_disconnect() {
            self.disconnect_on(violation).await;
        }
        violation.into()
    }

    /// (Internal)
    ///
    /// This function is implemented to receive a single message from the server,
    /// with the specified filters.
    /// Use [`Worker::receive`] instead, if you're a user of this trait, and not an implementor.
    /// # Arguments
    /// * `msg_id` - The message ID to receive. This function will not return until the message id specified
    /// is received.
    /// # Returns
    /// * The message received from the server, matching the filters.
    ///
    /// The receive methods take `&'a ReceiveOptions<'a>`, not `&ReceiveOptions<'_>`.
    /// With two independent lifetimes, a provided method that awaits another trait method
    /// makes rustc nightly-2026-12-18 fail to prove the caller's future `Send`
    /// ("lifetime bound not satisfied", rust-lang/rust#100013), which breaks every
    /// `tokio::spawn` that receives. Callers are unaffected: `ReceiveOptions` is covariant.
    async fn receive_next<'a>(
        &self,
        options: &'a ReceiveOptions<'a>,
    ) -> crate::Result<IncomingMessage>;

    #[cfg(feature = "async")]
    async fn receive_next_cancellable<'a>(
        &self,
        options: &'a ReceiveOptions<'a>,
    ) -> crate::Result<IncomingMessage> {
        let Some(async_cancel) = options.async_cancel.as_ref() else {
            return self.receive_next(options).await;
        };
        let recv_fut = self.receive_next(options);
        tokio::select! {
            biased;
            _ = async_cancel.cancelled() => {
                Err(Error::Cancelled("receive_next"))
            }
            res = recv_fut => {
                res
            }
        }
    }

    #[cfg(not(feature = "async"))]
    async fn receive_next_cancellable<'a>(
        &self,
        options: &'a ReceiveOptions<'a>,
    ) -> crate::Result<IncomingMessage> {
        // There's no actual async cancellation, so we do our best effort.
        // If the request is already running, cancellation must be performed by sending a
        // cancel message to the server.
        if options
            .async_cancel
            .as_ref()
            .is_some_and(|c| c.load(std::sync::atomic::Ordering::SeqCst))
        {
            return Err(Error::Cancelled("receive_next"));
        }

        self.receive_next(options).await
    }

    /// Receive a message from the server.
    /// This is a user function that will wait for the message to be received.
    async fn receive<'a>(&self, options: &'a ReceiveOptions<'a>) -> crate::Result<IncomingMessage> {
        if options.msg_id == UNSOLICITED_MESSAGE_ID {
            return Err(Error::InvalidArgument(format!(
                "Message ID {UNSOLICITED_MESSAGE_ID:#x} is not valid for receive()"
            )));
        }

        let curr = self.receive_next(options).await?;

        // Not async -- return the result.
        if !curr.message.header.flags.async_command() {
            return Ok(curr);
        }

        // Handle async.
        if !options.allow_async {
            return Err(Error::InvalidArgument(
                "Async command is not allowed in this context.".to_string(),
            ));
        }

        // If not pending, that's the result, right away!
        if curr.message.header.status != Status::Pending as u32 {
            return Ok(curr);
        }

        log::debug!(
            "Received async pending message with ID {} and status {}.",
            curr.message.header.message_id,
            curr.message.header.status
        );

        let Some(async_id) = curr.message.header.async_id else {
            return Err(Error::InvalidMessage(
                "Async command flag is set, but the header has no AsyncId".to_string(),
            ));
        };

        if async_id == 0 {
            return Ok(curr);
        }

        if let Some(async_msg_ids) = &options.async_msg_ids {
            async_msg_ids.set(AsyncIds {
                msg_id: options.msg_id,
                async_id,
            });
        }

        loop {
            let msg = self.receive_next_cancellable(options).await?;

            // Check if the message is async and has the same ID.
            if !msg.message.header.flags.async_command()
                || msg.message.header.async_id != Some(async_id)
            {
                return Err(Error::InvalidArgument(format!(
                    "Received message for msgid {} with async ID {} but expected async ID {}",
                    msg.message.header.message_id,
                    msg.message
                        .header
                        .async_id
                        .map(|x| x.to_string())
                        .unwrap_or("None".to_string()),
                    async_id
                )));
            }

            // We've got a result!
            if msg.message.header.status != Status::Pending as u32 {
                return Ok(msg);
            }

            log::debug!(
                "Received another async pending message with ID {} and status {}.",
                msg.message.header.message_id,
                msg.message.header.status
            );
        }
    }

    /// Get the transformer for this worker.
    fn transformer(&self) -> &Transformer;

    /// Get the connection's credits. Implementors add the credits of every response they
    /// receive, with [`Credits::response_received`].
    fn credits(&self) -> &Credits;

    #[maybe_async]
    async fn negotaite_complete(&self, neg: &ConnectionInfo) -> crate::Result<()> {
        self.credits().negotiated(neg.negotiation.caps.large_mtu());
        self.transformer().negotiated(neg).await
    }

    #[maybe_async]
    async fn session_started(&self, info: &Arc<RwLock<SessionAndChannel>>) -> crate::Result<()> {
        self.transformer().session_started(info).await
    }

    #[maybe_async]
    async fn session_ended(&self, info: &Arc<RwLock<SessionAndChannel>>) -> crate::Result<()> {
        self.transformer().session_ended(info).await
    }
}

/// Why a worker's connection stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StopReason {
    /// The user stopped the worker ([`Worker::stop`]).
    Requested,
    /// The server closed the connection.
    ConnectionClosed,
    /// The client dropped the connection because the server broke a security rule.
    SecurityViolation(SecurityViolation),
}

/// Whether a worker's connection has stopped, and why. The first reason wins.
///
/// Each worker keeps one, so that every call failing on the stopped connection reports
/// the same error: [`Error::ConnectionStopped`], or the [`SecurityViolation`] the
/// connection was dropped for. The worker loops still end on `ConnectionStopped`; it is
/// replaced only where an error leaves the worker.
#[derive(Debug)]
pub(crate) struct StopState {
    reason: OnceLock<StopReason>,
    /// The connection's credits, closed when it stops: no response can bring credits any
    /// more, so calls waiting for them, and later ones, must fail. They get the reason from
    /// [`Self::error`].
    credits: Arc<Semaphore>,
}

impl StopState {
    pub(crate) fn new(credits: &Credits) -> Self {
        Self {
            reason: OnceLock::new(),
            credits: credits.semaphore(),
        }
    }

    /// Records why the connection stopped, unless it already had. Returns whether this call
    /// recorded it.
    pub(crate) fn stop(&self, reason: StopReason) -> bool {
        match self.reason.set(reason) {
            Ok(()) => {
                // After the reason is recorded, so a failed acquire finds it.
                self.credits.close();
                match reason {
                    StopReason::SecurityViolation(violation) => {
                        log::error!("Disconnecting: {violation}")
                    }
                    reason => log::debug!("Connection stopped: {reason:?}"),
                }
                true
            }
            Err(later) => {
                log::debug!(
                    "Connection already stopped ({:?}); also: {later:?}",
                    self.reason.get()
                );
                false
            }
        }
    }

    /// Whether the connection has stopped.
    pub(crate) fn is_stopped(&self) -> bool {
        self.reason.get().is_some()
    }

    /// The error for a call on the stopped connection.
    pub(crate) fn error(&self) -> Error {
        match self.reason.get() {
            Some(StopReason::SecurityViolation(violation)) => Error::SecurityViolation(*violation),
            _ => Error::ConnectionStopped,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{StopReason, StopState};
    use crate::{Error, SecurityViolation, connection::credits::Credits};

    /// The first reason wins, and only a violation changes the error calls get.
    #[test]
    fn stop_state_keeps_the_first_reason() {
        let violation = SecurityViolation::DecryptionFailed { session_id: 1 };
        let state = StopState::new(&Credits::default());
        assert!(!state.is_stopped());
        assert!(state.stop(StopReason::SecurityViolation(violation)));
        assert!(!state.stop(StopReason::Requested));
        assert!(state.is_stopped());
        assert!(matches!(state.error(), Error::SecurityViolation(v) if v == violation));

        for reason in [StopReason::Requested, StopReason::ConnectionClosed] {
            let state = StopState::new(&Credits::default());
            assert!(state.stop(reason));
            assert!(!state.stop(StopReason::SecurityViolation(violation)));
            assert!(
                matches!(state.error(), Error::ConnectionStopped),
                "{reason:?}"
            );
        }
    }
}
