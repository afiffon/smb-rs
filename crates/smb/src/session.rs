//! Session logic module.
//!
//! This module contains the session setup logic, as well as the session message handling,
//! including encryption and signing of messages.

use crate::UncPath;
use crate::connection::SigningMode;
use crate::connection::connection_info::ConnectionInfo;
use crate::connection::preauth_hash::{PreauthHashState, PreauthHashValue};
use crate::connection::worker::Worker;
use crate::error::BindRejection;
use crate::{
    Error, SecurityPolicyError, SecurityViolation,
    connection::ConnectionMessageHandler,
    crypto::KeyToDerive,
    msg_handler::{
        HandlerReference, IncomingMessage, MessageHandler, OutgoingMessage, ReceiveOptions,
        SendMessageResult, UNSOLICITED_MESSAGE_ID,
    },
    sync_helpers::*,
    tree::Tree,
};
use smb_msg::{Command, Notification, RequestContent, ResponseContent, Status, session_setup::*};
use smb_transport::IoVec;
use std::collections::HashMap;
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicU32};

mod authenticator;
mod channel;
mod encryptor_decryptor;
mod setup;
mod signer;
#[cfg(feature = "kerberos")]
mod sspi_network_client;
mod state;

pub use channel::*;
pub use encryptor_decryptor::{MessageDecryptor, MessageEncryptor};

pub use signer::MessageSigner;
pub use state::{ChannelInfo, SessionInfo};

use setup::*;

pub struct Session {
    primary_channel: Channel,
    alt_channels: RwLock<HashMap<u32, Channel>>,
    channel_counter: AtomicU32,

    // Message handler for this session.
    session_handler: HandlerReference<SessionMessageHandler>,
}

#[maybe_async]
impl Session {
    /// Sets up a new session on the specified connection.
    /// This method is crate-internal; Use [`Connection::authenticate`] to create a new session.
    ///
    /// [Session::bind] may be used instead, to bind an existing session to a new connection.
    pub(crate) async fn create(
        identity: sspi::AuthIdentity,
        upstream: &ChannelUpstream,
        conn_info: &Arc<ConnectionInfo>,
    ) -> crate::Result<Session> {
        const FIRST_CHANNEL_ID: u32 = 0;

        let setup_result = SessionSetup::<SmbSessionNew>::new(
            identity,
            upstream,
            conn_info,
            FIRST_CHANNEL_ID,
            None,
        )
        .await?;

        let primary_channel = Self::_common_setup(setup_result).await?;

        let handler =
            HandlerReference::new(SessionMessageHandler::new(primary_channel.handler.clone()));

        Ok(Session {
            session_handler: handler,
            primary_channel,
            alt_channels: Default::default(),
            channel_counter: AtomicU32::new(FIRST_CHANNEL_ID + 1),
        })
    }

    /// Binds an existing session to a new connection.
    ///
    /// Returns the channel ID (in the scope of the current session) of the newly created channel.
    pub(crate) async fn bind(
        &self,
        identity: sspi::AuthIdentity,
        handler: &HandlerReference<ConnectionMessageHandler>,
        conn_info: &Arc<ConnectionInfo>,
    ) -> crate::Result<u32> {
        // The server fails a binding on these (MS-SMB2 3.3.5.5).
        let session_dialect = self.conn_info.negotiation.dialect_rev;
        if session_dialect != conn_info.negotiation.dialect_rev {
            return Err(Error::SessionBindRejected(BindRejection::DialectMismatch {
                session: session_dialect,
                connection: conn_info.negotiation.dialect_rev,
            }));
        }
        if self.conn_info.client_guid != conn_info.client_guid {
            return Err(Error::SessionBindRejected(
                BindRejection::ClientGuidMismatch {
                    session: self.conn_info.client_guid,
                    connection: conn_info.client_guid,
                },
            ));
        }
        // A channel binds only to the session's own server. A 3.x client disconnects a
        // connection whose ServerGuid differs from the one known for that server
        // (MS-SMB2 3.2.5.2). The GUID is not a secure identifier (MS-SMB2 2.2.4): the
        // signed binding exchange is what proves the server has the session key. Under
        // `minimal-security-checks` the client skips this check.
        if self.conn_info.negotiation.server_guid != conn_info.negotiation.server_guid {
            if cfg!(feature = "minimal-security-checks") {
                log::warn!(
                    "Binding to a connection whose server GUID {} differs from the session's {}",
                    conn_info.negotiation.server_guid,
                    self.conn_info.negotiation.server_guid
                );
            } else {
                return Err(Error::SessionBindRejected(
                    BindRejection::ServerGuidMismatch {
                        session: self.conn_info.negotiation.server_guid,
                        connection: conn_info.negotiation.server_guid,
                    },
                ));
            }
        }
        // A binding request is always signed; `SigningMode::Disabled` never signs it.
        if conn_info.config.signing_mode == SigningMode::Disabled {
            return Err(SecurityPolicyError::BindingRequiresSigning.into());
        }

        {
            let primary_session_state = self.handler.session_state().read().await?;
            let session = primary_session_state.session.read().await?;
            if !session.is_ready() {
                return Err(Error::InvalidState(
                    "Cannot bind session that is not ready.".to_string(),
                ));
            }
            if session.is_guest_or_null()? {
                return Err(Error::SessionBindRejected(
                    BindRejection::GuestOrAnonymousSession,
                ));
            }
        }

        let new_channel_id = self
            .channel_counter
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);

        let setup_result = SessionSetup::<SmbSessionBind>::new(
            identity,
            handler,
            conn_info,
            new_channel_id,
            Some(self.handler.session_state()),
        )
        .await?;

        let channel = Self::_common_setup(setup_result).await?;
        let channel_handler = channel.handler.clone();

        self.alt_channels
            .write()
            .await?
            .insert(new_channel_id, channel);

        self.session_handler
            .channel_handlers
            .write()
            .await?
            .insert(new_channel_id, channel_handler);

        Ok(new_channel_id)
    }

    async fn _common_setup<T>(mut session_setup: SessionSetup<T>) -> crate::Result<Channel>
    where
        T: SessionSetupProperties,
    {
        let setup_result = session_setup.setup().await?;

        {
            let session = setup_result.read().await?;
            let session = session.session.read().await?;
            log::debug!("Session setup complete.");
            if session.is_guest_or_null()? {
                log::debug!("Session is guest/anonymous.");
            }
        };

        let channel = Channel::new(
            session_setup.upstream(),
            session_setup.conn_info(),
            &setup_result,
        )
        .await?;

        Ok(channel)
    }

    /// Connects to the specified tree on the current session.
    /// ## Arguments
    /// * `name` - The name of the tree to connect to.
    pub async fn tree_connect(&self, name: &UncPath) -> crate::Result<Tree> {
        let name = name.clone().with_no_path().to_string();
        let tree = Tree::connect(&name, &self.session_handler, &self.conn_info).await?;
        Ok(tree)
    }

    /// Logs off the session.
    ///
    /// Any resources held by the session will be released,
    /// and any [`Tree`] objects and their resources will be unusable.
    pub async fn logoff(&self) -> crate::Result<()> {
        self.session_handler.logoff().await
    }
}

impl Deref for Session {
    type Target = Channel;

    fn deref(&self) -> &Self::Target {
        &self.primary_channel
    }
}

#[derive(Clone)]
pub struct SessionAndChannel {
    pub session_id: u64,

    pub session: Arc<RwLock<SessionInfo>>,
    pub channel: Option<ChannelInfo>,
}

impl SessionAndChannel {
    pub fn new(session_id: u64, session: Arc<RwLock<SessionInfo>>) -> Self {
        Self {
            session_id,
            session,
            channel: None,
        }
    }

    pub fn set_channel(&mut self, channel: ChannelInfo) {
        self.channel = Some(channel);
    }
}

pub(crate) struct SessionMessageHandler {
    session_id: u64,
    // this is used to speed up access to the primary channel handler.
    primary_channel_id: u32,
    primary_channel: HandlerReference<ChannelMessageHandler>,

    channel_handlers: RwLock<HashMap<u32, HandlerReference<ChannelMessageHandler>>>,

    dropping: AtomicBool,
}

#[maybe_async(AFIT)]
impl SessionMessageHandler {
    /// The session's state, shared by all of its channels.
    pub(crate) fn session_state(&self) -> &Arc<RwLock<SessionAndChannel>> {
        self.primary_channel.session_state()
    }

    pub fn new(primary_channel: HandlerReference<ChannelMessageHandler>) -> Self {
        let session_id = primary_channel.session_id();
        let primary_channel_id = primary_channel.channel_id();
        Self {
            session_id,
            primary_channel_id,
            primary_channel: primary_channel.clone(),
            channel_handlers: RwLock::new(HashMap::from([(primary_channel_id, primary_channel)])),
            dropping: AtomicBool::new(false),
        }
    }

    /// Logs off the session. Once this succeeds, later calls do nothing; after a
    /// failure, the session stays as it was and a later call tries again.
    pub async fn logoff(&self) -> crate::Result<()> {
        if self.dropping.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(());
        }

        {
            let state = self.primary_channel.session_state().read().await?;
            let state = state.session.read().await?;
            if !state.is_ready() {
                log::trace!("Session not ready, or logged-off already, skipping logoff.");
                self.dropping
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                return Ok(());
            }
        }

        log::debug!("Logging off session.");

        let _response = self.send_recv(LogoffRequest {}.into()).await?;
        self.dropping
            .store(true, std::sync::atomic::Ordering::SeqCst);

        // This also invalidates the session object.
        log::info!("Session logged off.");
        self.primary_channel
            .session_state()
            .read()
            .await?
            .session
            .write()
            .await?
            .invalidate();

        Ok(())
    }

    /// Logs off the session and invalidates it.
    ///
    /// # Notes
    /// This method waits for the logoff response to be received from the server.
    /// It is used when dropping the session.
    #[cfg(feature = "async")]
    async fn logoff_async(&self) {
        self.logoff().await.unwrap_or_else(|e| {
            log::error!("Failed to logoff: {e}");
        });
    }

    #[inline]
    async fn _with_channel<T: WithChannel>(
        &self,
        channel_id: Option<u32>,
        t: T,
    ) -> crate::Result<T::Result> {
        let channel_id = match channel_id {
            Some(id) if id != self.primary_channel_id => id,
            _ => return t.work(&self.primary_channel).await,
        };

        let handlers = self.channel_handlers.read().await?;
        if let Some(handler) = handlers.get(&channel_id) {
            t.work(handler).await
        } else {
            Err(Error::ChannelNotFound(self.session_id, channel_id))
        }
    }
}

#[maybe_async(AFIT)]
impl MessageHandler for SessionMessageHandler {
    async fn sendo(&self, msg: OutgoingMessage) -> crate::Result<SendMessageResult> {
        self._with_channel(msg.channel_id, SendoWithChannel(msg))
            .await
    }

    async fn recvo(&self, options: ReceiveOptions<'_>) -> crate::Result<IncomingMessage> {
        self._with_channel(options.channel_id, RecvoWithChannel(options))
            .await
    }
}

#[maybe_async(AFIT)]
trait WithChannel {
    type Result;
    async fn work(
        self,
        href: &HandlerReference<ChannelMessageHandler>,
    ) -> crate::Result<Self::Result>;
}

struct SendoWithChannel(OutgoingMessage);
#[maybe_async(AFIT)]
impl WithChannel for SendoWithChannel {
    type Result = SendMessageResult;
    async fn work(
        self,
        href: &HandlerReference<ChannelMessageHandler>,
    ) -> crate::Result<Self::Result> {
        href.sendo(self.0).await
    }
}

struct RecvoWithChannel<'a>(ReceiveOptions<'a>);
#[maybe_async(AFIT)]
impl WithChannel for RecvoWithChannel<'_> {
    type Result = IncomingMessage;
    async fn work(
        self,
        href: &HandlerReference<ChannelMessageHandler>,
    ) -> crate::Result<Self::Result> {
        href.recvo(self.0).await
    }
}

#[cfg(not(feature = "async"))]
impl Drop for SessionMessageHandler {
    fn drop(&mut self) {
        self.logoff().unwrap_or_else(|e| {
            log::error!("Failed to logoff: {e}",);
        });
    }
}

#[cfg(feature = "async")]
impl Drop for SessionMessageHandler {
    fn drop(&mut self) {
        if self
            .dropping
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }

        let session_id = self.session_id;
        let spawned =
            crate::sync_helpers::with_current_runtime("logging off a dropped session", |runtime| {
                let primary_channel_id = self.primary_channel_id;
                let primary_channel = self.primary_channel.clone();

                runtime.spawn(async move {
                    let temp_handler = SessionMessageHandler {
                        session_id,
                        dropping: AtomicBool::new(false),
                        primary_channel_id,
                        primary_channel,
                        channel_handlers: Default::default(),
                    };
                    temp_handler.logoff_async().await;
                });
            });
        if let Err(e) = spawned {
            log::warn!("Session {session_id} was not logged off: {e}");
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::channel::tests::channel_for_test;
    use super::{Session, SessionAndChannel, SessionInfo, SessionMessageHandler};
    use crate::connection::{SigningMode, transformer::tests::conn_info};
    use crate::error::BindRejection;
    use crate::msg_handler::HandlerReference;
    use crate::sync_helpers::{Arc, RwLock};
    use crate::{Error, tree::Tree};
    use smb_dtyp::Guid;
    use std::sync::atomic::AtomicU32;

    /// A session that was never set up, on a connection with no worker, for tests that
    /// never send.
    #[maybe_async::maybe_async]
    pub(crate) async fn session_for_test(session_id: u64) -> Session {
        const FIRST_CHANNEL_ID: u32 = 1;
        let info = Arc::new(conn_info(SigningMode::Disabled));
        let session_info = Arc::new(RwLock::new(SessionInfo::new(session_id)));
        let setup = Arc::new(RwLock::new(SessionAndChannel::new(
            session_id,
            session_info,
        )));
        let upstream = crate::connection::tests::handler_without_worker();
        let primary_channel =
            channel_for_test(FIRST_CHANNEL_ID, &upstream, &info, &setup, session_id);
        let session_handler =
            HandlerReference::new(SessionMessageHandler::new(primary_channel.handler.clone()));
        Session {
            primary_channel,
            alt_channels: Default::default(),
            channel_counter: AtomicU32::new(FIRST_CHANNEL_ID + 1),
            session_handler,
        }
    }

    /// A disk tree on `session` that is already disconnected, so dropping it sends
    /// nothing.
    pub(crate) fn tree_on_session_for_test(session: &Session) -> Tree {
        crate::tree::tests::disconnected_tree_for_test(
            &session.session_handler,
            &session.primary_channel.conn_info,
        )
    }

    /// A channel is bound only to a connection to the session's own server, as its
    /// ServerGuid identifies it. The check comes before anything is sent. Under
    /// `minimal-security-checks` the client skips it, so the bind fails later instead.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn bind_rejects_another_server_guid() {
        let session = session_for_test(1).await;
        let mut other = conn_info(SigningMode::Disabled);
        other.negotiation.server_guid = Guid::MAX;
        let identity = sspi::AuthIdentity {
            username: sspi::Username::parse("user").unwrap(),
            password: "password".to_string().into(),
        };

        let result = session
            .bind(
                identity,
                &crate::connection::tests::handler_without_worker(),
                &Arc::new(other),
            )
            .await;

        let guid_mismatch = matches!(
            result,
            Err(Error::SessionBindRejected(
                BindRejection::ServerGuidMismatch { .. }
            ))
        );
        assert_eq!(
            guid_mismatch,
            !cfg!(feature = "minimal-security-checks"),
            "{result:?}"
        );
    }
}

#[cfg(test)]
mod logoff_tests {
    use super::{ChannelMessageHandler, SessionMessageHandler};
    use crate::{
        connection::transformer::tests::{conn_info, ready_session},
        msg_handler::HandlerReference,
    };
    use smb_msg::SessionFlags;

    /// A failed LOGOFF leaves the session as it was, so a retry fails again instead of
    /// reporting success for a session that is still logged on.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn test_logoff_failure_is_not_remembered() {
        let info = conn_info(crate::connection::SigningMode::Disabled);
        let setup = ready_session(1, SessionFlags::new(), &info);
        // No worker: the LOGOFF can't be sent.
        let connection = crate::connection::tests::handler_without_worker();
        let channel = ChannelMessageHandler::make_for_setup(&setup, &connection, false)
            .await
            .expect("session info is readable");
        let session = SessionMessageHandler::new(HandlerReference::new(channel));

        let first = session.logoff().await;
        assert!(first.is_err(), "logoff without a connection must fail");
        let retry = session.logoff().await;
        assert!(retry.is_err(), "a retry must try again, got {retry:?}");
    }
}
