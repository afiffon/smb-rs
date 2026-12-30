use super::*;

/// Binds a new channel to an existing session.
pub(crate) struct SmbSessionBind;

impl SmbSessionBind {
    pub(in crate::session) fn _make_binding_request(
        buffer: Vec<u8>,
        conn_info: &ConnectionInfo,
    ) -> OutgoingMessage {
        let mut request = Self::_make_default_request(buffer, conn_info);
        request
            .message
            .content
            .as_mut_sessionsetup()
            .expect("_make_default_request builds a session setup request")
            .flags
            .set_binding(true);
        // MS-SMB2 3.3.5.5: the server fails an unsigned binding request.
        request.message.header.flags.set_signed(true);
        request
    }
}

#[maybe_async(AFIT)]
impl SessionSetupProperties for SmbSessionBind {
    const BINDING: bool = true;

    async fn make_request<C>(
        _setup: &mut SessionSetup<Self, C>,
        buffer: Vec<u8>,
    ) -> crate::Result<OutgoingMessage>
    where
        C: SspiContext,
    {
        // TODO: what about DFS in previous session?
        Ok(Self::_make_binding_request(buffer, _setup.conn_info()))
    }

    async fn error_cleanup<C>(setup: &mut SessionSetup<Self, C>) -> crate::Result<()>
    where
        C: SspiContext,
    {
        setup.unregister_session().await
    }

    async fn init_session<C>(
        _setup: &SessionSetup<Self, C>,
        _session_id: u64,
    ) -> crate::Result<Arc<RwLock<SessionInfo>>>
    where
        C: SspiContext,
    {
        unreachable!(
            "a bind gets its session in SessionSetup::new, and init_session is only called without one"
        );
    }

    async fn on_setup_success<C>(setup: &mut SessionSetup<Self, C>) -> crate::Result<()>
    where
        C: SspiContext,
    {
        // MS-SMB2 3.2.5.3.3. The server never binds such a session (3.3.5.5).
        if setup
            .flags
            .is_some_and(|flags| flags.is_guest_or_null_session())
        {
            return Err(Error::SessionBindRejected(
                BindRejection::GuestOrAnonymousSession,
            ));
        }
        Ok(())
    }
}
