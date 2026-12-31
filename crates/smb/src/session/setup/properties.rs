use super::*;

/// What differs between the kinds of session setup.
#[maybe_async(AFIT)]
pub(crate) trait SessionSetupProperties: Sized {
    /// Whether this binds a new channel to an existing session.
    const BINDING: bool;

    /// This function is called when setup error is encountered, to perform any necessary cleanup.
    async fn error_cleanup<C>(setup: &mut SessionSetup<Self, C>) -> crate::Result<()>
    where
        C: SspiContext;

    fn _make_default_request(buffer: Vec<u8>, conn_info: &ConnectionInfo) -> OutgoingMessage {
        let dfs = conn_info.negotiation.caps.dfs();
        let security_mode = conn_info
            .config
            .signing_mode
            .session_setup_security_mode(conn_info.can_sign());
        OutgoingMessage::new(
            SessionSetupRequest::new(
                buffer,
                security_mode,
                SetupRequestFlags::new(),
                NegotiateCapabilities::new().with_dfs(dfs),
            )
            .into(),
        )
        .with_return_raw_data(true)
        // The preauthentication hash covers the request as the server sees it, decompressed.
        .with_compress(false)
    }

    async fn make_request<C>(
        _setup: &mut SessionSetup<Self, C>,
        buffer: Vec<u8>,
    ) -> crate::Result<OutgoingMessage>
    where
        C: SspiContext,
    {
        Ok(Self::_make_default_request(buffer, _setup.conn_info()))
    }

    async fn init_session<C>(
        _setup: &'_ SessionSetup<Self, C>,
        _session_id: u64,
    ) -> crate::Result<Arc<RwLock<SessionInfo>>>
    where
        C: SspiContext;

    async fn on_session_key_exchanged<C>(_setup: &mut SessionSetup<Self, C>) -> crate::Result<()>
    where
        C: SspiContext,
    {
        // Default implementation does nothing.
        Ok(())
    }

    async fn on_setup_success<C>(_setup: &mut SessionSetup<Self, C>) -> crate::Result<()>
    where
        C: SspiContext;
}
