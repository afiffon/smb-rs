use super::*;

/// Creates a new session.
pub(crate) struct SmbSessionNew;

#[maybe_async(AFIT)]
impl SessionSetupProperties for SmbSessionNew {
    const BINDING: bool = false;

    async fn error_cleanup<C>(setup: &mut SessionSetup<Self, C>) -> crate::Result<()>
    where
        C: SspiContext,
    {
        let Some(session) = setup.session_state.as_ref() else {
            log::trace!("No session to cleanup in setup.");
            return Ok(());
        };

        log::trace!("Invalidating session before cleanup.");
        {
            let session_lock = session.read().await?;
            session_lock.session.write().await?.invalidate();
        }

        setup.unregister_session().await
    }

    async fn on_session_key_exchanged<C>(setup: &mut SessionSetup<Self, C>) -> crate::Result<()>
    where
        C: SspiContext,
    {
        // Only on new sessions we need to initialize the session state with the keys.
        log::trace!("Session keys exchanged. Setting up session state.");
        setup
            .session_state
            .as_ref()
            .expect("complete_setup ensures there is a session")
            .read()
            .await?
            .session
            .write()
            .await?
            .setup(
                &setup.session_key()?,
                &setup.preauth_hash_value(),
                &setup.conn_info,
            )
    }

    async fn on_setup_success<C>(setup: &mut SessionSetup<Self, C>) -> crate::Result<()>
    where
        C: SspiContext,
    {
        log::trace!("Session setup successful");
        let result = setup
            .session_state
            .as_ref()
            .expect("complete_setup ensures there is a session")
            .read()
            .await?;
        let mut session = result.session.write().await?;
        let flags = setup
            .flags
            .expect("complete_setup sets flags before setup succeeds");
        session.ready(flags, &setup.conn_info)
    }

    async fn init_session<C>(
        _setup: &SessionSetup<Self, C>,
        session_id: u64,
    ) -> crate::Result<Arc<RwLock<SessionInfo>>>
    where
        C: SspiContext,
    {
        let session_info = SessionInfo::new(session_id);
        let session_info = Arc::new(RwLock::new(session_info));

        Ok(session_info)
    }
}
