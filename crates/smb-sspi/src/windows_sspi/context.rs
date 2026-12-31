use super::{NativeCredentials, security_context::SecurityContext};
use crate::{Error, ExchangeConfig, Result, SspiContext, Step, package_list::PackageList};
use maybe_async::maybe_async;

/// NTLM or Kerberos, negotiated through SPNEGO, using Windows' own SSPI.
pub struct WindowsContext {
    /// Taken while a step runs, and lost if the step is cancelled.
    context: Option<SecurityContext>,
    /// The token of the server's NEGOTIATE response, until the first step uses it.
    ///
    /// MS-SMB2 3.2.4.2.3 allows to ignore it, but then Windows sends NTLM outside SPNEGO when it
    /// can't use Kerberos, as for an IP address, and nothing verifies the server.
    negotiate_token: Vec<u8>,
}

impl WindowsContext {
    pub(crate) fn new(credentials: &NativeCredentials, config: &ExchangeConfig) -> Result<Self> {
        let packages = PackageList::new(&config.methods, true)?;
        log::debug!("Authenticating with Windows' SSPI, using {packages:?}.");
        Ok(Self {
            context: Some(SecurityContext::new(
                credentials,
                packages,
                &config.server_name,
            )?),
            negotiate_token: config.negotiate_token.clone(),
        })
    }
}

#[maybe_async(AFIT)]
impl SspiContext for WindowsContext {
    async fn step(&mut self, token: &[u8]) -> Result<Step> {
        let mut context = self.context.take().ok_or(Error::AlreadyEnded)?;
        let token = if token.is_empty() {
            std::mem::take(&mut self.negotiate_token)
        } else {
            token.to_vec()
        };

        // Windows may contact a domain controller, and has no asynchronous API for user mode.
        #[cfg(feature = "async")]
        let (context, result) = tokio::task::spawn_blocking(move || {
            let result = context.step(&token);
            (context, result)
        })
        .await
        .map_err(|e| Error::sspi(sspi::ErrorKind::InternalError, e.to_string()))?;
        #[cfg(not(feature = "async"))]
        let result = context.step(&token);

        let step = result?;
        self.context = Some(context);
        Ok(step)
    }
}
