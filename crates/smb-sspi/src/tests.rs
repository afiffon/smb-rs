//! What every SSPI implementation must do, tested with real exchanges. Each test calls a
//! `check_*` function, which has the cases, for one implementation.

use crate::{
    AuthMethodsConfig, Authenticator, Error, ExchangeConfig, Result, SspiContext, SspiRsContext,
};
#[cfg(windows)]
use crate::{NativeCredentials, WindowsContext};
use maybe_async::maybe_async;
use secrecy::ExposeSecret;
use sspi::{
    BufferType, CredentialUse, DataRepresentation, Negotiate, NegotiateConfig, SecurityBuffer,
    SecurityStatus, ServerRequestFlags, Sspi, SspiImpl, ntlm::NtlmConfig,
};

pub(crate) fn methods(kerberos: bool, ntlm: bool) -> AuthMethodsConfig {
    AuthMethodsConfig::default()
        .with_kerberos(kerberos)
        .with_ntlm(ntlm)
}

fn sspi_rs(config: &ExchangeConfig) -> Result<SspiRsContext> {
    SspiRsContext::new(identity(), config)
}

#[cfg(windows)]
fn windows(config: &ExchangeConfig) -> Result<WindowsContext> {
    WindowsContext::new(&NativeCredentials::from_identity(&identity())?, config)
}

/// For an address, which has no Kerberos service.
pub(crate) fn config(methods: AuthMethodsConfig) -> ExchangeConfig {
    ExchangeConfig {
        methods,
        server_name: "127.0.0.1".into(),
        negotiate_token: NEGOTIATE_TOKEN.to_vec(),
        client_name: None,
    }
}

/// From a Windows server (see `smb_msg::negotiate`'s tests): it offers NTLM and NEGOEX.
pub(crate) const NEGOTIATE_TOKEN: &[u8] = &[
    0x60, 0x28, 0x6, 0x6, 0x2b, 0x6, 0x1, 0x5, 0x5, 0x2, 0xa0, 0x1e, 0x30, 0x1c, 0xa0, 0x1a, 0x30,
    0x18, 0x6, 0xa, 0x2b, 0x6, 0x1, 0x4, 0x1, 0x82, 0x37, 0x2, 0x2, 0x1e, 0x6, 0xa, 0x2b, 0x6, 0x1,
    0x4, 0x1, 0x82, 0x37, 0x2, 0x2, 0xa,
];

/// The user who runs the tests, for whom Windows gets no user name.
#[cfg(windows)]
fn windows_current_user(config: &ExchangeConfig) -> Result<WindowsContext> {
    WindowsContext::new(&NativeCredentials::current_user()?, config)
}

/// What a server that may not know the password does. The client gets the real server's tokens,
/// except for this.
#[derive(Debug, Clone, Copy)]
enum ServerToken {
    Real,
    CorruptMic,
    OmitMic,
    /// Also from the challenge, which has this `negState`. `sspi-rs` completes NTLM with that
    /// challenge, before the server can prove anything.
    OmitSupportedMech(u8),
}

/// A DER element.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let header = match len {
        0..0x80 => vec![tag, len as u8],
        0x80..0x100 => vec![tag, 0x81, len as u8],
        _ => vec![tag, 0x82, (len >> 8) as u8, len as u8],
    };
    [&header, content].concat()
}

/// A NegTokenResp (RFC 4178) with the NTLM message in `challenge`, but no supportedMech.
fn without_supported_mech(challenge: &[u8], neg_state: u8) -> Vec<u8> {
    let ntlm = challenge
        .windows(8)
        .position(|w| w == b"NTLMSSP\0")
        .unwrap();
    let state = [0xa0, 3, 0x0a, 1, neg_state];
    let token = der(0xa2, &der(0x04, &challenge[ntlm..]));
    der(0xa1, &der(0x30, &[&state[..], &token].concat()))
}

fn identity() -> sspi::AuthIdentity {
    sspi::AuthIdentity {
        username: sspi::Username::new("test_user", Some("DOMAIN")).unwrap(),
        password: "test_password".to_string().into(),
    }
}

/// An exchange of a real client with the server of `sspi-rs`, which knows the password.
/// Returns the result of the client's last step.
#[maybe_async]
async fn exchange<C: SspiContext>(
    client: &mut Authenticator<C>,
    server_token: ServerToken,
) -> Result<()> {
    let config = NegotiateConfig::new(
        Box::new(NtlmConfig::default()),
        Some("ntlm,!kerberos,!pku2u".into()),
        "server".into(),
    );
    let mut server = Negotiate::new_server(config, vec![identity()]).unwrap();
    let mut credentials = server
        .acquire_credentials_handle()
        .with_credential_use(CredentialUse::Inbound)
        .with_auth_data(&sspi::Credentials::AuthIdentity(identity()))
        .execute(&mut server)
        .unwrap();
    let mut server_step = |token: Vec<u8>| {
        let mut input = [SecurityBuffer::new(token, BufferType::Token)];
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let builder = server
            .accept_security_context()
            .with_credentials_handle(&mut credentials.credentials_handle)
            .with_context_requirements(ServerRequestFlags::empty())
            .with_target_data_representation(DataRepresentation::Native)
            .with_input(&mut input)
            .with_output(&mut output);
        let result = server
            .accept_security_context_impl(builder)
            .unwrap()
            .resolve_to_result()
            .unwrap();
        (result.status, std::mem::take(&mut output[0].buffer))
    };

    let negotiate = client.next(&[]).await?;
    assert!(!client.has_session_key());
    let (status, mut challenge) = server_step(negotiate);
    assert_eq!(status, SecurityStatus::ContinueNeeded);
    if let ServerToken::OmitSupportedMech(neg_state) = server_token {
        challenge = without_supported_mech(&challenge, neg_state);
    }
    let authenticate = client.next(&challenge).await?;
    assert!(!authenticate.is_empty() && !client.is_completed());

    let (status, mut last) = server_step(authenticate);
    assert_eq!(status, SecurityStatus::Ok);
    match server_token {
        // Its last field is the MIC.
        ServerToken::CorruptMic => *last.last_mut().unwrap() ^= 1,
        // Only negState = accept-completed.
        ServerToken::OmitMic | ServerToken::OmitSupportedMech(_) => {
            last = vec![0xa1, 7, 0x30, 5, 0xa0, 3, 0x0a, 1, 0]
        }
        ServerToken::Real => {}
    }
    let output = client.next(&last).await?;
    assert!(output.is_empty());
    if client.is_completed() {
        let key = server.query_context_session_key().unwrap().session_key;
        assert_eq!(client.session_key().unwrap().expose(), key.expose_secret());
    }
    Ok(())
}

/// The exchange completes only with the server's own MIC.
#[maybe_async]
async fn check_ntlm<C: SspiContext>(context: fn(&ExchangeConfig) -> Result<C>) {
    const ACCEPT_COMPLETED: u8 = 0;
    const ACCEPT_INCOMPLETE: u8 = 1;
    for server_token in [
        ServerToken::Real,
        ServerToken::CorruptMic,
        ServerToken::OmitMic,
        ServerToken::OmitSupportedMech(ACCEPT_COMPLETED),
        ServerToken::OmitSupportedMech(ACCEPT_INCOMPLETE),
    ] {
        let context = context(&config(methods(false, true))).unwrap();
        let mut client = Authenticator::new(context, false);
        let result = exchange(&mut client, server_token).await;
        let expected = match server_token {
            ServerToken::Real => result.is_ok() && client.is_completed(),
            ServerToken::CorruptMic | ServerToken::OmitSupportedMech(_) => {
                result.is_err() && !client.is_completed()
            }
            // `sspi-rs` waits for another token, while Windows completes without a MIC.
            ServerToken::OmitMic => !client.is_completed(),
        };
        assert!(expected, "{server_token:?}: {result:?}");
    }
}

#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn sspi_rs_ntlm() {
    check_ntlm(sspi_rs).await;
}

#[cfg(windows)]
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn windows_ntlm() {
    check_ntlm(windows).await;
}

/// `Authenticator` leaves this to SSPI: if NTLM is disabled, no NTLM message is sent, even if
/// there is no other way to log on to the server.
#[maybe_async]
async fn check_disabled_ntlm<C: SspiContext>(context: fn(&ExchangeConfig) -> Result<C>) {
    for server_name in ["127.0.0.1", "localhost", "server.invalid"] {
        for negotiate_token in [NEGOTIATE_TOKEN, &[]] {
            // Also with NTLM enabled, to see that there is a message to find.
            for ntlm in [true, false] {
                let config = ExchangeConfig {
                    server_name: server_name.into(),
                    negotiate_token: negotiate_token.to_vec(),
                    ..config(methods(!ntlm, ntlm))
                };
                let sent = match context(&config) {
                    Ok(mut context) => context.step(&[]).await.is_ok_and(|step| {
                        assert!(step.completed.is_none());
                        step.token.windows(8).any(|part| part == b"NTLMSSP\0")
                    }),
                    // Without the `kerberos` feature, sspi-rs has nothing else.
                    Err(error) => {
                        assert!(matches!(error, Error::NoMethodEnabled), "{error}");
                        false
                    }
                };
                assert_eq!(sent, ntlm, "{server_name}, {negotiate_token:02x?}");
            }
        }
    }
}

#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn sspi_rs_sends_no_disabled_ntlm() {
    check_disabled_ntlm(sspi_rs).await;
}

#[cfg(windows)]
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn windows_sends_no_disabled_ntlm() {
    check_disabled_ntlm(windows).await;
    check_disabled_ntlm(windows_current_user).await;
}
