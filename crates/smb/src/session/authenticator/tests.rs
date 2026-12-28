use super::*;
use crate::connection::{ConnectionConfig, connection_info::tests::conn_info_for_test};
use secrecy::ExposeSecret;
use sspi::{
    BufferType, CredentialUse, DataRepresentation, Negotiate, NegotiateConfig, SecurityBuffer,
    SecurityStatus, ServerRequestFlags, Sspi, SspiImpl, ntlm::NtlmConfig,
};
use std::collections::VecDeque;

/// Follows a script instead of a real mechanism.
pub(crate) struct ScriptedContext(pub VecDeque<ScriptStep>);

/// The server token that a step must be called with, and its result.
pub(crate) type ScriptStep = (&'static [u8], crate::Result<Step>);

#[maybe_async(AFIT)]
impl SspiContext for ScriptedContext {
    async fn step(&mut self, token: &[u8]) -> crate::Result<Step> {
        let (expected, result) = self.0.pop_front().expect("the script has ended");
        assert_eq!(token, expected, "unexpected server token");
        result
    }
}

const KEY: KeyToDerive = [0x33; 16];
const NTLM: &str = "NTLM";
const KERBEROS: &str = "Kerberos";

fn methods(kerberos: bool, ntlm: bool) -> AuthMethodsConfig {
    AuthMethodsConfig::default()
        .with_kerberos(kerberos)
        .with_ntlm(ntlm)
}

fn step(token: &[u8], completed: Option<&str>, session_key: Option<KeyToDerive>) -> Step {
    Step {
        token: token.to_vec(),
        completed: completed.map(String::from),
        session_key,
    }
}

fn scripted(
    steps: Vec<ScriptStep>,
    methods: AuthMethodsConfig,
    guest: bool,
) -> Authenticator<ScriptedContext> {
    Authenticator::new(ScriptedContext(steps.into()), methods, guest)
}

#[maybe_async]
async fn assert_ended<C: SspiContext>(mut authenticator: Authenticator<C>, case: &str) {
    let result = authenticator.next(b"").await;
    assert!(
        matches!(
            result,
            Err(Error::Authentication(AuthenticationError::AlreadyEnded))
        ),
        "{case}: {result:?}"
    );
}

/// If SSPI offers NTLM although it is disabled, its token is never sent.
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn ntlm_token_is_refused_if_ntlm_is_disabled() {
    for ntlm in [true, false] {
        let token = b"\x60\x0aNTLMSSP\0\x01";
        let steps = vec![(&b""[..], Ok(step(token, None, None)))];
        let mut authenticator = scripted(steps, methods(true, ntlm), false);
        let result = authenticator.next(b"").await;
        if ntlm {
            assert_eq!(result.unwrap(), token);
        } else {
            assert!(
                matches!(
                    result,
                    Err(Error::Authentication(AuthenticationError::NtlmNotAllowed))
                ),
                "{result:?}"
            );
            assert_ended(authenticator, "NTLM is disabled").await;
        }
    }
}

/// The package must be allowed, and NTLM needs the MIC of the server's last token, unless the
/// user is a guest.
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn completion_rules() {
    const MIC: &[u8] = &[0xa1, 7, 0x30, 5, 0xa3, 3, 4, 1, 0x55];
    const EMPTY_MIC: &[u8] = &[0xa1, 6, 0x30, 4, 0xa3, 2, 4, 0];
    const USER: bool = false;
    const GUEST: bool = true;
    let no_mic = || Some(AuthenticationError::MissingServerMic);
    let not_allowed = |package: &str| {
        Some(AuthenticationError::PackageNotAllowed {
            package: package.into(),
        })
    };
    #[rustfmt::skip]
    let cases = [
        // package, (kerberos, ntlm), guest, server token, output, error
        (NTLM, (true, true), USER, MIC, &b""[..], None),
        (NTLM, (false, true), USER, MIC, b"", None),
        (NTLM, (true, false), USER, MIC, b"", not_allowed(NTLM)),
        (NTLM, (true, true), USER, b"", b"", no_mic()),
        (NTLM, (true, true), USER, EMPTY_MIC, b"", no_mic()),
        (NTLM, (true, true), USER, MIC, b"output", no_mic()),
        (NTLM, (true, true), GUEST, b"", b"output", None),
        (NTLM, (true, false), GUEST, b"", b"", not_allowed(NTLM)),
        (KERBEROS, (true, true), USER, b"", b"", None),
        (KERBEROS, (true, false), USER, b"ap-rep", b"output", None),
        (KERBEROS, (false, true), USER, MIC, b"", not_allowed(KERBEROS)),
        ("pku2u", (true, true), USER, MIC, b"", not_allowed("pku2u")),
    ];
    for (package, (kerberos, ntlm), guest, server_token, output, error) in cases {
        let case = format!("{package}, {kerberos}, {ntlm}, {guest}, {server_token:02x?}");
        let steps = vec![(server_token, Ok(step(output, Some(package), Some(KEY))))];
        let mut authenticator = scripted(steps, methods(kerberos, ntlm), guest);
        let result = authenticator.next(server_token).await;
        assert_eq!(authenticator.is_completed(), error.is_none(), "{case}");
        match (result, error) {
            (Ok(token), None) => {
                assert_eq!(token, output, "{case}");
                assert_eq!(authenticator.session_key().unwrap(), KEY, "{case}");
            }
            (Err(Error::Authentication(actual)), Some(expected)) => {
                assert_eq!(actual.to_string(), expected.to_string(), "{case}");
                assert!(authenticator.session_key().is_err(), "{case}");
            }
            (result, _) => panic!("{case}: {result:?}"),
        }
        assert_ended(authenticator, &case).await;
    }
}

#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn failed_step_ends_the_exchange() {
    let steps = vec![(&b""[..], Err(Error::InvalidState("failed".into())))];
    let mut authenticator = scripted(steps, methods(true, true), false);
    let result = authenticator.next(b"").await;
    assert!(result.is_err());
    assert_ended(authenticator, "failed").await;
}

#[cfg(feature = "async")]
#[tokio::test]
async fn cancelled_step_ends_the_exchange() {
    struct Hangs;
    impl SspiContext for Hangs {
        async fn step(&mut self, _: &[u8]) -> crate::Result<Step> {
            std::future::pending().await
        }
    }
    let mut authenticator = Authenticator::new(Hangs, methods(true, true), false);
    let cancelled = futures_util::FutureExt::now_or_never(authenticator.next(b""));
    assert!(cancelled.is_none());
    assert_ended(authenticator, "cancelled").await;
}

/// The key may change until the exchange completes, so it is only available then.
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn session_key_is_available_once_completed() {
    for final_key in [Some(KEY), None] {
        let steps = vec![
            (&b""[..], Ok(step(b"negotiate", None, None))),
            (b"rep", Ok(step(b"ap-req", None, Some([0x22; 16])))),
            (b"ap-rep", Ok(step(b"", Some(KERBEROS), final_key))),
        ];
        let mut authenticator = scripted(steps, methods(true, true), false);
        for (token, has_key) in [(&b""[..], false), (b"rep", true)] {
            authenticator.next(token).await.unwrap();
            assert_eq!(authenticator.has_session_key(), has_key);
            assert!(authenticator.session_key().is_err());
        }
        authenticator.next(b"ap-rep").await.unwrap();
        assert_eq!(authenticator.session_key().ok(), final_key);
    }
}

#[test]
fn key_to_derive_is_16_bytes() {
    let bytes = [0x11; 32];
    let mut padded = [0; 16];
    padded[..5].copy_from_slice(&bytes[..5]);
    for (len, expected) in [
        (0, None),
        (5, Some(padded)),
        (16, Some([0x11; 16])),
        (32, Some([0x11; 16])),
    ] {
        assert_eq!(Step::key_to_derive(&bytes[..len]).ok(), expected, "{len}");
    }
}

/// For an address, which has no Kerberos service.
pub(super) fn info(methods: AuthMethodsConfig) -> ConnectionInfo {
    let mut info = conn_info_for_test(ConnectionConfig::default().with_auth_methods(methods));
    info.server_name = "127.0.0.1".into();
    info.negotiation.auth_buffer = NEGOTIATE_TOKEN.to_vec();
    info
}

/// From a Windows server (see `smb_msg::negotiate`'s tests): it offers NTLM and NEGOEX.
pub(super) const NEGOTIATE_TOKEN: &[u8] = &[
    0x60, 0x28, 0x6, 0x6, 0x2b, 0x6, 0x1, 0x5, 0x5, 0x2, 0xa0, 0x1e, 0x30, 0x1c, 0xa0, 0x1a, 0x30,
    0x18, 0x6, 0xa, 0x2b, 0x6, 0x1, 0x4, 0x1, 0x82, 0x37, 0x2, 0x2, 0x1e, 0x6, 0xa, 0x2b, 0x6, 0x1,
    0x4, 0x1, 0x82, 0x37, 0x2, 0x2, 0xa,
];

/// Password logons use Windows' SSPI, if it is there and supports them. Only the credentials make
/// a guest.
#[test]
fn implementation_is_chosen_by_credentials() {
    let native = cfg!(all(windows, feature = "native-auth"));
    let password = |user, password: &str| Credentials::password(user, password.into()).unwrap();
    let nt_hash = format!("{}{}", sspi::NTLM_HASH_PREFIX, "0".repeat(32));
    let build = |credentials: &Credentials, methods| {
        Authenticator::build(credentials.clone(), &info(methods))
    };
    #[rustfmt::skip]
    let cases = [
        // credentials, guest, uses Windows' SSPI
        (password("user", "password"), false, native),
        (password("user@example.com", "password"), false, native),
        (password("DOMAIN\\user", "password"), false, native),
        (password("/guest", ""), true, false),
        (password("user", &nt_hash), false, false),
        #[cfg(all(windows, feature = "native-auth"))]
        (Credentials::windows(smb_sspi_native::WindowsIdentity::CurrentUser).unwrap(), false, true),
    ];
    for (credentials, guest, native) in cases {
        let authenticator = build(&credentials, methods(false, true)).unwrap();
        assert_eq!(authenticator.guest, guest, "{credentials}");
        let sspi_rs = matches!(authenticator.context, AnyContext::SspiRs(_));
        assert_eq!(sspi_rs, !native, "{credentials}");

        // Without NTLM, sspi-rs needs a feature.
        let kerberos = build(&credentials, methods(true, false));
        let supported = native || cfg!(feature = "kerberos");
        assert_eq!(kerberos.is_ok(), supported, "{credentials}");
        assert!(
            matches!(
                build(&credentials, methods(false, false)),
                Err(Error::InvalidConfiguration(_))
            ),
            "{credentials}"
        );
    }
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
) -> crate::Result<()> {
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
        let key = Step::key_to_derive(key.expose_secret()).unwrap();
        assert_eq!(client.session_key().unwrap(), key);
    }
    Ok(())
}

/// The exchange completes only with the server's own MIC.
#[maybe_async]
async fn check_exchanges<C: SspiContext>(context: impl Fn(&ConnectionInfo) -> C) {
    const ACCEPT_COMPLETED: u8 = 0;
    const ACCEPT_INCOMPLETE: u8 = 1;
    let info = info(methods(false, true));
    for server_token in [
        ServerToken::Real,
        ServerToken::CorruptMic,
        ServerToken::OmitMic,
        ServerToken::OmitSupportedMech(ACCEPT_COMPLETED),
        ServerToken::OmitSupportedMech(ACCEPT_INCOMPLETE),
    ] {
        let mut client = Authenticator::new(context(&info), methods(false, true), false);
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
async fn sspi_rs_exchanges() {
    check_exchanges(|info| SspiRsContext::new(identity(), info).unwrap()).await;
}

#[cfg(all(windows, feature = "native-auth"))]
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn native_exchanges() {
    let credentials = NativeContext::password_credentials(&identity()).unwrap();
    check_exchanges(|info| NativeContext::new(&credentials, info).unwrap()).await;
}
