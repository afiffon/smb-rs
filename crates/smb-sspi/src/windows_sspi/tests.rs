//! What only Windows' SSPI does. `crate::tests` has what every implementation must do.
//!
//! The exchanges are with Windows' own acceptor, in this process. They need no server or domain.

use sspi::ErrorKind;

use super::{
    NativeCredentials, WindowsContext,
    native::tests::{Acceptor, impersonate},
    security_context::SecurityContext,
};
use crate::{Error, Package, Result, Step, package_list::PackageList};

/// An address, for which Windows doesn't try Kerberos.
const SERVER: &str = "127.0.0.1";
/// Not this computer: Windows leaves the names out when it logs on to itself.
const REMOTE_SERVER: &str = "server.invalid";
const NTLMSSP: &[u8] = b"NTLMSSP\0";

fn position(data: &[u8], part: &[u8]) -> Option<usize> {
    data.windows(part.len()).position(|window| window == part)
}

fn kind<T>(result: Result<T>) -> Option<ErrorKind> {
    match result {
        Err(Error::Sspi(error)) => Some(error.error_type),
        _ => None,
    }
}

/// The client's AUTHENTICATE message, after exchanging the server's first tokens. `change` edits
/// the challenge.
fn authenticate(
    client: &mut SecurityContext,
    server: &mut Acceptor,
    change: fn(&mut [u8]),
) -> Result<Vec<u8>> {
    let negotiate = client.step(&Acceptor::negotiate_token())?.token;
    let (completed, mut challenge) = server.accept(&negotiate);
    assert!(!completed);
    change(&mut challenge);
    let Step {
        token, completed, ..
    } = client.step(&challenge)?;
    assert!(!token.is_empty() && completed.is_none());
    Ok(token)
}

mod exchange {
    use super::*;
    use crate::{
        ExchangeConfig, SspiContext,
        tests::{NEGOTIATE_TOKEN, config, methods},
    };
    use windows::Win32::Security::Authentication::Identity::{
        ISC_REQ_DELEGATE, ISC_REQ_INTEGRITY, ISC_REQ_MUTUAL_AUTH, ISC_REQ_USE_SESSION_KEY,
    };

    /// With the server's NEGOTIATE token, NTLM runs inside SPNEGO even for an IP address, and
    /// completes only after the server's last token, the SPNEGO MIC. A changed MIC is refused.
    #[test]
    fn ntlm_completes_with_the_servers_last_token() {
        let credentials = NativeCredentials::current_user().unwrap();
        for (packages, corrupt) in [
            (PackageList::All, false),
            (PackageList::Ntlm, false),
            (PackageList::Ntlm, true),
        ] {
            let mut client = SecurityContext::new(&credentials, packages, SERVER).unwrap();
            let mut server = Acceptor::new();
            let authenticate = authenticate(&mut client, &mut server, |_| {}).unwrap();
            let (completed, mut mic) = server.accept(&authenticate);
            assert!(completed && !mic.is_empty());
            *mic.last_mut().unwrap() ^= u8::from(corrupt);
            let last = client.step(&mic);
            assert_eq!(last.is_err(), corrupt);
            if let Ok(last) = last {
                assert!(last.token.is_empty());
                assert_eq!(last.completed, Some(Package::Ntlm));
                assert_eq!(last.session_key.unwrap().expose(), server.session_key());
            }
        }
    }

    /// What Windows accepts from a server that doesn't know the password. If it stops accepting
    /// a token without a MIC, `Authenticator` doesn't need its own check any more.
    #[test]
    fn windows_does_not_require_a_mic() {
        const ACCEPT_COMPLETED: [u8; 5] = [0xa0, 0x03, 0x0a, 0x01, 0x00];
        let neg_token_resp = |mic: &[u8]| {
            let len = (ACCEPT_COMPLETED.len() + mic.len()) as u8;
            [&[0xa1, len + 2, 0x30, len], &ACCEPT_COMPLETED[..], mic].concat()
        };
        // What NTLM signs with if it doesn't sign (MS-NLMP 3.4.4).
        let mut unsigned_mic = vec![0xa3, 0x12, 0x04, 0x10, 0x01];
        unsigned_mic.resize(20, 0);
        let last_tokens = [
            ("no MIC", neg_token_resp(&[]), true),
            ("empty MIC", neg_token_resp(&[0xa3, 0x02, 0x04, 0x00]), true),
            ("unsigned MIC", neg_token_resp(&unsigned_mic), false),
            ("no token", vec![], false),
        ];
        type Change = fn(&mut [u8]);
        let challenges: [(&str, Change); 2] = [
            ("as is", |_| {}),
            // Clears NTLMSSP_NEGOTIATE_SIGN and _ALWAYS_SIGN (MS-NLMP 2.2.1.2, 2.2.2.5).
            ("no signing", |challenge| {
                let flags = position(challenge, NTLMSSP).unwrap() + 20;
                challenge[flags] &= !0x10;
                challenge[flags + 1] &= !0x80;
            }),
        ];
        // Windows checks the password only with the server.
        let credentials =
            NativeCredentials::password("smb-rs-test", Some("DOMAIN"), "password").unwrap();
        for (challenge_name, change) in challenges {
            for (token_name, last_token, accepted) in &last_tokens {
                let mut client =
                    SecurityContext::new(&credentials, PackageList::All, REMOTE_SERVER).unwrap();
                let completed = authenticate(&mut client, &mut Acceptor::new(), change)
                    .and_then(|_| client.step(last_token))
                    .is_ok_and(|step| step.completed.is_some());
                assert_eq!(completed, *accepted, "{challenge_name}, {token_name}");
            }
        }
    }

    /// The first input is the server's NEGOTIATE token. Without it, Windows sends NTLM outside
    /// SPNEGO for an IP address, and nothing verifies the server.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn ntlm_is_sent_inside_spnego() {
        let credentials = NativeCredentials::current_user().unwrap();
        for (negotiate_token, in_spnego) in [(NEGOTIATE_TOKEN, true), (&[], false)] {
            let config = ExchangeConfig {
                negotiate_token: negotiate_token.to_vec(),
                ..config(methods(false, true))
            };
            let mut context = WindowsContext::new(&credentials, &config).unwrap();
            let token = context.step(&[]).await.unwrap().token;
            assert!(!token.is_empty());
            assert_eq!(!token.starts_with(NTLMSSP), in_spnego);
        }
    }

    /// The context requirements, notably that `USE_SESSION_KEY` is never one (#255).
    #[test]
    fn context_requirements() {
        for delegation in [true, false] {
            let requirements = SecurityContext::_requirements(delegation);
            assert_eq!(requirements.contains(ISC_REQ_DELEGATE), delegation);
            assert!(requirements.contains(ISC_REQ_MUTUAL_AUTH | ISC_REQ_INTEGRITY));
            assert!(!requirements.contains(ISC_REQ_USE_SESSION_KEY));
        }
    }
}

mod identity {
    use super::*;
    use crate::Credentials;

    /// The client's AUTHENTICATE message, made on another thread. `None` if Windows has no
    /// password to log on with NTLM, as may be the case for the user who runs the tests.
    fn authenticate_message(credentials: NativeCredentials) -> Option<Vec<u8>> {
        std::thread::spawn(move || {
            let mut client =
                SecurityContext::new(&credentials, PackageList::Ntlm, REMOTE_SERVER).unwrap();
            authenticate(&mut client, &mut Acceptor::new(), |_| {}).ok()
        })
        .join()
        .unwrap()
    }

    /// Whether an AUTHENTICATE message contains a name.
    fn names(message: &[u8], name: &str) -> bool {
        let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        position(message, &name).is_some()
    }

    #[test]
    fn password_logon_sends_the_user_and_the_domain() {
        for (user, domain) in [
            ("smb-rs-test", Some("DOMAIN")),
            ("smb-rs-test", None),
            ("smb-rs-test@example.com", None),
        ] {
            let credentials = NativeCredentials::password(user, domain, "password").unwrap();
            let message = authenticate_message(credentials).unwrap();
            assert!(names(&message, user), "{user}");
            assert_eq!(names(&message, "DOMAIN"), domain.is_some(), "{user}");
        }
        let no_user = NativeCredentials::password("", None, "password");
        assert_eq!(kind(no_user), Some(ErrorKind::UnknownCredentials));
    }

    /// The identity is the one of the thread that created the credentials, not of the thread
    /// that uses them.
    #[test]
    fn identity_is_fixed_when_created() {
        let impersonated = impersonate(NativeCredentials::current_user).unwrap();
        let message = authenticate_message(impersonated).unwrap();
        assert!(names(&message, "smb-rs-test"));

        let current = authenticate_message(NativeCredentials::current_user().unwrap());
        assert!(!current.is_some_and(|message| names(&message, "smb-rs-test")));
    }

    /// LocalService is anonymous on the network, and Windows would only fail during the logon.
    #[test]
    fn anonymous_logon_sessions_are_rejected() {
        for luid in [0x3e5, 0x3e6] {
            let result = NativeCredentials::logon_session(luid);
            assert_eq!(kind(result), Some(ErrorKind::NoCredentials));
        }
    }

    /// A name with a NetBIOS domain is split, because Windows takes the domain apart. A user
    /// principal name isn't.
    #[test]
    fn account_name_is_the_users() {
        for (user, expected) in [
            ("DOMAIN\\user", "user@DOMAIN"),
            ("user@example.com", "user@example.com"),
        ] {
            let Credentials::Password(identity) = Credentials::password(user, "".into()).unwrap()
            else {
                unreachable!()
            };
            let credentials = NativeCredentials::from_identity(&identity).unwrap();
            assert_eq!(credentials.account_name(), Some(expected));
        }
        let current = NativeCredentials::current_user().unwrap();
        assert!(current.account_name().is_some_and(|name| !name.is_empty()));
    }
}
