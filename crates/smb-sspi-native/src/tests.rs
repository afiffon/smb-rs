//! Exchanges with Windows' own acceptor, in this process. They log on as the user who runs the
//! tests, and need no server or domain.

use std::{ffi::c_void, ptr, sync::Arc};

use windows::{
    Win32::{
        Foundation::{CloseHandle, HANDLE, SEC_E_NO_CREDENTIALS, SEC_E_OK, SEC_I_CONTINUE_NEEDED},
        Security::{
            Authentication::Identity::*, Credentials::SecHandle, ImpersonateLoggedOnUser,
            LOGON32_LOGON_NEW_CREDENTIALS, LOGON32_PROVIDER_WINNT50, LogonUserW, RevertToSelf,
        },
    },
    core::{PCWSTR, w},
};

use crate::{
    Error, Packages, SecurityContext, WindowsCredentials,
    credentials::{CredentialsHandle, Handles, SspiBuffer},
};

/// An address, for which Windows doesn't try Kerberos.
const SERVER: &str = "127.0.0.1";

/// The server's side of an exchange.
struct Acceptor {
    credentials: SecHandle,
    context: Option<SecHandle>,
}

impl Acceptor {
    fn new() -> Self {
        let mut credentials = SecHandle::default();
        // SAFETY: every pointer outlives the call.
        unsafe {
            AcquireCredentialsHandleW(
                PCWSTR::null(),
                w!("Negotiate"),
                SECPKG_CRED_INBOUND,
                None,
                None,
                None,
                None,
                &mut credentials,
                None,
            )
        }
        .unwrap();
        Self {
            credentials,
            context: None,
        }
    }

    /// The token of an SMB server's NEGOTIATE response.
    fn negotiate_token() -> Vec<u8> {
        let (completed, token) = Self::new().accept(&[]);
        assert!(!completed && !token.is_empty());
        token
    }

    /// Returns whether the exchange completed, and the next token.
    fn accept(&mut self, token: &[u8]) -> (bool, Vec<u8>) {
        let mut input = SecBuffer {
            cbBuffer: token.len() as u32,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: token.as_ptr().cast_mut().cast(),
        };
        let input = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: &mut input,
        };
        let mut output = SecBuffer {
            cbBuffer: 0,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: ptr::null_mut(),
        };
        let mut output_desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: &mut output,
        };
        let old = self.context;
        let mut new = old.unwrap_or_default();
        let mut attributes = 0;
        // SAFETY: every pointer outlives the call.
        let status = unsafe {
            AcceptSecurityContext(
                Some(&self.credentials),
                old.as_ref().map(ptr::from_ref),
                Some(&input),
                ASC_REQ_INTEGRITY | ASC_REQ_ALLOCATE_MEMORY,
                SECURITY_NATIVE_DREP,
                Some(&mut new),
                Some(&mut output_desc),
                &mut attributes,
                None,
            )
        };
        let _free = SspiBuffer(output.pvBuffer);
        assert!(
            [SEC_E_OK, SEC_I_CONTINUE_NEEDED].contains(&status),
            "{status:?}"
        );
        self.context = Some(new);
        let output = if output.pvBuffer.is_null() {
            vec![]
        } else {
            // SAFETY: Windows allocated `cbBuffer` bytes there.
            unsafe {
                std::slice::from_raw_parts(output.pvBuffer.cast::<u8>(), output.cbBuffer as usize)
            }
            .to_vec()
        };
        (status == SEC_E_OK, output)
    }

    fn session_key(&self) -> Vec<u8> {
        let mut key = SecPkgContext_SessionKey::default();
        // SAFETY: `key` is the attribute's documented type.
        unsafe {
            QueryContextAttributesW(
                self.context.as_ref().unwrap(),
                SECPKG_ATTR_SESSION_KEY,
                (&raw mut key).cast(),
            )
        }
        .unwrap();
        let _free = SspiBuffer(key.SessionKey.cast::<c_void>());
        // SAFETY: Windows allocated `SessionKeyLength` bytes there.
        unsafe { std::slice::from_raw_parts(key.SessionKey, key.SessionKeyLength as usize) }
            .to_vec()
    }
}

impl Drop for Acceptor {
    fn drop(&mut self) {
        // SAFETY: both handles are valid, and freed once.
        unsafe {
            if let Some(context) = &self.context {
                DeleteSecurityContext(context).unwrap();
            }
            FreeCredentialsHandle(&self.credentials).unwrap();
        }
    }
}

fn windows_code<T: std::fmt::Debug>(result: Result<T, Error>) -> i32 {
    match result {
        Err(Error::Windows { code, .. }) => code as i32,
        other => panic!("expected a Windows error, got {other:?}"),
    }
}

/// With the server's NEGOTIATE token, NTLM runs inside SPNEGO even for an IP address, and
/// completes only after the server's last token, the SPNEGO MIC.
#[test]
fn ntlm_completes_with_the_servers_last_token() {
    for packages in [Packages::All, Packages::Ntlm] {
        let credentials = WindowsCredentials::current().unwrap();
        assert!(
            credentials
                .account_name()
                .is_some_and(|name| !name.is_empty())
        );
        let mut client = credentials.context(packages, SERVER).unwrap();
        let mut server = Acceptor::new();

        let negotiate = client.next(&Acceptor::negotiate_token()).unwrap();
        assert!(!client.is_completed() && client.session_key().is_none());
        let (completed, challenge) = server.accept(&negotiate);
        assert!(!completed);
        let authenticate = client.next(&challenge).unwrap();
        assert!(!authenticate.is_empty() && !client.is_completed());
        let (completed, mic) = server.accept(&authenticate);
        assert!(completed && !mic.is_empty());
        assert!(client.next(&mic).unwrap().is_empty());

        assert!(client.is_completed());
        assert_eq!(client.package(), Some("NTLM"));
        assert_eq!(client.session_key(), Some(&server.session_key()[..]));
        assert_eq!(client.next(&[]), Err(Error::AlreadyCompleted));
    }
}

/// Changes of the server's last token, which carries the MIC, are detected.
#[test]
fn corrupt_mic_is_rejected() {
    let credentials = WindowsCredentials::current().unwrap();
    let mut client = credentials.context(Packages::Ntlm, SERVER).unwrap();
    let mut server = Acceptor::new();
    let (_, challenge) = server.accept(&client.next(&Acceptor::negotiate_token()).unwrap());
    let (_, mut mic) = server.accept(&client.next(&challenge).unwrap());
    *mic.last_mut().unwrap() ^= 1;
    windows_code(client.next(&mic));
    assert!(!client.is_completed());
}

/// Without the server's NEGOTIATE token, Windows sends NTLM outside SPNEGO, which has no MIC.
/// The AUTHENTICATE message must not be returned then.
#[test]
fn ntlm_without_a_mic_is_rejected() {
    let credentials = WindowsCredentials::current().unwrap();
    let mut client = credentials.context(Packages::Ntlm, SERVER).unwrap();
    // It must outlive the exchange, which Windows recognizes as one with itself.
    let mut server = Acceptor::new();
    let (_, challenge) = server.accept(&client.next(&[]).unwrap());
    assert_eq!(client.next(&challenge), Err(Error::MissingServerMic));
    assert!(!client.is_completed());
}

/// Without NTLM there is no way to log on to an IP address.
#[test]
fn windows_does_not_offer_ntlm_when_excluded() {
    let credentials = WindowsCredentials::current().unwrap();
    let mut client = credentials.context(Packages::Kerberos, SERVER).unwrap();
    let result = client.next(&Acceptor::negotiate_token());
    assert_eq!(windows_code(result), SEC_E_NO_CREDENTIALS.0);
}

/// If Windows offers NTLM although it is excluded, its token is still never returned.
#[test]
fn ntlm_token_is_never_returned_when_excluded() {
    let unrestricted = || CredentialsHandle::acquire(Packages::All, None, None);
    let credentials = WindowsCredentials {
        handles: Arc::new(Handles {
            all: unrestricted(),
            kerberos: unrestricted(),
            ntlm: unrestricted(),
            account_name: None,
        }),
        delegation: true,
    };
    for token in [vec![], Acceptor::negotiate_token()] {
        let mut client = credentials.context(Packages::Kerberos, SERVER).unwrap();
        assert_eq!(client.next(&token), Err(Error::NtlmNotAllowed));
    }
}

/// The identity is the one of the thread that created the credentials, not of the thread that
/// uses them. A "new credentials" logon needs no privilege, and doesn't check the password.
#[test]
fn identity_is_fixed_when_created() {
    /// Whether the client's AUTHENTICATE message names the impersonated user. If the user who runs
    /// the tests has no password that NTLM can use, there is no such message.
    fn names_user(credentials: WindowsCredentials) -> bool {
        std::thread::spawn(move || {
            // Not this computer: Windows leaves the names out when it logs on to itself.
            let mut client = credentials
                .context(Packages::Ntlm, "server.invalid")
                .unwrap();
            let mut server = Acceptor::new();
            let (_, challenge) = server.accept(&client.next(&Acceptor::negotiate_token()).unwrap());
            let Ok(token) = client.next(&challenge) else {
                return false;
            };
            let user: Vec<u8> = "smb-rs-test"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect();
            token.windows(user.len()).any(|window| window == user)
        })
        .join()
        .unwrap()
    }

    let mut token = HANDLE::default();
    // SAFETY: every pointer outlives the call. The token is closed once, after its last use.
    let impersonated = unsafe {
        LogonUserW(
            w!("smb-rs-test"),
            w!("DOMAIN"),
            w!("password"),
            LOGON32_LOGON_NEW_CREDENTIALS,
            LOGON32_PROVIDER_WINNT50,
            &mut token,
        )
        .unwrap();
        ImpersonateLoggedOnUser(token).unwrap();
        let credentials = WindowsCredentials::current();
        RevertToSelf().unwrap();
        CloseHandle(token).unwrap();
        credentials.unwrap()
    };
    assert!(names_user(impersonated));
    assert!(!names_user(WindowsCredentials::current().unwrap()));
}

/// LocalService is anonymous on the network, and Windows would only fail during the logon.
#[test]
fn anonymous_logon_sessions_are_rejected() {
    for luid in [0x3e5, 0x3e6] {
        assert_eq!(
            WindowsCredentials::logon_session(luid).unwrap_err(),
            Error::AnonymousLogonSession { luid }
        );
    }
}

/// The context requirements, notably that `USE_SESSION_KEY` is never one (#255).
#[test]
fn context_requirements() {
    let credentials = WindowsCredentials::current().unwrap();
    for delegation in [true, false] {
        let credentials = credentials.clone().with_delegation(delegation);
        let context = SecurityContext::new(credentials, Packages::All, SERVER);
        let requirements = context.requirements();
        assert_eq!(requirements.contains(ISC_REQ_DELEGATE), delegation);
        assert!(requirements.contains(ISC_REQ_MUTUAL_AUTH | ISC_REQ_INTEGRITY));
        assert!(!requirements.contains(ISC_REQ_USE_SESSION_KEY));
    }
}
