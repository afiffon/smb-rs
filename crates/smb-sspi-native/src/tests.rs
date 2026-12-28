//! Exchanges with Windows' own acceptor, in this process. They log on as the user who runs the
//! tests, and need no server or domain.

use std::{ffi::c_void, ptr};

use windows::{
    Win32::{
        Foundation::{
            CloseHandle, HANDLE, SEC_E_NO_CREDENTIALS, SEC_E_OK, SEC_E_UNKNOWN_CREDENTIALS,
            SEC_I_CONTINUE_NEEDED,
        },
        Security::{
            Authentication::Identity::*, Credentials::SecHandle, ImpersonateLoggedOnUser,
            LOGON32_LOGON_NEW_CREDENTIALS, LOGON32_PROVIDER_WINNT50, LogonUserW, RevertToSelf,
        },
    },
    core::{PCWSTR, w},
};

use crate::{
    Error, Packages, Result, SecurityContext, WindowsCredentials, WindowsIdentity,
    credentials::SspiBuffer,
};

/// An address, for which Windows doesn't try Kerberos.
const SERVER: &str = "127.0.0.1";
/// Not this computer: Windows leaves the names out when it logs on to itself.
const REMOTE_SERVER: &str = "server.invalid";

/// Windows checks a password only with the server, so this one works in an exchange.
fn password_credentials() -> WindowsCredentials {
    WindowsCredentials::password("smb-rs-test", Some("DOMAIN"), "password").unwrap()
}

fn position(data: &[u8], part: &[u8]) -> Option<usize> {
    data.windows(part.len()).position(|window| window == part)
}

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

/// Runs a step, and returns its token and whether it completed the exchange.
fn step(client: &mut SecurityContext, token: &[u8]) -> Result<(Vec<u8>, bool)> {
    let step = client.step(token)?;
    Ok((step.token, step.completed.is_some()))
}

/// The client's AUTHENTICATE message, after exchanging the server's first tokens. `change` edits
/// the challenge.
fn authenticate(
    client: &mut SecurityContext,
    server: &mut Acceptor,
    change: fn(&mut [u8]),
) -> Result<Vec<u8>> {
    let (negotiate, _) = step(client, &Acceptor::negotiate_token())?;
    let (completed, mut challenge) = server.accept(&negotiate);
    assert!(!completed);
    change(&mut challenge);
    let (authenticate, completed) = step(client, &challenge)?;
    assert!(!authenticate.is_empty() && !completed);
    Ok(authenticate)
}

fn code<T>(result: Result<T>) -> Option<i32> {
    result.err().map(|Error { code, .. }| code as i32)
}

/// With the server's NEGOTIATE token, NTLM runs inside SPNEGO even for an IP address, and
/// completes only after the server's last token, the SPNEGO MIC. A changed MIC is refused.
#[test]
fn ntlm_completes_with_the_servers_last_token() {
    for (packages, corrupt) in [
        (Packages::All, false),
        (Packages::Ntlm, false),
        (Packages::Ntlm, true),
    ] {
        let credentials = WindowsCredentials::new(WindowsIdentity::CurrentUser).unwrap();
        assert!(
            credentials
                .account_name()
                .is_some_and(|name| !name.is_empty())
        );
        let mut client = credentials.context(packages, SERVER).unwrap();
        let mut server = Acceptor::new();
        let authenticate = authenticate(&mut client, &mut server, |_| {}).unwrap();
        let (completed, mut mic) = server.accept(&authenticate);
        assert!(completed && !mic.is_empty());
        *mic.last_mut().unwrap() ^= u8::from(corrupt);
        let last = client.step(&mic);
        assert_eq!(last.is_err(), corrupt);
        if let Ok(last) = last {
            assert!(last.token.is_empty());
            let completed = last.completed.unwrap();
            assert_eq!(completed.package, "NTLM");
            assert_eq!(*completed.session_key, server.session_key());
        }
    }
}

/// What Windows accepts from a server that doesn't know the password. If it stops accepting a
/// token without a MIC, `smb` doesn't need its own check any more.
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
            let flags = position(challenge, b"NTLMSSP\0").unwrap() + 20;
            challenge[flags] &= !0x10;
            challenge[flags + 1] &= !0x80;
        }),
    ];
    for (challenge_name, change) in challenges {
        for (token_name, last_token, accepted) in &last_tokens {
            let mut client = password_credentials()
                .context(Packages::All, REMOTE_SERVER)
                .unwrap();
            let result = authenticate(&mut client, &mut Acceptor::new(), change)
                .and_then(|_| step(&mut client, last_token));
            let case = format!("{challenge_name}, {token_name}: {result:?}");
            assert_eq!(
                result.is_ok_and(|(_, completed)| completed),
                *accepted,
                "{case}"
            );
        }
    }
}

/// Without NTLM there is no way to log on to an IP address.
#[test]
fn windows_does_not_offer_ntlm_when_excluded() {
    let credentials = WindowsCredentials::new(WindowsIdentity::CurrentUser).unwrap();
    let mut client = credentials.context(Packages::Kerberos, SERVER).unwrap();
    let result = client.step(&Acceptor::negotiate_token());
    assert_eq!(code(result), Some(SEC_E_NO_CREDENTIALS.0));
}

/// The client's AUTHENTICATE message, made on another thread. `None` if Windows has no password
/// to log on with NTLM, as may be the case for the user who runs the tests.
fn authenticate_message(credentials: WindowsCredentials) -> Option<Vec<u8>> {
    std::thread::spawn(move || {
        let mut client = credentials.context(Packages::Ntlm, REMOTE_SERVER).unwrap();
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
        let credentials = WindowsCredentials::password(user, domain, "password").unwrap();
        let message = authenticate_message(credentials).unwrap();
        assert!(names(&message, user), "{user}");
        assert_eq!(names(&message, "DOMAIN"), domain.is_some(), "{user}");
    }
    let no_user = WindowsCredentials::password("", None, "password");
    assert_eq!(code(no_user), Some(SEC_E_UNKNOWN_CREDENTIALS.0));
}

/// The identity is the one of the thread that created the credentials, not of the thread that
/// uses them. A "new credentials" logon needs no privilege, and doesn't check the password.
#[test]
fn identity_is_fixed_when_created() {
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
        let credentials = WindowsCredentials::new(WindowsIdentity::CurrentUser);
        RevertToSelf().unwrap();
        CloseHandle(token).unwrap();
        credentials.unwrap()
    };
    assert!(names(
        &authenticate_message(impersonated).unwrap(),
        "smb-rs-test"
    ));
    let current =
        authenticate_message(WindowsCredentials::new(WindowsIdentity::CurrentUser).unwrap());
    assert!(!current.is_some_and(|message| names(&message, "smb-rs-test")));
}

/// LocalService is anonymous on the network, and Windows would only fail during the logon.
#[test]
fn anonymous_logon_sessions_are_rejected() {
    for luid in [0x3e5, 0x3e6] {
        let result = WindowsCredentials::new(WindowsIdentity::LogonSession(luid));
        assert_eq!(code(result), Some(SEC_E_NO_CREDENTIALS.0));
    }
}

/// The context requirements, notably that `USE_SESSION_KEY` is never one (#255).
#[test]
fn context_requirements() {
    let credentials = WindowsCredentials::new(WindowsIdentity::CurrentUser).unwrap();
    for delegation in [true, false] {
        let credentials = credentials.clone().with_delegation(delegation);
        let context = SecurityContext::new(credentials, Packages::All, SERVER);
        let requirements = context.requirements();
        assert_eq!(requirements.contains(ISC_REQ_DELEGATE), delegation);
        assert!(requirements.contains(ISC_REQ_MUTUAL_AUTH | ISC_REQ_INTEGRITY));
        assert!(!requirements.contains(ISC_REQ_USE_SESSION_KEY));
    }
}
