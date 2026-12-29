//! Whole session setups against a loopback server that hashes and signs like a real one, with
//! a scripted security context, so any mechanism's exchange can be tested without a KDC.

use super::*;
#[cfg(feature = "encrypt_aes128ccm")]
use crate::connection::{transformer::tests::server_encrypt, worker::tests::echo};
use crate::{
    AuthenticationError,
    connection::{
        AuthMethodsConfig, ConnectionConfig,
        connection_info::tests::conn_info_for_test,
        tests::handler_for_test,
        transformer::tests::{has_session, session_with_channel},
        worker::tests::{frame, message, response, start_worker},
    },
    dialects::DialectImpl,
};
#[cfg(feature = "encrypt_aes128ccm")]
use smb_msg::EncryptedMessage;
use smb_msg::{Dialect, ErrorResponse, SessionSetupResponse};
use smb_sspi::Step;
use std::{
    collections::VecDeque,
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    thread::JoinHandle,
};

const SESSION: u64 = 0x50;
/// The key of the primary session in [`session_with_channel`].
const PRIMARY: [u8; 16] = [0x11; 16];
/// A key that is available before the exchange ends, but isn't the final one.
const TICKET: [u8; 16] = [0x22; 16];
const KEY: [u8; 16] = [0x33; 16];
/// Where [`Tampered`] changes a response: in its header, which setup doesn't look at.
const TREE_ID_OFFSET: usize = 36;
const MORE: Status = Status::MoreProcessingRequired;
const SUCCESS: Status = Status::Success;

/// Follows a script instead of a real mechanism.
struct ScriptedContext(VecDeque<ScriptStep>);

/// The server token that a step must be called with, and its result.
type ScriptStep = (&'static [u8], smb_sspi::Result<Step>);

#[maybe_async(AFIT)]
impl SspiContext for ScriptedContext {
    async fn step(&mut self, token: &[u8]) -> smb_sspi::Result<Step> {
        let (expected, result) = self.0.pop_front().expect("the script has ended");
        assert_eq!(token, expected, "unexpected server token");
        result
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Sign {
    No,
    With([u8; 16]),
    /// Signed, then changed on the way.
    Tampered([u8; 16]),
}
use Sign::*;

#[derive(Clone, Copy)]
struct Reply {
    status: Status,
    token: &'static [u8],
    sign: Sign,
    flags: SessionFlags,
    session_id: u64,
    /// Sent asynchronously, after a STATUS_PENDING response.
    pending: bool,
}

fn reply(status: Status, token: &'static [u8], sign: Sign) -> Reply {
    Reply {
        status,
        token,
        sign,
        flags: SessionFlags::new(),
        session_id: SESSION,
        pending: false,
    }
}

/// A step of a mechanism that has no rules of its own in [`Authenticator`], as Kerberos.
fn step(
    input: &'static [u8],
    output: &'static [u8],
    key: Option<[u8; 16]>,
    completed: bool,
) -> ScriptStep {
    let step = Step {
        token: output.to_vec(),
        completed: completed.then(|| "Kerberos".into()),
        session_key: key,
    };
    (input, Ok(step))
}

fn scripted(steps: Vec<ScriptStep>) -> Authenticator<ScriptedContext> {
    let methods = AuthMethodsConfig::default().with_kerberos(true);
    Authenticator::new(ScriptedContext(steps.into()), methods, false)
}

/// SMB 3.0.2 derives its keys without the preauthentication hash, 3.1.1 with it.
fn info(dialect: Dialect, signing_mode: SigningMode) -> Arc<ConnectionInfo> {
    let mut info = conn_info_for_test(ConnectionConfig {
        signing_mode,
        ..Default::default()
    });
    info.negotiation.dialect_rev = dialect;
    info.dialect = DialectImpl::new(dialect);
    if dialect != Dialect::Smb0311 {
        info.preauth_hash = PreauthHashState::unsupported();
    }
    Arc::new(info)
}

/// Answers one setup request with each of `replies`. Returns the requests.
fn serve_setup(
    info: Arc<ConnectionInfo>,
    replies: Vec<Reply>,
) -> (SocketAddr, JoinHandle<Vec<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut hash = info.preauth_hash.clone();
        let mut requests = vec![];
        for reply in replies {
            let mut len = [0; 4];
            socket.read_exact(&mut len).unwrap();
            let mut request = vec![0; u32::from_be_bytes(len) as usize];
            socket.read_exact(&mut request).unwrap();
            hash = hash.next(&IoVec::from(request.clone()));
            let message_id = u64::from_le_bytes(request[24..32].try_into().unwrap());
            requests.push(request);

            let content: ResponseContent = if [MORE, SUCCESS].contains(&reply.status) {
                SessionSetupResponse {
                    session_flags: reply.flags,
                    buffer: reply.token.to_vec(),
                }
                .into()
            } else {
                ErrorResponse { error_data: vec![] }.into()
            };
            let command = Command::SessionSetup;
            let mut response = response(command, message_id, reply.session_id, content);
            response.header.status = reply.status as u32;
            response.header.flags.set_signed(reply.sign != No);
            if reply.pending {
                const ASYNC_ID: u64 = 8;
                response.header.to_async(ASYNC_ID);
                let mut interim = self::response(
                    command,
                    message_id,
                    reply.session_id,
                    ErrorResponse { error_data: vec![] },
                );
                interim.header.status = Status::Pending as u32;
                interim.header.to_async(ASYNC_ID);
                socket.write_all(&frame(message(&interim))).unwrap();
            }
            let mut raw = IoVec::from(message(&response));
            if let With(key) | Tampered(key) = reply.sign {
                // An interim response is signed only in a binding, by the primary session.
                let hash = (info.negotiation.dialect_rev == Dialect::Smb0311)
                    .then(|| hash.clone().finish().unwrap_final_hash().copied())
                    .flatten();
                let channel = ChannelInfo::new(1, &key, &hash, &info).unwrap();
                let mut signer = channel.signer().unwrap().clone();
                signer.sign_message(&mut response.header, &mut raw).unwrap();
            }
            let mut raw = raw.consolidate().clone();
            if let Tampered(_) = reply.sign {
                raw[TREE_ID_OFFSET] ^= 1;
            }
            if reply.status == MORE {
                hash = hash.next(&IoVec::from(raw.clone()));
            }
            socket.write_all(&frame(raw)).unwrap();
        }
        // Keep the connection open until the client closes it.
        socket.read_to_end(&mut vec![]).ok();
        requests
    });
    (addr, server)
}

/// The result of a setup, and what it left behind.
struct Outcome {
    result: crate::Result<Arc<RwLock<SessionAndChannel>>>,
    /// Whether the worker has a session with the ID [`SESSION`].
    registered: bool,
    /// Whether a violation dropped the connection.
    disconnected: bool,
    requests: Vec<Vec<u8>>,
}

#[maybe_async]
async fn run<T: SessionSetupProperties>(
    info: &Arc<ConnectionInfo>,
    steps: Vec<ScriptStep>,
    replies: Vec<Reply>,
    primary: Option<&Arc<RwLock<SessionAndChannel>>>,
) -> Outcome {
    let (addr, server) = serve_setup(info.clone(), replies);
    let worker = start_worker(addr).await;
    worker.negotaite_complete(info).await.unwrap();
    let upstream = handler_for_test(worker.clone());
    let authenticator = scripted(steps);
    let mut setup =
        SessionSetup::<T, _>::with_authenticator(authenticator, &upstream, info, 7, primary)
            .await
            .unwrap();

    let result = setup.setup().await;
    let registered = has_session(worker.transformer(), SESSION).await;
    if result.is_err()
        && !T::BINDING
        && let Some(session) = &setup.session_state
    {
        let session = session.read().await.unwrap();
        let session = session.session.read().await.unwrap();
        assert!(session.is_invalid(), "a failed setup left a usable session");
    }
    let echo = OutgoingMessage::new(smb_msg::EchoRequest::default().into());
    let sent = worker.send(echo).await;
    let disconnected = matches!(sent, Err(Error::SecurityViolation(_)));
    // Fails if the connection was already dropped.
    worker.stop().await.ok();
    drop((setup, upstream, worker));
    Outcome {
        result,
        registered,
        disconnected,
        requests: server.join().unwrap(),
    }
}

/// Kerberos: one round. The key changes with the server's token.
fn one_round() -> Vec<ScriptStep> {
    vec![
        step(b"", b"ap-req", Some(TICKET), false),
        step(b"ap-rep", b"", Some(KEY), true),
    ]
}

/// Two rounds and a final token that keeps the key, as with NTLM.
fn two_rounds() -> Vec<ScriptStep> {
    vec![
        step(b"", b"negotiate", None, false),
        step(b"challenge", b"authenticate", Some(KEY), false),
        step(b"mic", b"", Some(KEY), true),
    ]
}

/// #255: the server ends the setup, in any round, whatever the state of the security
/// context was before its last token. Setup used to take the first available key for the
/// final one, and to refuse a success in the first round.
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn setup_completes_in_any_round() {
    #[rustfmt::skip]
    let cases = || [
        ("one round", one_round(), vec![reply(SUCCESS, b"ap-rep", With(KEY))]),
        ("two rounds", two_rounds(), vec![
            reply(MORE, b"challenge", No),
            reply(SUCCESS, b"mic", With(KEY)),
        ]),
        ("two rounds, with pending responses", two_rounds(), vec![
            Reply { pending: true, ..reply(MORE, b"challenge", No) },
            Reply { pending: true, ..reply(SUCCESS, b"mic", With(KEY)) },
        ]),
        ("three rounds, with an early key", vec![
            step(b"", b"tgt-req", None, false),
            step(b"tgt-rep", b"ap-req", Some(TICKET), false),
            step(b"ap-rep", b"mic", Some(KEY), true),
        ], vec![
            reply(MORE, b"tgt-rep", No),
            reply(MORE, b"ap-rep", No),
            reply(SUCCESS, b"", With(KEY)),
        ]),
    ];
    for dialect in [Dialect::Smb0302, Dialect::Smb0311] {
        let info = info(dialect, SigningMode::Required);
        for (name, steps, replies) in cases() {
            let rounds = replies.len();
            let outcome = run::<SmbSessionNew>(&info, steps, replies, None).await;
            let session = outcome
                .result
                .unwrap_or_else(|e| panic!("{name}, {dialect:?}: {e:?}"));
            assert_eq!(outcome.requests.len(), rounds, "{name}, {dialect:?}");
            assert!(outcome.registered, "{name}, {dialect:?}");
            let session = session.read().await.unwrap();
            assert_eq!(session.session_id, SESSION);
            assert_eq!(session.channel.as_ref().unwrap().id(), 7);
            let session = session.session.read().await.unwrap();
            assert!(session.is_ready());
        }
    }
}

/// The new session's encryption keys derive from the final key, not from an earlier one.
#[cfg(feature = "encrypt_aes128ccm")]
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn new_session_decrypts_with_the_final_key() {
    let info = info(Dialect::Smb0302, SigningMode::Required);
    // `server_encrypt` uses the key of `session_with_channel`.
    let steps = vec![
        step(b"", b"ap-req", Some(TICKET), false),
        step(b"ap-rep", b"", Some(PRIMARY), true),
    ];
    let replies = vec![Reply {
        flags: SessionFlags::new().with_encrypt_data(true),
        ..reply(SUCCESS, b"ap-rep", With(PRIMARY))
    }];
    let outcome = run::<SmbSessionNew>(&info, steps, replies, None).await;

    let session = outcome.result.unwrap();
    let session = session.read().await.unwrap();
    let session = session.session.read().await.unwrap();
    let plain = message(&echo(1, SESSION));
    let encrypted = server_encrypt(&info, SESSION, plain.clone());
    let encrypted = EncryptedMessage::read_le(&mut Cursor::new(encrypted)).unwrap();
    let mut decryptor = session.decryptor().unwrap().unwrap().clone();
    let (_, decrypted) = decryptor.decrypt_message(encrypted).unwrap();
    assert_eq!(decrypted, plain);
}

/// A success that isn't authentic, or that the security context doesn't agree with, fails
/// the setup and leaves no session behind.
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn unacceptable_success_is_rejected() {
    fn invalid_signature(e: &Error) -> bool {
        matches!(
            e,
            Error::SecurityViolation(SecurityViolation::InvalidSignature { .. })
        )
    }
    fn unsigned(e: &Error) -> bool {
        matches!(
            e,
            Error::SecurityViolation(SecurityViolation::UnsignedMessage { .. })
        )
    }
    fn invalid_state(e: &Error) -> bool {
        matches!(e, Error::InvalidState(_))
    }
    fn invalid_message(e: &Error) -> bool {
        matches!(e, Error::InvalidMessage(_))
    }
    let ap_rep = |sign| vec![reply(SUCCESS, b"ap-rep", sign)];
    let no_session_id = Reply {
        session_id: 0,
        ..reply(SUCCESS, b"ap-rep", With(KEY))
    };
    let other_session_id = Reply {
        session_id: SESSION + 1,
        ..reply(SUCCESS, b"mic", With(KEY))
    };

    type Case = (
        &'static str,
        Vec<ScriptStep>,
        Vec<Reply>,
        fn(&Error) -> bool,
    );
    #[rustfmt::skip]
    let cases: Vec<Case> = vec![
        ("unsigned", one_round(), ap_rep(No), unsigned),
        ("signed with the early key", one_round(), ap_rep(With(TICKET)), invalid_signature),
        ("tampered", one_round(), ap_rep(Tampered(KEY)), invalid_signature),
        ("tampered, two rounds", two_rounds(),
            vec![reply(MORE, b"challenge", No), reply(SUCCESS, b"mic", Tampered(KEY))],
            invalid_signature),
        ("no session ID", one_round(), vec![no_session_id], invalid_message),
        ("another session ID", two_rounds(),
            vec![reply(MORE, b"challenge", No), other_session_id], invalid_message),
        ("context incomplete",
            vec![step(b"", b"a", Some(KEY), false), step(b"b", b"", Some(KEY), false)],
            vec![reply(SUCCESS, b"b", With(KEY))], invalid_state),
        ("context has more to send",
            vec![step(b"", b"a", Some(KEY), false), step(b"b", b"c", Some(KEY), true)],
            vec![reply(SUCCESS, b"b", With(KEY))], invalid_state),
        ("context has nothing to send", vec![step(b"", b"", None, false)], vec![], invalid_state),
        ("more processing after the context completed",
            vec![step(b"", b"a", Some(KEY), true)], vec![reply(MORE, b"b", No)],
            |e| matches!(e, Error::UnexpectedMessageStatus(s) if *s == MORE as u32)),
    ];
    let info = info(Dialect::Smb0311, SigningMode::Required);
    for (name, steps, replies, expected) in cases {
        let outcome = run::<SmbSessionNew>(&info, steps, replies, None).await;
        match outcome.result {
            Ok(_) => panic!("{name}: accepted"),
            Err(e) => {
                assert!(expected(&e), "{name}: {e:?}");
                let violation = matches!(e, Error::SecurityViolation(_));
                let drops = violation && !cfg!(feature = "minimal-security-checks");
                assert_eq!(outcome.disconnected, drops, "{name}");
            }
        }
        assert!(!outcome.registered, "{name}: the session is registered");
    }
}

/// A success can't replace a ready session that has the ID it names, nor can the failed
/// setup's cleanup remove that session: neither a forged one, nor that of a guest, which isn't
/// signed, nor even an authentic one.
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn success_does_not_affect_another_session() {
    let guest = Reply {
        flags: SessionFlags::new().with_is_guest(true),
        ..reply(SUCCESS, b"ap-rep", No)
    };
    for (mode, reply) in [
        (
            SigningMode::Required,
            reply(SUCCESS, b"ap-rep", With(TICKET)),
        ),
        (SigningMode::Required, reply(SUCCESS, b"ap-rep", With(KEY))),
        (SigningMode::Required, guest),
        (SigningMode::Enabled, guest),
    ] {
        let info = info(Dialect::Smb0302, mode);
        let (addr, _server) = serve_setup(info.clone(), vec![reply]);
        let worker = start_worker(addr).await;
        worker.negotaite_complete(&info).await.unwrap();
        let existing = session_with_channel(SESSION, SessionFlags::new(), &info);
        worker.session_started(&existing).await.unwrap();
        let upstream = handler_for_test(worker.clone());
        let authenticator = scripted(one_round());
        let mut setup = SessionSetup::<SmbSessionNew, _>::with_authenticator(
            authenticator,
            &upstream,
            &info,
            7,
            None,
        )
        .await
        .unwrap();

        let result = setup.setup().await;
        assert!(result.is_err());
        let same_id = session_with_channel(SESSION, SessionFlags::new(), &info);
        let ended = worker.session_ended(&same_id).await;
        assert!(ended.is_err());
        // Fails unless this very session is still registered.
        worker.session_ended(&existing).await.unwrap();
        let existing = existing.read().await.unwrap();
        let existing = existing.session.read().await.unwrap();
        assert!(existing.is_ready());
    }
}

/// The server doesn't sign the final response of a guest session, so its flags decide
/// (MS-SMB2 3.2.5.3.1), if the signing mode accepts guests.
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn unsigned_guest_success_by_signing_mode() {
    let guest = Reply {
        flags: SessionFlags::new().with_is_guest(true),
        ..reply(SUCCESS, b"mic", No)
    };
    for (mode, accepted) in [
        (SigningMode::RequiredUnlessGuest, true),
        (SigningMode::Required, false),
    ] {
        let info = info(Dialect::Smb0302, mode);
        let replies = vec![reply(MORE, b"challenge", No), guest];
        let outcome = run::<SmbSessionNew>(&info, two_rounds(), replies, None).await;
        match outcome.result {
            Ok(_) => assert!(accepted, "{mode:?}"),
            Err(e) => assert!(
                !accepted
                    && matches!(
                        e,
                        Error::SecurityPolicy(SecurityPolicyError::GuestSessionRejected)
                    ),
                "{mode:?}: {e:?}"
            ),
        }
        assert_eq!(outcome.registered, accepted, "{mode:?}");
    }
}

/// Only a user who asks for a guest session is exempt from the server's MIC, whatever the
/// server's flags say.
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn guest_flag_does_not_replace_the_servers_mic() {
    let mut steps = two_rounds();
    let (_, last) = steps.last_mut().unwrap();
    last.as_mut().unwrap().completed = Some("NTLM".into());
    let guest = Reply {
        flags: SessionFlags::new().with_is_guest(true),
        ..reply(SUCCESS, b"mic", No)
    };
    let info = info(Dialect::Smb0302, SigningMode::RequiredUnlessGuest);
    let replies = vec![reply(MORE, b"challenge", No), guest];
    let outcome = run::<SmbSessionNew>(&info, steps, replies, None).await;
    assert!(matches!(
        outcome.result,
        Err(Error::Authentication(AuthenticationError::MissingServerMic))
    ));
    assert!(!outcome.registered);
}

/// Once there is a key, an unsigned failure, such as a forged STATUS_LOGON_FAILURE, is
/// rejected only by a client that rejects guest sessions (`SigningMode::Required`). The
/// other modes can't tell it from a guest setup's reply. Before a session exists, such as
/// in the first round, nothing could sign it, so the status is reported.
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn unsigned_setup_failure_reply_by_signing_mode() {
    let failure = reply(Status::LogonFailure, b"", No);
    for (mode, rejected) in [
        (SigningMode::Disabled, false),
        (SigningMode::Enabled, false),
        (SigningMode::RequiredUnlessGuest, false),
        (SigningMode::Required, true),
    ] {
        let info = info(Dialect::Smb0302, mode);
        let is_status = |e: &Error| {
            matches!(e, Error::ReceivedErrorMessage(status, _)
                | Error::UnexpectedMessageStatus(status)
                if *status == Status::LogonFailure as u32)
        };

        let replies = vec![reply(MORE, b"challenge", No), failure];
        let outcome = run::<SmbSessionNew>(&info, two_rounds(), replies, None).await;
        let error = outcome.result.err().unwrap();
        if rejected {
            assert!(
                matches!(
                    error,
                    Error::SecurityViolation(SecurityViolation::UnsignedMessage { .. })
                ),
                "{mode:?}: {error:?}"
            );
        } else {
            assert!(is_status(&error), "{mode:?}: {error:?}");
        }

        let no_key = vec![
            step(b"", b"negotiate", None, false),
            step(b"challenge", b"more", None, false),
        ];
        let replies = vec![reply(MORE, b"challenge", No), failure];
        let outcome = run::<SmbSessionNew>(&info, no_key, replies, None).await;
        let error = outcome.result.err().unwrap();
        assert!(is_status(&error), "{mode:?}, no key yet: {error:?}");

        let outcome = run::<SmbSessionNew>(&info, one_round(), vec![failure], None).await;
        let error = outcome.result.err().unwrap();
        assert!(is_status(&error), "{mode:?}, first round: {error:?}");
    }
}

/// Binding a channel: the primary session's key signs the requests and the interim
/// responses, and the new channel's key the final one (MS-SMB2 3.2.5.1.3, 3.3.5.5.3), in
/// any round. The primary session stays ready whatever the outcome.
#[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
async fn binding_responses_are_verified_with_their_keys() {
    #[derive(Debug, PartialEq)]
    enum Expected {
        Bound,
        Violation,
        GuestRejected,
    }
    use Expected::*;
    let guest = |sign| Reply {
        flags: SessionFlags::new().with_is_guest(true),
        ..reply(SUCCESS, b"ap-rep", sign)
    };
    #[rustfmt::skip]
    let cases = || [
        ("two rounds", two_rounds(), vec![
            reply(MORE, b"challenge", With(PRIMARY)),
            reply(SUCCESS, b"mic", With(KEY)),
        ], Bound),
        ("one round", one_round(), vec![reply(SUCCESS, b"ap-rep", With(KEY))], Bound),
        ("final response signed by the primary", one_round(),
            vec![reply(SUCCESS, b"ap-rep", With(PRIMARY))], Violation),
        ("unsigned final response", one_round(),
            vec![reply(SUCCESS, b"ap-rep", No)], Violation),
        ("unsigned final response of a guest", one_round(), vec![guest(No)], Violation),
        ("unsigned final response of an anonymous user", one_round(),
            vec![Reply { flags: SessionFlags::new().with_is_null_session(true), ..guest(No) }], Violation),
        ("signed final response of a guest", one_round(), vec![guest(With(KEY))], GuestRejected),
        ("unsigned interim response", two_rounds(), vec![reply(MORE, b"challenge", No)], Violation),
    ];
    let info = info(Dialect::Smb0302, SigningMode::Required);
    // A session that encrypts signs its bindings too.
    let encrypts = [false, true].map(|encrypts| encrypts && cfg!(feature = "encrypt_aes128ccm"));
    let cases = encrypts
        .into_iter()
        .flat_map(|e| cases().map(|case| (e, case)));
    for (encrypts, (name, steps, replies, expected)) in cases {
        let primary = session_with_channel(
            SESSION,
            SessionFlags::new().with_encrypt_data(encrypts),
            &info,
        );
        let outcome = run::<SmbSessionBind>(&info, steps, replies, Some(&primary)).await;
        let actual = match outcome.result {
            Ok(session) => {
                let session = session.read().await.unwrap();
                assert_eq!(session.channel.as_ref().unwrap().id(), 7, "{name}");
                Bound
            }
            Err(Error::SecurityViolation(_)) => Violation,
            Err(Error::SessionBindRejected(_)) => GuestRejected,
            Err(e) => panic!("{name}: {e:?}"),
        };
        assert_eq!(actual, expected, "{name}");
        assert_eq!(outcome.registered, expected == Bound, "{name}");
        for request in outcome.requests {
            assert_ne!(request[48..64], [0; 16], "{name}: unsigned request");
        }
        let primary = primary.read().await.unwrap();
        assert_eq!(primary.channel.as_ref().unwrap().id(), 1, "{name}");
        let primary = primary.session.read().await.unwrap();
        assert!(primary.is_ready(), "{name}");
    }
}
