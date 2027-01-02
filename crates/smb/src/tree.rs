use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use maybe_async::*;
use smb_msg::{
    Command, Dialect, FileId, FsctlRequest, IoctlRequest, IoctlRequestFlags,
    ValidateNegotiateInfoResponse,
};

use crate::FileCreateArgs;
use crate::connection::SigningMode;
use crate::connection::connection_info::ConnectionInfo;
use crate::msg_handler::ReceiveOptions;
use smb_fscc::{FileAccessMask, FileAttributes};
use smb_msg::{
    CreateOptions, RequestContent, ShareFlags, ShareType,
    create::CreateDisposition,
    tree_connect::{TreeConnectRequest, TreeDisconnectRequest},
};

use crate::{
    Error, NegotiateMismatch, Resource, SecurityPolicyError, SecurityViolation,
    msg_handler::{FsctlHandler, HandlerReference, MessageHandler},
    session::{ChannelMessageHandler, SessionInfo, SessionMessageHandler},
};
mod dfs_tree;
mod ipc_tree;
use crate::msg_handler::OutgoingMessage;
pub use dfs_tree::*;
pub use ipc_tree::*;

type Upstream = HandlerReference<SessionMessageHandler>;

#[derive(Debug, Clone)]
pub struct TreeConnectInfo {
    share_type: ShareType,
    share_flags: ShareFlags,
}

/// Represents an SMB share.
///
/// A Tree is the SMB protocol's representation of a connected share on the server.
pub struct Tree {
    handler: HandlerReference<TreeMessageHandler>,
    conn_info: Arc<ConnectionInfo>,
}

#[maybe_async(AFIT)]
impl Tree {
    /// MS-SMB2 3.2.4.2.4: on SMB 3.1.1, a TREE_CONNECT request MUST be signed if
    /// `Session.EncryptData`, `Session.IsGuest` and `Session.IsAnonymous` are all FALSE,
    /// whatever the session's signing policy. `session` must be ready.
    fn _must_sign_connect(
        conn_info: &ConnectionInfo,
        session: &SessionInfo,
    ) -> crate::Result<bool> {
        Ok(conn_info.negotiation.selected_dialect == Dialect::Smb0311
            && !session.should_encrypt()?
            && !session.is_guest_or_null()?)
    }

    /// MS-SMB2 3.2.5.5: below SMB 3.1.1, after a TREE_CONNECT, the client validates the
    /// negotiation with FSCTL_VALIDATE_NEGOTIATE_INFO if it offered a 3.x dialect. On 3.1.1
    /// the preauthentication hash protects the negotiation instead. A guest or anonymous
    /// session has no key to sign the request with, and [`SigningMode::Disabled`] doesn't
    /// sign it. `session` must be ready.
    fn _must_validate_negotiate(
        conn_info: &ConnectionInfo,
        session: &SessionInfo,
    ) -> crate::Result<bool> {
        Ok(conn_info.negotiation.selected_dialect < Dialect::Smb0311
            && conn_info
                .client
                .supported_dialects
                .iter()
                .any(Dialect::is_smb3)
            && conn_info.config.signing_mode != SigningMode::Disabled
            && !session.is_guest_or_null()?)
    }

    /// Connects to a tree on the session of `upstream`.
    pub(crate) async fn connect(
        name: &str,
        upstream: &Upstream,
        conn_info: &Arc<ConnectionInfo>,
    ) -> crate::Result<Tree> {
        let mut request = OutgoingMessage::new(TreeConnectRequest::new(name).into());
        let (must_sign, must_validate) = {
            let state = upstream.session_state().read().await?;
            let session = state.session.read().await?;
            (
                Self::_must_sign_connect(conn_info, &session)?,
                Self::_must_validate_negotiate(conn_info, &session)?,
            )
        };
        if must_sign {
            request.message.header.flags.set_signed(true);
        }
        // A signed request needs a signed response: an unsigned one isn't authentic, and its
        // share flags (such as ENCRYPT_DATA) can't be trusted.
        let options = ReceiveOptions::default()
            .with_cmd(Some(Command::TreeConnect))
            .with_signed_request(must_sign);
        let response = upstream.sendo_recvo(request, options).await?;

        let content = response.message.content.to_treeconnect()?;

        // Make sure the share flags from the server are valid to the dialect.
        if ((!u32::from_le_bytes(conn_info.dialect.get_tree_connect_caps_mask().into_bytes()))
            & u32::from_le_bytes(content.capabilities.into_bytes()))
            != 0
        {
            return Err(Error::InvalidMessage(format!(
                "Invalid share flags received from server for tree '{}': {:?}",
                name, content.share_flags
            )));
        }

        // Same for share flags
        if ((!u32::from_le_bytes(conn_info.dialect.get_share_flags_mask().into_bytes()))
            & u32::from_le_bytes(content.share_flags.into_bytes()))
            != 0
        {
            return Err(Error::InvalidMessage(format!(
                "Invalid capabilities received from server for tree '{}': {:?}",
                name, content.capabilities
            )));
        }

        // If encryption is required, make sure it is available.
        if content.share_flags.encrypt_data() && conn_info.config.encryption_mode.is_disabled() {
            return Err(SecurityPolicyError::ServerRequiresEncryption.into());
        }

        let tree_id = response
            .message
            .header
            .tree_id
            .ok_or(Error::InvalidMessage(
                "Tree ID is not set in the response".to_string(),
            ))?;

        log::info!("Connected to tree {name} (#{tree_id})");

        let tree_connect_info = TreeConnectInfo {
            share_type: content.share_type,
            share_flags: content.share_flags,
        };

        let t = Tree {
            handler: TreeMessageHandler::new(
                upstream,
                tree_id,
                name.to_string(),
                tree_connect_info,
            ),
            conn_info: conn_info.clone(),
        };

        if must_validate {
            t._validate_negotiate(upstream).await?;
        }

        Ok(t)
    }

    /// Validates the negotiation on this tree (MS-SMB2 3.2.5.5, 3.2.5.14.12): sends
    /// FSCTL_VALIDATE_NEGOTIATE_INFO with what the client sent in NEGOTIATE, signed whatever
    /// the session's signing policy, and checks that the server's signed answer matches its
    /// NEGOTIATE response.
    ///
    /// An unsigned answer is a [`SecurityViolation::UnsignedMessage`], and a different answer
    /// a [`SecurityViolation::NegotiateValidationMismatch`]. An error status is a
    /// [`SecurityViolation::NegotiateValidationFailed`] on SMB 3.0 and 3.0.2, whose servers
    /// implement the FSCTL (3.3.5.15.12). On 2.0.2 and 2.1 the server may implement only
    /// 2.x, which fails it: that error is signed with the session's key, so it comes from the
    /// server the client authenticated, and it is accepted.
    async fn _validate_negotiate(&self, upstream: &Upstream) -> crate::Result<()> {
        let request = self.conn_info.client.validate_negotiate_request();
        let max_output_response = ValidateNegotiateInfoResponse::SIZE as u32;
        let dialect = self.conn_info.negotiation.selected_dialect;
        let validated = match self._fsctl(request, max_output_response, true).await {
            Ok(validated) => validated,
            // The channel reports a lost session unverified: it proves nothing.
            Err(
                Error::ReceivedErrorMessage(status, _) | Error::UnexpectedMessageStatus(status),
            ) if !dialect.is_smb3() && !ChannelMessageHandler::is_session_lost_status(status) => {
                log::debug!(
                    "The server does not validate the negotiation on {dialect:?} (status {status:#x})."
                );
                return Ok(());
            }
            Err(
                Error::ReceivedErrorMessage(status, _) | Error::UnexpectedMessageStatus(status),
            ) => {
                let violation = SecurityViolation::NegotiateValidationFailed { status };
                return Err(upstream.report_violation(violation).await);
            }
            Err(e) => return Err(e),
        };
        let negotiated = self
            .conn_info
            .negotiation
            .expected_validate_negotiate_response();
        if validated != negotiated {
            let mismatch = NegotiateMismatch {
                negotiated,
                validated,
            };
            let violation = SecurityViolation::NegotiateValidationMismatch(mismatch);
            return Err(upstream.report_violation(violation).await);
        }
        log::debug!("Negotiation validated.");
        Ok(())
    }

    /// Creates a resource (file, directory, pipe, or printer) on the remote server by it's name.
    /// See [Tree::create_file] and [Tree::create_directory] for an easier API.
    /// # Arguments
    /// * `file_name` - The name of the resource to create. This should NOT contain the share name, or begin with a backslash.
    /// * `args` - The arguments for the create operation. This includes the desired access, file attributes, and create options.
    ///     See [`FileCreateArgs`] for more information.
    ///
    /// On disk shares, sharing is controlled by [`FileCreateArgs::share_access`],
    /// which defaults to concurrent read, write, and delete/rename access.
    /// Named pipes and printer files use no share access flags (MS-SMB2 2.2.13).
    /// # Returns
    /// * A [Resource] object representing the created resource. This can be a file, directory, pipe, or printer.
    /// # Notes
    /// This function automatically handles the following:
    /// * *DFS operations*: If the share has been opened as a DFS referral share, the create operation will modify the file name to include the DFS path.
    ///     That is, assuming it is NOT prefixed with "\\". This is rquired for a proper DFS referral file open. ("DFS normalization", MS-SMB2 2.2.13 + 3.3.5.9)
    ///
    /// In the `async` model, dropping this future doesn't stop the operation: it finishes in the
    /// background and the resource is then closed. See
    /// [Dropping a future](crate::docs::threading_models#dropping-a-future-async).
    pub async fn create(&self, file_name: &str, args: &FileCreateArgs) -> crate::Result<Resource> {
        let info = self.handler.info()?;
        Resource::create(
            file_name,
            &self.handler,
            args,
            &self.conn_info,
            info.share_type,
            info.share_flags.dfs(),
        )
        .await
    }

    /// A wrapper around [Tree::create] that creates a file on the remote server.
    /// See [Tree::create] for more information.
    pub async fn create_file(
        &self,
        file_name: &str,
        disposition: CreateDisposition,
        desired_access: FileAccessMask,
    ) -> crate::Result<Resource> {
        self.create(
            file_name,
            &FileCreateArgs {
                disposition,
                options: CreateOptions::new(),
                desired_access,
                attributes: FileAttributes::new(),
                ..Default::default()
            },
        )
        .await
    }

    /// A wrapper around [Tree::create] that creates a directory on the remote server.
    /// See [Tree::create] for more information.
    pub async fn create_directory(
        &self,
        dir_name: &str,
        disposition: CreateDisposition,
        desired_access: FileAccessMask,
    ) -> crate::Result<Resource> {
        self.create(
            dir_name,
            &FileCreateArgs {
                disposition,
                options: CreateOptions::new().with_directory_file(true),
                desired_access,
                attributes: FileAttributes::new().with_directory(true),
                ..Default::default()
            },
        )
        .await
    }

    /// A wrapper around [create][crate::tree::Tree::create] that opens an existing file or directory on the remote server.
    /// See [create][crate::tree::Tree::create] for more information.
    pub async fn open_existing(
        &self,
        file_name: &str,
        access: FileAccessMask,
    ) -> crate::Result<Resource> {
        self.create(file_name, &FileCreateArgs::make_open_existing(access))
            .await
    }

    pub fn is_dfs_root(&self) -> crate::Result<bool> {
        let info = self.handler.info()?;
        Ok(info.share_flags.dfs_root() && info.share_flags.dfs())
    }

    pub fn as_dfs_tree(&self) -> crate::Result<DfsRootTreeRef<'_>> {
        if !self.is_dfs_root()? {
            return Err(Error::InvalidState("Tree is not a DFS tree".to_string()));
        }
        Ok(DfsRootTreeRef::new(self))
    }

    /// Returns a DFS tree reference without checking if the tree is a DFS root.
    ///
    /// This is useful for querying DFS referrals on trees that may not be DFS roots.
    /// An example of this is when querying IPC$ shares on DFS namespaces, as they are not DFS roots but may still support DFS referrals.
    ///
    /// Use with caution, as calling DFS-specific methods on non-DFS trees may lead to errors.
    pub fn as_dfs_tree_unchecked(&self) -> DfsRootTreeRef<'_> {
        DfsRootTreeRef::new(self)
    }

    pub fn as_ipc_tree(&self) -> crate::Result<IpcTreeRef<'_>> {
        let info = self.handler.info()?;
        if info.share_type != ShareType::Pipe {
            return Err(Error::InvalidState(format!(
                "Tree is not IPC tree ({:?})",
                info.share_type
            )));
        }

        IpcTreeRef::new(self)
    }

    /// Disconnects from the tree (share) on the server.
    ///
    /// After calling this method, none of the resources held open by the tree are accessible.
    pub async fn disconnect(&self) -> crate::Result<()> {
        self.handler.disconnect().await?;
        Ok(())
    }

    /// Sends an FSCTL message that isn't for an open file on this tree.
    #[maybe_async]
    pub(crate) async fn fsctl_with_options<T: FsctlRequest>(
        &self,
        request: T,
        max_output_response: u32,
    ) -> crate::Result<T::Response> {
        self.handler
            .fsctl(FileId::FULL, request, max_output_response)
            .await
    }

    /// Sends the FSCTL `request` on this tree and returns the server's answer. A `signed`
    /// request is signed whatever the session's signing policy, and its response must then
    /// be signed or encrypted.
    #[maybe_async]
    async fn _fsctl<T: FsctlRequest>(
        &self,
        request: T,
        max_output_response: u32,
        signed: bool,
    ) -> crate::Result<T::Response> {
        const NO_INPUT_IN_RESPONSE: u32 = 0;
        let mut message = OutgoingMessage::new(RequestContent::Ioctl(IoctlRequest {
            ctl_code: T::FSCTL_CODE as u32,
            file_id: FileId::FULL,
            max_input_response: NO_INPUT_IN_RESPONSE,
            max_output_response,
            flags: IoctlRequestFlags::new().with_is_fsctl(true),
            buffer: request.into(),
        }));
        if signed {
            message.message.header.flags.set_signed(true);
        }
        let options = ReceiveOptions::default()
            .with_cmd(Some(Command::Ioctl))
            .with_signed_request(signed);
        let response = self
            .handler
            .sendo_recvo(message, options)
            .await?
            .message
            .content
            .to_ioctl()?
            .parse_fsctl::<T::Response>()?;
        Ok(response)
    }
}

pub(crate) struct TreeMessageHandler {
    tree_id: AtomicU32,

    upstream: Upstream,

    tree_name: String,
    info: TreeConnectInfo,
}

impl TreeMessageHandler {
    const INVALID_TREE_ID: u32 = u32::MAX;

    pub fn new(
        upstream: &Upstream,
        tree_id: u32,
        tree_name: String,
        info: TreeConnectInfo,
    ) -> HandlerReference<TreeMessageHandler> {
        HandlerReference::new(TreeMessageHandler {
            tree_id: AtomicU32::new(tree_id),
            upstream: upstream.clone(),
            info,
            tree_name,
        })
    }

    #[maybe_async]
    async fn _disconnect(upstream: Upstream, tree_id: u32, encrypt: bool) -> crate::Result<()> {
        // send and receive tree disconnect request & response.
        let request_content: RequestContent = TreeDisconnectRequest::default().into();
        let mut message = OutgoingMessage::new(request_content).with_encrypt(encrypt);
        message.message.header.tree_id = Some(tree_id);

        let _response = upstream.sendo_recv(message).await?;

        Ok(())
    }

    #[maybe_async]
    pub(crate) async fn disconnect(&self) -> crate::Result<()> {
        let tree_id = self.tree_id.swap(Self::INVALID_TREE_ID, Ordering::SeqCst);
        if tree_id == Self::INVALID_TREE_ID {
            // Already disconnected
            return Ok(());
        }
        let encrypt = self.info.share_flags.encrypt_data();
        Self::_disconnect(self.upstream.clone(), tree_id, encrypt).await
    }

    pub fn info(&self) -> crate::Result<&TreeConnectInfo> {
        if self.tree_id.load(Ordering::Relaxed) == Self::INVALID_TREE_ID {
            return Err(Error::InvalidState("Tree is closed".to_string()));
        }

        Ok(&self.info)
    }
}

impl MessageHandler for TreeMessageHandler {
    #[maybe_async]
    async fn sendo(
        &self,
        mut msg: crate::msg_handler::OutgoingMessage,
    ) -> crate::Result<crate::msg_handler::SendMessageResult> {
        self.info()?;
        // An async header (a CANCEL of a pending request) has no TreeId, but on an
        // encrypted share it must be encrypted all the same (MS-SMB2 3.2.4.1.8).
        if !msg.message.header.flags.async_command() {
            msg.message.header.tree_id = self.tree_id.load(Ordering::SeqCst).into();
        }
        if self.info.share_flags.encrypt_data() {
            msg.encrypt = true;
        }

        self.upstream.sendo(msg).await
    }

    #[maybe_async]
    async fn recvo(
        &self,
        options: crate::msg_handler::ReceiveOptions<'_>,
    ) -> crate::Result<crate::msg_handler::IncomingMessage> {
        let msg = self.upstream.recvo(options).await?;

        // A sync header always carries a TreeId; an async one has an AsyncId instead.
        if let Some(tree_id) = msg.message.header.tree_id
            && tree_id != self.tree_id.load(Ordering::SeqCst)
        {
            return Err(Error::InvalidMessage(
                "Received message for different tree, or tree disconnecting.".to_string(),
            ));
        }

        // Make sure encryption is enforced if the share requires it.
        if !msg.form.encrypted && self.info()?.share_flags.encrypt_data() {
            return Err(Error::InvalidMessage(
                "Received unencrypted message on encrypted share".to_string(),
            ));
        }

        Ok(msg)
    }
}

impl FsctlHandler for TreeMessageHandler {}

#[cfg(not(feature = "async"))]
impl Drop for TreeMessageHandler {
    fn drop(&mut self) {
        self.disconnect()
            .map_err(|e| {
                log::error!("Failed to disconnect from tree {}: {e}", self.tree_name);
                e
            })
            .ok();
    }
}

#[cfg(feature = "async")]
impl Drop for TreeMessageHandler {
    fn drop(&mut self) {
        let tree_id = self.tree_id.load(Ordering::SeqCst);
        if tree_id == Self::INVALID_TREE_ID {
            // Already dropped
            return;
        }

        let spawned =
            crate::sync_helpers::with_current_runtime("disconnecting a dropped tree", |runtime| {
                let upstream = self.upstream.clone();
                let tree_name = self.tree_name.clone();
                let encrypt = self.info.share_flags.encrypt_data();
                runtime.spawn(async move {
                    Self::_disconnect(upstream, tree_id, encrypt)
                        .await
                        .map_err(|e| {
                            log::error!("Failed to disconnect from tree {}: {e}", tree_name);
                        })
                        .ok();
                });
            });
        if let Err(e) = spawned {
            log::warn!("Tree {} was not disconnected: {e}", self.tree_name);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    // Not `super::*`: its `maybe_async::*` would make `#[test]` ambiguous in sync builds.
    use super::{Tree, TreeConnectInfo, TreeMessageHandler, Upstream};
    use crate::{
        connection::{SigningMode, transformer::tests::conn_info},
        msg_handler::HandlerReference,
    };
    use smb_msg::{Dialect, SessionFlags, ShareFlags, ShareType};

    /// A connected disk tree with id `tree_id` on `upstream`.
    pub(crate) fn tree_for_test(upstream: &Upstream, tree_id: u32) -> Tree {
        Tree {
            handler: TreeMessageHandler::new(
                upstream,
                tree_id,
                "test".into(),
                TreeConnectInfo {
                    share_type: ShareType::Disk,
                    share_flags: ShareFlags::new(),
                },
            ),
            conn_info: std::sync::Arc::new(
                crate::connection::connection_info::tests::conn_info_for_test(Default::default()),
            ),
        }
    }

    /// Whether `tree` was disconnected, or a disconnect was attempted.
    pub(crate) fn is_disconnected(tree: &Tree) -> bool {
        tree.handler.info().is_err()
    }

    /// A disk tree handler that is already disconnected, so dropping it sends nothing.
    pub(crate) fn handler_for_test(upstream: &Upstream) -> HandlerReference<TreeMessageHandler> {
        TreeMessageHandler::new(
            upstream,
            TreeMessageHandler::INVALID_TREE_ID,
            "test".into(),
            TreeConnectInfo {
                share_type: ShareType::Disk,
                share_flags: ShareFlags::new(),
            },
        )
    }

    /// MS-SMB2 3.2.4.2.4: only an authenticated, unencrypted session on 3.1.1 must sign,
    /// in every signing mode.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn tree_connect_signed_on_311_authenticated_plaintext_sessions() {
        use crate::connection::transformer::tests::ready_session;
        let named = SessionFlags::new();
        let guest = SessionFlags::new().with_is_guest(true);
        let null = SessionFlags::new().with_is_null_session(true);
        #[rustfmt::skip]
        #[cfg_attr(not(feature = "encrypt_aes128ccm"), allow(unused_mut))]
        let mut cases = vec![
            // dialect, session flags, expected
            (Dialect::Smb0311, named, true),
            (Dialect::Smb0311, guest, false),
            (Dialect::Smb0311, null, false),
            (Dialect::Smb0302, named, false),
            (Dialect::Smb021, named, false),
        ];
        // A session can encrypt only with a cipher (the fixture's keys use AES-128-CCM).
        #[cfg(feature = "encrypt_aes128ccm")]
        cases.push((
            Dialect::Smb0311,
            SessionFlags::new().with_encrypt_data(true),
            false,
        ));
        for mode in [SigningMode::Disabled, SigningMode::Enabled] {
            for (dialect, flags, expected) in cases.iter().copied() {
                // The session is set up on SMB 3.0.2; only the dialect check reads `info`.
                let mut info = conn_info(mode);
                let session = ready_session(1, flags, &info);
                info.negotiation.selected_dialect = dialect;
                let state = session.read().await.unwrap();
                let session = state.session.read().await.unwrap();
                let actual = Tree::_must_sign_connect(&info, &session).unwrap();
                assert_eq!(actual, expected, "{mode:?}, {dialect:?}, {flags:?}");
            }
        }
    }

    /// MS-SMB2 3.2.5.5: below 3.1.1, the negotiation is validated if the client offered a
    /// 3.x dialect, for a session that is not guest or anonymous, in every mode that signs.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn negotiation_validated_below_311_if_3x_offered() {
        use crate::connection::transformer::tests::ready_session;
        use Dialect::*;
        use SigningMode::*;
        let named = SessionFlags::new();
        let guest = SessionFlags::new().with_is_guest(true);
        let null = SessionFlags::new().with_is_null_session(true);
        const ALL: &[Dialect] = &Dialect::ALL;
        const ONLY_2X: &[Dialect] = &[Smb0202, Smb021];
        #[rustfmt::skip]
        let cases = [
            // dialect, offered, mode, session flags, expected
            (Smb030, ALL, Enabled, named, true),
            (Smb0302, ALL, Enabled, named, true),
            (Smb0302, ALL, RequiredUnlessGuest, named, true),
            (Smb0302, ALL, Required, named, true),
            (Smb0202, ALL, Enabled, named, true),
            (Smb021, ALL, Enabled, named, true),
            (Smb021, ALL, Required, named, true),
            (Smb021, ONLY_2X, Enabled, named, false),
            (Smb0202, ONLY_2X, Required, named, false),
            (Smb0302, ALL, Disabled, named, false),
            (Smb021, ALL, Disabled, named, false),
            (Smb0302, ALL, Enabled, guest, false),
            (Smb0302, ALL, Enabled, null, false),
            (Smb030, ALL, RequiredUnlessGuest, guest, false),
            (Smb021, ALL, RequiredUnlessGuest, null, false),
            (Smb0311, ALL, Enabled, named, false),
            (Smb0311, ALL, Required, named, false),
        ];
        for (dialect, offered, mode, flags, expected) in cases {
            // The session is set up on SMB 3.0.2; only the checks read `info`.
            let mut info = conn_info(mode);
            let session = ready_session(1, flags, &info);
            info.negotiation.selected_dialect = dialect;
            info.client.supported_dialects = offered.to_vec();
            let state = session.read().await.unwrap();
            let session = state.session.read().await.unwrap();
            let actual = Tree::_must_validate_negotiate(&info, &session).unwrap();
            assert_eq!(
                actual, expected,
                "{dialect:?}, {offered:?}, {mode:?}, {flags:?}"
            );
        }
    }
    #[cfg(feature = "sign_cmac")]
    mod loopback {
        use super::{SigningMode, Tree, conn_info};
        use crate::{
            Error, NegotiateMismatch, SecurityViolation,
            connection::{
                connection_info::ConnectionInfo,
                tests::handler_for_test as connection_handler,
                transformer::tests::session_with_channel,
                worker::{
                    Worker,
                    tests::{message, response, serve_requests, start_worker},
                },
            },
            msg_handler::{HandlerReference, OutgoingMessage},
            session::{ChannelMessageHandler, MessageSigner, SessionMessageHandler},
        };
        use binrw::BinRead;
        use smb_dtyp::Guid;
        use smb_msg::{
            Command, Dialect, EchoRequest, EchoResponse, ErrorResponse, FileId, FsctlCodes,
            GlobalCapabilities, IoctlReqData, IoctlRequestFlags, IoctlResponse,
            NegotiateSecurityMode, PlainRequest, PlainResponse, RequestContent, ResponseContent,
            SessionFlags, ShareFlags, ShareType, Status, TreeCapabilities, TreeConnectResponse,
            TreeDisconnectResponse, ValidateNegotiateInfoRequest, ValidateNegotiateInfoResponse,
        };
        use smb_transport::IoVec;
        use std::{io::Cursor, sync::Arc};

        const SESSION: u64 = 0x61;
        const TREE: u32 = 5;

        /// How the server protects an answer.
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Sign {
            No,
            Yes,
            /// Signed, then changed: the signature no longer matches.
            Tampered,
        }

        /// How the server answers FSCTL_VALIDATE_NEGOTIATE_INFO: an error response if `status`
        /// isn't success, otherwise `body`.
        #[derive(Clone, Copy, Debug)]
        struct Validation {
            sign: Sign,
            status: Status,
            body: ValidateNegotiateInfoResponse,
        }

        /// What a tree connect ended with.
        #[derive(Debug, Clone, Copy, PartialEq)]
        enum Outcome {
            Connected,
            /// Failed with this violation.
            Violation(SecurityViolation),
        }

        /// What the client sends in NEGOTIATE, in [`tree_info`].
        fn client_sent() -> ValidateNegotiateInfoRequest {
            ValidateNegotiateInfoRequest {
                capabilities: GlobalCapabilities::new().with_encryption(true),
                guid: Guid::from([0xc1; 16]),
                security_mode: NegotiateSecurityMode::new().with_signing_required(true),
                dialects: vec![Dialect::Smb021, Dialect::Smb030, Dialect::Smb0302],
            }
        }

        /// What the server answers in NEGOTIATE, in [`tree_info`] on SMB 3.0.2.
        fn negotiated() -> ValidateNegotiateInfoResponse {
            ValidateNegotiateInfoResponse {
                capabilities: GlobalCapabilities::new().with_leasing(true),
                guid: Guid::from([0x5a; 16]),
                security_mode: NegotiateSecurityMode::new().with_signing_enabled(true),
                dialect: Dialect::Smb0302,
            }
        }

        /// A signed answer of [`negotiated`].
        fn matching() -> Validation {
            Validation {
                sign: Sign::Yes,
                status: Status::Success,
                body: negotiated(),
            }
        }

        /// The connection the tree checks read: [`conn_info`] at `dialect`, with the values of
        /// [`client_sent`] and [`negotiated`]. The session's keys come from [`conn_info`].
        fn tree_info(mode: SigningMode, dialect: Dialect) -> ConnectionInfo {
            let mut info = conn_info(mode);
            let sent = client_sent();
            info.client.capabilities = sent.capabilities;
            info.client.guid = sent.guid;
            info.client.security_mode = sent.security_mode;
            info.client.supported_dialects = sent.dialects;
            let server = negotiated();
            info.negotiation.caps = server.capabilities;
            info.negotiation.server_guid = server.guid;
            info.negotiation.security_mode = server.security_mode;
            info.negotiation.selected_dialect = dialect;
            info
        }

        /// The bytes of `reply` to a request on the test tree, protected as `sign` says.
        fn protect(mut reply: PlainResponse, sign: Sign, signer: &MessageSigner) -> Vec<u8> {
            reply.header.tree_id = Some(TREE);
            reply.header.flags.set_signed(sign != Sign::No);
            let mut raw = IoVec::from(message(&reply));
            if sign != Sign::No {
                let mut signer = signer.clone();
                signer.sign_message(&mut reply.header, &mut raw).unwrap();
            }
            let mut raw = raw.consolidate().clone();
            if sign == Sign::Tampered {
                *raw.last_mut().unwrap() ^= 1;
            }
            raw
        }

        /// The server's answer to `request`.
        fn answer(
            request: &PlainRequest,
            tree_signed: bool,
            validation: Validation,
            signer: &MessageSigner,
        ) -> Vec<u8> {
            let command = request.header.command;
            let reply = |content: ResponseContent| {
                response(command, request.header.message_id, SESSION, content)
            };
            match command {
                Command::TreeConnect => {
                    let content = TreeConnectResponse {
                        share_type: ShareType::Disk,
                        share_flags: ShareFlags::new(),
                        capabilities: TreeCapabilities::new(),
                        maximal_access: 0x1f01ff,
                    };
                    let sign = if tree_signed { Sign::Yes } else { Sign::No };
                    protect(reply(content.into()), sign, signer)
                }
                Command::Ioctl if validation.status == Status::Success => {
                    let content = IoctlResponse {
                        ctl_code: FsctlCodes::ValidateNegotiateInfo as u32,
                        file_id: FileId::FULL,
                        in_buffer: vec![],
                        out_buffer: message(&validation.body),
                    };
                    protect(reply(content.into()), validation.sign, signer)
                }
                Command::Ioctl => {
                    let mut error = reply(ErrorResponse { error_data: vec![] }.into());
                    error.header.status = validation.status as u32;
                    protect(error, validation.sign, signer)
                }
                // Signed, as on a session that signs.
                Command::TreeDisconnect => protect(
                    reply(TreeDisconnectResponse::default().into()),
                    Sign::Yes,
                    signer,
                ),
                Command::Echo => message(&response(
                    command,
                    request.header.message_id,
                    0,
                    EchoResponse::default(),
                )),
                _ => panic!("unexpected request {command:?}"),
            }
        }

        /// Connects to a tree on a named session set up on SMB 3.0.2 with `mode`, over a
        /// connection negotiated at `dialect` ([`tree_info`]). The server signs its
        /// TREE_CONNECT response if `tree_signed`, and answers FSCTL_VALIDATE_NEGOTIATE_INFO
        /// with `validation`. Returns the outcome, and the requests the server received
        /// before the first TREE_DISCONNECT or ECHO.
        ///
        /// Checks that a violation that drops the connection fails a later request with it,
        /// and that the connection stays otherwise.
        #[maybe_async::maybe_async]
        async fn connect(
            mode: SigningMode,
            dialect: Dialect,
            tree_signed: bool,
            validation: Validation,
        ) -> (Outcome, Vec<PlainRequest>) {
            let info = conn_info(mode);
            let session = session_with_channel(SESSION, SessionFlags::new(), &info);
            let signer = {
                let state = session.read().await.unwrap();
                state.channel.as_ref().unwrap().signer().unwrap().clone()
            };
            let (addr, server) = serve_requests(move |request| {
                let request = PlainRequest::read_le(&mut Cursor::new(request)).unwrap();
                Some(answer(&request, tree_signed, validation, &signer))
            });
            let worker = start_worker(addr).await;
            worker.negotaite_complete(&info).await.unwrap();
            worker.session_started(&session).await.unwrap();
            let channel = ChannelMessageHandler::make_for_setup(
                &session,
                &connection_handler(worker.clone()),
                false,
            )
            .await
            .unwrap();
            let upstream =
                HandlerReference::new(SessionMessageHandler::new(HandlerReference::new(channel)));

            let tree_info = Arc::new(tree_info(mode, dialect));
            let result = Tree::connect(r"\\server\share", &upstream, &tree_info).await;
            let outcome = match &result {
                Ok(_) => Outcome::Connected,
                Err(Error::SecurityViolation(violation)) => Outcome::Violation(*violation),
                Err(e) => panic!("unexpected error: {e:?}"),
            };
            drop(result);

            let echo = worker
                .send(OutgoingMessage::new(EchoRequest::default().into()))
                .await;
            match &outcome {
                Outcome::Violation(violation) if violation.should_disconnect() => assert!(
                    matches!(&echo, Err(Error::SecurityViolation(v)) if v == violation),
                    "{echo:?}"
                ),
                _ => assert!(echo.is_ok(), "{echo:?}"),
            }
            worker.stop().await.ok();
            drop((upstream, session, worker));
            let requests = server
                .join()
                .unwrap()
                .iter()
                .map(|request| PlainRequest::read_le(&mut Cursor::new(request)).unwrap())
                .take_while(|request| {
                    ![Command::TreeDisconnect, Command::Echo].contains(&request.header.command)
                })
                .collect();
            (outcome, requests)
        }

        /// Checks that `request` is the FSCTL_VALIDATE_NEGOTIATE_INFO of MS-SMB2 3.2.5.5: signed,
        /// on the tree, on no file, with what the client sent in NEGOTIATE, and room for the
        /// 24-byte response (2.2.32.6).
        fn assert_validate_request(request: &PlainRequest, name: &str) {
            assert!(request.header.flags.signed(), "{name}: not signed");
            assert_eq!(request.header.tree_id, Some(TREE), "{name}");
            let RequestContent::Ioctl(ioctl) = &request.content else {
                panic!("{name}: not an IOCTL: {:?}", request.content);
            };
            assert_eq!(
                ioctl.ctl_code,
                FsctlCodes::ValidateNegotiateInfo as u32,
                "{name}"
            );
            assert_eq!(ioctl.file_id, FileId::FULL, "{name}");
            assert_eq!(
                ioctl.flags,
                IoctlRequestFlags::new().with_is_fsctl(true),
                "{name}"
            );
            assert_eq!(ioctl.max_input_response, 0, "{name}");
            assert_eq!(ioctl.max_output_response, 24, "{name}");
            let expected = IoctlReqData::FsctlValidateNegotiateInfo(client_sent());
            assert_eq!(ioctl.buffer, expected, "{name}");
        }

        /// MS-SMB2 3.2.5.5, 3.2.5.14.12: below 3.1.1, a named session validates the negotiation
        /// after TREE_CONNECT with a signed FSCTL_VALIDATE_NEGOTIATE_INFO, also when the session
        /// doesn't sign. The answer must be signed and match the server's NEGOTIATE response, or
        /// the connection is dropped. A signed error is accepted only on 2.x, from a server
        /// that implements only 2.x. The client used to skip the validation, so a downgraded
        /// negotiation went unnoticed.
        #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
        async fn negotiation_is_validated() {
            use SecurityViolation::*;
            use SigningMode::{Enabled, Required};
            let with = |sign, change: fn(&mut ValidateNegotiateInfoResponse)| {
                let mut body = negotiated();
                change(&mut body);
                Validation {
                    sign,
                    status: Status::Success,
                    body,
                }
            };
            let error = |sign, status| Validation {
                sign,
                status,
                body: negotiated(),
            };
            let mismatch = |validation: Validation| {
                Outcome::Violation(NegotiateValidationMismatch(NegotiateMismatch {
                    negotiated: negotiated(),
                    validated: validation.body,
                }))
            };
            let failed = |status: Status| {
                Outcome::Violation(NegotiateValidationFailed {
                    status: status as u32,
                })
            };
            let unsigned = Outcome::Violation(UnsignedMessage {
                command: Command::Ioctl,
            });
            let wrong_caps = with(Sign::Yes, |v| v.capabilities.set_encryption(true));
            let wrong_guid = with(Sign::Yes, |v| v.guid = Guid::from([0x77; 16]));
            let wrong_mode = with(Sign::Yes, |v| v.security_mode.set_signing_required(true));
            let wrong_dialect = with(Sign::Yes, |v| v.dialect = Dialect::Smb030);
            let unsigned_wrong = with(Sign::No, |v| v.dialect = Dialect::Smb030);
            #[rustfmt::skip]
            let cases = [
                // name, mode, validation, expected
                ("match", Enabled, matching(), Outcome::Connected),
                ("match, session signs", Required, matching(), Outcome::Connected),
                ("unsigned match", Enabled, with(Sign::No, |_| {}), unsigned),
                ("tampered match", Enabled, with(Sign::Tampered, |_| {}),
                    Outcome::Violation(InvalidSignature { command: Command::Ioctl, message_id: 0 })),
                ("wrong capabilities", Enabled, wrong_caps, mismatch(wrong_caps)),
                ("wrong server GUID", Enabled, wrong_guid, mismatch(wrong_guid)),
                ("wrong security mode", Enabled, wrong_mode, mismatch(wrong_mode)),
                ("wrong dialect", Required, wrong_dialect, mismatch(wrong_dialect)),
                ("unsigned mismatch", Enabled, unsigned_wrong, unsigned),
                ("signed ACCESS_DENIED", Enabled, error(Sign::Yes, Status::AccessDenied),
                    failed(Status::AccessDenied)),
                ("signed NOT_SUPPORTED", Enabled, error(Sign::Yes, Status::NotSupported),
                    failed(Status::NotSupported)),
                ("signed INVALID_DEVICE_REQUEST", Enabled,
                    error(Sign::Yes, Status::InvalidDeviceRequest0),
                    failed(Status::InvalidDeviceRequest0)),
                ("unsigned NOT_SUPPORTED", Enabled, error(Sign::No, Status::NotSupported),
                    unsigned),
            ];
            for (name, mode, validation, expected) in cases {
                let (actual, requests) = connect(mode, Dialect::Smb0302, true, validation).await;
                let commands: Vec<_> = requests.iter().map(|r| r.header.command).collect();
                assert_eq!(commands, [Command::TreeConnect, Command::Ioctl], "{name}");
                assert_validate_request(&requests[1], name);
                // The tampered answer's violation names the IOCTL's message ID.
                let expected = match expected {
                    Outcome::Violation(InvalidSignature { command, .. }) => {
                        let message_id = requests[1].header.message_id;
                        Outcome::Violation(InvalidSignature {
                            command,
                            message_id,
                        })
                    }
                    expected => expected,
                };
                assert_eq!(actual, expected, "{name}");
            }

            // On SMB 2.1, with 3.x offered, a signed error is a 2.x server's answer. A 3.x
            // server answers with its real dialect.
            let on_21 = ValidateNegotiateInfoResponse {
                dialect: Dialect::Smb021,
                ..negotiated()
            };
            let downgraded = Outcome::Violation(NegotiateValidationMismatch(NegotiateMismatch {
                negotiated: on_21,
                validated: negotiated(),
            }));
            let matching_21 = Validation {
                body: on_21,
                ..matching()
            };
            #[rustfmt::skip]
            let cases = [
                // name, validation, expected
                ("match", matching_21, Outcome::Connected),
                ("signed NOT_SUPPORTED", error(Sign::Yes, Status::NotSupported), Outcome::Connected),
                ("unsigned NOT_SUPPORTED", error(Sign::No, Status::NotSupported), unsigned),
                ("signed, the server's real dialect", matching(), downgraded),
            ];
            for (name, validation, expected) in cases {
                let name = format!("SMB 2.1, {name}");
                let (actual, requests) = connect(Enabled, Dialect::Smb021, true, validation).await;
                let commands: Vec<_> = requests.iter().map(|r| r.header.command).collect();
                assert_eq!(commands, [Command::TreeConnect, Command::Ioctl], "{name}");
                assert_validate_request(&requests[1], &name);
                assert_eq!(actual, expected, "{name}");
            }
        }

        /// The server signs its response to a signed TREE_CONNECT (MS-SMB2 3.3.4.1.1), as on SMB
        /// 3.1.1 under `SigningMode::Enabled`. An unsigned response isn't authentic, so it drops
        /// the connection: its share flags can't be trusted. It used to be accepted.
        #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
        async fn signed_tree_connect_needs_a_signed_response() {
            let unsigned = Outcome::Violation(SecurityViolation::UnsignedMessage {
                command: Command::TreeConnect,
            });
            for (signed, expected) in [(true, Outcome::Connected), (false, unsigned)] {
                let (actual, requests) =
                    connect(SigningMode::Enabled, Dialect::Smb0311, signed, matching()).await;
                assert_eq!(actual, expected, "signed: {signed}");
                // On 3.1.1, no FSCTL: the preauthentication hash protects the negotiation.
                let commands: Vec<_> = requests.iter().map(|r| r.header.command).collect();
                assert_eq!(commands, [Command::TreeConnect], "signed: {signed}");
                assert!(requests[0].header.flags.signed(), "request not signed");
            }
        }
    }
}
