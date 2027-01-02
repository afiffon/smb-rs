use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use maybe_async::*;
use smb_msg::{
    Command, Dialect, FileId, FsctlRequest, IoctlRequest, IoctlRequestFlags, Status,
    ValidateNegotiateInfoRequest, ValidateNegotiateInfoResponse,
};

use crate::FileCreateArgs;
use crate::connection::SigningMode;
use crate::connection::connection_info::ConnectionInfo;
use crate::msg_handler::{IncomingMessage, ReceiveOptions};
use smb_fscc::{FileAccessMask, FileAttributes};
use smb_msg::{
    CreateOptions, RequestContent, ShareFlags, ShareType,
    create::CreateDisposition,
    tree_connect::{TreeConnectRequest, TreeDisconnectRequest},
};

use crate::{
    Error, NegotiateMismatch, Resource, SecurityPolicyError, SecurityViolation,
    msg_handler::{HandlerReference, MessageHandler},
    session::{SessionInfo, SessionMessageHandler},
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

    /// STATUS_FILE_CLOSED (MS-ERREF 2.3.1), which older servers return for
    /// FSCTL_VALIDATE_NEGOTIATE_INFO (MS-SMB2 3.2.5.14.12). [`Status`] has no variant for it.
    const STATUS_FILE_CLOSED: u32 = 0xC000_0128;

    /// MS-SMB2 3.2.5.5: after a TREE_CONNECT on a session that is not guest or anonymous,
    /// the client validates the negotiation with FSCTL_VALIDATE_NEGOTIATE_INFO, unless the
    /// dialect is 3.1.1, whose preauthentication hash protects the negotiation instead.
    ///
    /// Only needed if the client offered an SMB 3.x dialect: otherwise nothing better could
    /// have been negotiated. [`SigningMode::Disabled`] can't sign the request, so it doesn't
    /// validate. `session` must be ready.
    fn _must_validate_negotiate(
        conn_info: &ConnectionInfo,
        session: &SessionInfo,
    ) -> crate::Result<bool> {
        Ok(conn_info.negotiation.selected_dialect < Dialect::Smb0311
            && conn_info
                .client
                .supported_dialects
                .iter()
                .any(|dialect| *dialect >= Dialect::Smb030)
            && conn_info.config.signing_mode != SigningMode::Disabled
            && !session.is_guest_or_null()?)
    }

    /// Fails with [`SecurityViolation::UnsignedMessage`], and reports it so that the
    /// connection is dropped, if `response` answers a signed request but is neither signed nor
    /// encrypted. The response of a session that signs or encrypts is checked by its channel
    /// already; this covers one that doesn't, whose request was signed anyway.
    async fn _require_signed_response(
        upstream: &Upstream,
        response: &IncomingMessage,
    ) -> crate::Result<()> {
        if response.form.signed_or_encrypted() {
            return Ok(());
        }
        let command = response.message.header.command;
        Err(upstream
            .report_violation(SecurityViolation::UnsignedMessage { command })
            .await)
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
        // send and receive tree request & response.
        let response = upstream.sendo_recv(request).await?;
        // The server signs the response to a signed request (MS-SMB2 3.3.4.1.1). An unsigned
        // one isn't authentic, and its share flags (such as ENCRYPT_DATA) can't be trusted.
        if must_sign {
            Self::_require_signed_response(upstream, &response).await?;
        }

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

    /// Sends FSCTL_VALIDATE_NEGOTIATE_INFO on this tree, and checks that the server's answer
    /// matches the negotiation (MS-SMB2 3.2.5.5, 3.2.5.14.12). The request is signed whatever
    /// the session's signing policy, and the response must be signed (or encrypted): only then
    /// does it come from the server.
    ///
    /// A mismatch is a [`SecurityViolation::NegotiateValidationMismatch`], which drops the
    /// connection. A server that doesn't implement the FSCTL may answer with an error (for
    /// example older servers, and servers on SMB 2.x); a signed one is authentic, so it is
    /// accepted.
    async fn _validate_negotiate(&self, upstream: &Upstream) -> crate::Result<()> {
        const NOT_IMPLEMENTED_STATUSES: [u32; 3] = [
            Status::NotSupported as u32,
            Status::InvalidDeviceRequest0 as u32,
            Tree::STATUS_FILE_CLOSED,
        ];
        // MS-SMB2 2.2.32.6: the response is 24 bytes.
        const RESPONSE_SIZE: u32 = 24;

        let conn_info = &self.conn_info;
        let sent = &conn_info.client;
        let request = ValidateNegotiateInfoRequest {
            capabilities: sent.capabilities,
            guid: sent.guid,
            security_mode: sent.security_mode,
            dialects: sent.supported_dialects.clone(),
        };
        let mut message = OutgoingMessage::new(RequestContent::Ioctl(IoctlRequest {
            ctl_code: ValidateNegotiateInfoRequest::FSCTL_CODE as u32,
            file_id: FileId::FULL,
            max_input_response: 0,
            max_output_response: RESPONSE_SIZE,
            flags: IoctlRequestFlags::new().with_is_fsctl(true),
            buffer: request.into(),
        }));
        message.message.header.flags.set_signed(true);
        // The status is checked below, once the response is known to be authentic.
        let options = ReceiveOptions::default()
            .with_cmd(Some(Command::Ioctl))
            .with_skip_status_check(true);
        let response = self.handler.sendo_recvo(message, options).await?;
        Self::_require_signed_response(upstream, &response).await?;

        let status = response.message.header.status;
        if NOT_IMPLEMENTED_STATUSES.contains(&status) {
            log::debug!(
                "Server does not implement FSCTL_VALIDATE_NEGOTIATE_INFO (status {status:#x})."
            );
            return Ok(());
        }
        let response = response.check_status(&ReceiveOptions::default())?;
        let validated = response
            .message
            .content
            .to_ioctl()?
            .parse_fsctl::<ValidateNegotiateInfoResponse>()?;

        let negotiation = &conn_info.negotiation;
        let negotiated_caps = u32::from_le_bytes(negotiation.caps.into_bytes());
        let validated_caps = u32::from_le_bytes(validated.capabilities.into_bytes());
        let mismatch = if validated_caps != negotiated_caps {
            NegotiateMismatch::Capabilities {
                negotiated: negotiated_caps,
                validated: validated_caps,
            }
        } else if validated.guid != negotiation.server_guid {
            NegotiateMismatch::ServerGuid {
                negotiated: negotiation.server_guid,
                validated: validated.guid,
            }
        } else if validated.security_mode != negotiation.security_mode {
            NegotiateMismatch::SecurityMode {
                negotiated: negotiation.security_mode,
                validated: validated.security_mode,
            }
        } else if validated.dialect != negotiation.selected_dialect {
            NegotiateMismatch::Dialect {
                negotiated: negotiation.selected_dialect,
                validated: validated.dialect,
            }
        } else {
            log::debug!("Negotiation validated.");
            return Ok(());
        };
        Err(upstream
            .report_violation(SecurityViolation::NegotiateValidationMismatch(mismatch))
            .await)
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

    // TODO: Make it common with ResourceHandle::fsctl_with_options
    #[maybe_async]
    pub(crate) async fn fsctl_with_options<T: FsctlRequest>(
        &self,
        request: T,
        max_output_response: u32,
    ) -> crate::Result<T::Response> {
        const NO_INPUT_IN_RESPONSE: u32 = 0;
        let response = self
            .handler
            .send_recv(RequestContent::Ioctl(IoctlRequest {
                ctl_code: T::FSCTL_CODE as u32,
                file_id: FileId::FULL,
                max_input_response: NO_INPUT_IN_RESPONSE,
                max_output_response,
                flags: IoctlRequestFlags::new().with_is_fsctl(true),
                buffer: request.into(),
            }))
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
        if !msg.message.header.flags.async_command() {
            msg.message.header.tree_id = self.tree_id.load(Ordering::SeqCst).into();
            if self.info.share_flags.encrypt_data() {
                msg.encrypt = true;
            }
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
        msg_handler::{HandlerReference, OutgoingMessage},
    };
    use smb_msg::{Dialect, SessionFlags, ShareFlags, ShareType};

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

    /// How the loopback server of [`connect_and_validate`] answers a request.
    #[derive(Clone, Copy, Debug)]
    enum Answer {
        /// A TREE_CONNECT response for a disk share.
        Tree { signed: bool },
        /// An FSCTL_VALIDATE_NEGOTIATE_INFO response.
        Validate { signed: bool, body: Validation },
    }

    #[derive(Clone, Copy, Debug)]
    enum Validation {
        /// The values of the negotiation in [`conn_info`] on SMB 3.0.2.
        Match,
        /// [`Validation::Match`], with the field of this mismatch set to its `validated` value.
        Wrong(crate::NegotiateMismatch),
        /// An error response with this status.
        Status(u32),
    }

    const SESSION: u64 = 0x61;
    const TREE: u32 = 5;

    /// The bytes of `answer` to the request with `message_id`, signed with `signer` if it
    /// says so.
    fn answer(answer: Answer, message_id: u64, signer: &crate::session::MessageSigner) -> Vec<u8> {
        use crate::NegotiateMismatch;
        use crate::connection::worker::tests::{message, response};
        use smb_dtyp::Guid;
        use smb_msg::{
            Command, ErrorResponse, FileId, FsctlCodes, GlobalCapabilities, IoctlResponse,
            NegotiateSecurityMode, ResponseContent, TreeCapabilities, TreeConnectResponse,
            ValidateNegotiateInfoResponse,
        };
        use smb_transport::IoVec;

        let (command, signed, status, content): (_, _, u32, ResponseContent) = match answer {
            Answer::Tree { signed } => (
                Command::TreeConnect,
                signed,
                0,
                TreeConnectResponse {
                    share_type: ShareType::Disk,
                    share_flags: ShareFlags::new(),
                    capabilities: TreeCapabilities::new(),
                    maximal_access: 0x1f01ff,
                }
                .into(),
            ),
            Answer::Validate {
                signed,
                body: Validation::Status(status),
            } => (
                Command::Ioctl,
                signed,
                status,
                ErrorResponse { error_data: vec![] }.into(),
            ),
            Answer::Validate { signed, body } => {
                // `conn_info`: no capabilities, a zero GUID, and SecurityMode 0.
                let mut validated = ValidateNegotiateInfoResponse {
                    capabilities: GlobalCapabilities::new(),
                    guid: Guid::default(),
                    security_mode: NegotiateSecurityMode::new(),
                    dialect: Dialect::Smb0302,
                };
                if let Validation::Wrong(mismatch) = body {
                    match mismatch {
                        NegotiateMismatch::Capabilities { validated: v, .. } => {
                            validated.capabilities = GlobalCapabilities::from_bytes(v.to_le_bytes())
                        }
                        NegotiateMismatch::ServerGuid { validated: v, .. } => validated.guid = v,
                        NegotiateMismatch::SecurityMode { validated: v, .. } => {
                            validated.security_mode = v
                        }
                        NegotiateMismatch::Dialect { validated: v, .. } => validated.dialect = v,
                    }
                }
                let out_buffer = message(&validated);
                (
                    Command::Ioctl,
                    signed,
                    0,
                    IoctlResponse {
                        ctl_code: FsctlCodes::ValidateNegotiateInfo as u32,
                        file_id: FileId::FULL,
                        in_buffer: vec![],
                        out_buffer,
                    }
                    .into(),
                )
            }
        };
        let mut reply = response(command, message_id, SESSION, content);
        reply.header.status = status;
        reply.header.tree_id = Some(TREE);
        reply.header.flags.set_signed(signed);
        let mut raw = IoVec::from(message(&reply));
        if signed {
            let mut signer = signer.clone();
            signer.sign_message(&mut reply.header, &mut raw).unwrap();
        }
        raw.consolidate().clone()
    }

    /// Answers each request with the next of `answers`, a TREE_DISCONNECT or ECHO after
    /// them. Returns the commands it received.
    fn serve_tree(
        answers: Vec<Answer>,
        signer: crate::session::MessageSigner,
    ) -> (
        std::net::SocketAddr,
        std::thread::JoinHandle<Vec<smb_msg::Command>>,
    ) {
        use crate::connection::worker::tests::{frame, message, response};
        use binrw::BinRead;
        use smb_msg::{Command, EchoResponse, TreeDisconnectResponse};
        use smb_transport::IoVec;
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut answers = answers.into_iter();
            let mut commands = vec![];
            loop {
                let mut len = [0; 4];
                if socket.read_exact(&mut len).is_err() {
                    return commands;
                }
                let mut request = vec![0; u32::from_be_bytes(len) as usize];
                // The client may close the connection at any point once it is done.
                if socket.read_exact(&mut request).is_err() {
                    return commands;
                }
                let command =
                    Command::read_le(&mut std::io::Cursor::new(&request[12..14])).unwrap();
                let message_id = u64::from_le_bytes(request[24..32].try_into().unwrap());
                commands.push(command);
                let reply = match command {
                    // Signed, as for a session that signs.
                    Command::TreeDisconnect => {
                        let mut reply = response(
                            command,
                            message_id,
                            SESSION,
                            TreeDisconnectResponse::default(),
                        );
                        reply.header.flags.set_signed(true);
                        let mut raw = IoVec::from(message(&reply));
                        let mut signer = signer.clone();
                        signer.sign_message(&mut reply.header, &mut raw).unwrap();
                        raw.consolidate().clone()
                    }
                    Command::Echo => {
                        message(&response(command, message_id, 0, EchoResponse::default()))
                    }
                    _ => answer(
                        answers.next().expect("no more answers"),
                        message_id,
                        &signer,
                    ),
                };
                if socket.write_all(&frame(reply)).is_err() {
                    return commands;
                }
            }
        });
        (addr, server)
    }

    /// What [`connect_and_validate`] saw.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Outcome {
        Connected,
        /// The connection was dropped for this violation.
        Violation(crate::SecurityViolation),
        /// The tree connect failed with this status, and the connection stays.
        Status(u32),
    }

    /// Connects to a tree on a session set up on SMB 3.0.2 with `flags` and `mode`, over a
    /// connection negotiated at `dialect` after the client offered `offered`. Returns the
    /// outcome and the commands that the server received before the first TREE_DISCONNECT
    /// or ECHO.
    #[maybe_async::maybe_async]
    async fn connect_and_validate(
        mode: SigningMode,
        dialect: Dialect,
        offered: &[Dialect],
        flags: SessionFlags,
        answers: Vec<Answer>,
    ) -> (Outcome, Vec<smb_msg::Command>) {
        use crate::{
            Error,
            connection::{
                tests::handler_for_test as connection_handler,
                transformer::tests::session_with_channel,
                worker::{Worker, tests::start_worker},
            },
            session::{ChannelMessageHandler, SessionMessageHandler},
        };
        use smb_msg::{Command, EchoRequest};
        use std::sync::Arc;

        let info = conn_info(mode);
        let session = session_with_channel(SESSION, flags, &info);
        let signer = {
            let state = session.read().await.unwrap();
            state.channel.as_ref().unwrap().signer().unwrap().clone()
        };
        let (addr, server) = serve_tree(answers, signer);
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

        // Only the tree's checks read this one: the session's keys come from `info`.
        let mut tree_info = conn_info(mode);
        tree_info.negotiation.selected_dialect = dialect;
        tree_info.client.supported_dialects = offered.to_vec();
        let result = Tree::connect(r"\\server\share", &upstream, &Arc::new(tree_info)).await;
        let outcome = match &result {
            Ok(_) => Outcome::Connected,
            Err(Error::SecurityViolation(violation)) => Outcome::Violation(*violation),
            Err(Error::ReceivedErrorMessage(status, _)) => Outcome::Status(*status),
            Err(e) => panic!("unexpected error: {e:?}"),
        };
        drop(result);

        // A dropped connection fails every later request with the violation.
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
        let commands = server.join().unwrap();
        let commands = commands
            .into_iter()
            .take_while(|c| ![Command::TreeDisconnect, Command::Echo].contains(c))
            .collect();
        (outcome, commands)
    }

    /// MS-SMB2 3.2.5.5: a client that offered SMB 3.x and negotiated a lower dialect than 3.1.1
    /// validates the negotiation after a TREE_CONNECT, with a signed
    /// FSCTL_VALIDATE_NEGOTIATE_INFO. The response must be signed and match what the client
    /// received in NEGOTIATE, or the connection is dropped. A signed error from a server that
    /// doesn't implement the FSCTL is accepted. The client used to skip the validation, so a
    /// downgraded negotiation went unnoticed.
    #[cfg(feature = "sign_cmac")]
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn downgraded_negotiation_is_validated() {
        use crate::{NegotiateMismatch, SecurityViolation::*};
        use Answer::*;
        use Validation::*;
        use smb_dtyp::Guid;
        use smb_msg::{Command, GlobalCapabilities, NegotiateSecurityMode, Status};

        const ALL: &[Dialect] = &Dialect::ALL;
        let named = SessionFlags::new();
        let tree = Tree { signed: true };
        let validate = |signed, body| Validate { signed, body };
        // Each differs from the negotiation in `conn_info` on SMB 3.0.2: no capabilities, a
        // zero GUID, and SecurityMode 0.
        let capabilities = NegotiateMismatch::Capabilities {
            negotiated: 0,
            validated: u32::from_le_bytes(
                GlobalCapabilities::new().with_encryption(true).into_bytes(),
            ),
        };
        let server_guid = NegotiateMismatch::ServerGuid {
            negotiated: Guid::default(),
            validated: Guid::generate(),
        };
        let security_mode = NegotiateMismatch::SecurityMode {
            negotiated: NegotiateSecurityMode::new(),
            validated: NegotiateSecurityMode::new().with_signing_required(true),
        };
        let dialect = NegotiateMismatch::Dialect {
            negotiated: Dialect::Smb0302,
            validated: Dialect::Smb0311,
        };
        let mismatch = |m| Outcome::Violation(NegotiateValidationMismatch(m));
        let unsigned = Outcome::Violation(UnsignedMessage {
            command: Command::Ioctl,
        });
        let not_supported = Status::NotSupported as u32;
        let file_closed = super::Tree::STATUS_FILE_CLOSED;
        let access_denied = Status::AccessDenied as u32;
        #[rustfmt::skip]
        let cases = vec![
            // name, mode, answers, expected
            ("match", SigningMode::Enabled, vec![tree, validate(true, Match)], Outcome::Connected),
            ("match, session signs", SigningMode::Required,
                vec![tree, validate(true, Match)], Outcome::Connected),
            ("unsigned match", SigningMode::Enabled, vec![tree, validate(false, Match)], unsigned),
            ("signed, wrong capabilities", SigningMode::Enabled,
                vec![tree, validate(true, Wrong(capabilities))], mismatch(capabilities)),
            ("signed, wrong server GUID", SigningMode::Enabled,
                vec![tree, validate(true, Wrong(server_guid))], mismatch(server_guid)),
            ("signed, wrong security mode", SigningMode::Enabled,
                vec![tree, validate(true, Wrong(security_mode))], mismatch(security_mode)),
            ("signed, wrong dialect", SigningMode::Required,
                vec![tree, validate(true, Wrong(dialect))], mismatch(dialect)),
            ("unsigned mismatch", SigningMode::Enabled,
                vec![tree, validate(false, Wrong(security_mode))], unsigned),
            ("signed NOT_SUPPORTED", SigningMode::Enabled,
                vec![tree, validate(true, Status(not_supported))], Outcome::Connected),
            ("signed FILE_CLOSED", SigningMode::Enabled,
                vec![tree, validate(true, Status(file_closed))], Outcome::Connected),
            ("unsigned NOT_SUPPORTED", SigningMode::Enabled,
                vec![tree, validate(false, Status(not_supported))], unsigned),
            ("signed ACCESS_DENIED", SigningMode::Enabled,
                vec![tree, validate(true, Status(access_denied))], Outcome::Status(access_denied)),
        ];
        for (name, mode, answers, expected) in cases {
            let (actual, commands) =
                connect_and_validate(mode, Dialect::Smb0302, ALL, named, answers).await;
            assert_eq!(actual, expected, "{name}");
            assert_eq!(commands, [Command::TreeConnect, Command::Ioctl], "{name}");
        }

        // No validation: SMB 3.1.1, no SMB 3.x offered, a guest session, or signing disabled.
        #[rustfmt::skip]
        let skipped = [
            ("SMB 3.1.1", SigningMode::Enabled, Dialect::Smb0311, ALL, named),
            ("only SMB 2.x offered", SigningMode::Enabled, Dialect::Smb021,
                &[Dialect::Smb0202, Dialect::Smb021][..], named),
            ("guest session", SigningMode::Enabled, Dialect::Smb0302, ALL,
                SessionFlags::new().with_is_guest(true)),
            ("signing disabled", SigningMode::Disabled, Dialect::Smb0302, ALL, named),
        ];
        for (name, mode, dialect, offered, flags) in skipped {
            let (actual, commands) =
                connect_and_validate(mode, dialect, offered, flags, vec![tree]).await;
            assert_eq!(actual, Outcome::Connected, "{name}");
            assert_eq!(commands, [Command::TreeConnect], "{name}");
        }
    }

    /// The server signs its response to a signed TREE_CONNECT (MS-SMB2 3.3.4.1.1), as on SMB
    /// 3.1.1 under `SigningMode::Enabled`. An unsigned response isn't authentic, so it drops
    /// the connection: its share flags can't be trusted. It used to be accepted.
    #[cfg(feature = "sign_cmac")]
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn signed_tree_connect_needs_a_signed_response() {
        use smb_msg::Command;
        let unsigned = Outcome::Violation(crate::SecurityViolation::UnsignedMessage {
            command: Command::TreeConnect,
        });
        for (signed, expected) in [(true, Outcome::Connected), (false, unsigned)] {
            let answers = vec![Answer::Tree { signed }];
            let (actual, _) = connect_and_validate(
                SigningMode::Enabled,
                Dialect::Smb0311,
                &Dialect::ALL,
                SessionFlags::new(),
                answers,
            )
            .await;
            assert_eq!(actual, expected, "signed: {signed}");
        }
    }
}
