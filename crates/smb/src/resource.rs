use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use maybe_async::*;
use smb_dtyp::SecurityDescriptor;
use smb_fscc::*;
use smb_msg::*;
use time::PrimitiveDateTime;

use crate::{
    Error,
    connection::connection_info::ConnectionInfo,
    msg_handler::{
        AsyncIds, HandlerReference, IncomingMessage, MessageHandler, OutgoingMessage,
        ReceiveOptions, SendMessageResult,
    },
    sync_helpers::finish_on_drop,
    tree::TreeMessageHandler,
};

pub mod directory;
pub mod file;
pub mod file_util;
pub mod pipe;

pub use directory::*;
pub use file::*;
pub use file_util::*;
pub use pipe::*;

type Upstream = HandlerReference<TreeMessageHandler>;

/// Arguments for creating or opening a resource (MS-SMB2 2.2.13).
/// Start with a `make_*` constructor or [`Default`], then customize with setters
/// or `with_*` methods.
///
/// ```
/// use smb::{FileCreateArgs, ShareAccessFlags};
/// let args = FileCreateArgs::make_create_new(Default::default(), Default::default())
///     .with_share_access(ShareAccessFlags::new().with_read(true));
/// assert!(args.share_access().read());
/// ```
#[derive(Clone, getset::CopyGetters, getset::Setters, getset::WithSetters)]
#[getset(get_copy = "pub", set = "pub", set_with = "pub")]
pub struct FileCreateArgs {
    /// How to handle an existing resource or a missing resource.
    pub(crate) disposition: CreateDisposition,
    /// Attributes to apply when creating the resource.
    pub(crate) attributes: FileAttributes,
    /// Options controlling how the resource is opened, such as directory access.
    pub(crate) options: CreateOptions,
    /// Access requested for this handle, independently of access allowed to other opens.
    pub(crate) desired_access: FileAccessMask,
    /// Access allowed to other opens. By default, writes from other handles are
    /// allowed unless a constructor was used to request write or append access.
    /// Empty flags request exclusive access. Ignored for pipe and printer shares.
    pub(crate) share_access: ShareAccessFlags,
    /// Request POSIX semantics with this creation mode. Use `Some(PosixMode::new())` to open
    /// an existing file. Requires negotiated POSIX extension support.
    #[cfg(feature = "posix")]
    pub(crate) posix_mode: Option<PosixMode>,
}

impl Default for FileCreateArgs {
    fn default() -> Self {
        Self {
            disposition: CreateDisposition::default(),
            attributes: FileAttributes::new(),
            options: CreateOptions::new(),
            desired_access: FileAccessMask::new(),
            share_access: ShareAccessFlags::new()
                .with_read(true)
                .with_write(true)
                .with_delete(true),
            #[cfg(feature = "posix")]
            posix_mode: None,
        }
    }
}

impl FileCreateArgs {
    /// Opens an existing resource. Access masks requesting writes deny concurrent writers.
    pub fn make_open_existing(access: FileAccessMask) -> FileCreateArgs {
        let writes = access.file_write_data()
            || access.file_append_data()
            || access.generic_write()
            || access.generic_all();
        let args = Self::default().with_desired_access(access);
        let share_access = args.share_access.with_write(!writes);
        args.with_share_access(share_access)
    }

    /// Opens an existing directory for listing.
    pub fn make_list_dir() -> FileCreateArgs {
        Self::make_open_existing(
            DirAccessMask::new()
                .with_list_directory(true)
                .with_synchronize(true)
                .into(),
        )
        .with_options(CreateOptions::new().with_directory_file(true))
    }

    /// Returns arguments for creating a new file,
    /// with the default access set to Generic All.
    pub fn make_create_new(attributes: FileAttributes, options: CreateOptions) -> FileCreateArgs {
        Self::make_open_existing(FileAccessMask::new().with_generic_all(true))
            .with_disposition(CreateDisposition::Create)
            .with_attributes(attributes)
            .with_options(options)
    }

    /// Returns arguments for creating a new file,
    /// with the default access set to Generic All.
    /// overwrites existing file, if it exists.
    pub fn make_overwrite(attributes: FileAttributes, options: CreateOptions) -> FileCreateArgs {
        Self::make_create_new(attributes, options).with_disposition(CreateDisposition::OverwriteIf)
    }

    /// Returns arguments for opening a duplex pipe (rw).
    pub fn make_pipe() -> FileCreateArgs {
        Self::make_open_existing(
            FileAccessMask::new()
                .with_generic_read(true)
                .with_generic_write(true),
        )
    }
}

/// A resource opened by a create request.
pub enum Resource {
    File(File),
    Directory(Directory),
    Pipe(Pipe),
}

impl Resource {
    /// Creates or opens a resource.
    ///
    /// Only the response tells the client which open to close. So if the caller is dropped,
    /// this finishes in the background, and dropping the resource there closes it.
    #[maybe_async]
    pub(crate) async fn create(
        name: &str,
        upstream: &Upstream,
        create_args: &FileCreateArgs,
        conn_info: &Arc<ConnectionInfo>,
        share_type: ShareType,
        is_dfs: bool,
    ) -> crate::Result<Resource> {
        let name = name.to_string();
        let upstream = upstream.clone();
        let create_args = create_args.clone();
        let conn_info = conn_info.clone();
        finish_on_drop(async move {
            Self::_create(
                &name,
                &upstream,
                &create_args,
                &conn_info,
                share_type,
                is_dfs,
            )
            .await
        })
        .await
    }

    #[maybe_async]
    async fn _create(
        name: &str,
        upstream: &Upstream,
        create_args: &FileCreateArgs,
        conn_info: &Arc<ConnectionInfo>,
        share_type: ShareType,
        is_dfs: bool,
    ) -> crate::Result<Resource> {
        let share_access = if share_type == ShareType::Disk {
            create_args.share_access
        } else {
            ShareAccessFlags::new()
        };

        if share_type == ShareType::Print && create_args.disposition != CreateDisposition::Create {
            return Err(Error::InvalidArgument(
                "Printer can only accept CreateDisposition::Create.".to_string(),
            ));
        }

        if name.starts_with("\\") {
            return Err(Error::InvalidArgument(
                "Resource name cannot start with a backslash.".to_string(),
            ));
        }

        let contexts = vec![
            QueryMaximalAccessRequest::default().into(),
            QueryOnDiskIdReq.into(),
        ];
        #[cfg(feature = "posix")]
        let contexts = {
            let mut contexts = contexts;
            if let Some(mode) = create_args.posix_mode {
                if conn_info.negotiation.posix_version == PosixVersion::Unsupported {
                    return Err(Error::UnsupportedOperation(
                        "POSIX extensions were not negotiated with the server, but POSIX mode was specified in the create args".into(),
                    ));
                }
                if share_type != ShareType::Disk {
                    return Err(Error::InvalidArgument(
                        "POSIX opens require a disk share".into(),
                    ));
                }
                if create_args.disposition == CreateDisposition::Open && mode.mode() != 0 {
                    return Err(Error::InvalidArgument(
                        "POSIX creation permissions cannot be specified with CreateDisposition::Open".into(),
                    ));
                }
                contexts.push(PosixCreateRequest { posix_perms: mode }.into());
            }
            contexts
        };

        let request_name = if is_dfs {
            upstream.dfs_name(name)
        } else {
            name.to_string()
        };

        let mut msg = OutgoingMessage::new(
            CreateRequest {
                requested_oplock_level: OplockLevel::None,
                impersonation_level: ImpersonationLevel::Impersonation,
                desired_access: create_args.desired_access,
                file_attributes: create_args.attributes,
                share_access,
                create_disposition: create_args.disposition,
                create_options: create_args.options,
                name: request_name.as_str().into(),
                contexts: contexts.into(),
            }
            .into(),
        );
        // With this flag, the server takes the name as a DFS path: see `dfs_name`.
        msg.message.header.flags.set_dfs_operation(is_dfs);

        let response = upstream
            .sendo_recvo(msg, ReceiveOptions::default().with_allow_async(true))
            .await?;

        let response = response.message.content.to_create()?;
        log::debug!("Created file '{}', ({:?})", name, response.file_id);

        let is_dir = response.file_attributes.directory();

        // Get maximal access
        let access = CreateContextResponseData::first_mxac(&response.create_contexts)
            .and_then(|r| r.maximal_access())
            .unwrap_or_else(|| {
                    log::debug!(
                        "No maximal access context found for file '{name}', using default (full access)."
                    );
                    FileAccessMask::from_bytes(u32::MAX.to_be_bytes())
                }
            );

        // Common information is held in the handle object.
        let handle = ResourceHandle {
            name: name.to_string(),
            handler: ResourceMessageHandle::new(upstream),
            open: AtomicBool::new(true),
            _file_id: response.file_id,
            created: response.creation_time.into(),
            modified: response.last_write_time.into(),
            access,
            share_type,
            conn_info: conn_info.clone(),
            #[cfg(feature = "posix")]
            posix_info: create_args.posix_mode.and_then(|_| {
                CreateContextResponseData::first_posix(&response.create_contexts)
                    .cloned()
                    .map(|create_context| ResourcePosixInfo {
                        create_context,
                        // Follow the POSIX append rule using explicit append/write bits.
                        // Generic and MAXIMUM_ALLOWED access expansion is left to the server.
                        append: create_args.desired_access.file_append_data()
                            && !create_args.desired_access.file_write_data(),
                    })
            }),
        };

        // An open this client can't use is closed on the server before failing.
        let mut rejection = None;
        #[cfg(feature = "posix")]
        if create_args.posix_mode.is_some() && handle.posix_info.is_none() {
            rejection = Some(Error::UnsupportedOperation(
                "Server did not acknowledge the POSIX create context".into(),
            ));
        }
        if share_type == ShareType::Print && !is_dir {
            rejection = Some(Error::UnsupportedOperation(format!(
                "Printer resources are not supported (opened '{name}' on a print share)"
            )));
        }
        if let Some(rejection) = rejection {
            // `create` finishes this cleanup even if its caller is dropped.
            if let Err(error) = handle.close().await {
                // CLOSE may have reached the server. Release remaining opens
                // without resending an uncertain FileId.
                if let Err(disconnect_error) = upstream.disconnect().await {
                    log::warn!(
                        "Failed to disconnect tree after closing a rejected open: {disconnect_error}"
                    );
                }
                return Err(error);
            }
            return Err(rejection);
        }

        // Construct specific resource and return it.

        let resource = if is_dir {
            Resource::Directory(Directory::new(handle))
        } else {
            match share_type {
                ShareType::Disk => Resource::File(File::new(handle, response.endof_file)),
                ShareType::Pipe => Resource::Pipe(Pipe::new(handle)),
                ShareType::Print => {
                    unreachable!("non-directory print opens are closed and rejected above")
                }
            }
        };
        Ok(resource)
    }
}

/// Generates, for each [`Resource`] variant, the `as_*`, `is_*` and `unwrap_*`
/// accessors and the `TryInto` implementation.
macro_rules! make_resource_variants {
    (
        $($t:ident => $name:ident, $what:literal;)+
    ) => {
        pastey::paste! {
            impl Resource {
                $(
                    #[doc = concat!("Returns the [`", stringify!($t), "`] in this resource, or `None` if it is not ", $what, ".")]
                    pub fn [<as_ $name>](&self) -> Option<&$t> {
                        match self {
                            Resource::$t(r) => Some(r),
                            _ => None,
                        }
                    }

                    #[doc = concat!("Returns whether this resource is ", $what, ".")]
                    pub fn [<is_ $name>](&self) -> bool {
                        self.[<as_ $name>]().is_some()
                    }

                    #[doc = concat!("Returns the [`", stringify!($t), "`] in this resource.")]
                    ///
                    /// # Panics
                    ///
                    #[doc = concat!("Panics if the resource is not ", $what, ". Use [`TryInto<", stringify!($t), ">`]")]
                    /// to get an error instead.
                    pub fn [<unwrap_ $name>](self) -> $t {
                        match self {
                            Resource::$t(r) => r,
                            _ => panic!(concat!("Not ", $what)),
                        }
                    }
                )+
            }
        }

        $(
            impl TryInto<$t> for Resource {
                type Error = (crate::Error, Self);

                fn try_into(self) -> Result<$t, Self::Error> {
                    match self {
                        Resource::$t(r) => Ok(r),
                        x => Err((Error::InvalidArgument(format!("Not a {}", stringify!($t))), x)),
                    }
                }
            }
        )+
    };
}

make_resource_variants!(
    File => file, "a file";
    Directory => dir, "a directory";
    Pipe => pipe, "a pipe";
);

#[cfg(feature = "posix")]
struct ResourcePosixInfo {
    create_context: PosixCreateResponse,
    append: bool,
}

/// Holds the common information for an opened SMB resource.
pub struct ResourceHandle {
    name: String,
    handler: HandlerReference<ResourceMessageHandle>,

    // Whether the resource is open or not.
    // TODO: Consider using RwLock here on FileId instead of AtomicBool+FileId.
    open: AtomicBool,

    // Avoid accessing directly; use the `file_id()` getter,
    // that makes sure the resource is still open.
    _file_id: FileId,
    created: PrimitiveDateTime,
    modified: PrimitiveDateTime,
    share_type: ShareType,

    access: FileAccessMask,

    conn_info: Arc<ConnectionInfo>,
    #[cfg(feature = "posix")]
    posix_info: Option<ResourcePosixInfo>,
}

#[maybe_async(AFIT)]
impl ResourceHandle {
    fn require_posix(&self) -> crate::Result<()> {
        #[cfg(feature = "posix")]
        if self.posix_info.is_some() {
            return Ok(());
        }
        Err(Error::UnsupportedOperation(
            "POSIX information requires the posix feature and a POSIX open".into(),
        ))
    }

    /// Returns the name of the resource.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// POSIX metadata returned when this resource was opened.
    #[cfg(feature = "posix")]
    pub fn posix_info(&self) -> Option<&PosixCreateResponse> {
        self.posix_info.as_ref().map(|info| &info.create_context)
    }

    /// Returns the creation time of the resource.
    pub fn created(&self) -> PrimitiveDateTime {
        self.created
    }

    /// Returns the last modified time of the resource.
    pub fn modified(&self) -> PrimitiveDateTime {
        self.modified
    }

    /// Returns the current share type of the resource. See [ShareType] for more details.
    pub fn share_type(&self) -> ShareType {
        self.share_type
    }

    /// Returns the handle of the resource.
    // This is implemented to be "inhrited" by Deref impl of resources impls, to avoid boilerplate code.
    pub fn handle(&self) -> &ResourceHandle {
        self
    }

    /// (Internal)
    ///
    /// Returns the file ID of the resource, ensuring the resource is still open.
    fn file_id(&self) -> crate::Result<FileId> {
        // The current design here allows the race condition over a close after this validation occurs.
        // therefore, this atomic load can be relaxed, and actual atomic compare and exchange are used
        // to avoid double close somehow.
        if !self.open.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(Error::InvalidState("Resource is closed".into()));
        }
        Ok(self._file_id)
    }

    /// (Internal)
    ///
    /// Calculates the transaction size to use for a request,
    /// considering both the requested size (if any), the max transaction size,
    /// and the default transaction size.
    ///
    /// Prints a warning if the requested size exceeds the max transaction size
    /// (see [`NegotiatedProperties::clamp_transact_size`](crate::connection::connection_info::NegotiatedProperties::clamp_transact_size)).
    fn calc_transact_size(&self, requested: Option<usize>) -> u32 {
        let negotiation = &self.conn_info.negotiation;
        match requested {
            // A request above u32::MAX is above any max_transact_size too.
            Some(len) => negotiation.clamp_transact_size(u32::try_from(len).unwrap_or(u32::MAX)),
            None => negotiation
                .max_transact_size
                .min(self.conn_info.config.default_transaction_size()),
        }
    }

    /// (Internal)
    ///
    /// Sends a Query Information Request and parses the response.
    #[maybe_async]
    async fn query_common(
        &self,
        mut req: QueryInfoRequest,
        output_buffer_length: Option<usize>,
        data_type: &'static str,
    ) -> crate::Result<QueryInfoData> {
        let buffer_length = self.calc_transact_size(output_buffer_length);
        req.output_buffer_length = buffer_length;

        let info_type = req.info_type;
        let result = self
            .send_recvo(
                req.into(),
                ReceiveOptions::default().with_status(&[
                    Status::Success,
                    Status::BufferOverflow,
                    Status::BufferTooSmall,
                    Status::InfoLengthMismatch,
                ]),
            )
            .await;

        match result {
            Ok(response) => {
                let status = response
                    .message
                    .header
                    .status
                    .try_into()
                    .expect("send_recvo only returns the statuses listed above");
                match status {
                    Status::Success => {
                        Ok(response.message.content.to_queryinfo()?.parse(info_type)?)
                    }
                    Status::BufferOverflow | Status::InfoLengthMismatch => {
                        let required_size = response
                            .message
                            .content
                            .as_error()
                            .ok()
                            .and_then(|e| e.find_context(ErrorId::Default))
                            .map(|ctx| match status {
                                Status::BufferOverflow => crate::Result::Ok(ctx.as_u32()? as usize),
                                Status::InfoLengthMismatch => {
                                    crate::Result::Ok(ctx.as_u64()? as usize)
                                }
                                _ => unreachable!(
                                    "matched BufferOverflow or InfoLengthMismatch above"
                                ),
                            })
                            .transpose()?;
                        Err(Error::BufferTooSmall {
                            data_type,
                            required: required_size,
                            provided: buffer_length as usize,
                        })
                    }
                    Status::BufferTooSmall => Err(Error::BufferTooSmall {
                        data_type,
                        required: None,
                        provided: buffer_length as usize,
                    }),
                    _ => unreachable!("send_recvo only returns the statuses listed above"),
                }
            }
            Err(e) => Err(e),
        }
    }

    /// (Internal)
    ///
    /// Sends a Set Information Request and parses the response.
    #[maybe_async]
    async fn set_info_common(&self, request: SetInfoRequest) -> crate::Result<()> {
        let response = self.send_receive(request.into()).await?;
        response.message.content.to_setinfo()?;
        Ok(())
    }

    /// Queries the file for information.
    /// # Type Parameters
    /// * `T` - The type of information to query. Must implement the [QueryFileInfoValue] trait.
    /// # Returns
    /// A `Result` containing the requested information.
    /// # Notes
    /// * use [`ResourceHandle::query_full_ea_info`] to query extended attributes information.
    pub async fn query_info<T>(&self) -> crate::Result<T>
    where
        T: QueryFileInfoValue,
    {
        let flags = QueryInfoFlags::new()
            .with_restart_scan(true)
            .with_return_single_entry(true);

        self.query_info_with_options::<T>(flags, None).await
    }

    /// Queries the file for extended attributes information.
    /// # Arguments
    /// * `names` - A list of extended attribute names to query.
    /// # Returns
    /// A `Result` containing the requested information, of type [QueryFileFullEaInformation].
    /// See [`ResourceHandle::query_info`] for more information.
    pub async fn query_full_ea_info(
        &self,
        names: Vec<&str>,
    ) -> crate::Result<QueryFileFullEaInformation> {
        self.query_full_ea_info_with_options(names, None).await
    }

    /// Queries the file for extended attributes information.
    ///
    /// The `output_buffer_length` should usually be the returned value from a prior
    /// [`FileEaInformation`] query, as it indicates the total size of all EAs.
    ///
    /// # Arguments
    /// * `names` - A list of extended attribute names to query.
    /// # Returns
    /// A `Result` containing the requested information, of type [QueryFileFullEaInformation].
    /// See [`ResourceHandle::query_info`] for more information.
    pub async fn query_full_ea_info_with_options(
        // TODO: Make this a nicer iterator (like Directory listing).
        &self,
        names: Vec<&str>,
        output_buffer_length: Option<usize>,
    ) -> crate::Result<QueryFileFullEaInformation> {
        let result = self
            .query_common(
                QueryInfoRequest {
                    info_type: InfoType::File,
                    info_class: QueryInfoClass::File(QueryFileInfoClass::FullEaInformation),
                    output_buffer_length: 0,
                    additional_info: AdditionalInfo::new(),
                    flags: QueryInfoFlags::new().with_restart_scan(true),
                    file_id: self.file_id()?,
                    data: GetInfoRequestData::EaInfo(GetEaInfoList {
                        values: names
                            .iter()
                            .map(|&s| FileGetEaInformation::new(s))
                            .collect(),
                    }),
                },
                output_buffer_length,
                std::any::type_name::<QueryFileFullEaInformation>(),
            )
            .await?
            .as_file()?
            .parse(QueryFileInfoClass::FullEaInformation)?
            .try_into()?;
        Ok(result)
    }

    /// Queries the file for information with additional arguments.
    /// # Type Parameters
    /// * `T` - The type of information to query. Must implement the [QueryFileInfoValue] trait.
    /// # Arguments
    /// * `flags` - The [QueryInfoFlags] for the query request.
    /// * `output_buffer_length` - An optional maximum output buffer to use. This should be less
    /// than or equal to the negotiated max transaction size. If `None`, the default transaction size
    /// will be used (see [`ConnectionConfig::default_transaction_size`][crate::ConnectionConfig::default_transaction_size]).
    /// # Returns
    /// A `Result` containing the requested information.
    /// # Notes
    /// * use [ResourceHandle::query_full_ea_info] to query extended attributes information.
    pub async fn query_info_with_options<T: QueryFileInfoValue>(
        &self,
        flags: QueryInfoFlags,
        output_buffer_length: Option<usize>,
    ) -> crate::Result<T> {
        if T::CLASS_ID.is_posix() {
            self.require_posix()?;
        }
        let result: T = self
            .query_common(
                QueryInfoRequest {
                    info_type: InfoType::File,
                    info_class: QueryInfoClass::File(T::CLASS_ID),
                    output_buffer_length: 0,
                    additional_info: AdditionalInfo::new(),
                    flags,
                    file_id: self.file_id()?,
                    data: GetInfoRequestData::None(()),
                },
                output_buffer_length,
                std::any::type_name::<T>(),
            )
            .await?
            .as_file()?
            .parse(T::CLASS_ID)?
            .try_into()?;
        Ok(result)
    }

    /// Queries the file for it's security descriptor.
    /// # Arguments
    /// * `additional_info` - The information to request on the security descriptor.
    /// # Returns
    /// A `Result` containing the requested information, of type [`SecurityDescriptor`].
    pub async fn query_security_info(
        &self,
        additional_info: AdditionalInfo,
    ) -> crate::Result<SecurityDescriptor> {
        self.query_security_info_with_options(additional_info, None)
            .await
    }

    /// Queries the file for it's security descriptor.
    /// # Arguments
    /// * `additional_info` - The information to request on the security descriptor.
    /// * `output_buffer_length` - An optional maximum output buffer to use. This should be less
    /// than or equal to the negotiated max transaction size. If `None`, the default transaction size
    /// will be used (see [`ConnectionConfig::default_transaction_size`][crate::ConnectionConfig::default_transaction_size]).
    /// # Returns
    /// A `Result` containing the requested information, of type [`SecurityDescriptor`].
    pub async fn query_security_info_with_options(
        &self,
        additional_info: AdditionalInfo,
        output_buffer_length: Option<usize>,
    ) -> crate::Result<SecurityDescriptor> {
        Ok(self
            .query_common(
                QueryInfoRequest {
                    info_type: InfoType::Security,
                    info_class: Default::default(),
                    output_buffer_length: 0,
                    additional_info,
                    flags: QueryInfoFlags::new(),
                    file_id: self.file_id()?,
                    data: GetInfoRequestData::None(()),
                },
                output_buffer_length,
                "SecurityDescriptor",
            )
            .await?
            .as_security()?)
    }

    /// Sends an FSCTL message for the current resource (file).
    /// # Type Parameters
    /// * `T` - The type of the request to send. Must implement the [`FsctlRequest`] trait.
    /// # Arguments
    /// * `request` - The request to send, which has an associated FSCTL code and data.
    /// # Returns
    /// A `Result` containing the requested information, as bound to [`FsctlRequest::Response`].
    pub async fn fsctl<T: FsctlRequest>(&self, request: T) -> crate::Result<T::Response> {
        const DEFAULT_RESPONSE_OUT_SIZE: u32 = 1024;
        self.fsctl_with_options(request, DEFAULT_RESPONSE_OUT_SIZE)
            .await
    }

    /// Sends an FSCTL message for the current resource (file) with additional options.
    /// # Type Parameters
    /// * `T` - The type of the request to send. Must implement the [`FsctlRequest`] trait.
    /// # Arguments
    /// * `request` - The request to send, which has an associated FSCTL code and data.
    /// * `max_input_response` - The maximum input response size.
    /// * `max_output_response` - The maximum output response size.
    /// # Returns
    /// A `Result` containing the requested information, as bound to [`FsctlRequest::Response`].
    pub async fn fsctl_with_options<T: FsctlRequest>(
        &self,
        request: T,
        max_output_response: u32,
    ) -> crate::Result<T::Response> {
        const NO_INPUT_IN_RESPONSE: u32 = 0;
        let ioctl_result = self
            ._ioctl(
                T::FSCTL_CODE as u32,
                request.into(),
                NO_INPUT_IN_RESPONSE,
                max_output_response,
                IoctlRequestFlags::new().with_is_fsctl(true),
            )
            .await?
            .parse_fsctl::<T::Response>()?;
        Ok(ioctl_result)
    }

    /// Sends an IOCTL message for the current resource (file).
    /// # Arguments
    /// * `ctl_code` - The control code for the IOCTL request.
    /// * `request` - The request data to send.
    /// * `max_output_response` - The maximum output response size.
    /// # Returns
    /// A `Result` containing the response data as a vector of bytes.
    pub async fn ioctl(
        &self,
        ctl_code: u32,
        request: Vec<u8>,
        max_output_response: u32,
    ) -> crate::Result<Vec<u8>> {
        const NO_INPUT_IN_RESPONSE: u32 = 0;
        let response = self
            ._ioctl(
                ctl_code,
                IoctlReqData::Ioctl(request.into()),
                NO_INPUT_IN_RESPONSE,
                max_output_response,
                IoctlRequestFlags::new(),
            )
            .await?;
        Ok(response.out_buffer)
    }

    /// (Internal)
    #[maybe_async]
    async fn _ioctl(
        &self,
        ctl_code: u32,
        req_data: IoctlReqData,
        max_in: u32,
        max_out: u32,
        flags: IoctlRequestFlags,
    ) -> crate::Result<IoctlResponse> {
        let result = self
            .handler
            .send_recvo(
                RequestContent::Ioctl(IoctlRequest {
                    ctl_code,
                    file_id: self.file_id()?,
                    max_input_response: max_in,
                    max_output_response: max_out,
                    flags,
                    buffer: req_data,
                }),
                ReceiveOptions::default().with_allow_async(true),
            )
            .await?
            .message
            .content
            .to_ioctl()?;
        Ok(result)
    }

    /// Queries the file system information for the current file.
    /// # Type Parameters
    /// * `T` - The type of information to query. Must implement the [QueryFileSystemInfoValue] trait.
    /// # Returns
    /// A `Result` containing the requested information.
    pub async fn query_fs_info<T>(&self) -> crate::Result<T>
    where
        T: QueryFileSystemInfoValue,
    {
        self.query_fs_info_with_options(None).await
    }
    /// Queries the file system information for the current file.
    /// # Type Parameters
    /// * `T` - The type of information to query. Must implement the [QueryFileSystemInfoValue] trait.
    /// # Returns
    /// A `Result` containing the requested information.
    pub async fn query_fs_info_with_options<T>(
        &self,
        output_buffer_length: Option<usize>,
    ) -> crate::Result<T>
    where
        T: QueryFileSystemInfoValue,
    {
        if self.share_type != ShareType::Disk {
            return Err(crate::Error::InvalidState(
                "File system information is only available for disk files".into(),
            ));
        }
        if T::CLASS_ID.is_posix() {
            self.require_posix()?;
        }
        let query_result: T = self
            .query_common(
                QueryInfoRequest {
                    info_type: InfoType::FileSystem,
                    info_class: QueryInfoClass::FileSystem(T::CLASS_ID),
                    output_buffer_length: 0,
                    additional_info: AdditionalInfo::new(),
                    flags: QueryInfoFlags::new()
                        .with_restart_scan(true)
                        .with_return_single_entry(true),
                    file_id: self.file_id()?,
                    data: GetInfoRequestData::None(()),
                },
                output_buffer_length,
                std::any::type_name::<T>(),
            )
            .await?
            .as_filesystem()?
            .parse(T::CLASS_ID)?
            .try_into()?;
        Ok(query_result)
    }

    /// Mark this resource for deletion when its last open handle is closed.
    /// The handle must have delete access.
    pub async fn mark_for_deletion(&self) -> crate::Result<()> {
        self.set_info(FileDispositionInformation {
            delete_pending: true.into(),
        })
        .await
    }

    /// Sets the file information for the current file.
    /// # Type Parameters
    /// * `T` - The type of information to set. Must implement the [SetFileInfoValue] trait.
    pub async fn set_info<T>(&self, info: T) -> crate::Result<()>
    where
        T: SetFileInfoValue,
    {
        self.set_info_common(SetInfoRequest::file(info.into(), self.file_id()?)?)
            .await
    }

    /// Sets the file system information for the current file.
    /// # Type Parameters
    /// * `T` - The type of information to set. Must implement the [SetFileSystemInfoValue] trait.
    pub async fn set_filesystem_info<T>(&self, info: T) -> crate::Result<()>
    where
        T: SetFileSystemInfoValue,
    {
        if self.share_type != ShareType::Disk {
            return Err(crate::Error::InvalidState(
                "File system information is only available for disk files".into(),
            ));
        }

        self.set_info_common(SetInfoRequest::file_system(info.into(), self.file_id()?)?)
            .await
    }

    /// Sets the file system information for the current file.
    /// # Arguments
    /// * `info` - The information to set - a [SecurityDescriptor].
    /// * `additional_info` - The information that is set on the security descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] if `additional_info` names the owner,
    /// group, DACL or SACL and `info` doesn't have it.
    pub async fn set_security_info(
        &self,
        info: SecurityDescriptor,
        additional_info: AdditionalInfo,
    ) -> crate::Result<()> {
        // The server sets each part that `additional_info` names from the
        // descriptor. A named part the descriptor lacks would be set to
        // nothing: for the DACL, the server may install a NULL DACL, which
        // grants everyone full access.
        for (part, named, present) in [
            (
                "owner",
                additional_info.owner_security_information(),
                info.owner_sid.is_some(),
            ),
            (
                "group",
                additional_info.group_security_information(),
                info.group_sid.is_some(),
            ),
            (
                "DACL",
                additional_info.dacl_security_information(),
                info.dacl.is_some(),
            ),
            (
                "SACL",
                additional_info.sacl_security_information(),
                info.sacl.is_some(),
            ),
        ] {
            if named && !present {
                return Err(Error::InvalidArgument(format!(
                    "additional_info sets the {part}, but the security descriptor has no {part}"
                )));
            }
        }
        self.set_info_common(SetInfoRequest::security(
            info,
            additional_info,
            self.file_id()?,
        ))
        .await
    }

    /// (Internal)
    ///
    /// Sends a close request to the server for the given file ID.
    /// This should be called properly after taking out the file id (handle) from the resource instance,
    /// to avoid Use-after-free errors.
    #[maybe_async]
    async fn send_close(
        file_id: FileId,
        handler: &HandlerReference<ResourceMessageHandle>,
    ) -> crate::Result<()> {
        log::trace!("Send close to file with ID: {file_id:?}");
        let response = handler.send_recv(CloseRequest { file_id }.into()).await?;
        log::debug!("Close response received for file ID: {file_id:?}, {response:?}");
        Ok(())
    }

    /// Closes the resource.
    /// The resource may not be used after calling this method, even if CLOSE fails.
    /// A missing response cannot tell us whether the server already closed the file.
    ///
    /// # Returns
    /// A `Result` indicating success or failure.
    pub async fn close(&self) -> crate::Result<()> {
        if !self.open.swap(false, Ordering::Relaxed) {
            return Err(Error::InvalidState("Resource is already closed".into()));
        }

        log::debug!("Closing handle for {} ({:?})", self.name, self._file_id);
        // The handle is already marked closed, so nothing else would close it on the server
        // if the caller were dropped now.
        let file_id = self._file_id;
        let handler = self.handler.clone();
        finish_on_drop(async move { Self::send_close(file_id, &handler).await }).await?;

        log::debug!("Closed file {}.", self.name);

        Ok(())
    }

    #[maybe_async]
    #[inline]
    async fn send_receive(
        &self,
        msg: RequestContent,
    ) -> crate::Result<crate::msg_handler::IncomingMessage> {
        self.handler.send_recv(msg).await
    }

    #[maybe_async]
    #[inline]
    async fn send_recvo(
        &self,
        msg: RequestContent,
        options: ReceiveOptions<'_>,
    ) -> crate::Result<IncomingMessage> {
        self.handler
            .sendo_recvo(OutgoingMessage::new(msg), options)
            .await
    }

    #[maybe_async]
    #[inline]
    async fn sendo_recvo(
        &self,
        msg: OutgoingMessage,
        options: ReceiveOptions<'_>,
    ) -> crate::Result<IncomingMessage> {
        self.handler.sendo_recvo(msg, options).await
    }

    #[maybe_async]
    #[inline]
    /// Sends an SMB2 CANCEL for the pending async request `ids` (MS-SMB2 3.2.4.24).
    ///
    /// Fails with [`Error::InvalidState`] without sending anything while `ids` are still
    /// unset, before the request's interim response has arrived: a CANCEL for an unknown
    /// MessageId is a protocol error the server may answer by dropping the connection.
    pub async fn send_cancel(&self, ids: AsyncIds) -> crate::Result<SendMessageResult> {
        if ids == AsyncIds::NONE {
            return Err(Error::InvalidState(
                "No interim response yet: the request has no AsyncId to cancel".to_string(),
            ));
        }
        let mut outgoing_message = OutgoingMessage::new(CancelRequest {}.into());
        outgoing_message.message.header.message_id = ids.msg_id;
        outgoing_message.message.header.to_async(ids.async_id);

        self.handler.sendo(outgoing_message).await
    }

    /// Returns whether current resource is opened from the same tree as the other resource.
    /// This is useful to check if two resources are opened from the same share instance.
    ///
    /// # Note
    /// * Even if a resource is positioned in the same tree, if the tree was accessed using different
    ///   share connections, this will return false!
    pub fn same_tree(&self, other: &Self) -> bool {
        Arc::ptr_eq(
            &self.handler.upstream.handler,
            &other.handler.upstream.handler,
        )
    }
}

struct ResourceMessageHandle {
    upstream: Upstream,
}

impl ResourceMessageHandle {
    fn new(upstream: &Upstream) -> HandlerReference<ResourceMessageHandle> {
        HandlerReference::new(ResourceMessageHandle {
            upstream: upstream.clone(),
        })
    }
}

impl MessageHandler for ResourceMessageHandle {
    #[maybe_async]
    #[inline]
    async fn sendo(
        &self,
        msg: crate::msg_handler::OutgoingMessage,
    ) -> crate::Result<crate::msg_handler::SendMessageResult> {
        self.upstream.sendo(msg).await
    }

    #[maybe_async]
    #[inline]
    async fn recvo(
        &self,
        options: crate::msg_handler::ReceiveOptions<'_>,
    ) -> crate::Result<crate::msg_handler::IncomingMessage> {
        self.upstream.recvo(options).await
    }
}

#[cfg(not(feature = "async"))]
impl Drop for ResourceHandle {
    fn drop(&mut self) {
        let file_id = self.file_id();
        if file_id.is_err() {
            return;
        }

        log::warn!(
            "ResourceHandle for '{}' ({}) is being dropped without closing it properly. This may lead to resource leaks.",
            self.name,
            self._file_id
        );
    }
}

#[cfg(feature = "async")]
impl Drop for ResourceHandle {
    fn drop(&mut self) {
        if !self.open.swap(false, std::sync::atomic::Ordering::Relaxed) {
            // already closed, no problem
            return;
        }

        let file_id = self._file_id;
        let spawned = crate::sync_helpers::with_current_runtime(
            "closing a dropped ResourceHandle",
            |runtime| {
                let handler = self.handler.clone();
                log::debug!("Spawning task to close file with ID: {file_id:?}");
                runtime.spawn(async move {
                    if file_id != FileId::EMPTY
                        && let Err(e) = Self::send_close(file_id, &handler).await
                    {
                        log::error!("Error closing file: {e}");
                    }
                });
            },
        );
        if let Err(e) = spawned {
            log::warn!(
                "ResourceHandle for '{}' ({file_id:?}) was not closed: {e}",
                self.name
            );
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::session::{
        ChannelMessageHandler, SessionAndChannel, SessionInfo, SessionMessageHandler,
    };
    use crate::sync_helpers::RwLock;

    /// A closed resource handle on an unconnected chain of handlers: enough for calls that
    /// fail before sending anything, or don't send.
    #[maybe_async]
    pub(crate) async fn closed_handle_for_test(name: &str) -> ResourceHandle {
        let connection = crate::connection::tests::handler_without_worker();
        let session_info = Arc::new(RwLock::new(SessionInfo::new(1)));
        let setup = Arc::new(RwLock::new(SessionAndChannel::new(1, session_info)));
        let channel = ChannelMessageHandler::make_for_setup(&setup, &connection, false)
            .await
            .expect("session info is readable");
        let session =
            HandlerReference::new(SessionMessageHandler::new(HandlerReference::new(channel)));
        let tree = crate::tree::tests::handler_for_test(&session);
        ResourceHandle {
            name: name.into(),
            handler: ResourceMessageHandle::new(&tree),
            open: AtomicBool::new(false),
            _file_id: FileId::EMPTY,
            created: PrimitiveDateTime::MIN,
            modified: PrimitiveDateTime::MIN,
            share_type: ShareType::Disk,
            access: FileAccessMask::new(),
            conn_info: Arc::new(
                crate::connection::connection_info::tests::conn_info_for_test(Default::default()),
            ),
            #[cfg(feature = "posix")]
            posix_info: None,
        }
    }

    mod set_security_info {
        use super::closed_handle_for_test;
        use crate::Error;
        use smb_dtyp::{ACL, AclRevision, SecurityDescriptor, SecurityDescriptorControl};
        use smb_msg::AdditionalInfo;

        fn descriptor(dacl: Option<ACL>) -> SecurityDescriptor {
            SecurityDescriptor {
                sbz1: 0,
                control: SecurityDescriptorControl::new()
                    .with_self_relative(true)
                    .with_dacl_present(dacl.is_some()),
                owner_sid: None,
                group_sid: None,
                sacl: None,
                dacl,
            }
        }

        /// A part that `additional_info` names must be in the descriptor: a DACL flag
        /// without a DACL is refused before anything is sent, not set as a NULL DACL.
        #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
        async fn part_named_but_missing_is_refused() {
            let handle = closed_handle_for_test("file").await;
            let dacl_only = AdditionalInfo::new().with_dacl_security_information(true);

            let result = handle.set_security_info(descriptor(None), dacl_only).await;
            assert!(
                matches!(&result, Err(Error::InvalidArgument(msg)) if msg.contains("DACL")),
                "unexpected result: {result:?}"
            );
            let owner = AdditionalInfo::new().with_owner_security_information(true);
            let result = handle.set_security_info(descriptor(None), owner).await;
            assert!(
                matches!(&result, Err(Error::InvalidArgument(msg)) if msg.contains("owner")),
                "unexpected result: {result:?}"
            );

            // With the DACL there, the call goes on, and fails only on the closed handle.
            let dacl = ACL {
                acl_revision: AclRevision::Nt4,
                ace: vec![],
            };
            let result = handle
                .set_security_info(descriptor(Some(dacl)), dacl_only)
                .await;
            assert!(
                matches!(&result, Err(Error::InvalidState(_))),
                "unexpected result: {result:?}"
            );
        }
    }
}

#[cfg(test)]
mod cancel_tests {
    // Not `super::*`: its `maybe_async::*` would make `#[test]` ambiguous in sync builds.
    use super::tests::closed_handle_for_test;
    use crate::{Error, msg_handler::AsyncIds};

    /// A CANCEL before the interim response has no ids to carry, so it is refused
    /// before anything is sent.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn test_send_cancel_without_async_ids_is_refused() {
        let handle = closed_handle_for_test("cancel").await;
        let result = handle.send_cancel(AsyncIds::NONE).await;
        assert!(
            // The test tree is closed, so a CANCEL that got as far as the tree would fail
            // with a different `InvalidState`.
            matches!(result, Err(Error::InvalidState(ref m)) if m.contains("no AsyncId")),
            "expected the no-AsyncId error, got {result:?}"
        );
    }
}
