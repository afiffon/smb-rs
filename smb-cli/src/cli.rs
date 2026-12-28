use crate::{copy::CopyCmd, info::InfoCmd, security::SecurityCmd, watch::WatchCmd};
use clap::{Parser, Subcommand, ValueEnum};
use smb::Dialect;
use smb::connection::MultiChannelConfig;
use smb::rpc::ndr::NdrSyntaxes;
use smb::transport::config::*;
use smb::{
    ClientConfig, ConnectionConfig, Credentials,
    connection::{AuthMethodsConfig, SigningMode},
};

#[derive(Parser)]
#[command(version, about, long_about = None)]
pub struct Cli {
    #[arg(long)]
    pub port: Option<u16>,
    #[arg(short, long)]
    pub timeout: Option<u16>,

    #[arg(long)]
    pub negotiate_smb2_only: bool,
    /// Disables DFS referral resolution.
    #[arg(long)]
    pub no_dfs: bool,

    /// Configures multi-channel support.
    #[arg(long, default_value_t = MultiChannelMode::default())]
    pub multichannel: MultiChannelMode,

    #[cfg(feature = "rdma")]
    #[arg(long)]
    pub rdma_type: Option<RdmaType>,

    /// Opts-in to use SMB compression if the server supports it.
    #[arg(long)]
    pub compress: bool,

    /// Disables NTLM authentication.
    #[arg(long)]
    pub no_ntlm: bool,
    /// Disables Kerberos authentication.
    #[arg(long)]
    pub no_kerberos: bool,

    /// Selects a transport protocol to use.
    #[arg(long)]
    pub use_transport: Option<CliUseTransport>,

    #[arg(short, long, required_unless_present = "current_user")]
    pub username: Option<String>,
    #[arg(short, long, required_unless_present = "current_user")]
    pub password: Option<String>,
    /// Logs on as the Windows user that runs this command, without a password. Windows only.
    #[arg(long, conflicts_with_all = ["username", "password"])]
    pub current_user: bool,

    /// Logs on with sspi-rs instead of Windows' own SSPI. Kerberos then needs the `kerberos`
    /// feature. Does nothing on other systems.
    #[cfg(feature = "native-auth")]
    #[arg(long, conflicts_with = "current_user")]
    pub sspi_rs: bool,

    /// Sets the message signing policy.
    #[arg(long, default_value_t = CliSigningMode::default())]
    pub signing: CliSigningMode,

    /// The NDR transfer syntax to offer when binding an RPC pipe, as in
    /// listing shares. Repeat to offer several. Offers all when omitted.
    #[arg(long)]
    pub rpc_syntax: Vec<CliRpcSyntax>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(ValueEnum, Copy, Clone, Debug)]
pub enum CliUseTransport {
    Default,
    #[cfg(feature = "netbios-transport")]
    Netbios,
    #[cfg(feature = "quic")]
    Quic,
    #[cfg(feature = "rdma")]
    Rdma,
}

/// An NDR transfer syntax for RPC.
#[derive(ValueEnum, Copy, Clone, Debug)]
pub enum CliRpcSyntax {
    Ndr20,
    Ndr64,
}

impl From<CliRpcSyntax> for NdrSyntaxes {
    fn from(value: CliRpcSyntax) -> Self {
        match value {
            CliRpcSyntax::Ndr20 => NdrSyntaxes::NDR20,
            CliRpcSyntax::Ndr64 => NdrSyntaxes::NDR64,
        }
    }
}

/// Describes the message signing policy to use. See [`SigningMode`].
#[derive(ValueEnum, Copy, Clone, Debug, Default)]
pub enum CliSigningMode {
    /// Never sign: fail if the server requires signing, and refuse multichannel.
    /// SMB 3.1.1 can't be used unsigned, so with this mode the CLI offers SMB 3.0.2 at
    /// most.
    Disabled,
    /// Sign only when the server requires it. Allows guest and anonymous sessions.
    Enabled,
    /// Sign every authenticated session. Allows guest and anonymous sessions, unsigned.
    RequiredUnlessGuest,
    /// Sign every session, and reject guest and anonymous sessions.
    #[default]
    Required,
}

impl From<CliSigningMode> for SigningMode {
    fn from(mode: CliSigningMode) -> Self {
        match mode {
            CliSigningMode::Disabled => SigningMode::Disabled,
            CliSigningMode::Enabled => SigningMode::Enabled,
            CliSigningMode::RequiredUnlessGuest => SigningMode::RequiredUnlessGuest,
            CliSigningMode::Required => SigningMode::Required,
        }
    }
}

impl std::fmt::Display for CliSigningMode {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let value = self
            .to_possible_value()
            .expect("no signing mode is skipped");
        f.write_str(value.get_name())
    }
}

/// Describes the SMB multi-channel mode to use.
#[derive(ValueEnum, Copy, Clone, Debug, Default)]
pub enum MultiChannelMode {
    /// Do not use multichannel, even if the server and client support it.
    #[default]
    None,

    #[cfg(feature = "rdma")]
    /// Create additional server connections and multichannel
    /// only if the server supports RDMA and the client has RDMA-capable NICs.
    RdmaOnly,

    /// Try using multichannel if the server supports it,
    /// and multiple NICs are available on the server.
    Always,
}

impl From<MultiChannelMode> for MultiChannelConfig {
    fn from(mode: MultiChannelMode) -> Self {
        match mode {
            MultiChannelMode::None => MultiChannelConfig::Disabled,
            #[cfg(feature = "rdma")]
            MultiChannelMode::RdmaOnly => MultiChannelConfig::RdmaOnly,
            MultiChannelMode::Always => MultiChannelConfig::Always,
        }
    }
}

impl std::fmt::Display for MultiChannelMode {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            MultiChannelMode::None => write!(f, "none"),
            #[cfg(feature = "rdma")]
            MultiChannelMode::RdmaOnly => write!(f, "rdma-only"),
            MultiChannelMode::Always => write!(f, "always"),
        }
    }
}

#[derive(ValueEnum, Copy, Clone, Debug)]
#[cfg(feature = "rdma")]
pub enum RdmaType {
    /// InfiniBand
    Infiniband,
    /// RDMA over Converged Ethernet (RoCE)
    Roce,
    /// Internet Wide Area RDMA Protocol (iWARP)
    Iwarp,
}

#[cfg(feature = "rdma")]
impl From<RdmaType> for smb::transport::RdmaType {
    fn from(rdma_type: RdmaType) -> smb::transport::RdmaType {
        match rdma_type {
            RdmaType::Infiniband => smb::transport::RdmaType::InfiniBand,
            RdmaType::Roce => smb::transport::RdmaType::RoCE,
            RdmaType::Iwarp => smb::transport::RdmaType::IWarp,
        }
    }
}

impl Cli {
    /// Who to log on as.
    pub fn credentials(&self) -> smb::Result<Credentials> {
        if self.current_user {
            #[cfg(all(windows, feature = "native-auth"))]
            return Credentials::windows(smb::WindowsIdentity::CurrentUser);
            #[cfg(not(all(windows, feature = "native-auth")))]
            return Err(smb::Error::UnsupportedOperation(
                "--current-user needs Windows, and the native-auth feature".into(),
            ));
        }
        match (&self.username, &self.password) {
            (Some(username), Some(password)) => Credentials::password(username, password.clone()),
            _ => Err(smb::Error::InvalidArgument(
                "Both --username and --password are required.".into(),
            )),
        }
    }

    pub fn make_smb_client_config(&self) -> Result<ClientConfig, &'static str> {
        let transport = match self
            .use_transport
            .as_ref()
            .unwrap_or(&CliUseTransport::Default)
        {
            #[cfg(feature = "quic")]
            CliUseTransport::Quic => TransportConfig::Quic(QuicConfig {
                local_address: None,
                cert_validation: QuicCertValidationOptions::PlatformVerifier,
            }),
            #[cfg(feature = "rdma")]
            CliUseTransport::Rdma => TransportConfig::Rdma(RdmaConfig {
                rdma_type: self
                    .rdma_type
                    .map(|x| x.into())
                    .ok_or("RDMA type must be specified when using RDMA transport")?,
            }),
            #[cfg(feature = "netbios-transport")]
            CliUseTransport::Netbios => TransportConfig::NetBios,
            CliUseTransport::Default => TransportConfig::Tcp,
        };
        // The library refuses `SigningMode::Disabled` with SMB 3.1.1 and leaves lowering
        // the dialect to its caller, here the CLI (see `CliSigningMode::Disabled`).
        let max_dialect = match self.signing {
            CliSigningMode::Disabled => Dialect::Smb0302,
            _ => Dialect::MAX,
        };
        let auth_methods = AuthMethodsConfig::default()
            .with_ntlm(!self.no_ntlm)
            .with_kerberos(!self.no_kerberos);
        #[cfg(feature = "native-auth")]
        let auth_methods = auth_methods.with_native_sspi(!self.sspi_rs);
        let connection = ConnectionConfig::default()
            .with_max_dialect(Some(max_dialect))
            .with_timeout(
                self.timeout
                    .map(|t| std::time::Duration::from_secs(t.into())),
            )
            .with_smb2_only_negotiate(self.negotiate_smb2_only)
            .with_transport(transport)
            .with_port(self.port)
            .with_auth_methods(auth_methods)
            .with_signing_mode(self.signing.into())
            .with_compression(self.compress)
            .with_multichannel(self.multichannel.into());
        let config = ClientConfig::default()
            .with_dfs(!self.no_dfs)
            .with_rpc_syntaxes(
                self.rpc_syntax
                    .iter()
                    .map(|&syntax| NdrSyntaxes::from(syntax))
                    .reduce(|a, b| a | b)
                    .unwrap_or_default(),
            )
            .with_connection(connection);
        #[cfg(feature = "rdma")]
        let config = config.with_rdma_type(self.rdma_type.map(|x| x.into()));
        Ok(config)
    }
}

#[derive(Subcommand)]
pub enum Commands {
    /// Copies files to/from a share.
    Copy(CopyCmd),
    /// Retrieves information about a share or a path.
    Info(InfoCmd),
    /// Configures object security
    Security(SecurityCmd),
    /// Watches for changes in a directory.
    Watch(WatchCmd),
}
