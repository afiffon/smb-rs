/// Specifies the authentication methods (SSPs) to be used for the connection.
///
/// Read with the getters, and change with setters or `with_*` methods:
/// ```
/// use smb_sspi::AuthMethodsConfig;
/// let auth = AuthMethodsConfig::default().with_kerberos(false);
/// assert!(auth.ntlm() && !auth.kerberos());
/// ```
#[derive(
    Debug, Clone, PartialEq, Eq, getset::CopyGetters, getset::Setters, getset::WithSetters,
)]
#[getset(get_copy = "pub", set = "pub", set_with = "pub")]
pub struct AuthMethodsConfig {
    /// Whether to try using NTLM authentication.
    /// This is enabled by default.
    pub(crate) ntlm: bool,

    /// Whether to try using Kerberos authentication.
    /// This is enabled by default on Windows, and elsewhere with the `kerberos` feature, which
    /// is what `sspi-rs` needs. So with the `sspi-rs` feature but without `kerberos`, it only
    /// applies to an identity that Windows already has, and not to a user name and a password.
    pub(crate) kerberos: bool,
}

impl Default for AuthMethodsConfig {
    fn default() -> Self {
        Self {
            ntlm: true,
            kerberos: cfg!(any(windows, feature = "kerberos")),
        }
    }
}
