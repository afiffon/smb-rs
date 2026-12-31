use crate::{AuthMethodsConfig, Error, Result};

/// The packages that SSPI may negotiate. SSPI enforces it, for every implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PackageList {
    /// Kerberos if SSPI can get a ticket, otherwise NTLM.
    All,
    Kerberos,
    Ntlm,
}

impl PackageList {
    /// `kerberos_supported` is whether the implementation has Kerberos in this build.
    pub(crate) fn new(methods: &AuthMethodsConfig, kerberos_supported: bool) -> Result<Self> {
        match (methods.kerberos && kerberos_supported, methods.ntlm) {
            (true, true) => Ok(Self::All),
            (true, false) => Ok(Self::Kerberos),
            (false, true) => Ok(Self::Ntlm),
            (false, false) => Err(Error::NoMethodEnabled),
        }
    }

    /// The names of the only packages to use, by preference: the `PackageList` of
    /// `SEC_WINNT_AUTH_IDENTITY_EXW`, which `sspi-rs` takes too.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::All => "kerberos,ntlm",
            Self::Kerberos => "kerberos",
            Self::Ntlm => "ntlm",
        }
    }
}

#[cfg(test)]
#[test]
fn package_list_follows_auth_methods() {
    #[rustfmt::skip]
    let cases = [
        // kerberos, ntlm, Kerberos is supported
        (true, true, true, Some(PackageList::All)),
        (true, true, false, Some(PackageList::Ntlm)),
        (true, false, true, Some(PackageList::Kerberos)),
        (true, false, false, None),
        (false, true, true, Some(PackageList::Ntlm)),
        (false, false, true, None),
    ];
    for (kerberos, ntlm, supported, expected) in cases {
        let methods = AuthMethodsConfig::default()
            .with_kerberos(kerberos)
            .with_ntlm(ntlm);
        assert_eq!(PackageList::new(&methods, supported).ok(), expected);
    }
}
