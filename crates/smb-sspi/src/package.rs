use std::fmt;

/// The security package that authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Package {
    Ntlm,
    Kerberos,
    /// Another one, by its name. [`PackageList`][crate::package_list::PackageList] allows none.
    Other(String),
}

/// From the name that SSPI gives it.
impl From<&str> for Package {
    fn from(name: &str) -> Self {
        if name.eq_ignore_ascii_case(sspi::ntlm::PKG_NAME) {
            Self::Ntlm
        } else if name.eq_ignore_ascii_case(sspi::kerberos::PKG_NAME) {
            Self::Kerberos
        } else {
            Self::Other(name.to_string())
        }
    }
}

impl fmt::Display for Package {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ntlm => sspi::ntlm::PKG_NAME,
            Self::Kerberos => sspi::kerberos::PKG_NAME,
            Self::Other(name) => name,
        })
    }
}

#[cfg(test)]
#[test]
fn package_names_ignore_case() {
    for (name, expected) in [
        ("NTLM", Package::Ntlm),
        ("Kerberos", Package::Kerberos),
        ("kerberos", Package::Kerberos),
        ("CREDSSP", Package::Other("CREDSSP".into())),
    ] {
        assert_eq!(Package::from(name), expected);
        assert!(expected.to_string().eq_ignore_ascii_case(name));
    }
}
