use std::str::FromStr;

use smb::UncPath;

/// Remote (UNC) or local path.
///
/// See [`smb::UncPath`]
#[derive(Debug, Clone)]
pub enum Path {
    Local(std::path::PathBuf),
    Remote(UncPath),
}

impl Path {
    pub fn as_local(&self) -> Option<&std::path::Path> {
        if let Path::Local(path) = self {
            Some(path)
        } else {
            None
        }
    }
    pub fn as_remote(&self) -> Option<&UncPath> {
        if let Path::Remote(path) = self {
            Some(path)
        } else {
            None
        }
    }
}

impl FromStr for Path {
    type Err = smb::Error;

    /// A path that starts with two separators (`\\` or `//`, in any mix) is
    /// remote, and its `/` become `\`. Anything else is a local path, kept as
    /// given: `/root/x` is an absolute local path.
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let is_separator = |c: Option<char>| matches!(c, Some('\\' | '/'));
        let mut chars = input.chars();
        if is_separator(chars.next()) && is_separator(chars.next()) {
            Ok(Path::Remote(input.replace('/', r"\").parse()?))
        } else {
            Ok(Path::Local(std::path::PathBuf::from(input)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_local_path_keeps_slashes() {
        for input in ["/root/x", "dir/file", r"C:\dir\file", "file"] {
            let path: Path = input.parse().unwrap();
            assert_eq!(
                path.as_local(),
                Some(std::path::Path::new(input)),
                "{input} should be the same local path"
            );
        }
    }

    #[test]
    fn test_remote_path_accepts_both_separators() {
        for input in [
            r"\\server\share\dir",
            "//server/share/dir",
            r"/\server/share\dir",
        ] {
            let path: Path = input.parse().unwrap();
            let remote = path.as_remote().expect("should be remote");
            assert_eq!(remote.to_string(), r"\\server\share\dir", "{input}");
        }
    }
}
