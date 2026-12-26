use std::{str::FromStr, sync::Arc, time::Duration};

use futures_util::StreamExt;
use smb::{
    ClientConfig, ConnectionConfig, CreateDisposition, CreateOptions, Directory, FileAccessMask,
    FileAttributes, FileCreateArgs, FileDirectoryInformation, FileDispositionInformation,
    FileNetworkOpenInformation, Resource, UncPath, binrw_util::prelude::FileTime,
};

use crate::{
    error::{Result, SmbError},
    file::File,
    runtime::{block_on, drop_in_runtime},
};

#[derive(uniffi::Record)]
pub struct ClientOptions {
    /// Connect and response timeout. `None` keeps the library default.
    #[uniffi(default = None)]
    pub timeout_ms: Option<u64>,
    /// Resolve DFS paths.
    #[uniffi(default = true)]
    pub dfs: bool,
}

#[derive(uniffi::Enum, Clone, Copy)]
pub enum OpenMode {
    /// Read an existing file.
    Read,
    /// Read and write an existing file.
    ReadWrite,
    /// Create the file, or truncate it if it exists. Read and write.
    Truncate,
    /// Create the file; fail if it exists. Read and write.
    CreateNew,
}

#[derive(uniffi::Record)]
pub struct FileStat {
    pub is_dir: bool,
    pub size: u64,
    /// Nanoseconds since the Unix epoch.
    pub modified_ns: i64,
    /// Nanoseconds since the Unix epoch.
    pub created_ns: i64,
}

#[derive(uniffi::Record)]
pub struct DirEntry {
    pub name: String,
    pub stat: FileStat,
}

/// An SMB client. Paths are UNC paths: two backslashes, then server, share and
/// path, separated by backslashes.
// No literal example: UniFFI copies this into a Python docstring unescaped.
#[derive(uniffi::Object)]
pub struct Client {
    // `None` only while dropping.
    inner: Option<smb::Client>,
}

impl Client {
    fn inner(&self) -> &smb::Client {
        self.inner.as_ref().expect("set until drop")
    }

    async fn open_resource(&self, path: &UncPath, args: &FileCreateArgs) -> Result<Resource> {
        if path.share().is_none() {
            return Err(SmbError::invalid("the path has no share name"));
        }
        Ok(self.inner().create_file(path, args).await?)
    }
}

#[uniffi::export]
impl Client {
    #[uniffi::constructor]
    pub fn new(options: ClientOptions) -> Arc<Self> {
        let mut connection = ConnectionConfig::default();
        if let Some(ms) = options.timeout_ms {
            connection = connection.with_timeout(Some(Duration::from_millis(ms)));
        }
        let config = ClientConfig::default()
            .with_dfs(options.dfs)
            .with_connection(connection);
        Arc::new(Self {
            inner: Some(smb::Client::new(config)),
        })
    }

    /// Connects to the share in `path` with a user name and password.
    pub fn connect_share(&self, path: String, user: String, password: String) -> Result<()> {
        let path = parse(&path)?;
        Ok(block_on(self.inner().share_connect(
            &path.with_no_path(),
            &user,
            password,
        ))?)
    }

    /// Lists the share names on a server.
    pub fn list_shares(
        &self,
        server: String,
        user: String,
        password: String,
    ) -> Result<Vec<String>> {
        block_on(async {
            let client = self.inner();
            client.ipc_connect(&server, &user, password).await?;
            Ok(client
                .list_shares(&server)
                .await?
                .iter()
                .filter_map(|share| share.netname.as_ref().map(|name| name.to_string()))
                .collect())
        })
    }

    /// Opens a file. The share must be connected.
    pub fn open(&self, path: String, mode: OpenMode) -> Result<Arc<File>> {
        let path = parse(&path)?;
        let read_write = FileAccessMask::new()
            .with_generic_read(true)
            .with_generic_write(true);
        let options = CreateOptions::new().with_non_directory_file(true);
        let args = match mode {
            OpenMode::Read => {
                FileCreateArgs::make_open_existing(FileAccessMask::new().with_generic_read(true))
            }
            OpenMode::ReadWrite => FileCreateArgs::make_open_existing(read_write),
            OpenMode::Truncate => FileCreateArgs::make_open_existing(read_write)
                .with_disposition(CreateDisposition::OverwriteIf),
            OpenMode::CreateNew => FileCreateArgs::make_open_existing(read_write)
                .with_disposition(CreateDisposition::Create),
        }
        .with_options(options);

        block_on(async {
            let file = match self.open_resource(&path, &args).await? {
                Resource::File(file) => file,
                _ => return Err(SmbError::invalid("the path is not a file")),
            };
            let connection = self.inner().get_connection(path.server()).await?;
            let (max_read, max_write) = connection
                .conn_info()
                .map(|info| {
                    (
                        info.negotiation.max_read_size,
                        info.negotiation.max_write_size,
                    )
                })
                .ok_or_else(|| SmbError::invalid("the connection is not negotiated"))?;
            Ok(File::new(
                file,
                (max_read as usize).clamp(1, MAX_IO),
                (max_write as usize).clamp(1, MAX_IO),
            ))
        })
    }

    /// Lists a directory, without `.` and `..`.
    pub fn list_dir(&self, path: String) -> Result<Vec<DirEntry>> {
        let path = parse(&path)?;
        block_on(async {
            let dir: Directory = match self
                .open_resource(&path, &FileCreateArgs::make_list_dir())
                .await?
            {
                Resource::Directory(dir) => dir,
                _ => return Err(SmbError::invalid("the path is not a directory")),
            };
            let dir = Arc::new(dir);
            let mut entries = Vec::new();
            {
                let mut stream = Directory::query::<FileDirectoryInformation>(&dir, "*").await?;
                while let Some(entry) = stream.next().await {
                    let entry = entry?;
                    let name = entry.file_name.to_string();
                    if name == "." || name == ".." {
                        continue;
                    }
                    entries.push(DirEntry {
                        name,
                        stat: FileStat {
                            is_dir: entry.file_attributes.directory(),
                            size: entry.end_of_file,
                            modified_ns: unix_ns(entry.last_write_time),
                            created_ns: unix_ns(entry.creation_time),
                        },
                    });
                }
            }
            dir.close().await?;
            Ok(entries)
        })
    }

    pub fn stat(&self, path: String) -> Result<FileStat> {
        let path = parse(&path)?;
        let args = FileCreateArgs::make_open_existing(
            FileAccessMask::new().with_file_read_attributes(true),
        );
        block_on(async {
            let resource = self.open_resource(&path, &args).await?;
            let handle = match &resource {
                Resource::File(file) => file.handle(),
                Resource::Directory(dir) => dir.handle(),
                Resource::Pipe(_) => return Err(SmbError::invalid("the path is a pipe")),
            };
            let info: FileNetworkOpenInformation = handle.query_info().await?;
            handle.close().await?;
            Ok(FileStat {
                is_dir: info.file_attributes.directory(),
                size: info.end_of_file,
                modified_ns: unix_ns(info.last_write_time),
                created_ns: unix_ns(info.creation_time),
            })
        })
    }

    pub fn create_dir(&self, path: String) -> Result<()> {
        let path = parse(&path)?;
        let args = FileCreateArgs::make_create_new(
            FileAttributes::new().with_directory(true),
            CreateOptions::new().with_directory_file(true),
        );
        block_on(async {
            match self.open_resource(&path, &args).await? {
                Resource::Directory(dir) => Ok(dir.close().await?),
                _ => Err(SmbError::invalid("the server did not create a directory")),
            }
        })
    }

    /// Deletes a file or an empty directory.
    pub fn delete_path(&self, path: String) -> Result<()> {
        let path = parse(&path)?;
        let args = FileCreateArgs::make_open_existing(FileAccessMask::new().with_delete(true));
        block_on(async {
            let resource = self.open_resource(&path, &args).await?;
            let handle = match &resource {
                Resource::File(file) => file.handle(),
                Resource::Directory(dir) => dir.handle(),
                Resource::Pipe(_) => return Err(SmbError::invalid("the path is a pipe")),
            };
            handle
                .set_info(FileDispositionInformation::default())
                .await?;
            Ok(handle.close().await?)
        })
    }

    /// Disconnects everything. Files opened from this client stop working.
    pub fn close(&self) -> Result<()> {
        Ok(block_on(self.inner().close())?)
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        drop_in_runtime(self.inner.take());
    }
}

/// Largest single READ or WRITE. Larger requests cost more credits at once.
const MAX_IO: usize = 1024 * 1024;

fn parse(path: &str) -> Result<UncPath> {
    Ok(UncPath::from_str(path)?)
}

/// Saturates outside the years 1677-2262, which `i64` nanoseconds can't hold.
fn unix_ns(time: FileTime) -> i64 {
    const UNIX_EPOCH_SINCE_1601: i128 = 11_644_473_600 * 1_000_000_000;
    let ns = time.since_epoch().as_nanos() as i128 - UNIX_EPOCH_SINCE_1601;
    ns.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_ns_converts_and_saturates() {
        assert_eq!(unix_ns(FileTime::ZERO), i64::MIN);
        // 1970-01-01 in 100 ns units since 1601.
        assert_eq!(unix_ns(FileTime::from(116_444_736_000_000_000)), 0);
    }
}
