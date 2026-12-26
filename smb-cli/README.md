# smb-cli

Part of the [`smb-rs`](https://github.com/afiffon/smb-rs) project: a command-line tool built on its [`smb`](https://crates.io/crates/smb) crate, and an example of how to use it.

## Usage

Run it from the project's root:

```sh
# Show all commands and options
cargo run -- --help

# List the shares on a server, or the contents of a directory
cargo run -- -u USERNAME -p PASSWORD info '\\server'
cargo run -- -u USERNAME -p PASSWORD info '\\server\share\dir'

# Download a file
cargo run -- -u USERNAME -p PASSWORD copy '\\server\share\file.txt' file.txt
```

On Windows, `--current-user` logs on as the user who runs the command, instead of `-u` and `-p`:

```sh
cargo run -- --current-user info '\\server\share\dir'
```

User names and passwords also go through Windows' own SSPI there. To use `sspi-rs`, add `--sspi-rs`.

| Command | What it does |
| --- | --- |
| `info` | Shows information about a server, share, directory, or file |
| `copy` | Copies files to or from a share |
| `watch` | Reports changes in a directory |
| `security` | Shows or changes the permissions of a file or directory |

QUIC is off by default, and so is Kerberos with `sspi-rs`, the only kind outside Windows. To include them, run `cargo run --features kerberos,quic -- --help`.

## Profiling

Build from the project's root:

```sh
cargo build --profile profiling --features profiling
```

### macOS

1. Install Instruments, which comes with Xcode.
1. Start the program from the command line. It waits for you to press Enter.
1. Attach to it from Instruments, with the profiler you need.
1. Press Enter in the command line to continue.

> [!NOTE]
> Don't start the program from Instruments or `lldb`: macOS then blocks its connections to the local network.
