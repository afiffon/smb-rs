# SMB over RDMA

Part of the [`smb-rs`](https://github.com/afiffon/smb-rs) project, and used by its
[`smb`](https://crates.io/crates/smb) crate.

> [!WARNING]
> RDMA support is experimental, and the `rdma` feature does not build at the moment: its `async-rdma` dependency is
> commented out in `Cargo.toml`. To work on it, restore that dependency first.

RDMA is supported on Linux only, since `async-rdma` is based on `libibverbs`.

## Building

Install the libraries that `async-rdma` needs, then build with the `rdma` feature. On Debian and Ubuntu:

```sh
sudo apt install -y libibverbs1 ibverbs-utils librdmacm1 libibumad3 ibverbs-providers rdma-core libibverbs-dev iproute2 perftest build-essential net-tools git librdmacm-dev rdmacm-utils cmake libprotobuf-dev protobuf-compiler clang curl
```

If generating the bindings fails, the installed libraries are usually too old.

## Setting up a test server

The easiest RDMA server to set up on Linux is `ksmbd`, the SMB server in the kernel:

1. Install `ksmbd-tools` using your package manager.
1. Add a software RDMA adapter. For example, if your network adapter is `ens18`, run:

   ```sh
   rdma link add rxe_ens18 type rxe netdev ens18
   ```

   Check that `rdma link show` reports its state as `ACTIVE`.
1. Start the `ksmbd` service, add a user and a share, and reload the configuration.
