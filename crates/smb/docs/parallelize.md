# Parallel operations

To use all of your network's bandwidth, send several SMB requests at once. This page explains how the protocol allows
that, and how to do it with this crate.

## How SMB does it

A client doesn't have to wait for one response before it sends the next request. The server limits how much it can
send with _credits_: it grants them to the client, and each request uses some, depending on its size and type.

The crate manages credits for you. With the `async` and `multi_threaded` features, tasks or threads can share the same
file, directory, or connection, and their requests run side by side. With `single_threaded`, requests run one at a time.

Credits belong to a connection, so one connection to each server is usually enough. To use several network adapters
together, SMB has a separate feature, called multi-channel.

## How to use it

1. Open the file or directory, and wrap it in an [`Arc`](std::sync::Arc).
1. Divide the work into parts that don't depend on each other.
1. Spawn a task or a thread for each part, with its own clone of the `Arc`.

[`File`](crate::File)'s methods take `&self`, so you don't need a lock around it. If you do lock something else, don't
hold the lock while you wait for the server.

## Example: copying a file

[`block_copy`](crate::resource::file_util::block_copy) copies a file in parallel, in both `async` and `multi_threaded`
modes. It starts several workers that share the source and the destination. Each worker takes the next block, reads it,
writes it, and repeats until none are left.

The workers coordinate through a single `AtomicU64`, which holds the number of the next block, and the remote file is
never locked. In a network capture, you can see many requests leave before the first response arrives, and responses
arrive out of order.

## References

- MS-SMB2, the protocol specification:
  - Credits: [Credit Charge](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/18183100-026a-46e1-87a4-46013d534b9c), [Granting Message Credits](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/dc517c41-646d-4d0b-b7b3-25a53932181d), [Verifying the Sequence Number](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/0326f784-0baf-45fd-9687-626859ef5a9b)
  - Multi-channel: [Establish Alternate Channel](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/2e32e57a-166f-46ae-abe8-17fa3c897890)
- Samba wiki: [SMB2 Credits](https://wiki.samba.org/index.php/SMB2_Credits)
- SNIA: [SMB3 in Samba: Multi-Channel and Beyond](https://www.snia.org/sites/default/files/SDC/2016/presentations/smb/Michael_Adam_SMB3_in_Samba_Multi-Channel_and_Beyond.pdf)
- Issue [#104](https://github.com/afiffon/smb-rs/issues/104): Parallelize file fetching and downloading
