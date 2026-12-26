# Threading models

The crate can be built in one of three threading models. Choose one with a feature flag:

| Feature | Based on | Choose it when |
| --- | --- | --- |
| `async` (default) | [`tokio`](https://docs.rs/tokio) | You can use async/await. It is the best choice for most applications. |
| `multi_threaded` | [`std::thread`] | You want parallel operations without async/await. |
| `single_threaded` | No extra threads | You want the smallest binary and the fewest resources. |

`single_threaded` is the most limited of the three: requests run one at a time, and some features are not available,
such as parallel copy and cancelling a directory watch. The QUIC transport requires `async`.

## Selecting a model

Exactly one model must be enabled. Since `async` is a default feature, turn the default features off to use another
model, and add back the ones you need:

```sh
cargo add smb --no-default-features --features multi_threaded,sign,encrypt
```

## Dropping a future (`async`)

In the `async` model you can drop a call before it is done, for example with `tokio::time::timeout`, `select!` or
`JoinHandle::abort`. The connection stays usable, but dropping a call only means that you stop waiting for it. It does
not undo the request, and it does not ask the server to cancel it:

- **Read:** the data is discarded. The server may still do the read, so later requests may wait for it.
- **Write**, and other calls that change something, such as setting file information: you can't tell whether it
  happened. The request may not have been sent, or it may still be carried out, also after you dropped it. Don't assume
  that a later write to the same range lands after it. Closing the file and checking its content is a safe way to find
  out what happened.
- **Open or create:** it finishes in the background, and the file is then closed. The file may be created (or
  overwritten, depending on the disposition) even though you never got it, and it may stay open for a short while, so
  an open that needs exclusive access may get a sharing violation until then.
- **Close:** it finishes in the background. The resource can't be used again.

The background work runs on the Tokio runtime that made the call. If that runtime shuts down first, the work is lost,
and the server cleans up when the connection closes.

A response timeout ([`ConnectionConfig::timeout`](crate::ConnectionConfig::timeout)) is similar in all the models: the
request was sent, and the server may still carry it out.

## Supporting several models in your code

The API is the same in all the models, except that methods are `async` only in the `async` model. If you choose one
model, just write your code for it.

To support more than one, you can use the [`maybe_async`] crate, as this crate does. You write async code once, and in
the other models the macro removes every `async` and `await`. For example, assuming your own crate has an `async`
feature:

```rust,no_run
use smb::{Client, ClientConfig, UncPath, FileCreateArgs, FileAccessMask};
use std::str::FromStr;

#[cfg(feature = "async")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    do_main().await
}

#[cfg(not(feature = "async"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    do_main()
}

#[maybe_async::maybe_async]
async fn do_main() -> Result<(), Box<dyn std::error::Error>> {
    // Create the client
    let client = Client::new(ClientConfig::default());

    // Connect to a share
    let target_path = UncPath::from_str(r"\\server\share").unwrap();
    client.share_connect(&target_path, "username", "password".to_string()).await?;

    // Open a file on the server
    let file_to_open = target_path.with_path("file.txt");
    let read_access = FileAccessMask::new().with_generic_read(true);
    let file_open_args = FileCreateArgs::make_open_existing(read_access);
    let file = client.create_file(&file_to_open, &file_open_args).await?;
    // Now use `file`, and close it when you are done.
    Ok(())
}
```

`main` is written twice because the difference is more than `async` and `await`: only the async version needs to start
the tokio runtime.

Some APIs do differ between the models. For example, listing a directory returns a
[`futures_core::Stream`](https://docs.rs/futures-core/latest/futures_core/stream/trait.Stream.html) in `async`, and a [`std::iter::Iterator`] in the others.

For more examples, see the [integration tests](https://github.com/afiffon/smb-rs/tree/main/crates/smb/tests) and
[`smb-cli`](https://github.com/afiffon/smb-rs/tree/main/smb-cli). For the background on this approach, read
[this blog post by NullDeref](https://nullderef.com/blog/rust-async-sync/).
