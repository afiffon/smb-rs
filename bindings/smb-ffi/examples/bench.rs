//! Native baseline for python/bench.py and cpp/bench.cpp: same file, same block
//! sizes, straight through the `smb` crate.
use smb::*;
use std::{str::FromStr, time::Instant};

const TOTAL: usize = 64 << 20;

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let server = std::env::var("SMB_RUST_TESTS_SERVER").unwrap_or("127.0.0.1".into());
    let user = std::env::var("SMB_RUST_TESTS_USER_NAME").unwrap_or("LocalAdmin".into());
    let password = std::env::var("SMB_RUST_TESTS_PASSWORD").unwrap_or("123456".into());
    let client = Client::new(ClientConfig::default());
    let share = UncPath::from_str(&format!(r"\\{server}\MyShare"))?;
    client.share_connect(&share, &user, password).await?;
    let args = FileCreateArgs::make_overwrite(Default::default(), Default::default());
    let path = share.with_path("ffi_bench_rust.bin");
    let file = client.create_file(&path, &args).await?.unwrap_file();

    for block in [64 << 10, 1 << 20] {
        let data = vec![0xA5u8; block];
        let (mut write, mut read) = (f64::MAX, f64::MAX);
        for _ in 0..3 {
            let start = Instant::now();
            for offset in (0..TOTAL).step_by(block) {
                assert_eq!(file.write_block(&data, offset as u64, None).await?, block);
            }
            write = write.min(start.elapsed().as_secs_f64());
            let start = Instant::now();
            for offset in (0..TOTAL).step_by(block) {
                // A new buffer per read, as the bindings do.
                let mut buf = vec![0u8; block];
                assert_eq!(file.read_at(&mut buf, offset as u64).await?, block);
            }
            read = read.min(start.elapsed().as_secs_f64());
        }
        let mb = (TOTAL >> 20) as f64;
        println!(
            "rust   {:>4} KiB  write {:7.1} MiB/s  read {:7.1} MiB/s",
            block >> 10,
            mb / write,
            mb / read
        );
    }
    file.set_info(FileDispositionInformation::default()).await?;
    file.close().await?;
    client.close().await?;
    Ok(())
}
