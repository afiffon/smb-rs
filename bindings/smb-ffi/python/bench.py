"""Throughput of the Python bindings. Compare with `cargo run --example bench`."""

import os
import time

from smb_ffi import Client, ClientOptions, OpenMode

SERVER = os.environ.get("SMB_RUST_TESTS_SERVER", "127.0.0.1")
USER = os.environ.get("SMB_RUST_TESTS_USER_NAME", "LocalAdmin")
PASSWORD = os.environ.get("SMB_RUST_TESTS_PASSWORD", "123456")
SHARE = rf"\\{SERVER}\MyShare"
TOTAL = 64 << 20

client = Client(ClientOptions())
client.connect_share(SHARE, USER, PASSWORD)
path = rf"{SHARE}\ffi_bench_python.bin"
f = client.open(path, OpenMode.TRUNCATE)
for block in (64 << 10, 1 << 20):
    data = b"\xa5" * block
    write = read = float("inf")
    for _ in range(3):
        start = time.perf_counter()
        for offset in range(0, TOTAL, block):
            f.write_at(offset, data)
        write = min(write, time.perf_counter() - start)
        start = time.perf_counter()
        for offset in range(0, TOTAL, block):
            assert len(f.read_at(offset, block)) == block
        read = min(read, time.perf_counter() - start)
    mb = TOTAL >> 20
    print(f"python {block >> 10:>4} KiB  write {mb / write:7.1f} MiB/s  read {mb / read:7.1f} MiB/s")
f.close()
client.delete_path(path)
client.close()
