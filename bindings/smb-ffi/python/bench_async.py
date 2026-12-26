"""Blocking against asyncio throughput, one call at a time and overlapping."""

import asyncio
import os
import time
from concurrent.futures import ThreadPoolExecutor

from smb_ffi import AsyncClient, Client, ClientOptions, OpenMode

SERVER = os.environ.get("SMB_RUST_TESTS_SERVER", "127.0.0.1")
USER = os.environ.get("SMB_RUST_TESTS_USER_NAME", "LocalAdmin")
PASSWORD = os.environ.get("SMB_RUST_TESTS_PASSWORD", "123456")
SHARE = rf"\\{SERVER}\MyShare"
TOTAL = 64 << 20
ROUNDS = 3


def report(name, block, jobs, write, read):
    mb = TOTAL >> 20
    print(
        f"{name:<8} {block >> 10:>4} KiB x{jobs:<2}  "
        f"write {mb / write:7.1f} MiB/s  read {mb / read:7.1f} MiB/s",
        flush=True,
    )


def blocking(block, jobs):
    client = Client(ClientOptions())
    client.connect_share(SHARE, USER, PASSWORD)
    path = rf"{SHARE}\ffi_bench_blocking.bin"
    f = client.open(path, OpenMode.TRUNCATE)
    data = b"\xa5" * block
    offsets = range(0, TOTAL, block)
    write = read = float("inf")
    with ThreadPoolExecutor(jobs) as pool:
        for _ in range(ROUNDS):
            start = time.perf_counter()
            list(pool.map(lambda o: f.write_at(o, data), offsets))
            write = min(write, time.perf_counter() - start)
            start = time.perf_counter()
            assert all(n == block for n in pool.map(lambda o: len(f.read_at(o, block)), offsets))
            read = min(read, time.perf_counter() - start)
    f.close()
    client.delete_path(path)
    client.close()
    report("blocking", block, jobs, write, read)


async def aio(block, jobs):
    client = AsyncClient(ClientOptions())
    await client.connect_share(SHARE, USER, PASSWORD)
    path = rf"{SHARE}\ffi_bench_async.bin"
    f = await client.open(path, OpenMode.TRUNCATE)
    data = b"\xa5" * block

    async def each(operation):
        offsets = iter(range(0, TOTAL, block))

        async def worker():
            for offset in offsets:
                await operation(offset)

        await asyncio.gather(*(worker() for _ in range(jobs)))

    async def read_block(offset):
        assert len(await f.read_at(offset, block)) == block

    write = read = float("inf")
    for _ in range(ROUNDS):
        start = time.perf_counter()
        await each(lambda offset: f.write_at(offset, data))
        write = min(write, time.perf_counter() - start)
        start = time.perf_counter()
        await each(read_block)
        read = min(read, time.perf_counter() - start)
    await f.close()
    await client.delete_path(path)
    await client.close()
    report("async", block, jobs, write, read)


for block, jobs in ((64 << 10, 1), (1 << 20, 1), (64 << 10, 16), (1 << 20, 16)):
    blocking(block, jobs)
    asyncio.run(aio(block, jobs))
