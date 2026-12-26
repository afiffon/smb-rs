"""End-to-end test of the asyncio bindings. Needs the `tests` Samba service."""

import asyncio
import gc
import os
import time
import unittest
import uuid

from smb_ffi import AsyncClient, ClientOptions, OpenMode, SmbError

SERVER = os.environ.get("SMB_RUST_TESTS_SERVER", "127.0.0.1")
USER = os.environ.get("SMB_RUST_TESTS_USER_NAME", "LocalAdmin")
PASSWORD = os.environ.get("SMB_RUST_TESTS_PASSWORD", "123456")
SHARE = rf"\\{SERVER}\MyShare"
STATUS_SHARING_VIOLATION = 0xC0000043


class AsyncSmbFfiTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.client = AsyncClient(ClientOptions(timeout_ms=10_000))
        await self.client.connect_share(SHARE, USER, PASSWORD)
        self.dir = rf"{SHARE}\ffi_aio_{uuid.uuid4().hex}"
        await self.client.create_dir(self.dir)

    async def asyncTearDown(self):
        for entry in await self.client.list_dir(self.dir):
            await self.client.delete_path(rf"{self.dir}\{entry.name}")
        await self.client.delete_path(self.dir)
        await self.client.close()

    async def assert_closed_on_server(self, path):
        """An open handle denies other writers, so opening for write proves it is closed."""
        deadline = time.monotonic() + 5
        while True:
            try:
                await (await self.client.open(path, OpenMode.READ_WRITE)).close()
                return
            except SmbError as e:
                if e.status != STATUS_SHARING_VIOLATION or time.monotonic() > deadline:
                    raise
                await asyncio.sleep(0.05)

    async def test_round_trip(self):
        path = rf"{self.dir}\data.bin"
        data = os.urandom(3 * 1024 * 1024 + 17)
        f = await self.client.open(path, OpenMode.CREATE_NEW)
        await f.write_at(0, data)
        await f.flush()
        self.assertEqual(await f.size(), len(data))
        self.assertEqual(await f.read_at(0, len(data) + 100), data)
        await f.close()
        await f.close()
        with self.assertRaises(SmbError.InvalidArgument):
            await f.read_at(0, 1)
        self.assertEqual((await self.client.stat(path)).size, len(data))
        self.assertIn("MyShare", await self.client.list_shares(SERVER, USER, PASSWORD))
        with self.assertRaises(SmbError.NotFound):
            await self.client.open(rf"{self.dir}\missing", OpenMode.READ)

    async def test_overlapping_operations(self):
        block = 64 * 1024
        f = await self.client.open(rf"{self.dir}\many", OpenMode.CREATE_NEW)
        blocks = [bytes([i]) * block for i in range(64)]
        await asyncio.gather(*(f.write_at(i * block, b) for i, b in enumerate(blocks)))
        read = await asyncio.gather(*(f.read_at(i * block, block) for i in range(64)))
        self.assertEqual(read, blocks)
        await f.close()

    async def test_event_loop_keeps_running(self):
        f = await self.client.open(rf"{self.dir}\loop", OpenMode.CREATE_NEW)
        write = asyncio.ensure_future(f.write_at(0, bytes(32 * 1024 * 1024)))
        ticks = 0
        while not write.done():
            await asyncio.sleep(0.001)
            ticks += 1
        await write
        self.assertGreater(ticks, 5)
        await f.close()

    async def test_cancelled_open_does_not_leak(self):
        cancelled = []
        for i in range(60):
            path = rf"{self.dir}\open{i}"
            task = asyncio.ensure_future(self.client.open(path, OpenMode.CREATE_NEW))
            await asyncio.sleep(i % 6 * 0.0005)  # cancel at different stages
            task.cancel()
            try:
                await (await task).close()
            except asyncio.CancelledError:
                if i % 6 != 0:  # with no delay the open may not have been sent
                    cancelled.append(path)
        self.assertGreater(len(cancelled), 10, "too few opens were cancelled in flight")
        for path in cancelled:
            await self.assert_closed_on_server(path)

    async def test_connection_survives_cancelled_io(self):
        block = 1024 * 1024
        f = await self.client.open(rf"{self.dir}\io", OpenMode.CREATE_NEW)
        data = os.urandom(block)
        await f.write_at(0, data)
        cancelled = 0
        for i in range(100):
            operation = f.read_at(0, block) if i % 2 else f.write_at(0, data)
            try:
                await asyncio.wait_for(operation, timeout=0.0002 * (i % 10 + 1))
            except TimeoutError:
                cancelled += 1
        self.assertGreater(cancelled, 20, "too few operations were cancelled")
        # More concurrent requests than leftover credits would allow, had they leaked.
        read = await asyncio.wait_for(
            asyncio.gather(*(f.read_at(0, block) for _ in range(16))), timeout=20
        )
        self.assertTrue(all(r == data for r in read))
        await f.close()

    async def test_garbage_collected_file_is_closed(self):
        path = rf"{self.dir}\leaked"
        f = await self.client.open(path, OpenMode.CREATE_NEW)
        with self.assertRaises(SmbError) as caught:
            await self.client.open(path, OpenMode.READ_WRITE)
        self.assertEqual(caught.exception.status, STATUS_SHARING_VIOLATION)
        del f
        gc.collect()
        await self.assert_closed_on_server(path)


if __name__ == "__main__":
    unittest.main()
