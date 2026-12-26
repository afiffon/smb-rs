"""End-to-end test of the Python bindings. Needs the `tests` Samba service."""

import gc
import os
import threading
import time
import unittest
import uuid

from smb_ffi import Client, ClientOptions, OpenMode, SmbError

SERVER = os.environ.get("SMB_RUST_TESTS_SERVER", "127.0.0.1")
USER = os.environ.get("SMB_RUST_TESTS_USER_NAME", "LocalAdmin")
PASSWORD = os.environ.get("SMB_RUST_TESTS_PASSWORD", "123456")
SHARE = rf"\\{SERVER}\MyShare"
STATUS_SHARING_VIOLATION = 0xC0000043
STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034


class SmbFfiTest(unittest.TestCase):
    def setUp(self):
        self.client = Client(ClientOptions(timeout_ms=10_000))
        self.client.connect_share(SHARE, USER, PASSWORD)
        self.dir = rf"{SHARE}\ffi_py_{uuid.uuid4().hex}"
        self.client.create_dir(self.dir)

    def tearDown(self):
        for entry in self.client.list_dir(self.dir):
            self.client.delete_path(rf"{self.dir}\{entry.name}")
        self.client.delete_path(self.dir)
        self.client.close()

    def test_round_trip(self):
        path = rf"{self.dir}\שלום.bin"
        data = os.urandom(3 * 1024 * 1024 + 17)  # several requests, uneven end
        f = self.client.open(path, OpenMode.CREATE_NEW)
        f.write_at(0, data)
        f.flush()
        self.assertEqual(f.size(), len(data))
        self.assertEqual(f.read_at(0, len(data) + 100), data)
        self.assertEqual(f.read_at(1000, 50), data[1000:1050])
        self.assertEqual(f.read_at(len(data), 10), b"")
        f.close()
        f.close()
        with self.assertRaises(SmbError.InvalidArgument):
            f.read_at(0, 1)

        stat = self.client.stat(path)
        self.assertFalse(stat.is_dir)
        self.assertEqual(stat.size, len(data))
        self.assertLess(abs(stat.modified_ns / 1e9 - time.time()), 3600)
        self.assertTrue(self.client.stat(self.dir).is_dir)
        self.assertEqual([e.name for e in self.client.list_dir(self.dir)], ["שלום.bin"])

    def test_list_shares(self):
        self.assertIn("MyShare", self.client.list_shares(SERVER, USER, PASSWORD))

    def test_errors(self):
        with self.assertRaises(SmbError.NotFound) as caught:
            self.client.open(rf"{self.dir}\missing", OpenMode.READ)
        self.assertEqual(caught.exception.status, STATUS_OBJECT_NAME_NOT_FOUND)

        path = rf"{self.dir}\exists"
        self.client.open(path, OpenMode.CREATE_NEW).close()
        with self.assertRaises(SmbError.AlreadyExists):
            self.client.open(path, OpenMode.CREATE_NEW)
        reader = self.client.open(path, OpenMode.READ)
        with self.assertRaises(SmbError.AccessDenied):
            reader.write_at(0, b"x")
        reader.close()

    def test_garbage_collected_file_is_closed(self):
        path = rf"{self.dir}\leaked"
        f = self.client.open(path, OpenMode.CREATE_NEW)
        # The open handle denies other writers, so this proves it is open...
        with self.assertRaises(SmbError) as caught:
            self.client.open(path, OpenMode.READ_WRITE)
        self.assertEqual(caught.exception.status, STATUS_SHARING_VIOLATION)
        del f
        gc.collect()
        # ...and this, that dropping it sent a CLOSE.
        deadline = time.monotonic() + 5
        while True:
            try:
                self.client.open(path, OpenMode.READ_WRITE).close()
                break
            except SmbError as e:
                if e.status != STATUS_SHARING_VIOLATION or time.monotonic() > deadline:
                    raise
                time.sleep(0.05)

    def test_threads_share_a_file(self):
        block = 256 * 1024
        f = self.client.open(rf"{self.dir}\threads", OpenMode.CREATE_NEW)
        errors = []

        def work(i):
            try:
                data = bytes([i]) * block
                for _ in range(5):
                    f.write_at(i * block, data)
                    assert f.read_at(i * block, block) == data
            except Exception as e:  # noqa: BLE001 - reported below
                errors.append(e)

        threads = [threading.Thread(target=work, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(f.size(), 8 * block)
        f.close()


class ConnectErrorTest(unittest.TestCase):
    def test_refused(self):
        client = Client(ClientOptions(timeout_ms=2000))
        with self.assertRaises(SmbError) as caught:
            client.connect_share(r"\\127.0.0.2\x", USER, PASSWORD)
        print("refused:", repr(caught.exception))

    def test_wrong_password(self):
        client = Client(ClientOptions(timeout_ms=10_000))
        with self.assertRaises(SmbError) as caught:
            client.connect_share(SHARE, USER, PASSWORD + "1")
        print("wrong password:", repr(caught.exception))


if __name__ == "__main__":
    unittest.main()
