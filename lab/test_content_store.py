import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from lab.content_store import ContentStore, StoreIntegrityError, sha256_file


class ContentStoreTests(unittest.TestCase):
    def test_verified_put_is_write_once_and_reused_after_verification(self):
        payload = b"pinned-payload"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            store = ContentStore(Path(td) / "store")
            path = store.put_bytes(payload, digest, len(payload))
            self.assertTrue(path.is_file())
            self.assertEqual(path.read_bytes(), payload)
            stat_before = path.stat()
            self.assertEqual(oct(path.stat().st_mode & 0o777), "0o444")
            again = store.put_bytes(payload, digest, len(payload))
            self.assertEqual(again, path)
            stat_after = path.stat()
            self.assertEqual(stat_before.st_ino, stat_after.st_ino)
            self.assertEqual(stat_before.st_mtime_ns, stat_after.st_mtime_ns)
            self.assertTrue(store.inspect(digest, len(payload))["ok"])
            restored = Path(td) / "cache" / "payload.bin"
            self.assertTrue(store.restore(digest, restored, len(payload)))
            self.assertEqual(restored.read_bytes(), payload)
            self.assertEqual(sha256_file(restored), digest)

    def test_wrong_digest_and_wrong_size_are_rejected_without_object(self):
        payload = b"pinned-payload"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            store = ContentStore(Path(td) / "store")
            with self.assertRaises(StoreIntegrityError):
                store.put_bytes(payload, "0" * 64)
            with self.assertRaises(StoreIntegrityError):
                store.put_bytes(payload, digest, len(payload) + 1)
            self.assertFalse(store.object_path(digest).exists())
            self.assertFalse(store.object_path("0" * 64).exists())

    def test_corrupted_existing_object_is_never_overwritten(self):
        payload = b"pinned-payload"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            store = ContentStore(Path(td) / "store")
            path = store.put_bytes(payload, digest)
            os.chmod(path, 0o644)
            corrupted = b"X" * len(payload)
            path.write_bytes(corrupted)
            state = store.inspect(digest, len(payload))
            self.assertTrue(state["present"])
            self.assertFalse(state["ok"])
            self.assertEqual(state["reason"], "digest_mismatch")
            with self.assertRaises(StoreIntegrityError):
                store.put_bytes(payload, digest)
            self.assertEqual(path.read_bytes(), corrupted)
            with self.assertRaises(StoreIntegrityError):
                store.restore(digest, Path(td) / "restored")
            truncated = b"short"
            os.chmod(path, 0o644)
            path.write_bytes(truncated)
            state = store.inspect(digest, len(payload))
            self.assertEqual(state["reason"], "size_mismatch")
            with self.assertRaises(StoreIntegrityError):
                store.put_bytes(payload, digest)

    def test_symlink_objects_and_destinations_are_rejected(self):
        payload = b"pinned-payload"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = ContentStore(root / "store")
            path = store.object_path(digest)
            path.parent.mkdir(parents=True)
            outside = root / "outside"
            outside.write_bytes(payload)
            path.symlink_to(outside)
            self.assertEqual(store.inspect(digest)["reason"], "symlink_rejected")
            with self.assertRaises(StoreIntegrityError):
                store.put_bytes(payload, digest)
            self.assertTrue(path.is_symlink())
            store2 = ContentStore(root / "store2")
            store2.put_bytes(payload, digest)
            destination = root / "dest"
            destination.symlink_to(outside)
            with self.assertRaises(StoreIntegrityError):
                store2.restore(digest, destination)
            existing = root / "existing"
            existing.write_bytes(b"keep")
            with self.assertRaises(StoreIntegrityError):
                store2.restore(digest, existing)
            self.assertEqual(existing.read_bytes(), b"keep")

    def test_from_env(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertIsNone(ContentStore.from_env({}))
            store = ContentStore.from_env({"LAB_DEPENDENCY_STORE": td})
            self.assertEqual(store.root, Path(td))


if __name__ == "__main__":
    unittest.main()
