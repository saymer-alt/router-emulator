"""No-network tests for verified local CAS fixture acquisition in the curl smoke gate."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

try:  # package mode (`python -m unittest lab.test_curl_fixture_source`)
    from lab.content_store import ContentStore
    from lab.curl_qemu_user_smoke import (
        acquire_model, acquire_package, load_local_fixture)
    from lab.make_curl_skew_model import sha256
    import lab.curl_qemu_user_smoke as smoke
except ImportError:  # CI discover mode (`unittest discover -s lab ...`)
    from content_store import ContentStore
    from curl_qemu_user_smoke import (
        acquire_model, acquire_package, load_local_fixture)
    from make_curl_skew_model import sha256
    import curl_qemu_user_smoke as smoke


class FixtureSourceTests(unittest.TestCase):
    def test_local_fixture_loads_from_verified_content_store(self):
        with tempfile.TemporaryDirectory() as td:
            store = ContentStore(Path(td) / "cas")
            data = b"pinned fixture bytes"
            digest = sha256(data)
            store.put_bytes(data, digest)
            self.assertEqual(load_local_fixture(store, digest, "fixture"), data)
            self.assertEqual(load_local_fixture(store.root, digest, "fixture", len(data)), data)

    def test_pinned_package_from_local_store_never_calls_fetch(self):
        with tempfile.TemporaryDirectory() as td:
            store = ContentStore(Path(td) / "cas")
            data = b"curl package fixture"
            digest = sha256(data)
            store.put_bytes(data, digest)
            item = {"Filename": "curl.ipk", "SHA256sum": digest, "Size": str(len(data))}
            with patch.object(smoke, "fetch", side_effect=AssertionError("network used")) as fetch:
                got = acquire_package("curl", item, "https://example.invalid/", {"curl": digest}, store)
            self.assertEqual(got, data)
            fetch.assert_not_called()

    def test_corrupted_local_package_fails_closed_without_fetch(self):
        with tempfile.TemporaryDirectory() as td:
            store = ContentStore(Path(td) / "cas")
            data = b"curl package fixture"
            digest = sha256(data)
            path = store.put_bytes(data, digest)
            path.chmod(0o644)
            path.write_bytes(b"X" * len(data))
            item = {"Filename": "curl.ipk", "SHA256sum": digest, "Size": str(len(data))}
            with patch.object(smoke, "fetch", side_effect=AssertionError("network used")) as fetch:
                with self.assertRaisesRegex(ValueError, "local fixture unavailable or corrupted.*digest_mismatch"):
                    acquire_package("curl", item, "https://example.invalid/", {"curl": digest}, store)
            fetch.assert_not_called()

    def test_missing_local_package_fails_closed_without_fetch(self):
        with tempfile.TemporaryDirectory() as td:
            store = ContentStore(Path(td) / "cas")
            digest = "0" * 64
            item = {"Filename": "curl.ipk", "SHA256sum": digest, "Size": "1"}
            with patch.object(smoke, "fetch", side_effect=AssertionError("network used")) as fetch:
                with self.assertRaisesRegex(ValueError, "local fixture unavailable or corrupted.*absent"):
                    acquire_package("curl", item, "https://example.invalid/", {"curl": digest}, store)
            fetch.assert_not_called()

    def test_feed_pin_drift_refused_before_fetch_or_store(self):
        with tempfile.TemporaryDirectory() as td:
            store = ContentStore(Path(td) / "cas")
            digest = "1" * 64
            item = {"Filename": "curl.ipk", "SHA256sum": "2" * 64, "Size": "1"}
            with patch.object(smoke, "fetch", side_effect=AssertionError("network used")) as fetch:
                with self.assertRaisesRegex(ValueError, "feed drift for pinned package: curl"):
                    acquire_package("curl", item, "https://example.invalid/", {"curl": digest}, store)
            fetch.assert_not_called()

    def test_model_from_local_store_skips_generation_and_checks_pin(self):
        with tempfile.TemporaryDirectory() as td:
            store = ContentStore(Path(td) / "cas")
            data = b"synthetic model fixture"
            digest = sha256(data)
            store.put_bytes(data, digest)
            conf = {"model": digest}
            with patch.object(smoke, "build_model", side_effect=AssertionError("model generated")) as build:
                got = acquire_model("mipsel-3.4", conf, b"ignored", store)
            self.assertEqual(got, data)
            build.assert_not_called()

    def test_corrupted_model_fails_closed_without_generation(self):
        with tempfile.TemporaryDirectory() as td:
            store = ContentStore(Path(td) / "cas")
            data = b"synthetic model fixture"
            digest = sha256(data)
            path = store.put_bytes(data, digest)
            path.chmod(0o644)
            path.write_bytes(b"X" * len(data))
            with patch.object(smoke, "build_model", side_effect=AssertionError("model generated")) as build:
                with self.assertRaisesRegex(ValueError, "local fixture unavailable or corrupted.*digest_mismatch"):
                    acquire_model("mipsel-3.4", {"model": digest}, b"ignored", store)
            build.assert_not_called()

    def test_default_without_store_preserves_fetch_and_generation(self):
        data = b"pkg"
        digest = sha256(data)
        item = {"Filename": "curl.ipk", "SHA256sum": digest, "Size": str(len(data))}
        with patch.object(smoke, "fetch", return_value=data) as fetch:
            self.assertEqual(acquire_package("curl", item, "https://example.invalid/", {"curl": digest}, None), data)
        fetch.assert_called_once_with("https://example.invalid/curl.ipk", digest)
        model_data = b"model"
        model_sha = sha256(model_data)
        with patch.object(smoke, "build_model", return_value=model_data) as build:
            self.assertEqual(acquire_model("mipsel-3.4", {"model": model_sha}, b"libcurl", None), model_data)
        build.assert_called_once_with(b"libcurl", "mipsel-3.4")


if __name__ == "__main__":
    unittest.main()
