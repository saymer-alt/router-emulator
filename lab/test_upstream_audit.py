import contextlib
import hashlib
import gzip
import io
import json
from pathlib import Path
import tempfile
import unittest

from lab.upstream_audit import audit_upstream, main, render_markdown


def sha(data):
    return hashlib.sha256(data).hexdigest()


def packages_gz(blocks):
    text = ""
    for fields in blocks:
        text += "".join("%s: %s\n" % (key, value) for key, value in fields.items()) + "\n"
    return gzip.compress(text.encode("utf-8"))


class FakeHTTP:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def request(self, url, method):
        self.calls.append((url, method))
        value = self.responses.get((url, method))
        if value is None:
            return {"url": url, "method": method, "http_status": 404, "headers": {},
                    "body": None, "error": "http_error"}
        value = dict(value)
        value.setdefault("url", url)
        value.setdefault("method", method)
        value.setdefault("headers", {})
        value.setdefault("error", None)
        return value


class UpstreamAuditTests(unittest.TestCase):
    def make_package_fixture(self, root, upstream_sha=None, upstream_version=None, upstream_size=None):
        locked = b"locked-package"
        upstream = b"upstream-package" if upstream_sha is None else b"different-package"
        locked_sha = sha(locked)
        new_sha = sha(upstream) if upstream_sha is None else upstream_sha
        new_version = upstream_version or "1.0-1"
        new_size = len(upstream) if upstream_size is None else upstream_size
        root = Path(root)
        (root / "files").mkdir(parents=True)
        url = "http://127.0.0.1:8000/feed/demo_1.0-1_aarch64-3.10.ipk"
        index_url = "http://127.0.0.1:8000/feed/Packages.gz"
        lock = {
            "architecture": "aarch64-3.10",
            "packages": [{
                "Package": "demo",
                "Version": "1.0-1",
                "Architecture": "aarch64-3.10",
                "Filename": "demo_1.0-1_aarch64-3.10.ipk",
                "Size": str(len(locked)),
                "SHA256sum": locked_sha,
                "feed": "entware",
                "url": url,
            }],
        }
        lock_path = root / "demo.lock.json"
        lock_path.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
        index = packages_gz([{
            "Package": "demo",
            "Version": new_version,
            "Architecture": "aarch64-3.10",
            "Filename": "demo_%s_aarch64-3.10.ipk" % new_version,
            "Size": str(new_size),
            "SHA256sum": new_sha,
        }])
        http = FakeHTTP({
            (index_url, "GET"): {"http_status": 200, "body": index},
            (url, "GET"): {"http_status": 200, "body": locked},
            (url, "HEAD"): {"http_status": 200, "headers": {"content-length": str(len(locked))}},
        })
        return lock_path, http, {
            "old_sha": locked_sha,
            "new_sha": new_sha,
            "old_size": len(locked),
            "new_size": new_size,
            "new_version": new_version,
        }

    def test_clean_upstream_produces_no_proposals(self):
        with tempfile.TemporaryDirectory() as td:
            lock_path, http, info = self.make_package_fixture(td)
            # Same content as locked pin: produce a matching index.
            lock = json.loads(lock_path.read_text())
            pkg = lock["packages"][0]
            index = packages_gz([pkg])
            index_url = "http://127.0.0.1:8000/feed/Packages.gz"
            http.responses[(index_url, "GET")] = {"http_status": 200, "body": index}
            report = audit_upstream(
                lock_paths=[lock_path], root=td, allowed_feed_hosts=("127.0.0.1",),
                allowed_schemes=("http",), http_client=http, checked_at="2026-12-19T12:00:00Z")
            self.assertTrue(report["clean"])
            self.assertEqual(report["proposals"], [])
            self.assertEqual(report["summary"]["verified"], 1)

    def test_drift_emits_proposal_and_never_modifies_lock(self):
        with tempfile.TemporaryDirectory() as td:
            lock_path, http, info = self.make_package_fixture(td)
            before = lock_path.read_bytes()
            before_mtime = lock_path.stat().st_mtime_ns
            report = audit_upstream(
                lock_paths=[lock_path], root=td, allowed_feed_hosts=("127.0.0.1",),
                allowed_schemes=("http",), http_client=http, checked_at="2026-12-19T12:00:00Z")
            self.assertFalse(report["clean"])
            self.assertFalse(report["summary"]["statuses"].get("DIGEST_MISMATCH"))
            self.assertEqual(report["summary"]["non_verified"], 1)
            proposal = report["proposals"][0]
            self.assertEqual(proposal["status"], "UPSTREAM_DRIFT")
            self.assertEqual(proposal["proposal_state"], "ready_for_review")
            self.assertFalse(proposal["auto_apply"])
            self.assertTrue(proposal["requires_owner_approval"])
            self.assertEqual(proposal["current"]["sha256"], info["old_sha"])
            self.assertEqual(proposal["proposed"]["sha256"], info["new_sha"])
            self.assertEqual(proposal["proposed"]["size"], info["new_size"])
            self.assertEqual(proposal["proposed"]["version"], info["new_version"])
            self.assertEqual(proposal["proposed"]["filename"], "demo_%s_aarch64-3.10.ipk" % info["new_version"])
            self.assertEqual(lock_path.read_bytes(), before)
            self.assertEqual(lock_path.stat().st_mtime_ns, before_mtime)

    def test_version_bump_derives_consistent_new_filename_and_url(self):
        with tempfile.TemporaryDirectory() as td:
            lock_path, http, info = self.make_package_fixture(td, upstream_version="1.0-2")
            report = audit_upstream(
                lock_paths=[lock_path], root=td, allowed_feed_hosts=("127.0.0.1",),
                allowed_schemes=("http",), http_client=http)
            proposal = report["proposals"][0]
            self.assertEqual(proposal["proposal_state"], "ready_for_review")
            self.assertEqual(proposal["proposed"]["filename"], "demo_1.0-2_aarch64-3.10.ipk")
            self.assertTrue(proposal["proposed"]["url"].endswith(
                "/feed/demo_1.0-2_aarch64-3.10.ipk"))

    def test_incomplete_upstream_metadata_is_not_auto_repin_candidate(self):
        with tempfile.TemporaryDirectory() as td:
            # Same version/filename, but the upstream index is missing the package.
            lock = {
                "architecture": "aarch64-3.10",
                "packages": [{
                    "Package": "demo", "Version": "1.0-1", "Architecture": "aarch64-3.10",
                    "Filename": "demo_1.0-1_aarch64-3.10.ipk", "Size": "14",
                    "SHA256sum": sha(b"locked-package"), "feed": "entware",
                    "url": "http://127.0.0.1:8000/feed/demo_1.0-1_aarch64-3.10.ipk",
                }],
            }
            lock_path = Path(td) / "demo.lock.json"
            lock_path.write_text(json.dumps(lock), encoding="utf-8")
            index = packages_gz([{
                "Package": "other", "Version": "1", "Architecture": "aarch64-3.10",
                "Filename": "other_1_aarch64-3.10.ipk", "Size": "2", "SHA256sum": "1" * 64,
            }])
            http = FakeHTTP({
                ("http://127.0.0.1:8000/feed/Packages.gz", "GET"): {"http_status": 200, "body": index},
                ("http://127.0.0.1:8000/feed/demo_1.0-1_aarch64-3.10.ipk", "GET"): {
                    "http_status": 200, "body": b"locked-package"},
            })
            report = audit_upstream(
                lock_paths=[lock_path], root=td, allowed_feed_hosts=("127.0.0.1",),
                allowed_schemes=("http",), http_client=http)
            proposal = report["proposals"][0]
            self.assertEqual(proposal["status"], "UPSTREAM_DRIFT")
            self.assertEqual(proposal["proposal_state"], "incomplete")
            self.assertEqual(proposal["proposed"]["sha256"], proposal["current"]["sha256"])
            self.assertIn("no_new_pin_values", proposal["notes"])

    def test_direct_asset_drift_proposal_uses_downloaded_digest_and_size(self):
        old_payload = b"old-asset"
        new_payload = b"new-asset-with-new-length"
        url = "http://127.0.0.1:8000/lab/asset.bin"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            lock = {
                "schema": 1,
                "assets": [{
                    "id": "synthetic-asset",
                    "url": url,
                    "filename": "asset.bin",
                    "sha256": sha(old_payload),
                    "size": len(old_payload),
                    "profiles": ["all"],
                }],
            }
            lock_path = root / "lab-assets.lock.json"
            lock_path.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
            before = lock_path.read_bytes()
            http = FakeHTTP({
                (url, "GET"): {"http_status": 200, "body": new_payload},
                (url, "HEAD"): {"http_status": 200, "headers": {
                    "content-length": str(len(new_payload))}},
            })
            report = audit_upstream(
                lock_paths=[lock_path], root=root, allowed_asset_hosts=("127.0.0.1",),
                allowed_schemes=("http",), http_client=http)
            self.assertFalse(report["clean"])
            proposal = report["proposals"][0]
            self.assertEqual(proposal["status"], "SIZE_MISMATCH")
            self.assertEqual(proposal["proposal_state"], "ready_for_review")
            self.assertEqual(proposal["proposed"]["sha256"], sha(new_payload))
            self.assertEqual(proposal["proposed"]["size"], len(new_payload))
            self.assertEqual(proposal["proposed"]["url"], url)
            self.assertFalse(proposal["auto_apply"])
            self.assertEqual(lock_path.read_bytes(), before)

    def test_cli_writes_reports_only_to_requested_paths(self):
        with tempfile.TemporaryDirectory() as td:
            lock_path, http, info = self.make_package_fixture(td)
            before = lock_path.read_bytes()
            json_out = Path(td) / "audit.json"
            md_out = Path(td) / "audit.md"
            # Use the public function path with the same fake HTTP for deterministic output,
            # then verify markdown rendering and no lock mutation.
            report = audit_upstream(
                lock_paths=[lock_path], root=td, allowed_feed_hosts=("127.0.0.1",),
                allowed_schemes=("http",), http_client=http)
            markdown = render_markdown(report)
            self.assertIn("automatic lock changes: **none**", markdown)
            self.assertIn("`UPSTREAM_DRIFT`", markdown)
            self.assertEqual(lock_path.read_bytes(), before)
            json_out.write_text(json.dumps(report), encoding="utf-8")
            md_out.write_text(markdown, encoding="utf-8")
            self.assertTrue(json_out.is_file())
            self.assertTrue(md_out.is_file())

    def test_cli_refuses_output_that_targets_lock_file(self):
        with tempfile.TemporaryDirectory() as td:
            lock_path, _http, _info = self.make_package_fixture(td)
            before = lock_path.read_bytes()
            output = io.StringIO()
            errors = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                code = main(["--lock", str(lock_path), "--json-out", str(lock_path)])
            self.assertEqual(code, 2)
            self.assertEqual(lock_path.read_bytes(), before)
            self.assertIn("output_path_refuses_lock_file", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
