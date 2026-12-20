import contextlib
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest

from lab.artifact_store import (
    ArtifactStoreError,
    DEFAULT_MANIFEST,
    GitHubReleaseClient,
    ManifestError,
    RemoteClientError,
    TARGET_REPOSITORY,
    backup_store,
    load_manifest,
    load_policy,
    main,
    restore_backup,
    restore_from_release_store,
    validate_manifest,
)
from lab.content_store import ContentStore
from lab.dependency_preflight import run_preflight


def make_object(payload, **overrides):
    digest = hashlib.sha256(payload).hexdigest()
    obj = {
        "sha256": digest,
        "size": len(payload),
        "asset_name": digest,
        "category": "test_fixture",
        "license": "MIT",
        "redistribution": "allowed",
        "source_url": "https://example.invalid/source",
        "evidence_url": "https://example.invalid/license",
    }
    obj.update(overrides)
    return obj


def make_manifest(objects, tag="cas-synthetic-1", immutable=True):
    return {
        "schema": 1,
        "repository": TARGET_REPOSITORY,
        "policy": "lab/artifact-policy.json",
        "releases": [{
            "tag": tag,
            "immutable": immutable,
            "objects": objects,
        }],
    }


def write_manifest(directory, data, name="artifact-store.lock.json"):
    path = Path(directory) / name
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def make_asset(obj, asset_id=101, **overrides):
    asset = {
        "id": asset_id,
        "name": obj["asset_name"],
        "state": "uploaded",
        "size": obj["size"],
        "digest": "sha256:" + obj["sha256"],
    }
    asset.update(overrides)
    return asset


def make_release(tag, objects, assets=None, immutable=True, draft=False):
    if assets is None:
        assets = [make_asset(obj, 100 + index) for index, obj in enumerate(objects)]
    return {
        "tag_name": tag,
        "draft": draft,
        "immutable": immutable,
        "assets": assets,
    }


class FakeReleaseClient:
    def __init__(self, releases=None, downloads=None):
        self.releases = releases or {}
        self.downloads = downloads or {}
        self.release_calls = 0
        self.download_calls = 0

    def get_release(self, repository, tag):
        self.release_calls += 1
        if repository not in (TARGET_REPOSITORY,):
            raise RemoteClientError("http_404", 404)
        try:
            return json.loads(json.dumps(self.releases[tag]))
        except KeyError:
            raise RemoteClientError("http_404", 404)

    def download_asset(self, repository, asset_id, destination, max_bytes=None):
        self.download_calls += 1
        if asset_id not in self.downloads:
            raise RemoteClientError("http_404", 404)
        data = self.downloads[asset_id]
        if max_bytes is not None and len(data) > max_bytes:
            raise RemoteClientError("asset_too_large")
        Path(destination).write_bytes(data)
        return {"size": len(data), "http_status": 200}


class ArtifactStoreTests(unittest.TestCase):
    def setUp(self):
        self.policy = load_policy()

    def test_committed_manifest_is_valid_and_empty_restore_is_noop(self):
        manifest = load_manifest(DEFAULT_MANIFEST, policy=self.policy)
        self.assertEqual(manifest["repository"], TARGET_REPOSITORY)
        self.assertTrue(manifest["releases"])
        self.assertTrue(any(release["objects"] for release in manifest["releases"]))
        with tempfile.TemporaryDirectory() as td:
            empty = write_manifest(Path(td), {
                "schema": 1,
                "repository": TARGET_REPOSITORY,
                "policy": "lab/artifact-policy.json",
                "releases": [],
            })
            report = restore_from_release_store(empty, ContentStore(Path(td) / "store"))
            self.assertTrue(report["ok"])
            self.assertEqual(report["summary"]["total"], 0)

    def test_policy_rejects_denied_category_license_repository_and_missing_evidence(self):
        payload = b"synthetic-license-check"
        base = make_manifest([make_object(payload)])
        validate_manifest(json.loads(json.dumps(base)), self.policy)

        cases = [
            (make_object(payload, category="vendor_firmware"), "category_not_allowed"),
            (make_object(payload, category="proprietary"), "category_not_allowed"),
            (make_object(payload, license="Proprietary"), "license_not_allowed"),
            (make_object(payload, redistribution="denied"), "redistribution_not_allowed"),
            (make_object(payload, evidence_url="http://example.invalid/license"), "invalid_evidence_url"),
            (make_object(payload, license=""), "missing_license"),
        ]
        for obj, needle in cases:
            with self.subTest(needle=needle):
                data = make_manifest([obj])
                with self.assertRaises(ManifestError) as caught:
                    validate_manifest(data, self.policy)
                self.assertIn(needle, str(caught.exception))
        wrong_repo = make_manifest([make_object(payload)])
        wrong_repo["repository"] = "someone/else"
        with self.assertRaises(ManifestError) as caught:
            validate_manifest(wrong_repo, self.policy)
        self.assertIn("repository_not_allowed", str(caught.exception))

    def test_manifest_enforces_sha_size_naming_duplicates_and_release_limits(self):
        payload = b"synthetic-limits"
        obj = make_object(payload)
        with self.assertRaises(ManifestError) as caught:
            validate_manifest(make_manifest([make_object(payload, asset_name="other-name")]), self.policy)
        self.assertIn("asset_name_not_sha256", str(caught.exception))
        with self.assertRaises(ManifestError) as caught:
            validate_manifest(make_manifest([make_object(payload, size=2 * 1024 * 1024 * 1024)]), self.policy)
        self.assertIn("asset_not_under_2gib", str(caught.exception))
        with self.assertRaises(ManifestError) as caught:
            validate_manifest(make_manifest([obj, dict(obj)]), self.policy)
        self.assertIn("duplicate_sha256", str(caught.exception))
        with self.assertRaises(ManifestError) as caught:
            validate_manifest(make_manifest([obj], immutable=False), self.policy)
        self.assertIn("release_not_declared_immutable", str(caught.exception))
        many = []
        for index in range(1001):
            digest = hashlib.sha256(("x%d" % index).encode()).hexdigest()
            many.append(make_object(b"x", sha256=digest, asset_name=digest))
        with self.assertRaises(ManifestError) as caught:
            validate_manifest(make_manifest(many), self.policy)
        self.assertIn("release_exceeds_1000_assets", str(caught.exception))

    def test_restore_downloads_verifies_and_reuses_verified_local_object(self):
        payload = b"synthetic-remote-object" * 1024
        obj = make_object(payload, asset_id=777)
        manifest = make_manifest([obj])
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            manifest_path = write_manifest(root, manifest)
            manifest_before = manifest_path.read_bytes()
            store = ContentStore(root / "cas")
            client = FakeReleaseClient(
                releases={"cas-synthetic-1": make_release("cas-synthetic-1", [obj],
                                                          [make_asset(obj, 777)])},
                downloads={777: payload})
            report = restore_from_release_store(manifest_path, store, client=client)
            self.assertTrue(report["ok"], report)
            self.assertEqual(report["summary"]["restored"], 1)
            self.assertEqual(client.download_calls, 1)
            state = store.inspect(obj["sha256"], obj["size"])
            self.assertTrue(state["ok"])
            self.assertEqual(Path(state["path"]).read_bytes(), payload)
            self.assertEqual(manifest_path.read_bytes(), manifest_before)

            second_client = FakeReleaseClient()
            report2 = restore_from_release_store(manifest_path, store, client=second_client)
            self.assertTrue(report2["ok"])
            self.assertEqual(report2["summary"]["verified_local"], 1)
            self.assertEqual(second_client.release_calls, 0)
            self.assertEqual(second_client.download_calls, 0)

    def test_github_client_restores_via_api_redirect_and_strips_token_cross_host(self):
        payload = b"synthetic-http-release-object"
        obj = make_object(payload, asset_id=55)
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_GET(self):
                seen.append((self.path, self.headers.get("Authorization")))
                if self.path == "/repos/%s/releases/tags/cas-synthetic-1" % TARGET_REPOSITORY:
                    body = json.dumps({
                        "tag_name": "cas-synthetic-1", "draft": False, "immutable": True,
                        "assets": [{"id": 55, "name": obj["asset_name"],
                                    "state": "uploaded", "size": obj["size"],
                                    "digest": "sha256:" + obj["sha256"]}],
                    }).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/repos/%s/releases/assets/55" % TARGET_REPOSITORY:
                    self.send_response(302)
                    self.send_header("Location", "http://localhost:%d/signed/object" % self.server.server_port)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path == "/signed/object":
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                self.send_response(404)
                self.end_headers()

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                manifest_path = write_manifest(root, make_manifest([obj]))
                client = GitHubReleaseClient(
                    token="synthetic-read-token",
                    api_base="http://127.0.0.1:%d" % server.server_port,
                    timeout=5, retries=0, allow_http=True)
                report = restore_from_release_store(
                    manifest_path, ContentStore(root / "cas"), client=client)
                self.assertTrue(report["ok"], report)
                self.assertEqual(ContentStore(root / "cas").inspect(
                    obj["sha256"], obj["size"])["ok"], True)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        auth_by_path = {path: auth for path, auth in seen}
        self.assertEqual(auth_by_path["/repos/%s/releases/tags/cas-synthetic-1" % TARGET_REPOSITORY],
                         "Bearer synthetic-read-token")
        self.assertEqual(auth_by_path["/repos/%s/releases/assets/55" % TARGET_REPOSITORY],
                         "Bearer synthetic-read-token")
        self.assertIsNone(auth_by_path["/signed/object"])

    def test_restore_rejects_downloaded_digest_and_size_mismatch_without_storing(self):
        payload = b"expected-synthetic-payload"
        obj = make_object(payload, asset_id=501)
        for downloaded, needle in ((b"X" * len(payload), "download_digest_mismatch"),
                                   (payload[:-1], "download_size_mismatch")):
            with self.subTest(needle=needle), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                manifest_path = write_manifest(root, make_manifest([obj]))
                store = ContentStore(root / "cas")
                client = FakeReleaseClient(
                    releases={"cas-synthetic-1": make_release("cas-synthetic-1", [obj],
                                                              [make_asset(obj, 501)])},
                    downloads={501: downloaded})
                report = restore_from_release_store(manifest_path, store, client=client)
                self.assertFalse(report["ok"])
                self.assertEqual(report["results"][0]["reason"], needle)
                self.assertFalse(store.object_path(obj["sha256"]).exists())

    def test_restore_rejects_non_immutable_draft_missing_and_mismatched_asset_metadata(self):
        payload = b"synthetic-metadata"
        obj = make_object(payload)
        cases = [
            ({"immutable": False}, None, None, "release_not_immutable"),
            ({"draft": True}, None, None, "release_is_draft"),
            ({}, [], None, "asset_missing"),
            ({}, [make_asset(obj, 10, size=len(payload) + 1)], None, "asset_size_mismatch"),
            ({}, [make_asset(obj, 10, digest="sha256:" + "0" * 64)], None, "asset_digest_mismatch"),
            ({"assets_tag": True}, [make_asset(obj, 11)], 10, "asset_id_mismatch"),
        ]
        for release_overrides, assets, pinned_id, needle in cases:
            with self.subTest(needle=needle), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                object_data = dict(obj)
                if pinned_id is not None:
                    object_data["asset_id"] = pinned_id
                manifest_path = write_manifest(root, make_manifest([object_data]))
                client = FakeReleaseClient(
                    releases={"cas-synthetic-1": make_release(
                        "cas-synthetic-1", [object_data], assets=assets,
                        immutable=release_overrides.get("immutable", True),
                        draft=release_overrides.get("draft", False))},
                    downloads={10: payload, 11: payload})
                report = restore_from_release_store(
                    manifest_path, ContentStore(root / "cas"), client=client)
                self.assertFalse(report["ok"])
                self.assertEqual(report["results"][0]["reason"], needle)
                self.assertFalse(ContentStore(root / "cas").object_path(obj["sha256"]).exists())

    def test_restore_rejects_corrupted_local_object_without_overwrite(self):
        payload = b"good-synthetic"
        obj = make_object(payload)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            manifest_path = write_manifest(root, make_manifest([obj]))
            store = ContentStore(root / "cas")
            path = store.put_bytes(payload, obj["sha256"], obj["size"])
            os.chmod(path, 0o644)
            path.write_bytes(b"bad-synthetic!")
            client = FakeReleaseClient(
                releases={"cas-synthetic-1": make_release("cas-synthetic-1", [obj])},
                downloads={100: payload})
            report = restore_from_release_store(manifest_path, store, client=client)
            self.assertFalse(report["ok"])
            self.assertEqual(report["results"][0]["reason"], "local_store_digest_mismatch")
            self.assertEqual(path.read_bytes(), b"bad-synthetic!")
            self.assertEqual(client.download_calls, 0)

    def test_restore_offline_and_dry_run(self):
        payload = b"synthetic-offline"
        obj = make_object(payload)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            manifest_path = write_manifest(root, make_manifest([obj]))
            store = ContentStore(root / "cas")
            offline = restore_from_release_store(manifest_path, store, offline=True)
            self.assertFalse(offline["ok"])
            self.assertEqual(offline["results"][0]["reason"], "offline_no_verified_local_copy")
            dry = restore_from_release_store(manifest_path, store, dry_run=True)
            self.assertTrue(dry["ok"])
            self.assertEqual(dry["summary"]["would_restore"], 1)
            store.put_bytes(payload, obj["sha256"], obj["size"])
            verified = restore_from_release_store(manifest_path, store, offline=True)
            self.assertTrue(verified["ok"])
            self.assertEqual(verified["summary"]["verified_local"], 1)

    def test_backup_and_restore_without_github_roundtrip(self):
        first = b"synthetic-backup-one"
        second = b"synthetic-backup-two" * 128
        obj1 = make_object(first)
        obj2 = make_object(second)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            manifest_path = write_manifest(root, make_manifest([obj1, obj2]))
            manifest_before = manifest_path.read_bytes()
            store = ContentStore(root / "cas")
            store.put_bytes(first, obj1["sha256"], obj1["size"])
            store.put_bytes(second, obj2["sha256"], obj2["size"])
            backup_root = root / "mostech-backup"
            report = backup_store([manifest_path], store, backup_root)
            self.assertTrue(report["ok"], report)
            self.assertEqual(report["summary"]["copied"], 2)
            self.assertTrue((backup_root / "backup-manifest.json").is_file())
            self.assertTrue((backup_root / "manifests" / (hashlib.sha256(manifest_before).hexdigest() + ".json")).is_file())

            check_store = ContentStore(root / "check-only")
            check = restore_backup(backup_root, check_store, check_only=True)
            self.assertTrue(check["ok"])
            self.assertEqual(check["summary"]["objects_verified"], 2)
            self.assertFalse(check_store.object_path(obj1["sha256"]).exists())

            fresh_store = ContentStore(root / "fresh-cas")
            restored = restore_backup(backup_root, fresh_store)
            self.assertTrue(restored["ok"], restored)
            self.assertEqual(restored["summary"]["restored"], 2)
            self.assertEqual(fresh_store.inspect(obj1["sha256"], obj1["size"])["ok"], True)
            self.assertEqual(fresh_store.inspect(obj2["sha256"], obj2["size"])["ok"], True)
            again = restore_backup(backup_root, fresh_store)
            self.assertTrue(again["ok"])
            self.assertEqual(again["summary"]["already_present"], 2)
            self.assertEqual(manifest_path.read_bytes(), manifest_before)

    def test_restored_release_object_satisfies_reproducibility_preflight(self):
        payload = b"synthetic-store-to-preflight-payload"
        digest = hashlib.sha256(payload).hexdigest()
        url = "https://bin.entware.net/aarch64-k3.10/foo_1_aarch64-3.10.ipk"
        lock = {
            "schema": 1,
            "architecture": "aarch64-3.10",
            "packages": [{
                "Package": "foo", "Version": "1", "Architecture": "aarch64-3.10",
                "Filename": "foo_1_aarch64-3.10.ipk", "Size": str(len(payload)),
                "SHA256sum": digest, "feed": "entware", "url": url,
            }],
        }
        obj = make_object(payload, asset_id=818)
        manifest = make_manifest([obj])
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            manifest_path = write_manifest(root, manifest)
            lock_path = root / "entware.lock.json"
            lock_path.write_text(json.dumps(lock), encoding="utf-8")
            lock_before = lock_path.read_bytes()
            manifest_before = manifest_path.read_bytes()
            store = ContentStore(root / "cas")
            client = FakeReleaseClient(
                releases={"cas-synthetic-1": make_release(
                    "cas-synthetic-1", [obj], [make_asset(obj, 818)])},
                downloads={818: payload})
            restored = restore_from_release_store(manifest_path, store, client=client)
            self.assertTrue(restored["ok"], restored)

            class NoNetwork:
                def request(self, url, method):
                    raise AssertionError("reproducibility preflight used upstream")

            report = run_preflight(lock_paths=[lock_path], store=store,
                                   reproducibility=True, http_client=NoNetwork())
            self.assertTrue(report["ok"], report)
            self.assertTrue(report["reproducibility"])
            result = report["results"][0]
            self.assertEqual(result["status"], "VERIFIED")
            self.assertEqual(result["reason"], "verified_local_store")
            self.assertEqual(result["checks"]["reproducibility"]["detail"],
                             "verified_local_copy_reused")
            self.assertEqual(lock_path.read_bytes(), lock_before)
            self.assertEqual(manifest_path.read_bytes(), manifest_before)

    def test_offline_backup_restore_satisfies_reproducibility_preflight(self):
        payload = b"synthetic-backup-to-preflight-payload"
        digest = hashlib.sha256(payload).hexdigest()
        url = "https://bin.entware.net/aarch64-k3.10/foo_1_aarch64-3.10.ipk"
        lock = {
            "schema": 1,
            "architecture": "aarch64-3.10",
            "packages": [{
                "Package": "foo", "Version": "1", "Architecture": "aarch64-3.10",
                "Filename": "foo_1_aarch64-3.10.ipk", "Size": str(len(payload)),
                "SHA256sum": digest, "feed": "entware", "url": url,
            }],
        }
        obj = make_object(payload)
        manifest = make_manifest([obj])
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            manifest_path = write_manifest(root, manifest)
            lock_path = root / "entware.lock.json"
            lock_path.write_text(json.dumps(lock), encoding="utf-8")
            lock_before = lock_path.read_bytes()
            manifest_before = manifest_path.read_bytes()
            source_store = ContentStore(root / "cas")
            source_store.put_bytes(payload, obj["sha256"], obj["size"])
            backup_root = root / "backup"
            backed = backup_store([manifest_path], source_store, backup_root)
            self.assertTrue(backed["ok"], backed)
            restored_store = ContentStore(root / "restored-cas")
            restored = restore_backup(backup_root, restored_store)
            self.assertTrue(restored["ok"], restored)
            self.assertEqual(restored["summary"]["restored"], 1)

            class NoNetwork:
                def request(self, url, method):
                    raise AssertionError("reproducibility preflight used upstream")

            report = run_preflight(lock_paths=[lock_path], store=restored_store,
                                   reproducibility=True, http_client=NoNetwork())
            self.assertTrue(report["ok"], report)
            self.assertEqual(report["results"][0]["status"], "VERIFIED")
            self.assertEqual(report["results"][0]["reason"], "verified_local_store")
            self.assertEqual(lock_path.read_bytes(), lock_before)
            self.assertEqual(manifest_path.read_bytes(), manifest_before)

    def test_backup_fails_when_local_object_missing_without_writing_index(self):
        obj = make_object(b"synthetic-missing-local")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            manifest_path = write_manifest(root, make_manifest([obj]))
            report = backup_store([manifest_path], ContentStore(root / "cas"), root / "backup")
            self.assertFalse(report["ok"])
            self.assertEqual(report["summary"]["failed"], 1)
            self.assertFalse((root / "backup" / "backup-manifest.json").exists())

    def test_backup_is_incremental_and_merges_manifests(self):
        first = b"synthetic-first"
        second = b"synthetic-second"
        obj1 = make_object(first)
        obj2 = make_object(second)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            m1 = write_manifest(root, make_manifest([obj1], tag="cas-a"), "manifest-a.json")
            m2 = write_manifest(root, make_manifest([obj2], tag="cas-b"), "manifest-b.json")
            store = ContentStore(root / "cas")
            store.put_bytes(first, obj1["sha256"], obj1["size"])
            store.put_bytes(second, obj2["sha256"], obj2["size"])
            backup_root = root / "backup"
            r1 = backup_store([m1], store, backup_root)
            self.assertTrue(r1["ok"])
            r2 = backup_store([m2], store, backup_root, now="2026-12-19T12:00:00Z")
            self.assertTrue(r2["ok"], r2)
            index = json.loads((backup_root / "backup-manifest.json").read_text())
            self.assertEqual(len(index["objects"]), 2)
            self.assertEqual(len(index["manifests"]), 2)
            self.assertEqual(index["updated_at"], "2026-12-19T12:00:00Z")
            fresh = ContentStore(root / "fresh")
            restored = restore_backup(backup_root, fresh)
            self.assertTrue(restored["ok"])
            self.assertEqual(restored["summary"]["restored"], 2)

    def test_restore_backup_rejects_corrupted_backup_and_tampered_manifest(self):
        payload = b"synthetic-corrupt-backup"
        obj = make_object(payload)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            manifest_path = write_manifest(root, make_manifest([obj]))
            store = ContentStore(root / "cas")
            store.put_bytes(payload, obj["sha256"], obj["size"])
            backup_root = root / "backup"
            self.assertTrue(backup_store([manifest_path], store, backup_root)["ok"])
            target = ContentStore(backup_root).object_path(obj["sha256"])
            os.chmod(target, 0o644)
            target.write_bytes(b"X" * len(payload))
            fresh = ContentStore(root / "fresh")
            report = restore_backup(backup_root, fresh)
            self.assertFalse(report["ok"])
            self.assertEqual(report["objects"][0]["reason"], "backup_digest_mismatch")
            self.assertFalse(fresh.object_path(obj["sha256"]).exists())

            os.chmod(target, 0o644)
            target.write_bytes(payload)
            manifest_backup = backup_root / "manifests" / (
                hashlib.sha256(manifest_path.read_bytes()).hexdigest() + ".json")
            os.chmod(manifest_backup, 0o644)
            manifest_backup.write_bytes(b"X" * len(manifest_backup.read_bytes()))
            report2 = restore_backup(backup_root, fresh)
            self.assertFalse(report2["ok"])
            self.assertEqual(report2["manifests"][0]["reason"], "backup_manifest_digest_mismatch")

    def test_restore_backup_does_not_overwrite_corrupt_local_object(self):
        payload = b"synthetic-destination-corrupt"
        obj = make_object(payload)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            manifest_path = write_manifest(root, make_manifest([obj]))
            source = ContentStore(root / "source")
            source.put_bytes(payload, obj["sha256"], obj["size"])
            backup_root = root / "backup"
            self.assertTrue(backup_store([manifest_path], source, backup_root)["ok"])
            destination = ContentStore(root / "destination")
            path = destination.put_bytes(payload, obj["sha256"], obj["size"])
            os.chmod(path, 0o644)
            path.write_bytes(b"Y" * len(payload))
            report = restore_backup(backup_root, destination)
            self.assertFalse(report["ok"])
            self.assertEqual(report["objects"][0]["reason"], "local_store_digest_mismatch")
            self.assertEqual(path.read_bytes(), b"Y" * len(payload))

    def test_backup_refuses_corruption_in_existing_backup_object(self):
        payload = b"synthetic-existing-backup"
        obj = make_object(payload)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            manifest_path = write_manifest(root, make_manifest([obj]))
            store = ContentStore(root / "cas")
            store.put_bytes(payload, obj["sha256"], obj["size"])
            backup_root = root / "backup"
            self.assertTrue(backup_store([manifest_path], store, backup_root)["ok"])
            target = ContentStore(backup_root).object_path(obj["sha256"])
            os.chmod(target, 0o644)
            target.write_bytes(b"X" * len(payload))
            with self.assertRaises(ArtifactStoreError) as caught:
                backup_store([manifest_path], store, backup_root)
            self.assertIn("existing_backup_object_failed", str(caught.exception))

    def test_cli_validate_and_dry_run(self):
        payload = b"synthetic-cli"
        obj = make_object(payload)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            manifest_path = write_manifest(root, make_manifest([obj]))
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = main(["validate-manifest", "--manifest", str(manifest_path)])
            self.assertEqual(code, 0)
            self.assertIn("MANIFEST: OK", output.getvalue())
            store_path = root / "cas"
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = main(["restore", "--manifest", str(manifest_path),
                             "--store", str(store_path), "--dry-run"])
            self.assertEqual(code, 0)
            self.assertIn("would_restore=1", output.getvalue())
            self.assertFalse(ContentStore(store_path).object_path(obj["sha256"]).exists())


if __name__ == "__main__":
    unittest.main()
