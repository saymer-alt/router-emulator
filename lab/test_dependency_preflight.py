import gzip
import hashlib
import http.server
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from unittest import mock

from lab import build_entware as entware
from lab import kas_mirror
from lab.content_store import ContentStore
from lab.dependency_preflight import render_text, run_preflight

ROOT = Path(__file__).resolve().parents[1]


class ScriptedServer:
    def __init__(self):
        self.routes = {}
        self.requests = []

    def __enter__(self):
        owner = self
        routes = self.routes
        requests = self.requests

        class Handler(http.server.BaseHTTPRequestHandler):
            def _serve(self, head):
                requests.append((self.command, self.path))
                route = routes.get(self.path)
                if route is None:
                    status, body, headers = 404, b"not found", {}
                else:
                    status, body, headers = route
                self.send_response(status)
                headers = dict(headers or {})
                if "Content-Length" not in headers:
                    headers["Content-Length"] = str(len(body))
                for key, value in headers.items():
                    self.send_header(key, value)
                self.end_headers()
                if not head and body:
                    self.wfile.write(body)

            def do_GET(self):
                self._serve(False)

            def do_HEAD(self):
                self._serve(True)

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]
        return self

    def __exit__(self, *args):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)


def package_row(name, version, arch, url, payload, size=None):
    return {
        "Package": name,
        "Version": version,
        "Architecture": arch,
        "Filename": "%s_%s_%s.ipk" % (name, version, arch),
        "Size": str(len(payload) if size is None else size),
        "SHA256sum": hashlib.sha256(payload).hexdigest(),
        "feed": "entware",
        "url": url,
    }


def index_route(rows):
    blocks = []
    for row in rows:
        fields = ["Package", "Version", "Architecture", "Filename", "Size", "SHA256sum"]
        blocks.append("\n".join("%s: %s" % (key, row[key]) for key in fields))
    payload = ("\n\n".join(blocks) + "\n\n").encode("utf-8")
    return 200, gzip.compress(payload, mtime=0), {}


def write_json(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


def base_run_options(**extra):
    options = {
        "offline": False,
        "retries": 0,
        "timeout": 2,
        "allowed_feed_hosts": ("127.0.0.1", "bin.entware.net"),
        "allowed_asset_hosts": ("127.0.0.1", "github.com", "api.github.com"),
        "allowed_schemes": ("http", "https"),
    }
    options.update(extra)
    return options


class DependencyPreflightTests(unittest.TestCase):
    def test_correct_package_verified_and_offline_store_reuse(self):
        payload = b"verified-package-bytes"
        with ScriptedServer() as server, tempfile.TemporaryDirectory() as td:
            port = server.port
            root = Path(td)
            url = "http://127.0.0.1:%d/aarch64-k3.10/foo_1_aarch64-3.10.ipk" % port
            row = package_row("foo", "1", "aarch64-3.10", url, payload)
            server_rows = [row]
            server.routes["/aarch64-k3.10/Packages.gz"] = index_route(server_rows)
            server.routes["/aarch64-k3.10/foo_1_aarch64-3.10.ipk"] = (200, payload, {})
            lock = root / "entware.lock.json"
            write_json(lock, {"schema": 1, "architecture": "aarch64-3.10",
                              "packages": [row]})
            before = lock.read_bytes()
            store = root / "store"
            report = run_preflight(lock_paths=[lock], store=store, **base_run_options())
            self.assertTrue(report["ok"])
            self.assertEqual(report["summary"]["statuses"]["VERIFIED"], 1)
            result = report["results"][0]
            self.assertEqual(result["status"], "VERIFIED")
            self.assertEqual(result["checks"]["upstream"]["detail"], "downloaded_digest_verified")
            self.assertTrue(ContentStore(store).inspect(row["SHA256sum"], len(payload))["ok"])
            self.assertEqual(lock.read_bytes(), before)
            offline = run_preflight(lock_paths=[lock], store=store,
                                    **base_run_options(offline=True))
            self.assertTrue(offline["ok"])
            self.assertEqual(offline["results"][0]["status"], "VERIFIED")
            self.assertEqual(offline["results"][0]["reason"], "verified_local_store")

    def test_identical_lock_entries_download_once_per_pass(self):
        payload = b"shared-package"
        with ScriptedServer() as server, tempfile.TemporaryDirectory() as td:
            port = server.port
            root = Path(td)
            url = "http://127.0.0.1:%d/aarch64-k3.10/foo_1_aarch64-3.10.ipk" % port
            row = package_row("foo", "1", "aarch64-3.10", url, payload)
            server.routes["/aarch64-k3.10/Packages.gz"] = index_route([row])
            server.routes["/aarch64-k3.10/foo_1_aarch64-3.10.ipk"] = (200, payload, {})
            first = root / "lock-a.json"
            second = root / "lock-b.json"
            write_json(first, {"packages": [row]})
            write_json(second, {"packages": [row]})
            report = run_preflight(lock_paths=[first, second], **base_run_options())
            self.assertTrue(report["ok"])
            self.assertEqual(server.requests.count(("GET", "/aarch64-k3.10/foo_1_aarch64-3.10.ipk")), 1)
            self.assertEqual(server.requests.count(("GET", "/aarch64-k3.10/Packages.gz")), 1)

    def test_http_404_is_reported_as_missing(self):
        payload = b"present-in-lock"
        with ScriptedServer() as server, tempfile.TemporaryDirectory() as td:
            port = server.port
            url = "http://127.0.0.1:%d/aarch64-k3.10/foo_1_aarch64-3.10.ipk" % port
            row = package_row("foo", "1", "aarch64-3.10", url, payload)
            server.routes["/aarch64-k3.10/Packages.gz"] = index_route([row])
            lock = Path(td) / "entware.lock.json"
            write_json(lock, {"packages": [row]})
            report = run_preflight(lock_paths=[lock], **base_run_options())
            self.assertFalse(report["ok"])
            result = report["results"][0]
            self.assertEqual(result["status"], "MISSING")
            self.assertIn("http_404", [item["reason"] for item in result["details"]])
            self.assertEqual(result["checks"]["upstream"]["http_status"], 404)

    def test_same_version_rehash_is_upstream_drift_without_repin(self):
        old = b"old-bytes"
        new = b"new-bytes"
        with ScriptedServer() as server, tempfile.TemporaryDirectory() as td:
            port = server.port
            root = Path(td)
            url = "http://127.0.0.1:%d/aarch64-k3.10/foo_1_aarch64-3.10.ipk" % port
            row = package_row("foo", "1", "aarch64-3.10", url, old)
            changed = dict(row)
            changed["SHA256sum"] = hashlib.sha256(new).hexdigest()
            changed["Size"] = str(len(new))
            server.routes["/aarch64-k3.10/Packages.gz"] = index_route([changed])
            server.routes["/aarch64-k3.10/foo_1_aarch64-3.10.ipk"] = (200, new, {})
            lock = root / "entware.lock.json"
            write_json(lock, {"packages": [row]})
            before = lock.read_bytes()
            mtime = lock.stat().st_mtime_ns
            store = root / "store"
            report = run_preflight(lock_paths=[lock], store=store, **base_run_options())
            self.assertFalse(report["ok"])
            result = report["results"][0]
            self.assertEqual(result["status"], "UPSTREAM_DRIFT")
            self.assertEqual(result["checks"]["upstream_metadata"]["status"], "UPSTREAM_DRIFT")
            self.assertEqual(lock.read_bytes(), before)
            self.assertEqual(lock.stat().st_mtime_ns, mtime)
            self.assertFalse(ContentStore(store).object_path(changed["SHA256sum"]).exists())

    def test_digest_mismatch_fails_closed_and_is_not_stored(self):
        expected = b"expected-bytes"
        corrupted = b"corruptd-bytes"
        self.assertEqual(len(expected), len(corrupted))
        with ScriptedServer() as server, tempfile.TemporaryDirectory() as td:
            port = server.port
            root = Path(td)
            url = "http://127.0.0.1:%d/aarch64-k3.10/foo_1_aarch64-3.10.ipk" % port
            row = package_row("foo", "1", "aarch64-3.10", url, expected)
            server.routes["/aarch64-k3.10/Packages.gz"] = index_route([row])
            server.routes["/aarch64-k3.10/foo_1_aarch64-3.10.ipk"] = (200, corrupted, {})
            lock = root / "entware.lock.json"
            write_json(lock, {"packages": [row]})
            before = lock.read_bytes()
            store = root / "store"
            report = run_preflight(lock_paths=[lock], store=store, **base_run_options())
            result = report["results"][0]
            self.assertEqual(result["status"], "DIGEST_MISMATCH")
            self.assertEqual(result["checks"]["upstream"]["status"], "DIGEST_MISMATCH")
            self.assertEqual(lock.read_bytes(), before)
            self.assertFalse(ContentStore(store).object_path(row["SHA256sum"]).exists())
            self.assertFalse(ContentStore(store).object_path(
                hashlib.sha256(corrupted).hexdigest()).exists())

    def test_size_mismatch_fails_closed(self):
        expected = b"expected-bytes"
        with ScriptedServer() as server, tempfile.TemporaryDirectory() as td:
            port = server.port
            url = "http://127.0.0.1:%d/aarch64-k3.10/foo_1_aarch64-3.10.ipk" % port
            row = package_row("foo", "1", "aarch64-3.10", url, expected)
            server.routes["/aarch64-k3.10/Packages.gz"] = index_route([row])
            server.routes["/aarch64-k3.10/foo_1_aarch64-3.10.ipk"] = (200, b"short", {})
            lock = Path(td) / "entware.lock.json"
            write_json(lock, {"packages": [row]})
            report = run_preflight(lock_paths=[lock], **base_run_options())
            result = report["results"][0]
            self.assertEqual(result["status"], "SIZE_MISMATCH")
            self.assertEqual(result["checks"]["upstream"]["status"], "SIZE_MISMATCH")

    def test_corrupted_local_cache_is_detected_and_not_overwritten(self):
        expected = b"good-bytes-1"
        corrupted = b"BAD!-bytes-1"
        self.assertEqual(len(expected), len(corrupted))
        with ScriptedServer() as server, tempfile.TemporaryDirectory() as td:
            port = server.port
            root = Path(td)
            url = "http://127.0.0.1:%d/aarch64-k3.10/foo_1_aarch64-3.10.ipk" % port
            row = package_row("foo", "1", "aarch64-3.10", url, expected)
            server.routes["/aarch64-k3.10/Packages.gz"] = index_route([row])
            server.routes["/aarch64-k3.10/foo_1_aarch64-3.10.ipk"] = (200, expected, {})
            lock = root / "entware.lock.json"
            write_json(lock, {"packages": [row]})
            cache = root / "cache"
            cache.mkdir()
            cached = cache / row["Filename"]
            cached.write_bytes(corrupted)
            report = run_preflight(lock_paths=[lock], cache_dirs=[cache],
                                   **base_run_options())
            result = report["results"][0]
            self.assertEqual(result["status"], "DIGEST_MISMATCH")
            self.assertEqual(result["checks"]["local_cache"]["status"], "DIGEST_MISMATCH")
            self.assertEqual(cached.read_bytes(), corrupted)

    def test_upstream_unavailable_is_http_error(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        with tempfile.TemporaryDirectory() as td:
            url = "http://127.0.0.1:%d/aarch64-k3.10/foo_1_aarch64-3.10.ipk" % port
            row = package_row("foo", "1", "aarch64-3.10", url, b"payload")
            lock = Path(td) / "entware.lock.json"
            write_json(lock, {"packages": [row]})
            report = run_preflight(lock_paths=[lock], **base_run_options(timeout=0.5))
            self.assertFalse(report["ok"])
            result = report["results"][0]
            self.assertEqual(result["status"], "HTTP_ERROR")
            self.assertTrue(any(item["status"] == "HTTP_ERROR" for item in result["details"]))

    def test_multiple_discrepancies_reported_in_one_pass(self):
        good = b"good-payload"
        short = b"x"
        corrupted = b"bad!payload!"
        self.assertEqual(len(good), len(corrupted))
        with ScriptedServer() as server, tempfile.TemporaryDirectory() as td:
            port = server.port
            base = "http://127.0.0.1:%d/aarch64-k3.10/" % port
            rows = []
            for name, payload in (("good", good), ("missing", good),
                                  ("sized", good), ("digest", good)):
                url = base + "%s_1_aarch64-3.10.ipk" % name
                row = package_row(name, "1", "aarch64-3.10", url, payload)
                rows.append(row)
            server.routes["/aarch64-k3.10/Packages.gz"] = index_route(rows)
            server.routes["/aarch64-k3.10/good_1_aarch64-3.10.ipk"] = (200, good, {})
            server.routes["/aarch64-k3.10/sized_1_aarch64-3.10.ipk"] = (200, short, {})
            server.routes["/aarch64-k3.10/digest_1_aarch64-3.10.ipk"] = (200, corrupted, {})
            lock = Path(td) / "entware.lock.json"
            write_json(lock, {"packages": rows})
            report = run_preflight(lock_paths=[lock], **base_run_options())
            statuses = {result["name"]: result["status"] for result in report["results"]}
            self.assertEqual(statuses, {
                "good": "VERIFIED", "missing": "MISSING",
                "sized": "SIZE_MISMATCH", "digest": "DIGEST_MISMATCH"})
            self.assertEqual(len(report["results"]), 4)
            self.assertEqual(report["summary"]["verified"], 1)
            self.assertEqual(report["summary"]["failed"], 3)
            self.assertEqual(report["summary"]["statuses"]["MISSING"], 1)
            self.assertEqual(report["summary"]["statuses"]["SIZE_MISMATCH"], 1)
            self.assertEqual(report["summary"]["statuses"]["DIGEST_MISMATCH"], 1)

    def test_offline_verified_local_store_works_without_network(self):
        payload = b"offline-verified"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            url = "https://bin.entware.net/aarch64-k3.10/foo_1_aarch64-3.10.ipk"
            row = package_row("foo", "1", "aarch64-3.10", url, payload)
            lock = root / "entware.lock.json"
            write_json(lock, {"packages": [row]})
            store_dir = root / "store"
            ContentStore(store_dir).put_bytes(payload, digest)

            class NoNetwork:
                def request(self, url, method):
                    raise AssertionError("offline preflight attempted network access")

            report = run_preflight(lock_paths=[lock], store=store_dir, offline=True,
                                   http_client=NoNetwork())
            self.assertTrue(report["ok"])
            self.assertEqual(report["results"][0]["status"], "VERIFIED")
            self.assertEqual(report["results"][0]["reason"], "verified_local_store")

            missing = run_preflight(lock_paths=[lock], offline=True,
                                    http_client=NoNetwork())
            self.assertFalse(missing["ok"])
            self.assertEqual(missing["results"][0]["status"], "MISSING")
            self.assertEqual(missing["results"][0]["reason"],
                             "offline_no_verified_local_copy")

    def test_cross_lock_conflict_is_reported(self):
        payload = b"same-version"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            url = "https://bin.entware.net/aarch64-k3.10/foo_1_aarch64-3.10.ipk"
            first = package_row("foo", "1", "aarch64-3.10", url, payload)
            second = dict(first)
            second["SHA256sum"] = "a" * 64
            lock_a = root / "lock-a.json"
            lock_b = root / "lock-b.json"
            write_json(lock_a, {"packages": [first]})
            write_json(lock_b, {"packages": [second]})
            report = run_preflight(lock_paths=[lock_a, lock_b], offline=True)
            self.assertFalse(report["ok"])
            for result in report["results"]:
                self.assertEqual(result["status"], "DIGEST_MISMATCH")
                self.assertEqual(result["checks"]["lock_consistency"]["status"], "DIGEST_MISMATCH")

    def test_mutable_latest_requires_verified_local_copy(self):
        payload = b"mutable-bytes"
        with ScriptedServer() as server, tempfile.TemporaryDirectory() as td:
            port = server.port
            root = Path(td)
            url = "http://127.0.0.1:%d/releases/download/latest/foo.bin" % port
            server.routes["/releases/download/latest/foo.bin"] = (200, payload, {})
            lock = root / "lab-assets.lock.json"
            write_json(lock, {"assets": [{
                "id": "mutable", "url": url, "filename": "foo.bin",
                "sha256": hashlib.sha256(payload).hexdigest(),
                "size": len(payload), "profiles": ["all"]}]})
            no_store = run_preflight(lock_paths=[lock], **base_run_options())
            result = no_store["results"][0]
            self.assertEqual(result["status"], "UNKNOWN")
            self.assertEqual(result["reason"], "mutable_latest_without_verified_local_copy")
            self.assertIn("mutable_upstream_source", result["warnings"])
            store = root / "store"
            with_store = run_preflight(lock_paths=[lock], store=store, **base_run_options())
            self.assertTrue(with_store["ok"])
            self.assertEqual(with_store["results"][0]["status"], "VERIFIED")
            self.assertTrue(ContentStore(store).inspect(
                hashlib.sha256(payload).hexdigest(), len(payload))["ok"])

    def test_fixture_is_verified_offline_and_mutable_url_is_allowed(self):
        payload = b"fixture-bytes"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fixture = root / "fixture.bin"
            fixture.write_bytes(payload)
            lock = root / "kas-assets.lock.json"
            write_json(lock, {"assets": [{
                "url": "https://api.github.com/repos/example/releases/tags/latest",
                "fetch_url": "https://api.github.com/repos/example/releases/tags/latest",
                "filename": "release.json", "sha256": hashlib.sha256(payload).hexdigest(),
                "fixture": "fixture.bin"}]})
            report = run_preflight(lock_paths=[lock], offline=True)
            self.assertTrue(report["ok"])
            result = report["results"][0]
            self.assertEqual(result["status"], "VERIFIED")
            self.assertEqual(result["reason"], "verified_fixture")
            self.assertIn("mutable_upstream_pinned_by_fixture", result["warnings"])

    def test_text_and_json_reports_and_cli_exit_codes(self):
        payload = b"cli-payload"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            url = "https://bin.entware.net/aarch64-k3.10/cli_1_aarch64-3.10.ipk"
            row = package_row("cli", "1", "aarch64-3.10", url, payload)
            lock = root / "entware.lock.json"
            write_json(lock, {"packages": [row]})
            store = root / "store"
            ContentStore(store).put_bytes(payload, digest)
            env = {key: value for key, value in os.environ.items()
                   if key != "LAB_DEPENDENCY_STORE"}
            json_ok = root / "report-ok.json"
            text_ok = root / "report-ok.txt"
            ok = subprocess.run(
                [sys.executable, "-m", "lab.dependency_preflight",
                 "--lock", str(lock), "--offline", "--store", str(store),
                 "--json-out", str(json_ok), "--text-out", str(text_ok)],
                cwd=str(ROOT), env=env, capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stderr + ok.stdout)
            parsed = json.loads(json_ok.read_text(encoding="utf-8"))
            self.assertTrue(parsed["ok"])
            self.assertEqual(parsed["results"][0]["status"], "VERIFIED")
            self.assertIn("DEPENDENCY PREFLIGHT: PASS", text_ok.read_text(encoding="utf-8"))
            empty_store = root / "empty-store"
            json_bad = root / "report-bad.json"
            bad = subprocess.run(
                [sys.executable, "-m", "lab.dependency_preflight",
                 "--lock", str(lock), "--offline", "--store", str(empty_store),
                 "--json-out", str(json_bad)],
                cwd=str(ROOT), env=env, capture_output=True, text=True)
            self.assertEqual(bad.returncode, 1)
            parsed_bad = json.loads(json_bad.read_text(encoding="utf-8"))
            self.assertFalse(parsed_bad["ok"])
            self.assertIn("DEPENDENCY PREFLIGHT: FAIL", bad.stdout)
            self.assertIn("MISSING", bad.stdout)

    def test_repo_locks_metadata_is_consistent_with_approved_origins(self):
        from lab.dependency_preflight import Preflight, collect_records
        records = collect_records(profile="all", root=ROOT)
        self.assertGreater(len(records), 100)
        checker = Preflight(offline=True)
        for record in records:
            check, _ = checker._metadata_check(record)
            self.assertEqual(check["status"], "VERIFIED",
                             "%s: %s" % (record["id"], check.get("detail")))

    def test_ci_profile_detection_and_report_export(self):
        import io
        import contextlib
        from lab.dependency_preflight import ci_profile, run_ci_preflight
        self.assertIsNone(ci_profile({}))
        self.assertEqual(ci_profile({
            "GITHUB_ACTIONS": "true",
            "GITHUB_WORKFLOW_REF": "saymer-alt/router-emulator/.github/workflows/keenetic-lab.yml@refs/pull/1/merge",
            "GITHUB_JOB": "openwrt-boot-reset"}), "openwrt")
        self.assertIsNone(ci_profile({
            "GITHUB_ACTIONS": "true",
            "GITHUB_WORKFLOW_REF": "saymer-alt/router-emulator/.github/workflows/keenetic-lab.yml@refs/pull/1/merge",
            "GITHUB_JOB": "harness-unit"}))
        self.assertEqual(ci_profile({
            "GITHUB_ACTIONS": "true",
            "GITHUB_WORKFLOW_REF": "saymer-alt/router-emulator/.github/workflows/mt7621-kas-base-ipk-lab.yml@refs/heads/x",
            "GITHUB_JOB": "real-guest"}), "mt7621-kas-base")
        self.assertEqual(ci_profile({
            "GITHUB_ACTIONS": "true",
            "GITHUB_WORKFLOW": "MT7621 TeleMT - hosted pinned-IPK guest lab",
            "GITHUB_JOB": "real-guest-telemt"}), "mt7621")
        self.assertIsNone(ci_profile({
            "GITHUB_ACTIONS": "true", "GITHUB_WORKFLOW": "Build/release"}))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            (root / "lab").mkdir(parents=True)
            write_json(root / "lab" / "lab-assets.lock.json",
                       {"schema": 1, "assets": []})
            runner = Path(td) / "runner"
            runner.mkdir()
            env = {
                "GITHUB_ACTIONS": "true",
                "GITHUB_WORKFLOW": "Keenetic lab - isolated QEMU regression",
                "GITHUB_WORKFLOW_REF": "o/r/.github/workflows/keenetic-lab.yml@refs/heads/x",
                "GITHUB_JOB": "openwrt-boot-reset",
                "RUNNER_TEMP": str(runner),
                "GITHUB_ENV": str(Path(td) / "github_env"),
                "GITHUB_STEP_SUMMARY": str(Path(td) / "summary.md"),
            }
            with contextlib.redirect_stdout(io.StringIO()):
                report = run_ci_preflight(env=env, root=root)
                cached = run_ci_preflight(env=env, root=root)
            self.assertTrue(report["ok"])
            self.assertTrue(report["reproducibility"])
            self.assertEqual(report["profile"], "openwrt")
            self.assertEqual(cached["summary"]["total"], 0)
            self.assertTrue((runner / "dependency-preflight.json").is_file())
            self.assertTrue((runner / "dependency-preflight.txt").is_file())
            self.assertIn("LAB_DEPENDENCY_STORE=" + str(runner / "dependency-store"),
                          Path(env["GITHUB_ENV"]).read_text(encoding="utf-8"))
            self.assertIn("Dependency preflight (openwrt): PASS",
                          Path(env["GITHUB_STEP_SUMMARY"]).read_text(encoding="utf-8"))

    def test_repo_kas_assets_have_no_mutable_fetch_source(self):
        lock = json.loads((ROOT / "lab" / "kas-assets.lock.json").read_text(
            encoding="utf-8"))
        for record in lock["assets"]:
            if "fixture" in record:
                continue
            segments = urllib.parse.urlsplit(record["fetch_url"]).path.split("/")
            self.assertNotIn("latest", segments, record["filename"])
        mihomo = next(record for record in lock["assets"]
                      if record["filename"].startswith("mihomo"))
        self.assertIn("/releases/download/latest/", mihomo["url"])
        self.assertEqual(mihomo["sha256"],
                         "ed5385fec56c31cd411780c41c0bd99ca204c068723f4095b568b781718bdcf8")

    def test_lab_assets_lock_matches_existing_pins(self):
        manifest = json.loads((ROOT / "lab" / "lab-assets.lock.json").read_text(
            encoding="utf-8"))
        assets = {asset["id"]: asset for asset in manifest["assets"]}
        from lab import prepare_ported_wr3000p as wr3000p
        from lab.mt7621 import prepare_ported_mir3g as mir3g
        self.assertEqual(assets["ported-wr3000p-5.1.8"]["sha256"],
                         wr3000p.EXPECTED["ported"][0])
        self.assertEqual(assets["ported-wr3000p-5.1.8"]["size"],
                         wr3000p.EXPECTED["ported"][1])
        self.assertEqual(assets["keenboot-wr3000p-kb41"]["sha256"],
                         wr3000p.EXPECTED["keenboot"][0])
        self.assertEqual(assets["keenboot-wr3000p-kb41"]["size"],
                         wr3000p.EXPECTED["keenboot"][1])
        self.assertEqual(assets["breed-mt7621-xiaomi-r3g"]["sha256"],
                         mir3g.EXPECTED["breed"][0])
        self.assertEqual(assets["breed-mt7621-xiaomi-r3g"]["size"],
                         mir3g.EXPECTED["breed"][1])
        self.assertEqual(assets["xiaomi-r3g-5.1.8"]["sha256"],
                         mir3g.EXPECTED["firmware"][0])
        self.assertEqual(assets["xiaomi-r3g-5.1.8"]["size"],
                         mir3g.EXPECTED["firmware"][1])
        fetch_script = (ROOT / "lab" / "fetch_lab_assets.sh").read_text(encoding="utf-8")
        for name in ("emulator.tar.gz", "presets.zip", "ported.bin", "keenboot.bin"):
            line = next(line for line in fetch_script.splitlines() if line.endswith("  " + name))
            self.assertIn(line.split()[0], [asset["sha256"] for asset in manifest["assets"]])
        knvr = (ROOT / ".github" / "workflows" / "knvr-e2e.yml").read_text(encoding="utf-8")
        self.assertIn(assets["mediamtx-1.21.3-linux-amd64"]["sha256"], knvr)
        cloud = (ROOT / ".github" / "workflows" / "mt7621-cloud-lab.yml").read_text(
            encoding="utf-8")
        self.assertIn(assets["xiaomi-r3g-installer-7z"]["legacy_md5"], cloud)
        boot = (ROOT / ".github" / "workflows" / "ported-boot-experiment.yml").read_text(
            encoding="utf-8")
        self.assertIn(assets["router-emulator-3.8-linux-x86_64"]["sha256"], boot)
        self.assertIn(assets["router-emulator-3.8-presets"]["sha256"], boot)

    def test_build_entware_fetch_reuses_store_offline(self):
        payload = b"cached-entware"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = root / "store"
            ContentStore(store).put_bytes(payload, digest)
            destination = root / "cache" / "file.ipk"
            with mock.patch.dict(os.environ, {"LAB_DEPENDENCY_STORE": str(store)}), \
                    mock.patch.object(entware.urllib.request, "urlopen",
                                      side_effect=AssertionError("network used")):
                result = entware.fetch("https://bin.entware.net/aarch64-k3.10/file.ipk",
                                       digest, destination)
            self.assertEqual(result, destination)
            self.assertEqual(destination.read_bytes(), payload)

    def test_build_entware_fetch_populates_store_after_verified_download(self):
        payload = b"downloaded-entware"
        digest = hashlib.sha256(payload).hexdigest()
        with ScriptedServer() as server, tempfile.TemporaryDirectory() as td:
            port = server.port
            server.routes["/aarch64-k3.10/file.ipk"] = (200, payload, {})
            origin = "http://127.0.0.1:%d/aarch64-k3.10/" % port
            store = Path(td) / "store"
            destination = Path(td) / "cache" / "file.ipk"
            with mock.patch.object(entware, "TRUSTED_ORIGIN", origin), \
                    mock.patch.dict(os.environ, {"LAB_DEPENDENCY_STORE": str(store)}), \
                    mock.patch.object(entware.time, "sleep"):
                entware.fetch(origin + "file.ipk", digest, destination)
            self.assertEqual(destination.read_bytes(), payload)
            self.assertTrue(ContentStore(store).inspect(digest, len(payload))["ok"])

    def test_build_entware_fetch_fails_closed_on_corrupted_store_object(self):
        payload = b"cached-entware"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store_dir = root / "store"
            store = ContentStore(store_dir)
            path = store.put_bytes(payload, digest)
            os.chmod(path, 0o644)
            path.write_bytes(b"X" * len(payload))
            destination = root / "cache" / "file.ipk"
            with mock.patch.dict(os.environ, {"LAB_DEPENDENCY_STORE": str(store_dir)}):
                with self.assertRaisesRegex(ValueError, "dependency store integrity failure"):
                    entware.fetch("https://bin.entware.net/aarch64-k3.10/file.ipk",
                                  digest, destination)
            self.assertFalse(destination.exists())

    def test_reproducibility_uses_verified_local_copy_without_upstream_access(self):
        payload = b"reproducibility-bytes"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            url = "https://bin.entware.net/aarch64-k3.10/foo_1_aarch64-3.10.ipk"
            row = package_row("foo", "1", "aarch64-3.10", url, payload)
            lock = root / "entware.lock.json"
            write_json(lock, {"packages": [row]})
            before = lock.read_bytes()
            store = root / "store"
            ContentStore(store).put_bytes(payload, digest)

            class NoNetwork:
                def request(self, url, method):
                    raise AssertionError("reproducibility preflight used upstream")

            report = run_preflight(lock_paths=[lock], store=store,
                                   reproducibility=True, http_client=NoNetwork(),
                                   allowed_feed_hosts=("bin.entware.net",),
                                   allowed_asset_hosts=("github.com",),
                                   allowed_schemes=("https",))
            self.assertTrue(report["ok"])
            self.assertTrue(report["reproducibility"])
            result = report["results"][0]
            self.assertEqual(result["status"], "VERIFIED")
            self.assertEqual(result["reason"], "verified_local_store")
            self.assertEqual(result["checks"]["reproducibility"]["detail"],
                             "verified_local_copy_reused")
            self.assertEqual(lock.read_bytes(), before)

    def test_reproducibility_ignores_upstream_drift_when_local_verified(self):
        old = b"old-pinned-bytes"
        new = b"new-upstream-bytes"
        with ScriptedServer() as server, tempfile.TemporaryDirectory() as td:
            port = server.port
            root = Path(td)
            url = "http://127.0.0.1:%d/aarch64-k3.10/foo_1_aarch64-3.10.ipk" % port
            row = package_row("foo", "1", "aarch64-3.10", url, old)
            changed = dict(row)
            changed["SHA256sum"] = hashlib.sha256(new).hexdigest()
            changed["Size"] = str(len(new))
            server.routes["/aarch64-k3.10/Packages.gz"] = index_route([changed])
            server.routes["/aarch64-k3.10/foo_1_aarch64-3.10.ipk"] = (200, new, {})
            lock = root / "entware.lock.json"
            write_json(lock, {"packages": [row]})
            store = root / "store"
            ContentStore(store).put_bytes(old, row["SHA256sum"])
            report = run_preflight(lock_paths=[lock], store=store,
                                   **base_run_options(reproducibility=True))
            self.assertTrue(report["ok"])
            self.assertEqual(report["results"][0]["status"], "VERIFIED")
            self.assertEqual(report["results"][0]["reason"], "verified_local_store")
            self.assertEqual(server.requests, [])

    def test_reproducibility_blocks_corrupted_local_artifact_without_network(self):
        payload = b"good-local-bytes"
        corrupted = b"BAD!-local-bytes"
        self.assertEqual(len(payload), len(corrupted))
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            url = "https://bin.entware.net/aarch64-k3.10/foo_1_aarch64-3.10.ipk"
            row = package_row("foo", "1", "aarch64-3.10", url, payload)
            lock = root / "entware.lock.json"
            write_json(lock, {"packages": [row]})
            store = root / "store"
            path = ContentStore(store).put_bytes(payload, digest)
            os.chmod(path, 0o644)
            path.write_bytes(corrupted)

            class NoNetwork:
                def request(self, url, method):
                    raise AssertionError("corrupted local copy fell back to upstream")

            report = run_preflight(lock_paths=[lock], store=store,
                                   reproducibility=True, http_client=NoNetwork(),
                                   allowed_feed_hosts=("bin.entware.net",),
                                   allowed_asset_hosts=("github.com",),
                                   allowed_schemes=("https",))
            self.assertFalse(report["ok"])
            result = report["results"][0]
            self.assertEqual(result["status"], "DIGEST_MISMATCH")
            self.assertEqual(result["checks"]["local_store"]["status"], "DIGEST_MISMATCH")
            self.assertEqual(path.read_bytes(), corrupted)

    def test_reproducibility_blocks_missing_mandatory_artifact(self):
        with ScriptedServer() as server, tempfile.TemporaryDirectory() as td:
            port = server.port
            root = Path(td)
            url = "http://127.0.0.1:%d/aarch64-k3.10/foo_1_aarch64-3.10.ipk" % port
            row = package_row("foo", "1", "aarch64-3.10", url, b"payload")
            lock = root / "entware.lock.json"
            write_json(lock, {"packages": [row]})
            before = lock.read_bytes()
            report = run_preflight(lock_paths=[lock], store=root / "store",
                                   **base_run_options(reproducibility=True))
            self.assertFalse(report["ok"])
            self.assertEqual(report["results"][0]["status"], "MISSING")
            self.assertEqual(server.requests,
                             [("GET", "/aarch64-k3.10/foo_1_aarch64-3.10.ipk")])
            self.assertEqual(lock.read_bytes(), before)

    def test_reproducibility_blocks_upstream_unavailable_without_local_copy(self):
        payload = b"payload"
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            url = "http://127.0.0.1:%d/aarch64-k3.10/foo_1_aarch64-3.10.ipk" % port
            row = package_row("foo", "1", "aarch64-3.10", url, payload)
            lock = root / "entware.lock.json"
            write_json(lock, {"packages": [row]})
            report = run_preflight(lock_paths=[lock], store=root / "store",
                                   **base_run_options(timeout=0.5,
                                                      reproducibility=True))
            self.assertFalse(report["ok"])
            self.assertEqual(report["results"][0]["status"], "HTTP_ERROR")

    def test_reproducibility_bootstraps_missing_local_artifact_from_pinned_bytes(self):
        payload = b"bootstrap-bytes"
        with ScriptedServer() as server, tempfile.TemporaryDirectory() as td:
            port = server.port
            root = Path(td)
            url = "http://127.0.0.1:%d/aarch64-k3.10/foo_1_aarch64-3.10.ipk" % port
            row = package_row("foo", "1", "aarch64-3.10", url, payload)
            server.routes["/aarch64-k3.10/foo_1_aarch64-3.10.ipk"] = (200, payload, {})
            lock = root / "entware.lock.json"
            write_json(lock, {"packages": [row]})
            store = root / "store"
            report = run_preflight(lock_paths=[lock], store=store,
                                   **base_run_options(reproducibility=True))
            self.assertTrue(report["ok"])
            result = report["results"][0]
            self.assertEqual(result["status"], "VERIFIED")
            self.assertEqual(result["reason"], "verified_local_store")
            self.assertTrue(ContentStore(store).inspect(
                row["SHA256sum"], len(payload))["ok"])
            self.assertEqual(server.requests,
                             [("GET", "/aarch64-k3.10/foo_1_aarch64-3.10.ipk")])

    def test_kas_mirror_assets_reuses_store_without_network(self):
        payload = b"cached-kas-asset"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            lock = root / "kas-assets.lock.json"
            write_json(lock, {"assets": [{
                "url": "https://github.com/example/foo.ipk",
                "fetch_url": "https://github.com/example/foo.ipk",
                "filename": "foo.ipk", "sha256": digest}]})
            store_dir = root / "store"
            ContentStore(store_dir).put_bytes(payload, digest)
            cache = root / "cache"
            with mock.patch.dict(os.environ, {"LAB_DEPENDENCY_STORE": str(store_dir)}), \
                    mock.patch.object(kas_mirror.urllib.request, "urlopen",
                                      side_effect=AssertionError("network used")):
                routes = kas_mirror.assets(cache, lock_path=lock)
            self.assertEqual(routes[("https", "github.com", "/example/foo.ipk")], payload)
            self.assertEqual((cache / "foo.ipk").read_bytes(), payload)



class CiDependencyPreflightHookTests(unittest.TestCase):
    def test_ci_dependency_preflight_runs_before_expensive_lab(self):
        from lab.dependency_preflight import ci_profile, run_ci_preflight, render_text
        profile = ci_profile()
        if profile is None:
            self.skipTest("not a recognized GitHub lab workflow")
        report = run_ci_preflight(profile=profile)
        self.assertIsNotNone(report)
        self.assertTrue(report["ok"], render_text(report) if report else "missing report")

if __name__ == "__main__":
    unittest.main()
