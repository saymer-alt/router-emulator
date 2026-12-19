#!/usr/bin/env python3
"""Single-pass dependency integrity preflight for isolated lab workflows.

Collects every dependency pinned by committed lock files, verifies metadata,
local verified copies (content-addressed store, legacy cache directories,
committed fixtures) and upstream availability/digests, and reports every
record in one pass. Any non-VERIFIED status fails closed; lock files are
never modified and new hashes are never trusted automatically.
"""
import argparse
import gzip
import json
import os
from pathlib import Path
import posixpath
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from lab.content_store import ContentStore, StoreIntegrityError, sha256_bytes, sha256_file, valid_sha256

ROOT = Path(__file__).resolve().parents[1]
STATUSES = ("VERIFIED", "MISSING", "HTTP_ERROR", "DIGEST_MISMATCH", "SIZE_MISMATCH",
            "UPSTREAM_DRIFT", "UNKNOWN")
FAILURE_PRIORITY = ("UPSTREAM_DRIFT", "DIGEST_MISMATCH", "SIZE_MISMATCH", "UNKNOWN",
                    "HTTP_ERROR", "MISSING")
DEFAULT_FEED_HOSTS = ("bin.entware.net",)
DEFAULT_ASSET_HOSTS = ("github.com", "bin.magitrickle.dev", "api.github.com",
                      "osvault.project-athens.com", "breed.hackpascal.net")
DEFAULT_SCHEMES = ("https",)

PROFILES = {
    "openwrt": {
        "locks": [],
        "assets": ["openwrt"],
    },
    "ported": {
        "locks": ["lab/entware.lock.json", "lab/kas-packages.lock.json",
                  "lab/kas-assets.lock.json"],
        "assets": ["ported"],
    },
    "knvr": {
        "locks": ["lab/entware.lock.json", "lab/knvr-packages.lock.json"],
        "assets": ["knvr"],
    },
    "mt7621": {
        "locks": ["lab/entware-mipselsf.lock.json"],
        "assets": ["mt7621"],
    },
    "mt7621-kas-base": {
        "locks": ["lab/entware-mipselsf.lock.json", "lab/mt7621/kas-base-mipsel.lock.json"],
        "assets": ["mt7621-kas-base"],
    },
    "ported-boot": {
        "locks": [],
        "assets": ["ported-boot"],
    },
    "all": {
        "locks": ["lab/entware.lock.json", "lab/entware-mipselsf.lock.json",
                  "lab/kas-packages.lock.json", "lab/knvr-packages.lock.json",
                  "lab/kas-assets.lock.json", "lab/mt7621/kas-base-mipsel.lock.json"],
        "assets": ["all"],
    },
}


def _is_url_mutable(url):
    if not isinstance(url, str):
        return False
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    return "latest" in [segment for segment in parts.path.split("/") if segment]


def _feed_origin_and_index(url, feed):
    parts = urllib.parse.urlsplit(url)
    directory = posixpath.dirname(parts.path)
    if feed == "keenetic" and directory.endswith("/keenetic"):
        directory = directory[:-len("/keenetic")]
    base = directory.rstrip("/") + "/"
    origin = urllib.parse.urlunsplit((parts.scheme, parts.netloc, base, "", ""))
    index_path = base + ("keenetic/" if feed == "keenetic" else "") + "Packages.gz"
    index_url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, index_path, "", ""))
    return origin, index_url


def _base_record(lock_rel, kind, name, **extra):
    record = {
        "id": None,
        "lock": lock_rel,
        "kind": kind,
        "name": name,
        "version": None,
        "architecture": None,
        "filename": None,
        "cache_name": None,
        "url": None,
        "fetch_url": None,
        "sha256": None,
        "size": None,
        "feed": None,
        "origin": None,
        "feed_index": None,
        "fixture": None,
        "lock_dir": None,
        "metadata_error": None,
    }
    record.update(extra)
    if record["id"] is None:
        record["id"] = "::".join(str(value) for value in (
            lock_rel, kind, name, record.get("version") or "",
            record.get("architecture") or ""))
    return record


def _load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8")), None
    except Exception as error:
        return None, "invalid_lock_json: %s" % type(error).__name__


def load_entware_lock(path, lock_rel):
    data, error = _load_json(path)
    if error:
        return [_base_record(lock_rel, "lock", lock_rel, metadata_error=error)]
    if not isinstance(data, dict) or not isinstance(data.get("packages"), list):
        return [_base_record(lock_rel, "lock", lock_rel,
                             metadata_error="invalid_lock_structure")]
    records = []
    lock_dir = str(Path(path).parent)
    architecture = data.get("architecture")
    installer = data.get("installer")
    if installer is not None:
        if not isinstance(installer, dict):
            records.append(_base_record(lock_rel, "installer", "installer",
                                        metadata_error="invalid_installer_entry"))
        else:
            url = installer.get("url")
            filename = posixpath.basename(urllib.parse.urlsplit(url).path) if isinstance(url, str) else None
            records.append(_base_record(
                lock_rel, "installer", "installer", architecture=architecture,
                filename=filename, cache_name="installer.tar.gz", url=url,
                fetch_url=url, sha256=installer.get("sha256"), lock_dir=lock_dir))
    for index, package in enumerate(data["packages"]):
        if not isinstance(package, dict):
            records.append(_base_record(lock_rel, "package", "package[%d]" % index,
                                        metadata_error="invalid_package_entry",
                                        lock_dir=lock_dir))
            continue
        name = package.get("Package") or "package[%d]" % index
        url = package.get("url")
        feed = package.get("feed")
        origin = feed_index = None
        if isinstance(url, str) and feed in ("entware", "keenetic"):
            origin, feed_index = _feed_origin_and_index(url, feed)
        size = package.get("Size")
        try:
            size = int(size) if size is not None and not isinstance(size, bool) else None
        except (TypeError, ValueError):
            size = None
        records.append(_base_record(
            lock_rel, "package", name, version=package.get("Version"),
            architecture=package.get("Architecture"),
            filename=package.get("Filename"), cache_name=package.get("Filename"),
            url=url, fetch_url=url, sha256=package.get("SHA256sum"), size=size,
            feed=feed, origin=origin, feed_index=feed_index, lock_dir=lock_dir,
            raw_size=package.get("Size")))
    return records


def load_kas_assets_lock(path, lock_rel):
    data, error = _load_json(path)
    if error:
        return [_base_record(lock_rel, "lock", lock_rel, metadata_error=error)]
    if not isinstance(data, dict) or not isinstance(data.get("assets"), list):
        return [_base_record(lock_rel, "lock", lock_rel,
                             metadata_error="invalid_lock_structure")]
    records = []
    lock_dir = str(Path(path).parent)
    for index, asset in enumerate(data["assets"]):
        if not isinstance(asset, dict):
            records.append(_base_record(lock_rel, "asset", "asset[%d]" % index,
                                        metadata_error="invalid_asset_entry",
                                        lock_dir=lock_dir))
            continue
        filename = asset.get("filename") or "asset[%d]" % index
        fetch_url = asset.get("fetch_url") or asset.get("url")
        records.append(_base_record(
            lock_rel, "asset", filename, filename=filename, cache_name=filename,
            url=asset.get("url"), fetch_url=fetch_url, sha256=asset.get("sha256"),
            size=asset.get("size") if isinstance(asset.get("size"), int) and not isinstance(asset.get("size"), bool) else None,
            fixture=asset.get("fixture"), lock_dir=lock_dir,
            id=lock_rel + "::asset::" + filename))
    return records


def load_asset_manifest(path, lock_rel, profile):
    data, error = _load_json(path)
    if error:
        return [_base_record(lock_rel, "lock", lock_rel, metadata_error=error)]
    if not isinstance(data, dict) or not isinstance(data.get("assets"), list):
        return [_base_record(lock_rel, "lock", lock_rel,
                             metadata_error="invalid_manifest_structure")]
    records = []
    for index, asset in enumerate(data["assets"]):
        if not isinstance(asset, dict):
            records.append(_base_record(lock_rel, "release_asset", "asset[%d]" % index,
                                        metadata_error="invalid_asset_entry"))
            continue
        profiles = asset.get("profiles") or []
        if profile not in (None, "all") and profile not in profiles:
            continue
        name = asset.get("id") or asset.get("filename") or "asset[%d]" % index
        filename = asset.get("filename") or posixpath.basename(
            urllib.parse.urlsplit(asset.get("url") or "").path)
        size = asset.get("size")
        records.append(_base_record(
            lock_rel, "release_asset", name, filename=filename, cache_name=filename,
            url=asset.get("url"), fetch_url=asset.get("url"), sha256=asset.get("sha256"),
            size=size if isinstance(size, int) and not isinstance(size, bool) else None,
            origin=None, lock_dir=str(Path(path).parent),
            id=lock_rel + "::release_asset::" + name,
            profiles=profiles))
    return records


def collect_records(profile=None, root=ROOT, lock_paths=None, manifest_path=None):
    root = Path(root)
    records = []
    asset_profile = profile or "all"
    if lock_paths is None:
        profile = profile or "all"
        if profile not in PROFILES:
            raise ValueError("unknown preflight profile: " + profile)
        spec = PROFILES[profile]
        lock_paths = [root / relative for relative in spec["locks"]]
        if manifest_path is None:
            candidate = root / "lab" / "lab-assets.lock.json"
            if candidate.exists():
                manifest_path = candidate
        asset_profile = profile
    else:
        lock_paths = [Path(path) for path in lock_paths]
    for path in lock_paths:
        path = Path(path)
        try:
            relative = path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            relative = str(path)
        if path.name == "kas-assets.lock.json":
            records.extend(load_kas_assets_lock(path, relative))
        elif path.name == "lab-assets.lock.json":
            records.extend(load_asset_manifest(path, relative, asset_profile))
        else:
            records.extend(load_entware_lock(path, relative))
    if manifest_path is not None:
        path = Path(manifest_path)
        try:
            relative = path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            relative = str(path)
        records.extend(load_asset_manifest(path, relative, asset_profile))
    seen = {}
    for record in records:
        base = record["id"]
        count = seen.get(base, 0)
        seen[base] = count + 1
        if count:
            record["id"] = "%s#%d" % (base, count + 1)
    return records


def _parse_packages_index(data):
    packages = {}
    text = gzip.decompress(data).decode("utf-8", "replace")
    for block in text.split("\n\n"):
        fields = {}
        for line in block.splitlines():
            if not line.strip() or line[0] in " \t":
                continue
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            fields[key.strip()] = value.strip()
        if fields.get("Package"):
            packages[fields["Package"]] = fields
    return packages


class HTTPClient:
    def __init__(self, timeout=15, retries=2, max_bytes=128 * 1024 * 1024):
        self.timeout = timeout
        self.retries = retries
        self.max_bytes = max_bytes

    def request(self, url, method):
        result = {"url": url, "method": method, "http_status": None, "headers": {},
                  "body": None, "error": None}
        attempts = self.retries + 1
        for attempt in range(attempts):
            try:
                request = urllib.request.Request(
                    url, method=method,
                    headers={"User-Agent": "router-emulator-lab-dependency-preflight/1"})
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    status = getattr(response, "status", None) or response.getcode()
                    result["http_status"] = status
                    headers = {key.lower(): value for key, value in response.headers.items()}
                    result["headers"] = headers
                    if method == "HEAD":
                        return result
                    chunks = []
                    total = 0
                    while True:
                        chunk = response.read(min(1024 * 1024, self.max_bytes + 1 - total))
                        if not chunk:
                            break
                        chunks.append(chunk)
                        total += len(chunk)
                        if total > self.max_bytes:
                            result["error"] = "response_too_large"
                            return result
                    result["body"] = b"".join(chunks)
                    return result
            except urllib.error.HTTPError as error:
                status = error.code
                result["http_status"] = status
                try:
                    error.close()
                except Exception:
                    pass
                if status in (502, 503, 504) and attempt + 1 < attempts:
                    time.sleep(min(5, attempt + 1))
                    continue
                result["error"] = "http_error"
                return result
            except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as error:
                result["error"] = "timeout" if isinstance(error, (socket.timeout, TimeoutError)) else "connection_error"
                result["exception"] = type(error).__name__
                if attempt + 1 < attempts:
                    time.sleep(min(5, attempt + 1))
                    continue
                return result
            except ValueError as error:
                result["error"] = "invalid_url"
                result["exception"] = type(error).__name__
                return result
        return result


def _status_check(status, detail=None, **extra):
    check = {"status": status}
    if detail is not None:
        check["detail"] = detail
    check.update(extra)
    return check


class Preflight:
    def __init__(self, store=None, cache_dirs=(), offline=False, timeout=15, retries=2,
                 allowed_feed_hosts=DEFAULT_FEED_HOSTS,
                 allowed_asset_hosts=DEFAULT_ASSET_HOSTS,
                 allowed_schemes=DEFAULT_SCHEMES, full_check=False,
                 max_download_bytes=128 * 1024 * 1024, http_client=None,
                 reproducibility=False):
        self.store = store
        self.cache_dirs = [Path(path) for path in cache_dirs]
        self.offline = offline
        # Reproducibility mode: a verified local copy (store/cache/fixture)
        # is sufficient regardless of upstream availability or drift; upload
        # and drift auditing stay in the default Upstream Audit mode.
        self.reproducibility = bool(reproducibility)
        self.allowed_feed_hosts = tuple(allowed_feed_hosts)
        self.allowed_asset_hosts = tuple(allowed_asset_hosts)
        self.allowed_schemes = tuple(allowed_schemes)
        self.full_check = full_check
        self.http = http_client or HTTPClient(timeout, retries, max_download_bytes)
        self.feed_indexes = {}
        self.downloads = {}

    def _metadata_check(self, record):
        errors = []
        warnings = []
        if record.get("metadata_error"):
            errors.append(record["metadata_error"])
        sha = record.get("sha256")
        if not valid_sha256(sha):
            errors.append("invalid_sha256")
        size = record.get("size")
        if size is not None and (isinstance(size, bool) or not isinstance(size, int) or size <= 0):
            errors.append("invalid_size")
        kind = record.get("kind")
        url = record.get("url")
        fetch_url = record.get("fetch_url")
        filename = record.get("filename")
        if kind in ("package", "installer", "release_asset", "asset"):
            if not isinstance(filename, str) or not filename or "/" in filename or "\\" in filename:
                errors.append("invalid_filename")
        if kind == "package":
            if record.get("feed") not in ("entware", "keenetic"):
                errors.append("invalid_feed")
            if record.get("raw_size") is not None and size is None:
                errors.append("invalid_size")
            for field in ("name", "version", "architecture"):
                if not record.get(field):
                    errors.append("missing_" + field)
            if isinstance(filename, str) and isinstance(url, str):
                path = urllib.parse.urlsplit(url).path
                if posixpath.basename(path) != filename:
                    errors.append("url_filename_mismatch")
                if record.get("version") and record.get("architecture") and record.get("name"):
                    expected = "%s_%s_%s.ipk" % (record["name"], record["version"],
                                                  record["architecture"])
                    if filename != expected:
                        errors.append("filename_metadata_mismatch")
        if kind in ("package", "installer"):
            _validate_url(url, self.allowed_schemes, self.allowed_feed_hosts, errors)
        elif kind in ("asset", "release_asset"):
            _validate_url(fetch_url, self.allowed_schemes, self.allowed_asset_hosts, errors)
            if kind == "asset" and url is not None and not isinstance(url, str):
                errors.append("invalid_url")
        fixture = record.get("fixture")
        if fixture is not None:
            if not isinstance(fixture, str) or fixture.startswith("/") or ".." in fixture.split("/"):
                errors.append("unsafe_fixture_path")
        if not record.get("lock_dir"):
            errors.append("missing_lock_dir")
        fetch_mutable = _is_url_mutable(fetch_url)
        url_mutable = _is_url_mutable(url)
        if fixture is not None:
            if fetch_mutable:
                warnings.append("mutable_upstream_pinned_by_fixture")
        else:
            if fetch_mutable:
                record["mutable_source"] = True
                warnings.append("mutable_upstream_source")
            elif url_mutable:
                warnings.append("mutable_guest_route_only")
        return _status_check("VERIFIED" if not errors else "UNKNOWN",
                             "pin_and_origin_consistent" if not errors else ",".join(errors),
                             warnings=warnings), warnings

    def _verify_fixture(self, record, result):
        lock_dir = Path(record["lock_dir"])
        path = lock_dir / record["fixture"]
        if path.is_symlink():
            return _status_check("UNKNOWN", "fixture_symlink_rejected")
        if not path.is_file():
            return _status_check("MISSING", "fixture_missing", path=str(path))
        actual_size = path.stat().st_size
        if record.get("size") is not None and actual_size != record["size"]:
            return _status_check("SIZE_MISMATCH", "fixture_size_mismatch",
                                 actual_size=actual_size, path=str(path))
        actual = sha256_file(path)
        if actual != record["sha256"]:
            return _status_check("DIGEST_MISMATCH", "fixture_digest_mismatch",
                                 actual_sha256=actual, path=str(path))
        return _status_check("VERIFIED", "fixture_digest_verified",
                             size=actual_size, path=str(path))

    def _check_local_store(self, record, result, failures):
        sha = record.get("sha256")
        if self.store is None or not valid_sha256(sha):
            return False
        state = self.store.inspect(sha, record.get("size"))
        if not state["present"]:
            result["checks"]["local_store"] = _status_check("MISSING", "not_cached",
                                                            path=state["path"])
            return False
        if state["ok"]:
            result["checks"]["local_store"] = _status_check(
                "VERIFIED", "content_addressed_object_verified",
                path=state["path"], size=state.get("size"))
            return True
        reason = state["reason"]
        if reason == "size_mismatch":
            status = "SIZE_MISMATCH"
        elif reason == "digest_mismatch":
            status = "DIGEST_MISMATCH"
        else:
            status = "UNKNOWN"
        result["checks"]["local_store"] = _status_check(
            status, "store_" + reason, path=state["path"], size=state.get("size"))
        failures.append((status, "local_store_" + reason))
        return False

    def _check_local_caches(self, record, result, failures):
        cache_checks = []
        verified = False
        name = record.get("cache_name") or record.get("filename")
        if not self.cache_dirs:
            return False
        if not isinstance(name, str) or not name or "/" in name or "\\" in name:
            result["checks"]["local_cache"] = _status_check("UNKNOWN", "invalid_cache_name")
            return False
        for directory in self.cache_dirs:
            path = directory / name
            if path.is_symlink():
                check = _status_check("UNKNOWN", "cache_symlink_rejected", path=str(path))
                cache_checks.append(check)
                failures.append(("UNKNOWN", "local_cache_symlink_rejected"))
                continue
            if not path.exists():
                continue
            if not path.is_file():
                check = _status_check("UNKNOWN", "cache_not_regular_file", path=str(path))
                cache_checks.append(check)
                failures.append(("UNKNOWN", "local_cache_not_regular_file"))
                continue
            actual_size = path.stat().st_size
            if record.get("size") is not None and actual_size != record["size"]:
                check = _status_check("SIZE_MISMATCH", "cache_size_mismatch",
                                      path=str(path), actual_size=actual_size)
                cache_checks.append(check)
                failures.append(("SIZE_MISMATCH", "local_cache_size_mismatch"))
                continue
            actual = sha256_file(path)
            if not valid_sha256(record.get("sha256")) or actual != record["sha256"]:
                check = _status_check("DIGEST_MISMATCH", "cache_digest_mismatch",
                                      path=str(path), actual_sha256=actual)
                cache_checks.append(check)
                failures.append(("DIGEST_MISMATCH", "local_cache_digest_mismatch"))
                continue
            check = _status_check("VERIFIED", "cache_digest_verified",
                                  path=str(path), size=actual_size)
            cache_checks.append(check)
            verified = True
            if self.store is not None:
                try:
                    self.store.put_file(path, record["sha256"], record.get("size"))
                except StoreIntegrityError:
                    result["checks"]["local_store"] = _status_check(
                        "DIGEST_MISMATCH", "store_existing_object_rejected")
                    failures.append(("DIGEST_MISMATCH", "local_store_existing_object_rejected"))
        if not cache_checks:
            result["checks"]["local_cache"] = _status_check("MISSING", "not_present")
        else:
            statuses = [check["status"] for check in cache_checks]
            chosen = next((status for status in FAILURE_PRIORITY if status in statuses),
                          "VERIFIED")
            detail = "cache_digest_verified" if chosen == "VERIFIED" else "cache_verification_failed"
            result["checks"]["local_cache"] = _status_check(
                chosen, detail, entries=cache_checks)
        return verified

    def _get_feed_index(self, url):
        if url in self.feed_indexes:
            return self.feed_indexes[url]
        response = self.http.request(url, "GET")
        if response.get("error"):
            if response.get("http_status") == 404:
                state = _status_check("MISSING", "feed_index_404",
                                      http_status=404, index_url=url)
            else:
                state = _status_check(
                    "HTTP_ERROR",
                    "feed_index_" + ("http_%s" % response.get("http_status")
                                     if response.get("http_status") else response["error"]),
                    http_status=response.get("http_status"), index_url=url)
        elif response.get("http_status") != 200:
            status = response.get("http_status")
            state = _status_check("MISSING" if status == 404 else "HTTP_ERROR",
                                  "feed_index_http_%s" % status,
                                  http_status=status, index_url=url)
        else:
            try:
                packages = _parse_packages_index(response["body"])
            except Exception:
                state = _status_check("UNKNOWN", "feed_index_parse_error", index_url=url)
            else:
                state = _status_check("VERIFIED", "feed_index_parsed",
                                      packages=packages, index_url=url,
                                      index_size=len(response["body"]),
                                      index_sha256=sha256_bytes(response["body"]))
        self.feed_indexes[url] = state
        return state

    def _upstream_metadata(self, record, result, failures):
        index_url = record.get("feed_index")
        if not index_url:
            return
        state = self._get_feed_index(index_url)
        public_state = {key: value for key, value in state.items() if key != "packages"}
        if state["status"] != "VERIFIED":
            result["checks"]["upstream_metadata"] = public_state
            failures.append((state["status"], state.get("detail", "feed_index_unavailable")))
            return
        entry = state["packages"].get(record.get("name"))
        if entry is None:
            check = _status_check("UPSTREAM_DRIFT", "package_absent_from_feed",
                                  index_url=index_url)
            result["checks"]["upstream_metadata"] = check
            failures.append(("UPSTREAM_DRIFT", "package_absent_from_feed"))
            return
        changes = {}
        if entry.get("Version") != record.get("version"):
            changes["Version"] = {"locked": record.get("version"),
                                  "upstream": entry.get("Version")}
        if entry.get("SHA256sum") != record.get("sha256"):
            changes["SHA256sum"] = {"locked": record.get("sha256"),
                                    "upstream": entry.get("SHA256sum")}
        if entry.get("Filename") and record.get("filename") \
                and entry.get("Filename") != record.get("filename"):
            changes["Filename"] = {"locked": record.get("filename"),
                                   "upstream": entry.get("Filename")}
        if record.get("size") is not None and entry.get("Size") is not None \
                and str(entry.get("Size")) != str(record.get("size")):
            changes["Size"] = {"locked": record.get("size"),
                               "upstream": entry.get("Size")}
        if changes:
            detail = "feed_metadata_changed:" + ",".join(sorted(changes))
            check = _status_check("UPSTREAM_DRIFT", detail,
                                  index_url=index_url, changes=changes)
            result["checks"]["upstream_metadata"] = check
            failures.append(("UPSTREAM_DRIFT", detail))
        else:
            result["checks"]["upstream_metadata"] = _status_check(
                "VERIFIED", "feed_metadata_matches_pin", index_url=index_url)

    def _head_check(self, record, result, failures):
        url = record.get("fetch_url")
        response = self.http.request(url, "HEAD")
        if response.get("error"):
            status = "MISSING" if response.get("http_status") == 404 else "HTTP_ERROR"
            detail = "head_http_%s" % response.get("http_status") if response.get("http_status") \
                else "head_" + response["error"]
            check = _status_check(status, detail, http_status=response.get("http_status"),
                                  url=url, method="HEAD")
            result["checks"]["upstream"] = check
            failures.append((status, detail))
            return False, False
        status = response.get("http_status")
        if status == 404:
            check = _status_check("MISSING", "http_404", http_status=404, url=url, method="HEAD")
            result["checks"]["upstream"] = check
            failures.append(("MISSING", "http_404"))
            return False, False
        if status in (405, 501):
            return False, True
        if status != 200:
            detail = "http_%s" % status
            check = _status_check("HTTP_ERROR", detail, http_status=status, url=url, method="HEAD")
            result["checks"]["upstream"] = check
            failures.append(("HTTP_ERROR", detail))
            return False, False
        headers = response.get("headers") or {}
        content_length = None
        if headers.get("content-length") is not None:
            try:
                content_length = int(headers["content-length"])
            except ValueError:
                content_length = None
        if record.get("size") is not None and content_length is not None \
                and content_length != record["size"]:
            check = _status_check("SIZE_MISMATCH", "upstream_content_length_mismatch",
                                  http_status=200, url=url, method="HEAD",
                                  content_length=content_length,
                                  expected_size=record["size"])
            result["checks"]["upstream"] = check
            failures.append(("SIZE_MISMATCH", "upstream_content_length_mismatch"))
            return False, False
        check = _status_check("VERIFIED", "head_available", http_status=200, url=url,
                              method="HEAD", content_length=content_length)
        result["checks"]["upstream"] = check
        return True, False

    def _download_body(self, url):
        if url in self.downloads:
            return self.downloads[url]
        response = self.http.request(url, "GET")
        self.downloads[url] = response
        return response

    def _download_check(self, record, result, failures, local_sources):
        url = record.get("fetch_url")
        response = self._download_body(url)
        if response.get("error"):
            if response.get("http_status") == 404:
                status, detail = "MISSING", "http_404"
            else:
                status = "HTTP_ERROR"
                detail = "http_%s" % response.get("http_status") if response.get("http_status") \
                    else "download_" + response["error"]
            check = _status_check(status, detail, http_status=response.get("http_status"),
                                  url=url, method="GET")
            result["checks"]["upstream"] = check
            failures.append((status, detail))
            return False
        status_code = response.get("http_status")
        if status_code == 404:
            check = _status_check("MISSING", "http_404", http_status=404, url=url, method="GET")
            result["checks"]["upstream"] = check
            failures.append(("MISSING", "http_404"))
            return False
        if status_code != 200:
            detail = "http_%s" % status_code
            check = _status_check("HTTP_ERROR", detail, http_status=status_code,
                                  url=url, method="GET")
            result["checks"]["upstream"] = check
            failures.append(("HTTP_ERROR", detail))
            return False
        body = response.get("body") or b""
        actual_size = len(body)
        actual_sha = sha256_bytes(body)
        base = {"http_status": 200, "url": url, "method": "GET",
                "size": actual_size, "sha256": actual_sha}
        if record.get("size") is not None and actual_size != record["size"]:
            check = _status_check("SIZE_MISMATCH", "download_size_mismatch",
                                  expected_size=record["size"], **base)
            result["checks"]["upstream"] = check
            failures.append(("SIZE_MISMATCH", "download_size_mismatch"))
            return False
        if actual_sha != record.get("sha256"):
            check = _status_check("DIGEST_MISMATCH", "download_digest_mismatch", **base)
            result["checks"]["upstream"] = check
            failures.append(("DIGEST_MISMATCH", "download_digest_mismatch"))
            return False
        check = _status_check("VERIFIED", "downloaded_digest_verified", **base)
        if self.store is not None:
            try:
                stored = self.store.put_bytes(body, record["sha256"], record.get("size"))
            except StoreIntegrityError as error:
                check["store_error"] = str(error)
                result["checks"]["upstream"] = check
                result["checks"]["local_store"] = _status_check(
                    "DIGEST_MISMATCH", "store_write_rejected")
                failures.append(("DIGEST_MISMATCH", "store_write_rejected"))
                return False
            result["checks"]["local_store"] = _status_check(
                "VERIFIED", "content_addressed_object_verified",
                path=str(stored), size=actual_size)
            local_sources.append("local_store")
        result["checks"]["upstream"] = check
        return True

    def _evaluate(self, record, result):
        failures = []
        metadata_check, warnings = self._metadata_check(record)
        result["checks"]["metadata"] = metadata_check
        result["warnings"] = list(warnings)
        result["sha256"] = record.get("sha256")
        result["size"] = record.get("size")
        result["url"] = record.get("url")
        result["fetch_url"] = record.get("fetch_url")
        if metadata_check["status"] != "VERIFIED":
            failures.append((metadata_check["status"], metadata_check.get("detail")))
            return self._finalize(result, failures, [], record)
        consistency = record.get("_consistency")
        if consistency:
            result["checks"]["lock_consistency"] = consistency
            if consistency["status"] != "VERIFIED":
                failures.append((consistency["status"], consistency.get("detail")))
        else:
            result["checks"]["lock_consistency"] = _status_check(
                "VERIFIED", "no_conflicting_lock_record")

        fixture = record.get("fixture")
        if fixture is not None:
            fixture_check = self._verify_fixture(record, result)
            result["checks"]["fixture"] = fixture_check
            if fixture_check["status"] != "VERIFIED":
                failures.append((fixture_check["status"], fixture_check.get("detail")))
            local_sources = ["fixture"] if fixture_check["status"] == "VERIFIED" else []
            return self._finalize(result, failures, local_sources, record)

        local_sources = []
        if self._check_local_store(record, result, failures):
            local_sources.append("local_store")
        if self._check_local_caches(record, result, failures):
            local_sources.append("local_cache")

        if self.offline:
            if not local_sources and not any(status == "MISSING" for status, _ in failures):
                failures.append(("MISSING", "offline_no_verified_local_copy"))
            return self._finalize(result, failures, local_sources, record)

        if self.reproducibility and not self.full_check:
            if failures or local_sources:
                # Reproduce from the verified local copy, or fail closed on a
                # corrupted local candidate, without consulting upstream.
                if local_sources and not failures:
                    result["checks"]["reproducibility"] = _status_check(
                        "VERIFIED", "verified_local_copy_reused",
                        local_sources=list(local_sources))
                return self._finalize(result, failures, local_sources, record)
            # No local copy yet: bootstrap only the pinned bytes (no feed
            # metadata audit; upstream unavailability blocks the launch).
            self._download_check(record, result, failures, local_sources)
            if record.get("mutable_source") and not local_sources:
                detail = "mutable_latest_without_verified_local_copy"
                if not any(status == "UNKNOWN" and reason == detail
                           for status, reason in failures):
                    failures.append(("UNKNOWN", detail))
            return self._finalize(result, failures, local_sources, record)

        if record.get("kind") == "package":
            self._upstream_metadata(record, result, failures)

        need_download = self.full_check or not local_sources
        if not need_download and record.get("kind") == "package":
            if result["checks"].get("upstream_metadata", {}).get("status") == "VERIFIED":
                result["checks"]["upstream"] = _status_check(
                    "VERIFIED", "feed_index_metadata_matches_pin",
                    method="feed_index", index_url=record.get("feed_index"))
            need_download = False
        if need_download:
            self._download_check(record, result, failures, local_sources)
        elif record.get("kind") != "package":
            _, fallback = self._head_check(record, result, failures)
            if fallback:
                self._download_check(record, result, failures, local_sources)

        if record.get("mutable_source") and not local_sources:
            detail = "mutable_latest_without_verified_local_copy"
            if not any(status == "UNKNOWN" and reason == detail for status, reason in failures):
                failures.append(("UNKNOWN", detail))
        return self._finalize(result, failures, local_sources, record)

    def _finalize(self, result, failures, local_sources, record):
        if failures:
            statuses = [status for status, _ in failures]
            status = next((item for item in FAILURE_PRIORITY if item in statuses), statuses[0])
            reason = next((reason for item, reason in failures if item == status), None)
            result["status"] = status
            result["reason"] = reason
            result["details"] = [{"status": item, "reason": reason}
                                 for item, reason in failures]
            return result
        if local_sources:
            result["status"] = "VERIFIED"
            result["reason"] = "verified_" + local_sources[0] if len(local_sources) == 1 \
                else "verified_local_and_upstream"
            return result
        upstream = result["checks"].get("upstream", {})
        if upstream.get("status") == "VERIFIED":
            result["status"] = "VERIFIED"
            result["reason"] = "upstream_verified"
            return result
        result["status"] = "UNKNOWN"
        result["reason"] = "no_verification_source"
        return result

    def run(self, records):
        results = []
        for record in records:
            result = {
                "id": record.get("id"),
                "lock": record.get("lock"),
                "kind": record.get("kind"),
                "name": record.get("name"),
                "version": record.get("version"),
                "architecture": record.get("architecture"),
                "filename": record.get("filename"),
                "checks": {},
                "warnings": [],
                "status": "UNKNOWN",
                "reason": None,
            }
            results.append(result)
        groups = {}
        for index, record in enumerate(records):
            if record.get("kind") != "package":
                continue
            key = (record.get("name"), record.get("version"), record.get("architecture"))
            if all(key):
                groups.setdefault(key, []).append(index)
        for key, indexes in groups.items():
            if len(indexes) < 2:
                continue
            signatures = {
                index: (records[index].get("sha256"), records[index].get("size"),
                        records[index].get("filename"))
                for index in indexes
            }
            if len(set(signatures.values())) == 1:
                continue
            for index in indexes:
                own = signatures[index]
                conflicts = {records[other].get("lock") for other in indexes
                             if signatures[other] != own}
                if any(signatures[other][0] != own[0] for other in indexes):
                    status = "DIGEST_MISMATCH"
                elif any(signatures[other][1] != own[1] for other in indexes):
                    status = "SIZE_MISMATCH"
                else:
                    status = "UNKNOWN"
                records[index]["_consistency"] = _status_check(
                    status, "conflicting_lock_metadata:" + ",".join(sorted(conflicts)))
        for record, result in zip(records, results):
            self._evaluate(record, result)
        counts = {status: 0 for status in STATUSES}
        for result in results:
            counts[result["status"]] = counts.get(result["status"], 0) + 1
        return {
            "schema": 1,
            "mode": "offline" if self.offline else "online",
            "reproducibility": self.reproducibility,
            "full_check": bool(self.full_check),
            "store": str(self.store.root) if self.store is not None else None,
            "summary": {
                "total": len(results),
                "verified": counts["VERIFIED"],
                "failed": len(results) - counts["VERIFIED"],
                "statuses": counts,
            },
            "ok": all(result["status"] == "VERIFIED" for result in results),
            "results": results,
        }


def _validate_url(url, schemes, hosts, errors):
    if not isinstance(url, str) or not url:
        errors.append("missing_url")
        return
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        errors.append("invalid_url")
        return
    if parts.scheme not in schemes:
        errors.append("disallowed_scheme")
    if parts.hostname not in hosts:
        errors.append("unapproved_origin")


def run_preflight(records=None, profile=None, root=ROOT, lock_paths=None, manifest_path=None,
                  store=None, cache_dirs=(), offline=False, timeout=15, retries=2,
                  allowed_feed_hosts=DEFAULT_FEED_HOSTS,
                  allowed_asset_hosts=DEFAULT_ASSET_HOSTS,
                  allowed_schemes=DEFAULT_SCHEMES, full_check=False,
                  max_download_bytes=128 * 1024 * 1024, http_client=None,
                  reproducibility=False):
    if records is None:
        records = collect_records(profile=profile, root=root, lock_paths=lock_paths,
                                  manifest_path=manifest_path)
    if isinstance(store, (str, os.PathLike)):
        store = ContentStore(store)
    runner = Preflight(store=store, cache_dirs=cache_dirs, offline=offline,
                       timeout=timeout, retries=retries,
                       allowed_feed_hosts=allowed_feed_hosts,
                       allowed_asset_hosts=allowed_asset_hosts,
                       allowed_schemes=allowed_schemes, full_check=full_check,
                       max_download_bytes=max_download_bytes,
                       http_client=http_client, reproducibility=reproducibility)
    return runner.run(records)


CI_WORKFLOW_FILES = {
    "keenetic-lab.yml": "openwrt",
    "ported-entware-kas.yml": "ported",
    "knvr-e2e.yml": "knvr",
    "mt7621-cloud-lab.yml": "mt7621",
    "mt7621-kas-smoke.yml": "mt7621",
    "mt7621-kas-base-ipk-lab.yml": "mt7621-kas-base",
    "mt7621-kas-ext-utils-lab.yml": "mt7621",
    "mt7621-telemt-lab.yml": "mt7621",
    "ported-boot-experiment.yml": "ported-boot",
}
CI_WORKFLOW_NAME_FRAGMENTS = (
    ("Keenetic lab - isolated QEMU regression", "openwrt"),
    ("Ported authenticated Entware KAS laboratory", "ported"),
    ("KNVR native Entware virtual acceptance", "knvr"),
    ("MT7621 - KAS base MIPSel IPK installation experiment", "mt7621-kas-base"),
    ("Ported WR3000P - isolated first boot experiment", "ported-boot"),
    ("MT7621", "mt7621"),
)


def ci_profile(env=None):
    env = os.environ if env is None else env
    if env.get("GITHUB_ACTIONS") != "true":
        return None
    if env.get("GITHUB_JOB") == "harness-unit":
        return None
    workflow_ref = env.get("GITHUB_WORKFLOW_REF") or ""
    filename = workflow_ref.split("@", 1)[0].rsplit("/", 1)[-1]
    if filename in CI_WORKFLOW_FILES:
        return CI_WORKFLOW_FILES[filename]
    workflow_name = env.get("GITHUB_WORKFLOW") or ""
    for fragment, profile in CI_WORKFLOW_NAME_FRAGMENTS:
        if fragment in workflow_name:
            return profile
    return None


def run_ci_preflight(profile=None, env=None, root=ROOT):
    env = os.environ if env is None else env
    profile = profile or ci_profile(env)
    if not profile or profile not in PROFILES:
        return None
    runner_temp = Path(env.get("RUNNER_TEMP") or "/tmp")
    report_path = runner_temp / "dependency-preflight.json"
    text_path = runner_temp / "dependency-preflight.txt"
    profile_path = runner_temp / "dependency-preflight.profile"
    if report_path.is_file() and profile_path.is_file():
        try:
            if profile_path.read_text(encoding="utf-8").strip() == profile:
                cached = json.loads(report_path.read_text(encoding="utf-8"))
                if cached.get("ok"):
                    print("DEPENDENCY PREFLIGHT: PASS (cached %s report)" % profile)
                else:
                    sys.stdout.write(render_text(cached))
                return cached
        except (OSError, ValueError):
            pass
    store_path = runner_temp / "dependency-store"
    report = run_preflight(profile=profile, root=root, store=store_path,
                           reproducibility=True)
    report["profile"] = profile
    report["workflow"] = env.get("GITHUB_WORKFLOW")
    text = render_text(report)
    payload = render_json(report)
    try:
        report_path.write_text(payload, encoding="utf-8")
        text_path.write_text(text, encoding="utf-8")
        profile_path.write_text(profile + "\n", encoding="utf-8")
    except OSError:
        pass
    github_env = env.get("GITHUB_ENV")
    if github_env:
        try:
            with open(github_env, "a", encoding="utf-8") as handle:
                handle.write("LAB_DEPENDENCY_STORE=%s\n" % store_path)
        except OSError:
            pass
    summary = env.get("GITHUB_STEP_SUMMARY")
    if summary:
        try:
            with open(summary, "a", encoding="utf-8") as handle:
                handle.write("### Dependency preflight (%s): %s\n```text\n%s```\n" % (
                    profile, "PASS" if report["ok"] else "FAIL", text))
        except OSError:
            pass
    sys.stdout.write(text)
    print("report_json=%s report_text=%s" % (report_path, text_path))
    return report


def render_text(report):
    summary = report["summary"]
    lines = [
        "DEPENDENCY PREFLIGHT: %s" % ("PASS" if report["ok"] else "FAIL"),
        "mode=%s reproducibility=%s full_check=%s total=%d verified=%d failed=%d" % (
            report["mode"], report.get("reproducibility", False),
            report["full_check"], summary["total"], summary["verified"],
            summary["failed"]),
        "statuses=" + " ".join("%s=%d" % (status, summary["statuses"].get(status, 0))
                               for status in STATUSES),
    ]
    if report.get("store"):
        lines.append("store=" + report["store"])
    for result in report["results"]:
        detail = result.get("reason") or ""
        lines.append("[%s] %s %s%s" % (
            result["status"], result["id"], detail,
            (" warnings=" + ",".join(result["warnings"])) if result.get("warnings") else ""))
        if result.get("details"):
            for item in result["details"]:
                if item["status"] != result["status"] or item["reason"] != result.get("reason"):
                    lines.append("    - %s: %s" % (item["status"], item["reason"]))
        for name, check in sorted(result.get("checks", {}).items()):
            status = check.get("status") if isinstance(check, dict) else None
            if status and status != "VERIFIED" and status != result["status"]:
                lines.append("    - check %s: %s%s" % (
                    name, status, (" (" + check["detail"] + ")") if check.get("detail") else ""))
    return "\n".join(lines) + "\n"


def render_json(report):
    return json.dumps(report, indent=2, sort_keys=False) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=sorted(PROFILES),
                        help="predefined dependency set (default: all)")
    parser.add_argument("--lock", action="append", dest="lock_paths",
                        help="explicit lock file (repeatable; overrides profile lock list)")
    parser.add_argument("--manifest", help="override lab-assets.lock.json path")
    parser.add_argument("--store", help="content-addressed store root (default: $LAB_DEPENDENCY_STORE)")
    parser.add_argument("--cache", action="append", dest="cache_dirs", default=[],
                        help="legacy filename cache directory (repeatable)")
    parser.add_argument("--offline", action="store_true",
                        help="never use the network; require verified local copies")
    parser.add_argument("--reproducibility", action="store_true",
                        help="Reproducibility mode: verified local copies are sufficient "
                             "regardless of upstream availability or drift")
    parser.add_argument("--full-check", action="store_true",
                        help="download and hash upstream bytes even when a verified local copy exists")
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--retries", type=int, default=2)
    parser.add_argument("--max-download-bytes", type=int, default=128 * 1024 * 1024)
    parser.add_argument("--allow-host", action="append", dest="allowed_hosts",
                        help="extra allowed upstream host (development and tests)")
    parser.add_argument("--allow-http", action="store_true",
                        help="allow http upstream URLs (loopback fixtures only)")
    parser.add_argument("--json-out", help="write JSON report to this path")
    parser.add_argument("--text-out", help="write human-readable report to this path")
    parser.add_argument("--ci-auto", action="store_true",
                        help="run the profile selected from GitHub Actions environment")
    args = parser.parse_args(argv)
    if args.ci_auto:
        try:
            report = run_ci_preflight(env=os.environ)
        except Exception as error:
            print("DEPENDENCY PREFLIGHT: INTERNAL_ERROR %s: %s" % (
                type(error).__name__, error), file=sys.stderr)
            return 2
        if report is None:
            print("DEPENDENCY PREFLIGHT: SKIPPED (not a recognized GitHub lab workflow)")
            return 0
        return 0 if report["ok"] else 1
    allowed_feed = DEFAULT_FEED_HOSTS + tuple(args.allowed_hosts or ())
    allowed_asset = DEFAULT_ASSET_HOSTS + tuple(args.allowed_hosts or ())
    allowed_schemes = ("https", "http") if args.allow_http else DEFAULT_SCHEMES
    try:
        records = collect_records(profile=args.profile, root=ROOT,
                                  lock_paths=args.lock_paths,
                                  manifest_path=args.manifest)
        store = ContentStore(args.store) if args.store else ContentStore.from_env()
        report = run_preflight(
            records=records, store=store, cache_dirs=args.cache_dirs,
            offline=args.offline, timeout=args.timeout, retries=args.retries,
            allowed_feed_hosts=allowed_feed, allowed_asset_hosts=allowed_asset,
            allowed_schemes=allowed_schemes, full_check=args.full_check,
            max_download_bytes=args.max_download_bytes,
            reproducibility=args.reproducibility)
    except Exception as error:
        print("DEPENDENCY PREFLIGHT: INTERNAL_ERROR %s: %s" % (type(error).__name__, error),
              file=sys.stderr)
        return 2
    text = render_text(report)
    payload = render_json(report)
    if args.json_out:
        Path(args.json_out).write_text(payload, encoding="utf-8")
    if args.text_out:
        Path(args.text_out).write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
