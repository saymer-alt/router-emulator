#!/usr/bin/env python3
"""Persistent SHA-256 artifact store backed by private GitHub Releases.

Only small JSON manifests live in Git. Binary objects live in GitHub Releases
under their SHA-256 name and are copied into lab.content_store.ContentStore
only after full size and digest verification. The same manifest-scoped objects
can be exported to an offline backup directory on MOSTech and restored from it
without GitHub access. No command modifies lock files.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from lab.content_store import ContentStore, StoreIntegrityError, sha256_bytes, sha256_file, valid_sha256

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_POLICY = ROOT / "lab" / "artifact-policy.json"
DEFAULT_MANIFEST = ROOT / "lab" / "artifact-store.lock.json"
TARGET_REPOSITORY = "saymer-alt/router-emulator-lab-assets"
GITHUB_API_BASE = "https://api.github.com"
GITHUB_HOSTS = (
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "uploads.github.com",
)
JSON_RESPONSE_MAX = 8 * 1024 * 1024
DEFAULT_MAX_DOWNLOAD = 256 * 1024 * 1024
MAX_ASSET_BYTES = 2 * 1024 * 1024 * 1024
MAX_ASSETS_PER_RELEASE = 1000
TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")
BACKUP_KIND = "lab-artifact-store-backup"


class ArtifactStoreError(RuntimeError):
    """Base error for persistent artifact store operations."""


class ManifestError(ArtifactStoreError):
    """Invalid policy, manifest, or backup index."""


class RemoteClientError(ArtifactStoreError):
    """Bounded remote download or GitHub API error."""

    def __init__(self, reason, status=None):
        super().__init__(reason)
        self.reason = reason
        self.status = status


def _utc_now(now=None):
    if now is not None:
        return now
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _positive_int(value):
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _load_json(path):
    path = Path(path)
    try:
        return json.loads(path.read_text(encoding="utf-8")), None
    except Exception as error:
        return None, type(error).__name__


def _valid_https_url(value):
    if not isinstance(value, str) or not value or any(ch.isspace() for ch in value):
        return False
    try:
        parts = urllib.parse.urlsplit(value)
    except ValueError:
        return False
    return parts.scheme == "https" and bool(parts.hostname)


def load_policy(path=None):
    path = Path(path or DEFAULT_POLICY)
    data, error = _load_json(path)
    if error:
        raise ManifestError("invalid_policy_json: " + error)
    if not isinstance(data, dict) or data.get("schema") != 1:
        raise ManifestError("invalid_policy_schema")
    repository = data.get("repository")
    if not isinstance(repository, str) or not REPO_RE.fullmatch(repository):
        raise ManifestError("invalid_policy_repository")
    for field in ("allowed_categories", "denied_categories", "required_object_fields"):
        value = data.get(field)
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise ManifestError("invalid_policy_" + field)
    if not isinstance(data.get("denied_license_values", []), list):
        raise ManifestError("invalid_policy_denied_license_values")
    return data


def _validate_object(obj, release_tag, policy, errors, seen_sha):
    if not isinstance(obj, dict):
        errors.append("object_not_mapping:" + release_tag)
        return
    required = policy.get("required_object_fields", [])
    for field in required:
        if field not in obj:
            errors.append("missing_%s:%s" % (field, release_tag))
    sha = obj.get("sha256")
    size = obj.get("size")
    if not valid_sha256(sha):
        errors.append("invalid_sha256:" + str(sha))
    if not _positive_int(size):
        errors.append("invalid_size:" + str(sha))
    elif size >= MAX_ASSET_BYTES:
        errors.append("asset_not_under_2gib:" + str(sha))
    asset_name = obj.get("asset_name")
    if asset_name != sha:
        errors.append("asset_name_not_sha256:" + str(sha))
    if "asset_id" in obj and obj["asset_id"] is not None and not _positive_int(obj["asset_id"]):
        errors.append("invalid_asset_id:" + str(sha))
    category = obj.get("category")
    allowed = set(policy.get("allowed_categories", []))
    denied = set(policy.get("denied_categories", []))
    if not isinstance(category, str) or category in denied or category not in allowed:
        errors.append("category_not_allowed:%s:%s" % (category, sha))
    license_value = obj.get("license")
    denied_licenses = {str(value).strip().lower() for value in policy.get("denied_license_values", [])}
    if not isinstance(license_value, str) or not license_value.strip():
        errors.append("missing_license:" + str(sha))
    elif license_value.strip().lower() in denied_licenses:
        errors.append("license_not_allowed:%s:%s" % (license_value, sha))
    required_redistribution = policy.get("required_redistribution", "allowed")
    if obj.get("redistribution") != required_redistribution:
        errors.append("redistribution_not_allowed:" + str(sha))
    for field in ("source_url", "evidence_url"):
        if not _valid_https_url(obj.get(field)):
            errors.append("invalid_%s:%s" % (field, sha))
    if valid_sha256(sha):
        if sha in seen_sha:
            errors.append("duplicate_sha256:" + sha)
        else:
            seen_sha[sha] = size


def validate_manifest(data, policy):
    errors = []
    if not isinstance(data, dict):
        raise ManifestError("manifest_not_mapping")
    if data.get("schema") != 1:
        errors.append("invalid_manifest_schema")
    if data.get("repository") != policy.get("repository"):
        errors.append("repository_not_allowed")
    policy_ref = data.get("policy")
    if policy_ref is not None and policy_ref != "lab/artifact-policy.json":
        errors.append("unexpected_policy_reference")
    releases = data.get("releases")
    if not isinstance(releases, list):
        errors.append("releases_not_list")
        releases = []
    seen_tags = set()
    seen_sha = {}
    for release in releases:
        if not isinstance(release, dict):
            errors.append("release_not_mapping")
            continue
        tag = release.get("tag")
        if not isinstance(tag, str) or not TAG_RE.fullmatch(tag):
            errors.append("invalid_release_tag:" + str(tag))
        elif tag in seen_tags:
            errors.append("duplicate_release_tag:" + tag)
        else:
            seen_tags.add(tag)
        if policy.get("require_immutable_releases", True) and release.get("immutable") is not True:
            errors.append("release_not_declared_immutable:" + str(tag))
        objects = release.get("objects")
        if not isinstance(objects, list) or not objects:
            errors.append("release_objects_not_nonempty_list:" + str(tag))
            continue
        if len(objects) > MAX_ASSETS_PER_RELEASE:
            errors.append("release_exceeds_1000_assets:" + str(tag))
        for obj in objects:
            _validate_object(obj, str(tag), policy, errors, seen_sha)
    if errors:
        raise ManifestError("; ".join(errors))
    return data


def load_manifest(path, policy=None, policy_path=None):
    path = Path(path)
    if path.is_symlink():
        raise ManifestError("manifest_symlink_rejected")
    if not path.is_file():
        raise ManifestError("manifest_missing:" + str(path))
    raw = path.read_bytes()
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception as error:
        raise ManifestError("invalid_manifest_json: " + type(error).__name__)
    policy = policy or load_policy(policy_path)
    validate_manifest(data, policy)
    return data


def iter_manifest_objects(manifest):
    for release in manifest.get("releases", []):
        for obj in release.get("objects", []):
            yield release, obj


def _headers(token, accept):
    headers = {
        "Accept": accept,
        "User-Agent": "router-emulator-lab-artifact-store/1",
        "X-GitHub-Api-Version": "2026-03-10",
    }
    if token:
        headers["Authorization"] = "Bearer " + token
    return headers


def _strip_authorization(request):
    for key in list(request.headers):
        if key.lower() == "authorization":
            del request.headers[key]
    for key in list(request.unredirected_hdrs):
        if key.lower() == "authorization":
            del request.unredirected_hdrs[key]


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allowed_hosts, allow_http=False):
        super().__init__()
        self.allowed_hosts = set(allowed_hosts)
        self.allow_http = allow_http

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parts = urllib.parse.urlsplit(newurl)
        scheme_ok = parts.scheme == "https" or (
            self.allow_http and parts.scheme == "http" and parts.hostname in LOCAL_HOSTS)
        if not scheme_ok or parts.hostname not in self.allowed_hosts:
            raise RemoteClientError("redirect_rejected")
        new_request = super().redirect_request(req, fp, code, msg, headers, newurl)
        old_netloc = urllib.parse.urlsplit(req.full_url).netloc
        if new_request is not None and parts.netloc.lower() != old_netloc.lower():
            _strip_authorization(new_request)
        return new_request


class GitHubReleaseClient:
    def __init__(self, token=None, api_base=GITHUB_API_BASE, timeout=20.0, retries=2,
                 allow_http=False):
        api_base = (api_base or GITHUB_API_BASE).rstrip("/")
        parts = urllib.parse.urlsplit(api_base)
        local_http = allow_http and parts.scheme == "http" and parts.hostname in LOCAL_HOSTS
        if parts.scheme != "https" and not local_http:
            raise RemoteClientError("api_base_must_be_https")
        if not parts.hostname:
            raise RemoteClientError("invalid_api_base")
        self.token = token
        self.api_base = api_base
        self.timeout = timeout
        self.retries = retries
        allowed_hosts = set(GITHUB_HOSTS)
        allowed_hosts.add(parts.hostname)
        if allow_http:
            allowed_hosts.update(LOCAL_HOSTS)
        self.opener = urllib.request.build_opener(
            _SafeRedirectHandler(allowed_hosts, allow_http=allow_http))

    def _get_json(self, url):
        last_reason = "connection_error"
        for attempt in range(self.retries + 1):
            try:
                request = urllib.request.Request(
                    url, headers=_headers(self.token, "application/vnd.github+json"),
                    method="GET")
                with self.opener.open(request, timeout=self.timeout) as response:
                    status_code = getattr(response, "status", None) or response.getcode()
                    if status_code != 200:
                        raise RemoteClientError("http_%s" % status_code, status_code)
                    raw = response.read(JSON_RESPONSE_MAX + 1)
                    if len(raw) > JSON_RESPONSE_MAX:
                        raise RemoteClientError("response_too_large")
                    try:
                        data = json.loads(raw.decode("utf-8"))
                    except Exception:
                        raise RemoteClientError("invalid_json")
                    if not isinstance(data, dict):
                        raise RemoteClientError("invalid_json")
                    return data
            except RemoteClientError:
                raise
            except urllib.error.HTTPError as error:
                status_code = error.code
                try:
                    error.close()
                except Exception:
                    pass
                if status_code in (429, 502, 503, 504) and attempt < self.retries:
                    time.sleep(min(2, attempt + 1))
                    continue
                raise RemoteClientError("http_%s" % status_code, status_code)
            except (urllib.error.URLError, socket.timeout, TimeoutError, OSError,
                    http.client.HTTPException) as error:
                last_reason = "timeout" if isinstance(error, (socket.timeout, TimeoutError)) \
                    else "connection_error"
                if attempt < self.retries:
                    time.sleep(min(2, attempt + 1))
                    continue
                raise RemoteClientError(last_reason)
            except ValueError:
                raise RemoteClientError("invalid_url")
        raise RemoteClientError(last_reason)

    def get_release(self, repository, tag):
        if not isinstance(repository, str) or not REPO_RE.fullmatch(repository):
            raise RemoteClientError("invalid_repository")
        if not isinstance(tag, str) or not TAG_RE.fullmatch(tag):
            raise RemoteClientError("invalid_tag")
        url = "%s/repos/%s/releases/tags/%s" % (
            self.api_base, repository, urllib.parse.quote(tag, safe=""))
        return self._get_json(url)

    def download_asset(self, repository, asset_id, destination, max_bytes=DEFAULT_MAX_DOWNLOAD):
        if not isinstance(repository, str) or not REPO_RE.fullmatch(repository):
            raise RemoteClientError("invalid_repository")
        if not _positive_int(asset_id):
            raise RemoteClientError("invalid_asset_id")
        url = "%s/repos/%s/releases/assets/%d" % (self.api_base, repository, asset_id)
        destination = Path(destination)
        if destination.is_symlink():
            raise RemoteClientError("destination_symlink_rejected")
        last_reason = "connection_error"
        for attempt in range(self.retries + 1):
            try:
                request = urllib.request.Request(
                    url, headers=_headers(self.token, "application/octet-stream"),
                    method="GET")
                with self.opener.open(request, timeout=self.timeout) as response:
                    status_code = getattr(response, "status", None) or response.getcode()
                    if status_code != 200:
                        raise RemoteClientError("http_%s" % status_code, status_code)
                    content_length = response.headers.get("Content-Length")
                    if content_length is not None:
                        try:
                            declared = int(content_length)
                        except ValueError:
                            declared = None
                        if declared is not None and declared > max_bytes:
                            raise RemoteClientError("asset_too_large")
                    total = 0
                    with destination.open("wb") as handle:
                        while True:
                            chunk = response.read(1024 * 1024)
                            if not chunk:
                                break
                            total += len(chunk)
                            if total > max_bytes:
                                raise RemoteClientError("asset_too_large")
                            handle.write(chunk)
                        handle.flush()
                        os.fsync(handle.fileno())
                    return {"size": total, "http_status": status_code}
            except RemoteClientError:
                raise
            except urllib.error.HTTPError as error:
                status_code = error.code
                try:
                    error.close()
                except Exception:
                    pass
                if status_code in (429, 502, 503, 504) and attempt < self.retries:
                    time.sleep(min(2, attempt + 1))
                    continue
                raise RemoteClientError("http_%s" % status_code, status_code)
            except (urllib.error.URLError, socket.timeout, TimeoutError, OSError,
                    http.client.HTTPException) as error:
                last_reason = "timeout" if isinstance(error, (socket.timeout, TimeoutError)) \
                    else "connection_error"
                if attempt < self.retries:
                    time.sleep(min(2, attempt + 1))
                    continue
                raise RemoteClientError(last_reason)
            except ValueError:
                raise RemoteClientError("invalid_url")
        raise RemoteClientError(last_reason)


def _new_report(mode, manifest_path, repository):
    return {
        "schema": 1,
        "kind": "artifact-store-restore",
        "mode": mode,
        "manifest": str(manifest_path),
        "repository": repository,
        "ok": False,
        "summary": {
            "total": 0,
            "verified_local": 0,
            "restored": 0,
            "would_restore": 0,
            "failed": 0,
        },
        "results": [],
    }


def _release_info(remote, repository, tag, release_cache, policy):
    if tag in release_cache:
        return release_cache[tag]
    try:
        release = remote.get_release(repository, tag)
    except RemoteClientError as error:
        value = (None, "release_" + error.reason)
        release_cache[tag] = value
        return value
    if not isinstance(release, dict):
        value = (None, "release_invalid_response")
        release_cache[tag] = value
        return value
    if release.get("tag_name") not in (None, tag):
        value = (None, "release_tag_mismatch")
    elif release.get("draft") is True:
        value = (None, "release_is_draft")
    elif policy.get("require_immutable_releases", True) and release.get("immutable") is not True:
        value = (None, "release_not_immutable")
    else:
        value = (release, None)
    release_cache[tag] = value
    return value


def restore_from_release_store(manifest_path, store, client=None, token=None, offline=False,
                               dry_run=False, max_download_bytes=DEFAULT_MAX_DOWNLOAD,
                               policy_path=None, timeout=20.0, retries=2,
                               api_base=GITHUB_API_BASE, allow_http=False):
    policy = load_policy(policy_path)
    manifest = load_manifest(manifest_path, policy=policy)
    if isinstance(store, (str, os.PathLike)):
        store = ContentStore(store)
    mode = "offline" if offline else ("dry_run" if dry_run else "online")
    report = _new_report(mode, manifest_path, manifest["repository"])
    summary = report["summary"]
    objects = list(iter_manifest_objects(manifest))
    summary["total"] = len(objects)
    if not objects:
        report["ok"] = True
        return report
    remote = client
    if remote is None and not offline and not dry_run:
        remote = GitHubReleaseClient(
            token=token, api_base=api_base, timeout=timeout, retries=retries,
            allow_http=allow_http)
    release_cache = {}
    for release, obj in objects:
        sha = obj["sha256"]
        size = obj["size"]
        tag = release["tag"]
        item = {"sha256": sha, "size": size, "release": tag, "status": "failed", "reason": None}
        state = store.inspect(sha, size)
        if state["ok"]:
            item.update(status="verified_local", reason="content_addressed_object_verified",
                        path=state["path"])
            summary["verified_local"] += 1
            report["results"].append(item)
            continue
        if state["present"]:
            item["reason"] = "local_store_" + state["reason"]
            summary["failed"] += 1
            report["results"].append(item)
            continue
        if offline:
            item["reason"] = "offline_no_verified_local_copy"
            summary["failed"] += 1
            report["results"].append(item)
            continue
        if dry_run:
            item.update(status="would_restore", reason="missing_local_copy")
            summary["would_restore"] += 1
            report["results"].append(item)
            continue
        release_data, release_error = _release_info(
            remote, manifest["repository"], tag, release_cache, policy)
        if release_error:
            item["reason"] = release_error
            summary["failed"] += 1
            report["results"].append(item)
            continue
        assets = release_data.get("assets")
        if not isinstance(assets, list):
            item["reason"] = "release_assets_not_list"
            summary["failed"] += 1
            report["results"].append(item)
            continue
        matches = [asset for asset in assets
                   if isinstance(asset, dict) and asset.get("name") == obj["asset_name"]]
        if not matches:
            item["reason"] = "asset_missing"
            summary["failed"] += 1
            report["results"].append(item)
            continue
        if len(matches) > 1:
            item["reason"] = "asset_duplicate_name"
            summary["failed"] += 1
            report["results"].append(item)
            continue
        asset = matches[0]
        asset_id = asset.get("id")
        if asset.get("state") not in (None, "uploaded"):
            item["reason"] = "asset_not_uploaded"
        elif not _positive_int(asset_id):
            item["reason"] = "asset_invalid_id"
        elif obj.get("asset_id") is not None and obj["asset_id"] != asset_id:
            item["reason"] = "asset_id_mismatch"
        elif asset.get("size") != size:
            item["reason"] = "asset_size_mismatch"
        elif asset.get("digest") is not None and asset.get("digest") != "sha256:" + sha:
            item["reason"] = "asset_digest_mismatch"
        if item["reason"]:
            summary["failed"] += 1
            report["results"].append(item)
            continue
        try:
            store.root.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd, temp_name = tempfile.mkstemp(prefix=".remote-", dir=str(store.root))
            os.close(fd)
        except OSError as error:
            item["reason"] = "local_temp_error_" + type(error).__name__
            summary["failed"] += 1
            report["results"].append(item)
            continue
        temp_path = Path(temp_name)
        try:
            remote.download_asset(manifest["repository"], asset_id, temp_path,
                                  max_download_bytes)
            temp_state = temp_path.lstat()
            if not stat.S_ISREG(temp_state.st_mode):
                item["reason"] = "download_not_regular_file"
            elif temp_state.st_size != size:
                item["reason"] = "download_size_mismatch"
            elif sha256_file(temp_path) != sha:
                item["reason"] = "download_digest_mismatch"
            else:
                stored = store.put_file(temp_path, sha, size)
                item.update(status="restored", reason="remote_digest_verified",
                            path=str(stored))
                summary["restored"] += 1
        except RemoteClientError as error:
            item["reason"] = "download_" + error.reason
        except StoreIntegrityError:
            item["reason"] = "store_write_rejected"
        except OSError as error:
            item["reason"] = "download_local_error_" + type(error).__name__
        finally:
            try:
                temp_path.unlink()
            except FileNotFoundError:
                pass
        if item["status"] != "restored":
            summary["failed"] += 1
        report["results"].append(item)
    report["ok"] = summary["failed"] == 0
    return report


def _atomic_write_bytes(path, data, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_path, mode)
        os.replace(str(temp_path), str(path))
    finally:
        try:
            temp_path.unlink()
        except FileNotFoundError:
            pass


def _validate_backup_index(data):
    if not isinstance(data, dict):
        raise ManifestError("backup_index_not_mapping")
    errors = []
    if data.get("schema") != 1:
        errors.append("invalid_backup_schema")
    if data.get("kind") != BACKUP_KIND:
        errors.append("invalid_backup_kind")
    objects = data.get("objects")
    manifests = data.get("manifests")
    if not isinstance(objects, list):
        errors.append("backup_objects_not_list")
        objects = []
    if not isinstance(manifests, list):
        errors.append("backup_manifests_not_list")
        manifests = []
    seen_objects = {}
    for entry in objects:
        if not isinstance(entry, dict):
            errors.append("backup_object_not_mapping")
            continue
        sha = entry.get("sha256")
        size = entry.get("size")
        if not valid_sha256(sha):
            errors.append("backup_object_invalid_sha256")
        if not _positive_int(size):
            errors.append("backup_object_invalid_size")
        if valid_sha256(sha):
            if sha in seen_objects and seen_objects[sha] != size:
                errors.append("backup_object_size_conflict:" + sha)
            seen_objects[sha] = size
    seen_manifests = {}
    for entry in manifests:
        if not isinstance(entry, dict):
            errors.append("backup_manifest_not_mapping")
            continue
        sha = entry.get("sha256")
        size = entry.get("size")
        name = entry.get("name")
        if not valid_sha256(sha):
            errors.append("backup_manifest_invalid_sha256")
        if not _positive_int(size):
            errors.append("backup_manifest_invalid_size")
        if not isinstance(name, str) or not name or "/" in name or "\\" in name \
                or name in (".", ".."):
            errors.append("backup_manifest_invalid_name")
        if valid_sha256(sha) and sha in seen_manifests and seen_manifests[sha] != size:
            errors.append("backup_manifest_size_conflict:" + sha)
        if valid_sha256(sha):
            seen_manifests[sha] = size
    if errors:
        raise ManifestError("; ".join(errors))
    return data


def _load_backup_index(backup_root):
    index_path = Path(backup_root) / "backup-manifest.json"
    if index_path.is_symlink():
        raise ManifestError("backup_index_symlink_rejected")
    if not index_path.is_file():
        raise ManifestError("backup_index_missing")
    data, error = _load_json(index_path)
    if error:
        raise ManifestError("invalid_backup_index_json: " + error)
    return _validate_backup_index(data)


def _backup_manifest_path(backup_root, sha):
    return Path(backup_root) / "manifests" / (sha + ".json")


def _inspect_backup_manifest(backup_root, entry):
    sha = entry["sha256"]
    size = entry["size"]
    path = _backup_manifest_path(backup_root, sha)
    if path.is_symlink():
        return "backup_manifest_symlink_rejected"
    if not path.is_file():
        return "backup_manifest_missing"
    if path.stat().st_size != size:
        return "backup_manifest_size_mismatch"
    if sha256_file(path) != sha:
        return "backup_manifest_digest_mismatch"
    return None


def _verify_existing_backup(backup_root, index):
    backup_store = ContentStore(backup_root)
    for entry in index["objects"]:
        state = backup_store.inspect(entry["sha256"], entry["size"])
        if not state["ok"]:
            raise ArtifactStoreError(
                "existing_backup_object_failed:" + entry["sha256"] + ":" + state["reason"])
    for entry in index["manifests"]:
        reason = _inspect_backup_manifest(backup_root, entry)
        if reason:
            raise ArtifactStoreError("existing_backup_manifest_failed:" + entry["sha256"] + ":" + reason)
    return backup_store


def backup_store(manifest_paths, store, backup_root, policy_path=None, now=None):
    if not manifest_paths:
        raise ManifestError("at_least_one_manifest_required")
    policy = load_policy(policy_path)
    if isinstance(store, (str, os.PathLike)):
        store = ContentStore(store)
    backup_root = Path(backup_root)
    if backup_root.is_symlink():
        raise ArtifactStoreError("backup_root_symlink_rejected")
    if backup_root.exists() and not backup_root.is_dir():
        raise ArtifactStoreError("backup_root_not_directory")
    manifests_to_store = {}
    objects = {}
    for manifest_path in manifest_paths:
        manifest_path = Path(manifest_path)
        if manifest_path.is_symlink():
            raise ManifestError("manifest_symlink_rejected")
        if not manifest_path.is_file():
            raise ManifestError("manifest_missing:" + str(manifest_path))
        raw = manifest_path.read_bytes()
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception as error:
            raise ManifestError("invalid_manifest_json: " + type(error).__name__)
        validate_manifest(data, policy)
        manifest_sha = sha256_bytes(raw)
        manifests_to_store[manifest_sha] = {
            "name": manifest_path.name,
            "sha256": manifest_sha,
            "size": len(raw),
            "raw": raw,
        }
        for _release, obj in iter_manifest_objects(data):
            sha = obj["sha256"]
            size = obj["size"]
            if sha in objects and objects[sha] != size:
                raise ManifestError("object_size_conflict:" + sha)
            objects[sha] = size
    local_states = {}
    failures = []
    for sha, size in sorted(objects.items()):
        state = store.inspect(sha, size)
        if state["ok"]:
            local_states[sha] = state
        else:
            failures.append({
                "sha256": sha,
                "size": size,
                "status": "failed",
                "reason": "local_store_" + state["reason"],
            })
    report = {
        "schema": 1,
        "kind": "artifact-store-backup",
        "backup_root": str(backup_root),
        "ok": False,
        "summary": {
            "objects": len(objects),
            "copied": 0,
            "already_present": 0,
            "failed": len(failures),
            "manifests": len(manifests_to_store),
            "bytes": sum(objects.values()),
        },
        "failures": failures,
    }
    if failures:
        return report
    existing_index = None
    if backup_root.exists():
        unknown = [entry.name for entry in backup_root.iterdir()
                   if entry.name not in ("sha256", "manifests", "backup-manifest.json")]
        if unknown:
            raise ArtifactStoreError("backup_directory_unexpected_entries:" + ",".join(sorted(unknown)))
        index_path = backup_root / "backup-manifest.json"
        if index_path.is_symlink():
            raise ManifestError("backup_index_symlink_rejected")
        if index_path.exists():
            existing_index = _load_backup_index(backup_root)
            backup_store = _verify_existing_backup(backup_root, existing_index)
        else:
            backup_store = ContentStore(backup_root)
    else:
        backup_root.mkdir(parents=True, mode=0o700)
        backup_store = ContentStore(backup_root)
    merged_objects = {}
    if existing_index:
        for entry in existing_index["objects"]:
            merged_objects[entry["sha256"]] = entry["size"]
    merged_manifests = {}
    if existing_index:
        for entry in existing_index["manifests"]:
            merged_manifests[entry["sha256"]] = entry
    for sha, size in objects.items():
        if sha in merged_objects and merged_objects[sha] != size:
            raise ArtifactStoreError("existing_backup_object_size_conflict:" + sha)
        merged_objects[sha] = size
    for sha, record in manifests_to_store.items():
        existing = merged_manifests.get(sha)
        if existing is not None and existing["size"] != record["size"]:
            raise ArtifactStoreError("existing_backup_manifest_size_conflict:" + sha)
        merged_manifests[sha] = {
            "name": existing["name"] if existing else record["name"],
            "sha256": sha,
            "size": record["size"],
        }
    manifests_dir = backup_root / "manifests"
    if manifests_dir.is_symlink():
        raise ArtifactStoreError("backup_manifests_dir_symlink_rejected")
    for sha, record in manifests_to_store.items():
        target = _backup_manifest_path(backup_root, sha)
        if target.is_symlink():
            raise ArtifactStoreError("backup_manifest_symlink_rejected")
        if target.exists():
            reason = _inspect_backup_manifest(backup_root, record)
            if reason:
                raise ArtifactStoreError("existing_backup_manifest_failed:" + reason)
        else:
            _atomic_write_bytes(target, record["raw"], mode=0o444)
    copied = 0
    already_present = 0
    for sha, size in sorted(objects.items()):
        backup_state = backup_store.inspect(sha, size)
        if backup_state["ok"]:
            already_present += 1
            continue
        if backup_state["present"]:
            raise ArtifactStoreError("existing_backup_object_failed:" + sha + ":" + backup_state["reason"])
        backup_store.put_file(local_states[sha]["path"], sha, size)
        copied += 1
    created_at = existing_index.get("created_at") if existing_index else _utc_now(now)
    timestamp = _utc_now(now)
    if not existing_index:
        created_at = timestamp
    index = {
        "schema": 1,
        "kind": BACKUP_KIND,
        "created_at": created_at,
        "updated_at": timestamp,
        "objects": [
            {"sha256": sha, "size": merged_objects[sha]}
            for sha in sorted(merged_objects)
        ],
        "manifests": [
            merged_manifests[sha]
            for sha in sorted(merged_manifests)
        ],
        "total_size": sum(merged_objects.values()),
    }
    _atomic_write_bytes(backup_root / "backup-manifest.json",
                        (json.dumps(index, indent=2, sort_keys=False) + "\n").encode("utf-8"),
                        mode=0o600)
    report["ok"] = True
    report["summary"]["copied"] = copied
    report["summary"]["already_present"] = already_present
    report["summary"]["objects_in_backup"] = len(merged_objects)
    return report


def restore_backup(backup_root, store, check_only=False):
    backup_root = Path(backup_root)
    if backup_root.is_symlink():
        raise ArtifactStoreError("backup_root_symlink_rejected")
    if not backup_root.is_dir():
        raise ArtifactStoreError("backup_root_not_directory")
    index = _load_backup_index(backup_root)
    if isinstance(store, (str, os.PathLike)):
        store = ContentStore(store)
    backup_store = ContentStore(backup_root)
    report = {
        "schema": 1,
        "kind": "artifact-store-restore-backup",
        "backup_root": str(backup_root),
        "mode": "check_only" if check_only else "restore",
        "ok": False,
        "summary": {
            "objects_total": len(index["objects"]),
            "objects_verified": 0,
            "restored": 0,
            "already_present": 0,
            "failed": 0,
            "manifests_total": len(index["manifests"]),
            "manifests_verified": 0,
        },
        "objects": [],
        "manifests": [],
    }
    summary = report["summary"]
    for entry in index["objects"]:
        sha = entry["sha256"]
        size = entry["size"]
        result = {"sha256": sha, "size": size, "status": "failed", "reason": None}
        state = backup_store.inspect(sha, size)
        if not state["ok"]:
            result["reason"] = "backup_" + state["reason"]
            summary["failed"] += 1
            report["objects"].append(result)
            continue
        summary["objects_verified"] += 1
        if check_only:
            result.update(status="verified", reason="backup_digest_verified")
            report["objects"].append(result)
            continue
        dest_state = store.inspect(sha, size)
        if dest_state["ok"]:
            result.update(status="already_verified", reason="local_store_verified")
            summary["already_present"] += 1
        elif dest_state["present"]:
            result["reason"] = "local_store_" + dest_state["reason"]
            summary["failed"] += 1
        else:
            try:
                store.put_file(state["path"], sha, size)
            except StoreIntegrityError:
                result["reason"] = "store_write_rejected"
                summary["failed"] += 1
            else:
                result.update(status="restored", reason="backup_digest_verified")
                summary["restored"] += 1
        report["objects"].append(result)
    for entry in index["manifests"]:
        sha = entry["sha256"]
        reason = _inspect_backup_manifest(backup_root, entry)
        result = {"name": entry["name"], "sha256": sha, "size": entry["size"],
                  "status": "verified" if not reason else "failed", "reason": reason or "backup_digest_verified"}
        if reason:
            summary["failed"] += 1
        else:
            summary["manifests_verified"] += 1
        report["manifests"].append(result)
    report["ok"] = summary["failed"] == 0
    return report


def render_restore_text(report):
    summary = report["summary"]
    lines = [
        "ARTIFACT STORE RESTORE: %s mode=%s total=%d verified_local=%d restored=%d would_restore=%d failed=%d" % (
            "PASS" if report["ok"] else "FAIL", report["mode"], summary["total"],
            summary["verified_local"], summary["restored"], summary["would_restore"],
            summary["failed"]),
    ]
    for item in report["results"]:
        if item["status"] == "failed":
            lines.append("[failed] %s %s" % (item["sha256"], item["reason"]))
    return "\n".join(lines) + "\n"


def render_backup_text(report):
    summary = report["summary"]
    lines = [
        "ARTIFACT STORE BACKUP: %s objects=%d copied=%d already_present=%d manifests=%d bytes=%d failed=%d" % (
            "PASS" if report["ok"] else "FAIL", summary["objects"], summary["copied"],
            summary["already_present"], summary["manifests"], summary["bytes"],
            summary["failed"]),
        "backup_root=" + report["backup_root"],
    ]
    for item in report.get("failures", []):
        lines.append("[failed] %s %s" % (item["sha256"], item["reason"]))
    return "\n".join(lines) + "\n"


def render_restore_backup_text(report):
    summary = report["summary"]
    lines = [
        "ARTIFACT STORE RESTORE-BACKUP: %s mode=%s objects=%d verified=%d restored=%d already_present=%d failed=%d manifests=%d/%d" % (
            "PASS" if report["ok"] else "FAIL", report["mode"], summary["objects_total"],
            summary["objects_verified"], summary["restored"], summary["already_present"],
            summary["failed"], summary["manifests_verified"], summary["manifests_total"]),
        "backup_root=" + report["backup_root"],
    ]
    for item in report["objects"]:
        if item["status"] == "failed":
            lines.append("[failed object] %s %s" % (item["sha256"], item["reason"]))
    for item in report["manifests"]:
        if item["status"] == "failed":
            lines.append("[failed manifest] %s %s" % (item["sha256"], item["reason"]))
    return "\n".join(lines) + "\n"


def _write_outputs(args, report, text_renderer):
    payload = json.dumps(report, indent=2, sort_keys=False) + "\n"
    if getattr(args, "json_out", None):
        Path(args.json_out).write_text(payload, encoding="utf-8")
    if getattr(args, "text_out", None):
        Path(args.text_out).write_text(text_renderer(report), encoding="utf-8")
    sys.stdout.write(text_renderer(report))


def _store_from_args(args):
    store_path = args.store or os.environ.get("LAB_DEPENDENCY_STORE")
    if not store_path:
        raise ArtifactStoreError("store_path_required")
    return ContentStore(store_path)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate = subparsers.add_parser("validate-manifest",
                                     help="validate a pinned artifact manifest and policy")
    validate.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    validate.add_argument("--policy", default=str(DEFAULT_POLICY))

    restore = subparsers.add_parser("restore",
                                    help="restore verified objects from GitHub Releases into local CAS")
    restore.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    restore.add_argument("--policy", default=str(DEFAULT_POLICY))
    restore.add_argument("--store", help="local CAS root (default: $LAB_DEPENDENCY_STORE)")
    restore.add_argument("--offline", action="store_true",
                         help="do not use GitHub; require verified local copies")
    restore.add_argument("--dry-run", action="store_true",
                         help="validate manifest and report missing objects without network")
    restore.add_argument("--token-env", default="LAB_ARTIFACT_STORE_TOKEN",
                         help="environment variable containing a fine-grained read token")
    restore.add_argument("--timeout", type=float, default=20.0)
    restore.add_argument("--retries", type=int, default=2)
    restore.add_argument("--max-download-bytes", type=int, default=DEFAULT_MAX_DOWNLOAD)
    restore.add_argument("--api-base", default=GITHUB_API_BASE)
    restore.add_argument("--allow-http", action="store_true",
                         help="allow loopback HTTP for tests only")
    restore.add_argument("--json-out")
    restore.add_argument("--text-out")

    backup = subparsers.add_parser("backup",
                                   help="write manifest-scoped verified objects to offline MOSTech backup")
    backup.add_argument("--manifest", action="append", dest="manifests", required=True)
    backup.add_argument("--policy", default=str(DEFAULT_POLICY))
    backup.add_argument("--store", help="local CAS root (default: $LAB_DEPENDENCY_STORE)")
    backup.add_argument("--backup-root", required=True)
    backup.add_argument("--json-out")
    backup.add_argument("--text-out")

    restore_backup_parser = subparsers.add_parser(
        "restore-backup", help="restore local CAS from offline MOSTech backup without GitHub")
    restore_backup_parser.add_argument("--backup-root", required=True)
    restore_backup_parser.add_argument("--store", help="local CAS root (default: $LAB_DEPENDENCY_STORE)")
    restore_backup_parser.add_argument("--check-only", action="store_true")
    restore_backup_parser.add_argument("--json-out")
    restore_backup_parser.add_argument("--text-out")

    args = parser.parse_args(argv)
    try:
        if args.command == "validate-manifest":
            policy = load_policy(args.policy)
            manifest = load_manifest(args.manifest, policy=policy)
            objects = list(iter_manifest_objects(manifest))
            total_size = sum(obj["size"] for _release, obj in objects)
            print("MANIFEST: OK repository=%s releases=%d objects=%d bytes=%d" % (
                manifest["repository"], len(manifest["releases"]), len(objects), total_size))
            return 0
        if args.command == "restore":
            token = os.environ.get(args.token_env) if args.token_env else None
            report = restore_from_release_store(
                args.manifest, _store_from_args(args), token=token,
                offline=args.offline, dry_run=args.dry_run,
                max_download_bytes=args.max_download_bytes, policy_path=args.policy,
                timeout=args.timeout, retries=args.retries,
                api_base=args.api_base, allow_http=args.allow_http)
            _write_outputs(args, report, render_restore_text)
            return 0 if report["ok"] else 1
        if args.command == "backup":
            report = backup_store(args.manifests, _store_from_args(args), args.backup_root,
                                  policy_path=args.policy)
            _write_outputs(args, report, render_backup_text)
            return 0 if report["ok"] else 1
        if args.command == "restore-backup":
            report = restore_backup(args.backup_root, _store_from_args(args),
                                    check_only=args.check_only)
            _write_outputs(args, report, render_restore_backup_text)
            return 0 if report["ok"] else 1
    except (ArtifactStoreError, ManifestError, OSError, ValueError) as error:
        print("ARTIFACT STORE: ERROR %s: %s" % (type(error).__name__, error), file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
