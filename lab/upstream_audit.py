#!/usr/bin/env python3
"""Read-only upstream drift audit with owner-reviewed repin proposals.

The audit reuses lab.dependency_preflight collectors and HTTP checks, never
writes lock files, and emits proposed pins only into explicitly requested
report files. Every proposal requires manual owner approval and is marked
auto_apply=false.
"""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import urllib.parse

from lab.content_store import valid_sha256
from lab.dependency_preflight import (
    DEFAULT_ASSET_HOSTS,
    DEFAULT_FEED_HOSTS,
    DEFAULT_SCHEMES,
    PROFILES,
    collect_records,
    run_preflight,
)

ROOT = Path(__file__).resolve().parents[1]
REPIN_STATUSES = ("UPSTREAM_DRIFT", "DIGEST_MISMATCH", "SIZE_MISMATCH")


def _checked_at(now=None):
    if now is not None:
        return now
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _positive_int(value):
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _parse_size(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, str) and value.strip().isdigit():
        number = int(value.strip())
        return number if number > 0 else None
    return None


def _derive_filename(record, version):
    name = record.get("name")
    architecture = record.get("architecture")
    if isinstance(name, str) and name and isinstance(architecture, str) and architecture \
            and isinstance(version, str) and version:
        return "%s_%s_%s.ipk" % (name, version, architecture)
    return None


def _derive_url(url, filename):
    if not isinstance(url, str) or not url or not isinstance(filename, str) or not filename:
        return None
    parts = urllib.parse.urlsplit(url)
    base = parts.path.rsplit("/", 1)[0]
    new_path = base + "/" + filename
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, ""))


def _extract_observed(result):
    observed = {}
    checks = result.get("checks") or {}
    metadata = checks.get("upstream_metadata")
    if isinstance(metadata, dict):
        summary = {}
        for key in ("status", "detail", "index_url"):
            if key in metadata:
                summary[key] = metadata[key]
        changes = metadata.get("changes")
        if isinstance(changes, dict):
            summary["changes"] = changes
        observed["upstream_metadata"] = summary
        if isinstance(changes, dict):
            observed["changes"] = changes
    upstream = checks.get("upstream")
    if isinstance(upstream, dict):
        summary = {}
        for key in ("status", "detail", "http_status", "method", "url", "index_url",
                    "size", "sha256", "actual_sha256", "content_length", "expected_size"):
            if key in upstream:
                summary[key] = upstream[key]
        observed["upstream"] = summary
        if valid_sha256(upstream.get("sha256")):
            observed["sha256"] = upstream["sha256"]
        if _positive_int(upstream.get("size")):
            observed["size"] = upstream["size"]
    return observed


def _upstream_value(changes, field):
    change = changes.get(field) if isinstance(changes, dict) else None
    if isinstance(change, dict):
        return change.get("upstream")
    return None


def _current_pin(record):
    return {
        "lock": record.get("lock"),
        "kind": record.get("kind"),
        "name": record.get("name"),
        "version": record.get("version"),
        "architecture": record.get("architecture"),
        "filename": record.get("filename"),
        "url": record.get("url"),
        "fetch_url": record.get("fetch_url"),
        "sha256": record.get("sha256"),
        "size": record.get("size"),
    }


def _build_proposal(record, result, observed):
    item = {
        "id": result.get("id"),
        "lock": result.get("lock"),
        "kind": result.get("kind"),
        "name": result.get("name"),
        "status": result.get("status"),
        "reason": result.get("reason"),
        "warnings": result.get("warnings") or [],
        "current": _current_pin(record),
        "observed_upstream": observed,
        "proposed": None,
        "proposal_state": "no_repin",
        "notes": [],
        "requires_owner_approval": True,
        "auto_apply": False,
    }
    if result.get("status") not in REPIN_STATUSES:
        item["notes"].append("status_does_not_provide_a_new_pin")
        return item
    changes = observed.get("changes") if isinstance(observed.get("changes"), dict) else {}
    notes = []
    kind = record.get("kind")
    if kind == "package":
        old_version = record.get("version")
        new_version = _upstream_value(changes, "Version")
        if not isinstance(new_version, str) or not new_version:
            new_version = old_version
        new_sha = _upstream_value(changes, "SHA256sum") or observed.get("sha256")
        new_size = _parse_size(_upstream_value(changes, "Size"))
        if new_size is None:
            new_size = observed.get("size") if _positive_int(observed.get("size")) else None
        new_filename = _upstream_value(changes, "Filename")
        if not isinstance(new_filename, str) or not new_filename:
            if new_version != old_version:
                new_filename = _derive_filename(record, new_version)
            else:
                new_filename = record.get("filename")
        new_url = record.get("url")
        if isinstance(new_filename, str) and new_filename != record.get("filename"):
            new_url = _derive_url(record.get("url"), new_filename)
        proposed = {
            "version": new_version,
            "filename": new_filename,
            "url": new_url,
            "sha256": new_sha,
            "size": new_size,
        }
        expected_filename = _derive_filename(record, new_version)
        if expected_filename and new_filename != expected_filename:
            notes.append("filename_contract_mismatch")
    else:
        new_sha = observed.get("sha256")
        new_size = observed.get("size") if _positive_int(observed.get("size")) else None
        proposed = {
            "filename": record.get("filename"),
            "url": record.get("url"),
            "fetch_url": record.get("fetch_url"),
            "sha256": new_sha,
            "size": new_size,
        }
    for field in ("sha256",):
        if not valid_sha256(proposed.get(field)):
            notes.append("missing_valid_" + field)
    if not _positive_int(proposed.get("size")):
        notes.append("missing_valid_size")
    if kind == "package":
        for field in ("version", "filename", "url"):
            if not isinstance(proposed.get(field), str) or not proposed.get(field):
                notes.append("missing_" + field)
    else:
        if not isinstance(proposed.get("url") or proposed.get("fetch_url"), str):
            notes.append("missing_url")
    current = item["current"]
    fields_to_compare = [field for field in
                         ("sha256", "size", "version", "filename", "url", "fetch_url")
                         if field in proposed]
    unchanged = all(proposed.get(field) == current.get(field) for field in fields_to_compare)
    if unchanged:
        notes.append("no_new_pin_values")
    if notes:
        for note in notes:
            if note not in item["notes"]:
                item["notes"].append(note)
        item["proposal_state"] = "incomplete"
        if not any(note.startswith("missing_") for note in notes):
            item["proposed"] = proposed
        return item
    item["proposed"] = proposed
    item["proposal_state"] = "ready_for_review"
    return item


def audit_upstream(records=None, profile=None, root=ROOT, lock_paths=None, manifest_path=None,
                   timeout=15, retries=2, allowed_feed_hosts=DEFAULT_FEED_HOSTS,
                   allowed_asset_hosts=DEFAULT_ASSET_HOSTS,
                   allowed_schemes=DEFAULT_SCHEMES,
                   max_download_bytes=128 * 1024 * 1024, http_client=None,
                   checked_at=None):
    if records is None:
        records = collect_records(profile=profile, root=root, lock_paths=lock_paths,
                                  manifest_path=manifest_path)
    preflight_report = run_preflight(
        records=records, store=None, cache_dirs=(), offline=False, timeout=timeout,
        retries=retries, allowed_feed_hosts=allowed_feed_hosts,
        allowed_asset_hosts=allowed_asset_hosts, allowed_schemes=allowed_schemes,
        full_check=False, max_download_bytes=max_download_bytes,
        http_client=http_client)
    proposals = []
    verified_ids = []
    for record, result in zip(records, preflight_report["results"]):
        if result.get("status") == "VERIFIED":
            verified_ids.append(result.get("id"))
            continue
        observed = _extract_observed(result)
        proposals.append(_build_proposal(record, result, observed))
    ready = sum(1 for item in proposals if item["proposal_state"] == "ready_for_review")
    incomplete = sum(1 for item in proposals if item["proposal_state"] == "incomplete")
    no_repin = sum(1 for item in proposals if item["proposal_state"] == "no_repin")
    return {
        "schema": 1,
        "kind": "upstream-drift-audit",
        "tool": "lab.upstream_audit",
        "checked_at": _checked_at(checked_at),
        "mode": "read_only",
        "profile": profile,
        "locks": sorted({record.get("lock") for record in records if record.get("lock")}),
        "clean": len(proposals) == 0,
        "summary": {
            "total": len(records),
            "verified": len(verified_ids),
            "non_verified": len(proposals),
            "ready_for_review": ready,
            "incomplete": incomplete,
            "no_repin": no_repin,
            "statuses": preflight_report["summary"]["statuses"],
        },
        "proposals": proposals,
        "verified_ids": verified_ids,
    }


def render_text(report):
    summary = report["summary"]
    lines = [
        "UPSTREAM AUDIT: %s mode=read_only checked_at=%s" % (
            "CLEAN" if report["clean"] else "DRIFT_FOUND", report["checked_at"]),
        "total=%d verified=%d non_verified=%d ready_for_review=%d incomplete=%d no_repin=%d" % (
            summary["total"], summary["verified"], summary["non_verified"],
            summary["ready_for_review"], summary["incomplete"], summary["no_repin"]),
    ]
    for item in report["proposals"]:
        lines.append("[%s] %s %s (proposal=%s auto_apply=false)" % (
            item["status"], item["id"], item["reason"] or "", item["proposal_state"]))
        proposed = item.get("proposed")
        if proposed:
            lines.append("    proposed sha256=%s size=%s version=%s filename=%s" % (
                proposed.get("sha256"), proposed.get("size"), proposed.get("version"),
                proposed.get("filename")))
        if item.get("notes"):
            lines.append("    notes=" + ",".join(item["notes"]))
    return "\n".join(lines) + "\n"


def _md_escape(value):
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")


def render_markdown(report):
    summary = report["summary"]
    lines = [
        "# Read-only upstream drift audit",
        "",
        "- checked_at: `%s`" % report["checked_at"],
        "- mode: `%s`" % report["mode"],
        "- locks: %s" % ", ".join("`%s`" % lock for lock in report.get("locks", [])),
        "- automatic lock changes: **none**",
        "- total: %d, verified: %d, non-verified: %d, ready_for_review: %d, incomplete: %d, no_repin: %d" % (
            summary["total"], summary["verified"], summary["non_verified"],
            summary["ready_for_review"], summary["incomplete"], summary["no_repin"]),
        "",
        "## Proposals (owner approval required)",
        "",
    ]
    if not report["proposals"]:
        lines.append("No upstream drift detected.")
    else:
        lines.extend([
            "| Record | Status | Proposal | SHA-256 | Size | Version | Filename | Notes |",
            "|---|---|---|---|---|---|---|---|",
        ])
        for item in report["proposals"]:
            proposed = item.get("proposed") or {}
            lines.append("| `%s` | `%s` | `%s` | `%s` | `%s` | `%s` | `%s` | %s |" % (
                _md_escape(item["id"]), _md_escape(item["status"]),
                _md_escape(item["proposal_state"]), _md_escape(proposed.get("sha256")),
                _md_escape(proposed.get("size")), _md_escape(proposed.get("version")),
                _md_escape(proposed.get("filename")),
                _md_escape(", ".join(item.get("notes") or []))))
    lines.append("")
    return "\n".join(lines)


def _input_paths(records, root):
    paths = set()
    root = Path(root).resolve()
    for record in records:
        lock = record.get("lock")
        if not lock:
            continue
        path = Path(lock)
        if not path.is_absolute():
            path = root / path
        paths.add(str(path.resolve()))
    return paths


def _validate_output_paths(args, records, root=ROOT):
    inputs = _input_paths(records, root)
    outputs = []
    for attr in ("json_out", "text_out", "md_out"):
        value = getattr(args, attr, None)
        if not value:
            continue
        path = Path(value)
        if path.is_symlink():
            raise ValueError("output_symlink_rejected:" + str(path))
        resolved = str(path.resolve())
        if resolved in inputs:
            raise ValueError("output_path_refuses_lock_file:" + str(path))
        if resolved in outputs:
            raise ValueError("duplicate_output_path:" + str(path))
        outputs.append(resolved)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=sorted(PROFILES), default="all")
    parser.add_argument("--lock", action="append", dest="lock_paths",
                        help="explicit lock file (repeatable; overrides profile lock list)")
    parser.add_argument("--manifest", help="override lab-assets.lock.json path")
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--retries", type=int, default=2)
    parser.add_argument("--max-download-bytes", type=int, default=128 * 1024 * 1024)
    parser.add_argument("--allow-host", action="append", dest="allowed_hosts",
                        help="extra allowed upstream host (tests only)")
    parser.add_argument("--allow-http", action="store_true",
                        help="allow http upstream URLs (loopback fixtures only)")
    parser.add_argument("--json-out")
    parser.add_argument("--text-out")
    parser.add_argument("--md-out")
    args = parser.parse_args(argv)
    allowed_feed = DEFAULT_FEED_HOSTS + tuple(args.allowed_hosts or ())
    allowed_asset = DEFAULT_ASSET_HOSTS + tuple(args.allowed_hosts or ())
    allowed_schemes = ("https", "http") if args.allow_http else DEFAULT_SCHEMES
    try:
        records = collect_records(profile=args.profile, root=ROOT,
                                  lock_paths=args.lock_paths,
                                  manifest_path=args.manifest)
        _validate_output_paths(args, records, root=ROOT)
        report = audit_upstream(
            records=records, profile=args.profile, root=ROOT, timeout=args.timeout,
            retries=args.retries, allowed_feed_hosts=allowed_feed,
            allowed_asset_hosts=allowed_asset, allowed_schemes=allowed_schemes,
            max_download_bytes=args.max_download_bytes)
    except Exception as error:
        print("UPSTREAM AUDIT: ERROR %s: %s" % (type(error).__name__, error), file=sys.stderr)
        return 2
    text = render_text(report)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2, sort_keys=False) + "\n",
                                       encoding="utf-8")
    if args.text_out:
        Path(args.text_out).write_text(text, encoding="utf-8")
    if args.md_out:
        Path(args.md_out).write_text(render_markdown(report), encoding="utf-8")
    sys.stdout.write(text)
    return 0 if report["clean"] else 1


if __name__ == "__main__":
    sys.exit(main())
