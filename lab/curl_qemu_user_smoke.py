#!/usr/bin/env python3
"""Issue #108: run real Entware curl + synthetic libcurl in QEMU user-mode.

Isolated userspace smoke, NOT full KeeneticOS guest. Official IPKs only;
extract to temporary root, never modify /opt on host.
"""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from lab.content_store import ContentStore
from lab.make_curl_skew_model import build_model, sha256, _members

DATA = {
    "aarch64-3.10": {
        "feed": "aarch64-k3.10",
        "curl": "fbba58f278945d75bb235e21121820eec5b1b1c84f9eae37b8c307e0f034cbbc",
        "libcurl": "cdb5f65d1519d591f32fd03a3ab976a3d61d23603cf503692e97292f46f10e95",
        "model": "c4232195a7bd26552c61252b7e89caa5b79a0e7f2f49f0a7dd3d42837b55b363",
        "qemu": "qemu-aarch64-static",
    },
    "mipsel-3.4": {
        "feed": "mipselsf-k3.4",
        "curl": "c574651cac742b5e291a001c7c246e3cdb98a580f210b8bd3874d8868b99be5a",
        "libcurl": "d9388bd8c7f74178ed8615c2669f79ce16142de7096ae7a8c587f6a453dc592d",
        "model": "c67002405bc43858b88e2a166b6f1eb029cfd6ea05f78da71df727ceff816f94",
        "qemu": "qemu-mipsel-static",
    },
}


def fetch(url, digest=None):
    if not url.startswith("https://bin.entware.net/"):
        raise ValueError("unexpected download origin")
    last_error = None
    for attempt in range(2):
        try:
            with urllib.request.urlopen(url, timeout=60) as response:
                data = response.read(16 * 1024 * 1024 + 1)
            if len(data) > 16 * 1024 * 1024:
                raise ValueError("unexpected oversized feed or IPK")
            if digest and sha256(data) != digest:
                raise ValueError("SHA256 mismatch: " + url)
            return data
        except (urllib.error.HTTPError, urllib.error.URLError) as exc:
            last_error = exc
            if attempt == 0:
                time.sleep(1)
    raise RuntimeError("feed fetch unavailable: " + url) from last_error


def load_local_fixture(store, digest, label, expected_size=None):
    """Load one SHA-256-pinned fixture from a verified local ContentStore."""
    if not isinstance(store, ContentStore):
        store = ContentStore(store)
    state = store.inspect(digest, expected_size)
    if not state["ok"]:
        raise ValueError("local fixture unavailable or corrupted: %s (%s)"
                         % (label, state["reason"]))
    data = Path(state["path"]).read_bytes()
    if sha256(data) != digest:
        raise ValueError("local fixture changed during read: " + label)
    if expected_size is not None and len(data) != expected_size:
        raise ValueError("local fixture size changed during read: " + label)
    return data


def acquire_package(name, item, base, conf, store=None):
    """Return a package from verified local CAS when pinned, else from feed."""
    pin = conf.get(name)
    if pin and item["SHA256sum"] != pin:
        raise ValueError("feed drift for pinned package: " + name)
    if store is not None and pin:
        size = item.get("Size")
        expected_size = int(size) if isinstance(size, str) and size.isdigit() else None
        return load_local_fixture(store, pin, name, expected_size)
    return fetch(base + item["Filename"], item["SHA256sum"])


def acquire_model(arch, conf, libcurl_bytes, store=None):
    """Return the approved model from local CAS or generate and verify it."""
    if store is not None:
        return load_local_fixture(store, conf["model"], "synthetic model")
    model = build_model(libcurl_bytes, arch)
    if sha256(model) != conf["model"]:
        raise ValueError("generated model bytes drifted from proven real-IPK CI")
    return model


def package_index(raw, arch):
    entries = {}
    for block in gzip.decompress(raw).decode("utf8", "replace").split("\n\n"):
        if not block.startswith("Package: "):
            continue
        fields = dict(line.split(": ", 1) for line in block.splitlines()
                      if ": " in line)
        name = fields.get("Package")
        if name in entries:
            raise ValueError("duplicate package name in feed: " + name)
        if fields.get("Architecture") not in (arch, "all"):
            continue
        if not re.fullmatch(r"[a-f0-9]{64}", fields.get("SHA256sum", "")):
            raise ValueError("unverifiable feed member: " + str(name))
        if not re.fullmatch(r"[A-Za-z0-9._+~-]+\.ipk", fields.get("Filename", "")):
            raise ValueError("unsafe package filename: " + str(name))
        entries[name] = fields
    return entries


def dependency_closure(index):
    queue = ["curl"]
    selected = []
    while queue:
        name = queue.pop(0)
        if name in selected:
            continue
        if name not in index:
            raise ValueError("dependency missing from feed: " + name)
        selected.append(name)
        if len(selected) > 40:
            raise ValueError("unbounded dependency closure")
        for spec in index[name].get("Depends", "").split(","):
            if "|" in spec:
                raise ValueError("unsupported alternative dependency: " + spec)
            match = re.match(r"^\s*([A-Za-z0-9._+~-]+)", spec)
            if match and match.group(1) not in selected:
                queue.append(match.group(1))
    return selected


def _safe_target(root, name):
    n = PurePosixPath(name.removeprefix("./"))
    if n.is_absolute() or not n.parts or any(x in ("", ".", "..") for x in n.parts):
        raise ValueError("unsafe package member path: " + str(name))
    return root.joinpath(*n.parts)


def extract_package(ipk, root):
    chunks = {m.name.removeprefix("./"): body
              for m, body in _members(ipk, "Entware IPK") if m.isfile()}
    if "data.tar.gz" not in chunks:
        raise ValueError("IPK without data.tar.gz")
    pending = []
    for member, body in _members(chunks["data.tar.gz"], "IPK data"):
        # Real Entware data archives start with a harmless root '.' entry.
        # It has no filesystem effect and must not be treated as traversal.
        if member.name.rstrip("/") in (".", "./"):
            if not member.isdir():
                raise ValueError("non-directory entry at archive root")
            continue
        target = _safe_target(root, member.name)
        if member.isdir():
            target.mkdir(parents=True, exist_ok=True)
        elif member.issym():
            link = PurePosixPath(member.linkname)
            if link.is_absolute():
                if len(link.parts) < 2 or link.parts[1] != "opt":
                    raise ValueError("unexpected absolute symlink: " + str(link))
                adjusted = os.path.relpath(str(_safe_target(root, str(link)[1:])),
                                           str(target.parent))
            else:
                if ".." in link.parts:
                    raise ValueError("unsafe relative symlink: " + str(link))
                adjusted = str(link)
            pending.append((target, adjusted))
        elif member.isfile():
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.is_symlink():
                target.unlink()
            target.write_bytes(body)
            target.chmod(member.mode & 0o777)
        elif member.islnk():
            raise ValueError("unsupported archive hardlink: " + member.name)
    for path, link in pending:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.is_symlink() or path.is_file():
            path.unlink()
        if not path.exists():
            path.symlink_to(link)


def execute(qemu, root, eager=False):
    envs = ["-E", "LD_LIBRARY_PATH=" + str(root / "opt" / "lib")]
    if eager:
        envs += ["-E", "LD_BIND_NOW=1"]
    cmd = [qemu, "-L", str(root), *envs, str(root / "opt" / "bin" / "curl"), "-V"]
    result = subprocess.run(cmd, text=True, capture_output=True, timeout=20)
    return result.returncode, (result.stdout + "\n" + result.stderr).strip()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--arch", required=True, choices=tuple(DATA))
    ap.add_argument("--qemu", help="override QEMU user-mode executable")
    ap.add_argument("--fixture-store",
                    help="verified local CAS root containing approved curl/libcurl/model fixtures")
    args = ap.parse_args()
    conf = DATA[args.arch]
    qemu = args.qemu or conf["qemu"]
    store = ContentStore(args.fixture_store) if args.fixture_store else None
    base = "https://bin.entware.net/" + conf["feed"] + "/"
    feed = fetch(base + "Packages.gz")
    index = package_index(feed, args.arch)
    closure = dependency_closure(index)
    print("feed_index_sha256=" + sha256(feed))
    print("dependency_closure=" + ",".join(closure), flush=True)
    packages = {}
    for name in closure:
        item = index[name]
        pin = conf.get(name)
        packages[name] = acquire_package(name, item, base, conf, store)
        suffix = " local_source=local-cas" if store is not None and pin else ""
        print("package=" + name + " version=" + item.get("Version", "?")
              + " sha256=" + item["SHA256sum"] + suffix, flush=True)
    model = acquire_model(args.arch, conf, packages["libcurl"], store)
    if store is not None:
        print("model_sha256=" + sha256(model) + " local_source=local-cas", flush=True)
    with tempfile.TemporaryDirectory(prefix="entware-qemu-curl-") as temp:
        root = Path(temp)
        for name in closure:
            extract_package(packages[name], root)
        expected = {
            "baseline": (True, False),
            "baseline_eager": (True, True),
            "skew": (args.arch == "mipsel-3.4", False),
            "skew_eager": (False, True),
            "recovered": (True, False),
            "recovered_eager": (True, True),
        }
        observations = {}
        for stage in expected:
            if stage == "skew":
                extract_package(model, root)
            elif stage == "recovered":
                extract_package(packages["libcurl"], root)
            should_pass, eager = expected[stage]
            code, output = execute(qemu, root, eager=eager)
            correct = ((code == 0 and "libcurl/8.23" in output)
                       if should_pass else
                       (code != 0 and "curl_multi_get_offt" in output))
            observations[stage] = {"rc": code, "status": "PASS" if correct else "FAIL",
                                   "output_excerpt": output[:300]}
            print(stage + " " + json.dumps(observations[stage]), flush=True)
        if not all(x["status"] == "PASS" for x in observations.values()):
            raise SystemExit("QEMU_USER_CURL_ACCEPTANCE_FAIL")
    print("QEMU_USER_CURL_ACCEPTANCE_PASS " + args.arch)


if __name__ == "__main__":
    main()
