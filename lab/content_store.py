"""Write-once SHA-256 content-addressed store for verified lab artifacts.

Objects are addressed only by the digest pinned in a committed lock file.
Existing objects are never overwritten: reuse is allowed only after a full
size/digest verification, and new bytes are accepted only when they match the
expected digest. The store never edits lock files or records new hashes.
"""
import hashlib
import os
from pathlib import Path
import re
import tempfile

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ENV_NAME = "LAB_DEPENDENCY_STORE"


class StoreIntegrityError(RuntimeError):
    """An existing store object failed verification or is not a regular file."""


def valid_sha256(value):
    return isinstance(value, str) and bool(SHA256_RE.fullmatch(value))


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class ContentStore:
    def __init__(self, root):
        self.root = Path(root)
        self.objects = self.root / "sha256"

    @classmethod
    def from_env(cls, env=None):
        source = os.environ if env is None else env
        value = source.get(ENV_NAME)
        return cls(value) if value else None

    def object_path(self, sha256):
        if not valid_sha256(sha256):
            raise ValueError("invalid SHA-256")
        return self.objects / sha256[:2] / sha256

    def inspect(self, sha256, size=None):
        path = self.object_path(sha256)
        result = {"present": False, "ok": False, "path": str(path)}
        if path.is_symlink():
            result.update(present=True, reason="symlink_rejected")
            return result
        if not path.exists():
            result["reason"] = "absent"
            return result
        result["present"] = True
        if not path.is_file():
            result["reason"] = "not_regular_file"
            return result
        actual_size = path.stat().st_size
        result["size"] = actual_size
        if size is not None and actual_size != size:
            result["reason"] = "size_mismatch"
            return result
        actual = sha256_file(path)
        result["sha256"] = actual
        if actual != sha256:
            result["reason"] = "digest_mismatch"
            return result
        result["ok"] = True
        result["reason"] = "verified"
        return result

    def _link_new_object(self, temp_path, final_path):
        try:
            os.link(temp_path, final_path)
            return True
        except FileExistsError:
            return False

    def put_bytes(self, data, sha256, size=None):
        if not valid_sha256(sha256):
            raise StoreIntegrityError("invalid expected SHA-256")
        if size is not None and len(data) != size:
            raise StoreIntegrityError("object size does not match pinned size")
        actual = sha256_bytes(data)
        if actual != sha256:
            raise StoreIntegrityError("object digest does not match pinned SHA-256")
        final = self.object_path(sha256)
        if final.is_symlink():
            raise StoreIntegrityError("store object symlink rejected")
        if final.exists():
            state = self.inspect(sha256, size)
            if not state["ok"]:
                raise StoreIntegrityError("existing store object failed verification: " + state["reason"])
            return final
        final.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, temp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(final.parent))
        temp_path = Path(temp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temp_path, 0o444)
            if not self._link_new_object(temp_path, final):
                if final.is_symlink():
                    raise StoreIntegrityError("store object symlink rejected")
                state = self.inspect(sha256, size)
                if not state["ok"]:
                    raise StoreIntegrityError("existing store object failed verification: " + state["reason"])
        finally:
            try:
                temp_path.unlink()
            except FileNotFoundError:
                pass
        return final

    def put_file(self, source, sha256, size=None):
        source = Path(source)
        if source.is_symlink() or not source.is_file():
            raise StoreIntegrityError("source must be a regular file")
        actual_size = source.stat().st_size
        if size is not None and actual_size != size:
            raise StoreIntegrityError("source size does not match pinned size")
        if sha256_file(source) != sha256:
            raise StoreIntegrityError("source digest does not match pinned SHA-256")
        final = self.object_path(sha256)
        if final.is_symlink():
            raise StoreIntegrityError("store object symlink rejected")
        if final.exists():
            state = self.inspect(sha256, size)
            if not state["ok"]:
                raise StoreIntegrityError("existing store object failed verification: " + state["reason"])
            return final
        final.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, temp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(final.parent))
        temp_path = Path(temp_name)
        try:
            digest = hashlib.sha256()
            with source.open("rb") as reader, os.fdopen(fd, "wb") as writer:
                for chunk in iter(lambda: reader.read(1024 * 1024), b""):
                    digest.update(chunk)
                    writer.write(chunk)
                writer.flush()
                os.fsync(writer.fileno())
            if digest.hexdigest() != sha256:
                raise StoreIntegrityError("source digest does not match pinned SHA-256")
            os.chmod(temp_path, 0o444)
            if not self._link_new_object(temp_path, final):
                if final.is_symlink():
                    raise StoreIntegrityError("store object symlink rejected")
                state = self.inspect(sha256, size)
                if not state["ok"]:
                    raise StoreIntegrityError("existing store object failed verification: " + state["reason"])
        finally:
            try:
                temp_path.unlink()
            except FileNotFoundError:
                pass
        return final

    def restore(self, sha256, destination, size=None):
        state = self.inspect(sha256, size)
        if not state["present"]:
            return False
        if not state["ok"]:
            raise StoreIntegrityError("store object failed verification: " + state["reason"])
        source = Path(state["path"])
        destination = Path(destination)
        if destination.is_symlink():
            raise StoreIntegrityError("destination symlink rejected")
        if destination.exists():
            raise StoreIntegrityError("destination already exists")
        destination.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(prefix=".restore-", dir=str(destination.parent))
        temp_path = Path(temp_name)
        try:
            digest = hashlib.sha256()
            with source.open("rb") as reader, os.fdopen(fd, "wb") as writer:
                for chunk in iter(lambda: reader.read(1024 * 1024), b""):
                    digest.update(chunk)
                    writer.write(chunk)
                writer.flush()
                os.fsync(writer.fileno())
            if digest.hexdigest() != sha256:
                raise StoreIntegrityError("store object changed during restore")
            os.chmod(temp_path, 0o600)
            os.replace(str(temp_path), str(destination))
        finally:
            try:
                temp_path.unlink()
            except FileNotFoundError:
                pass
        return True
