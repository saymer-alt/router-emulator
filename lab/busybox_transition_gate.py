"""Fail-closed prerequisite gate for the historical native BusyBox transition.

This module evaluates whether the exact historical research prerequisites are
present before any QEMU process starts. It never downloads fixtures, changes
pins, modifies CAS objects, or executes guest maintainer scripts. Status and
reason labels come from lab.gates.Evidence.
"""
import argparse
import hashlib
import io
import json
import sys
import tarfile
from pathlib import Path

from lab.busybox_transition import PACKAGE_SHA, VERSION_NEW, VERSION_OLD
from lab.content_store import ContentStore
from lab.gates import Evidence


CHECK_NAME = 'ENTWARE_BUSYBOX_TRANSITION'
FIXTURE_A_SHA = '881b06cecc1c8c6b4a0658d551c2230034ea0a21354fab89ddbce744f3d51e24'
FIXTURE_A_SIZE = 332233
FIXTURE_B_SHA = PACKAGE_SHA
HISTORICAL_KAS_REF = 'ca63bad7c3971d24fb674e8e44ccc3b4f570b106'
DEFAULT_ARCH = 'aarch64-3.10'

BLOCKED_FIXTURE = 'historical_fixture_unavailable'
BLOCKED_BASELINE = 'historical_baseline_unavailable'
BLOCKED_OTHER = 'prerequisite_blocked'
FAIL_INTEGRITY = 'native_file_digest_invalid'


def _strip_dot_slash(name):
    return name[2:] if name.startswith('./') else name


def _parse_control(raw):
    """Return fixed package metadata from a gzip-wrapped IPK tar, or {}.

    The bytes are read in memory only; no archive member is extracted to disk
    and no maintainer script is executed.
    """
    if not raw or len(raw) > 2_000_000:
        return {}
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:*') as outer:
            compressed = next(
                (outer.extractfile(m).read() for m in outer.getmembers()
                 if m.isfile() and _strip_dot_slash(m.name) == 'control.tar.gz'),
                None)
        if compressed is None:
            return {}
        with tarfile.open(fileobj=io.BytesIO(compressed), mode='r:gz') as ctrl:
            control = next(
                (ctrl.extractfile(m).read() for m in ctrl.getmembers()
                 if m.isfile() and _strip_dot_slash(m.name) == 'control'),
                b'')
        fields = {}
        for line in control.decode('utf-8', 'replace').splitlines():
            if ':' in line:
                key, value = line.split(':', 1)
                if key in ('Package', 'Version', 'Architecture', 'License'):
                    fields[key] = value.strip()
        return fields
    except (OSError, tarfile.TarError, EOFError, ValueError):
        return {}


def _metadata_classification(raw, expected_version, expected_arch):
    meta = _parse_control(raw)
    if (meta.get('Package') == 'busybox'
            and meta.get('Version') == expected_version
            and meta.get('Architecture') == expected_arch):
        return 'SAME_VERSION_DIFFERENT_CONTENT', meta
    return 'FIXTURE_DIGEST_MISMATCH', meta


def _read_fixture(kind, explicit_path, cas_root, expected_sha,
                  expected_size, expected_version, expected_arch):
    path = None
    raw = None
    if explicit_path is not None:
        path = Path(explicit_path)
        if not path.exists():
            return {'state': 'missing', 'kind': kind, 'path': str(path)}
        if path.is_symlink() or not path.is_file():
            return {'state': 'integrity_failure', 'kind': kind,
                    'path': str(path), 'classification': 'NOT_REGULAR_FILE'}
        raw = path.read_bytes()
    else:
        if not cas_root:
            return {'state': 'missing', 'kind': kind, 'path': None,
                    'classification': 'CAS_NOT_CONFIGURED'}
        store = ContentStore(cas_root)
        state = store.inspect(expected_sha, expected_size)
        path = Path(state['path'])
        if not state['present']:
            return {'state': 'missing', 'kind': kind, 'path': str(path)}
        if not state['ok']:
            return {'state': 'integrity_failure', 'kind': kind,
                    'path': str(path), 'classification': state['reason']}
        raw = path.read_bytes()

    actual_sha = hashlib.sha256(raw).hexdigest()
    actual_size = len(raw)
    if (actual_size == 0
            or (expected_size is not None and actual_size != expected_size)
            or actual_sha != expected_sha):
        classification, meta = _metadata_classification(
            raw, expected_version, expected_arch)
        return {'state': 'integrity_failure', 'kind': kind, 'path': str(path),
                'actual_sha256': actual_sha, 'actual_size': actual_size,
                'expected_sha256': expected_sha, 'expected_size': expected_size,
                'classification': classification, 'metadata': meta}
    return {'state': 'ok', 'kind': kind, 'path': str(path),
            'size': actual_size, 'sha256': actual_sha}


def _baseline_state(path, expected_version, expected_arch):
    if not path:
        return {'ok': False, 'detail': 'entware lock path absent'}
    lock = Path(path)
    if not lock.is_file():
        return {'ok': False, 'detail': 'entware lock file absent'}
    try:
        data = json.loads(lock.read_text())
    except (OSError, ValueError):
        return {'ok': False, 'detail': 'entware lock unreadable'}
    packages = data.get('packages', []) if isinstance(data, dict) else []
    entry = next((item for item in packages if isinstance(item, dict)
                  and item.get('Package') == 'busybox'), None)
    if entry is None:
        return {'ok': False, 'detail': 'busybox package absent from lock'}
    version = entry.get('Version')
    arch = entry.get('Architecture')
    if version != expected_version or arch != expected_arch:
        return {'ok': False, 'detail': 'historical BusyBox baseline differs',
                'version': version, 'architecture': arch}
    return {'ok': True, 'version': version, 'architecture': arch}


def _file_prerequisite(path):
    if not path:
        return False
    candidate = Path(path)
    try:
        return candidate.is_file() and candidate.stat().st_size > 0
    except OSError:
        return False


def _directory_prerequisite(path):
    if not path:
        return False
    candidate = Path(path)
    try:
        return candidate.is_dir() and any(candidate.iterdir())
    except OSError:
        return False


def _result(ready, status, reason, details):
    return {'ready': ready, 'gate_status': status,
            'gate_reason': reason, 'details': details}


def check_prerequisites(*, cas_root=None, fixture_a_path=None,
                        fixture_b_path=None, entware_lock_path=None,
                        kas_ref=None, kas_preflight_path=None,
                        guest_assets_dir=None, qemu_binary_path=None,
                        python_version=None,
                        expected_fixture_a_sha=FIXTURE_A_SHA,
                        expected_fixture_a_size=FIXTURE_A_SIZE,
                        expected_fixture_b_sha=FIXTURE_B_SHA,
                        expected_version_old=VERSION_OLD,
                        expected_version_new=VERSION_NEW,
                        expected_arch=DEFAULT_ARCH):
    """Evaluate historical prerequisites without starting QEMU.

    Missing explicit historical fixtures or baseline compatibility produce
    BLOCKED with an existing gates.py reason. Digest/metadata integrity
    failures produce FAIL so they can never be hidden as BLOCKED.
    """
    details = {}
    if entware_lock_path is None:
        entware_lock_path = Path(__file__).with_name('entware.lock.json')

    fixture_a = _read_fixture(
        'fixture_a', fixture_a_path, cas_root, expected_fixture_a_sha,
        expected_fixture_a_size, expected_version_old, expected_arch)
    details['fixture_a'] = fixture_a
    if fixture_a['state'] == 'integrity_failure':
        return _result(False, 'FAIL', FAIL_INTEGRITY, details)
    if fixture_a['state'] == 'missing':
        return _result(False, 'BLOCKED', BLOCKED_FIXTURE, details)

    fixture_b = _read_fixture(
        'fixture_b', fixture_b_path, cas_root, expected_fixture_b_sha,
        None, expected_version_new, expected_arch)
    details['fixture_b'] = fixture_b
    if fixture_b['state'] == 'integrity_failure':
        return _result(False, 'FAIL', FAIL_INTEGRITY, details)
    if fixture_b['state'] == 'missing':
        return _result(False, 'BLOCKED', BLOCKED_FIXTURE, details)

    baseline = _baseline_state(entware_lock_path, expected_version_old,
                               expected_arch)
    details['historical_baseline'] = baseline
    if not baseline['ok']:
        return _result(False, 'BLOCKED', BLOCKED_BASELINE, details)

    kas = {'expected_ref': HISTORICAL_KAS_REF, 'provided_ref': kas_ref,
           'preflight_path': str(kas_preflight_path) if kas_preflight_path else None}
    details['kas_preflight'] = kas
    if kas_ref != HISTORICAL_KAS_REF:
        return _result(False, 'BLOCKED', BLOCKED_BASELINE, details)
    if not _file_prerequisite(kas_preflight_path):
        return _result(False, 'BLOCKED', BLOCKED_OTHER, details)

    guest_ok = _directory_prerequisite(guest_assets_dir)
    details['guest_assets'] = {'path': str(guest_assets_dir) if guest_assets_dir else None,
                               'available': guest_ok}
    if not guest_ok:
        return _result(False, 'BLOCKED', BLOCKED_OTHER, details)

    qemu_ok = _file_prerequisite(qemu_binary_path)
    details['qemu_binary'] = {'path': str(qemu_binary_path) if qemu_binary_path else None,
                              'available': qemu_ok}
    if not qemu_ok:
        return _result(False, 'BLOCKED', BLOCKED_OTHER, details)

    runtime_python = tuple(python_version or sys.version_info[:2])[:2]
    python_ok = runtime_python >= (3, 8)
    details['python'] = {'runtime': '.'.join(str(x) for x in runtime_python),
                         'compatible': python_ok}
    if not python_ok:
        return _result(False, 'BLOCKED', BLOCKED_OTHER, details)

    # All prerequisites are present; the actual runtime remains NOT_TESTED.
    return _result(True, 'NOT_TESTED', 'unattempted', details)


def apply_to_evidence(evidence, result):
    evidence.check(CHECK_NAME, result['gate_status'], result['gate_reason'])


def _write_result(report_dir, result):
    target = Path(report_dir)
    target.mkdir(parents=True, exist_ok=True)
    evidence = Evidence()
    apply_to_evidence(evidence, result)
    evidence.write(target)
    (target / 'prerequisite-gate.json').write_text(
        json.dumps(result, indent=2, sort_keys=True) + '\n')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo-root', default=str(Path(__file__).resolve().parent.parent))
    parser.add_argument('--cas-root')
    parser.add_argument('--fixture-a')
    parser.add_argument('--fixture-b')
    parser.add_argument('--entware-lock')
    parser.add_argument('--kas-ref', default=HISTORICAL_KAS_REF)
    parser.add_argument('--kas-preflight')
    parser.add_argument('--guest-assets-dir')
    parser.add_argument('--qemu-binary')
    parser.add_argument('--report-dir', required=True)
    parser.add_argument('--github-output')
    args = parser.parse_args(argv)

    store = ContentStore(args.cas_root) if args.cas_root else ContentStore.from_env()
    result = check_prerequisites(
        cas_root=store.root if store else None,
        fixture_a_path=args.fixture_a,
        fixture_b_path=args.fixture_b,
        entware_lock_path=args.entware_lock or (Path(args.repo_root) / 'lab' / 'entware.lock.json'),
        kas_ref=args.kas_ref,
        kas_preflight_path=args.kas_preflight,
        guest_assets_dir=args.guest_assets_dir,
        qemu_binary_path=args.qemu_binary)
    _write_result(args.report_dir, result)
    print(json.dumps({'ready': result['ready'],
                      'gate_status': result['gate_status'],
                      'gate_reason': result['gate_reason']},
                     sort_keys=True))
    if args.github_output:
        with open(args.github_output, 'a') as handle:
            handle.write('ready=%s\n' % ('true' if result['ready'] else 'false'))
            handle.write('gate_status=%s\n' % result['gate_status'])
            handle.write('gate_reason=%s\n' % result['gate_reason'])
    return 1 if result['gate_status'] == 'FAIL' else 0


if __name__ == '__main__':
    raise SystemExit(main())
