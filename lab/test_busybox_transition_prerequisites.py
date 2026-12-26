"""Regression tests for historical BusyBox transition prerequisites.

All tests use mocks or synthetic fixtures; none starts QEMU or executes guest
maintainer scripts.
"""
import hashlib
import io
import json
import os
import shutil
import sys
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from lab import busybox_transition as transition
from lab import busybox_transition_gate as gate
from lab import ported_e2e
from lab.gates import Evidence


def _make_ipk(version):
    control = ("Package: busybox\nVersion: %s\nArchitecture: aarch64-3.10\n"
               "License: GPL-2.0\n" % version).encode()
    inner = io.BytesIO()
    with tarfile.open(fileobj=inner, mode='w:gz') as archive:
        info = tarfile.TarInfo('./control')
        info.size = len(control)
        archive.addfile(info, io.BytesIO(control))
    outer = io.BytesIO()
    with tarfile.open(fileobj=outer, mode='w:gz') as archive:
        data = inner.getvalue()
        info = tarfile.TarInfo('./control.tar.gz')
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    return outer.getvalue()


class PrerequisiteGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='p8g2-gate-'))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        self.fixture_a = self.tmp / 'fixture-a.ipk'
        self.fixture_b = self.tmp / 'fixture-b.ipk'
        self.fixture_a.write_bytes(b'synthetic-fixture-a')
        self.fixture_b.write_bytes(b'synthetic-fixture-b')
        self.sha_a = hashlib.sha256(self.fixture_a.read_bytes()).hexdigest()
        self.sha_b = hashlib.sha256(self.fixture_b.read_bytes()).hexdigest()
        self.size_a = self.fixture_a.stat().st_size
        self.lock = self.tmp / 'entware.lock.json'
        self.lock.write_text(json.dumps({'packages': [
            {'Package': 'busybox', 'Version': '1.37.0-6',
             'Architecture': 'aarch64-3.10'}]}))
        self.kas_preflight = self.tmp / 'kas-entware-preflight.sh'
        self.kas_preflight.write_bytes(b'#!/bin/sh\n: historical-pinned-preflight\n')
        self.guest_assets = self.tmp / 'guest-assets'
        self.guest_assets.mkdir()
        (self.guest_assets / 'nand.bin').write_bytes(b'placeholder')
        self.qemu = self.tmp / 'qemu-system-aarch64'
        self.qemu.write_bytes(b'placeholder-qemu')
        self.kwargs = dict(
            fixture_a_path=self.fixture_a, fixture_b_path=self.fixture_b,
            entware_lock_path=self.lock, kas_ref=gate.HISTORICAL_KAS_REF,
            kas_preflight_path=self.kas_preflight,
            guest_assets_dir=self.guest_assets, qemu_binary_path=self.qemu,
            python_version=(3, 8), expected_fixture_a_sha=self.sha_a,
            expected_fixture_a_size=self.size_a,
            expected_fixture_b_sha=self.sha_b)

    def test_missing_fixture_a_blocks_historical_fixture_unavailable(self):
        self.fixture_a.unlink()
        result = gate.check_prerequisites(**self.kwargs)
        self.assertFalse(result['ready'])
        self.assertEqual(result['gate_status'], 'BLOCKED')
        self.assertEqual(result['gate_reason'], 'historical_fixture_unavailable')
        evidence = Evidence()
        gate.apply_to_evidence(evidence, result)
        self.assertEqual(evidence.checks['ENTWARE_BUSYBOX_TRANSITION'],
                         {'status': 'BLOCKED', 'reason': 'historical_fixture_unavailable'})

    def test_missing_fixture_b_blocks_historical_fixture_unavailable(self):
        self.fixture_b.unlink()
        result = gate.check_prerequisites(**self.kwargs)
        self.assertEqual((result['gate_status'], result['gate_reason']),
                         ('BLOCKED', 'historical_fixture_unavailable'))

    def test_fixture_a_digest_mismatch_is_fail_integrity(self):
        self.fixture_a.write_bytes(b'wrong-fixture-a-bytes')
        result = gate.check_prerequisites(**self.kwargs)
        self.assertEqual((result['gate_status'], result['gate_reason']),
                         ('FAIL', 'native_file_digest_invalid'))
        evidence = Evidence()
        gate.apply_to_evidence(evidence, result)
        self.assertEqual(evidence.checks['ENTWARE_BUSYBOX_TRANSITION']['status'], 'FAIL')

    def test_fixture_b_digest_mismatch_is_fail_integrity(self):
        self.fixture_b.write_bytes(b'wrong-fixture-b-bytes')
        result = gate.check_prerequisites(**self.kwargs)
        self.assertEqual((result['gate_status'], result['gate_reason']),
                         ('FAIL', 'native_file_digest_invalid'))

    def test_same_version_different_content_is_rejected_and_classified(self):
        self.fixture_b.write_bytes(_make_ipk('1.38.0-3'))
        result = gate.check_prerequisites(**self.kwargs)
        self.assertEqual((result['gate_status'], result['gate_reason']),
                         ('FAIL', 'native_file_digest_invalid'))
        self.assertEqual(result['details']['fixture_b']['classification'],
                         'SAME_VERSION_DIFFERENT_CONTENT')

    def test_historical_baseline_mismatch_blocks(self):
        self.lock.write_text(json.dumps({'packages': [
            {'Package': 'busybox', 'Version': '1.38.0-5',
             'Architecture': 'aarch64-3.10'}]}))
        result = gate.check_prerequisites(**self.kwargs)
        self.assertEqual((result['gate_status'], result['gate_reason']),
                         ('BLOCKED', 'historical_baseline_unavailable'))

    def test_both_fixtures_with_missing_other_prerequisites_block(self):
        cases = [
            ('kas_preflight_path', self.tmp / 'missing-preflight.sh'),
            ('guest_assets_dir', self.tmp / 'missing-assets'),
            ('qemu_binary_path', self.tmp / 'missing-qemu'),
        ]
        for key, value in cases:
            with self.subTest(missing=key):
                kwargs = dict(self.kwargs)
                kwargs[key] = value
                result = gate.check_prerequisites(**kwargs)
                self.assertFalse(result['ready'])
                self.assertEqual((result['gate_status'], result['gate_reason']),
                                 ('BLOCKED', 'prerequisite_blocked'))

    def test_python_below_38_blocks_prerequisites(self):
        kwargs = dict(self.kwargs, python_version=(3, 7))
        result = gate.check_prerequisites(**kwargs)
        self.assertEqual((result['gate_status'], result['gate_reason']),
                         ('BLOCKED', 'prerequisite_blocked'))

    def test_all_prerequisites_ready_leaves_runtime_not_tested(self):
        result = gate.check_prerequisites(**self.kwargs)
        self.assertTrue(result['ready'])
        self.assertEqual((result['gate_status'], result['gate_reason']),
                         ('NOT_TESTED', 'unattempted'))
        evidence = Evidence()
        gate.apply_to_evidence(evidence, result)
        self.assertEqual(evidence.checks['ENTWARE_BUSYBOX_TRANSITION']['status'],
                         'NOT_TESTED')

    def test_cas_lookup_uses_exact_sha_and_readback(self):
        from lab.content_store import ContentStore
        cas = ContentStore(self.tmp / 'cas')
        cas.put_file(self.fixture_a, self.sha_a, self.size_a)
        cas.put_file(self.fixture_b, self.sha_b)
        kwargs = dict(self.kwargs, fixture_a_path=None, fixture_b_path=None,
                      cas_root=cas.root)
        result = gate.check_prerequisites(**kwargs)
        self.assertTrue(result['ready'])
        self.assertTrue(cas.inspect(self.sha_a, self.size_a)['ok'])
        self.assertTrue(cas.inspect(self.sha_b)['ok'])

    def test_early_gate_prevents_qemu_start(self):
        report = self.tmp / 'report'
        private = self.tmp / 'private'
        argv = [
            'ported_e2e.py', '--emulator-root', str(self.tmp),
            '--nand-dir', str(self.tmp), '--private-dir', str(private),
            '--report-dir', str(report), '--stage', 'busybox-transition',
            '--kas-dir', str(self.tmp), '--kas-ref', gate.HISTORICAL_KAS_REF,
        ]
        with mock.patch.object(ported_e2e, 'run', side_effect=AssertionError('QEMU must not start')), \
             mock.patch.object(ported_e2e, 'provision', side_effect=AssertionError('guest must not change')), \
             mock.patch.object(sys, 'argv', argv), \
             mock.patch.dict(os.environ, {'LAB_DEPENDENCY_STORE': ''}, clear=False):
            self.assertEqual(ported_e2e.main(), 0)
        self.assertFalse(private.exists())
        gates = json.loads((report / 'gates.json').read_text())
        self.assertEqual(gates['checks']['ENTWARE_BUSYBOX_TRANSITION'],
                         {'status': 'BLOCKED', 'reason': 'historical_fixture_unavailable'})
        self.assertEqual(gates['outcome'], 'BLOCKED')

    def test_rc66_runtime_failure_is_fail_and_uses_re_diagnostic(self):
        guest = mock.Mock()
        guest.command.side_effect = [
            'busybox - 1.37.0-6', 'aarch64', '0', 'f' * 64]
        guest.execute.return_value = (66, 'PREFLIGHT_RC=2\n', '')
        evidence = Evidence()
        stream = io.StringIO()
        kas_dir = self.tmp / 'kas'
        kas_dir.mkdir()
        (kas_dir / 'kas-entware-preflight.sh').write_bytes(b'#!/bin/sh\n: marker\n')
        with mock.patch.object(transition, 'fetch_verified', return_value=b'fixture'), \
             mock.patch.object(transition, 'upload'):
            with redirect_stdout(stream):
                self.assertFalse(transition.accept(guest, kas_dir, evidence))
        self.assertIn('prerm-interruption-recovery-exit-66-preflight-rc-2',
                      stream.getvalue())
        self.assertEqual(evidence.checks['ENTWARE_BUSYBOX_TRANSITION'],
                         {'status': 'FAIL', 'reason': 'native_command_failed'})

    def test_historical_workflow_is_opt_in_and_gated(self):
        root = Path(__file__).resolve().parent.parent
        native = (root / '.github/workflows/entware-busybox-native.yml').read_text()
        ordinary = (root / '.github/workflows/ported-entware-kas.yml').read_text()
        self.assertIn('workflow_dispatch:', native)
        self.assertNotIn('pull_request:', native)
        self.assertIn('prerequisite-gate:', native)
        self.assertIn("needs: prerequisite-gate", native)
        self.assertIn("if: ${{ needs.prerequisite-gate.outputs.ready == 'true' }}", native)
        self.assertIn('stage: busybox-transition', native)
        self.assertNotIn('continue-on-error', native)
        self.assertIn('upload-artifact', native)
        self.assertIn("default: kas", ordinary)
        self.assertIn("inputs.stage || 'kas'", ordinary)


if __name__ == '__main__':
    unittest.main()
