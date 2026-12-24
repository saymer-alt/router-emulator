import hashlib
import io
import json
from pathlib import Path
from contextlib import redirect_stdout
from unittest import mock
import tempfile
import unittest
import xml.etree.ElementTree as ET
from lab.kas_lifecycle import (ContractFailure, block, changed_reason,
                              netfilter_settled, plain, wait_netfilter_settled,
                              wait_services)


class LifecycleDataTests(unittest.TestCase):
    def test_proxy_and_policy_blocks_never_share_directives(self):
        config = 'interface Proxy0\n    proxy upstream 127.0.0.1 1081\n!\ninterface Proxy1\n    proxy upstream 127.0.0.1 7890\n!\nip policy bypass_wa\n    permit global Proxy1\n!\n'
        self.assertNotIn('7890', block(config, 'interface Proxy0'))
        self.assertNotIn('1081', block(config, 'interface Proxy1'))
        self.assertNotIn('Proxy0', block(config, 'ip policy bypass_wa'))
        with self.assertRaises(RuntimeError):
            block(config, 'interface Proxy2')

    def test_dependency_snapshot_is_canonical_and_digest_pinned(self):
        root = Path(__file__).parent
        lock = json.loads((root / 'kas-assets.lock.json').read_text())
        for record in lock['assets']:
            if 'fixture' in record:
                data = (root / record['fixture']).read_bytes()
                self.assertNotIn(b'\r\n', data)
                self.assertEqual(hashlib.sha256(data).hexdigest(), record['sha256'])

    def test_ansi_removed_without_inventing_doctor_success(self):
        self.assertEqual(plain('\x1b[31mFAIL: 2\x1b[0m'), 'FAIL: 2')

    def test_installer_failure_diagnostic_is_fixed_label_only(self):
        from lab.kas_lifecycle import installer_diagnostic
        out = ('[setup] Reapplying newly installed bypass hook via project Proxy0 down/up\n'
               '[setup] Project Proxy0 UP restored; verifying bypass Netfilter in self-check\n'
               '[setup] Installing watchdog...\n'
               '[WARN] Watchdog installation incomplete\n'
               '[ERROR] Cannot journal new watchdog binary. PRIVATE_TOKEN\n')
        detail = installer_diagnostic(out, 'Permission denied PRIVATE_PATH')
        self.assertIn('phase=WATCHDOG_BEGIN', detail)
        self.assertIn('error=1', detail)
        self.assertIn('error_category=WATCHDOG_LEDGER', detail)
        self.assertIn('warn_category=WATCHDOG_INCOMPLETE', detail)
        self.assertIn('stderr_category=PERMISSION', detail)
        self.assertNotIn('PRIVATE', detail)
        self.assertNotIn('Proxy0', detail)

    def test_installer_failure_diagnostic_unknown_is_not_success(self):
        from lab.kas_lifecycle import installer_diagnostic, install
        detail = installer_diagnostic('[ERROR] PRIVATE_UNKNOWN', 'PRIVATE_STDERR')
        self.assertIn('phase=UNCLASSIFIED', detail)
        self.assertIn('error=1', detail)
        self.assertIn('error_category=NONE_RECOGNIZED', detail)
        self.assertIn('stderr_category=UNCLASSIFIED', detail)
        self.assertNotIn('PRIVATE', detail)
        guest, evidence = mock.Mock(), mock.Mock()
        guest.execute.return_value = (1, '[ERROR] PRIVATE_UNKNOWN', 'PRIVATE_STDERR')
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertFalse(install(guest, None, 'revision', evidence))
        self.assertIn('KAS INSTALL FAILURE DETAIL:', output.getvalue())
        self.assertNotIn('PRIVATE', output.getvalue())
        evidence.set.assert_called_with('KAS_INSTALL', 'FAIL', 'native_installer_failed')
        guest.command.assert_not_called()

    def test_doctor_warning_categories_are_fixed(self):
        from lab.kas_lifecycle import doctor_warning_categories
        output = ('[WARN] Project proxy PRIVATE: IPv4 runtime=disabled\n'
                  '[WARN] magitrickled is running but no effective MT_ PRIVATE\n'
                  '[WARN] PRIVATE_UNKNOWN\n'
                  '[WARN] PRIVATE_UNKNOWN2\n')
        self.assertEqual(doctor_warning_categories(output),
                         'MT_RULES_ABSENT:1,PROXY_IPV4_DISABLED:1,UNCLASSIFIED:2')

    def test_doctor_requires_full_pass(self):
        from lab.kas_lifecycle import doctor
        from lab.gates import Evidence
        for code, warnings, failures, overall, expected in (
                (0, 0, 0, 'OK', 'PASS'), (1, 1, 0, 'WARN', 'BLOCKED'),
                (1, 2, 0, 'WARN', 'BLOCKED'),
                (2, 0, 1, 'FAIL', 'FAIL'), (1, 0, 0, 'missing', 'FAIL'),
                (0, 1, 0, 'OK', 'FAIL'), (0, 0, 0, 'WARN', 'FAIL')):
            class Guest:
                def execute(self, *args, **kwargs):
                    return code, ('[WARN] private-router-data\nOK: 35\nWARN: %d\nFAIL: %d\nOverall status: %s'
                                  % (warnings, failures, overall)), ''
            evidence = Evidence()
            stream = io.StringIO()
            with redirect_stdout(stream):
                result = doctor(Guest(), evidence, 'a' * 40)
            # PASS and valid WARN (BLOCKED gate) may continue independent checks;
            # FAIL or malformed output stops them.
            self.assertEqual(result, expected in ('PASS', 'BLOCKED'))
            self.assertEqual(evidence.gates['KAS_DOCTOR']['status'], expected)
            self.assertEqual(evidence.measurements.get('doctor_ok'), 35)
            self.assertEqual(evidence.measurements.get('doctor_warn'), warnings)
            self.assertEqual(evidence.measurements.get('doctor_fail'), failures)
            self.assertNotIn('private-router-data', stream.getvalue())
            # Persisting a clean PASS beside a foreign BLOCKED cannot turn green.
            evidence.check('KAS_FOREIGN_DOCTOR', expected, evidence.gates['KAS_DOCTOR']['reason'])
            for gate in evidence.gates:
                evidence.set(gate, 'PASS', 'native_command_verified')
            with tempfile.TemporaryDirectory() as temp:
                evidence.write(temp)
                self.assertEqual(json.loads((Path(temp) / 'gates.json').read_text())['outcome'], expected)

    def test_doctor_malformed_output_fails_closed(self):
        from lab.kas_lifecycle import doctor
        from lab.gates import Evidence
        for code, output in (
                (0, 'OK: 35\nFAIL: 0\nOverall status: OK'),
                (0, 'OK: 35\nWARN: 0\nOverall status: OK'),
                (0, 'OK: 35\nWARN: 0\nFAIL: 0\nOverall status: UNKNOWN'),
                (1, 'OK: 35\nWARN: 0\nFAIL: 0\nOverall status: WARN'),
                (0, 'OK: 35\nWARN: x\nFAIL: 0\nOverall status: OK'),
                (0, '')):
            class Guest:
                def execute(self, *args, **kwargs):
                    return code, output + '\nPRIVATE-MALFORMED', ''
            evidence = Evidence()
            stream = io.StringIO()
            with redirect_stdout(stream):
                result = doctor(Guest(), evidence, 'a' * 40)
            self.assertFalse(result)
            self.assertEqual(evidence.gates['KAS_DOCTOR'],
                             {'status': 'FAIL', 'reason': 'native_doctor_failed'})
            self.assertNotIn('PRIVATE', stream.getvalue())

    def test_doctor_execution_error_fails_closed(self):
        from lab.kas_lifecycle import doctor
        from lab.gates import Evidence
        for error in (RuntimeError('PRIVATE-ERROR'), TimeoutError('PRIVATE-TIMEOUT')):
            class Guest:
                def execute(self, *args, **kwargs):
                    raise error
            evidence = Evidence()
            stream = io.StringIO()
            with redirect_stdout(stream):
                result = doctor(Guest(), evidence, 'a' * 40)
            self.assertFalse(result)
            self.assertEqual(evidence.gates['KAS_DOCTOR'],
                             {'status': 'FAIL', 'reason': 'native_doctor_failed'})
            self.assertIn('KAS DOCTOR DIAGNOSTIC: execution_error', stream.getvalue())
            self.assertNotIn('PRIVATE', stream.getvalue())

    def test_teardown_rejects_leftover_lock_or_maintenance(self):
        from lab.kas_lifecycle import removal_teardown_clean

        class Guest:
            stale = False

            def execute(self, command):
                if command.startswith('test ! -e /tmp/'):
                    return int(self.stale), '', ''
                if command.startswith('grep -m1 owned-proxy'):
                    return 0, 'owned-proxy Proxy1', ''
                if ('intercept enable' in command or command.startswith(
                        ('tail -n 1', 'cat /opt/kas-uninstall-backups/'))):
                    return 0, 'fixture present', ''
                return 1, '', ''

        guest = Guest()
        self.assertTrue(removal_teardown_clean(guest, None))
        guest.stale = True
        self.assertFalse(removal_teardown_clean(guest, None))

    def test_teardown_detects_each_leftover_lock_individually(self):
        from lab.kas_lifecycle import removal_teardown_clean

        class Guest:
            command = ''

            def execute(self, command):
                if command.startswith('test ! -e /tmp/'):
                    return (1 if self.command and self.command in command else 0), '', ''
                if command.startswith('grep -m1 owned-proxy'):
                    return 0, 'owned-proxy Proxy1', ''
                if ('intercept enable' in command or command.startswith(
                        ('tail -n 1', 'cat /opt/kas-uninstall-backups/'))):
                    return 0, 'fixture present', ''
                return 1, '', ''

        guest = Guest()
        for path in ('/tmp/mihomo-lifecycle.lock.d', '/tmp/mihomo_watchdog.lock.d',
                     '/tmp/mihomo.maintenance'):
            with self.subTest(path=path):
                guest.command = path
                self.assertFalse(removal_teardown_clean(guest, None))
        guest.command = ''
        self.assertTrue(removal_teardown_clean(guest, None))

    def test_foreign_doctor_measurements_are_public_allowlisted(self):
        from lab.gates import Evidence
        evidence = Evidence()
        for name in ('foreign_doctor_ok', 'foreign_doctor_warn', 'foreign_doctor_fail'):
            evidence.measurement(name, 1)
        self.assertEqual(evidence.measurements['foreign_doctor_warn'], 1)
        with self.assertRaises(ValueError):
            evidence.measurement('foreign_doctor_private', 1)
        with self.assertRaises(ValueError):
            evidence.measurement('foreign_doctor_warn', '1')

    def test_contract_failures_carry_only_public_labels(self):
        with self.assertRaises(ValueError):
            ContractFailure('private UART detail')
        self.assertEqual(ContractFailure('foreign_proxy_changed').reason, 'foreign_proxy_changed')

    def test_wait_services_settles_transient_duplicate_before_accepting_one(self):
        from lab import kas_lifecycle as lifecycle

        class Guest:
            def __init__(self, responses):
                self.responses = list(responses)

            def execute(self, text, timeout=30):
                return self.responses.pop(0)

        guest = Guest([(0, "101 102\n103", ""), (0, "101\n103", "")])
        with mock.patch.object(lifecycle.time, "sleep"):
            wait_services(guest, timeout=10, duplicate_grace=5)
        self.assertEqual(guest.responses, [])

    def test_wait_services_persistent_duplicate_still_fails_closed(self):
        from lab import kas_lifecycle as lifecycle

        clock = [0.0]

        class Guest:
            def execute(self, text, timeout=30):
                clock[0] += 10
                return 0, "101 102\n103", ""

        with mock.patch.object(lifecycle.time, "monotonic", lambda: clock[0]), \
                mock.patch.object(lifecycle.time, "sleep"):
            with self.assertRaises(ContractFailure) as raised:
                wait_services(Guest(), timeout=100, duplicate_grace=15)
        self.assertEqual(raised.exception.reason, "native_services_duplicate")

    def test_changed_reason_localizes_the_changed_resource(self):
        state = {'files': {'/opt/etc/crontab': 'a', '/opt/etc/mihomo/config.yaml': 'a'},
                 'proxy': 'p', 'policy': 'l', 'ledger': 'd', 'netfilter': 'n', 'prerouting': 'r'}
        self.assertEqual(changed_reason(state, dict(state, files=dict(state['files'], **{'/opt/etc/crontab': 'b'}))), 'crontab_changed')
        self.assertEqual(changed_reason(state, dict(state, proxy='x')), 'proxy_changed')
        self.assertEqual(changed_reason(state, dict(state, prerouting='m')), 'netfilter_changed')
        self.assertEqual(changed_reason(state, state), 'idempotence_failed')

    def test_netfilter_settle_assertion_keeps_full_rule_contract(self):
        rules = ('-P _CUST_BYPASS_WA_ ACCEPT\n'
                 '-A _CUST_BYPASS_WA_ -j MARK --set-xmark 0x2000/0xffffffff\n'
                 '-A _CUST_BYPASS_WA_ -j CONNMARK --save-mark --mask 0xffffffff\n'
                 '-A _CUST_BYPASS_WA_ -j RETURN\n')
        link = ['-A PREROUTING -m mark --mark 0x0/0xffffffff -j _CUST_BYPASS_WA_']
        self.assertTrue(netfilter_settled(rules, link))
        self.assertFalse(netfilter_settled(rules.replace('-A _CUST_BYPASS_WA_ -j RETURN\n', ''), link))
        self.assertFalse(netfilter_settled(rules, link * 2))
        self.assertFalse(netfilter_settled(rules, ['-A PREROUTING -m mark --mark 0x1/0xffffffff -j _CUST_BYPASS_WA_']))
        self.assertFalse(netfilter_settled('', link))

    def test_iptables_failure_categories_never_expose_private_stderr(self):
        from lab.kas_lifecycle import classify_iptables_error, read_iptables_diagnostic

        self.assertEqual(classify_iptables_error(1, 'iptables: No chain/target/match by that name'), 'CHAIN_MISSING')
        self.assertEqual(classify_iptables_error(4, 'Another app is currently holding the xtables lock'), 'XTABLES_LOCK')
        self.assertEqual(classify_iptables_error(1, 'Resource temporarily unavailable'), 'XTABLES_LOCK')
        self.assertEqual(classify_iptables_error(1, 'secret-host.example invalid'), 'COMMAND_NONZERO')
        self.assertIsNone(classify_iptables_error(0, ''))

        class Guest:
            def __init__(self, result=None, exception=None):
                self.result, self.exception = result, exception
            def execute(self, command, timeout=30):
                if self.exception:
                    raise self.exception
                return self.result

        self.assertEqual(read_iptables_diagnostic(Guest((1, '', 'No chain/target/match by that name')),
                                                   'iptables -t mangle -S chain'), (None, 'CHAIN_MISSING'))
        self.assertEqual(read_iptables_diagnostic(Guest(exception=TimeoutError('private-host')),
                                                   'iptables -t mangle -S chain'), (None, 'TIMEOUT'))
        self.assertEqual(read_iptables_diagnostic(Guest(exception=EOFError('private-host')),
                                                   'iptables -t mangle -S chain'), (None, 'SSH_ERROR'))

    def test_failed_probe_prints_only_fixed_categories_and_never_stderr(self):
        import contextlib
        import io
        from lab import kas_lifecycle as lifecycle

        secret = 'PRIVATE_ROUTER_123'
        class Guest:
            def execute(self, text, timeout=30):
                return 1, '', 'iptables: No chain/target/match by that name; ' + secret

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            with self.assertRaises(ContractFailure):
                lifecycle.wait_netfilter_settled(Guest(), budget=0)
        log = buffer.getvalue()
        self.assertIn('CHAIN_CHAIN_MISSING:1', log)
        self.assertNotIn(secret, log)
        self.assertNotIn('iptables:', log)

    def test_prerouting_probe_classified_separately_from_chain(self):
        import contextlib
        import io
        from lab import kas_lifecycle as lifecycle

        class Guest:
            def execute(self, text, timeout=30):
                if text.endswith('PREROUTING'):
                    return 1, '', 'Could not get lock /run/xtables.lock'
                return 0, '-P _CUST_BYPASS_WA_ ACCEPT', ''

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            with self.assertRaises(ContractFailure):
                lifecycle.wait_netfilter_settled(Guest(), budget=0)
        self.assertIn('PREROUTING_XTABLES_LOCK:1', buffer.getvalue())

    def test_settle_loop_retries_failed_probes_within_budget(self):
        import lab.kas_lifecycle as lifecycle

        class FlakyGuest:
            """Two failed probes (xtables lock / channel error), then settled."""

            def __init__(self):
                self.failures = 2

            def execute(self, text, timeout=30, input_data=None):
                if self.failures > 0:
                    self.failures -= 1
                    return 1, '', 'Another app is currently holding the xtables lock'
                if text.endswith('_CUST_BYPASS_WA_'):
                    return (0, '-P _CUST_BYPASS_WA_ ACCEPT\n'
                            '-A _CUST_BYPASS_WA_ -j MARK --set-xmark 0x2000/0xffffffff\n'
                            '-A _CUST_BYPASS_WA_ -j CONNMARK --save-mark --mask 0xffffffff\n'
                            '-A _CUST_BYPASS_WA_ -j RETURN\n', '')
                return (0, '-P PREROUTING ACCEPT\n'
                        '-A PREROUTING -m mark --mark 0x0/0xffffffff -j _CUST_BYPASS_WA_\n', '')

        original_sleep = lifecycle.time.sleep
        lifecycle.time.sleep = lambda seconds: None
        try:
            rules, links = wait_netfilter_settled(FlakyGuest())
        finally:
            lifecycle.time.sleep = original_sleep
        self.assertTrue(netfilter_settled(rules, links))

    def test_settle_success_reports_recovered_failure_categories_without_stderr(self):
        import contextlib
        import io
        from lab import kas_lifecycle as lifecycle

        class RecoveredGuest:
            def __init__(self):
                self.attempt = 0

            def execute(self, text, timeout=30):
                if text.endswith('_CUST_BYPASS_WA_'):
                    self.attempt += 1
                    if self.attempt == 1:
                        return (1, '', 'iptables: No chain/target/match by that name; PRIVATE_ROUTER')
                    return (0, '-P _CUST_BYPASS_WA_ ACCEPT\n'
                            '-A _CUST_BYPASS_WA_ -j MARK --set-xmark 0x2000/0xffffffff\n'
                            '-A _CUST_BYPASS_WA_ -j CONNMARK --save-mark\n'
                            '-A _CUST_BYPASS_WA_ -j RETURN\n', '')
                return (0, '-P PREROUTING ACCEPT\n'
                        '-A PREROUTING -m mark --mark 0x0 -j _CUST_BYPASS_WA_\n', '')

        captured = io.StringIO()
        original_sleep = lifecycle.time.sleep
        lifecycle.time.sleep = lambda seconds: None
        try:
            with contextlib.redirect_stdout(captured):
                rules, links = lifecycle.wait_netfilter_settled(RecoveredGuest())
        finally:
            lifecycle.time.sleep = original_sleep
        self.assertTrue(netfilter_settled(rules, links))
        self.assertIn('KAS SETTLE RECOVERED:', captured.getvalue())
        self.assertIn('CHAIN_CHAIN_MISSING:1', captured.getvalue())
        self.assertNotIn('PRIVATE_ROUTER', captured.getvalue())

    def test_settle_clean_success_does_not_emit_failure_record(self):
        import contextlib
        import io
        from lab import kas_lifecycle as lifecycle

        class CleanGuest:
            def execute(self, text, timeout=30):
                if text.endswith('_CUST_BYPASS_WA_'):
                    return (0, '-P _CUST_BYPASS_WA_ ACCEPT\n'
                            '-A _CUST_BYPASS_WA_ -j MARK --set-xmark 0x2000/0xffffffff\n'
                            '-A _CUST_BYPASS_WA_ -j CONNMARK --save-mark\n'
                            '-A _CUST_BYPASS_WA_ -j RETURN\n', '')
                return (0, '-P PREROUTING ACCEPT\n'
                        '-A PREROUTING -m mark --mark 0x0 -j _CUST_BYPASS_WA_\n', '')

        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            rules, links = lifecycle.wait_netfilter_settled(CleanGuest())
        self.assertTrue(netfilter_settled(rules, links))
        self.assertEqual(captured.getvalue(), '')

    def test_settle_loop_fails_closed_when_probes_never_succeed(self):
        import lab.kas_lifecycle as lifecycle

        class DeadGuest:
            def execute(self, text, timeout=30, input_data=None):
                return 1, '', 'iptables: No chain/target/match by that name.'

        original_sleep = lifecycle.time.sleep
        lifecycle.time.sleep = lambda seconds: None
        try:
            with self.assertRaises(ContractFailure) as raised:
                wait_netfilter_settled(DeadGuest(), budget=0)
        finally:
            lifecycle.time.sleep = original_sleep
        self.assertEqual(raised.exception.reason, 'native_rules_not_ready')

    def test_settle_loop_fails_closed_on_never_settling_content(self):
        import lab.kas_lifecycle as lifecycle

        class HalfReadyGuest:
            def execute(self, text, timeout=30, input_data=None):
                if text.endswith('_CUST_BYPASS_WA_'):
                    return 0, '-P _CUST_BYPASS_WA_ ACCEPT\n', ''  # missing rules
                return 0, '-P PREROUTING ACCEPT\n', ''

        original_sleep = lifecycle.time.sleep
        lifecycle.time.sleep = lambda seconds: None
        try:
            with self.assertRaises(ContractFailure) as raised:
                wait_netfilter_settled(HalfReadyGuest(), budget=0)
        finally:
            lifecycle.time.sleep = original_sleep
        self.assertEqual(raised.exception.reason, 'native_rules_not_ready')


    def test_iptables_probes_share_a_single_outer_deadline(self):
        """A second probe must receive only the budget left after the first."""
        import lab.kas_lifecycle as lifecycle

        clock = [100.0]
        rules = ('-P _CUST_BYPASS_WA_ ACCEPT\n'
                 '-A _CUST_BYPASS_WA_ -j MARK --set-xmark 0x2000/0xffffffff\n'
                 '-A _CUST_BYPASS_WA_ -j CONNMARK --save-mark\n'
                 '-A _CUST_BYPASS_WA_ -j RETURN\n')

        class Guest:
            def __init__(self):
                self.timeouts = []

            def execute(self, command, timeout=30):
                self.timeouts.append(timeout)
                if command.endswith('_CUST_BYPASS_WA_'):
                    clock[0] += 7.25
                    return 0, rules, ''
                return (0, '-P PREROUTING ACCEPT\n'
                        '-A PREROUTING -m mark --mark 0x0 -j _CUST_BYPASS_WA_\n', '')

        guest = Guest()
        with mock.patch.object(lifecycle.time, 'monotonic', side_effect=lambda: clock[0]):
            observed_rules, observed_links = lifecycle.wait_netfilter_settled(guest, budget=10)
        self.assertTrue(netfilter_settled(observed_rules, observed_links))
        self.assertEqual(len(guest.timeouts), 2)
        self.assertAlmostEqual(guest.timeouts[0], 10.0)
        self.assertAlmostEqual(guest.timeouts[1], 2.75)

    def test_expired_deadline_prevents_second_ssh_probe_and_fails_closed(self):
        """Never claim settled rules from a partial chain-only read."""
        import lab.kas_lifecycle as lifecycle

        clock = [5.0]
        class Guest:
            def __init__(self):
                self.calls = []

            def execute(self, command, timeout=30):
                self.calls.append((command, timeout))
                clock[0] += 4.0
                return 0, '-P _CUST_BYPASS_WA_ ACCEPT\n', ''

        guest = Guest()
        output = io.StringIO()
        with mock.patch.object(lifecycle.time, 'monotonic', side_effect=lambda: clock[0]), \
             redirect_stdout(output):
            with self.assertRaises(ContractFailure) as result:
                lifecycle.wait_netfilter_settled(guest, budget=3)
        self.assertEqual(result.exception.reason, 'native_rules_not_ready')
        self.assertEqual(len(guest.calls), 1)
        self.assertAlmostEqual(guest.calls[0][1], 3.0)
        self.assertIn('PREROUTING_TIMEOUT:1', output.getvalue())
        self.assertNotIn('-P _CUST_BYPASS_WA_', output.getvalue())

    def test_retry_sleep_never_exceeds_remaining_deadline(self):
        import lab.kas_lifecycle as lifecycle

        clock = [10.0]
        sleeps = []

        class Guest:
            def execute(self, command, timeout=30):
                return 1, '', 'private-host: No chain/target/match by that name'

        def advance(seconds):
            sleeps.append(seconds)
            clock[0] += seconds

        with mock.patch.object(lifecycle.time, 'monotonic', side_effect=lambda: clock[0]), \
             mock.patch.object(lifecycle.time, 'sleep', side_effect=advance), \
             redirect_stdout(io.StringIO()):
            with self.assertRaises(ContractFailure):
                lifecycle.wait_netfilter_settled(Guest(), budget=1.5)
        self.assertEqual(sleeps, [1.5])



class _UninstallGuest:
    """Records phase traffic; per-command scripted returns/raises."""

    def __init__(self, command_plan=None, execute_plan=None):
        self.commands = []
        self.executes = []
        self.command_plan = command_plan or {}
        self.execute_plan = execute_plan or {}

    def command(self, text, timeout=30, input_data=None):
        self.commands.append(text)
        result = self.command_plan.get(text)
        if isinstance(result, Exception):
            raise result
        return result if result is not None else ''

    def execute(self, text, timeout=30, input_data=None, on_stdout=None):
        self.executes.append(text)
        result = self.execute_plan.get(text)
        if isinstance(result, Exception):
            raise result
        return result if result is not None else (0, '', '')


class UninstallPhaseTests(unittest.TestCase):
    """The uninstall phase must distinguish three candidate states honestly:
    absent component -> BLOCKED (not applicable), delivered-but-broken -> FAIL,
    delivered and gated -> existing snapshot/transaction gate semantics."""

    CHECK = 'sh /opt/lab/uninstall.sh --check'
    LOCK = json.loads(Path(__file__).with_name('kas-assets.lock.json').read_text())

    def test_absent_uninstall_sh_is_blocked_not_applicable(self):
        import lab.kas_lifecycle as lifecycle
        from lab.gates import Evidence

        mirror = type('Mirror', (), {'sources': {'install.sh': b'#!/bin/sh\n'}})()
        guest = _UninstallGuest()
        evidence = Evidence()
        for name in evidence.gates:
            evidence.set(name, 'PASS', 'native_command_verified')
        self.assertTrue(lifecycle.uninstall(guest, mirror, evidence, None, 'f' * 40))
        self.assertEqual(guest.commands, [])  # the phase never touched the guest
        self.assertEqual(evidence.gates['KAS_UNINSTALL'],
                         {'status': 'BLOCKED', 'reason': 'uninstall_not_delivered'})
        self.assertEqual(evidence.checks['KAS_UNINSTALL_GUARD'],
                         {'status': 'BLOCKED', 'reason': 'uninstall_not_delivered'})
        with tempfile.TemporaryDirectory() as directory:
            evidence.write(directory)
            report = json.loads((Path(directory) / 'gates.json').read_text())
            self.assertEqual(report['outcome'], 'BLOCKED')  # never a PASS
            root = ET.parse(Path(directory) / 'junit.xml').getroot()
            self.assertEqual(len(root.findall('testcase/failure')), 0)
            # exactly the blocked gate and its guard check, nothing else:
            self.assertEqual(len(root.findall('testcase/skipped')), 2)

    def test_reviewed_but_broken_uninstall_sh_fails_closed(self):
        import lab.kas_lifecycle as lifecycle
        from lab.gates import Evidence
        from unittest import mock

        mirror = type('Mirror', (), {'sources': {'install.sh': b'#!/bin/sh\n',
                                                 'uninstall.sh': b'#!/bin/sh\nexit 1\n'}})()
        guest = _UninstallGuest(command_plan={self.CHECK: RuntimeError('guest probe returned nonzero')})
        evidence = Evidence()
        with mock.patch.object(lifecycle, 'contract', return_value={}), \
             mock.patch.object(lifecycle.hashlib, 'sha256') as sha256:
            sha256.return_value.hexdigest.return_value = self.LOCK['uninstall_no_remove_sha256']
            self.assertFalse(lifecycle.uninstall(guest, mirror, evidence, None, 'f' * 40))
        self.assertEqual(evidence.gates['KAS_UNINSTALL'],
                         {'status': 'FAIL', 'reason': 'execution_failed'})

    def test_unknown_uninstall_never_reaches_guest(self):
        import lab.kas_lifecycle as lifecycle
        from lab.gates import Evidence
        mirror = type('Mirror', (), {'sources': {'install.sh': b'#!/bin/sh\n',
                                                 'uninstall.sh': b'#!/bin/sh\n# synthetic candidate script\n'}})()
        guest = _UninstallGuest()
        evidence = Evidence()
        self.assertFalse(lifecycle.uninstall(guest, mirror, evidence, None, 'f' * 40))
        self.assertEqual((guest.commands, guest.executes), ([], []))
        self.assertEqual(evidence.gates['KAS_UNINSTALL'],
                         {'status': 'BLOCKED', 'reason': 'uninstall_candidate_unreviewed'})

    def test_reviewed_baseline_and_inventory_candidate_preserve_normal_and_foreign(self):
        import lab.kas_lifecycle as lifecycle
        from lab.gates import Evidence
        from unittest import mock

        mirror = type('Mirror', (), {'sources': {
            'uninstall.sh': b'synthetic fixture',
            'uninstall-snapshot.sh': b'unreviewed sibling fixture',
        }})()
        guard_commands = ['sh /opt/lab/uninstall.sh --remove', 'sh /opt/lab/uninstall.sh --purge']
        for key in ('uninstall_no_remove_sha256', 'uninstall_inventory_s28_sha256',
                    'uninstall_inventory_mt_arch_sha256'):
            for foreign in (None, {'proxy': 'fixture', 'cron': 'fixture'}):
                for change_state in (False, True):
                    with self.subTest(key=key, foreign=foreign, change_state=change_state):
                        guest = _UninstallGuest(execute_plan={
                            **{command: (3, '', '[BLOCKED]') for command in guard_commands},
                            'sh /opt/lab/uninstall-snapshot.sh --check': (0, '', ''),
                        })
                        evidence = Evidence()
                        states = [{}, {'changed': True}, {}] if change_state else [{}, {}, {}]
                        with mock.patch.object(lifecycle, 'contract', side_effect=states), \
                             mock.patch.object(lifecycle.hashlib, 'sha256') as sha256:
                            sha256.return_value.hexdigest.return_value = self.LOCK[key]
                            result = lifecycle.uninstall(guest, mirror, evidence, foreign, 'f' * 40)
                        self.assertEqual(result, not change_state)
                        self.assertEqual([command for command in guest.executes if command in guard_commands],
                                         guard_commands[:1] if change_state else guard_commands)
                        self.assertFalse(any('uninstall-snapshot' in command
                                             for command in guest.commands + guest.executes))

    def _transactional_guest(self):
        guest = _UninstallGuest(execute_plan={
            'sh /opt/lab/uninstall-snapshot.sh --check': (0, '', ''),
            'sh /opt/lab/uninstall-snapshot.sh --create': (
                0, 'snapshot created: /opt/kas-uninstall-backups/test', ''),
            'sh /opt/lab/uninstall-snapshot-verify.sh test': (0, '', ''),
            'sh /opt/lab/uninstall-transaction-gate.sh --check test': (0, '', ''),
            'sh /opt/lab/uninstall-transaction.sh --prepare test': (0, '', ''),
        })
        return guest

    def _run_transactional_uninstall(self, guest, doctor_result, wan_guard_result=True):
        import lab.kas_lifecycle as lifecycle
        from lab.gates import Evidence
        from unittest import mock
        evidence = Evidence()
        mirror = type('Mirror', (), {'sources': {
            'install.sh': b'#!/bin/sh\n', 'uninstall.sh': b'synthetic transactional'}})()
        stream = io.StringIO()
        removals = []
        check, plan = 'sh /opt/lab/uninstall.sh --check', 'sh /opt/lab/uninstall.sh --plan'
        remove = 'sh /opt/lab/uninstall.sh --remove'
        guest.execute_plan.update({
            plan: (0, '', ''),
            remove: (0, '[PASS] KAS removal transaction complete\n', ''),
        })
        original_execute = guest.execute

        def execute(text, timeout=30, input_data=None, on_stdout=None):
            if text == remove:
                removals.append(text)
                if len(removals) == 2:
                    return 0, 'already fully removed\n', ''
            return original_execute(text, timeout=timeout, input_data=input_data,
                                    on_stdout=on_stdout)

        guest.execute = execute

        def warning_doctor(guest_arg, evidence_arg, revision):
            if doctor_result == 'BLOCKED':
                evidence_arg.set('KAS_DOCTOR', 'BLOCKED', 'doctor_warning')
                evidence_arg.measurement('doctor_warn', 1)
                return True
            evidence_arg.set('KAS_DOCTOR', 'FAIL', 'native_doctor_failed')
            return False

        real_loads = json.loads

        def loads(text):
            data = real_loads(text)
            if isinstance(data, dict) and 'uninstall_no_remove_sha256' in data:
                data = dict(data, uninstall_no_remove_sha256='f' * 64,
                            uninstall_inventory_s28_sha256='e' * 64,
                            uninstall_inventory_mt_arch_sha256='d' * 64,
                            uninstall_transactional_sha256=['c' * 64])
            return data

        with mock.patch.object(lifecycle, 'contract', return_value={}), \
             mock.patch.object(lifecycle.hashlib, 'sha256') as sha256, \
             mock.patch.object(lifecycle, 'removal_teardown_clean', return_value=True), \
             mock.patch.object(lifecycle, 'install', return_value=True), \
             mock.patch.object(lifecycle, 'wan_guard', return_value=wan_guard_result), \
             mock.patch.object(lifecycle, 'doctor', side_effect=warning_doctor) as doctor_mock, \
             mock.patch('json.loads', side_effect=loads), \
             redirect_stdout(stream):
            sha256.return_value.hexdigest.return_value = 'c' * 64
            result = lifecycle.uninstall(guest, mirror, evidence, None, 'f' * 40)
        return result, evidence, stream.getvalue(), doctor_mock, removals

    def test_post_reinstall_doctor_warning_completes_with_blocked_gate(self):
        guest = self._transactional_guest()
        result, evidence, out, doctor_mock, removals = self._run_transactional_uninstall(guest, 'BLOCKED')
        self.assertTrue(result)
        doctor_mock.assert_called_once()
        self.assertEqual(evidence.gates['KAS_DOCTOR'],
                         {'status': 'BLOCKED', 'reason': 'doctor_warning'})
        self.assertEqual(evidence.gates['KAS_UNINSTALL'],
                         {'status': 'PASS', 'reason': 'native_uninstall_passed'})
        self.assertEqual(evidence.measurements['doctor_warn'], 1)
        self.assertIn('clean reinstall completed; Doctor BLOCKED', out)
        self.assertNotIn('Doctor passed', out)
        self.assertEqual(len(removals), 2)

    def test_post_reinstall_doctor_failure_is_not_hidden(self):
        guest = self._transactional_guest()
        result, evidence, out, doctor_mock, _ = self._run_transactional_uninstall(guest, 'FAIL')
        self.assertFalse(result)
        self.assertEqual(evidence.gates['KAS_UNINSTALL'],
                         {'status': 'FAIL', 'reason': 'native_doctor_failed'})
        self.assertIn('removal and reinstall completed; Doctor FAIL', out)
        self.assertNotIn('Doctor passed', out)

    def test_post_reinstall_wan_guard_blocks_before_doctor(self):
        guest = self._transactional_guest()
        result, evidence, out, doctor_mock, _ = self._run_transactional_uninstall(
            guest, 'BLOCKED', wan_guard_result=False)
        self.assertFalse(result)
        doctor_mock.assert_not_called()
        self.assertEqual(evidence.gates['KAS_UNINSTALL'],
                         {'status': 'BLOCKED', 'reason': 'execution_failed'})
        self.assertNotIn('Doctor passed', out)

    def test_foreign_profile_fail_not_masked_by_blocked(self):
        import lab.kas_lifecycle as lifecycle
        import sys
        from lab.gates import Evidence
        from types import SimpleNamespace
        from unittest import mock

        cases = (
            ('doctor_fail_uninstall_blocked', 'FAIL', 'native_doctor_failed',
             'BLOCKED', 'doctor_warning', 0, 'FAIL', 'native_doctor_failed'),
            ('doctor_blocked_uninstall_fail', 'BLOCKED', 'doctor_warning',
             'FAIL', 'native_uninstall_failed', 0, 'FAIL', 'native_uninstall_failed'),
            ('doctor_blocked_resource_fail', 'BLOCKED', 'doctor_warning',
             'FAIL', 'native_rules_not_ready', 0, 'FAIL', 'native_rules_not_ready'),
            ('doctor_fail_uninstall_fail', 'FAIL', 'native_doctor_failed',
             'FAIL', 'native_uninstall_failed', 0, 'FAIL', 'native_uninstall_failed'),
            ('doctor_blocked_probe_failure', 'BLOCKED', 'doctor_warning',
             'BLOCKED', 'doctor_warning', 1, 'FAIL', 'runner_failure'),
            ('doctor_fail_uninstall_fail_probe_failure', 'FAIL', 'native_doctor_failed',
             'FAIL', 'native_uninstall_failed', 1, 'FAIL', 'runner_failure'),
        )
        for (label, doctor_status, doctor_reason, uninstall_status, uninstall_reason,
             run_rc, expected_status, expected_reason) in cases:
            with self.subTest(label=label):
                evidence = Evidence()
                guest = mock.Mock()
                args = SimpleNamespace(kas_ref='a' * 40, emulator_root='fixture-root')
                calls = []

                def fake_uninstall(guest_arg, mirror_arg, local, foreign, revision,
                                   _ds=doctor_status, _dr=doctor_reason,
                                   _us=uninstall_status, _ur=uninstall_reason):
                    calls.append('uninstall')
                    local.set('KAS_DOCTOR', _ds, _dr)
                    local.set('KAS_UNINSTALL', _us, _ur)
                    return False

                def fake_run(run_args, _rc=run_rc):
                    run_args.after_scenario(deadline=10)
                    return _rc

                with tempfile.TemporaryDirectory() as temp:
                    private = Path(temp)
                    mirror = SimpleNamespace(sources={'install.sh': b'#!/bin/sh\n'})
                    with mock.patch.dict(sys.modules, {'lab.guest': SimpleNamespace(Guest=mock.Mock(return_value=guest))}), \
                         mock.patch('lab.run.run', side_effect=fake_run), \
                         mock.patch.object(lifecycle, 'prepare'), \
                         mock.patch.object(lifecycle, 'foreign_resources', return_value=None), \
                         mock.patch.object(lifecycle, 'install', return_value=True), \
                         mock.patch.object(lifecycle, 'idempotence', return_value=True), \
                         mock.patch.object(lifecycle, 'reboot', return_value=True), \
                         mock.patch.object(lifecycle, 'uninstall', side_effect=fake_uninstall), \
                         redirect_stdout(io.StringIO()):
                        passed = lifecycle.foreign_profile(args, private, None, [], mirror, 80, 443, evidence)
                    self.assertFalse(passed)
                    self.assertEqual(evidence.checks['KAS_FOREIGN_DOCTOR'],
                                     {'status': doctor_status, 'reason': doctor_reason})
                    self.assertEqual(evidence.checks['KAS_FOREIGN_RESOURCES'],
                                     {'status': expected_status, 'reason': expected_reason})
                    self.assertEqual(calls, ['uninstall'])
                    evidence.write(private / 'public')
                    report = json.loads((private / 'public' / 'gates.json').read_text())
                    self.assertEqual(report['outcome'], 'FAIL')
                    self.assertEqual(report['checks']['KAS_FOREIGN_RESOURCES'],
                                     {'status': expected_status, 'reason': expected_reason})
                    root = ET.parse(private / 'public' / 'junit.xml').getroot()
                    cases_xml = {case.attrib['name']: case for case in root.findall('testcase')}
                    self.assertEqual(len(cases_xml['KAS_FOREIGN_RESOURCES'].findall('failure')), 1)

    def test_foreign_profile_preserves_doctor_blocked_and_counters(self):
        import lab.kas_lifecycle as lifecycle
        import sys
        from lab.gates import Evidence
        from types import SimpleNamespace
        from unittest import mock

        evidence = Evidence()
        guest = mock.Mock()
        args = SimpleNamespace(kas_ref='a' * 40, emulator_root='fixture-root')

        def fake_uninstall(guest_arg, mirror_arg, local, foreign, revision):
            local.set('KAS_UNINSTALL', 'BLOCKED', 'doctor_warning')
            local.set('KAS_DOCTOR', 'BLOCKED', 'doctor_warning')
            local.measurement('doctor_ok', 35)
            local.measurement('doctor_warn', 1)
            local.measurement('doctor_fail', 0)
            return False

        def fake_run(run_args):
            run_args.after_scenario(deadline=10)
            return 0

        with tempfile.TemporaryDirectory() as temp:
            private = Path(temp)
            mirror = SimpleNamespace(sources={'install.sh': b'#!/bin/sh\n'})
            out = io.StringIO()
            with mock.patch.dict(sys.modules, {'lab.guest': SimpleNamespace(Guest=mock.Mock(return_value=guest))}), \
                 mock.patch('lab.run.run', side_effect=fake_run), \
                 mock.patch.object(lifecycle, 'prepare'), \
                 mock.patch.object(lifecycle, 'foreign_resources',
                                   return_value={'proxy': 'PRIVATE', 'cron': 'PRIVATE'}), \
                 mock.patch.object(lifecycle, 'install', return_value=True), \
                 mock.patch.object(lifecycle, 'idempotence', return_value=True), \
                 mock.patch.object(lifecycle, 'reboot', return_value=True), \
                 mock.patch.object(lifecycle, 'uninstall', side_effect=fake_uninstall), \
                 redirect_stdout(out):
                passed = lifecycle.foreign_profile(args, private, None, [], mirror, 80, 443, evidence)
        self.assertFalse(passed)
        self.assertEqual(evidence.checks['KAS_FOREIGN_DOCTOR'],
                         {'status': 'BLOCKED', 'reason': 'doctor_warning'})
        self.assertEqual(evidence.checks['KAS_FOREIGN_RESOURCES'],
                         {'status': 'BLOCKED', 'reason': 'doctor_warning'})
        self.assertEqual(evidence.measurements,
                         {'foreign_doctor_ok': 35, 'foreign_doctor_warn': 1, 'foreign_doctor_fail': 0})
        self.assertNotIn('PRIVATE', json.dumps({'checks': evidence.checks,
                                                'measurements': evidence.measurements}))

    def test_foreign_profile_blocked_doctor_without_other_failure_is_blocked(self):
        import lab.kas_lifecycle as lifecycle
        import sys
        from lab.gates import Evidence
        from types import SimpleNamespace
        from unittest import mock

        evidence = Evidence()
        for name in evidence.gates:
            evidence.set(name, 'PASS', 'native_command_verified')
        guest = mock.Mock()
        args = SimpleNamespace(kas_ref='a' * 40, emulator_root='fixture-root')

        def fake_uninstall(guest_arg, mirror_arg, local, foreign, revision):
            local.set('KAS_UNINSTALL', 'PASS', 'native_uninstall_passed')
            local.set('KAS_DOCTOR', 'BLOCKED', 'doctor_warning')
            local.measurement('doctor_ok', 35)
            local.measurement('doctor_warn', 1)
            local.measurement('doctor_fail', 0)
            return True

        def fake_run(run_args):
            run_args.after_scenario(deadline=10)
            return 0

        with tempfile.TemporaryDirectory() as temp:
            private = Path(temp)
            mirror = SimpleNamespace(sources={'install.sh': b'#!/bin/sh\n'})
            with mock.patch.dict(sys.modules, {'lab.guest': SimpleNamespace(Guest=mock.Mock(return_value=guest))}), \
                 mock.patch('lab.run.run', side_effect=fake_run), \
                 mock.patch.object(lifecycle, 'prepare'), \
                 mock.patch.object(lifecycle, 'foreign_resources', return_value=None), \
                 mock.patch.object(lifecycle, 'install', return_value=True), \
                 mock.patch.object(lifecycle, 'idempotence', return_value=True), \
                 mock.patch.object(lifecycle, 'reboot', return_value=True), \
                 mock.patch.object(lifecycle, 'uninstall', side_effect=fake_uninstall), \
                 redirect_stdout(io.StringIO()):
                passed = lifecycle.foreign_profile(args, private, None, [], mirror, 80, 443, evidence)
            self.assertTrue(passed)
            self.assertEqual(evidence.checks['KAS_FOREIGN_DOCTOR'],
                             {'status': 'BLOCKED', 'reason': 'doctor_warning'})
            self.assertEqual(evidence.checks['KAS_FOREIGN_RESOURCES'],
                             {'status': 'PASS', 'reason': 'native_command_verified'})
            self.assertEqual(evidence.measurements,
                             {'foreign_doctor_ok': 35, 'foreign_doctor_warn': 1, 'foreign_doctor_fail': 0})
            evidence.write(private / 'public')
            report = json.loads((private / 'public' / 'gates.json').read_text())
            self.assertEqual(report['outcome'], 'BLOCKED')
            root = ET.parse(private / 'public' / 'junit.xml').getroot()
            self.assertEqual(root.attrib['failures'], '0')
            tests = {case.attrib['name']: case for case in root.findall('testcase')}
            self.assertEqual(len(tests['KAS_FOREIGN_DOCTOR'].findall('skipped')), 1)
            self.assertIsNone(tests['KAS_FOREIGN_DOCTOR'].find('failure'))
            self.assertIsNone(tests['KAS_FOREIGN_RESOURCES'].find('failure'))
            self.assertEqual(len(tests['KAS_FOREIGN_RESOURCES'].findall('skipped')), 0)

    def test_foreign_profile_reports_unattempted_doctor_as_not_tested(self):
        import lab.kas_lifecycle as lifecycle
        import sys
        from lab.gates import Evidence
        from types import SimpleNamespace
        from unittest import mock

        evidence = Evidence()
        for name in evidence.gates:
            evidence.set(name, 'PASS', 'native_command_verified')
        guest = mock.Mock()
        args = SimpleNamespace(kas_ref='a' * 40, emulator_root='fixture-root')

        def fake_uninstall(guest_arg, mirror_arg, local, foreign, revision):
            local.set('KAS_UNINSTALL', 'BLOCKED', 'native_remove_not_implemented')
            local.check('KAS_UNINSTALL_GUARD', 'PASS', 'native_command_verified')
            return True

        def fake_run(run_args):
            run_args.after_scenario(deadline=10)
            return 0

        with tempfile.TemporaryDirectory() as temp:
            private = Path(temp)
            mirror = SimpleNamespace(sources={'install.sh': b'#!/bin/sh\n'})
            with mock.patch.dict(sys.modules, {'lab.guest': SimpleNamespace(Guest=mock.Mock(return_value=guest))}), \
                 mock.patch('lab.run.run', side_effect=fake_run), \
                 mock.patch.object(lifecycle, 'prepare'), \
                 mock.patch.object(lifecycle, 'foreign_resources', return_value=None), \
                 mock.patch.object(lifecycle, 'install', return_value=True), \
                 mock.patch.object(lifecycle, 'idempotence', return_value=True), \
                 mock.patch.object(lifecycle, 'reboot', return_value=True), \
                 mock.patch.object(lifecycle, 'uninstall', side_effect=fake_uninstall):
                passed = lifecycle.foreign_profile(args, private, None, [], mirror, 80, 443, evidence)
            self.assertTrue(passed)
            self.assertEqual(evidence.checks['KAS_FOREIGN_DOCTOR'],
                             {'status': 'NOT_TESTED', 'reason': 'unattempted'})
            self.assertEqual(evidence.checks['KAS_FOREIGN_RESOURCES'],
                             {'status': 'PASS', 'reason': 'native_command_verified'})
            self.assertEqual(evidence.measurements, {})
            evidence.write(private / 'public')
            report = json.loads((private / 'public' / 'gates.json').read_text())
            self.assertEqual(report['outcome'], 'BLOCKED')
            self.assertEqual(report['checks']['KAS_FOREIGN_DOCTOR'],
                             {'status': 'NOT_TESTED', 'reason': 'unattempted'})
            self.assertEqual(report['measurements'], {})
            root = ET.parse(private / 'public' / 'junit.xml').getroot()
            tests = {case.attrib['name']: case for case in root.findall('testcase')}
            self.assertIsNone(tests['KAS_FOREIGN_DOCTOR'].find('failure'))
            self.assertEqual(len(tests['KAS_FOREIGN_DOCTOR'].findall('skipped')), 1)

    def _run_lifecycle_with_doctor(self, execute_result=None, execute_error=None):
        import lab.kas_lifecycle as lifecycle
        from lab.gates import Evidence
        from unittest import mock

        evidence = Evidence()
        guest, mirror = mock.Mock(), mock.Mock()
        if execute_error is not None:
            guest.execute.side_effect = execute_error
        else:
            guest.execute.return_value = execute_result
        phase = {'name': 'KAS_INSTALL'}
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as temp:
            private = Path(temp)
            with mock.patch.object(lifecycle, 'prepare'), \
                 mock.patch.object(lifecycle, 'install', return_value=True), \
                 mock.patch.object(lifecycle, 'wan_guard', return_value=True), \
                 mock.patch.object(lifecycle, 'idempotence', return_value=True) as idempotence, \
                 mock.patch.object(lifecycle, 'interrupted_repeat', return_value=True), \
                 mock.patch.object(lifecycle, 'reboot', return_value=True) as reboot, \
                 mock.patch.object(lifecycle, 'update_and_rollback', return_value=True) as rollback, \
                 mock.patch.object(lifecycle, 'uninstall', return_value=True) as uninstall, \
                 redirect_stdout(out):
                result = lifecycle.lifecycle(
                    guest, mirror, 'a' * 40, evidence,
                    {'snapshot': lambda path: None}, private, phase)
        return result, evidence, out.getvalue(), phase, idempotence, reboot, rollback, uninstall

    def test_lifecycle_continues_after_doctor_pass(self):
        result, evidence, out, phase, idempotence, reboot, rollback, uninstall = \
            self._run_lifecycle_with_doctor(execute_result=(
                0, 'OK: 35\nWARN: 0\nFAIL: 0\nOverall status: OK', ''))
        self.assertTrue(result)
        self.assertEqual(evidence.gates['KAS_DOCTOR'],
                         {'status': 'PASS', 'reason': 'native_doctor_passed'})
        self.assertEqual(phase['name'], 'KAS_UNINSTALL')
        idempotence.assert_called_once()
        reboot.assert_called_once()
        rollback.assert_called_once()
        uninstall.assert_called_once()

    def test_lifecycle_continues_after_valid_doctor_warning(self):
        # Reproduces the P6-C1 regression on host: valid WARN/FAIL:0 must keep
        # the Doctor gate BLOCKED but allow independent checks to continue.
        result, evidence, out, phase, idempotence, reboot, rollback, uninstall = \
            self._run_lifecycle_with_doctor(execute_result=(
                1, 'OK: 33\nWARN: 2\nFAIL: 0\n[WARN] private-router-data\nOverall status: WARN', ''))
        self.assertTrue(result)
        self.assertEqual(evidence.gates['KAS_DOCTOR'],
                         {'status': 'BLOCKED', 'reason': 'doctor_warning'})
        self.assertEqual(evidence.measurements,
                         {'doctor_ok': 33, 'doctor_warn': 2, 'doctor_fail': 0})
        self.assertIn('KAS DOCTOR: BLOCKED', out)
        self.assertNotIn('private-router-data', out)
        self.assertEqual(phase['name'], 'KAS_UNINSTALL')
        idempotence.assert_called_once()
        reboot.assert_called_once()
        rollback.assert_called_once()
        uninstall.assert_called_once()

    def test_lifecycle_stops_after_doctor_fail(self):
        result, evidence, out, phase, idempotence, reboot, rollback, uninstall = \
            self._run_lifecycle_with_doctor(execute_result=(
                2, 'OK: 32\nWARN: 0\nFAIL: 1\n[FAIL] PRIVATE-FAIL-DETAIL\nOverall status: FAIL', ''))
        self.assertFalse(result)
        self.assertEqual(evidence.gates['KAS_DOCTOR'],
                         {'status': 'FAIL', 'reason': 'native_doctor_failed'})
        self.assertEqual(phase['name'], 'KAS_DOCTOR')
        idempotence.assert_not_called()
        reboot.assert_not_called()
        rollback.assert_not_called()
        uninstall.assert_not_called()
        self.assertNotIn('PRIVATE-FAIL-DETAIL', out)

    def test_lifecycle_stops_after_doctor_execution_error(self):
        for error in (RuntimeError('PRIVATE-ERROR'), TimeoutError('PRIVATE-TIMEOUT')):
            with self.subTest(error=type(error).__name__):
                result, evidence, out, phase, idempotence, reboot, rollback, uninstall = \
                    self._run_lifecycle_with_doctor(execute_error=error)
                self.assertFalse(result)
                self.assertEqual(evidence.gates['KAS_DOCTOR'],
                                 {'status': 'FAIL', 'reason': 'native_doctor_failed'})
                self.assertIn('KAS DOCTOR DIAGNOSTIC: execution_error', out)
                self.assertNotIn('PRIVATE', out)
                idempotence.assert_not_called()
                reboot.assert_not_called()
                rollback.assert_not_called()
                uninstall.assert_not_called()

    def _run_legacy_bridge_with_doctor(self, execute_result):
        import lab.kas_lifecycle as lifecycle
        from lab.gates import Evidence
        from unittest import mock

        evidence = Evidence()
        guest, mirror = mock.Mock(), mock.Mock()
        guest.execute.return_value = execute_result
        phase = {'name': 'KAS_INSTALL'}
        out = io.StringIO()

        def ok_idempotence(*args, **kwargs):
            evidence.check('KAS_IDEMPOTENCE', 'PASS', 'native_command_verified')
            return True

        with mock.patch.object(lifecycle, 'prepare'), \
             mock.patch.object(lifecycle, 'legacy_bridge_resources', return_value={}), \
             mock.patch.object(lifecycle, 'install', return_value=True), \
             mock.patch.object(lifecycle, 'idempotence', side_effect=ok_idempotence) as idempotence, \
             redirect_stdout(out):
            result = lifecycle.legacy_bridge_phase(guest, mirror, 'a' * 40, evidence, phase)
        return result, evidence, out.getvalue(), idempotence

    def test_legacy_bridge_continues_after_valid_doctor_warning(self):
        result, evidence, out, idempotence = self._run_legacy_bridge_with_doctor((
            1, 'OK: 33\nWARN: 2\nFAIL: 0\n[WARN] private-router-data\nOverall status: WARN', ''))
        self.assertTrue(result)
        self.assertEqual(evidence.gates['KAS_DOCTOR'],
                         {'status': 'BLOCKED', 'reason': 'doctor_warning'})
        self.assertEqual(evidence.checks['KAS_IDEMPOTENCE'],
                         {'status': 'PASS', 'reason': 'native_command_verified'})
        idempotence.assert_called_once()
        self.assertNotIn('private-router-data', out)

    def test_legacy_bridge_stops_after_doctor_fail(self):
        result, evidence, out, idempotence = self._run_legacy_bridge_with_doctor((
            2, 'OK: 32\nWARN: 0\nFAIL: 1\n[FAIL] PRIVATE-FAIL-DETAIL\nOverall status: FAIL', ''))
        self.assertFalse(result)
        self.assertEqual(evidence.gates['KAS_DOCTOR'],
                         {'status': 'FAIL', 'reason': 'native_doctor_failed'})
        self.assertNotIn('KAS_IDEMPOTENCE', evidence.checks)
        idempotence.assert_not_called()
        self.assertNotIn('PRIVATE-FAIL-DETAIL', out)

    def test_known_no_remove_guard_stays_blocked_not_successful_removal(self):
        import lab.kas_lifecycle as lifecycle
        from lab.gates import Evidence
        from unittest import mock

        guard_commands = ['sh /opt/lab/uninstall.sh --remove', 'sh /opt/lab/uninstall.sh --purge']
        guest = _UninstallGuest(execute_plan={
            cmd: (3, '', '[BLOCKED]') for cmd in guard_commands})
        mirror = type('Mirror', (), {'sources': {
            'install.sh': b'#!/bin/sh\n', 'uninstall.sh': b'synthetic fixture'}})()
        evidence = Evidence()
        with mock.patch.object(lifecycle, 'contract', return_value={}), \
             mock.patch.object(lifecycle.hashlib, 'sha256') as sha256:
            sha256.return_value.hexdigest.return_value = self.LOCK['uninstall_no_remove_sha256']
            result = lifecycle.uninstall(guest, mirror, evidence, None, 'f' * 40)
        self.assertTrue(result)
        self.assertEqual(evidence.gates['KAS_UNINSTALL'],
                         {'status': 'BLOCKED', 'reason': 'native_remove_not_implemented'})
        self.assertEqual(evidence.checks['KAS_UNINSTALL_GUARD'],
                         {'status': 'PASS', 'reason': 'native_command_verified'})
        self.assertEqual([cmd for cmd in guest.executes if cmd in guard_commands],
                         guard_commands)
        self.assertFalse(any('mihomo-doctor.sh' in cmd
                             for cmd in guest.commands + guest.executes))




class RebootPhaseMarkerTests(unittest.TestCase):
    """Safe phase classification in foreign-profile; never change reboot contract."""

    def _run(self, foreign, contracts):
        from lab import kas_lifecycle as lifecycle

        guest = mock.Mock()
        evidence = mock.Mock()
        output = io.StringIO()
        with mock.patch.object(lifecycle, 'contract', side_effect=contracts) as contract, \
             mock.patch.object(lifecycle, 'send_monitor') as send_monitor, \
             mock.patch.object(lifecycle.time, 'sleep') as sleep, \
             redirect_stdout(output):
            result = lifecycle.reboot(guest, None, evidence,
                                      {'monitor': 'test-monitor'}, foreign)
        return result, output.getvalue(), contract, send_monitor, guest, evidence, sleep

    def test_foreign_success_has_three_ordered_public_markers(self):
        result, out, contract, send, guest, evidence, sleep = self._run(
            {'proxy': 'PRIVATE-CONTENT'}, [{'safe': True}, {'safe': True}])
        self.assertTrue(result)
        expected = ('FOREIGN_REBOOT_PRE_CONTRACT',
                    'FOREIGN_REBOOT_RESET_SENT',
                    'FOREIGN_REBOOT_POST_CONTRACT')
        for marker in expected:
            self.assertEqual(out.count(marker), 1)
        self.assertLess(out.index(expected[0]), out.index(expected[1]))
        self.assertLess(out.index(expected[1]), out.index(expected[2]))
        self.assertNotIn('PRIVATE-CONTENT', out)
        self.assertEqual(contract.call_count, 2)
        send.assert_called_once_with('test-monitor', 'system_reset')
        guest.connect.assert_called_once_with(300)
        sleep.assert_called_once_with(5)
        evidence.set.assert_called_once_with('KAS_REBOOT', 'PASS',
                                             'services_restored_after_reboot')

    def test_regular_reboot_has_no_foreign_markers(self):
        result, out, _, monitor, guest, evidence, _ = self._run(
            None, [{'safe': True}, {'safe': True}])
        self.assertTrue(result)
        self.assertNotIn('FOREIGN_REBOOT_', out)
        expected = ('BASELINE_REBOOT_PRE_CONTRACT',
                    'BASELINE_REBOOT_RESET_SENT',
                    'BASELINE_REBOOT_POST_CONTRACT')
        for marker in expected:
            self.assertEqual(out.count(marker), 1)
        self.assertLess(out.index(expected[0]), out.index(expected[1]))
        self.assertLess(out.index(expected[1]), out.index(expected[2]))
        monitor.assert_called_once_with('test-monitor', 'system_reset')
        guest.connect.assert_called_once_with(300)
        evidence.set.assert_called_once_with('KAS_REBOOT', 'PASS',
                                             'services_restored_after_reboot')

    def test_baseline_pre_reset_contract_failure_never_sends_reset(self):
        from lab import kas_lifecycle as lifecycle
        guest = mock.Mock()
        evidence = mock.Mock()
        out = io.StringIO()
        with mock.patch.object(lifecycle, 'contract',
                               side_effect=RuntimeError('PRIVATE-GUEST-DETAIL')), \
             mock.patch.object(lifecycle, 'send_monitor') as monitor, \
             redirect_stdout(out):
            with self.assertRaisesRegex(RuntimeError, 'PRIVATE-GUEST-DETAIL'):
                lifecycle.reboot(guest, None, evidence,
                                 {'monitor': 'monitor'}, None)
        self.assertIn('BASELINE_REBOOT_PRE_CONTRACT', out.getvalue())
        self.assertNotIn('BASELINE_REBOOT_RESET_SENT', out.getvalue())
        self.assertNotIn('BASELINE_REBOOT_POST_CONTRACT', out.getvalue())
        self.assertNotIn('PRIVATE', out.getvalue())
        self.assertNotIn('FOREIGN_REBOOT_', out.getvalue())
        monitor.assert_not_called()
        guest.close.assert_not_called()

    def test_baseline_missing_chain_preserves_failure_and_redacts_hook_probe(self):
        from lab import kas_lifecycle as lifecycle
        for phase in ('PRE_RESET', 'POST_RESET'):
            guest, evidence, mirror = mock.Mock(), mock.Mock(), mock.Mock()
            guest.execute.return_value = (1, '', 'PRIVATE_GUEST')
            error = ContractFailure('native_rules_not_ready')
            sequence = [error] if phase == 'PRE_RESET' else [{}, error]
            out = io.StringIO()
            with mock.patch.object(lifecycle, 'contract', side_effect=sequence), \
                 mock.patch.object(lifecycle, 'send_monitor') as monitor, \
                 mock.patch.object(lifecycle.time, 'sleep'), redirect_stdout(out):
                with self.assertRaises(ContractFailure) as caught:
                    lifecycle.reboot(guest, mirror, evidence, {'monitor': 'test'}, None)
            self.assertIs(caught.exception, error)
            self.assertIn('phase=' + phase + ' hook=NOT_VERIFIED', out.getvalue())
            self.assertNotIn('PRIVATE_GUEST', out.getvalue())
            self.assertEqual(monitor.call_count, int(phase == 'POST_RESET'))
            evidence.set.assert_not_called()

    def test_baseline_post_reset_contract_failure_marks_exact_phase(self):
        from lab import kas_lifecycle as lifecycle
        guest = mock.Mock()
        evidence = mock.Mock()
        out = io.StringIO()
        with mock.patch.object(lifecycle, 'contract', side_effect=[
                {'safe': True}, RuntimeError('PRIVATE-POST-DETAIL')]), \
             mock.patch.object(lifecycle, 'send_monitor') as monitor, \
             mock.patch.object(lifecycle.time, 'sleep'), \
             redirect_stdout(out):
            with self.assertRaisesRegex(RuntimeError, 'PRIVATE-POST-DETAIL'):
                lifecycle.reboot(guest, None, evidence,
                                 {'monitor': 'monitor'}, None)
        self.assertEqual(out.getvalue().count('BASELINE_REBOOT_'), 3)
        self.assertNotIn('PRIVATE', out.getvalue())
        self.assertNotIn('FOREIGN_REBOOT_', out.getvalue())
        monitor.assert_called_once_with('monitor', 'system_reset')
        guest.connect.assert_called_once_with(300)

    def test_pre_reset_contract_failure_only_pre_marker(self):
        from lab import kas_lifecycle as lifecycle
        guest = mock.Mock()
        evidence = mock.Mock()
        out = io.StringIO()
        with mock.patch.object(lifecycle, 'contract',
                               side_effect=RuntimeError('PRIVATE-GUEST-DETAIL')), \
             mock.patch.object(lifecycle, 'send_monitor') as monitor, \
             redirect_stdout(out):
            with self.assertRaisesRegex(RuntimeError, 'PRIVATE-GUEST-DETAIL'):
                lifecycle.reboot(guest, None, evidence,
                                 {'monitor': 'monitor'}, {'cron': 'PRIVATE'})
        self.assertIn('FOREIGN_REBOOT_PRE_CONTRACT', out.getvalue())
        self.assertNotIn('FOREIGN_REBOOT_RESET_SENT', out.getvalue())
        self.assertNotIn('FOREIGN_REBOOT_POST_CONTRACT', out.getvalue())
        self.assertNotIn('PRIVATE', out.getvalue())
        monitor.assert_not_called()
        guest.close.assert_not_called()

    def test_post_reset_contract_failure_includes_post_marker(self):
        from lab import kas_lifecycle as lifecycle
        guest = mock.Mock()
        evidence = mock.Mock()
        out = io.StringIO()
        with mock.patch.object(lifecycle, 'contract', side_effect=[
                {'ok': True}, RuntimeError('PRIVATE-POST-DETAIL')]), \
             mock.patch.object(lifecycle, 'send_monitor') as monitor, \
             mock.patch.object(lifecycle.time, 'sleep'), \
             redirect_stdout(out):
            with self.assertRaisesRegex(RuntimeError, 'PRIVATE-POST-DETAIL'):
                lifecycle.reboot(guest, None, evidence,
                                 {'monitor': 'monitor'}, {'cron': 'PRIVATE'})
        self.assertEqual(out.getvalue().count('FOREIGN_REBOOT_'), 3)
        self.assertNotIn('PRIVATE', out.getvalue())
        monitor.assert_called_once_with('monitor', 'system_reset')
        guest.connect.assert_called_once_with(300)

    def test_unequal_contract_still_fails_without_changing_acceptance(self):
        result, out, _, _, _, evidence, _ = self._run(
            {'cron': 'PRIVATE'}, [{'ok': True}, {'ok': False}])
        self.assertFalse(result)
        self.assertEqual(out.count('FOREIGN_REBOOT_'), 3)
        evidence.set.assert_called_once_with('KAS_REBOOT', 'FAIL',
                                             'native_reboot_failed')
