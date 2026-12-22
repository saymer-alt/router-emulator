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
