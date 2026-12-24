"""Fast host regression: native Web guest must use canonical KAS prepare first."""
import contextlib
import io
import unittest
from unittest.mock import patch, Mock
from lab.gates import Evidence
from lab import kas_filter_e2e
from lab import kas_web_e2e


class WebImporterContractTests(unittest.TestCase):
    def test_large_binary_uses_bounded_extended_timeout_and_digest(self):
        payload = b'fake-ELF-for-test'
        digest = __import__('hashlib').sha256(payload).hexdigest()
        guest = Mock()
        guest.command.side_effect = [None, None, digest + '  /opt/lab/.kas-web.new', None]
        kas_web_e2e.put_large_binary(guest, '/opt/lab/kas-web', payload)
        calls = guest.command.call_args_list
        self.assertEqual(calls[1].kwargs['timeout'], 45)
        self.assertEqual(calls[1].kwargs['input_data'], payload)
        self.assertIn('mv /opt/lab/.kas-web.new', calls[-1].args[0])
        with self.assertRaises(RuntimeError):
            kas_web_e2e.put_large_binary(guest, '/untrusted/path', payload)

    def test_managed_service_port_matches_persisted_binding(self):
        for port, fallback in ((18080, False), (18081, True),
                               (18090, True), (18085, False)):
            guest = Mock()
            guest.command.return_value = __import__('json').dumps({
                'version': 1, 'port': port, 'auth_mode': 'none',
                'auto_port_fallback': fallback})
            self.assertEqual(kas_web_e2e.managed_service_port(guest), port)
        for port, fallback in ((18079, False), (18091, True),
                               (18080, True), (True, False)):
            guest = Mock()
            guest.command.return_value = __import__('json').dumps({
                'version': 1, 'port': port, 'auth_mode': 'none',
                'auto_port_fallback': fallback})
            with self.assertRaises(RuntimeError):
                kas_web_e2e.managed_service_port(guest)

    def test_managed_loopback_proxy_and_host_guard(self):
        guest = Mock()
        guest.command.side_effect = ['200', '403']
        kas_web_e2e.check_managed_loopback(guest, 18080)
        self.assertEqual(guest.command.call_count, 2)
        first, second = [call.args[0] for call in guest.command.call_args_list]
        self.assertIn('127.0.0.1:18080/api/status', first)
        self.assertIn("Host: invalid-host", second)
        for responses in (['403'], ['200', '200'], ['200', '401']):
            guest = Mock()
            guest.command.side_effect = responses
            with self.assertRaises(RuntimeError):
                kas_web_e2e.check_managed_loopback(guest, 18080)
        with self.assertRaises(RuntimeError):
            kas_web_e2e.check_managed_loopback(Mock(), 18091)

    def test_opt_in_native_lifecycle_is_not_run_without_managed_script(self):
        evidence = Evidence()
        mirror = Mock()
        mirror.sources = {}
        result = kas_web_e2e.test_opt_in_service(Mock(), mirror, evidence)
        self.assertTrue(result)
        self.assertEqual(evidence.checks['KAS_WEB_LIFECYCLE']['status'], 'NOT_TESTED')

    def test_prepares_verified_source_before_install(self):
        evidence = Evidence()
        guest, mirror = Mock(), Mock()
        calls = []
        with patch.object(kas_web_e2e, 'prepare',
                          side_effect=lambda *args: calls.append('prepare')), \
             patch.object(kas_web_e2e, 'install',
                          side_effect=lambda *args: (calls.append('install'), False)[1]):
            result = kas_web_e2e.lifecycle(guest, mirror, 'a' * 40, evidence, '/missing/not/used')
        self.assertFalse(result)
        self.assertEqual(calls, ['prepare', 'install'])
        self.assertEqual(evidence.checks['KAS_WEB_IMPORT']['status'], 'BLOCKED')

    def test_preparation_failure_does_not_run_installer(self):
        evidence = Evidence()
        with patch.object(kas_web_e2e, 'prepare', side_effect=RuntimeError('offline')), \
             patch.object(kas_web_e2e, 'install') as installer:
            result = kas_web_e2e.lifecycle(Mock(), Mock(), 'b' * 40, evidence, '/unused')
        self.assertFalse(result)
        installer.assert_not_called()
        self.assertEqual(evidence.gates['KAS_INSTALL']['status'], 'BLOCKED')
        self.assertEqual(evidence.checks['KAS_WEB_IMPORT']['status'], 'BLOCKED')


class ProbeClassificationTests(unittest.TestCase):
    """Public category, exit code and elapsed seconds for the FAIL line only."""

    def test_categories_map_without_guest_text(self):
        self.assertEqual(kas_web_e2e.classify_web_error(TimeoutError()), 'TIMEOUT')
        ssh_error = type('SSHException', (Exception,), {})
        self.assertEqual(kas_web_e2e.classify_web_error(ssh_error()), 'SSH_ERROR')
        self.assertEqual(kas_web_e2e.classify_web_error(EOFError()), 'SSH_ERROR')
        self.assertEqual(
            kas_web_e2e.classify_web_error(RuntimeError('guest probe returned nonzero')),
            'COMMAND_NONZERO')
        # Any other exception must stay a generic category, never carry text.
        self.assertEqual(kas_web_e2e.classify_web_error(ValueError('secret-data')), 'PROBE_ERROR')

    def test_nonzero_exit_is_recorded_publicly_and_raised(self):
        guest = Mock()
        guest.execute.return_value = (7, b'', b'private stderr stays private')
        classified = kas_web_e2e.ClassifiedGuest(guest)
        with self.assertRaises(RuntimeError):
            classified.command('iptables -t mangle -S _CUST_BYPASS_WA_')
        self.assertIn('COMMAND_NONZERO exit=7', classified.last_failure)
        self.assertIn('after', classified.last_failure)
        self.assertNotIn('private', classified.last_failure)

    def test_success_returns_output_and_timeout_is_classified(self):
        guest = Mock()
        guest.execute.return_value = (0, ' -A _CUST_BYPASS_WA_ \n', '')
        classified = kas_web_e2e.ClassifiedGuest(guest)
        self.assertEqual(classified.command('x'), '-A _CUST_BYPASS_WA_')
        guest.execute.side_effect = TimeoutError('private timeout detail')
        with self.assertRaises(TimeoutError):
            classified.command('x', timeout=5)
        self.assertTrue(classified.last_failure.startswith('TIMEOUT after'))
        self.assertNotIn('private', classified.last_failure)
        guest.execute.side_effect = None
        guest.execute.return_value = (0, b'ok', b'')
        self.assertEqual(classified.execute('y'), (0, b'ok', b''))

    def test_command_normalizes_bytes_and_text_like_guest_command(self):
        for output, expected in (
                (b'  raw bytes\r\n', 'raw bytes'),
                ('  raw text\r\n', 'raw text'),
                (b'line one\nline two\n', 'line one\nline two'),
                (None, '')):
            guest = Mock()
            guest.execute.return_value = (0, output, '')
            result = kas_web_e2e.ClassifiedGuest(guest).command('x')
            self.assertIsInstance(result, str)
            self.assertEqual(result, expected)

    def test_lifecycle_wraps_guest_for_classification(self):
        # The wrapper is applied at the lifecycle entry, so every helper probe
        # records its public category without touching the real guest class.
        self.assertIn('guest = ClassifiedGuest(guest)',
                      __import__('inspect').getsource(kas_web_e2e.lifecycle))
        self.assertIn('guest = ClassifiedGuest(guest)',
                      __import__('inspect').getsource(kas_filter_e2e.lifecycle))

    def test_public_failure_evidence_allowlists_known_categories(self):
        guest = Mock()
        guest.execute.side_effect = [
            (0, b'PANEL_ADDRESS: 192.168.1.1:8081\n', b''),
            (0, b'alive\n', b'')]
        evidence = kas_web_e2e.ClassifiedGuest(guest).public_failure_evidence()
        self.assertEqual(evidence,
                         'startup_records=PANEL_ADDRESS panel_process=alive')
        self.assertNotIn('192.168.1.1', evidence)
        guest = Mock()
        guest.execute.side_effect = [
            (0, 'PORT_BIND_FAILED: raw details\n'
                'LEGACY_PORT_MIGRATED: 8081 -> 18080; PANEL_ADDRESS\n', ''),
            (0, 'absent\n', '')]
        evidence = kas_web_e2e.ClassifiedGuest(guest).public_failure_evidence()
        self.assertEqual(
            evidence,
            'startup_records=LEGACY_PORT_MIGRATED+PORT_BIND_FAILED '
            'panel_process=absent')
        guest = Mock()
        guest.execute.side_effect = [(0, b'', b''), (0, b'alive', b'')]
        evidence = kas_web_e2e.ClassifiedGuest(guest).public_failure_evidence()
        self.assertEqual(evidence, 'startup_records=NONE panel_process=alive')

    def test_public_failure_evidence_multiple_startup_records_safe(self):
        guest = Mock()
        guest.execute.side_effect = [
            (0, b'AUTO_PORT_SELECTED: 18080 occupied; using 18081\n'
                b'PANEL_ADDRESS: 192.168.1.77:18081\n'
                b'PORT_BIND_FAILED: requested listener unavailable 10.0.0.1\n'
                b'token=STARTUP_SECRET password=hunter2\n', b''),
            (0, b'absent\n', b'')]
        evidence = kas_web_e2e.ClassifiedGuest(guest).public_failure_evidence()
        self.assertEqual(
            evidence,
            'startup_records=AUTO_PORT_SELECTED+OTHER_STARTUP_RECORD+'
            'PANEL_ADDRESS+PORT_BIND_FAILED panel_process=absent')
        for sentinel in ('192.168.1.77', '10.0.0.1', 'STARTUP_SECRET',
                         'hunter2', 'occupied', 'requested listener'):
            self.assertNotIn(sentinel, evidence)
        startup_cmd = guest.execute.call_args_list[0].args[0]
        self.assertIn('sort -u', startup_cmd)
        self.assertNotIn('tr ', startup_cmd)
        self.assertNotIn(';', startup_cmd)

    def test_public_failure_evidence_never_publishes_private_values(self):
        private_lines = (
            'PANEL_ADDRESS: 192.168.1.50:18080\n'
            'https://secret.example/login token=TOPSECRET password=hunter2\n'
            'STARTUP: private detail'
        )
        sentinels = ('192.168.1.50', 'secret.example', 'TOPSECRET',
                     'hunter2', 'private detail')
        for output in (private_lines, private_lines.encode()):
            for panel_output in (b'alive\npassword=hunter2', 'RUNNING\n',
                                 'alive extra', b'alive\x00secret'):
                guest = Mock()
                guest.execute.side_effect = [(0, output, ''),
                                             (0, panel_output, '')]
                evidence = kas_web_e2e.ClassifiedGuest(
                    guest).public_failure_evidence()
                for sentinel in sentinels:
                    self.assertNotIn(sentinel, evidence)
                self.assertNotIn('192.168.1.50', evidence)
                self.assertIn('startup_records=', evidence)
                self.assertIn('panel_process=unavailable', evidence)
        guest = Mock()
        guest.execute.side_effect = [
            (0, b'\x00\x1b[31msecret-token\n\x01STARTUP: private\n', b''),
            (0, b'alive\n', b'')]
        evidence = kas_web_e2e.ClassifiedGuest(guest).public_failure_evidence()
        self.assertEqual(evidence, 'startup_records=OTHER_STARTUP_RECORD '
                                   'panel_process=alive')
        self.assertNotIn('\x00', evidence)
        self.assertNotIn('\x1b', evidence)
        self.assertNotIn('secret-token', evidence)

    def test_public_failure_evidence_degrades_on_error_without_masking(self):
        guest = Mock()
        guest.execute.side_effect = TimeoutError('private timeout')
        degraded = kas_web_e2e.ClassifiedGuest(guest).public_failure_evidence()
        self.assertEqual(degraded,
                         'startup_records=unavailable panel_process=unavailable')
        guest = Mock()
        guest.execute.return_value = (2, b'private output', b'private error')
        degraded = kas_web_e2e.ClassifiedGuest(guest).public_failure_evidence()
        self.assertEqual(degraded,
                         'startup_records=unavailable panel_process=unavailable')
        guest = Mock()
        guest.execute.side_effect = RuntimeError('token=private-runtime')
        degraded = kas_web_e2e.ClassifiedGuest(guest).public_failure_evidence()
        self.assertEqual(degraded,
                         'startup_records=unavailable panel_process=unavailable')
        self.assertNotIn('private-runtime', degraded)

    def test_service_fail_survives_diagnostic_error(self):
        raw = Mock()
        raw.execute.side_effect = TimeoutError('private diagnostic detail')
        guest = kas_web_e2e.ClassifiedGuest(raw)
        mirror = Mock()
        mirror.sources = {'web/control-center/kas-web-manage.sh':
                          b'-lan -listen auto'}
        evidence = Evidence()
        output = io.StringIO()
        with patch.object(kas_web_e2e, 'put',
                          side_effect=RuntimeError('original-private-failure')):
            with contextlib.redirect_stdout(output):
                result = kas_web_e2e.test_opt_in_service(
                    guest, mirror, evidence)
        self.assertFalse(result)
        self.assertEqual(evidence.checks['KAS_WEB_LIFECYCLE']['status'], 'FAIL')
        text = output.getvalue()
        self.assertIn('service lifecycle FAIL at SERVICE_INSTALL', text)
        self.assertIn('startup_records=unavailable panel_process=unavailable',
                      text)
        self.assertNotIn('original-private-failure', text)
        self.assertNotIn('private diagnostic detail', text)


class ManagedStartTests(unittest.TestCase):
    def test_deny_categories_are_fixed_public_labels(self):
        cases = (
            ('BLOCKED: untracked Web process found; refusing duplicate', 'UNTRACKED_PROCESS'),
            ('BLOCKED: panel port is occupied or unavailable; choose another port;'
             ' other services unchanged', 'PORT_UNAVAILABLE'),
            ('BLOCKED: Web process did not remain active', 'PROCESS_NOT_ACTIVE'),
            ('BLOCKED: Web process still draining; do not force kill during import',
             'STILL_DRAINING'),
            ('BLOCKED: runtime directory unavailable', 'RUNTIME_DIR'),
            ('BLOCKED: cannot create private startup log', 'STARTUP_LOG'),
            ('BLOCKED: stale/unverifiable pid; inspect manually', 'STALE_PID'),
            ('BLOCKED: recorded pid is alive; inspect manually', 'LIVE_PID'),
        )
        for stderr_text, category in cases:
            self.assertEqual(kas_web_e2e.manage_deny_category(stderr_text), category)
            self.assertEqual(kas_web_e2e.manage_deny_category(stderr_text.encode()),
                             category)
        self.assertEqual(kas_web_e2e.manage_deny_category('secret guest text'),
                         'OTHER_MANAGE_DENY')
        self.assertEqual(kas_web_e2e.manage_deny_category(None), 'OTHER_MANAGE_DENY')

    def test_managed_start_success_returns_zero(self):
        guest = Mock()
        guest.execute.return_value = (0, '', '')
        self.assertEqual(kas_web_e2e.managed_start(guest), 0)
        guest.execute.assert_called_once_with(
            'sh /opt/etc/init.d/S98kas-control-center start', timeout=30)

    def test_managed_start_refusal_prints_category_without_guest_text(self):
        raw = Mock()
        raw.execute.return_value = (
            1, '', 'BLOCKED: panel port is occupied or unavailable; choose another port;'
                   ' other services unchanged; secret-guest-route')
        guest = kas_web_e2e.ClassifiedGuest(raw)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(RuntimeError) as caught:
                kas_web_e2e.managed_start(guest)
        self.assertEqual(str(caught.exception), 'web_service_start_denied')
        self.assertEqual(output.getvalue().strip(),
                         'KAS WEB: manage start denied category=PORT_UNAVAILABLE')
        self.assertNotIn('secret-guest-route', output.getvalue())
        self.assertIn('MANAGE_START_DENIED category=PORT_UNAVAILABLE',
                      guest.last_failure)

    def test_managed_start_timeout_classifies_without_guest_text(self):
        raw = Mock()
        raw.execute.side_effect = TimeoutError('private timeout detail')
        guest = kas_web_e2e.ClassifiedGuest(raw)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(TimeoutError):
                kas_web_e2e.managed_start(guest)
        self.assertEqual(output.getvalue().strip(),
                         'KAS WEB: manage start failed category=TIMEOUT')
        self.assertEqual(guest.last_failure,
                         'MANAGE_START_FAILED category=TIMEOUT')
        self.assertNotIn('private', output.getvalue())

    def test_managed_start_ssh_error_is_classified(self):
        raw = Mock()
        ssh_error = type('SSHException', (Exception,), {})
        raw.execute.side_effect = ssh_error('private ssh detail')
        guest = kas_web_e2e.ClassifiedGuest(raw)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(ssh_error):
                kas_web_e2e.managed_start(guest)
        self.assertEqual(output.getvalue().strip(),
                         'KAS WEB: manage start failed category=SSH_ERROR')
        self.assertIn('MANAGE_START_FAILED category=SSH_ERROR',
                      guest.last_failure)
        self.assertNotIn('private', guest.last_failure)

    def test_managed_start_runtime_error_stays_generic(self):
        raw = Mock()
        raw.execute.side_effect = RuntimeError('token=private-runtime password=x')
        guest = kas_web_e2e.ClassifiedGuest(raw)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(RuntimeError):
                kas_web_e2e.managed_start(guest)
        self.assertEqual(output.getvalue().strip(),
                         'KAS WEB: manage start failed category=PROBE_ERROR')
        self.assertNotIn('token=', output.getvalue())
        self.assertNotIn('password=', guest.last_failure)

    def test_managed_start_unknown_refusal_stays_other_category(self):
        raw = Mock()
        raw.execute.return_value = (
            2, '', b'BLOCKED: unrelated private token=private-refusal')
        guest = kas_web_e2e.ClassifiedGuest(raw)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(RuntimeError) as caught:
                kas_web_e2e.managed_start(guest)
        self.assertEqual(str(caught.exception), 'web_service_start_denied')
        self.assertEqual(output.getvalue().strip(),
                         'KAS WEB: manage start denied category=OTHER_MANAGE_DENY')
        self.assertNotIn('private-refusal', output.getvalue())
        self.assertNotIn('private-refusal', guest.last_failure)


class FilterPublicSafetyTests(unittest.TestCase):
    def test_only_allowlisted_runtime_errors_are_public(self):
        allowed = ('broken_candidate_accepted', 'invalid_web_binary',
                   'filter_operation_timeout')
        for label in allowed:
            self.assertEqual(
                kas_filter_e2e.public_filter_error_label(
                    RuntimeError(label)), label)
        for error, expected in (
                (RuntimeError('token=private-token password=hunter2'), 'PROBE_ERROR'),
                (RuntimeError('https://private.example/secret'), 'PROBE_ERROR'),
                (ValueError('secret-value'), 'PROBE_ERROR'),
                (TimeoutError('secret-timeout'), 'TIMEOUT')):
            label = kas_filter_e2e.public_filter_error_label(error)
            self.assertEqual(label, expected)
            self.assertNotIn('secret', label)
            self.assertNotIn('hunter2', label)

    def test_filter_fail_line_does_not_print_arbitrary_runtime_message(self):
        evidence = Evidence()
        mirror = Mock()
        mirror.sources = {
            'tests/fixtures/filter-e2e-provider-a.yaml': b'# fixture\n',
            'tests/fixtures/filter-e2e-provider-b.yaml': b'# fixture\n',
        }
        output = io.StringIO()
        with patch.object(kas_filter_e2e, 'prepare'), \
             patch.object(kas_filter_e2e, 'install', return_value=True), \
             patch.object(kas_filter_e2e, 'put',
                          side_effect=RuntimeError(
                              'token=private-token password=hunter2')):
            with contextlib.redirect_stdout(output):
                result = kas_filter_e2e.lifecycle(
                    Mock(), mirror, 'a' * 40, evidence, '/unused')
        self.assertFalse(result)
        self.assertEqual(evidence.checks['KAS_FILTER_APPLY']['status'], 'FAIL')
        text = output.getvalue()
        self.assertIn('KAS FILTER: FAIL at PAYLOADS (PROBE_ERROR', text)
        self.assertNotIn('private-token', text)
        self.assertNotIn('hunter2', text)

    def test_filter_fail_line_keeps_known_fixed_label(self):
        evidence = Evidence()
        mirror = Mock()
        mirror.sources = {}
        output = io.StringIO()
        with patch.object(kas_filter_e2e, 'prepare'), \
             patch.object(kas_filter_e2e, 'install', return_value=True):
            with contextlib.redirect_stdout(output):
                result = kas_filter_e2e.lifecycle(
                    Mock(), mirror, 'a' * 40, evidence, '/unused')
        self.assertFalse(result)
        self.assertIn('KAS FILTER: FAIL at PAYLOADS (provider_payload_missing',
                      output.getvalue())


class ProbeFormatStringTests(unittest.TestCase):
    def test_percent_formatted_strings_cannot_swallow_curl_directives(self):
        # Adjacent string literals join before the % operator: a probe like
        # "... -w '%{http_code}' http://127.0.0.1:%d/..." % port becomes an
        # invalid format ("unsupported format character '{'") and the whole
        # native E2E fails at the guard phase. Pin the invariant.
        import ast
        import pathlib
        import re
        source = pathlib.Path(kas_web_e2e.__file__).read_text(encoding='utf-8')
        tree = ast.parse(source)
        bad = []

        class Visitor(ast.NodeVisitor):
            def visit_BinOp(self, node):
                if (isinstance(node.op, ast.Mod)
                        and isinstance(node.left, ast.Constant)
                        and isinstance(node.left.value, str)
                        and re.search(r"%(?!%)[^{]*\{", node.left.value)):
                    bad.append(node.left.value)
                self.generic_visit(node)

        Visitor().visit(tree)
        self.assertEqual(bad, [])


if __name__ == '__main__':
    unittest.main()
