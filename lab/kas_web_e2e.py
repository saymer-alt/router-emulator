"""Native Stage-2 Web Config Import smoke in the disposable Ported ARM64 guest.

This is NOT a benchmark or physical KeeneticOS acceptance. The build-time
bundled real config-import.sh must be the committed KAS source.
Only fixed PASS/FAIL labels leave the private CI workspace.
"""
import hashlib
import ipaddress
import json
import re
from pathlib import Path
import time

from lab.kas_lifecycle import install, prepare
from lab.kas_lifecycle import put


def check(condition, code):
    if not condition:
        raise RuntimeError(code)


def classify_web_error(error):
    """Public category of a failed probe; never carries guest text."""
    if isinstance(error, TimeoutError):
        return 'TIMEOUT'
    if type(error).__name__ in ('SSHException', 'ChannelException',
                                'AuthenticationException'):
        return 'SSH_ERROR'
    if isinstance(error, (OSError, EOFError)):
        return 'SSH_ERROR'
    if isinstance(error, RuntimeError) and 'nonzero' in str(error):
        return 'COMMAND_NONZERO'
    return 'PROBE_ERROR'


STARTUP_RECORD_CATEGORIES = (
    'PORT_BIND_FAILED',
    'PANEL_SETTINGS_SAVE_FAILED',
    'LEGACY_PORT_MIGRATED',
    'AUTO_PORT_SELECTED',
    'PANEL_ADDRESS',
)
STARTUP_RECORD_NONE = 'NONE'
STARTUP_RECORD_OTHER = 'OTHER_STARTUP_RECORD'


def _public_text(output):
    if isinstance(output, bytes):
        return output.decode('utf-8', errors='replace')
    if isinstance(output, str):
        return output
    return None


def classify_startup_records(output):
    """Map startup record text to fixed allowlisted public categories.
    Raw record text, addresses and values are never returned."""
    text = _public_text(output)
    if text is None:
        return STARTUP_RECORD_OTHER
    categories = set()
    unknown = False
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        for category in STARTUP_RECORD_CATEGORIES:
            if line.startswith(category + ':'):
                categories.add(category)
                break
        else:
            unknown = True
    if unknown:
        categories.add(STARTUP_RECORD_OTHER)
    if not categories:
        return STARTUP_RECORD_NONE
    return '+'.join(sorted(categories))


def classify_panel_process(output):
    """Return only alive, absent or unavailable for the panel probe."""
    text = _public_text(output)
    if text is None:
        return 'unavailable'
    value = text.strip()
    return value if value in ('alive', 'absent') else 'unavailable'


class ClassifiedGuest:
    """Delegates to the real guest and records the public category of the
    last failed probe for the FAIL line: category, exit code, elapsed seconds.
    No guest text, no URLs, no command output leaves the private workspace."""

    def __init__(self, guest):
        self._guest = guest
        self.last_failure = 'no probe failed'

    def command(self, text, timeout=30, input_data=None):
        started = time.monotonic()
        elapsed = lambda: max(0, int(time.monotonic() - started))
        try:
            code, output, stderr = self._guest.execute(
                text, timeout, input_data)
        except TimeoutError:
            self.last_failure = 'TIMEOUT after %ds' % elapsed()
            raise
        except Exception as error:
            self.last_failure = '%s after %ds' % (
                classify_web_error(error), elapsed())
            raise
        if code != 0:
            self.last_failure = 'COMMAND_NONZERO exit=%d after %ds' % (
                code, elapsed())
            raise RuntimeError('guest probe returned nonzero')
        if isinstance(output, bytes):
            output = output.decode('utf-8', errors='replace')
        elif output is None:
            output = ''
        elif not isinstance(output, str):
            output = str(output)
        return output.strip()

    def execute(self, text, timeout=30, input_data=None, on_stdout=None):
        return self._guest.execute(text, timeout, input_data, on_stdout)

    def __getattr__(self, name):
        return getattr(self._guest, name)

    def public_failure_evidence(self):
        """Best-effort read-only public status after a failed phase.

        Only explicit allowlisted fixed categories are emitted; raw startup
        records, addresses, URLs, credentials and command output never leave
        the private workspace. Any diagnostic failure degrades to unavailable
        and never masks the original FAIL."""
        facts = []
        for label, command, classifier in (
                ('startup_records',
                 "cat /opt/var/run/kas-control-center.startup 2>/dev/null | "
                 "sort -u | tr '\\n' ';'", classify_startup_records),
                ('panel_process',
                 'pgrep -f /opt/bin/kas-control-center >/dev/null 2>&1 '
                 '&& echo alive || echo absent', classify_panel_process)):
            try:
                code, output, _ = self._guest.execute(command, 10, None)
                if code != 0:
                    facts.append(label + '=unavailable')
                    continue
                facts.append(label + '=' + classifier(output))
            except Exception:
                facts.append(label + '=unavailable')
        return ' '.join(facts)


def read_operation(guest):
    raw = guest.command(
        "curl -fSs --noproxy '*' --max-time 10 "
        "http://127.0.0.1:18081/api/config/operation", timeout=20)
    return json.loads(raw)


def await_operation(guest, expected, seconds=180):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        status = read_operation(guest)
        if status.get('state') != 'RUNNING':
            check(status.get('state') == expected, 'unexpected_web_result')
            code = status.get('exit_code')
            if expected == 'OK':
                check(code == 0, 'web_import_nonzero')
            else:
                check(isinstance(code, int) and code != 0, 'web_fail_has_no_exit')
            return status
        time.sleep(2)
    raise RuntimeError('web_import_timeout')


def post(guest, source):
    # Fixed local path only; never interpolate client-controlled input.
    check(source in ('/opt/lab/web-good.yaml', '/opt/lab/web-bad.yaml',
                     '/opt/lab/web-original.yaml'), 'unsafe_test_source')
    cmd = ("curl -sS --noproxy '*' --connect-timeout 2 --max-time 30"
           " -X POST -H 'Origin: http://127.0.0.1:18081'"
           " -H 'Content-Type: application/x-yaml'"
           " -H 'X-KAS-Confirm: apply'"
           " --data-binary @" + source +
           " -o /opt/lab/web-response.json -w '%{http_code}'"
           " http://127.0.0.1:18081/api/config/import")
    response = guest.command(cmd, timeout=45)
    check(response == '202', 'web_post_not_accepted')
    payload = json.loads(guest.command('cat /opt/lab/web-response.json'))
    check(payload.get('state') == 'RUNNING', 'web_post_not_running')
    check(payload.get('id') and len(payload['id']) == 24, 'web_operation_id_absent')
    return payload


def put_large_binary(guest, path, content):
    # 8+ MiB is much larger than ordinary KAS scripts; a default 30-second
    # SSH command timeout is NOT a valid transfer budget for emulated CPU.
    # Destination is fixed by the caller and never influenced by HTTP clients.
    check(path == '/opt/lab/kas-web', 'unsafe_binary_destination')
    # Paramiko's single SSH channel can stall on an 8-MiB stdin window in
    # emulated Ported. Bound each write to 256 KiB, then verify the whole
    # executable before a same-directory atomic rename.
    guest.command('umask 077; : > /opt/lab/.kas-web.new; '
                  'chmod 600 /opt/lab/.kas-web.new', timeout=30)
    for offset in range(0, len(content), 256 * 1024):
        chunk = content[offset:offset + 256 * 1024]
        guest.command('cat >> /opt/lab/.kas-web.new',
                      timeout=45, input_data=chunk)
    remote_sha = guest.command('sha256sum /opt/lab/.kas-web.new', timeout=30).split()[0]
    check(remote_sha == hashlib.sha256(content).hexdigest(), 'web_binary_integrity_error')
    guest.command('mv /opt/lab/.kas-web.new /opt/lab/kas-web; '
                  'chmod 700 /opt/lab/kas-web', timeout=30)


def managed_service_port(guest):
    """Read the persisted LAN port after reboot, never guess Stage-3 port."""
    raw = guest.command('cat /opt/etc/kas-control-center.settings.json', timeout=15)
    settings = json.loads(raw)
    check(isinstance(settings, dict) and settings.get('version') == 1,
          'web_invalid_service_settings')
    port = settings.get('port')
    fallback = settings.get('auto_port_fallback', False)
    check(type(port) is int and 18080 <= port <= 18090,
          'web_unexpected_service_port')
    check(type(fallback) is bool and (not fallback or port > 18080),
          'web_invalid_service_fallback')
    return port


def check_managed_loopback(guest, port):
    """Router-local reverse proxy may reach wildcard LAN listener over loopback.

    Assert the HTTP outcome (not merely curl exit=0) and reject invalid Host.
    This is not a substitute for the router-owned WAN/firewall acceptance.
    """
    check(type(port) is int and 18080 <= port <= 18090,
          'web_unexpected_service_port')
    ready = guest.command(
        "curl -sS --noproxy '*' --connect-timeout 2 --max-time 5"
        " -o /dev/null -w '%{http_code}' "
        "http://127.0.0.1:" + str(port) + "/api/status", timeout=10)
    check(ready == '200', 'web_local_proxy_not_ready')
    malformed_host = guest.command(
        "curl -sS --noproxy '*' --connect-timeout 2 --max-time 5"
        " -H 'Host: invalid-host' -o /dev/null -w '%{http_code}' "
        "http://127.0.0.1:" + str(port) + "/api/status", timeout=10)
    check(malformed_host == '403', 'web_invalid_host_accepted')


MANAGE_START_DENY_CATEGORIES = (
    ('untracked Web process found; refusing duplicate', 'UNTRACKED_PROCESS'),
    ('panel port is occupied or unavailable; choose another port;'
     ' other services unchanged', 'PORT_UNAVAILABLE'),
    ('Web process did not remain active', 'PROCESS_NOT_ACTIVE'),
    ('Web process still draining; do not force kill during import',
     'STILL_DRAINING'),
    ('runtime directory unavailable', 'RUNTIME_DIR'),
    ('cannot create private startup log', 'STARTUP_LOG'),
    ('stale/unverifiable pid; inspect manually', 'STALE_PID'),
    ('recorded pid is alive; inspect manually', 'LIVE_PID'),
)


def manage_deny_category(stderr_text):
    if isinstance(stderr_text, bytes):
        stderr_text = stderr_text.decode('utf-8', 'replace')
    stderr_text = str(stderr_text or '')
    for message, category in MANAGE_START_DENY_CATEGORIES:
        if message in stderr_text:
            return category
    return 'OTHER_MANAGE_DENY'


def managed_start(guest):
    """Run the pinned service start; print only a fixed public category."""
    try:
        code, _, errors = guest.execute(
            'sh /opt/etc/init.d/S98kas-control-center start', timeout=30)
    except Exception as error:
        category = classify_web_error(error)
        print('KAS WEB: manage start failed category=' + category, flush=True)
        if hasattr(guest, 'last_failure'):
            guest.last_failure = 'MANAGE_START_FAILED category=' + category
        raise
    if code != 0:
        category = manage_deny_category(errors or '')
        print('KAS WEB: manage start denied category=' + category, flush=True)
        if hasattr(guest, 'last_failure'):
            guest.last_failure = 'MANAGE_START_DENIED category=' + category
        raise RuntimeError('web_service_start_denied')
    return code


def test_opt_in_service(guest, mirror, evidence, reboot=None):
    """Native guest installation/stop/remove of ONLY the dedicated Web files."""
    key = 'web/control-center/kas-web-manage.sh'
    if key not in mirror.sources:
        evidence.check('KAS_WEB_LIFECYCLE', 'NOT_TESTED', 'unattempted')
        return True
    evidence.check('KAS_WEB_LIFECYCLE', 'NOT_TESTED', 'unattempted')
    phase = 'SERVICE_INSTALL'
    try:
        put(guest, '/opt/lab/kas-web-manage.sh', mirror.sources[key], '700')
        before = guest.command('sha256sum /opt/etc/mihomo/config.yaml').split()[0]
        digest = guest.command('sha256sum /opt/lab/kas-web').split()[0]
        code, _, _ = guest.execute('sh /opt/lab/kas-web-manage.sh install '
                                   '/opt/lab/kas-web ' + digest, timeout=30)
        check(code == 0, 'web_service_install_failed')
        check(guest.command('sh /opt/etc/init.d/S98kas-control-center status') ==
              'NOT_RUNNING', 'web_service_implicit_start')
        phase = 'SERVICE_START'
        managed_start(guest)
        check(guest.command('sh /opt/etc/init.d/S98kas-control-center status') ==
              'RUNNING', 'web_service_start_failed')
        # Stage 4 installs an HTTP listener only on the private Home br0
        # address; Stage 3's historical installer listened on localhost.
        # Select expectations from pinned source, never from run timing.
        home_default = b'-lan -listen auto' in mirror.sources[key]
        idle_rss = None
        postboot_rss = None
        binary_kib = None
        if home_default:
            phase = 'IDLE_MEMORY'
            pid = guest.command('cat /opt/var/run/kas-control-center.pid', timeout=15)
            check(pid.isdecimal(), 'web_invalid_service_pid')
            rss = guest.command(
                "awk '/^VmRSS:/ {print $2}' /proc/" + pid + "/status",
                timeout=15)
            check(rss.isdecimal(), 'web_idle_rss_unavailable')
            idle_rss = int(rss)
            binary_bytes = guest.command(
                'wc -c < /opt/bin/kas-control-center', timeout=15)
            check(binary_bytes.isdecimal(), 'web_binary_size_unavailable')
            binary_kib = (int(binary_bytes) + 1023) // 1024
            # One 96-MiB ceiling prevents an obviously unsuitable Web daemon,
            # while also publishing numeric evidence for tighter profiles.
            check(0 < idle_rss <= 96 * 1024, 'web_idle_rss_budget_exceeded')
        if home_default and reboot is not None:
            phase = 'REBOOT'
            reboot()
            phase = 'REBOOT_AUTOSTART'
            started = False
            for _ in range(20):
                code, result, _ = guest.execute(
                    'sh /opt/etc/init.d/S98kas-control-center status',
                    timeout=15)
                if code == 0 and result == 'RUNNING':
                    started = True
                    break
                time.sleep(3)
            check(started, 'web_not_running_after_reboot')
            phase = 'REBOOT_MEMORY'
            pid = guest.command('cat /opt/var/run/kas-control-center.pid', timeout=15)
            check(pid.isdecimal(), 'web_postboot_pid_unavailable')
            rss = guest.command(
                "awk '/^VmRSS:/ {print $2}' /proc/" + pid + "/status",
                timeout=15)
            check(rss.isdecimal(), 'web_postboot_rss_unavailable')
            postboot_rss = int(rss)
            check(0 < postboot_rss <= 96 * 1024,
                  'web_postboot_rss_budget_exceeded')
        if home_default:
            phase = 'HOME_ADDRESS'
            managed_port = managed_service_port(guest)
            iface = guest.command('ip -4 -o addr show dev br0', timeout=15)
            match = re.search(r'inet (\d+\.\d+\.\d+\.\d+)/(\d+)', iface)
            check(match is not None, 'web_home_bridge_address_missing')
            home_ip = ipaddress.IPv4Address(match.group(1))
            check(home_ip.is_private, 'web_home_not_private')
            phase = 'HOME_HTTP'
            guest.command("curl -fSs --noproxy '*' --max-time 5 "
                          "http://" + str(home_ip) + ":" + str(managed_port) + "/api/status >/dev/null")
            # LAN mode deliberately binds all router IPv4 addresses to
            # support the router-owned KeenDNS reverse proxy over loopback.
            # This is not a WAN firewall test. Verify the local route AND
            # retain a negative Host guard; old 'connection must fail'
            # asserted an obsolete bind policy and used curl without -f.
            phase = 'LOOPBACK_ROUTER_PROXY'
            check_managed_loopback(guest, managed_port)
        else:
            guest.command("curl -fSs --noproxy '*' --max-time 5 "
                          "http://127.0.0.1:18081/api/status >/dev/null")
        phase = 'SERVICE_STOP'
        guest.command('sh /opt/etc/init.d/S98kas-control-center stop', timeout=90)
        check(guest.command('sh /opt/etc/init.d/S98kas-control-center status') ==
              'NOT_RUNNING', 'web_service_stop_failed')
        if home_default:
            phase = 'PASSWORD_SETUP'
            # No KAS password by default. Then explicitly opt in to a private
            # LAN password while router-owned KeenDNS proxy auth is delegated.
            # All credentials here are disposable lab literals, never real.
            password_setup = (
                "umask 077; printf '%s\\n' 'lab-local-panel-password-1234'"
                " > /opt/etc/kas-control-center.password; "
                "printf '%s\\n' 'https://kas.lab.keenetic.pro'"
                " > /opt/etc/kas-control-center.proxy-origin")
            try:
                guest.command(password_setup, timeout=15)
            except Exception:
                print('KAS WEB: password file write failed', flush=True)
                raise
            managed_start(guest)
            phase = 'PASSWORD_REQUIRED'
            direct = guest.command(
                "curl -sS --noproxy '*' --max-time 5 -o /dev/null"
                " -w '%{http_code}' http://" + str(home_ip) +
                ":" + str(managed_port) + "/api/status", timeout=15)
            check(direct == '401', 'web_optional_password_not_enforced')
            phase = 'PASSWORD_ACCEPTED'
            permitted = guest.command(
                "curl -sS --noproxy '*' --max-time 5"
                " -u kas:lab-local-panel-password-1234 -o /dev/null"
                " -w '%{http_code}' http://" + str(home_ip) +
                ":" + str(managed_port) + "/api/status", timeout=15)
            check(permitted == '200', 'web_optional_password_rejected')
            phase = 'ROUTER_PROXY_AUTH_DELEGATION'
            via_router = guest.command(
                "curl -sS --noproxy '*' --max-time 5"
                " -H 'Host: kas.lab.keenetic.pro' -o /dev/null"
                " -w '%{http_code}' http://" + str(home_ip) +
                ":" + str(managed_port) + "/api/status", timeout=15)
            check(via_router == '200', 'web_router_proxy_required_second_password')
            guest.command('sh /opt/etc/init.d/S98kas-control-center stop', timeout=90)
            guest.command('rm -f /opt/etc/kas-control-center.password '
                          '/opt/etc/kas-control-center.proxy-origin', timeout=15)
        phase = 'SERVICE_REMOVE'
        guest.command('sh /opt/etc/init.d/S98kas-control-center remove', timeout=90)
        guest.command('test ! -e /opt/bin/kas-control-center && '
                      'test ! -e /opt/etc/init.d/S98kas-control-center && '
                      'test ! -e /opt/etc/kas-control-center.web.sha256')
        check(guest.command('sha256sum /opt/etc/mihomo/config.yaml').split()[0] ==
              before, 'web_lifecycle_modified_core_config')
        guest.command('test "$(pidof mihomo | wc -w)" -eq 1')
        phase = 'POSTCONDITIONS'
        if idle_rss is not None:
            print('KAS WEB MEMORY: binary_kib=%d idle_rss_kib=%d postboot_rss_kib=%s'
                  % (binary_kib, idle_rss,
                     str(postboot_rss) if postboot_rss is not None else 'NOT_TESTED'),
                  flush=True)
        evidence.check('KAS_WEB_LIFECYCLE', 'PASS', 'native_web_lifecycle_passed')
        print('KAS WEB: isolated install/start/stop/remove and core SHA: PASS',
              flush=True)
        return True
    except Exception:
        evidence.check('KAS_WEB_LIFECYCLE', 'FAIL', 'native_web_lifecycle_failed')
        # No guest data, URLs, credentials or command output in public logs.
        if isinstance(guest, ClassifiedGuest):
            last_failure = str(guest.last_failure)
            try:
                public_evidence = str(guest.public_failure_evidence())
            except Exception:
                public_evidence = 'unavailable'
        else:
            last_failure = 'unavailable'
            public_evidence = 'unavailable'
        print('KAS WEB: service lifecycle FAIL at ' + phase
              + ' (last probe: ' + last_failure + '; '
              + public_evidence + ')', flush=True)
        return False
    finally:
        # Do not delete managed files after any failure: ownership checks
        # on remove are authoritative; preserve private forensic evidence.
        try:
            guest.execute('rm -f /opt/lab/kas-web-manage.sh', timeout=15)
        except Exception:
            pass


def lifecycle(guest, mirror, revision, evidence, web_binary, reboot=None):
    evidence.check('KAS_WEB_IMPORT', 'NOT_TESTED', 'unattempted')
    # Public per-attempt failure classification for the FAIL line below.
    guest = ClassifiedGuest(guest)
    # Match the proven normal KAS lifecycle: trusted pinned sources and
    # guest TLS mapping must be prepared BEFORE any real installer invocation.
    try:
        prepare(guest, mirror, revision)
    except Exception:
        evidence.set('KAS_INSTALL', 'BLOCKED', 'verified_tls_source_failed')
        evidence.check('KAS_WEB_IMPORT', 'BLOCKED', 'prerequisite_blocked')
        return False
    if not install(guest, mirror, revision, evidence):
        evidence.check('KAS_WEB_IMPORT', 'BLOCKED', 'prerequisite_blocked')
        return False
    process_started = False
    phase = 'BINARY_TRANSFER'
    try:
        data = Path(web_binary).read_bytes()
        check(data[:4] == b'\x7fELF' and len(data) <= 32 * 1024 * 1024,
              'invalid_web_binary')
        # Actual ARM64 binary, transferred with SHA-256 integrity check.
        put_large_binary(guest, '/opt/lab/kas-web', data)
        phase = 'SERVER_START'
        # First prove the target ELF is runnable in the actual Ported guest,
        # independently of SSH backgrounding/HTTP/network diagnostics.
        phase = 'BINARY_EXEC'
        code, _, _ = guest.execute('/opt/lab/kas-web -help >/dev/null 2>&1',
                                    timeout=20)
        check(code == 0, 'web_binary_not_executable_on_guest')
        phase = 'WEB_LAUNCH'
        # Avoid depending on a BusyBox nohup applet; detach every fd in the
        # guest shell and record a PID. The KAS adapter still owns no service
        # at this point: this is a disposable smoke-test process only.
        guest.command(
            '/opt/lab/kas-web -listen 127.0.0.1:18081'
            ' </dev/null >/opt/lab/kas-web.log 2>&1 & echo $! > /opt/lab/kas-web.pid',
            timeout=15)
        process_started = True
        phase = 'HTTP_LISTEN'
        for _ in range(15):
            live, _, _ = guest.execute(
                'p=$(cat /opt/lab/kas-web.pid) && kill -0 "$p" 2>/dev/null',
                timeout=8)
            if live != 0:
                phase = 'WEB_PROCESS_EXITED'
                raise RuntimeError('web_process_not_running')
            rc, _, _ = guest.execute(
                "curl -fSs --noproxy '*' --connect-timeout 1 --max-time 3 "
                "http://127.0.0.1:18081/api/status >/dev/null", timeout=8)
            if rc == 0:
                break
            time.sleep(1)
        else:
            phase = 'WEB_HTTP_UNREACHABLE'
            raise RuntimeError('web_loopback_server_unavailable')
        phase = 'HTTP_GUARDS'
        # Negative checks must never run the importer.
        code = guest.command(
            "curl -sS --noproxy '*' --max-time 10"
            " -X POST -H 'Origin: http://untrusted.example'"
            " -H 'Content-Type: application/x-yaml' -H 'X-KAS-Confirm: apply'"
            " --data-binary 'mixed-port: 7890'"
            " -o /dev/null -w '%{http_code}' http://127.0.0.1:18081/api/config/import")
        check(code == '403', 'cross_origin_writes_accepted')
        code = guest.command(
            "curl -sS --noproxy '*' --max-time 10"
            " -H 'Host: attacker.example'"
            " -o /dev/null -w '%{http_code}' http://127.0.0.1:18081/api/status")
        check(code == '403', 'dns_rebinding_accepted')
        phase = 'GOOD_YAML'
        # Preserve the real installed YAML, append harmless syntax-valid marker.
        guest.command(
            'umask 077; cp /opt/etc/mihomo/config.yaml /opt/lab/web-original.yaml; '
            'cp /opt/lab/web-original.yaml /opt/lab/web-good.yaml; '
            "printf '\\n# KAS_WEB_TEST_MARKER\\n' >> /opt/lab/web-good.yaml")
        post(guest, '/opt/lab/web-good.yaml')
        await_operation(guest, 'OK')
        guest.command(
            'cmp -s /opt/etc/mihomo/config.yaml /opt/lab/web-good.yaml && '
            'cmp -s /opt/etc/mihomo/config.yaml.bak /opt/lab/web-original.yaml')
        phase = 'INVALID_YAML'
        # This is an actual Mihomo YAML parser rejection after staging,
        # not merely a frontend/body pre-validation error.
        guest.command(
            'cp /opt/lab/web-good.yaml /opt/lab/web-bad.yaml; '
            "printf '\\nweb_broken: [\\n' >> /opt/lab/web-bad.yaml")
        post(guest, '/opt/lab/web-bad.yaml')
        await_operation(guest, 'FAIL')
        guest.command('cmp -s /opt/etc/mihomo/config.yaml /opt/lab/web-good.yaml')
        phase = 'RESTORE_YAML'
        # Restore original through the *same Web->canonical importer path*.
        post(guest, '/opt/lab/web-original.yaml')
        await_operation(guest, 'OK')
        guest.command('cmp -s /opt/etc/mihomo/config.yaml /opt/lab/web-original.yaml')
        guest.command(
            'test ! -e /tmp/mihomo-lifecycle.lock.d && '
            'test ! -e /tmp/mihomo.maintenance && '
            'test "$(pidof mihomo | wc -w)" -eq 1')
        phase = 'POSTCONDITIONS'
        evidence.check('KAS_WEB_IMPORT', 'PASS', 'native_web_import_passed')
        print('KAS WEB: actual ARM64 HTTP upload -> canonical importer -> '
              'successful config, rejected invalid YAML, original restored: PASS', flush=True)
        if 'web/control-center/kas-web-manage.sh' in mirror.sources:
            # Stop the initially spawned smoke-test process before the
            # standalone service tries to own the same 127.0.0.1 port.
            phase = 'SERVICE_PREPARE'
            guest.command(
                'kill "$(cat /opt/lab/kas-web.pid)" 2>/dev/null || true',
                timeout=20)
            for _ in range(20):
                code, _, _ = guest.execute(
                    "curl -sS --noproxy '*' --connect-timeout 1 --max-time 2"
                    " -o /dev/null http://127.0.0.1:18081/api/status", timeout=5)
                if code != 0:
                    break
                time.sleep(1)
            else:
                raise RuntimeError('web_smoke_process_did_not_stop')
            process_started = False
            phase = 'OPT_IN_LIFECYCLE'
            return test_opt_in_service(guest, mirror, evidence, reboot=reboot)
        evidence.check('KAS_WEB_LIFECYCLE', 'NOT_TESTED', 'unattempted')
        return True
    except Exception as exc:
        evidence.check('KAS_WEB_IMPORT', 'FAIL', 'native_web_import_failed')
        # Public output is a fixed allowlisted phase name only, never a raw
        # guest exception/URL/config. Detailed command output remains private.
        print('KAS WEB: FAIL at ' + phase
              + ' (last probe: ' + guest.last_failure + ')', flush=True)
        return False
    finally:
        if process_started:
            try:
                guest.command(
                    'kill "$(cat /opt/lab/kas-web.pid)" 2>/dev/null || true; '
                    'rm -f /opt/lab/web-response.json /opt/lab/web-good.yaml '
                    '/opt/lab/web-bad.yaml /opt/lab/web-original.yaml '
                    '/opt/lab/kas-web /opt/lab/kas-web.pid /opt/lab/kas-web.log',
                    timeout=30)
            except Exception:
                pass
