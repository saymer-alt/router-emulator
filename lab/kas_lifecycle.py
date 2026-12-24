"""Run the real committed KAS scripts inside the authenticated disposable OS."""
import hashlib
import json
import re
import time
from pathlib import Path

from lab.kas_mirror import DOMAINS
from lab.run import send_monitor


def pinned_package_versions():
    """The exact MT/Trickle versions the lab mirror pins, single-sourced from
    kas-assets.lock.json: the mihomo release rotates upstream (1.19.33-2 was
    deleted from entware-go on 2026-11-11), so the installed-version check
    must not hardcode a string that the mirror cannot serve anymore."""
    lock = json.loads(Path(__file__).with_name('kas-assets.lock.json').read_text(encoding='utf8'))
    return 'mihomo - %s' % lock['mihomo_version'], 'magitrickle - %s' % lock['magitrickle_version']


def put(guest, path, data, mode='600'):
    if not re.fullmatch(r'/opt/[A-Za-z0-9_./-]+', path) or '..' in path.split('/'):
        raise ValueError('unsafe guest laboratory path')
    guest.command('umask 077; cat > ' + path + '; chmod ' + mode + ' ' + path, input_data=data)
    digest = guest.command('sha256sum ' + path).split()[0]
    if digest != hashlib.sha256(data).hexdigest():
        raise RuntimeError('guest source transfer digest mismatch')


def prepare(guest, mirror, revision):
    guest.command('mkdir -p /opt/lab')
    guest.command('/bin/ndmc -c "service dns-proxy"')
    for domain in DOMAINS:
        guest.command('/bin/ndmc -c "ip host ' + domain + ' 192.168.1.100"')
    ca = (mirror.private / 'ca.pem').read_bytes()
    put(guest, '/opt/lab/ca.pem', ca)
    guest.command('cat /opt/lab/ca.pem >> /opt/etc/ssl/certs/ca-certificates.crt')
    # The local service supplies real host UTC through the isolated mapping.
    # NTP and external time synchronization remain outside this offline test.
    clock = rb'''#!/opt/bin/sh
case "$1" in
  start|restart)
    stamp=$(curl -fSs --connect-timeout 2 --max-time 5 http://192.168.1.100/lab/clock) || exit 1
    case "$stamp" in ????-??-??\ ??:??:??) date -s "$stamp" >/dev/null ;; *) exit 1 ;; esac
    ;;
  stop) exit 0 ;;
esac
'''
    put(guest, '/opt/etc/init.d/S01lab-clock', clock, '700')
    guest.command('/opt/etc/init.d/S01lab-clock start')
    # Check the exact path that the native installer will use, with its normal
    # CA verification enabled. No -k / no-check-certificate or wrapper clients.
    url = 'https://raw.githubusercontent.com/saymer-alt/keenetic-auto-setup/' + revision + '/install.sh'
    digest = guest.command('curl -fSs --max-time 20 ' + url + ' | sha256sum').split()[0]
    expected = hashlib.sha256(mirror.sources['install.sh']).hexdigest()
    if digest != expected:
        raise RuntimeError('native verified TLS source delivery failed')
    for path, data in mirror.sources.items():
        if '/' not in path and path.endswith('.sh'):
            put(guest, '/opt/lab/' + path, data)
    guest.command('/bin/ndmc -c "system configuration save"; sync')


def plain(text):
    return re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', text)


class ContractFailure(RuntimeError):
    def __init__(self, reason):
        from lab.gates import REASONS
        if reason not in REASONS:
            raise ValueError('unapproved contract failure')
        self.reason = reason
        super().__init__(reason)


def changed_reason(before, after):
    files = {'/opt/etc/mihomo/config.yaml': 'mihomo_config_changed',
        '/opt/var/lib/magitrickle/config.yaml': 'magi_config_changed',
        '/opt/bin/mihomo_watchdog.sh': 'watchdog_changed',
        '/opt/etc/cron.5mins/mihomo_watchdog': 'watchdog_changed',
        '/opt/etc/ndm/netfilter.d/020-bypass_wa.sh': 'hook_changed',
        '/opt/etc/crontab': 'crontab_changed',
        '/opt/etc/keenetic-auto-setup/ownership.v1': 'ledger_changed'}
    for path, reason in files.items():
        if before['files'].get(path) != after['files'].get(path):
            return reason
    for key, reason in (('proxy', 'proxy_changed'), ('policy', 'policy_changed'),
                        ('ledger', 'ledger_changed'), ('netfilter', 'netfilter_changed'),
                        ('prerouting', 'netfilter_changed')):
        if before[key] != after[key]:
            return reason
    return 'idempotence_failed'


def installer_diagnostic(output, errors):
    """Report only fixed labels, never guest text or matched substrings."""
    out, stderr = plain(output), plain(errors)
    phase = 'UNCLASSIFIED'
    phases = (
        ('POLICY_BOUND', r'^\[setup\] bypass_wa policy bound to '),
        ('PROXY_TOGGLE', r'^\[setup\] Reapplying newly installed bypass hook via project Proxy\d+ down/up'),
        ('PROXY_RESTORED', r'^\[setup\] Project Proxy\d+ UP restored;'),
        ('WATCHDOG_BEGIN', r'^\[setup\] Installing watchdog\.\.\.'),
        ('WATCHDOG_INSTALL', r'^\[setup\] Installing canonical watchdog to '),
        ('WATCHDOG_READY', r'^\[setup\] (?:Watchdog installed \(new layout\)|New watchdog layout already in place)'),
        ('MIHOMO_SERVICE', r'^\[setup\] Mihomo binary/config '),
        ('SELF_CHECK', r'^\[(?:ok|info|FAIL)\] Mihomo (?:binary|daemon|init script)'),
        ('DNS_CHECK', r'^\[(?:ok|info|WARN)\] (?:MagiTrickle DNS|MT_DNS|MT_LISTENER)'),
        ('DONE', r'^\[OK\] Done'),
    )
    for line in out.splitlines():
        for label, pattern in phases:
            if re.match(pattern, line):
                phase = label
                break
    error_patterns = (
        ('PROXY_RESTORE', r'^\[ERROR\] Unable to restore Proxy\d+ UP'),
        ('WATCHDOG_PERMISSIONS', r'^\[ERROR\] Watchdog permissions'),
        ('WATCHDOG_LEDGER', r'^\[ERROR\] Cannot journal new watchdog'),
        ('MIHOMO_UNKNOWN', r'^\[ERROR\] Runtime UNKNOWN; service action aborted'),
        ('MIHOMO_STOP_UNPROVEN', r'^\[ERROR\] Cannot prove stop before service start'),
        ('MIHOMO_START_UNCONFIRMED', r'^\[ERROR\] Mihomo start/restart could not be confirmed'),
    )
    warn_patterns = (
        ('PROXY_DOWN', r'^\[WARN\] ProxyN DOWN transition failed'),
        ('WATCHDOG_DOWNLOAD', r'^\[WARN\] Watchdog download failed'),
        ('WATCHDOG_INCOMPLETE', r'^\[WARN\] Watchdog installation incomplete'),
        ('WATCHDOG_SANITY', r'^\[WARN\] Watchdog sanity marker missing'),
        ('MIHOMO_SERVICE', r'^\[WARN\] Mihomo (?:start|restart) failed'),
        ('MIHOMO_INIT', r'^\[WARN\] (?:Mihomo init script|Both /opt/etc/init.d/S28mihomo)'),
    )
    combined = out + '\n' + stderr
    def categories(patterns):
        return ','.join(label for label, pattern in patterns
                        if re.search(pattern, combined, re.M)) or 'NONE_RECOGNIZED'
    stderr_patterns = (
        ('NOT_FOUND', r'not found|No such file or directory'),
        ('PERMISSION', r'Permission denied|Operation not permitted'),
        ('NO_SPACE', r'No space left on device'),
        ('READ_ONLY', r'Read-only file system'),
        ('SYNTAX', r'syntax error|unexpected token'),
        ('IO', r'Input/output error'),
        ('TLS', r'certificate|SSL|TLS'),
        ('XTABLES_LOCK', r'xtables lock|Resource temporarily unavailable'),
        ('PROCESS_KILLED', r'(?m)^Killed\s*$'),
    )
    stderr_labels = ','.join(label for label, pattern in stderr_patterns
                             if re.search(pattern, stderr, re.I))
    return ('phase=%s error=%d error_category=%s warn_category=%s '
            'stderr_lines=%d stderr_category=%s'
            % (phase, combined.count('[ERROR]'), categories(error_patterns),
               categories(warn_patterns), len(stderr.splitlines()),
               stderr_labels or ('UNCLASSIFIED' if stderr.strip() else 'EMPTY')))


def install(guest, mirror, revision, evidence, foreign=None, legacy=None):
    evidence.set('KAS_INSTALL', 'NOT_TESTED', 'unattempted')
    code, output, errors = guest.execute('KEENETIC_AUTO_SETUP_REF=' + revision +
        ' sh /opt/lab/install.sh disk', timeout=900)
    # Fixed public categories over the private guest output: counts and
    # marker presence only, never installer or guest text. Emitted for both
    # outcomes — the legacy profile needs the markers even on PASS.
    out = plain(output)
    print('KAS INSTALL DIAGNOSTIC: exit=%d ok_done=%s skip_activation=%s '
          'policy_bound=%s bind_failed=%s policy_absent=%s '
          'bridge_incompatible=%s down_toggle=%s warn=%d fail=%d'
          % (code, '[OK] Done' in out,
             'Skipping proxy activation' in out,
             'policy bound to' in out,
             'Failed to bind bypass_wa policy' in out,
             'policy not found' in out,
             'not a compatible' in out,
             'down/up' in out,
             out.count('[WARN]'), out.count('[FAIL]')), flush=True)
    if code != 0 or '[OK] Done' not in out:
        print('KAS INSTALL FAILURE DETAIL: ' + installer_diagnostic(output, errors), flush=True)
        evidence.set('KAS_INSTALL', 'FAIL', 'native_installer_failed')
        return False
    installed = guest.command('opkg list-installed')
    mihomo_pin, magitrickle_pin = pinned_package_versions()
    if mihomo_pin not in installed or magitrickle_pin not in installed:
        evidence.set('KAS_INSTALL', 'FAIL', 'native_installer_failed')
        return False
    try:
        contract(guest, mirror, foreign, legacy)
    except ContractFailure as error:
        evidence.set('KAS_INSTALL', 'FAIL', error.reason)
        return False
    except Exception:
        evidence.set('KAS_INSTALL', 'FAIL', 'native_installer_failed')
        return False
    evidence.set('KAS_INSTALL', 'PASS', 'native_installer_passed')
    print('KAS INSTALL: actual pinned installer completed and packages verified', flush=True)
    return True


def doctor_warning_categories(output):
    """Fixed labels for warnings; never expose actual guest messages."""
    patterns = (
        ('MT_RULES_ABSENT', r'^magitrickled is running but no effective MT_'),
        ('MT_STOPPED', r'^magitrickled process is not running'),
        ('MT_DNS', r'^(?:DNS interception|DNS mode mismatch|configured DNS mode|magitrickled is running but DNS proxy|No port-53 remap|configured disableRemap53)'),
        ('PROXY_IPV4_DISABLED', r'^Project proxy .*: IPv4 runtime=disabled'),
        ('PROXY_SELECTION', r'^Proxy selection sanity:'),
        ('MISSING_DNS_FILTER', r'^Supported-profile component missing: dns-filter'),
        ('MISSING_NETFILTER', r'^Supported-profile component missing: opkg-kmod-netfilter'),
        ('WATCHDOG_LOG', r'^(?:Watchdog log|Log last updated|No healthy check|No .+ All good)'),
        ('WATCHDOG', r'^(?:Watchdog|Canonical watchdog|Unknown file at|Executable legacy watchdog|Restart outcome failures|Historical stability|Repeated failures)'),
        ('GITHUB', r'^(?:GitHub|Both raw\.githubusercontent\.com|No mihomo package|Package availability unverified|DNS resolution FAILED)'),
        ('MEMORY', r'^(?:Very low available memory|Low-RAM|External SWAP|256 MB-class)'),
        ('NAND', r'^(?:UBI |No UBI devices)'),
        ('MIHOMO', r'^(?:Mihomo |Multiple mihomo|Port |Contract port|config\.yaml)'),
    )
    counts = {}
    for line in plain(output).splitlines():
        if not line.startswith('[WARN] '):
            continue
        message = line[len('[WARN] '):]
        label = next((name for name, pattern in patterns
                      if re.search(pattern, message)), 'UNCLASSIFIED')
        counts[label] = counts.get(label, 0) + 1
    return ','.join('%s:%d' % (key, counts[key]) for key in sorted(counts)) or 'none'


def doctor(guest, evidence, revision):
    """Record the strict Doctor verdict and return whether independent checks
    may continue. A valid WARN stays BLOCKED/doctor_warning but is not a
    failed execution; FAIL or malformed output stops dependent operations."""
    try:
        code, output, errors = guest.execute('KEENETIC_AUTO_SETUP_REF=' + revision +
            ' sh /opt/lab/mihomo-doctor.sh', timeout=240)
    except Exception:
        evidence.set('KAS_DOCTOR', 'FAIL', 'native_doctor_failed')
        print('KAS DOCTOR: FAIL', flush=True)
        print('KAS DOCTOR DIAGNOSTIC: execution_error', flush=True)
        return False
    output = plain(output)
    for label, key in (('OK', 'doctor_ok'), ('WARN', 'doctor_warn'), ('FAIL', 'doctor_fail')):
        count = re.search(r'(?m)^' + label + r':\s+(\d+)', output)
        if count:
            evidence.measurement(key, int(count[1]))
    failures = re.search(r'(?m)^FAIL:\s+(\d+)', output)
    warnings = re.search(r'(?m)^WARN:\s+(\d+)', output)
    if (code == 0 and warnings and int(warnings[1]) == 0
            and failures and int(failures[1]) == 0
            and 'Overall status: OK' in output):
        evidence.set('KAS_DOCTOR', 'PASS', 'native_doctor_passed')
    elif (code == 1 and warnings and int(warnings[1]) > 0
          and failures and int(failures[1]) == 0
          and 'Overall status: WARN' in output):
        evidence.set('KAS_DOCTOR', 'BLOCKED', 'doctor_warning')
    else:
        evidence.set('KAS_DOCTOR', 'FAIL', 'native_doctor_failed')
    status = evidence.gates['KAS_DOCTOR']['status']
    print('KAS DOCTOR: ' + status, flush=True)
    print('KAS DOCTOR DIAGNOSTIC: exit=%d warnings=%s' %
          (code, doctor_warning_categories(output)), flush=True)
    return status in ('PASS', 'BLOCKED')


STABLE_FILES = ('/opt/etc/mihomo/config.yaml', '/opt/var/lib/magitrickle/config.yaml',
    '/opt/bin/mihomo_watchdog.sh', '/opt/etc/cron.5mins/mihomo_watchdog',
    '/opt/etc/ndm/netfilter.d/020-bypass_wa.sh', '/opt/etc/crontab',
    '/opt/etc/keenetic-auto-setup/ownership.v1')


def block(config, header):
    lines = config.splitlines()
    for index, line in enumerate(lines):
        if line.strip() == header and not line.startswith(' '):
            result = [line]
            for following in lines[index + 1:]:
                if following.startswith('!') or (following and not following.startswith((' ', '\t'))):
                    break
                result.append(following)
            return '\n'.join(result)
    raise RuntimeError('native configuration block missing')


def wait_services(guest, timeout=360, duplicate_grace=15.0):
    until = time.monotonic() + timeout
    duplicate_since = None
    while time.monotonic() < until:
        code, output, errors = guest.execute('pidof mihomo; pidof magitrickled')
        rows = output.splitlines()
        if any(len(line.split()) > 1 for line in rows):
            # A boot-time double start can briefly show a losing second PID
            # (or its zombie) while one daemon exits; a persistent duplicate
            # is still a contract failure after the bounded settle window.
            if duplicate_since is None:
                duplicate_since = time.monotonic()
            if time.monotonic() - duplicate_since >= duplicate_grace:
                raise ContractFailure('native_services_duplicate')
            time.sleep(1)
            continue
        duplicate_since = None
        if code == 0 and len(rows) == 2 and all(len(line.split()) == 1 and line.strip().isdigit() for line in rows):
            return
        time.sleep(3)
    raise ContractFailure('native_services_not_ready')


def netfilter_settled(rules, links):
    entries = [line for line in rules.splitlines() if line.startswith('-A ')]
    return (len(entries) == 3 and all(value in entries[index] for index, value in
        enumerate(('-j MARK', '-j CONNMARK --save-mark', '-j RETURN')))
        and len(links) == 1 and bool(re.search(r'--mark 0x0(?:/0xffffffff)? -j ', links[0])))


def classify_iptables_error(exit_code, stderr):
    """Reduce private guest stderr to a small allowlist of public categories.

    Real stderr may contain host-specific data. It must stay only in the
    existing private SSH log, never in the public CI output or reports.
    """
    if exit_code == 0:
        return None
    msg = stderr.lower()
    if ('no chain/target/match by that name' in msg
            or 'chain does not exist' in msg
            or 'chain not found' in msg):
        return 'CHAIN_MISSING'
    if ('xtables lock' in msg or 'another app is currently holding' in msg
            or 'resource temporarily unavailable' in msg
            or 'could not get lock' in msg or 'cannot lock' in msg):
        return 'XTABLES_LOCK'
    return 'COMMAND_NONZERO'


def read_iptables_diagnostic(guest, command, timeout=30):
    """Return output or fixed failure category; keep all raw output private."""
    try:
        code, output, stderr = guest.execute(command, timeout=timeout)
    except TimeoutError:
        return None, 'TIMEOUT'
    except (OSError, EOFError):
        return None, 'SSH_ERROR'
    except Exception as error:
        # Paramiko transport and channel exceptions need no full guest text.
        # Restrict the decision to the *class*, not a private message.
        if type(error).__name__ in ('SSHException', 'ChannelException',
                                    'AuthenticationException'):
            return None, 'SSH_ERROR'
        return None, 'PROBE_ERROR'
    if code != 0:
        return None, classify_iptables_error(code, stderr)
    return output, None


def wait_netfilter_settled(guest, budget=60):
    # KeeneticOS may rewrite Netfilter asynchronously after Proxy down/up.
    # Do not relax the three-entry rule and one PREROUTING link assertion.
    # Classify command failures on a bounded 60s deadline instead of
    # treating all failures as proof of missing/changing rules.
    until = time.monotonic() + budget
    probe_failures = 0
    content_samples = 0
    incomplete_samples = 0
    last_shape = None
    failures = {}

    def probe(command):
        # Each SSH command must share the outer settle deadline. A late
        # 30-second channel cannot silently extend the 60-second budget.
        remaining = until - time.monotonic()
        if remaining <= 0 and budget > 0:
            return None, 'TIMEOUT'
        # budget=0 is used by host tests to make a single diagnostic sample;
        # use a tiny positive transport timeout rather than 0/None.
        return read_iptables_diagnostic(
            guest, command, timeout=max(0.001, min(30.0, remaining)))

    while True:
        rules, reason = probe('iptables -t mangle -S _CUST_BYPASS_WA_')
        if reason is not None:
            failures['CHAIN_' + reason] = failures.get('CHAIN_' + reason, 0) + 1
            probe_failures += 1
        else:
            prerouting, reason = probe('iptables -t mangle -S PREROUTING')
            if reason is not None:
                failures['PREROUTING_' + reason] = (
                    failures.get('PREROUTING_' + reason, 0) + 1)
                probe_failures += 1
            else:
                links = [line for line in prerouting.splitlines()
                         if line.endswith(' -j _CUST_BYPASS_WA_')]
                content_samples += 1
                entries = [line for line in rules.splitlines() if line.startswith('-A ')]
                last_shape = (len(entries), len(links), len(entries) == 3 and all(
                    value in entries[index] for index, value in
                    enumerate(('-j MARK', '-j CONNMARK --save-mark', '-j RETURN'))))
                if netfilter_settled(rules, links):
                    # Without this marker, all successful CI runs hide brief
                    # missing-chain / lock / SSH problems that recovered.
                    if probe_failures or incomplete_samples:
                        categories = ','.join(
                            '%s:%d' % (key, failures[key])
                            for key in sorted(failures)) or 'none'
                        print('KAS SETTLE RECOVERED: probe_failures=%d '
                              'incomplete_samples=%d failure_categories=%s'
                              % (probe_failures, incomplete_samples, categories),
                              flush=True)
                    return rules, links
                incomplete_samples += 1
        if time.monotonic() >= until:
            # Keys only come from fixed enums and stage names, values are
            # integers. Never publish stderr/stdout, command text or secrets.
            counts = ','.join('%s:%d' % (key, failures[key])
                              for key in sorted(failures)) or 'none'
            print('KAS SETTLE DIAGNOSTIC: probe_failures=%d content_samples=%d '
                  'last_shape(entries,links,order_ok)=%s failure_categories=%s'
                  % (probe_failures, content_samples, last_shape, counts), flush=True)
            raise ContractFailure('native_rules_not_ready')
        # A full two-second retry delay must not overrun the shared deadline.
        time.sleep(min(2.0, max(0.0, until - time.monotonic())))

# Issue #50: a surviving KeeneticOS-side legacy-compatible bridge fixture.
# The description is deliberately non-canonical (never 'mihomo t2s<n>'); the
# functional signature is exactly what install.sh accepts for reuse.
LEGACY_BRIDGE_DESCRIPTION = 'user-legacy-bridge'


def legacy_bridge_shape(proxy_block):
    """The functional bridge signature plus a deliberately non-canonical name."""
    required = ('proxy protocol socks5', 'proxy socks5-udp',
                'proxy upstream 127.0.0.1 7890', LEGACY_BRIDGE_DESCRIPTION)
    if not all(value in proxy_block for value in required):
        return False
    if 'mihomo t2s' in proxy_block:
        return False
    return re.search(r'(?m)^\s+up\s*$', proxy_block) is not None


def legacy_bridge_resources(guest, with_ip_global=False):
    """Pre-seed a surviving legacy-compatible Proxy0 BEFORE the real installer.

    Fresh Entware profile: /opt must hold no KAS artifacts yet, while the
    KeeneticOS-side configuration already carries a functional bridge with a
    non-canonical description. The fixture block is returned verbatim so the
    post-install contract can require byte-identical preservation.

    with_ip_global adds 'interface ProxyN ip global auto' exactly as the KAS
    production create_project_proxy() does; the A/B pair isolates whether the
    lab image refuses 'permit global' for a bridge without it.
    """
    for path in ('/opt/bin/mihomo', '/opt/sbin/mihomo',
                 '/opt/etc/ndm/netfilter.d/020-bypass_wa.sh',
                 '/opt/etc/keenetic-auto-setup/ownership.v1'):
        if guest.execute('test -e ' + path)[0] == 0:
            raise RuntimeError('legacy-bridge profile requires a clean /opt')
    config = plain(guest.command('/bin/ndmc -c "show running-config"'))
    if re.search(r'(?m)^interface Proxy0\s*$', config):
        raise RuntimeError('legacy-bridge profile requires a free Proxy0')
    commands = ('interface Proxy0',
                'interface Proxy0 description "' + LEGACY_BRIDGE_DESCRIPTION + '"',
                'interface Proxy0 proxy protocol socks5',
                'interface Proxy0 proxy socks5-udp',
                'interface Proxy0 proxy upstream 127.0.0.1 7890')
    if with_ip_global:
        commands += ('interface Proxy0 ip global auto',)
    commands += ('interface Proxy0 up',)
    for command in commands:
        guest.command('/bin/ndmc -c "' + command + '"')
    proxy_block = block(plain(guest.command('/bin/ndmc -c "show running-config"')),
                        'interface Proxy0')
    if not legacy_bridge_shape(proxy_block):
        raise RuntimeError('legacy bridge fixture was not applied')
    guest.command('/bin/ndmc -c "system configuration save"; sync')
    return {'iface': 'Proxy0', 'proxy': proxy_block}


def contract(guest, mirror, foreign=None, legacy=None):
    wait_services(guest)
    def read(command, reason='native_command_failed'):
        try:
            return guest.command(command)
        except Exception as error:
            raise ContractFailure('native_command_timed_out' if isinstance(error, TimeoutError) else reason) from None
    ledger = read('cat /opt/etc/keenetic-auto-setup/ownership.v1', 'native_ownership_invalid')
    if guest.command('ls -ld /opt/etc/keenetic-auto-setup/ownership.v1').split()[0] != '-rw-------':
        raise ContractFailure('native_ownership_invalid')
    if not ledger.startswith('KAS_OWNERSHIP_V1\n'):
        raise ContractFailure('native_ownership_invalid')
    rows = ledger.splitlines()[1:]
    if len(rows) != len(set(rows)):
        raise ContractFailure('native_ownership_invalid')
    proxies = [row[12:] for row in rows if row.startswith('owned|proxy|')]
    # A reused legacy bridge (issue #50) is deliberately never owned by KAS:
    # the ledger must record zero owned proxies for the legacy profile.
    if len(proxies) != (0 if legacy else 1) or not all(
            re.fullmatch(r'Proxy\d+', value) for value in proxies):
        raise ContractFailure('native_proxy_invalid')
    if legacy and 'owned|proxy|' + legacy['iface'] in rows:
        raise ContractFailure('native_proxy_invalid')
    for package in ('mihomo', 'magitrickle'):
        if 'owned|package|' + package not in rows:
            raise ContractFailure('native_ownership_invalid')
    config = plain(guest.command('/bin/ndmc -c "show running-config"'))
    bridge = legacy['iface'] if legacy else proxies[0]
    try:
        proxy = block(config, 'interface ' + bridge)
    except RuntimeError:
        raise ContractFailure('native_proxy_invalid') from None
    if not all(value in proxy for value in ('proxy protocol socks5', 'proxy socks5-udp', 'proxy upstream 127.0.0.1 7890')):
        raise ContractFailure('native_proxy_invalid')
    if legacy:
        strip_newline = chr(10)
        if (proxy.rstrip(strip_newline) != legacy['proxy'].rstrip(strip_newline)
                or not legacy_bridge_shape(proxy)):
            raise ContractFailure('legacy_bridge_changed')
    try:
        policy = block(config, 'ip policy bypass_wa')
    except RuntimeError:
        # Fixed public categories only; guest text stays in the private SSH log.
        print('KAS CONTRACT: bypass_wa policy block absent', flush=True)
        raise ContractFailure('native_policy_invalid') from None
    if 'permit global ' + bridge not in policy:
        print('KAS CONTRACT: policy present, permit global ' + bridge + ' absent', flush=True)
        raise ContractFailure('native_policy_invalid')
    if not re.search(r'(?m)^\s+intercept enable\s*$', config):
        raise ContractFailure('native_dns_invalid')
    rules, links = wait_netfilter_settled(guest)
    hashes = {}
    for line in guest.command('sha256sum ' + ' '.join(STABLE_FILES)).splitlines():
        digest, path = line.split(None, 1)
        if not re.fullmatch('[a-f0-9]{64}', digest) or path not in STABLE_FILES:
            raise ContractFailure('native_file_digest_invalid')
        hashes[path] = digest
    expected = {'/opt/bin/mihomo_watchdog.sh': 'mihomo-watchdog.sh',
                '/opt/etc/ndm/netfilter.d/020-bypass_wa.sh': '020-bypass-wa.sh'}
    for path, source in expected.items():
        if hashes.get(path) != hashlib.sha256(mirror.sources[source]).hexdigest():
            raise ContractFailure('native_file_digest_invalid')
    if foreign is not None:
        try:
            preserved = block(config, 'interface Proxy0') == foreign['proxy']
        except RuntimeError:
            preserved = False
        if not preserved or 'owned|proxy|Proxy0' in rows:
            raise ContractFailure('foreign_proxy_changed')
        if foreign['cron'] not in guest.command('cat /opt/etc/crontab'):
            raise ContractFailure('foreign_cron_changed')
    # The real init script returns after spawning; PID existence precedes
    # listener readiness. Retry the actual transport, without service writes.
    until = time.monotonic() + 90
    while True:
        code, response, errors = guest.execute('curl -fSs --max-time 10 --proxy socks5h://127.0.0.1:7890 http://192.168.1.100/lab/health', timeout=15)
        if code == 0 and response == 'KEENETIC_LAB_HTTP_OK':
            break
        if time.monotonic() >= until:
            raise ContractFailure('native_socks_not_ready')
        time.sleep(2)
    return {'files': hashes, 'proxy': proxy, 'policy': policy, 'ledger': ledger,
            'netfilter': rules, 'prerouting': links[0]}


def foreign_resources(guest):
    config = plain(guest.command('/bin/ndmc -c "show running-config"'))
    if re.search(r'(?m)^interface Proxy0\s*$', config):
        raise RuntimeError('fresh foreign-resource profile requires a free Proxy0')
    for command in ('interface Proxy0', 'interface Proxy0 description lab-foreign',
                    'interface Proxy0 proxy protocol socks5',
                    'interface Proxy0 proxy upstream 127.0.0.1 1081', 'interface Proxy0 down'):
        guest.command('/bin/ndmc -c "' + command + '"')
    config = plain(guest.command('/bin/ndmc -c "show running-config"'))
    cron = '*/17 * * * * root /opt/lab/foreign-job'
    put(guest, '/opt/lab/foreign-job', b'#!/opt/bin/sh\nexit 0\n', '700')
    guest.command("printf '%s\\n' '" + cron + "' >> /opt/etc/crontab")
    guest.command('/bin/ndmc -c "system configuration save"; sync')
    return {'proxy': block(config, 'interface Proxy0'), 'cron': cron}


def idempotence(guest, mirror, revision, evidence, foreign, legacy=None):
    evidence.check('KAS_IDEMPOTENCE', 'NOT_TESTED', 'unattempted')
    before = contract(guest, mirror, foreign, legacy)
    code, output, errors = guest.execute('KEENETIC_AUTO_SETUP_REF=' + revision +
        ' sh /opt/lab/install.sh disk', timeout=600)
    after = contract(guest, mirror, foreign, legacy)
    # The reused legacy bridge must never see a second down/up toggle: the
    # production guard prints this exact skip on an existing stack + reuse.
    if legacy and 'Skipping proxy activation' not in plain(output):
        evidence.check('KAS_IDEMPOTENCE', 'FAIL', 'legacy_bridge_reactivated')
        return False
    if code != 0 or '[OK] Done' not in plain(output) or before != after:
        evidence.check('KAS_IDEMPOTENCE', 'FAIL', changed_reason(before, after) if before != after else 'native_installer_failed')
        return False
    evidence.check('KAS_IDEMPOTENCE', 'PASS', 'native_command_verified')
    if foreign:
        evidence.check('KAS_FOREIGN_RESOURCES', 'PASS', 'native_command_verified')
    print('KAS IDEMPOTENCE: files, ownership, policy, Proxy and foreign resources preserved', flush=True)
    return True


def reboot_contract(guest, mirror, foreign, phase):
    try:
        return contract(guest, mirror, foreign)
    except ContractFailure as error:
        if error.reason == 'native_rules_not_ready':
            # Read-only hook evidence; diagnostics must never repair the rules
            # or replace the original failing acceptance result.
            hook = 'UNKNOWN'
            try:
                code, output, _ = guest.execute(
                    'test -x /opt/etc/ndm/netfilter.d/020-bypass_wa.sh && '
                    'sha256sum /opt/etc/ndm/netfilter.d/020-bypass_wa.sh',
                    timeout=10)
                if code == 0:
                    expected = hashlib.sha256(mirror.sources['020-bypass-wa.sh']).hexdigest()
                    hook = 'MATCH' if output.split()[0] == expected else 'MISMATCH'
                else:
                    hook = 'NOT_VERIFIED'
            except Exception:
                pass
            print('KAS REBOOT NETFILTER: phase=%s hook=%s' % (phase, hook), flush=True)
        raise


def reboot(guest, mirror, evidence, context, foreign):
    # Fixed, sanitized phase markers for BOTH baseline and foreign scenarios.
    # Identify a pre-reset contract failure separately from QEMU reset and a
    # post-reset contract failure, without leaking guest output or relaxing
    # any native acceptance assertion.
    prefix = 'FOREIGN_REBOOT' if foreign is not None else 'BASELINE_REBOOT'
    print(prefix + '_PRE_CONTRACT', flush=True)
    before = reboot_contract(guest, mirror, foreign, 'PRE_RESET')
    guest.command('/bin/ndmc -c "system configuration save"; sync')
    guest.close()
    send_monitor(context['monitor'], 'system_reset')
    print(prefix + '_RESET_SENT', flush=True)
    time.sleep(5)
    guest.connect(300)
    print(prefix + '_POST_CONTRACT', flush=True)
    after = reboot_contract(guest, mirror, foreign, 'POST_RESET')
    if before != after:
        evidence.set('KAS_REBOOT', 'FAIL', 'native_reboot_failed')
        return False
    evidence.set('KAS_REBOOT', 'PASS', 'services_restored_after_reboot')
    print('KAS REBOOT: real services and configuration restored', flush=True)
    return True


def interrupted_repeat(guest, mirror, revision, evidence):
    evidence.check('KAS_INSTALL_INTERRUPTION', 'NOT_TESTED', 'unattempted')
    before = contract(guest, mirror)
    pending = b''
    signalled = False

    def services_verified(chunk):
        nonlocal pending, signalled
        pending = (pending + chunk)[-8192:]
        marker = b'Mihomo binary/config unchanged and daemon is running - restart skipped'
        if not signalled and marker in pending:
            signalled = True
            guest.command('p=$(cat /opt/lab/install.pid) || exit 1; '
                'case "$p" in ""|0|*[!0-9]*) exit 1;; esac; '
                'read owner start < /tmp/mihomo-lifecycle.lock.d/owner || exit 1; '
                '[ "$p" = "$owner" ] && kill -TERM "$p"')

    command = 'export KEENETIC_AUTO_SETUP_REF=' + revision + '; echo $$ > /opt/lab/install.pid; exec sh /opt/lab/install.sh disk'
    code, output, errors = guest.execute(command, timeout=600, on_stdout=services_verified)
    if not signalled or code == 0:
        evidence.check('KAS_INSTALL_INTERRUPTION', 'BLOCKED', 'rollback_not_exercised')
        return False
    guest.command('[ ! -e /tmp/mihomo-lifecycle.lock.d ] || exit 1; '
        'for p in /opt/bin/.mihomo_watchdog.sh.new.*; do [ ! -e "$p" ] || exit 1; done')
    if before != contract(guest, mirror):
        evidence.check('KAS_INSTALL_INTERRUPTION', 'FAIL', 'execution_failed')
        return False
    code, output, errors = guest.execute('KEENETIC_AUTO_SETUP_REF=' + revision +
        ' sh /opt/lab/install.sh disk', timeout=600)
    passed = code == 0 and '[OK] Done' in plain(output) and before == contract(guest, mirror)
    evidence.check('KAS_INSTALL_INTERRUPTION', 'PASS' if passed else 'FAIL',
                   'native_command_verified' if passed else 'execution_failed')
    print('KAS INSTALL INTERRUPTION: handled TERM and repeat-install recovery checked', flush=True)
    return passed


def wan_guard(guest, evidence):
    evidence.check('KAS_WAN_RESTART_GUARD', 'NOT_TESTED', 'unattempted')
    def identity():
        pid = guest.command('pidof mihomo')
        if not pid.isdigit():
            raise RuntimeError('one native Mihomo required')
        stat = guest.command('cat /proc/' + pid + '/stat')
        return pid, stat.rsplit(') ', 1)[1].split()[19]
    before = identity()
    observed = 0
    count_command = "grep -c 'WAN unreachable' /opt/var/log/mihomo_watchdog.log 2>/dev/null || true"
    # A normal cron run may already hold the per-run lock. The native script
    # then exits successfully without a probe; do not count that as evidence.
    for _ in range(4):
        count = int(guest.command(count_command) or '0')
        code, output, errors = guest.execute('sh /opt/bin/mihomo_watchdog.sh', timeout=120)
        # The normal watchdog writes its own log; the test never fabricates it.
        after = int(guest.command(count_command) or '0')
        observed += int(code == 0 and after > count)
        if identity() != before:
            evidence.check('KAS_WAN_RESTART_GUARD', 'FAIL', 'execution_failed')
            return False
        if observed == 2:
            break
        if after == count:
            time.sleep(3)
    evidence.check('KAS_WAN_RESTART_GUARD', 'PASS' if observed == 2 else 'FAIL',
                   'native_command_verified' if observed == 2 else 'execution_failed')
    print('KAS WATCHDOG: native offline-WAN path checked without restart', flush=True)
    return observed == 2


def update_and_rollback(guest, mirror, revision, evidence, foreign):
    evidence.check('KAS_UPDATE', 'NOT_TESTED', 'unattempted')
    before = contract(guest, mirror, foreign)
    command = 'export KEENETIC_AUTO_SETUP_REF=' + revision + '; echo $$ > /opt/lab/update.pid; exec sh /opt/lab/update-mihomo.sh --force'
    code, output, errors = guest.execute(command, timeout=600)
    if code != 0 or '[OK] Mihomo updated successfully' not in plain(output):
        evidence.check('KAS_UPDATE', 'FAIL', 'native_update_failed')
        evidence.set('KAS_ROLLBACK', 'BLOCKED', 'prerequisite_blocked')
        return False
    if before != contract(guest, mirror, foreign):
        evidence.check('KAS_UPDATE', 'FAIL', 'native_update_failed')
        return False
    evidence.check('KAS_UPDATE', 'PASS', 'native_command_verified')
    # --force is the updater's documented same-version replacement path. It
    # never grants downgrade, swap or uninstall authority. Inject TERM only
    # after the real atomic commit, exercising the production Phase-B trap.
    binary = guest.command('for p in /opt/sbin/mihomo /opt/bin/mihomo; do if [ -x "$p" ]; then echo "$p"; break; fi; done')
    state_paths = binary + ' /opt/etc/keenetic-auto-setup-mihomo.state'
    prior = guest.command('sha256sum ' + state_paths)
    pending = b''
    signalled = False

    def committed(chunk):
        nonlocal pending, signalled
        pending = (pending + chunk)[-8192:]
        if not signalled and b'Commit point passed: the new binary is the canonical Mihomo.' in pending:
            signalled = True
            guest.command('p=$(cat /opt/lab/update.pid) || exit 1; '
                'case "$p" in ""|0|*[!0-9]*) exit 1;; esac; '
                'read owner start < /tmp/mihomo-lifecycle.lock.d/owner || exit 1; '
                '[ "$p" = "$owner" ] && kill -TERM "$p"')

    code, output, errors = guest.execute(command, timeout=600, on_stdout=committed)
    restored = contract(guest, mirror, foreign)
    after = guest.command('sha256sum ' + state_paths)
    if not signalled:
        evidence.set('KAS_ROLLBACK', 'BLOCKED', 'rollback_not_exercised')
        return False
    if code == 0 or 'Rollback successful.' not in plain(output) or before != restored or prior != after:
        evidence.set('KAS_ROLLBACK', 'FAIL', 'native_rollback_failed')
        return False
    evidence.set('KAS_ROLLBACK', 'PASS', 'native_rollback_passed')
    print('KAS ROLLBACK: native post-commit TERM trap restored binary, metadata and service', flush=True)
    return True


def uninstall(guest, mirror, evidence, foreign, revision):
    if 'uninstall.sh' not in mirror.sources:
        # Some legitimate candidates (the stable channel today) intentionally
        # ship no transactional uninstall.sh (KAS #179/#192): full removal is
        # then NOT APPLICABLE to this revision. Report it honestly as BLOCKED
        # with the delivery reason — never a PASS, never a phase failure, and
        # never an anonymous controller crash. The rest of the lifecycle still
        # gates install/doctor/idempotence/reboot/rollback for the candidate.
        evidence.set('KAS_UNINSTALL', 'BLOCKED', 'uninstall_not_delivered')
        evidence.check('KAS_UNINSTALL_GUARD', 'BLOCKED', 'uninstall_not_delivered')
        print('KAS UNINSTALL: uninstall.sh not delivered by this KAS revision; '
              'full uninstall not applicable (BLOCKED)', flush=True)
        return True

    import json
    from pathlib import Path

    lock = json.loads(Path(__file__).with_name('kas-assets.lock.json').read_text())
    digest = hashlib.sha256(mirror.sources['uninstall.sh']).hexdigest()
    # Stable read-only inventory also recognizes the KAS-owned MT arch fragment.
    # All admitted digests keep the same blocked-removal and preservation checks.
    known_no_remove = digest in (lock['uninstall_no_remove_sha256'],
                                 lock['uninstall_inventory_s28_sha256'],
                                 lock.get('uninstall_inventory_mt_arch_sha256'))
    transactional = lock.get('uninstall_transactional_sha256', [])
    if not known_no_remove and (not isinstance(transactional, list) or digest not in transactional):
        evidence.set('KAS_UNINSTALL', 'BLOCKED', 'uninstall_candidate_unreviewed')
        evidence.check('KAS_UNINSTALL_GUARD', 'BLOCKED', 'uninstall_candidate_unreviewed')
        return False

    def guarded_state():
        return (
            contract(guest, mirror, foreign),
            sorted(guest.command('opkg list-installed').splitlines()),
            plain(guest.command('/bin/ndmc -c "show running-config"')),
            guest.command(
                'for f in /opt/etc/init.d/S28mihomo /opt/etc/init.d/S99mihomo; do '
                'if [ -L "$f" ] || [ -e "$f" ]; then '
                'ls -ldn "$f" || exit 1; '
                'if [ ! -L "$f" ] && [ -f "$f" ]; then sha256sum "$f" || exit 1; fi; '
                'else printf "absent %s\\n" "$f"; fi; done'
            ),
            guest.command('sha256sum /opt/lab/foreign-job') if foreign is not None else None,
        )

    def phase(marker):
        # Public fixed-format progress marker; the controller side owns it.
        print('KAS UNINSTALL PHASE: ' + marker, flush=True)
    phase('contract snapshot')
    before = guarded_state()
    phase('read-only --check')
    try:
        guest.command('sh /opt/lab/uninstall.sh --check')
    except RuntimeError:
        # A delivered-but-broken script is a candidate failure, never an
        # absent component: fail the phase closed instead of escaping as an
        # anonymous runner failure.
        evidence.set('KAS_UNINSTALL', 'FAIL', 'execution_failed')
        return False
    phase('read-only --plan')
    code, _, _ = guest.execute('sh /opt/lab/uninstall.sh --plan')
    if code != 0:
        evidence.set('KAS_UNINSTALL', 'FAIL', 'execution_failed')
        return False
    # Only the explicitly reviewed read-only scripts reach these commands.
    if known_no_remove:
        evidence.check('KAS_UNINSTALL_SNAPSHOT', 'BLOCKED', 'native_remove_not_implemented')
        evidence.check('KAS_TRANSACTION_GATE', 'BLOCKED', 'native_remove_not_implemented')
        for option in ('--remove', '--purge'):
            phase('code-3 guard ' + option)
            code, output, errors = guest.execute('sh /opt/lab/uninstall.sh ' + option, timeout=900)
            if code != 3 or '[BLOCKED]' not in output + errors or guarded_state() != before:
                evidence.set('KAS_UNINSTALL', 'FAIL', 'execution_failed')
                return False
        evidence.set('KAS_UNINSTALL', 'BLOCKED', 'native_remove_not_implemented')
        evidence.check('KAS_UNINSTALL_GUARD', 'PASS', 'native_command_verified')
        print('KAS UNINSTALL: native code-3 guard verified; no removal implemented by this KAS revision', flush=True)
        return True

    ready = False
    snapshot_name = None
    phase('snapshot --check')
    code, output, errors = guest.execute('sh /opt/lab/uninstall-snapshot.sh --check')
    if code == 0:
        phase('snapshot --create')
        code, output, errors = guest.execute('sh /opt/lab/uninstall-snapshot.sh --create')
        match = re.search(r'snapshot created: /opt/kas-uninstall-backups/([A-Za-z0-9_-]+)', output)
        if code == 0 and match:
            snapshot_name = match[1]
            code, output, errors = guest.execute('sh /opt/lab/uninstall-snapshot-verify.sh ' + snapshot_name)
            ready = code == 0
    evidence.check('KAS_UNINSTALL_SNAPSHOT', 'PASS' if ready else 'BLOCKED',
                   'native_command_verified' if ready else 'snapshot_gate_blocked')
    transaction = False
    if ready:
        phase('transaction gate --check')
        code, output, errors = guest.execute('sh /opt/lab/uninstall-transaction-gate.sh --check ' + snapshot_name)
        if code == 0:
            phase('transaction --prepare')
            code, output, errors = guest.execute('sh /opt/lab/uninstall-transaction.sh --prepare ' + snapshot_name)
            transaction = code == 0
            for line in (plain(output) + '\n' + errors).splitlines():
                if line.startswith(('[BLOCKED]', '[PASS]', '[REVIEW]', '[INFO]')):
                    print('KAS PREPARE GUEST: ' + line, flush=True)
    evidence.check('KAS_TRANSACTION_GATE', 'PASS' if transaction else 'BLOCKED',
                   'native_command_verified' if transaction else 'snapshot_gate_blocked')
    if not transaction:
        evidence.set('KAS_UNINSTALL', 'BLOCKED', 'snapshot_gate_blocked')
        return False
    phase('real --remove')
    code, output, errors = guest.execute('sh /opt/lab/uninstall.sh --remove', timeout=900)
    phase('--remove finished with exit %d' % code)

    # Real transactional removal: the journal-bearing engine must complete,
    # leave ONLY ledger-owned resources removed, accept an idempotent re-run,
    # and the guest must accept a clean reinstall afterwards.
    if code != 0 or '[PASS] KAS removal transaction complete' not in plain(output):
        for line in (plain(output) + '\n' + errors).splitlines():
            if line.startswith(('[BLOCKED]', '[PASS]', '[REVIEW]', '[INFO]')):
                print('KAS UNINSTALL GUEST: ' + line, flush=True)
        evidence.set('KAS_UNINSTALL', 'FAIL', 'native_uninstall_failed')
        return False
    if not removal_teardown_clean(guest, foreign):
        evidence.set('KAS_UNINSTALL', 'FAIL', 'native_uninstall_failed')
        return False
    phase('idempotent second --remove')
    code, output, errors = guest.execute('sh /opt/lab/uninstall.sh --remove', timeout=300)
    phase('second --remove finished with exit %d' % code)
    if code != 0 or 'already fully removed' not in plain(output):
        evidence.set('KAS_UNINSTALL', 'FAIL', 'native_uninstall_failed')
        return False
    evidence.check('KAS_UNINSTALL_GUARD', 'PASS', 'native_command_verified')
    print('KAS UNINSTALL: owned resources removed, foreign preserved, idempotent re-run PASS', flush=True)
    phase('clean reinstall')
    if not install(guest, mirror, revision, evidence, foreign):
        evidence.set('KAS_UNINSTALL', 'FAIL', 'native_uninstall_failed')
        return False
    phase('post-reinstall doctor')
    # Actual offline-WAN checks generate history; no fabricated healthy entry.
    if not wan_guard(guest, evidence):
        evidence.set('KAS_UNINSTALL', 'BLOCKED', 'execution_failed')
        return False
    if not doctor(guest, evidence, revision):
        verdict = evidence.gates['KAS_DOCTOR']
        evidence.set('KAS_UNINSTALL', verdict['status'], verdict['reason'])
        print('KAS UNINSTALL: removal and reinstall completed; Doctor ' + verdict['status'], flush=True)
        return False
    evidence.set('KAS_UNINSTALL', 'PASS', 'native_uninstall_passed')
    print('KAS UNINSTALL: clean reinstall completed; Doctor ' +
          evidence.gates['KAS_DOCTOR']['status'], flush=True)
    return True


def removal_teardown_clean(guest, foreign):
    """Every KAS-owned artifact is gone; user and foreign resources survive."""
    def absent(command):
        code, output, errors = guest.execute(command)
        return code != 0 or not output.strip()
    def present(command):
        code, output, errors = guest.execute(command)
        return code == 0 and bool(output.strip())

    def owned_proxy_removed(guest):
        # The engine records the interface it removed (journal line
        # 'owned-proxy ProxyN'). Assert THAT interface is absent; a foreign
        # ProxyN to another upstream must not influence this check.
        code, output, _ = guest.execute(
            'grep -m1 owned-proxy /opt/kas-uninstall-backups/*/transaction/journal.v1')
        if code != 0:
            return False
        match = re.search(r'owned-proxy (Proxy[0-9]+)', output)
        if not match:
            return False
        return absent('/bin/ndmc -c "show running-config" | grep -c "^interface ' + match.group(1) + '$"')

    checks = [
        ('locks and maintenance cleaned', guest.execute(
            'test ! -e /tmp/mihomo-lifecycle.lock.d && '
            'test ! -e /tmp/mihomo_watchdog.lock.d && '
            'test ! -e /tmp/mihomo.maintenance')[0] == 0),
        ('ledger removed', absent('cat /opt/etc/keenetic-auto-setup/ownership.v1')),
        ('watchdog wrapper removed', absent('cat /opt/etc/cron.5mins/mihomo_watchdog')),
        ('watchdog binary removed', absent('cat /opt/bin/mihomo_watchdog.sh')),
        ('netfilter hook removed', absent('cat /opt/etc/ndm/netfilter.d/020-bypass_wa.sh')),
        ('owned feed removed', absent('cat /opt/etc/opkg/magitrickle.conf')),
        ('owned cron schedule removed', absent("grep mihomo_watchdog /opt/etc/crontab")),
        ('mangle chain removed', absent('iptables -t mangle -S _CUST_BYPASS_WA_')),
        ('policy removed', absent('/bin/ndmc -c "show running-config" | grep -c "^ip policy bypass_wa$"')),
        ('owned proxy removed', owned_proxy_removed(guest)),
        ('packages removed', absent('opkg list-installed | grep -E "^(mihomo|magitrickle) "')),
        ('dns intercept preserved', present('/bin/ndmc -c "show running-config" | grep "intercept enable"')),
        ('journal complete', present('tail -n 1 /opt/kas-uninstall-backups/*/transaction/journal.v1 | grep -x complete')),
        ('rollback cache present', present('cat /opt/kas-uninstall-backups/*/packages/MANIFEST')),
    ]
    if foreign is not None:
        checks.append(('foreign proxy preserved',
                       present('/bin/ndmc -c "show running-config" | grep -A4 "^interface Proxy0$" | grep 1081')))
        checks.append(('foreign cron preserved',
                       present('grep foreign-job /opt/etc/crontab')))
    for label, ok in checks:
        if not ok:
            print('KAS UNINSTALL teardown: ' + label + ' FAILED', flush=True)
            return False
    return True


def lifecycle(guest, mirror, revision, evidence, context, private, phase):
    phase['name'] = 'KAS_INSTALL'
    evidence.set('KAS_INSTALL', 'NOT_TESTED', 'unattempted')
    try:
        prepare(guest, mirror, revision)
    except Exception:
        evidence.set('KAS_INSTALL', 'BLOCKED', 'verified_tls_source_failed')
        return False
    context['snapshot'](private / 'before-kas')
    if not install(guest, mirror, revision, evidence):
        return False
    if not wan_guard(guest, evidence):
        return False
    phase['name'] = 'KAS_DOCTOR'
    evidence.set('KAS_DOCTOR', 'NOT_TESTED', 'unattempted')
    if not doctor(guest, evidence, revision):
        return False
    if not idempotence(guest, mirror, revision, evidence, None):
        return False
    if not interrupted_repeat(guest, mirror, revision, evidence):
        return False
    phase['name'] = 'KAS_REBOOT'
    evidence.set('KAS_REBOOT', 'NOT_TESTED', 'unattempted')
    if not reboot(guest, mirror, evidence, context, None):
        return False
    phase['name'] = 'KAS_ROLLBACK'
    evidence.set('KAS_ROLLBACK', 'NOT_TESTED', 'unattempted')
    if not update_and_rollback(guest, mirror, revision, evidence, None):
        return False
    phase['name'] = 'KAS_UNINSTALL'
    evidence.set('KAS_UNINSTALL', 'NOT_TESTED', 'unattempted')
    return uninstall(guest, mirror, evidence, None, revision)


def foreign_profile(args, private, credentials, coldboot, mirror, port, tls_port, evidence):
    import json
    from types import SimpleNamespace
    from lab.gates import Evidence
    from lab.guest import Guest
    from lab.run import run
    evidence.check('KAS_FOREIGN_RESOURCES', 'NOT_TESTED', 'unattempted')
    root = private / 'foreign-profile'
    root.mkdir(mode=0o700)
    scenario = root / 'scenario.json'
    scenario.write_text(json.dumps({'name': 'Foreign Proxy and cron preservation',
        'evidence': 'KEENETIC_PORTED_EXPERIMENTAL', 'steps': coldboot + [
            {'action': 'wait_serial', 'pattern': 'Core::Server: system ready', 'timeout_sec': 240}]}))
    local = Evidence()
    completed = {'ok': False}
    started = {'probes': False}
    # The published check carries one fixed public label naming the actual
    # failing phase; guest text, UART output and configuration stay private.
    failure = {'reason': 'execution_failed', 'failed': False}

    def probes(**context):
        guest = Guest(credentials, root, deadline=context['deadline'])
        started['probes'] = True
        try:
            try:
                guest.connect(240)
            except TimeoutError:
                failure['reason'] = 'native_command_timed_out'
                failure['failed'] = True
                return
            except RuntimeError:
                failure['reason'] = 'authentication_rejected'
                failure['failed'] = True
                return
            failure['reason'] = 'verified_tls_source_failed'
            prepare(guest, mirror, args.kas_ref)
            failure['reason'] = 'foreign_setup_failed'
            foreign = foreign_resources(guest)
            failure['reason'] = 'native_installer_failed'
            if not install(guest, mirror, args.kas_ref, local, foreign):
                recorded = local.gates['KAS_INSTALL']
                if recorded['status'] == 'FAIL':
                    failure['reason'] = recorded['reason']
                    failure['failed'] = True
                return
            failure['reason'] = 'idempotence_failed'
            if not idempotence(guest, mirror, args.kas_ref, local, foreign):
                recorded = local.checks.get('KAS_IDEMPOTENCE')
                if recorded and recorded['status'] == 'FAIL':
                    failure['reason'] = recorded['reason']
                    failure['failed'] = True
                return
            if not reboot(guest, mirror, local, context, foreign):
                recorded = local.gates['KAS_REBOOT']
                failure['reason'] = recorded['reason'] if recorded['status'] == 'FAIL' else 'native_reboot_failed'
                failure['failed'] = recorded['status'] == 'FAIL'
                return
            completed['ok'] = uninstall(guest, mirror, local, foreign, args.kas_ref)
            if not completed['ok']:
                recorded = local.gates['KAS_UNINSTALL']
                failure['reason'] = recorded['reason'] if recorded['status'] == 'FAIL' else 'execution_failed'
                failure['failed'] = recorded['status'] == 'FAIL'
        except ContractFailure as error:
            failure['reason'] = error.reason
            failure['failed'] = True
        except TimeoutError:
            failure['reason'] = 'native_command_timed_out'
            failure['failed'] = True
        except RuntimeError:
            failure['reason'] = 'native_command_failed'
            failure['failed'] = True
        finally:
            guest.close()

    snapshot = private / 'before-kas'
    result = run(SimpleNamespace(scenario=scenario, emulator_root=args.emulator_root,
        nand_dir=snapshot / 'flash', opt_image=snapshot / 'opt.img',
        output_dir=root / 'uart', max_seconds=1500, preset='cudy-wr3000p-v1',
        lan_forwards='8080:80;8022:222', mirror_port=port,
        mirror_tls_port=tls_port, after_scenario=probes))
    passed = result == 0 and completed['ok']
    # The clean profile must not hide the foreign profile's Doctor verdict.
    verdict = local.gates['KAS_DOCTOR']
    evidence.check('KAS_FOREIGN_DOCTOR', verdict['status'], verdict['reason'])
    for key in ('doctor_ok', 'doctor_warn', 'doctor_fail'):
        if key in local.measurements:
            evidence.measurement('foreign_' + key, local.measurements[key])
    if passed:
        evidence.check('KAS_FOREIGN_RESOURCES', 'PASS', 'native_command_verified')
    else:
        if result != 0:
            # The UART scenario failed, or the controller hook raised; only a
            # scenario failure may be reported as a serial timeout.
            failure['reason'] = 'serial_timeout' if not started['probes'] else 'runner_failure'
        blocked = local.gates['KAS_UNINSTALL']
        # A FAIL from Doctor, uninstall or the probes must never be hidden
        # behind another component's BLOCKED status.
        if result != 0 or failure['failed'] or verdict['status'] == 'FAIL' or blocked['status'] == 'FAIL':
            reason = failure['reason']
            if result == 0 and not failure['failed']:
                reason = verdict['reason'] if verdict['status'] == 'FAIL' else blocked['reason']
            evidence.check('KAS_FOREIGN_RESOURCES', 'FAIL', reason)
        elif verdict['status'] == 'BLOCKED' or blocked['status'] == 'BLOCKED':
            evidence.check('KAS_FOREIGN_RESOURCES', 'BLOCKED',
                           verdict['reason'] if verdict['status'] == 'BLOCKED' else blocked['reason'])
        else:
            evidence.check('KAS_FOREIGN_RESOURCES', 'FAIL', failure['reason'])
    return passed

def legacy_bridge_phase(guest, mirror, revision, evidence, phase,
                        with_ip_global=False):
    """Issue #50 fixture phase: clean Entware + a surviving legacy bridge.

    Real pinned installer, real KeeneticOS netfilter.d, no mocks: the
    fixture only pre-seeds the KeeneticOS-side Proxy0 before the production
    install.sh runs.
    """
    phase['name'] = 'KAS_INSTALL'
    evidence.set('KAS_INSTALL', 'NOT_TESTED', 'unattempted')
    try:
        # Same verified-TLS delivery of the pinned production sources the
        # baseline lifecycle uses; no guest source is replaced by a mock.
        prepare(guest, mirror, revision)
    except Exception:
        evidence.set('KAS_INSTALL', 'BLOCKED', 'verified_tls_source_failed')
        return False
    try:
        fixture = legacy_bridge_resources(guest, with_ip_global)
    except Exception:
        evidence.set('KAS_INSTALL', 'BLOCKED', 'legacy_bridge_setup_failed')
        return False
    print('KAS LEGACY BRIDGE: pre-seeded Proxy0, non-canonical description, '
          'SOCKS5 UDP -> 127.0.0.1:7890, up', flush=True)
    if not install(guest, mirror, revision, evidence, None, fixture):
        # Known lab-image limitation, diagnosed with a one-shot retry of the
        # exact production bind command (KAS LEGACY BRIDGE BIND PROBE in run
        # 41251973752): KeeneticOS 5.1.8 ported refuses 'permit global' for a
        # bridge that predates the policy (retry_rc=122), while production
        # KeeneticOS accepts it (baseline/foreign profiles pass). The
        # KAS_INSTALL gate stays FAIL — nothing is hidden. The remaining
        # field-shape proof is reported separately, read-only: the live rule
        # chain and the real Doctor verdict.
        evidence.check('KAS_LEGACY_RULES', 'NOT_TESTED', 'unattempted')
        try:
            wait_netfilter_settled(guest)
            evidence.check('KAS_LEGACY_RULES', 'PASS', 'native_command_verified')
            print('KAS LEGACY BRIDGE RULES: full MARK/CONNMARK/RETURN chain '
                  'verified after the refused permit binding', flush=True)
        except ContractFailure as error:
            evidence.check('KAS_LEGACY_RULES', 'FAIL', error.reason)
        phase['name'] = 'KAS_DOCTOR'
        evidence.set('KAS_DOCTOR', 'NOT_TESTED', 'unattempted')
        doctor(guest, evidence, revision)
        return False
    phase['name'] = 'KAS_DOCTOR'
    evidence.set('KAS_DOCTOR', 'NOT_TESTED', 'unattempted')
    if not doctor(guest, evidence, revision):
        return False
    evidence.check('KAS_IDEMPOTENCE', 'NOT_TESTED', 'unattempted')
    if not idempotence(guest, mirror, revision, evidence, None, fixture):
        return False
    print('KAS LEGACY BRIDGE: bridge reused byte-identically, ledger has no '
          'owned proxy, repeat install skipped the reactivation toggle', flush=True)
    return True
