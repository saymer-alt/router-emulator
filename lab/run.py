#!/usr/bin/env python3
"""Headless, isolated and reproducible router-emulator scenario runner.

Stdlib only. Evidence levels are reported as provided by the scenario, never
upgraded on a successful run. Host WAN is restricted; LAN is localhost only.
All guest firmware/flash input stays on the local runner (never auto-uploaded).
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET


ALLOWED_ACTIONS = {"wait_serial", "send_serial", "probe_http", "reset", "sleep",
                   "telnet", "ssh"}
ALLOWED_EVIDENCE = {
    "OPENWRT_QEMU_SMOKE",
    "KEENETIC_PORTED_EXPERIMENTAL",
    "KEENETICOS_VIRTUAL",
}

# An NDMS CLI session can accept TCP and then stay silent (the 2026-11-14
# telnetd/ndm-CLI settle issue, commit 2c31f10): a fresh connection a few
# seconds later works. A slirp hostfwd stall behaves the same way from the
# host side. Reconnect on silence, but keep the same verified-answer rule.
TELNET_STALL_SECONDS = 15.0
# Only explicit NDMS CLI diagnostics are side-effect free; a sequence that
# transmitted anything else is never replayed automatically after a lost
# session (the answer was not verified, so repeating it is uncontrolled).
TELNET_DIAGNOSTIC_RE = re.compile(r"^\s*show\b")
TELNET_NO_REPLAY = ("telnet session lost after a state-changing command; "
                    "refusing uncontrolled replay")


def telnet_command_is_read_only(command):
    """Classify CLI input: only `show ...` diagnostics may be repeated."""
    return bool(TELNET_DIAGNOSTIC_RE.match(command))


def load_scenario(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("steps"), list) or not data["steps"]:
        raise ValueError("scenario must have a non-empty steps list")
    if data.get("evidence") not in ALLOWED_EVIDENCE:
        raise ValueError("scenario evidence must be explicitly classified")
    for index, step in enumerate(data["steps"], 1):
        if not isinstance(step, dict) or step.get("action") not in ALLOWED_ACTIONS:
            raise ValueError("step %d: unsupported action" % index)
        action = step["action"]
        if action == "wait_serial":
            re.compile(step["pattern"].encode())
            if "reject_pattern" in step:
                re.compile(step["reject_pattern"].encode())
        if action == "probe_http":
            url = urlsplit(step["url"])
            if url.scheme != "http" or url.hostname != "127.0.0.1" or url.username or url.password:
                raise ValueError("step %d: HTTP probe must target 127.0.0.1 only" % index)
            if "body_regex" in step:
                re.compile(step["body_regex"])
            statuses = step.get("statuses", [200])
            if not isinstance(statuses, list) or not statuses or not all(isinstance(x, int) for x in statuses):
                raise ValueError("step %d: statuses must be a nonempty list of codes" % index)
        if action == "send_serial":
            if ("text" in step) == ("credential" in step):
                raise ValueError("step %d: specify text or private credential, exclusively" % index)
            if "text" in step and ("\n" in step["text"] or "\r" in step["text"]):
                raise ValueError("step %d: one console command per step" % index)
            if "credential" in step and step["credential"] not in ("username", "password"):
                raise ValueError("step %d: unsupported credential field" % index)
            if not isinstance(step.get("enter", True), bool):
                raise ValueError("step %d: enter must be boolean" % index)
        if action in ("sleep", "wait_serial", "probe_http", "telnet", "ssh"):
            if float(step.get("seconds" if action == "sleep" else "timeout_sec", 0)) <= 0:
                raise ValueError("step %d: positive timeout/seconds required" % index)
        if action in ("telnet", "ssh"):
            port = step.get("port")
            if isinstance(port, bool) or not isinstance(port, int) or not 1024 <= port <= 65535:
                raise ValueError("step %d: port must be an integer in 1024..65535" % index)
            # The only reachable endpoints are the runner's own 127.0.0.1
            # forwards; no host field may broaden this.
            if "host" in step or "hostname" in step:
                raise ValueError("step %d: only 127.0.0.1 forwards are reachable" % index)
            for key in ("greeting", "expect"):
                if key in step:
                    re.compile(step[key].encode())
            if action == "telnet":
                if "greeting" not in step and "send" not in step:
                    raise ValueError("step %d: telnet step needs greeting or send" % index)
            else:
                if "greeting" in step:
                    raise ValueError("step %d: ssh has no greeting prompt" % index)
                if "send" not in step:
                    raise ValueError("step %d: ssh step needs send" % index)
            if "send" in step:
                if action == "ssh" and isinstance(step["send"], list):
                    raise ValueError("step %d: ssh send must be a single command" % index)
                sends = step["send"] if isinstance(step["send"], list) \
                    else [step["send"]]
                if not sends or not all(isinstance(item, str) for item in sends):
                    raise ValueError("step %d: send must be a string or a list of strings" % index)
                if any("\n" in item or "\r" in item for item in sends):
                    raise ValueError("step %d: one command per send item" % index)
                if "expect" not in step:
                    raise ValueError("step %d: sent command needs a verified answer" % index)
                # The guest echoes the command line: an answer marker that
                # matches the sent text could be faked by the echo itself.
                if re.search(step["expect"].encode(),
                             "\n".join(sends).encode()):
                    raise ValueError("step %d: echo-unsafe answer marker" % index)
            elif "expect" in step:
                raise ValueError("step %d: expect without send" % index)
    return data


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # Never leave localhost via HTTP redirect.


def probe_local_http(step):
    # Explicitly bypass proxy environment variables: never turn an HTTP probe
    # into a network request through a CI runner's configured proxy.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    req = urllib.request.Request(step["url"], headers={"User-Agent": "router-emulator-lab/1"})
    try:
        with opener.open(req, timeout=3) as response:
            status = response.status
            body = response.read(262144).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as error:
        status = error.code
        body = error.read(262144).decode("utf-8", errors="replace")
    return status in step.get("statuses", [200]) and (
        "body_regex" not in step or bool(re.search(step["body_regex"], body))
    )


def send_monitor(path, text):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(3)
        sock.connect(str(path))
        sock.sendall(text.encode() + b"\n")


def forwarded_ports(lan_forwards):
    """Host-side 127.0.0.1 ports the runner asked QEMU to forward."""
    ports = set()
    for token in lan_forwards.replace(",", ";").split(";"):
        token = token.strip()
        if token and ":" in token:
            ports.add(int(token.split(":")[0]))
    return ports


def validate_runtime_access(steps, forwards, credentials):
    """Fail fast before any guest work: interactive steps may only target
    ports the runner itself forwarded on 127.0.0.1, and steps with private
    credential placeholders need the credentials file."""
    for index, step in enumerate(steps, 1):
        if step["action"] in ("telnet", "ssh") and step["port"] not in forwards:
            raise ValueError("step %d: port %d is not forwarded via --lan-forwards"
                             % (index, step["port"]))
        if step["action"] in ("telnet", "ssh"):
            joined = "\n".join(send_items(step))
            if ("{username}" in joined or "{password}" in joined) \
                    and credentials is None:
                raise ValueError("step %d: credential placeholders need --credentials-file"
                                 % index)
    if any(step["action"] == "ssh" for step in steps) and credentials is None:
        raise ValueError("ssh steps need --credentials-file")


class TelnetCleaner:
    """Stateful filter leaving only the CLI's text stream.

    Strips IAC negotiation sequences (split across recv boundaries) and ANSI
    CSI escapes so regex matching sees the prompt and answers, never the
    protocol chatter.  The filtered stream is used for matching only; no
    guest bytes are logged."""

    def __init__(self):
        self._buf = b""

    def feed(self, raw):
        raw = self._buf + raw
        self._buf = b""
        out = bytearray()
        i, n = 0, len(raw)
        while i < n:
            byte = raw[i]
            if byte == 0xFF:
                if i + 1 >= n:
                    self._buf = raw[i:]
                    break
                cmd = raw[i + 1]
                if cmd in (0xFB, 0xFC, 0xFD, 0xFE):
                    if i + 2 >= n:
                        self._buf = raw[i:]
                        break
                    i += 3
                elif cmd == 0xFA:  # SB ... IAC SE
                    end = raw.find(b"\xff\xf0", i)
                    if end < 0:
                        self._buf = raw[i:]
                        break
                    i = end + 2
                else:
                    i += 2
            elif byte == 0x1B:
                if i + 1 >= n:
                    self._buf = raw[i:]
                    break
                if raw[i + 1:i + 2] == b"[":
                    j = i + 2
                    while j < n and not 0x40 <= raw[j] <= 0x7E:
                        j += 1
                    if j >= n:
                        self._buf = raw[i:]
                        break
                    i = j + 1
                else:
                    i += 2
            else:
                out.append(byte)
                i += 1
        return bytes(out)


def substitute_credentials(text, credentials):
    """Resolve {username}/{password} placeholders from the private runtime
    credentials.  The resolved text is only ever sent over the loopback
    socket; it is never logged or written into reports."""
    if "{username}" not in text and "{password}" not in text:
        return text
    if credentials is None:
        raise ValueError("credential placeholder without --credentials-file")
    return text.replace("{username}", credentials["username"]) \
               .replace("{password}", credentials["password"])


def send_items(step):
    """A telnet step sends one command (string) or a sequence of commands
    on the same CLI session (list), e.g. user-context configuration."""
    send = step.get("send")
    items = send if isinstance(send, list) else ([send] if send is not None else [])
    return list(items)


def run_telnet_step(step, forwards, credentials, deadline, ensure_running):
    """127.0.0.1-only telnet probe: optional greeting, one command or a
    command sequence, one verified answer.  Guest bytes are matched, never
    stored or logged; a closed or refused session is retried until the
    deadline (a freshly booted guest accepts hostfwd TCP before its daemon
    listens).  Reconnect replays the sequence only while no state-changing
    command was transmitted on the lost session; otherwise it fails closed.
    The verified-answer rule is never weakened by a reconnect."""
    port = step["port"]
    if port not in forwards:
        raise ValueError("telnet port %d is not in --lan-forwards" % port)
    cleaner = TelnetCleaner()
    greeting = (re.compile(step["greeting"].encode())
                if "greeting" in step else None)
    expect = (re.compile(step["expect"].encode())
              if "expect" in step else None)
    items = send_items(step)
    until = deadline(float(step["timeout_sec"]))
    sock = None
    pending = b""
    greeted = greeting is None
    last_send = 0.0
    last_rx = time.monotonic()
    sent_stateful = False
    queue = [substitute_credentials(item, credentials) for item in items]

    def restart_session():
        nonlocal sock, pending, greeted, last_send, last_rx, sent_stateful, queue
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        sock = None
        pending = b""
        greeted = greeting is None
        last_send = 0.0
        last_rx = time.monotonic()
        sent_stateful = False
        queue = [substitute_credentials(item, credentials) for item in items]
        time.sleep(0.5)

    try:
        while time.monotonic() < until:
            ensure_running()
            try:
                if sock is None:
                    sock = socket.create_connection(("127.0.0.1", port),
                                                    timeout=3)
                    sock.settimeout(0.5)
                    last_rx = time.monotonic()
                # Send before recv: a quiet CLI session must not block the
                # next item of the sequence (recv timeouts would otherwise
                # deadlock a session that answers only after the last item).
                if greeted and queue and time.monotonic() - last_send >= 0.4:
                    # The ndm CLI submits on LF; CR alone only echoes.  Items
                    # of a sequence follow with a short settle delay on the
                    # same session.
                    command = queue.pop(0)
                    if not telnet_command_is_read_only(command):
                        sent_stateful = True
                    sock.sendall(command.encode() + b"\n")
                    last_send = time.monotonic()
                if greeted and not queue and expect is None:
                    return  # greeting-only step: prompt reached
                chunk = sock.recv(65536)
            except socket.timeout:
                if sock is not None and time.monotonic() - last_rx >= TELNET_STALL_SECONDS:
                    if sent_stateful:
                        raise RuntimeError(TELNET_NO_REPLAY)
                    restart_session()
                continue
            except OSError:
                if sent_stateful:
                    raise RuntimeError(TELNET_NO_REPLAY)
                restart_session()
                continue
            if not chunk:
                if sent_stateful:
                    raise RuntimeError(TELNET_NO_REPLAY)
                restart_session()
                continue
            last_rx = time.monotonic()
            pending = (pending + cleaner.feed(chunk))[-1048576:]
            if not greeted:
                match = greeting.search(pending)
                if match:
                    pending = pending[match.end():]
                    greeted = True
            if expect is not None and greeted and not queue \
                    and expect.search(pending):
                return
        raise TimeoutError("telnet marker not reached"
                           if expect is not None else "telnet greeting not reached")
    finally:
        if sock is not None:
            sock.close()


def safe_step_failure_reason(action, error):
    """Classify known SSH failures without leaking guest output or commands.

    Only fixed controller-generated categories are exposed. Unexpected
    exceptions keep the existing generic, secret-safe diagnostic.
    """
    if isinstance(error, TimeoutError):
        return type(error).__name__ + ": " + str(error)
    if action == "telnet" and isinstance(error, RuntimeError) \
            and str(error) == TELNET_NO_REPLAY:
        return "RuntimeError: telnet_no_safe_replay"
    if action == "ssh" and isinstance(error, RuntimeError):
        message = str(error)
        if message == "ssh answer marker not matched":
            return "RuntimeError: ssh_answer_mismatch"
        if message == "ssh authentication rejected":
            return "RuntimeError: ssh_authentication_rejected"
        match = re.fullmatch(r"ssh command exited with status ([0-9]{1,3})", message)
        if match and 1 <= int(match.group(1)) <= 255:
            return "RuntimeError: ssh_exit_nonzero_%d" % int(match.group(1))
    return type(error).__name__ + ": step execution failed"


def verify_ssh_response(exit_status, output, expected):
    """Require both remote command success and an answer not faked by the command."""
    if exit_status != 0:
        raise RuntimeError("ssh command exited with status %d" % exit_status)
    if not expected.search(output):
        raise RuntimeError("ssh answer marker not matched")


def run_ssh_step(step, credentials, forwards, deadline, ensure_running):
    """127.0.0.1-only SSH exec with private per-run credentials: one
    command, one verified answer.  Output goes nowhere except the in-memory
    match; the host key of the disposable guest is pinned per run."""
    port = step["port"]
    if port not in forwards:
        raise ValueError("ssh port %d is not in --lan-forwards" % port)
    import paramiko  # lazy: keeps the runner stdlib-only without ssh steps

    expect = re.compile(step["expect"].encode())
    until = deadline(float(step["timeout_sec"]))
    pinned_key = None
    while time.monotonic() < until:
        ensure_running()
        client = None
        try:
            if pinned_key is None:
                with socket.create_connection(("127.0.0.1", port),
                                              timeout=5) as probe:
                    transport = paramiko.Transport(probe)
                    try:
                        transport.start_client(timeout=10)
                        pinned_key = transport.get_remote_server_key()
                    finally:
                        transport.close()
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
            client.get_host_keys().add("[127.0.0.1]:%d" % port,
                                       pinned_key.get_name(), pinned_key)
            client.connect("127.0.0.1", port=port,
                           username=credentials["username"],
                           password=credentials["password"],
                           allow_agent=False, look_for_keys=False,
                           timeout=5, banner_timeout=10, auth_timeout=10)
            stdin, stdout, _ = client.exec_command(
                step["send"],
                timeout=max(1, int(until - time.monotonic())))
            stdin.close()
            channel = stdout.channel
            data = b""
            while True:
                if time.monotonic() >= until:
                    raise TimeoutError("ssh answer marker not reached")
                if channel.recv_ready():
                    data = (data + channel.recv(65536))[-262144:]
                if channel.recv_stderr_ready():
                    data = (data + channel.recv_stderr(65536))[-65536:]
                if channel.exit_status_ready() and not channel.recv_ready() \
                        and not channel.recv_stderr_ready():
                    break
                time.sleep(0.025)
            # No PASS from text alone: a failing command may print the expected
            # marker before returning non-zero (e.g. partial opkg install).
            exit_status = channel.recv_exit_status()
            client.close()
            client = None
            verify_ssh_response(exit_status, data, expect)
            return
        except paramiko.AuthenticationException:
            if client:
                client.close()
            raise RuntimeError("ssh authentication rejected") from None
        except (OSError, EOFError, paramiko.SSHException):
            if client:
                client.close()
            time.sleep(2)
    raise TimeoutError("ssh marker not reached")


def serial_payload(step, credentials=None):
    if "credential" in step:
        if credentials is None:
            raise ValueError("private credentials required")
        text = credentials[step["credential"]]
    else:
        text = step["text"]
    return text.encode() + (b"\r" if step.get("enter", True) else b"")


def monitor_wait(path, command):
    """Wait for the monitor acknowledgement before copying paused disks."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        sock.connect(str(path))
        greeting = b''
        while b'(qemu)' not in greeting:
            part = sock.recv(65536)
            if not part:
                raise RuntimeError('monitor disconnected')
            greeting += part
        sock.sendall(command.encode() + b'\n')
        response = b''
        while b'(qemu)' not in response:
            part = sock.recv(65536)
            if not part:
                raise RuntimeError('monitor disconnected')
            response += part
        if b'Error:' in response:
            raise RuntimeError('monitor command rejected')


class SerialRxProgress:
    """Count guest-to-host socket bytes, never store/print serial contents.

    This is diagnostic-only: observing new RX bytes does not prove that the
    NDM login prompt is ready, and observing none does not locate the stall.
    """

    def __init__(self):
        self._guard = threading.Lock()
        self._received = 0
        self._state = "NOT_CONNECTED"

    def connected(self):
        with self._guard:
            self._state = "OPEN"

    def received(self, count):
        with self._guard:
            self._received += count

    def closed(self, status):
        if status not in ("EOF", "SOCKET_ERROR"):
            raise ValueError("unrecognized socket state")
        with self._guard:
            self._state = status

    def snapshot(self):
        with self._guard:
            return self._received, self._state


def uart_login_timeout_category(rx_before, rx_after, socket_state, qemu_running):
    """Render fixed public labels only; no guest log, auth, or input bytes."""
    if (type(rx_before) is not int or type(rx_after) is not int
            or rx_before < 0 or rx_after < rx_before
            or socket_state not in ("OPEN", "EOF", "SOCKET_ERROR", "NOT_CONNECTED")
            or type(qemu_running) is not bool):
        return "UART LOGIN DIAG: UNAVAILABLE"
    activity = "SOME" if rx_after > rx_before else "NONE"
    process = "RUNNING" if qemu_running else "EXITED"
    return ("UART LOGIN DIAG: guest_rx_after_enter=%s socket=%s qemu=%s"
            % (activity, socket_state, process))


def drain_serial(reader, progress=None):
    """Drain guest UART without retaining output; optional thread-safe counters."""
    while True:
        try:
            payload = reader.recv(65536)
            if not payload:
                if progress is not None:
                    progress.closed("EOF")
                return
            if progress is not None:
                progress.received(len(payload))
        except socket.timeout:
            continue
        except OSError:
            if progress is not None:
                progress.closed("SOCKET_ERROR")
            return


def write_report(out, scenario, steps, outcome, reason, elapsed):
    out.mkdir(parents=True, exist_ok=True)
    os.chmod(out, 0o700)
    report = {
        "scenario": scenario["name"],
        "evidence": scenario["evidence"],
        "outcome": outcome,
        "elapsed_seconds": round(elapsed, 2),
        "steps": steps,
        "failure": reason,
        "warning": "Virtual test evidence is NOT physical-router acceptance.",
    }
    (out / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    suite = ET.Element("testsuite", name=scenario["name"], tests=str(len(steps)),
                       failures=str(sum(x["outcome"] == "FAIL" for x in steps)),
                       time=str(round(elapsed, 2)))
    for row in steps:
        test = ET.SubElement(suite, "testcase", name=row["action"],
                             time=str(row["elapsed_seconds"]))
        if row["outcome"] == "FAIL":
            ET.SubElement(test, "failure", message=row.get("reason", "step failed"))
    ET.ElementTree(suite).write(out / "junit.xml", encoding="utf-8", xml_declaration=True)


def storage_args(source, work, node):
    source = Path(source)
    if node not in ('labopt', 'labarchive') or source.is_symlink() or not source.is_file() or source.suffix != '.img':
        raise ValueError('USB input must be a regular .img file')
    # Each virtual drive receives a separate disposable copy.
    copy = Path(work) / ('opt.img' if node == 'labopt' else 'labarchive.img')
    shutil.copyfile(source.resolve(), copy)
    return ['-drive', 'if=none,id=%s,format=raw,file=%s' % (node, copy),
            '-device', 'usb-storage,drive=' + node]


def run(args):
    scenario = load_scenario(args.scenario)
    credentials = None
    if getattr(args, "credentials_file", None):
        cp = Path(args.credentials_file)
        if cp.is_symlink() or not cp.is_file():
            raise ValueError("invalid private credentials file")
        if os.name == "posix" and cp.stat().st_mode & 0o077:
            raise ValueError("credentials file must be private (0600)")
        credentials = json.loads(cp.read_text(encoding="utf8"))
        if (not isinstance(credentials, dict)
                or not re.fullmatch(r"[a-z][a-z0-9_-]{2,30}", credentials.get("username", ""))
                or not re.fullmatch(r"[A-Za-z0-9_-]{24,128}", credentials.get("password", ""))):
            raise ValueError("invalid lab credential format")
    forwards = forwarded_ports(args.lan_forwards)
    validate_runtime_access(scenario["steps"], forwards, credentials)
    root = Path(args.emulator_root).resolve()
    source = Path(args.nand_dir).resolve()
    if not (root / "emulator.sh").is_file():
        raise ValueError("missing emulator.sh")
    if not source.is_dir():
        raise ValueError("NAND/flash input directory missing")
    out = Path(args.output_dir).resolve()
    # Never reuse UART logs: a prior successful boot could fake a new PASS.
    if out.exists() and any(out.iterdir()):
        raise ValueError("output directory must be new or empty")
    out.mkdir(parents=True, exist_ok=True)
    if source == out or out in source.parents or source in out.parents:
        raise ValueError("flash input and reports must be in separate directories")

    # Private workspace, snapshot copy prevents QEMU writes to caller's flash.
    # Never attach the original (potentially production) NAND image directly.
    workbase = root / "work"
    workbase.mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="keenlab-", dir=workbase))
    nand = work / "flash"
    logdir = out / "console"
    logdir.mkdir(exist_ok=True)
    monitor = work / "monitor.sock"
    serial = work / "serial.sock"
    app_log = out / "emulator.log"
    proc = None
    conn = None
    serial_progress = SerialRxProgress()
    login_enter_rx_count = None
    rows = []
    failure = None
    begin = time.monotonic()
    hard_deadline = begin + args.max_seconds
    cursor = 0
    logfile = None
    app_fd = None

    def snapshot(destination):
        destination = Path(destination).resolve()
        if destination.exists():
            raise ValueError('private snapshot destination must be new')
        destination.mkdir(parents=True, mode=0o700)
        monitor_wait(monitor, 'stop')
        try:
            shutil.copytree(nand, destination / 'flash')
            if (work / 'opt.img').is_file():
                shutil.copyfile(work / 'opt.img', destination / 'opt.img')
                os.chmod(destination / 'opt.img', 0o600)
        finally:
            monitor_wait(monitor, 'cont')

    def ensure_running():
        if time.monotonic() >= hard_deadline:
            raise TimeoutError("scenario overall time budget exceeded")
        if proc.poll() is not None:
            raise RuntimeError("emulator exited unexpectedly (exit=%s)" % proc.returncode)

    def deadline(seconds):
        return min(hard_deadline, time.monotonic() + seconds)

    def console_file():
        nonlocal logfile
        if logfile is None:
            found = sorted(logdir.glob("console_*.log"))
            if found:
                logfile = found[-1]
        return logfile

    def wait_serial(pattern, seconds, reject_pattern=None):
        nonlocal cursor
        rx = re.compile(pattern.encode())
        reject = re.compile(reject_pattern.encode()) if reject_pattern else None
        until = deadline(seconds)
        # Read in bytes: read cursor is valid despite guest reboot, and regex
        # cannot accidentally match a message from an earlier boot stage.
        pending = b""
        while time.monotonic() < until:
            ensure_running()
            path = console_file()
            if path and path.exists():
                with path.open("rb") as inp:
                    inp.seek(cursor)
                    new = inp.read()
                    if new:
                        cursor += len(new)
                        pending = (pending + new)[-1048576:]
                        match = rx.search(pending)
                        rejected = reject.search(pending) if reject else None
                        if rejected and (not match or rejected.start() < match.start()):
                            raise RuntimeError("guest rejected serial stage")
                        if match:
                            # Preserve bytes after the match for the next step;
                            # boot messages can arrive in a single log write.
                            cursor = cursor - len(pending) + match.end()
                            return
            time.sleep(0.25)
        raise TimeoutError("serial marker not reached")

    def ensure_serial():
        nonlocal conn
        until = deadline(10)
        while time.monotonic() < until:
            ensure_running()
            try:
                conn = socket.socket(socket.AF_UNIX)
                conn.settimeout(2)
                conn.connect(str(serial))
                serial_progress.connected()
                threading.Thread(target=drain_serial, args=(conn, serial_progress),
                                 daemon=True).start()
                return
            except OSError:
                if conn:
                    conn.close()
                    conn = None
                time.sleep(0.2)
        raise TimeoutError("QEMU serial socket unavailable")

    try:
        shutil.copytree(source, nand, symlinks=False)
        app_fd = app_log.open("wb")
        command = [
            str(root / "emulator.sh"), "-P", args.preset, "-n", str(nand),
            "-w", "offline", "-l", "user", "-u", "none",
            "-S", str(serial), "-m", str(monitor), "-L", str(logdir),
            "-o", "lan-forwards=%s" % args.lan_forwards,
        ]
        if getattr(args, "opt_image", None):
            command += ['--'] + storage_args(args.opt_image, work, 'labopt')
        if getattr(args, 'archive_image', None):
            if '--' not in command:
                command += ['--']
            command += storage_args(args.archive_image, work, 'labarchive')
        env = os.environ.copy()
        # Caller environment cannot silently add an external slirp tunnel.
        env.pop("WAN_EXTRA", None)
        env.pop("LAN_EXTRA", None)
        if getattr(args, "mirror_port", None):
            # A single explicit guest-to-loopback mapping. Both slirp networks
            # remain restrict=on; no arbitrary WAN or host filesystem access.
            port = int(args.mirror_port)
            if not 1024 <= port <= 65535:
                raise ValueError("invalid loopback mirror port")
            env["LAN_EXTRA"] = ",guestfwd=tcp:192.168.1.100:80-cmd:socat STDIO TCP4:127.0.0.1:%d" % port
            if getattr(args, 'mirror_tls_port', None):
                tls_port = int(args.mirror_tls_port)
                if not 1024 <= tls_port <= 65535:
                    raise ValueError('invalid loopback TLS mirror port')
                env['LAN_EXTRA'] += ',guestfwd=tcp:192.168.1.100:443-cmd:socat STDIO TCP4:127.0.0.1:%d' % tls_port
        if getattr(args, 'rtsp_port', None):
            port = int(args.rtsp_port)
            if not 1024 <= port <= 65535:
                raise ValueError('invalid loopback RTSP port')
            env['LAN_EXTRA'] = env.get('LAN_EXTRA', '') + ',guestfwd=tcp:192.168.1.100:554-cmd:socat STDIO TCP4:127.0.0.1:%d' % port
        proc = subprocess.Popen(command, cwd=root, stdout=app_fd,
                                stderr=subprocess.STDOUT, start_new_session=True, env=env,
                                umask=0o077)
        if any(step["action"] == "send_serial" for step in scenario["steps"]):
            ensure_serial()
        for index, step in enumerate(scenario["steps"], 1):
            action = step["action"]
            start = time.monotonic()
            print("[%d/%d] %s" % (index, len(scenario["steps"]), action), flush=True)
            try:
                if action == "wait_serial":
                    wait_serial(step["pattern"], float(step["timeout_sec"]), step.get("reject_pattern"))
                elif action == "probe_http":
                    until = deadline(float(step["timeout_sec"]))
                    while time.monotonic() < until:
                        ensure_running()
                        try:
                            if probe_local_http(step):
                                break
                        except (OSError, ValueError):
                            pass
                        time.sleep(1)
                    else:
                        raise TimeoutError("HTTP localhost response did not match")
                elif action == "send_serial":
                    if conn is None:
                        ensure_serial()
                    payload = serial_payload(step, credentials)
                    # The next stage is specifically the first NDM login
                    # prompt; snapshot guest RX *before* sending an empty CR.
                    # No credential, serial text, or command is logged.
                    following = (scenario["steps"][index]
                                 if index < len(scenario["steps"]) else {})
                    if (payload == b"\r"
                            and following.get("action") == "wait_serial"
                            and following.get("pattern") == "Login:"):
                        login_enter_rx_count = serial_progress.snapshot()[0]
                    conn.sendall(payload)
                elif action == "reset":
                    # Mark the log EOF BEFORE reset, so BL2 from first boot
                    # cannot be mistaken for a second boot.
                    path = console_file()
                    cursor = path.stat().st_size if path and path.exists() else 0
                    send_monitor(monitor, "system_reset")
                elif action == "sleep":
                    until = deadline(float(step["seconds"]))
                    while time.monotonic() < until:
                        ensure_running()
                        time.sleep(0.25)
                elif action == "telnet":
                    run_telnet_step(step, forwards, credentials, deadline,
                                    ensure_running)
                elif action == "ssh":
                    run_ssh_step(step, credentials, forwards, deadline,
                                 ensure_running)
                rows.append({"action": action, "outcome": "PASS",
                             "elapsed_seconds": round(time.monotonic() - start, 2)})
            except Exception as error:
                # A missing Login prompt is NOT proof of an NDM/firmware bug.
                # Report only socket RX activity since the empty Enter, plus
                # non-sensitive endpoint/process states. No raw UART/credentials.
                if (action == "wait_serial" and step.get("pattern") == "Login:"
                        and isinstance(error, TimeoutError)
                        and login_enter_rx_count is not None):
                    current_rx, socket_state = serial_progress.snapshot()
                    print(uart_login_timeout_category(
                        login_enter_rx_count, current_rx, socket_state,
                        proc is not None and proc.poll() is None), flush=True)
                # Do not echo guest console, commands, URL or firmware content
                # into the structured report or status line.
                reason = safe_step_failure_reason(action, error)
                rows.append({"action": action, "outcome": "FAIL",
                             "elapsed_seconds": round(time.monotonic() - start, 2),
                             "reason": reason})
                failure = reason
                break
        if failure is None and getattr(args, "after_scenario", None):
            # Trusted Python controller hook, never loaded from scenario data.
            # Used for authenticated guest probes while the disposable VM lives.
            args.after_scenario(monitor=monitor, console_dir=logdir, deadline=hard_deadline,
                                snapshot=snapshot)
    except Exception as error:
        failure = "%s: setup or emulator start failed" % type(error).__name__
        print('CONTROLLER EXCEPTION: %s: %s'
              % (type(error).__name__, str(error)[:200]), flush=True)
        rows.append({"action": "setup", "outcome": "FAIL",
                     "elapsed_seconds": round(time.monotonic() - begin, 2), "reason": failure})
    finally:
        if conn:
            conn.close()
        if proc:
            if proc.poll() is None:
                try:
                    send_monitor(monitor, "quit")
                    proc.wait(timeout=3)
                except (OSError, subprocess.TimeoutExpired):
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait(timeout=5)
        if app_fd:
            app_fd.close()
        # Copies of proprietary flash never enter artifacts; always delete.
        shutil.rmtree(work, ignore_errors=True)
        write_report(out, scenario, rows, "FAIL" if failure else "PASS",
                     failure, time.monotonic() - begin)
    print("RESULT %s — %s" % ("FAIL" if failure else "PASS", out / "report.json"))
    return 1 if failure else 0


def main():
    repo_root = str(Path(__file__).resolve().parents[1])
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    from lab.dependency_preflight import ci_profile, run_ci_preflight
    if ci_profile():
        report = run_ci_preflight()
        if report is not None and not report.get("ok"):
            return 1
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--preset", required=True)
    ap.add_argument("--nand-dir", required=True, help="local private flash directory (copied into a disposable workspace)")
    ap.add_argument("--emulator-root", default=".")
    ap.add_argument("--output-dir", required=True)
    ap.add_argument("--lan-forwards", default="8080:80;8443:443;8022:22")
    ap.add_argument("--max-seconds", type=int, default=1200)
    ap.add_argument("--credentials-file", help="private runtime credentials; never included in reports")
    ap.add_argument("--opt-image", help="disposable copy of a raw USB storage image")
    ap.add_argument("--mirror-port", type=int, help="explicit loopback-only package mirror port")
    opts = ap.parse_args()
    if opts.max_seconds <= 0:
        ap.error("--max-seconds must be positive")
    try:
        return run(opts)
    except (ValueError, OSError) as error:
        ap.error(str(error))


if __name__ == "__main__":
    sys.exit(main())
