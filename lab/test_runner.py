#!/usr/bin/env python3
"""Local stdlib tests: no QEMU, firmware, network or GitHub credentials."""
import json
import re
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

from lab import run as runner


class LabRunnerTests(unittest.TestCase):
    def test_private_credential_is_resolved_only_at_send(self):
        step = {"credential": "password"}
        self.assertEqual(runner.serial_payload(step, {"password": "runtime-only"}), b"runtime-only\r")
        with self.assertRaises(ValueError):
            runner.serial_payload(step)

    def test_reject_ambiguous_or_arbitrary_credential(self):
        with tempfile.TemporaryDirectory() as td:
            for step in ({"action": "send_serial", "text": "x", "credential": "password"},
                         {"action": "send_serial", "credential": "host_token"}):
                with self.assertRaises(ValueError):
                    runner.load_scenario(self.scenario(Path(td), step))

    def test_empty_enter_for_login_is_single_cr(self):
        self.assertEqual(runner.serial_payload({"text": ""}), b"\r")

    def test_uart_login_diagnostic_no_guest_output(self):
        line = runner.uart_login_timeout_category(120, 120, "OPEN", True)
        self.assertEqual(
            line, "UART LOGIN DIAG: guest_rx_after_enter=NONE socket=OPEN qemu=RUNNING")

    def test_uart_login_diagnostic_activity_without_prompt(self):
        line = runner.uart_login_timeout_category(120, 400, "OPEN", True)
        self.assertEqual(
            line, "UART LOGIN DIAG: guest_rx_after_enter=SOME socket=OPEN qemu=RUNNING")

    def test_uart_login_diagnostic_socket_disconnect(self):
        line = runner.uart_login_timeout_category(17, 17, "EOF", True)
        self.assertEqual(
            line, "UART LOGIN DIAG: guest_rx_after_enter=NONE socket=EOF qemu=RUNNING")

    def test_uart_login_diagnostic_qemu_exit(self):
        self.assertEqual(
            runner.uart_login_timeout_category(0, 0, "SOCKET_ERROR", False),
            "UART LOGIN DIAG: guest_rx_after_enter=NONE socket=SOCKET_ERROR qemu=EXITED")

    def test_uart_login_diagnostic_invalid_snapshot_fails_closed(self):
        for args in ((0, -1, "OPEN", True), (1, 0, "OPEN", True),
                     (0, 1, "unexpected", True), (True, 4, "OPEN", True),
                     (0, 4, "OPEN", "true")):
            with self.subTest(args=args):
                self.assertEqual(
                    runner.uart_login_timeout_category(*args),
                    "UART LOGIN DIAG: UNAVAILABLE")

    def test_serial_drain_counts_bytes_without_retaining_guest_content(self):
        client, server = socket.socketpair()
        client.settimeout(0.1)
        telemetry = runner.SerialRxProgress()
        telemetry.connected()
        thread = threading.Thread(target=runner.drain_serial, args=(client, telemetry))
        thread.start()
        try:
            private_bytes = b"password=private-should-never-be-printed"
            server.sendall(private_bytes)
            server.shutdown(socket.SHUT_WR)
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive())
            received, state = telemetry.snapshot()
            self.assertEqual(received, len(private_bytes))
            self.assertEqual(state, "EOF")
            public = runner.uart_login_timeout_category(
                0, received, state, True)
            self.assertNotIn("private", public)
            self.assertNotIn("password", public)
            self.assertNotIn("should", public)
        finally:
            server.close()
            client.close()
            if thread.is_alive():
                thread.join(timeout=2)

    def test_serial_menu_key_does_not_submit_default(self):
        self.assertEqual(runner.serial_payload({"text": "0", "enter": False}), b"0")
        self.assertEqual(runner.serial_payload({"text": "version"}), b"version\r")

    def test_reject_nonboolean_enter(self):
        with tempfile.TemporaryDirectory() as td:
            path = self.scenario(Path(td), {"action": "send_serial", "text": "0", "enter": "false"})
            with self.assertRaises(ValueError):
                runner.load_scenario(path)

    def scenario(self, root, step):
        p = root / "test.json"
        p.write_text(json.dumps({"name": "lab", "evidence": "OPENWRT_QEMU_SMOKE",
                                 "steps": [step]}), encoding="utf-8")
        return p

    def test_valid_wait_and_explicit_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            path = self.scenario(Path(td), {"action": "wait_serial", "pattern": "BL2:", "timeout_sec": 1})
            self.assertEqual(runner.load_scenario(path)["evidence"], "OPENWRT_QEMU_SMOKE")

    def test_reject_external_http_url(self):
        with tempfile.TemporaryDirectory() as td:
            path = self.scenario(Path(td), {"action": "probe_http",
                "url": "https://example.net/leak", "timeout_sec": 10})
            with self.assertRaises(ValueError):
                runner.load_scenario(path)

    def test_reject_secret_in_url(self):
        with tempfile.TemporaryDirectory() as td:
            path = self.scenario(Path(td), {"action": "probe_http",
                "url": "http://admin:password@127.0.0.1:8080/", "timeout_sec": 10})
            with self.assertRaises(ValueError):
                runner.load_scenario(path)

    def test_reject_missing_timeout(self):
        with tempfile.TemporaryDirectory() as td:
            path = self.scenario(Path(td), {"action": "wait_serial", "pattern": "boot"})
            with self.assertRaises(ValueError):
                runner.load_scenario(path)

    def test_redirects_never_follow(self):
        req = urllib.request.Request("http://127.0.0.1:9999/")
        out = runner.NoRedirect().redirect_request(req, None, 302, "redirect", {}, "https://example.net/")
        self.assertIsNone(out)

    def test_junit_and_json_outputs(self):
        with tempfile.TemporaryDirectory() as td:
            scenario = {"name": "offline", "evidence": "KEENETIC_PORTED_EXPERIMENTAL"}
            rows = [{"action":"wait_serial","outcome":"PASS","elapsed_seconds":1.2},
                    {"action":"reset","outcome":"FAIL","elapsed_seconds":2.1,"reason":"error"}]
            runner.write_report(Path(td), scenario, rows, "FAIL", "error", 3.3)
            j = json.loads((Path(td) / "report.json").read_text())
            self.assertEqual(j["evidence"], "KEENETIC_PORTED_EXPERIMENTAL")
            self.assertEqual(j["outcome"], "FAIL")
            self.assertIn('failures="1"', (Path(td) / "junit.xml").read_text())

    def test_classification_never_inferred_from_pass(self):
        with tempfile.TemporaryDirectory() as td:
            path = self.scenario(Path(td), {"action":"sleep","seconds":1})
            payload = runner.load_scenario(path)
            self.assertNotEqual(payload["evidence"], "KEENETICOS_VIRTUAL")


class InteractiveStepTests(unittest.TestCase):
    """telnet/ssh steps: loopback-only validation, echo-safe markers,
    timeout/disconnect handling, IAC/ANSI stream filtering."""

    def scenario(self, root, step):
        p = root / "test.json"
        p.write_text(json.dumps({"name": "lab", "evidence": "KEENETICOS_VIRTUAL",
                                 "steps": [step]}), encoding="utf-8")
        return p

    def load(self, step):
        with tempfile.TemporaryDirectory() as td:
            return runner.load_scenario(self.scenario(Path(td), step))

    def refused(self, step):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                runner.load_scenario(self.scenario(Path(td), step))

    # --- scenario validation -------------------------------------------
    def test_telnet_greeting_only_is_valid(self):
        payload = self.load({"action": "telnet", "port": 8023,
                             "greeting": r"\(config\)>", "timeout_sec": 5})
        self.assertEqual(payload["steps"][0]["port"], 8023)

    def test_telnet_command_needs_verified_answer(self):
        self.refused({"action": "telnet", "port": 8023, "send": "show version",
                      "timeout_sec": 5})

    def test_telnet_echo_unsafe_marker_refused(self):
        # "version" occurs in the echoed command line: the echo could fake it.
        self.refused({"action": "telnet", "port": 8023, "send": "show version",
                      "expect": "version", "timeout_sec": 5})

    def test_telnet_send_sequence_is_valid(self):
        payload = self.load({"action": "telnet", "port": 8023,
                             "send": ["user lab", "password plain {password}"],
                             "expect": "ok", "timeout_sec": 5})
        self.assertEqual(payload["steps"][0]["send"],
                         ["user lab", "password plain {password}"])

    def test_telnet_send_sequence_item_validation(self):
        self.refused({"action": "telnet", "port": 8023, "send": [],
                      "expect": "ok", "timeout_sec": 5})
        self.refused({"action": "telnet", "port": 8023,
                      "send": ["user lab", "password plain X\nY"],
                      "expect": "ok", "timeout_sec": 5})
        self.refused({"action": "telnet", "port": 8023,
                      "send": ["user lab", 42], "expect": "ok",
                      "timeout_sec": 5})
        self.refused({"action": "telnet", "port": 8023,
                      "send": ["user lab", "password plain ok"],
                      "expect": "ok", "timeout_sec": 5})

    def test_ssh_send_sequence_refused(self):
        self.refused({"action": "ssh", "port": 8022, "send": ["id", "uname"],
                      "expect": "uid", "timeout_sec": 5})

    def test_telnet_multiline_send_refused(self):
        self.refused({"action": "telnet", "port": 8023,
                      "send": "show version\nshow system",
                      "expect": "release:", "timeout_sec": 5})

    def test_telnet_only_loopback_no_host_field(self):
        self.refused({"action": "telnet", "host": "example.net", "port": 8023,
                      "greeting": "x", "timeout_sec": 5})
        self.refused({"action": "ssh", "hostname": "example.net", "port": 8022,
                      "send": "id", "expect": "uid", "timeout_sec": 5})

    def test_telnet_port_type_and_range(self):
        for port in ("8023", True, 80, 70000):
            self.refused({"action": "telnet", "port": port, "greeting": "x",
                          "timeout_sec": 5})

    def test_telnet_needs_greeting_or_send(self):
        self.refused({"action": "telnet", "port": 8023, "timeout_sec": 5})

    def test_telnet_expect_without_send_refused(self):
        self.refused({"action": "telnet", "port": 8023, "expect": "release:",
                      "timeout_sec": 5})

    def test_ssh_needs_send_and_rejects_greeting(self):
        self.refused({"action": "ssh", "port": 8022, "timeout_sec": 5})
        self.refused({"action": "ssh", "port": 8022, "greeting": "x",
                      "send": "id", "expect": "uid", "timeout_sec": 5})
        self.load({"action": "ssh", "port": 8022, "send": "uname -m",
                   "expect": "mips", "timeout_sec": 5})

    def test_runtime_access_requires_forwarded_port(self):
        step = {"action": "telnet", "port": 9999, "greeting": "x",
                "timeout_sec": 5}
        with self.assertRaises(ValueError) as cm:
            runner.validate_runtime_access([step], {8023}, None)
        self.assertIn("9999", str(cm.exception))

    def test_runtime_access_placeholder_needs_credentials(self):
        step = {"action": "telnet", "port": 8023, "greeting": "x",
                "send": ["user lab", "password plain {password}"],
                "expect": "ok", "timeout_sec": 5}
        runner.validate_runtime_access([step], {8023},
                                       {"username": "lab", "password": "x"})
        with self.assertRaises(ValueError):
            runner.validate_runtime_access([step], {8023}, None)

    def test_runtime_access_requires_credentials_for_ssh(self):
        step = {"action": "ssh", "port": 8022, "send": "id", "expect": "uid",
                "timeout_sec": 5}
        runner.validate_runtime_access([step], {8022},
                                       {"username": "lab", "password": "x"})
        with self.assertRaises(ValueError):
            runner.validate_runtime_access([step], {8022}, None)

    def test_forwarded_ports_parsing(self):
        self.assertEqual(runner.forwarded_ports("8080:80;8023:23,8022:22"),
                         {8080, 8023, 8022})

    # --- stream filter -------------------------------------------------
    def test_cleaner_strips_iac_and_csi(self):
        cleaner = runner.TelnetCleaner()
        self.assertEqual(
            cleaner.feed(b"\xff\xfd\x01\x1b[K(config)> \x1b[K"),
            b"(config)> ")

    def test_cleaner_survives_split_sequences(self):
        cleaner = runner.TelnetCleaner()
        first = cleaner.feed(b"\xff\xfd")
        second = cleaner.feed(b"\x01a\x1b")
        third = cleaner.feed(b"[Ko")
        self.assertEqual(first + second + third, b"ao")

    def test_cleaner_strips_subnegotiation(self):
        cleaner = runner.TelnetCleaner()
        self.assertEqual(
            cleaner.feed(b"\xff\xfa\x18\x00x\xff\xf0ab"), b"ab")

    # --- credential substitution ---------------------------------------
    def test_substitute_credentials_resolves_and_fails_closed(self):
        creds = {"username": "lab", "password": "SecretToken0123456789"}
        self.assertEqual(
            runner.substitute_credentials("user {username} password plain {password}", creds),
            "user lab password plain SecretToken0123456789")
        self.assertEqual(runner.substitute_credentials("show version", creds),
                         "show version")
        with self.assertRaises(ValueError):
            runner.substitute_credentials("password plain {password}", None)

    # --- runtime against a local fake CLI ------------------------------
    def serve(self, script):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.settimeout(10)
        port = server.getsockname()[1]
        server.listen(4)
        received = []

        def behavior(conn, action):
            if action == "greet":
                conn.sendall(b"\xff\xfd\x01\x1b[K(config)> \x1b[K")
                time.sleep(0.2)
                received.append(conn.recv(1024))
                conn.sendall(b"\r\nrelease: 5.01.C.8.0-2\r\n(config)> \x1b[K")
                time.sleep(0.3)
            elif action == "configure":
                conn.sendall(b"\xff\xfd\x01\x1b[K(config)> \x1b[K")
                time.sleep(0.2)
                conn.settimeout(2)
                buf = b""
                while b"user lab\n" not in buf \
                        or b"SecretToken0123456789\n" not in buf:
                    buf += conn.recv(1024)
                received.append(buf)
                conn.sendall(b"\r\n(config-user)> \x1b[K")
                time.sleep(0.5)
                conn.sendall(b"\r\nCore::Authenticator: user added. user-added\r\n")
                time.sleep(0.3)
            elif action == "close":
                conn.close()
                return
            elif action == "silent":
                time.sleep(0.6)

        def worker():
            for action in script:
                conn, _ = server.accept()
                conn.settimeout(5)
                try:
                    behavior(conn, action)
                finally:
                    try:
                        conn.close()
                    except OSError:
                        pass

        threading.Thread(target=worker, daemon=True).start()
        return server, port, received

    def step_run(self, step, port, credentials=None):
        runner.run_telnet_step(step, {port}, credentials,
                               lambda s: time.monotonic() + s,
                               lambda: None)

    def test_telnet_greeting_command_answer_passes(self):
        server, port, received = self.serve(["greet"])
        try:
            step = {"action": "telnet", "port": port,
                    "greeting": r"\(config\)>", "send": "show version",
                    "expect": "release:", "timeout_sec": 10}
            self.step_run(step, port)
            self.assertIn(b"show version\n", received[0])
        finally:
            server.close()

    def test_telnet_timeout_without_marker(self):
        server, port, _ = self.serve(["silent", "silent"])
        try:
            step = {"action": "telnet", "port": port,
                    "greeting": r"never", "timeout_sec": 1}
            with self.assertRaises(TimeoutError):
                self.step_run(step, port)
        finally:
            server.close()

    def test_telnet_eof_replays_command_on_fresh_session(self):
        server, port, received = self.serve(["close", "greet"])
        try:
            step = {"action": "telnet", "port": port, "send": "show version",
                    "expect": "release:", "timeout_sec": 15}
            self.step_run(step, port)
            self.assertIn(b"show version\n", received[0])
        finally:
            server.close()

    def test_telnet_silent_session_reconnects_after_stall(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.settimeout(10)
        port = server.getsockname()[1]
        server.listen(4)
        connections = []

        def handler(conn, index):
            try:
                if index == 0:
                    # TCP accepted, NDMS CLI never answers on this session.
                    conn.settimeout(2)
                    while conn.recv(1024):
                        pass
                    return
                conn.sendall(b"\xff\xfd\x01\x1b[K(config)> \x1b[K")
                data = b""
                conn.settimeout(5)
                while b"show version\n" not in data:
                    chunk = conn.recv(1024)
                    if not chunk:
                        return
                    data += chunk
                conn.sendall(b"\r\nrelease: 5.01.C.8.0-2\r\n(config)> \x1b[K")
                time.sleep(0.2)
            except OSError:
                pass
            finally:
                conn.close()

        def worker():
            index = 0
            while True:
                try:
                    conn, _ = server.accept()
                except OSError:
                    return
                connections.append(conn)
                threading.Thread(target=handler, args=(conn, index), daemon=True).start()
                index += 1

        threading.Thread(target=worker, daemon=True).start()
        try:
            with patch.object(runner, "TELNET_STALL_SECONDS", 0.2):
                step = {"action": "telnet", "port": port,
                        "greeting": r"\(config\)>", "send": "show version",
                        "expect": "release:", "timeout_sec": 5}
                self.step_run(step, port)
            self.assertGreaterEqual(len(connections), 2)
        finally:
            server.close()

    def test_telnet_diagnostic_classification(self):
        for command in ("show version", "show running-config", "  show system"):
            self.assertTrue(runner.telnet_command_is_read_only(command))
        for command in ("system reboot", "user admin", "password plain x",
                        "opkg disk KASOPT:/", "admin", "{password}"):
            self.assertFalse(runner.telnet_command_is_read_only(command))

    def test_telnet_silent_session_replays_stateful_sequence_when_nothing_sent(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.settimeout(10)
        port = server.getsockname()[1]
        server.listen(4)
        connections = []
        received = []

        def handler(conn, index):
            try:
                conn.settimeout(5)
                if index == 0:
                    # TCP accepted, NDMS CLI never answers before any command.
                    while conn.recv(1024):
                        pass
                    return
                conn.sendall(b"(config)> ")
                buf = b""
                while b"system reboot\n" not in buf:
                    chunk = conn.recv(1024)
                    if not chunk:
                        return
                    buf += chunk
                received.append(buf)
                conn.sendall(b"\r\nActivated system reboot\r\n")
                time.sleep(0.2)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

        def worker():
            index = 0
            while True:
                try:
                    conn, _ = server.accept()
                except OSError:
                    return
                connections.append(conn)
                threading.Thread(target=handler, args=(conn, index), daemon=True).start()
                index += 1

        threading.Thread(target=worker, daemon=True).start()
        try:
            with patch.object(runner, "TELNET_STALL_SECONDS", 1.5):
                step = {"action": "telnet", "port": port,
                        "greeting": r"\(config\)>",
                        "send": ["admin", "secret", "system reboot"],
                        "expect": "Activated system reboot", "timeout_sec": 10}
                self.step_run(step, port)
            self.assertGreaterEqual(len(connections), 2)
            self.assertIn(b"admin\n", received[0])
            self.assertIn(b"secret\n", received[0])
            self.assertIn(b"system reboot\n", received[0])
        finally:
            server.close()

    def test_telnet_statechanging_sequence_is_not_replayed_after_send(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.settimeout(0.5)
        port = server.getsockname()[1]
        server.listen(4)
        connections = []
        drop = threading.Event()

        def handler(conn):
            try:
                conn.settimeout(5)
                conn.sendall(b"(config)> ")
                conn.recv(1024)
                conn.close()
            except OSError:
                pass

        def worker():
            while not drop.is_set():
                try:
                    conn, _ = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                connections.append(conn)
                threading.Thread(target=handler, args=(conn,), daemon=True).start()

        threading.Thread(target=worker, daemon=True).start()
        try:
            step = {"action": "telnet", "port": port,
                    "greeting": r"\(config\)>",
                    "send": ["user lab", "password plain secret", "save"],
                    "expect": "user-added", "timeout_sec": 5}
            with self.assertRaises(RuntimeError) as caught:
                self.step_run(step, port)
            self.assertEqual(str(caught.exception), runner.TELNET_NO_REPLAY)
            time.sleep(0.5)
            self.assertEqual(len(connections), 1)
        finally:
            drop.set()
            server.close()

    def test_telnet_diagnostic_sequence_replays_after_mid_drop(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.settimeout(10)
        port = server.getsockname()[1]
        server.listen(4)
        received = []
        connections = []

        def handler(conn, index):
            try:
                conn.settimeout(5)
                conn.sendall(b"(config)> ")
                if index == 0:
                    buf = b""
                    while b"show version\n" not in buf:
                        chunk = conn.recv(1024)
                        if not chunk:
                            return
                        buf += chunk
                    received.append(buf)
                    return  # drop after a read-only command, before any answer
                buf = b""
                while b"show system\n" not in buf:
                    chunk = conn.recv(1024)
                    if not chunk:
                        return
                    buf += chunk
                received.append(buf)
                conn.sendall(b"\r\nrelease: 5.01.C.8.0-2\r\n(config)> ")
                time.sleep(0.2)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

        def worker():
            index = 0
            while True:
                try:
                    conn, _ = server.accept()
                except OSError:
                    return
                connections.append(conn)
                threading.Thread(target=handler, args=(conn, index), daemon=True).start()
                index += 1

        threading.Thread(target=worker, daemon=True).start()
        try:
            step = {"action": "telnet", "port": port,
                    "greeting": r"\(config\)>",
                    "send": ["show version", "show system"],
                    "expect": "release: 5\\.01\\.C\\.8\\.0-2", "timeout_sec": 10}
            self.step_run(step, port)
            self.assertGreaterEqual(len(connections), 2)
            self.assertIn(b"show version\n", received[0])
            self.assertIn(b"show system\n", received[1])
        finally:
            server.close()

    def test_telnet_no_replay_failure_is_safely_classified(self):
        self.assertEqual(
            runner.safe_step_failure_reason(
                "telnet", RuntimeError(runner.TELNET_NO_REPLAY)),
            "RuntimeError: telnet_no_safe_replay")

    def test_telnet_refuses_unforwarded_port(self):
        step = {"action": "telnet", "port": 9999, "greeting": "x",
                "timeout_sec": 1}
        with self.assertRaises(ValueError):
            runner.run_telnet_step(step, set(), None,
                                   lambda s: time.monotonic() + s,
                                   lambda: None)

    def test_telnet_sequence_single_session_with_substitution(self):
        server, port, received = self.serve(["configure"])
        try:
            step = {"action": "telnet", "port": port,
                    "greeting": r"\(config\)>",
                    "send": ["user lab", "password plain {password}"],
                    "expect": "user-added", "timeout_sec": 15}
            self.step_run(step, port,
                          {"username": "lab", "password": "SecretToken0123456789"})
            self.assertIn(b"user lab\n", received[0])
            self.assertIn(b"password plain SecretToken0123456789\n", received[0])
        finally:
            server.close()


    def test_safe_ssh_failure_categories(self):
        cases = (
            ("ssh answer marker not matched", "RuntimeError: ssh_answer_mismatch"),
            ("ssh authentication rejected", "RuntimeError: ssh_authentication_rejected"),
            ("ssh command exited with status 1", "RuntimeError: ssh_exit_nonzero_1"),
            ("ssh command exited with status 127", "RuntimeError: ssh_exit_nonzero_127"),
        )
        for failure, category in cases:
            with self.subTest(failure=failure):
                self.assertEqual(
                    runner.safe_step_failure_reason("ssh", RuntimeError(failure)),
                    category)

    def test_safe_ssh_failure_never_leaks_unrecognized_text(self):
        secret = "PrivateSyntheticToken0123456789"
        failures = (
            RuntimeError("password=" + secret),
            RuntimeError("ssh command exited with status 999: " + secret),
            ValueError("ssh remote reply " + secret),
        )
        for failure in failures:
            with self.subTest(kind=type(failure).__name__):
                reason = runner.safe_step_failure_reason("ssh", failure)
                self.assertEqual(reason, type(failure).__name__ + ": step execution failed")
                self.assertNotIn(secret, reason)
        self.assertEqual(
            runner.safe_step_failure_reason("telnet",
                                            RuntimeError("ssh answer marker not matched")),
            "RuntimeError: step execution failed")

    def test_safe_ssh_timeout_keeps_bounded_reason(self):
        self.assertEqual(
            runner.safe_step_failure_reason(
                "ssh", TimeoutError("ssh answer marker not reached")),
            "TimeoutError: ssh answer marker not reached")

    def test_ssh_marker_with_nonzero_exit_fails_closed(self):
        # A command can produce a convincing marker and then fail.
        with self.assertRaisesRegex(RuntimeError, "status 7"):
            runner.verify_ssh_response(7, b"Configuring bash\\n", re.compile(b"Configuring bash"))

    def test_ssh_zero_exit_and_expected_marker_passes(self):
        runner.verify_ssh_response(0, b"mipsel-3.4_kn 200", re.compile(b"mipsel-3[.]4_kn 200"))

    def test_ssh_zero_exit_without_expected_marker_is_failure(self):
        with self.assertRaisesRegex(RuntimeError, "marker not matched"):
            runner.verify_ssh_response(0, b"invalid response", re.compile(b"installed"))

    def test_ssh_refuses_unforwarded_port_before_paramiko(self):
        step = {"action": "ssh", "port": 9999, "send": "id", "expect": "uid",
                "timeout_sec": 1}
        with self.assertRaises(ValueError):
            runner.run_ssh_step(step, {"username": "lab", "password": "x"},
                                set(), lambda s: time.monotonic() + s,
                                lambda: None)


if __name__ == "__main__":
    unittest.main()
