"""Negative and derivation tests for the MT7621 gate aggregator.

Native gate statuses must come from scenario reports, never from
controller labels.  These tests are pure (no QEMU, no fixtures on disk).
"""
from collections import Counter
import unittest

from lab.mt7621 import mt7621_gates as mg


def row(action, outcome="PASS"):
    return {"action": action, "outcome": outcome, "elapsed_seconds": 0.1}


def scenario(name="s", steps=()):
    return {"name": name, "steps": list(steps)}


BOOT_STEPS = (
    {"action": "wait_serial", "pattern": "Boot and Recovery Environment"},
    {"action": "wait_serial", "pattern": "Starting kernel"},
    {"action": "wait_serial", "pattern": "Linux version"},
    {"action": "send_serial", "text": "uname -m", "enter": True},
    {"action": "wait_serial", "pattern": "mips"},
    {"action": "send_serial", "text": "/bin/busybox uname -m", "enter": True},
    {"action": "wait_serial", "pattern": "mips"},
    {"action": "reset"},
    {"action": "wait_serial", "pattern": "Boot and Recovery Environment"},
    {"action": "wait_serial", "pattern": "Linux version"},
)

PORTED_STEPS = (
    {"action": "wait_serial", "pattern": "Boot and Recovery Environment"},
    {"action": "wait_serial", "pattern": "Starting kernel"},
    {"action": "wait_serial", "pattern": "Linux version"},
    {"action": "wait_serial", "pattern": "Brought up 4 CPUs"},
    {"action": "wait_serial", "pattern": "init process was started"},
    {"action": "wait_serial", "pattern": "Network Device Manager"},
    {"action": "wait_serial", "pattern": "system ready"},
    {"action": "wait_serial", "pattern": "waiting for connections"},
    {"action": "wait_serial", "pattern": "Started version"},
    {"action": "probe_http", "url": "http://127.0.0.1:8080/"},
    {"action": "reset"},
    {"action": "wait_serial", "pattern": "Boot and Recovery Environment"},
    {"action": "wait_serial", "pattern": "Starting kernel"},
    {"action": "wait_serial", "pattern": "Linux version"},
    {"action": "wait_serial", "pattern": "Brought up 4 CPUs"},
    {"action": "wait_serial", "pattern": "system ready"},
)


class DerivationTests(unittest.TestCase):
    @staticmethod
    def report(rows, name="s", outcome="PASS"):
        return {"scenario": name, "outcome": outcome, "steps": rows}

    def test_full_run_passes_all_three_native_gates(self):
        rep = self.report([row(s["action"]) for s in BOOT_STEPS])
        gates = mg.derive_openwrt_gates(scenario(steps=BOOT_STEPS), rep)
        self.assertEqual(gates["MT7621_OPENWRT_BOOT"]["status"], "PASS")
        self.assertEqual(gates["MT7621_REBOOT"]["status"], "PASS")
        self.assertEqual(gates["MT7621_REBOOT"]["reason"],
                         "reset_then_second_kernel_boot_observed")
        self.assertEqual(gates["MIPSEL_NATIVE_ELF"]["status"], "PASS")
        self.assertEqual(gates["MIPSEL_NATIVE_ELF"]["reason"],
                         "busybox_uname_answered_mips_in_guest")

    def test_contradictory_report_outcome_cannot_fake_openwrt_pass(self):
        # The runner cannot emit all-PASS rows with overall FAIL, or a
        # failed step under overall PASS. Both must fail closed.
        for overall, fail_last in (("FAIL", False), ("PASS", True),
                                   ("BLOCKED", False)):
            with self.subTest(overall=overall, fail_last=fail_last):
                rows = [row(s["action"]) for s in BOOT_STEPS]
                if fail_last:
                    rows[-1]["outcome"] = "FAIL"
                rep = self.report(rows, outcome=overall)
                gates = mg.derive_openwrt_gates(
                    scenario(steps=BOOT_STEPS), rep)
                for gate in gates.values():
                    self.assertEqual(gate["status"], "FAIL")
                    self.assertEqual(gate["reason"], "report_outcome_mismatch")

    def test_reboot_requires_reset_step_in_scenario(self):
        steps = [s for s in BOOT_STEPS if s["action"] != "reset"]
        rep = self.report([row(s["action"]) for s in steps])
        gates = mg.derive_openwrt_gates(scenario(steps=steps), rep)
        self.assertEqual(gates["MT7621_REBOOT"]["status"], "NOT_TESTED")
        self.assertEqual(gates["MT7621_REBOOT"]["reason"],
                         "scenario_has_no_reset_step")

    def test_reboot_requires_post_reset_second_boot(self):
        rows = [row(s["action"]) for s in BOOT_STEPS]
        rows[-1]["outcome"] = "FAIL"  # second-boot "Linux version" timed out
        rep = self.report(rows, outcome="FAIL")
        gates = mg.derive_openwrt_gates(scenario(steps=BOOT_STEPS), rep)
        self.assertEqual(gates["MT7621_REBOOT"]["status"], "FAIL")
        self.assertEqual(gates["MT7621_REBOOT"]["reason"],
                         "second_boot_marker_timeout")
        # the first boot itself was fully observed before the reset
        self.assertEqual(gates["MT7621_OPENWRT_BOOT"]["status"], "PASS")

    def test_reset_alone_is_not_a_reboot(self):
        steps = BOOT_STEPS[:8]  # scenario stops right after the reset
        rep = self.report([row(s["action"]) for s in steps])
        gates = mg.derive_openwrt_gates(scenario(steps=steps), rep)
        self.assertEqual(gates["MT7621_REBOOT"]["status"], "NOT_TESTED")
        self.assertEqual(gates["MT7621_REBOOT"]["reason"],
                         "scenario_has_no_second_boot_step")

    def test_failure_before_reset_keeps_reboot_untested(self):
        rows = [row(s["action"]) for s in BOOT_STEPS[:5]]
        rows[-1]["outcome"] = "FAIL"
        rep = self.report(rows, outcome="FAIL")
        gates = mg.derive_openwrt_gates(scenario(steps=BOOT_STEPS), rep)
        self.assertEqual(gates["MT7621_OPENWRT_BOOT"]["status"], "FAIL")
        self.assertEqual(gates["MT7621_REBOOT"]["status"], "NOT_TESTED")
        self.assertEqual(gates["MT7621_REBOOT"]["reason"], "reset_not_reached")
        self.assertEqual(gates["MIPSEL_NATIVE_ELF"]["status"], "NOT_TESTED")
        self.assertEqual(gates["MIPSEL_NATIVE_ELF"]["reason"],
                         "elf_step_not_reached")

    def test_native_elf_requires_explicit_execution_not_magic_bytes(self):
        steps = list(BOOT_STEPS[:5]) + [
            {"action": "send_serial", "text": "head -c 4 /bin/busybox", "enter": True},
            {"action": "wait_serial", "pattern": "\x7fELF"},
        ] + list(BOOT_STEPS[7:])
        rep = self.report([row(s["action"]) for s in steps])
        gates = mg.derive_openwrt_gates(scenario(steps=steps), rep)
        self.assertEqual(gates["MIPSEL_NATIVE_ELF"]["status"], "NOT_TESTED")
        self.assertEqual(gates["MIPSEL_NATIVE_ELF"]["reason"],
                         "scenario_lacks_explicit_elf_execution")

    def test_native_elf_echo_trap_refused(self):
        # The waited marker occurs in the sent command line, so the UART
        # echo of the command itself could satisfy the wait: no PASS.
        steps = list(BOOT_STEPS[:5]) + [
            {"action": "send_serial", "text": "/bin/busybox uname -m; echo mips",
             "enter": True},
            {"action": "wait_serial", "pattern": "mips"},
        ] + list(BOOT_STEPS[7:])
        rep = self.report([row(s["action"]) for s in steps])
        gates = mg.derive_openwrt_gates(scenario(steps=steps), rep)
        self.assertEqual(gates["MIPSEL_NATIVE_ELF"]["status"], "NOT_TESTED")
        self.assertEqual(gates["MIPSEL_NATIVE_ELF"]["reason"],
                         "elf_marker_matches_uart_echo")

    def test_native_elf_answer_timeout_fails(self):
        rows = [row(s["action"]) for s in BOOT_STEPS]
        rows[6]["outcome"] = "FAIL"  # the busybox answer wait timed out
        rep = self.report(rows, outcome="FAIL")
        gates = mg.derive_openwrt_gates(scenario(steps=BOOT_STEPS), rep)
        self.assertEqual(gates["MIPSEL_NATIVE_ELF"]["status"], "FAIL")
        self.assertEqual(gates["MIPSEL_NATIVE_ELF"]["reason"],
                         "elf_answer_marker_timeout")

    def test_report_of_another_scenario_is_refused(self):
        rep = self.report([row(s["action"]) for s in BOOT_STEPS], name="other")
        gates = mg.derive_openwrt_gates(scenario(steps=BOOT_STEPS), rep)
        self.assertEqual(gates["MT7621_OPENWRT_BOOT"]["status"], "FAIL")
        self.assertEqual(gates["MT7621_OPENWRT_BOOT"]["reason"],
                         "report_scenario_mismatch")
        self.assertEqual(gates["MT7621_REBOOT"]["status"], "NOT_TESTED")

    def test_truncated_all_pass_report_is_refused(self):
        rows = [row(s["action"]) for s in BOOT_STEPS[:5]]
        rep = self.report(rows)  # full-PASS prefix is not producible by run.py
        gates = mg.derive_openwrt_gates(scenario(steps=BOOT_STEPS), rep)
        self.assertEqual(gates["MT7621_OPENWRT_BOOT"]["reason"],
                         "report_scenario_mismatch")

    def test_setup_failure_is_reported(self):
        rep = self.report([row("setup", outcome="FAIL")], outcome="FAIL")
        gates = mg.derive_openwrt_gates(scenario(steps=BOOT_STEPS), rep)
        self.assertEqual(gates["MT7621_OPENWRT_BOOT"]["status"], "FAIL")
        self.assertEqual(gates["MT7621_OPENWRT_BOOT"]["reason"], "setup_failed")
        self.assertEqual(gates["MT7621_REBOOT"]["status"], "NOT_TESTED")
        self.assertEqual(gates["MIPSEL_NATIVE_ELF"]["status"], "NOT_TESTED")


class LabelTests(unittest.TestCase):
    def fresh(self):
        return {name: mg._gate("NOT_TESTED", "unattempted") for name in mg.GATES}

    def test_set_pass_refused_for_every_native_gate(self):
        for name in mg.NATIVE_GATES:
            gates = self.fresh()
            with self.assertRaises(ValueError) as cm:
                mg.apply_labels(gates, [(name, "PASS")], {})
            self.assertIn(name, str(cm.exception))
            self.assertEqual(gates[name]["status"], "NOT_TESTED")

    def test_non_pass_labels_for_native_gates_allowed(self):
        gates = mg.apply_labels(self.fresh(),
                                [("PORTED_KERNEL_BOOT", "BLOCKED"),
                                 ("MIPSEL_ENTWARE_READY", "NOT_TESTED"),
                                 ("MIPSEL_PERSISTENCE", "FAIL")],
                                {"PORTED_KERNEL_BOOT": "smp_ipi_hang"})
        self.assertEqual(gates["PORTED_KERNEL_BOOT"]["status"], "BLOCKED")
        self.assertEqual(gates["PORTED_KERNEL_BOOT"]["reason"], "smp_ipi_hang")
        self.assertEqual(gates["MIPSEL_PERSISTENCE"]["status"], "FAIL")

    def test_set_pass_on_host_gate_allowed(self):
        gates = mg.apply_labels(self.fresh(),
                                [("HOST_ISOLATION", "PASS")],
                                {"HOST_ISOLATION": "offline_wan_loopback_only"})
        self.assertEqual(gates["HOST_ISOLATION"]["status"], "PASS")
        self.assertEqual(gates["HOST_ISOLATION"]["reason"],
                         "offline_wan_loopback_only")

    def test_unknown_gate_or_status_refused(self):
        with self.assertRaises(ValueError):
            mg.apply_labels(self.fresh(), [("NOT_A_GATE", "PASS")], {})
        with self.assertRaises(ValueError):
            mg.apply_labels(self.fresh(), [("HOST_ISOLATION", "MAYBE")], {})


class ArithmeticTests(unittest.TestCase):
    def test_golden_gate_counts(self):
        labels = [("MT7621_QEMU_BUILD", "PASS"),
                  ("PORTED_IMAGE_VALIDATION", "PASS"),
                  ("PORTED_NDMC_READY", "NOT_TESTED"),
                  ("MIPSEL_ENTWARE_READY", "NOT_TESTED"),
                  ("MIPSEL_SERVICE_RESTART", "NOT_TESTED"),
                  ("MIPSEL_PERSISTENCE", "NOT_TESTED"),
                  ("NEGATIVE_IMAGE_REJECT", "PASS"),
                  ("HOST_ISOLATION", "PASS"),
                  ("CLEANUP", "PASS")]
        rep = {"scenario": "s", "outcome": "PASS",
               "steps": [row(s["action"]) for s in BOOT_STEPS]}
        ported_rep = {"scenario": "p", "outcome": "PASS",
                      "steps": [row(s["action"]) for s in PORTED_STEPS]}
        gates = mg.evaluate(scenario(steps=BOOT_STEPS), rep, labels,
                            ported_scenario=scenario(steps=PORTED_STEPS,
                                                     name="p"),
                            ported_report=ported_rep)
        counts = Counter(v["status"] for v in gates.values())
        self.assertEqual(counts["PASS"], 15)
        self.assertEqual(counts["BLOCKED"], 0)
        self.assertEqual(counts["NOT_TESTED"], 4)
        self.assertEqual(sum(counts.values()), len(mg.GATES))
        self.assertEqual(mg.outcome_of(gates), "BLOCKED")
        # the derived gates are the expected PASSes
        for name in ("MT7621_OPENWRT_BOOT", "MT7621_REBOOT", "MIPSEL_NATIVE_ELF",
                     "PORTED_KERNEL_BOOT", "PORTED_KERNEL_SMP_4VPE",
                     "PORTED_USERSPACE_READY", "PORTED_NDMS_READY",
                     "PORTED_LAN_READY", "PORTED_REBOOT",
                     "MIPSEL_NATIVE_ELF_ON_NDMS"):
            self.assertEqual(gates[name]["status"], "PASS", name)
        # Entware/CLI/persistence stay honestly untested
        for name in ("PORTED_NDMC_READY", "MIPSEL_ENTWARE_READY",
                     "MIPSEL_SERVICE_RESTART", "MIPSEL_PERSISTENCE"):
            self.assertEqual(gates[name]["status"], "NOT_TESTED", name)


class PortedTests(unittest.TestCase):
    @staticmethod
    def report(rows, name="p", outcome="PASS"):
        return {"scenario": name, "outcome": outcome, "steps": rows}

    def full(self, steps=None):
        steps = PORTED_STEPS if steps is None else steps
        return mg.derive_ported_gates(scenario(steps=steps, name="p"),
                                      self.report([row(s["action"])
                                                   for s in steps]))

    def test_full_run_passes_all_ported_gates(self):
        gates = self.full()
        for name in mg.PORTED_DERIVED_GATES:
            self.assertEqual(gates[name]["status"], "PASS", name)
        self.assertEqual(gates["PORTED_KERNEL_SMP_4VPE"]["reason"],
                         "four_vpes_brought_up")
        self.assertEqual(gates["PORTED_NDMS_READY"]["reason"],
                         "ndm_ready_http_answered_on_lan")
        self.assertEqual(gates["PORTED_LAN_READY"]["reason"],
                         "ndms_http_answered_on_loopback_forward")
        self.assertEqual(gates["MIPSEL_NATIVE_ELF_ON_NDMS"]["reason"],
                         "native_ndms_daemons_running")
        self.assertEqual(gates["PORTED_REBOOT"]["reason"],
                         "reset_then_second_full_boot_to_ndms")

    def test_contradictory_report_outcome_cannot_fake_ported_pass(self):
        for overall, fail_last in (("FAIL", False), ("PASS", True),
                                   ("BLOCKED", False)):
            with self.subTest(overall=overall, fail_last=fail_last):
                rows = [row(s["action"]) for s in PORTED_STEPS]
                if fail_last:
                    rows[-1]["outcome"] = "FAIL"
                gates = mg.derive_ported_gates(
                    scenario(steps=PORTED_STEPS, name="p"),
                    self.report(rows, outcome=overall))
                for gate in gates.values():
                    self.assertEqual(gate["status"], "FAIL")
                    self.assertEqual(gate["reason"], "report_outcome_mismatch")

    def test_smp_marker_timeout_fails_boot_gates(self):
        steps = list(PORTED_STEPS)
        rows = [row(s["action"]) for s in steps]
        rows[3]["outcome"] = "FAIL"  # "Brought up 4 CPUs" timed out
        gates = mg.derive_ported_gates(scenario(steps=steps, name="p"),
                                       self.report(rows, outcome="FAIL"))
        self.assertEqual(gates["PORTED_KERNEL_BOOT"]["status"], "FAIL")
        self.assertEqual(gates["PORTED_KERNEL_SMP_4VPE"]["status"], "FAIL")
        for name in ("PORTED_USERSPACE_READY", "PORTED_NDMS_READY",
                     "PORTED_LAN_READY", "MIPSEL_NATIVE_ELF_ON_NDMS"):
            self.assertEqual(gates[name]["status"], "NOT_TESTED", name)

    def test_lan_probe_failure_fails_ndms_ready_and_lan(self):
        steps = list(PORTED_STEPS)
        rows = [row(s["action"]) for s in steps]
        rows[9]["outcome"] = "FAIL"  # the HTTP probe timed out
        gates = mg.derive_ported_gates(scenario(steps=steps, name="p"),
                                       self.report(rows, outcome="FAIL"))
        self.assertEqual(gates["PORTED_LAN_READY"]["status"], "FAIL")
        self.assertEqual(gates["PORTED_LAN_READY"]["reason"],
                         "ndms_lan_probe_failed")
        self.assertEqual(gates["PORTED_NDMS_READY"]["status"], "FAIL")
        self.assertEqual(gates["PORTED_NDMS_READY"]["reason"],
                         "ndms_lan_probe_failed")
        # the kernel/SMP evidence stands
        self.assertEqual(gates["PORTED_KERNEL_SMP_4VPE"]["status"], "PASS")

    def test_daemon_wait_timeout_fails_native_elf_on_ndms(self):
        steps = list(PORTED_STEPS)
        rows = [row(s["action"]) for s in steps]
        rows[8]["outcome"] = "FAIL"  # dropbear "Started version" timed out
        gates = mg.derive_ported_gates(scenario(steps=steps, name="p"),
                                       self.report(rows, outcome="FAIL"))
        self.assertEqual(gates["MIPSEL_NATIVE_ELF_ON_NDMS"]["status"], "FAIL")
        self.assertEqual(gates["MIPSEL_NATIVE_ELF_ON_NDMS"]["reason"],
                         "ndms_daemon_startup_failed")
        self.assertEqual(gates["PORTED_NDMS_READY"]["status"], "FAIL")

    def test_reboot_requires_reset_and_second_full_boot(self):
        steps = [s for s in PORTED_STEPS if s["action"] != "reset"]
        gates = self.full(steps)
        self.assertEqual(gates["PORTED_REBOOT"]["status"], "NOT_TESTED")
        self.assertEqual(gates["PORTED_REBOOT"]["reason"],
                         "scenario_has_no_reset_step")

    def test_reboot_requires_second_ndms_ready(self):
        steps = PORTED_STEPS[:11]  # stops right after the reset
        gates = self.full(steps)
        self.assertEqual(gates["PORTED_REBOOT"]["status"], "NOT_TESTED")
        self.assertEqual(gates["PORTED_REBOOT"]["reason"],
                         "scenario_has_no_second_ready_step")

    def test_second_boot_timeout_fails_reboot_only(self):
        steps = list(PORTED_STEPS)
        rows = [row(s["action"]) for s in steps]
        rows[-1]["outcome"] = "FAIL"  # the post-reset "system ready" timed out
        gates = mg.derive_ported_gates(scenario(steps=steps, name="p"),
                                       self.report(rows, outcome="FAIL"))
        self.assertEqual(gates["PORTED_REBOOT"]["status"], "FAIL")
        self.assertEqual(gates["PORTED_REBOOT"]["reason"],
                         "second_boot_marker_timeout")
        # the first boot evidence stands
        self.assertEqual(gates["PORTED_NDMS_READY"]["status"], "PASS")

    def test_foreign_scenario_is_refused(self):
        gates = mg.derive_ported_gates(scenario(steps=PORTED_STEPS, name="p"),
                                       self.report([row(s["action"])
                                                    for s in PORTED_STEPS],
                                                   name="other"))
        self.assertEqual(gates["PORTED_KERNEL_BOOT"]["status"], "FAIL")
        self.assertEqual(gates["PORTED_KERNEL_BOOT"]["reason"],
                         "report_scenario_mismatch")
        self.assertEqual(gates["PORTED_REBOOT"]["status"], "NOT_TESTED")

    def test_missing_daemon_waits_are_not_tested(self):
        steps = [s for s in PORTED_STEPS
                 if s.get("pattern") not in mg.DAEMON_WAIT_MARKERS]
        gates = self.full(steps)
        self.assertEqual(gates["MIPSEL_NATIVE_ELF_ON_NDMS"]["status"],
                         "NOT_TESTED")
        self.assertEqual(gates["MIPSEL_NATIVE_ELF_ON_NDMS"]["reason"],
                         "scenario_lacks_daemon_waits")
        # ndms ready without the daemon rows: still probe-based
        self.assertEqual(gates["PORTED_NDMS_READY"]["status"], "PASS")

    def test_setup_failure_leaves_everything_untested(self):
        gates = mg.derive_ported_gates(
            scenario(steps=PORTED_STEPS, name="p"),
            self.report([row("setup", outcome="FAIL")], outcome="FAIL"))
        for name in mg.PORTED_DERIVED_GATES:
            self.assertEqual(gates[name]["status"], "NOT_TESTED", name)

    def test_pass_refused_for_ported_native_gates(self):
        fresh = {name: mg._gate("NOT_TESTED", "unattempted")
                 for name in mg.GATES}
        for name in ("PORTED_KERNEL_BOOT", "PORTED_KERNEL_SMP_4VPE",
                     "PORTED_USERSPACE_READY", "PORTED_NDMS_READY",
                     "PORTED_LAN_READY", "PORTED_REBOOT",
                     "MIPSEL_NATIVE_ELF_ON_NDMS"):
            with self.assertRaises(ValueError) as cm:
                mg.apply_labels(dict(fresh), [(name, "PASS")], {})
            self.assertIn(name, str(cm.exception))


CLI_STEPS = (
    {"action": "wait_serial", "pattern": "system ready"},
    {"action": "telnet", "port": 8023, "greeting": "\\(config\\)>"},
    {"action": "telnet", "port": 8023, "send": "show version",
     "expect": "release: 5\\.01\\.C\\.8\\.0-2"},
    {"action": "telnet", "port": 8023, "send": "show system",
     "expect": "hostname: "},
)


class CliGateTests(unittest.TestCase):
    """PORTED_NDMC_READY derives only from a matching CLI scenario report:
    prompt greeting plus a version command with its verified release
    answer; an open port or banner alone never satisfies the gate."""

    @staticmethod
    def report(rows, name="c", outcome="PASS"):
        return {"scenario": name, "outcome": outcome, "steps": rows}

    def full(self, steps=None):
        steps = CLI_STEPS if steps is None else steps
        return mg.derive_cli_gates(scenario(steps=steps, name="c"),
                                   self.report([row(s["action"])
                                                for s in steps]))

    def test_full_run_passes_ndmc_ready(self):
        gates = self.full()
        self.assertEqual(gates["PORTED_NDMC_READY"]["status"], "PASS")
        self.assertEqual(gates["PORTED_NDMC_READY"]["reason"],
                         "ndm_cli_prompt_and_version_answer_on_telnet")

    def test_contradictory_report_outcome_cannot_fake_cli_pass(self):
        for overall, fail_last in (("FAIL", False), ("PASS", True),
                                   ("BLOCKED", False)):
            with self.subTest(overall=overall, fail_last=fail_last):
                rows = [row(s["action"]) for s in CLI_STEPS]
                if fail_last:
                    rows[-1]["outcome"] = "FAIL"
                gate = mg.derive_cli_gates(
                    scenario(steps=CLI_STEPS, name="c"),
                    self.report(rows, outcome=overall))["PORTED_NDMC_READY"]
                self.assertEqual(gate["status"], "FAIL")
                self.assertEqual(gate["reason"], "report_outcome_mismatch")

    def test_late_failure_after_verified_cli_keeps_gate_pass(self):
        rows = [row(s["action"]) for s in CLI_STEPS]
        rows[-1]["outcome"] = "FAIL"  # "show system" failed after CLI proof
        gates = mg.derive_cli_gates(
            scenario(steps=CLI_STEPS, name="c"),
            self.report(rows, outcome="FAIL"))
        self.assertEqual(gates["PORTED_NDMC_READY"]["status"], "PASS")
        self.assertEqual(gates["PORTED_NDMC_READY"]["reason"],
                         "ndm_cli_prompt_and_version_answer_on_telnet")

    def test_missing_prompt_is_not_tested(self):
        gates = self.full(steps=(CLI_STEPS[0], CLI_STEPS[2]))
        self.assertEqual(gates["PORTED_NDMC_READY"]["status"], "NOT_TESTED")

    def test_missing_version_answer_is_not_tested(self):
        gates = self.full(steps=(CLI_STEPS[0], CLI_STEPS[1]))
        self.assertEqual(gates["PORTED_NDMC_READY"]["status"], "NOT_TESTED")

    def test_version_marker_timeout_fails(self):
        gates = mg.derive_cli_gates(
            scenario(steps=CLI_STEPS, name="c"),
            self.report([row(CLI_STEPS[0]["action"]), row("telnet"),
                         row("telnet", outcome="FAIL")], outcome="FAIL"))
        self.assertEqual(gates["PORTED_NDMC_READY"]["status"], "FAIL")

    def test_prompt_marker_timeout_fails(self):
        gates = mg.derive_cli_gates(
            scenario(steps=CLI_STEPS, name="c"),
            self.report([row(CLI_STEPS[0]["action"]),
                         row("telnet", outcome="FAIL")], outcome="FAIL"))
        self.assertEqual(gates["PORTED_NDMC_READY"]["status"], "FAIL")

    def test_failure_before_cli_steps_is_prerequisite(self):
        gates = mg.derive_cli_gates(
            scenario(steps=CLI_STEPS, name="c"),
            self.report([row(CLI_STEPS[0]["action"], outcome="FAIL")],
                        outcome="FAIL"))
        self.assertEqual(gates["PORTED_NDMC_READY"]["status"], "NOT_TESTED")

    def test_foreign_scenario_is_refused(self):
        foreign = mg.derive_cli_gates(
            scenario(steps=CLI_STEPS, name="other"),
            self.report([row(s["action"]) for s in CLI_STEPS]))
        self.assertEqual(foreign["PORTED_NDMC_READY"]["status"], "FAIL")
        self.assertEqual(foreign["PORTED_NDMC_READY"]["reason"],
                         "report_scenario_mismatch")

    def test_pass_refused_from_controller(self):
        fresh = {name: mg._gate("NOT_TESTED", "unattempted")
                 for name in mg.GATES}
        with self.assertRaises(ValueError) as cm:
            mg.apply_labels(dict(fresh), [("PORTED_NDMC_READY", "PASS")], {})
        self.assertIn("PORTED_NDMC_READY", str(cm.exception))

    def test_evaluate_without_cli_inputs_stays_untested(self):
        rep = {"scenario": "s", "outcome": "PASS",
               "steps": [row(s["action"]) for s in BOOT_STEPS]}
        gates = mg.evaluate(scenario(steps=BOOT_STEPS), rep)
        self.assertEqual(gates["PORTED_NDMC_READY"]["status"], "NOT_TESTED")
        self.assertEqual(gates["PORTED_NDMC_READY"]["reason"], "unattempted")

    def test_evaluate_with_cli_inputs_derives_pass(self):
        rep = {"scenario": "s", "outcome": "PASS",
               "steps": [row(s["action"]) for s in BOOT_STEPS]}
        crep = {"scenario": "c", "outcome": "PASS",
                "steps": [row(s["action"]) for s in CLI_STEPS]}
        gates = mg.evaluate(scenario(steps=BOOT_STEPS), rep,
                            cli_scenario=scenario(steps=CLI_STEPS, name="c"),
                            cli_report=crep)
        self.assertEqual(gates["PORTED_NDMC_READY"]["status"], "PASS")


    def test_combined_golden_sixteen_pass_three_untested(self):
        openwrt_report = {"scenario": "s", "outcome": "PASS",
                          "steps": [row(s["action"]) for s in BOOT_STEPS]}
        ported_report = {"scenario": "p", "outcome": "PASS",
                         "steps": [row(s["action"]) for s in PORTED_STEPS]}
        cli_report = {"scenario": "c", "outcome": "PASS",
                      "steps": [row(s["action"]) for s in CLI_STEPS]}
        statuses = [(name, "PASS") for name in (
            "MT7621_QEMU_BUILD", "PORTED_IMAGE_VALIDATION",
            "NEGATIVE_IMAGE_REJECT", "HOST_ISOLATION", "CLEANUP")]
        gates = mg.evaluate(
            scenario(steps=BOOT_STEPS), openwrt_report, statuses,
            ported_scenario=scenario(steps=PORTED_STEPS, name="p"),
            ported_report=ported_report,
            cli_scenario=scenario(steps=CLI_STEPS, name="c"),
            cli_report=cli_report)
        counts = Counter(g["status"] for g in gates.values())
        self.assertEqual(counts["PASS"], 16)
        self.assertEqual(counts["NOT_TESTED"], 3)
        self.assertEqual(counts["BLOCKED"], 0)
        self.assertEqual(counts["FAIL"], 0)
        self.assertEqual(len(gates), 19)
        self.assertEqual(gates["PORTED_NDMC_READY"]["status"], "PASS")
        for name in ("MIPSEL_ENTWARE_READY", "MIPSEL_SERVICE_RESTART",
                     "MIPSEL_PERSISTENCE"):
            self.assertEqual(gates[name]["status"], "NOT_TESTED")

class SummaryClaimTests(unittest.TestCase):
    """The summary footer boot claim follows the evaluated gates: with the
    Ported report omitted or a failed Ported boot it must not assert a
    successful 4-VPE NDMS boot."""

    @staticmethod
    def gates(**overrides):
        gates = {name: mg._gate("NOT_TESTED", "unattempted")
                 for name in mg.GATES}
        gates["PORTED_KERNEL_BOOT"] = mg._gate("PASS", "kernel_boot_observed")
        gates["PORTED_KERNEL_SMP_4VPE"] = mg._gate("PASS", "four_vpes_brought_up")
        gates["PORTED_NDMS_READY"] = mg._gate("PASS", "ndm_ready_http_answered_on_lan")
        for name, (status, reason) in overrides.items():
            gates[name] = mg._gate(status, reason)
        return gates

    def test_pass_claim_names_open_followup_gates(self):
        claim = mg.ported_claim(self.gates(
            PORTED_NDMC_READY=("NOT_TESTED", "unattempted")))
        self.assertIn("boots 4 VPEs to NDMS", claim)
        self.assertIn("PORTED_NDMC_READY", claim)

    def test_all_pass_claim_names_nothing_open(self):
        claim = mg.ported_claim(self.gates(
            **{name: ("PASS", "e") for name in
               ("PORTED_NDMC_READY", "MIPSEL_ENTWARE_READY",
                "MIPSEL_SERVICE_RESTART", "MIPSEL_PERSISTENCE")}))
        self.assertIn("boots 4 VPEs to NDMS", claim)
        self.assertNotIn("still open", claim)

    def test_smp_incomplete_does_not_claim_full_ndms(self):
        claim = mg.ported_claim(self.gates(
            PORTED_KERNEL_SMP_4VPE=("NOT_TESTED", "not_reached")))
        self.assertNotIn("boots 4 VPEs to NDMS", claim)
        self.assertIn("4-VPE SMP=NOT_TESTED", claim)

    def test_ndms_unavailable_does_not_claim_full_ndms(self):
        claim = mg.ported_claim(self.gates(
            PORTED_NDMS_READY=("FAIL", "http_probe_failed")))
        self.assertNotIn("boots 4 VPEs to NDMS", claim)
        self.assertIn("NDMS=FAIL", claim)

    def test_failed_ported_boot_does_not_claim_boot(self):
        claim = mg.ported_claim(self.gates(
            PORTED_KERNEL_BOOT=("FAIL", "kernel_boot_failed")))
        self.assertNotIn("boots 4 VPEs", claim)
        self.assertIn("FAIL", claim)

    def test_unattempted_ported_boot_does_not_claim_boot(self):
        gates = {name: mg._gate("NOT_TESTED", "unattempted")
                 for name in mg.GATES}
        claim = mg.ported_claim(gates)
        self.assertNotIn("boots 4 VPEs", claim)
        self.assertIn("NOT_TESTED", claim)


class EntwareScenarioContractTests(unittest.TestCase):
    """The committed MT7621 Entware scenario must stay loadable and honest.

    It is the single reusable evidence path for MIPSEL_ENTWARE_READY: boot
    gates, the native install markers with failure rejects, the SSH proof
    steps and the second-boot verification must all survive load_scenario's
    validation (echo-safety, loopback-only ports, positive timeouts).
    """

    def test_committed_entware_scenario_loads_and_covers_the_contract(self):
        import json
        from pathlib import Path

        from lab import run as runner

        path = (Path(__file__).resolve().parents[1] / "lab" / "scenarios"
                / "ported-mt7621-entware.json")
        scenario = runner.load_scenario(str(path))
        actions = [step["action"] for step in scenario["steps"]]
        self.assertEqual(actions.count("wait_serial"), 15)
        self.assertEqual(actions.count("telnet"), 6)
        self.assertEqual(actions.count("ssh"), 10)
        # first boot gates, install markers and the second boot are all present
        text = json.dumps(scenario)
        self.assertIn("mounted to /opt", text)
        self.assertIn("configured init script", text)
        self.assertIn("Critical error:", text)
        self.assertIn("4_kn 200", text)
        self.assertIn("MARK42", text)
        self.assertIn("DOINSTALL_ABSENT", text)
        self.assertIn("Activated system reboot", text)


ENTWARE_STEPS = (
    {"action": "wait_serial", "pattern": "system ready"},
    {"action": "telnet", "port": 8023, "greeting": "\\(config\\)>"},
    {"action": "telnet", "port": 8023, "send": "user admin"},
    {"action": "wait_serial", "pattern": "mounted to /opt"},
    {"action": "wait_serial", "pattern": "[1/5]"},
    {"action": "wait_serial", "pattern": "configured init script"},
    {"action": "ssh", "port": 8022, "send": "/opt/bin/opkg print-architecture",
     "expect": "mipsel-3\\.4_kn 200"},
    {"action": "ssh", "port": 8022, "send": "/opt/bin/opkg list-installed",
     "expect": "entware-release - "},
    {"action": "ssh", "port": 8022, "send": "/opt/bin/opkg install bash",
     "expect": "Configuring bash"},
    {"action": "ssh", "port": 8022, "send": "/opt/bin/bash --version",
     "expect": "mipsel-openwrt-linux-gnu"},
    {"action": "ssh", "port": 8022,
     "send": "/opt/bin/busybox test ! -e /opt/etc/init.d/doinstall && printf 'DOINSTALL_%s\\n' ABSENT",
     "expect": "DOINSTALL_ABSENT"},
    {"action": "ssh", "port": 8022,
     "send": "printf MARK$((7*6)) > /opt/.lab-marker; /opt/bin/busybox cat /opt/.lab-marker",
     "expect": "MARK42"},
    {"action": "telnet", "port": 8023, "send": "system reboot"},
    {"action": "wait_serial", "pattern": "reboot: Restarting system"},
    {"action": "wait_serial", "pattern": "system ready"},
    {"action": "ssh", "port": 8022, "send": "/opt/bin/busybox cat /proc/mounts",
     "expect": "/opt ext4"},
    {"action": "ssh", "port": 8022, "send": "/opt/bin/opkg print-architecture",
     "expect": "mipsel-3\\.4_kn 200"},
    {"action": "ssh", "port": 8022, "send": "/opt/bin/bash --version",
     "expect": "mipsel-openwrt-linux-gnu"},
    {"action": "ssh", "port": 8022, "send": "/opt/bin/busybox cat /opt/.lab-marker",
     "expect": "MARK42"},
)


class EntwareGateDerivationTests(unittest.TestCase):
    """MIPSEL_ENTWARE_READY derives only from a matching scenario report.

    The full chain (installer completion, real opkg answers, native ELF
    answer with the real Entware banner triplet, native reboot, post-reboot
    persistence) must be covered by the committed scenario and passed in
    the report; failures before the installer completion marker are
    prerequisites, failures after it are Entware-chain failures."""

    @staticmethod
    def report(rows, name="s", outcome="PASS"):
        return {"scenario": name, "outcome": outcome, "steps": rows}

    @staticmethod
    def gates(rows):
        rep = EntwareGateDerivationTests.report([row(s["action"]) for s in rows])
        return mg.derive_entware_gates(scenario(steps=rows), rep)

    def test_full_chain_passes(self):
        gates = self.gates(ENTWARE_STEPS)
        self.assertEqual(gates["MIPSEL_ENTWARE_READY"]["status"], "PASS")
        self.assertEqual(gates["MIPSEL_ENTWARE_READY"]["reason"],
                         "entware_clean_bootstrap_opkg_elf_reboot_persistence")

    def test_reordered_reboot_proofs_do_not_fake_pass(self):
        steps = list(ENTWARE_STEPS)
        # Swap the post-reboot system-ready with the initial boot marker:
        # same number of successful rows, wrong chronological chain.
        ready = [i for i, s in enumerate(steps)
                 if s.get("action") == "wait_serial"
                 and s.get("pattern") == "system ready"]
        self.assertEqual(len(ready), 2)
        steps.pop(ready[1])
        steps.insert(4, {"action": "wait_serial", "pattern": "system ready"})
        gate = self.gates(tuple(steps))["MIPSEL_ENTWARE_READY"]
        self.assertEqual(gate["status"], "NOT_TESTED")
        self.assertEqual(gate["reason"], "entware_chain_not_ordered")

    def test_missing_post_reboot_mount_does_not_fake_pass(self):
        steps = tuple(s for s in ENTWARE_STEPS if not
                      (s.get("action") == "ssh" and "/proc/mounts" in s.get("send", "")))
        gate = self.gates(steps)["MIPSEL_ENTWARE_READY"]
        self.assertEqual(gate["status"], "NOT_TESTED")

    def test_missing_second_opkg_proof_does_not_fake_pass(self):
        steps = list(ENTWARE_STEPS)
        arch = [i for i, s in enumerate(steps) if s.get("action") == "ssh"
                and "opkg print-architecture" in s.get("send", "")]
        steps.pop(arch[1])
        self.assertEqual(self.gates(steps)["MIPSEL_ENTWARE_READY"]["status"],
                         "NOT_TESTED")

    def test_report_outcome_mismatch_does_not_fake_pass(self):
        rep = self.report([row(s["action"]) for s in ENTWARE_STEPS],
                          outcome="FAIL")
        gate = mg.derive_entware_gates(scenario(steps=ENTWARE_STEPS), rep)
        self.assertEqual(gate["MIPSEL_ENTWARE_READY"]["status"], "FAIL")
        self.assertEqual(gate["MIPSEL_ENTWARE_READY"]["reason"],
                         "report_outcome_mismatch")

    def test_report_mismatch_fails_closed(self):
        rep = self.report([row(s["action"]) for s in ENTWARE_STEPS],
                          name="other-scenario")
        gates = mg.derive_entware_gates(scenario(steps=ENTWARE_STEPS), rep)
        self.assertEqual(gates["MIPSEL_ENTWARE_READY"]["status"], "FAIL")
        self.assertEqual(gates["MIPSEL_ENTWARE_READY"]["reason"],
                         "report_scenario_mismatch")

    def test_scenario_missing_persistence_chain_stays_not_tested(self):
        gates = self.gates(ENTWARE_STEPS[:-1])
        self.assertEqual(gates["MIPSEL_ENTWARE_READY"]["status"], "NOT_TESTED")
        self.assertEqual(gates["MIPSEL_ENTWARE_READY"]["reason"],
                         "scenario_lacks_entware_chain")

    def test_scenario_missing_post_reboot_elf_answer_stays_not_tested(self):
        gates = self.gates(ENTWARE_STEPS[:-2])
        self.assertEqual(gates["MIPSEL_ENTWARE_READY"]["status"], "NOT_TESTED")
        self.assertEqual(gates["MIPSEL_ENTWARE_READY"]["reason"],
                         "scenario_lacks_entware_chain")

    def test_prerequisite_failure_stays_not_tested(self):
        rows = [row(s["action"]) for s in ENTWARE_STEPS]
        rows[3]["outcome"] = "FAIL"  # "mounted to /opt" timed out
        rep = self.report(rows, outcome="FAIL")
        gates = mg.derive_entware_gates(scenario(steps=ENTWARE_STEPS), rep)
        self.assertEqual(gates["MIPSEL_ENTWARE_READY"]["status"], "NOT_TESTED")
        self.assertEqual(gates["MIPSEL_ENTWARE_READY"]["reason"],
                         "prerequisite_failed")

    def test_installer_completion_timeout_fails(self):
        rows = [row(s["action"]) for s in ENTWARE_STEPS]
        rows[5]["outcome"] = "FAIL"  # "configured init script" timed out
        rep = self.report(rows, outcome="FAIL")
        gates = mg.derive_entware_gates(scenario(steps=ENTWARE_STEPS), rep)
        self.assertEqual(gates["MIPSEL_ENTWARE_READY"]["status"], "FAIL")
        self.assertEqual(gates["MIPSEL_ENTWARE_READY"]["reason"],
                         "entware_chain_step_failed")

    def test_native_elf_answer_timeout_fails(self):
        rows = [row(s["action"]) for s in ENTWARE_STEPS]
        rows[9]["outcome"] = "FAIL"  # first bash --version answer failed
        rep = self.report(rows, outcome="FAIL")
        gates = mg.derive_entware_gates(scenario(steps=ENTWARE_STEPS), rep)
        self.assertEqual(gates["MIPSEL_ENTWARE_READY"]["status"], "FAIL")
        self.assertEqual(gates["MIPSEL_ENTWARE_READY"]["reason"],
                         "entware_chain_step_failed")


class EntwareTimezoneSkipScenarioTests(unittest.TestCase):
    """Explicit MIPSel TZ-skip guest evidence without rewriting the 32-step baseline."""

    def test_tz_skip_scenario_adds_one_echo_safe_uart_check(self):
        import copy
        import json
        from pathlib import Path
        from lab import run as runner

        folder = Path(__file__).resolve().parents[1] / "lab" / "scenarios"
        baseline = json.loads((folder / "ported-mt7621-entware.json").read_text())
        candidate = runner.load_scenario(str(
            folder / "ported-mt7621-entware-tz-skip.json"))
        self.assertEqual(len(baseline["steps"]), 32)
        self.assertEqual(len(candidate["steps"]), 33)
        expected = copy.deepcopy(baseline["steps"])
        expected.insert(13, {
            "action": "wait_serial",
            "pattern": "lab-tz-skipped",
            "reject_pattern": r"do_page_fault\(\)|Segmentation fault|SIGSEGV",
            "timeout_sec": 600,
        })
        expected[14]["reject_pattern"] = (
            r"Critical error:|Please use ext2/ext3/ext4|do_page_fault\(\)|"
            r"Segmentation fault|SIGSEGV")
        self.assertEqual(candidate["steps"], expected)
        # Rejection must cover the stage after TZ skipped as well.
        self.assertIn("Segmentation fault", candidate["steps"][14]["reject_pattern"])
        self.assertEqual(candidate["steps"][-1]["expect"], "MARK42")


class ServiceRestartStageCContractTests(unittest.TestCase):
    """No guest execution here: tests validate proof requirements only."""

    @staticmethod
    def inputs():
        import json
        from pathlib import Path
        from lab import run as runner
        folder = Path(__file__).resolve().parents[1] / "lab" / "scenarios"
        original = runner.load_scenario(str(folder / "ported-mt7621-entware-tz-skip.json"))
        stage = runner.load_scenario(str(folder / "ported-mt7621-entware-service-restart.json"))
        return original, stage

    @staticmethod
    def report(data, failed=None, outcome=None):
        rows = [row(s["action"]) for s in data["steps"]]
        if failed is not None:
            rows = rows[:failed + 1]
            rows[-1]["outcome"] = "FAIL"
        return {"scenario": data["name"],
                "outcome": outcome or ("FAIL" if failed is not None else "PASS"),
                "steps": rows}

    def test_committed_fixture_matches_seeded_encoded_service(self):
        import base64
        from pathlib import Path
        original, stage = self.inputs()
        self.assertEqual(len(original["steps"]), 33)
        self.assertEqual(len(stage["steps"]), 40)
        self.assertEqual(stage["steps"][:33], original["steps"])
        command = stage["steps"][34]["send"]
        # The first quoted token is printf's '%s' format, the second
        # one is the actual encoded fixture.
        self.assertTrue(command.startswith("printf '%s' '"))
        encoded = command.split("'", 4)[3]
        decoded = base64.b64decode(encoded, validate=True)
        fixture = (Path(__file__).resolve().parents[1] / "lab" / "mt7621"
                   / "fixtures" / "S98labprobe").read_bytes()
        self.assertEqual(decoded, fixture)
        self.assertNotIn(b"/etc/init.d/S51dropbear", fixture)
        self.assertIn(b"kill -0", fixture)
        self.assertIn(b"sleep 3600", fixture)

    def test_complete_guest_report_may_pass(self):
        _, s = self.inputs()
        gate = mg.derive_service_restart_gate(s, self.report(s))["MIPSEL_SERVICE_RESTART"]
        self.assertEqual(gate["status"], "PASS")

    def test_original_entware_report_cannot_pass_service(self):
        s, _ = self.inputs()
        gate = mg.derive_service_restart_gate(s, self.report(s))["MIPSEL_SERVICE_RESTART"]
        self.assertEqual(gate["status"], "NOT_TESTED")

    def test_mismatch_never_passes(self):
        _, s = self.inputs()
        report = self.report(s)
        report["scenario"] = "wrong"
        gate = mg.derive_service_restart_gate(s, report)["MIPSEL_SERVICE_RESTART"]
        self.assertEqual(gate["status"], "FAIL")

    def test_missing_pid_change_proof_is_not_tested(self):
        import copy
        _, s = self.inputs()
        changed = copy.deepcopy(s)
        changed["steps"] = [x for x in changed["steps"]
                            if x.get("expect") != "RESTART_VERIFIED"]
        gate = mg.derive_service_restart_gate(changed, self.report(changed))
        self.assertEqual(gate["MIPSEL_SERVICE_RESTART"]["status"], "NOT_TESTED")

    def test_incorrect_stage_order_is_not_tested(self):
        import copy
        _, s = self.inputs()
        changed = copy.deepcopy(s)
        steps = changed["steps"]
        steps[-2], steps[-3] = steps[-3], steps[-2]
        gate = mg.derive_service_restart_gate(changed, self.report(changed))
        self.assertEqual(gate["MIPSEL_SERVICE_RESTART"]["status"], "NOT_TESTED")

    def test_failure_during_restart_is_fail(self):
        _, s = self.inputs()
        gate = mg.derive_service_restart_gate(
            s, self.report(s, failed=36))["MIPSEL_SERVICE_RESTART"]
        self.assertEqual(gate["status"], "FAIL")

    def test_prior_boot_failure_is_not_tested(self):
        _, s = self.inputs()
        gate = mg.derive_service_restart_gate(
            s, self.report(s, failed=4))["MIPSEL_SERVICE_RESTART"]
        self.assertEqual(gate["status"], "NOT_TESTED")

    def test_all_pass_rows_with_nonpass_report_is_fail(self):
        _, s = self.inputs()
        gate = mg.derive_service_restart_gate(
            s, self.report(s, outcome="BLOCKED"))["MIPSEL_SERVICE_RESTART"]
        self.assertEqual(gate["status"], "FAIL")


class PersistenceStageCContractTests(unittest.TestCase):
    """The real guest report is independently stored as evidence; test is a contract."""

    @staticmethod
    def inputs():
        import json
        from pathlib import Path
        from lab import run as runner
        folder = Path(__file__).resolve().parents[1] / "lab" / "scenarios"
        original = runner.load_scenario(str(folder / "ported-mt7621-entware-tz-skip.json"))
        stage = runner.load_scenario(str(folder / "ported-mt7621-entware-persistence.json"))
        return original, stage

    @staticmethod
    def report(steps, name, fail=None):
        rows = [row(s["action"]) for s in steps]
        if fail is not None:
            rows = rows[:fail + 1]
            rows[-1]["outcome"] = "FAIL"
        return {"scenario": name, "outcome": "FAIL" if fail is not None else "PASS",
                "steps": rows}

    def test_committed_stage_c_is_bootstrap_plus_independent_reset(self):
        original, stage = self.inputs()
        base, steps = original["steps"], stage["steps"]
        self.assertEqual(len(base), 33)
        self.assertEqual(len(steps), 47)
        self.assertEqual(steps[:21], base[:21])
        self.assertEqual(steps[22:34], base[21:33])
        self.assertEqual(sum(s["action"] == "reset" for s in steps), 1)
        self.assertEqual(steps[-1]["expect"], "MARK42")
        self.assertEqual(steps[-2]["expect"], "PERSIST_OK")

    def test_real_full_report_can_derive_persistence(self):
        _, stage = self.inputs()
        r = self.report(stage["steps"], stage["name"])
        self.assertEqual(mg.derive_persistence_gate(stage, r)["MIPSEL_PERSISTENCE"]["status"], "PASS")

    def test_original_33_step_report_cannot_fake_stage_c(self):
        original, _ = self.inputs()
        r = self.report(original["steps"], original["name"])
        self.assertEqual(mg.derive_persistence_gate(original, r)["MIPSEL_PERSISTENCE"]["status"], "NOT_TESTED")

    def test_wrong_report_name_fails_closed(self):
        _, stage = self.inputs()
        r = self.report(stage["steps"], "wrong")
        self.assertEqual(mg.derive_persistence_gate(stage, r)["MIPSEL_PERSISTENCE"]["status"], "FAIL")

    def test_missing_native_reboot_read_stays_not_tested(self):
        import copy
        _, stage = self.inputs()
        altered = copy.deepcopy(stage)
        steps = altered["steps"]
        matches = [i for i, s in enumerate(steps) if s.get("action") == "ssh"
                   and s.get("send", "").endswith("cat /opt/etc/.lab-persist")
                   and " > /opt/etc/.lab-persist" not in s.get("send", "")]
        self.assertEqual(len(matches), 2)
        del steps[matches[0]]
        r = self.report(steps, altered["name"])
        self.assertEqual(mg.derive_persistence_gate(altered, r)["MIPSEL_PERSISTENCE"]["status"], "NOT_TESTED")

    def test_failure_after_qemu_reset_fails(self):
        _, stage = self.inputs()
        r = self.report(stage["steps"], stage["name"], len(stage["steps"]) - 2)
        self.assertEqual(mg.derive_persistence_gate(stage, r)["MIPSEL_PERSISTENCE"]["status"], "FAIL")

    def test_report_bad_outcome_not_pass(self):
        _, stage = self.inputs()
        r = self.report(stage["steps"], stage["name"])
        r["outcome"] = "BLOCKED"
        self.assertEqual(mg.derive_persistence_gate(stage, r)["MIPSEL_PERSISTENCE"]["status"], "FAIL")

    def test_unordered_reset_not_pass(self):
        import copy
        _, stage = self.inputs()
        altered = copy.deepcopy(stage)
        steps = altered["steps"]
        reset_idx = next(i for i, s in enumerate(steps) if s["action"] == "reset")
        rst = steps.pop(reset_idx)
        steps.insert(5, rst)
        r = self.report(steps, altered["name"])
        gate = mg.derive_persistence_gate(altered, r)["MIPSEL_PERSISTENCE"]
        self.assertEqual(gate["status"], "NOT_TESTED")


class CombinedStageCGatesTests(unittest.TestCase):
    """Combining independently verified reports must not drop either gate."""

    @staticmethod
    def payload(filename):
        import json
        from pathlib import Path
        folder = Path(__file__).resolve().parents[1] / "lab" / "scenarios"
        candidate = json.loads((folder / filename).read_text(encoding="utf-8"))
        result = {"scenario": candidate["name"], "outcome": "PASS",
                  "steps": [row(step["action"]) for step in candidate["steps"]]}
        return candidate, result

    def test_two_reports_can_pass_independently_in_same_aggregator(self):
        svc, svc_report = self.payload("ported-mt7621-entware-service-restart.json")
        per, per_report = self.payload("ported-mt7621-entware-persistence.json")
        openwrt = scenario(steps=BOOT_STEPS)
        boot_report = {"scenario": openwrt["name"], "outcome": "PASS",
                       "steps": [row(x["action"]) for x in openwrt["steps"]]}
        both = mg.evaluate(openwrt, boot_report,
                           service_scenario=svc, service_report=svc_report,
                           persistence_scenario=per, persistence_report=per_report)
        self.assertEqual(len(both), 19)
        self.assertEqual(both["MIPSEL_SERVICE_RESTART"]["status"], "PASS")
        self.assertEqual(both["MIPSEL_PERSISTENCE"]["status"], "PASS")
        only_service = mg.evaluate(openwrt, boot_report, service_scenario=svc,
                                   service_report=svc_report)
        self.assertEqual(only_service["MIPSEL_SERVICE_RESTART"]["status"], "PASS")
        self.assertEqual(only_service["MIPSEL_PERSISTENCE"]["status"], "NOT_TESTED")
        only_persist = mg.evaluate(openwrt, boot_report, persistence_scenario=per,
                                   persistence_report=per_report)
        self.assertEqual(only_persist["MIPSEL_PERSISTENCE"]["status"], "PASS")
        self.assertEqual(only_persist["MIPSEL_SERVICE_RESTART"]["status"], "NOT_TESTED")


class AutostartStageCContractTests(unittest.TestCase):
    """No guest execution here: tests validate proof requirements only.

    The autostart gate accepts a report only when the committed scenario
    proves the pinned rc.unslung started the probe in two separate post-reboot
    boots (native reboot, then a distinct QEMU monitor reset): a boot
    generation of exactly 1 then exactly 2, a live sleep-3600 worker identified
    via /proc/<pid>/cmdline in each boot (a stale pidfile cannot fake it), no
    worker before the native reboot, and the probe file still executable.
    """

    @staticmethod
    def inputs():
        from pathlib import Path
        from lab import run as runner
        folder = Path(__file__).resolve().parents[1] / "lab" / "scenarios"
        baseline = runner.load_scenario(
            str(folder / "ported-mt7621-entware-tz-skip.json"))
        stage = runner.load_scenario(
            str(folder / "ported-mt7621-entware-autostart.json"))
        return baseline, stage

    @staticmethod
    def report(data, failed=None, outcome=None):
        rows = [row(s["action"]) for s in data["steps"]]
        if failed is not None:
            rows = rows[:failed + 1]
            rows[-1]["outcome"] = "FAIL"
        return {"scenario": data["name"],
                "outcome": outcome or ("FAIL" if failed is not None else "PASS"),
                "steps": rows}

    def test_committed_probe_fixture_matches_seeded_encoded_probe(self):
        import base64
        from pathlib import Path
        baseline, stage = self.inputs()
        self.assertEqual(len(baseline["steps"]), 33)
        self.assertEqual(len(stage["steps"]), 59)
        # Boot 1 up to the persistence marker is the committed baseline;
        # the native reboot of the baseline then triggers the autostart.
        self.assertEqual(stage["steps"][:21], baseline["steps"][:21])
        self.assertEqual(stage["steps"][24]["send"][0], "admin")
        seed = stage["steps"][22]["send"]
        self.assertTrue(seed.startswith("printf '%s' '"))
        encoded = seed.split("'", 4)[3]
        decoded = base64.b64decode(encoded, validate=True)
        fixture = (Path(__file__).resolve().parents[1] / "lab" / "mt7621"
                   / "fixtures" / "S99labboot").read_bytes()
        self.assertEqual(decoded, fixture.replace(b"\r\n", b"\n"))
        # rc.unslung (opt-ndmsv2 1.0-17) sources every executable S* script
        # in one shell: the probe must not change shell options or exit,
        # and must never touch real firmware services.
        self.assertNotIn(b"set -e", fixture)
        self.assertNotIn(b"S51dropbear", fixture)
        self.assertIn(b'labboot_main "$@"', fixture)
        self.assertIn(b"sleep 3600", fixture)
        self.assertIn(b"labboot.gen", fixture)
        self.assertIn(b"/proc/$1/cmdline", fixture)
        self.assertNotIn(b"exit ", fixture)

    def test_proc_scans_cannot_match_their_own_command_line(self):
        _, s = self.inputs()
        scans = [x for x in s["steps"]
                 if "for p in /proc/[0-9]*" in x.get("send", "")]
        self.assertEqual(len(scans), 3)
        for step in scans:
            # The guest runs every SSH command inline: a scanner whose own
            # command text contains the contiguous worker literal would
            # match its own /proc/<pid>/cmdline and report a phantom
            # worker — the exact first-run divergence (ssh_exit_nonzero_1
            # at the pre-reboot negative step).
            self.assertNotIn("sleep 3600", step["send"])
        # The identity probes read one specific /proc/<pid>/cmdline file
        # (never their own), so they still match the real worker text.
        identities = [x for x in s["steps"]
                      if "/proc/$pid/cmdline" in x.get("send", "")]
        self.assertEqual(len(identities), 2)
        for step in identities:
            self.assertIn("*sleep*3600*", step["send"])

    def test_missing_uart_execution_marker_is_not_tested(self):
        import copy
        _, s = self.inputs()
        changed = copy.deepcopy(s)
        changed["steps"] = [x for x in changed["steps"]
                            if not str(x.get("pattern", "")).startswith(
                                "labboot-autostart gen=")]
        gate = mg.derive_autostart_gate(changed, self.report(changed))
        self.assertEqual(gate["MIPSEL_AUTOSTART"]["status"], "NOT_TESTED")
        self.assertEqual(gate["MIPSEL_AUTOSTART"]["reason"],
                         "scenario_lacks_autostart_chain")

    def test_complete_guest_report_may_pass(self):
        _, s = self.inputs()
        gate = mg.derive_autostart_gate(s, self.report(s))["MIPSEL_AUTOSTART"]
        self.assertEqual(gate["status"], "PASS")
        self.assertEqual(gate["reason"],
                         "native_reboot_then_qemu_reset_service_autostarted")

    def test_wrong_report_name_fails_closed(self):
        _, s = self.inputs()
        report = self.report(s)
        report["scenario"] = "wrong"
        gate = mg.derive_autostart_gate(s, report)["MIPSEL_AUTOSTART"]
        self.assertEqual(gate["status"], "FAIL")

    def test_missing_worker_identity_is_not_tested(self):
        import copy
        _, s = self.inputs()
        changed = copy.deepcopy(s)
        changed["steps"] = [x for x in changed["steps"]
                            if x.get("expect") != "WORKER_LIVE"]
        gate = mg.derive_autostart_gate(changed, self.report(changed))
        self.assertEqual(gate["MIPSEL_AUTOSTART"]["status"], "NOT_TESTED")
        self.assertEqual(gate["MIPSEL_AUTOSTART"]["reason"],
                         "scenario_lacks_autostart_chain")

    def test_unchanged_generation_cannot_pass(self):
        import copy
        _, s = self.inputs()
        changed = copy.deepcopy(s)
        for step in changed["steps"]:
            if step.get("expect") == "GEN_TWO":
                step["expect"] = "GEN_ONE"
        gate = mg.derive_autostart_gate(changed, self.report(changed))
        self.assertEqual(gate["MIPSEL_AUTOSTART"]["status"], "NOT_TESTED")

    def test_missing_qemu_reset_is_not_tested(self):
        import copy
        _, s = self.inputs()
        changed = copy.deepcopy(s)
        changed["steps"] = [x for x in changed["steps"]
                            if x.get("action") != "reset"]
        gate = mg.derive_autostart_gate(changed, self.report(changed))
        self.assertEqual(gate["MIPSEL_AUTOSTART"]["status"], "NOT_TESTED")

    def test_missing_preboot_worker_check_is_not_tested(self):
        import copy
        _, s = self.inputs()
        changed = copy.deepcopy(s)
        changed["steps"] = [x for x in changed["steps"]
                            if x.get("expect") != "LABBOOT_OFF"]
        gate = mg.derive_autostart_gate(changed, self.report(changed))
        self.assertEqual(gate["MIPSEL_AUTOSTART"]["status"], "NOT_TESTED")

    def test_reordered_boot_proofs_are_not_tested(self):
        import copy
        _, s = self.inputs()
        changed = copy.deepcopy(s)
        steps = changed["steps"]
        # Swap the boot-2 and boot-3 status proofs: the generation-2 answer
        # would then be accepted before any QEMU reset happened.
        steps[39], steps[54] = steps[54], steps[39]
        gate = mg.derive_autostart_gate(changed, self.report(changed))
        self.assertEqual(gate["MIPSEL_AUTOSTART"]["status"], "NOT_TESTED")
        self.assertEqual(gate["MIPSEL_AUTOSTART"]["reason"],
                         "autostart_chain_not_ordered")

    def test_failure_during_boot2_status_is_fail(self):
        _, s = self.inputs()
        gate = mg.derive_autostart_gate(
            s, self.report(s, failed=39))["MIPSEL_AUTOSTART"]
        self.assertEqual(gate["status"], "FAIL")

    def test_failure_during_boot3_identity_is_fail(self):
        _, s = self.inputs()
        gate = mg.derive_autostart_gate(
            s, self.report(s, failed=56))["MIPSEL_AUTOSTART"]
        self.assertEqual(gate["status"], "FAIL")

    def test_prior_boot_failure_is_not_tested(self):
        _, s = self.inputs()
        gate = mg.derive_autostart_gate(
            s, self.report(s, failed=10))["MIPSEL_AUTOSTART"]
        self.assertEqual(gate["status"], "NOT_TESTED")

    def test_all_pass_rows_with_nonpass_report_is_fail(self):
        _, s = self.inputs()
        gate = mg.derive_autostart_gate(
            s, self.report(s, outcome="BLOCKED"))["MIPSEL_AUTOSTART"]
        self.assertEqual(gate["status"], "FAIL")

    def test_autostart_gate_stays_outside_the_19_core_gates(self):
        self.assertNotIn("MIPSEL_AUTOSTART", mg.GATES)
        self.assertNotIn("MIPSEL_AUTOSTART", mg.NATIVE_GATES)
        # Not in GATES: apply_labels refuses any controller label for it,
        # so a PASS can only come from a validated scenario report.
        with self.assertRaises(ValueError):
            mg.apply_labels({g: mg._gate("NOT_TESTED", "unattempted")
                             for g in mg.GATES},
                            [("MIPSEL_AUTOSTART", "PASS")])

    def test_autostart_report_adds_a_gate_without_changing_the_19(self):
        _, s = self.inputs()
        openwrt = scenario(steps=BOOT_STEPS)
        boot_report = {"scenario": openwrt["name"], "outcome": "PASS",
                       "steps": [row(x["action"]) for x in openwrt["steps"]]}
        without = mg.evaluate(openwrt, boot_report)
        self.assertEqual(len(without), 19)
        self.assertNotIn("MIPSEL_AUTOSTART", without)
        gates = mg.evaluate(openwrt, boot_report,
                            autostart_scenario=s,
                            autostart_report=self.report(s))
        self.assertEqual(len(gates), 20)
        self.assertEqual(gates["MIPSEL_AUTOSTART"]["status"], "PASS")
        self.assertEqual(gates["MIPSEL_AUTOSTART"]["reason"],
                         "native_reboot_then_qemu_reset_service_autostarted")


if __name__ == "__main__":
    unittest.main()


