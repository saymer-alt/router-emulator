#!/usr/bin/env python3
"""Host-side contract checks for the MT7621 Entware BusyBox matrix controller.

Reads the controller via AST so the lightweight host job does not import the
QEMU/SSH harness or require paramiko. No network, firmware, or guest is used.
"""
import ast
import json
import re
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

SOURCE = Path(__file__).resolve().parent / "mt7621" / "busybox_matrix.py"
LOCK = Path(__file__).resolve().parent / "entware-mipselsf.lock.json"

CONSTANT_NAMES = {
    "PRESET", "FORWARDS", "BOOT_PATTERN",
    "OLD_IPK_URL", "OLD_IPK_SHA256", "OLD_IPK_VERSION",
    "CURL_IPK_URL", "CURL_IPK_SHA",
    "LIBCURL_IPK_URL", "LIBCURL_IPK_SHA",
    "MODEL_IPK_SHA",
    "FOREIGN_LIBCURL_URL", "FOREIGN_LIBCURL_SHA",
    "CURL_DEP_CLOSURE",
}


def parse_source():
    return ast.parse(SOURCE.read_text(encoding="utf-8"), filename=str(SOURCE))


def literal_constants(tree):
    values = {}
    for node in tree.body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id in CONSTANT_NAMES):
            values[node.targets[0].id] = ast.literal_eval(node.value)
    missing = CONSTANT_NAMES - set(values)
    if missing:
        raise AssertionError("missing expected constants: %r" % sorted(missing))
    return values


def isolated_scope(tree, names):
    items = [node for node in tree.body
             if isinstance(node, (ast.ClassDef, ast.FunctionDef))
             and node.name in names]
    if {node.name for node in items} != set(names):
        raise AssertionError("missing expected definitions")
    scope = {
        "BOOT_PATTERN": literal_constants(tree)["BOOT_PATTERN"],
        "re": re, "time": time, "Path": Path,
    }
    code = compile(ast.Module(body=items, type_ignores=[]), str(SOURCE), "exec")
    exec(code, scope)
    return scope


class BusyBoxMatrixContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = parse_source()
        cls.constants = literal_constants(cls.tree)

    def test_historical_pins_are_fail_closed(self):
        c = self.constants
        self.assertEqual(c["OLD_IPK_VERSION"], "1.38.0-3")
        self.assertIn("busybox_1.38.0-3_mipsel-3.4.ipk", c["OLD_IPK_URL"])
        self.assertTrue(c["OLD_IPK_URL"].startswith("https://test.entware.net/"))
        self.assertTrue(c["CURL_IPK_URL"].startswith("https://bin.entware.net/"))
        self.assertTrue(c["LIBCURL_IPK_URL"].startswith("https://bin.entware.net/"))
        self.assertTrue(c["FOREIGN_LIBCURL_URL"].startswith("https://bin.entware.net/"))
        for name in ("OLD_IPK_SHA256", "CURL_IPK_SHA", "LIBCURL_IPK_SHA",
                     "MODEL_IPK_SHA", "FOREIGN_LIBCURL_SHA"):
            self.assertRegex(c[name], r"^[0-9a-f]{64}$", name)
        self.assertIn("curl_8.23.0-1_mipsel-3.4.ipk", c["CURL_IPK_URL"])
        self.assertIn("libcurl_8.23.0-1_mipsel-3.4.ipk", c["LIBCURL_IPK_URL"])
        self.assertIn("libcurl_8.23.0-1_aarch64-3.10.ipk",
                      c["FOREIGN_LIBCURL_URL"])
        self.assertNotIn(c["MODEL_IPK_SHA"],
                         {c["CURL_IPK_SHA"], c["LIBCURL_IPK_SHA"]})

    def test_old_baseline_differs_from_current_lock(self):
        lock = json.loads(LOCK.read_text(encoding="utf8"))
        busybox = next(p for p in lock["packages"]
                       if p["Package"] == "busybox")
        self.assertNotEqual(busybox["Version"], self.constants["OLD_IPK_VERSION"])
        self.assertNotEqual(busybox["SHA256sum"], self.constants["OLD_IPK_SHA256"])

    def test_boot_steps_keep_safety_and_readiness_checks(self):
        steps = isolated_scope(self.tree, {"boot_steps"})["boot_steps"]()
        self.assertIsInstance(steps, list)
        self.assertGreater(len(steps), 5)
        self.assertTrue(all(isinstance(step, dict) and "action" in step
                            for step in steps))
        self.assertEqual(steps[0]["pattern"], self.constants["BOOT_PATTERN"])
        serialized = json.dumps(steps)
        for marker in ("KASOPT:/", "DOINSTALL_ABSENT", "MARK42",
                       "password plain {password}", "mipsel-3\\\\.4_kn 200"):
            self.assertIn(marker, serialized)

    def test_recorder_pass_fail_observed_and_serialization(self):
        Recorder = isolated_scope(self.tree, {"Recorder"})["Recorder"]
        rec = Recorder("fresh", {"arch": "mipsel-3.4"})
        passed = rec.record("A_BOOT", "boot", "cmd", "ok line\n__RC__0",
                            {"rc": 0, "contains": ["ok line"]})
        failed = rec.record("B_FAIL", "fail", "cmd", "bad line\n__RC__9",
                            {"rc": 0, "contains": ["missing"]})
        observed = rec.record("C_OBSERVED", "obs", "cmd", "tail\n__RC__7", None)
        self.assertEqual((passed["rc"], passed["status"]), (0, "PASS"))
        self.assertEqual(passed["output_tail"], "ok line")
        self.assertEqual((failed["rc"], failed["status"]), (9, "FAIL"))
        self.assertEqual(observed["status"], "OBSERVED")
        self.assertEqual(rec.to_json(),
                         {"kind": "fresh", "meta": {"arch": "mipsel-3.4"},
                          "entries": rec.entries})
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "junit.xml"
            rec.write_junit(path)
            root = ET.parse(path).getroot()
            self.assertEqual(root.tag, "testsuite")
            self.assertEqual(root.attrib["tests"], "3")
            cases = root.findall("testcase")
            self.assertEqual([case.attrib["status"] for case in cases],
                             ["PASS", "FAIL", "OBSERVED"])
            self.assertIsNone(cases[0].find("failure"))
            self.assertIsNotNone(cases[1].find("failure"))
            self.assertIsNone(cases[2].find("failure"))

    def test_controller_surface_is_preserved(self):
        functions = {node.name for node in self.tree.body
                     if isinstance(node, ast.FunctionDef)}
        classes = {node.name: node for node in self.tree.body
                   if isinstance(node, ast.ClassDef)}
        required_functions = {
            "boot_steps", "fetch", "phase_fresh", "phase_transition",
            "phase_feedfail", "phase_interrupt", "phase_curlskew",
            "phase_curlneg", "add_curl_packages", "capture_probe",
            "plain_curl_expectation", "extract_foreign_so",
            "after_scenario_factory", "main",
        }
        self.assertTrue(required_functions <= functions,
                        required_functions - functions)
        methods = {name: {n.name for n in node.body
                          if isinstance(n, ast.FunctionDef)}
                   for name, node in classes.items()}
        self.assertTrue({"Recorder", "Matrix"} <= set(classes))
        self.assertTrue({"record", "to_json", "write_junit"} <= methods["Recorder"])
        self.assertTrue({"run", "reconnect", "preflight", "baseline"}
                        <= methods["Matrix"])
        closure = set(self.constants["CURL_DEP_CLOSURE"])
        self.assertTrue({"curl", "libcurl", "libopenssl", "libatomic",
                         "zlib", "libnghttp2", "ca-bundle"} <= closure)


if __name__ == "__main__":
    unittest.main()
