"""Test suite for chain-guard (stdlib unittest only).

Run from the project root:  PYTHONPATH=src python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from chain_guard.cli import main  # noqa: E402
from chain_guard.scanner import scan_file, scan_path  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def scan_snippet(content: str, suffix: str) -> set:
    """Write a snippet to a temp file and return the set of rule ids hit."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / f"contract{suffix}"
        path.write_text(content, encoding="utf-8")
        return {f.rule_id for f in scan_file(path)}


class RuleFiresTests(unittest.TestCase):
    """Each rule fires on a positive fixture and stays silent on a negative."""

    CASES = [
        # (rule_id, suffix, positive, negative)
        ("CG-SC-001", ".rs",
         "pub fn withdraw(&mut self) {}",
         "enable_method_auth! { methods { withdraw => PUBLIC; } }\n"
         "pub fn withdraw(&mut self) {}"),
        ("CG-SC-002", ".rs",
         "let x = maybe.unwrap();",
         "let x = maybe.unwrap_or(0);"),
        ("CG-SC-003", ".rs",
         'pub fn f() { panic!("boom"); }',
         '#[cfg(test)]\nmod tests { fn t() { panic!("x"); } }'),
        ("CG-SC-004", ".rs",
         "unsafe { do_thing(); }",
         "let x = compute_safely();"),
        ("CG-SC-005", ".rs",
         "let rate: f64 = 0.05;",
         "let rate: Decimal = dec!(0.05);"),
        ("CG-SC-006", ".rs",
         'let a = "resource_sim1qqqqqqqqqqqqqqqqqqqqqqqqqq";',
         "let a = resource_address;"),
        ("CG-MV-001", ".move",
         "public entry fun reset(x: u64) {}",
         "public entry fun reset(a: &signer, x: u64) {}"),
        ("CG-MV-002", ".move",
         "public fun transfer_coins(a: u64) { let _ = a; }",
         "public fun transfer_coins(a: u64) { assert!(a > 0, E_ZERO); }"),
        ("CG-MV-003", ".move",
         "assert!(x > 0, 7);",
         "assert!(x > 0, E_NOT_ZERO);"),
        ("CG-MV-004", ".move",
         "let a = 0xabababababababababababababababababababab;",
         "let a = 0x1;"),
        ("CG-GN-001", ".rs",
         "// TODO: finish the access control",
         "// access control is finished"),
        ("CG-GN-002", ".rs",
         'let secret_key = "abcd1234efgh";',
         "let secret_key = load_from_env();"),
    ]

    def test_rules(self):
        for rule_id, suffix, positive, negative in self.CASES:
            with self.subTest(rule=rule_id, kind="positive"):
                self.assertIn(rule_id, scan_snippet(positive, suffix))
            with self.subTest(rule=rule_id, kind="negative"):
                self.assertNotIn(rule_id, scan_snippet(negative, suffix))


class ScannerTests(unittest.TestCase):
    def test_deterministic_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "b.rs").write_text("let x = a.unwrap();\nlet y = b.unwrap();\n")
            (root / "a.move").write_text("// TODO later\npublic entry fun f(x: u64) {}\n")
            first = [(f.rule_id, f.path, f.line) for f in scan_path(root)]
            second = [(f.rule_id, f.path, f.line) for f in scan_path(root)]
            self.assertEqual(first, second)
            self.assertEqual(first, sorted(first, key=lambda t: (t[1], t[2], t[0])))

    def test_exclude_glob(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "keep.rs").write_text("let x = a.unwrap();\n")
            (root / "skip_me.rs").write_text("let x = a.unwrap();\n")
            findings = scan_path(root, excludes=["skip_me.rs"])
            self.assertTrue(findings)
            self.assertTrue(all("skip_me" not in f.path for f in findings))

    def test_examples(self):
        examples = PROJECT_ROOT / "examples"
        clean = scan_file(examples / "clean_scrypto.rs")
        self.assertEqual([], clean, f"clean example must have zero findings: {clean}")
        vuln_rs = {f.rule_id for f in scan_file(examples / "vulnerable_scrypto.rs")}
        self.assertTrue(
            {"CG-SC-001", "CG-SC-002", "CG-SC-003", "CG-SC-004", "CG-SC-005",
             "CG-SC-006", "CG-GN-001", "CG-GN-002"} <= vuln_rs, vuln_rs)
        vuln_mv = {f.rule_id for f in scan_file(examples / "vulnerable_move.move")}
        self.assertTrue(
            {"CG-MV-001", "CG-MV-002", "CG-MV-003", "CG-MV-004", "CG-GN-001"} <= vuln_mv,
            vuln_mv)


class CliTests(unittest.TestCase):
    def _write(self, tmp: str, name: str, content: str) -> str:
        path = Path(tmp) / name
        path.write_text(content, encoding="utf-8")
        return str(path)

    def test_exit_code_high_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = self._write(tmp, "c.rs", "unsafe { x(); }\n")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(1, main(["scan", target]))
                self.assertEqual(0, main(["scan", target, "--fail-on", "never"]))

    def test_exit_code_thresholds(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = self._write(tmp, "c.rs", "let x = a.unwrap();\n")  # medium only
            with redirect_stdout(io.StringIO()):
                self.assertEqual(0, main(["scan", target, "--fail-on", "high"]))
                self.assertEqual(1, main(["scan", target, "--fail-on", "medium"]))

    def test_exit_code_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = self._write(tmp, "c.rs", "let x = 1;\n")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(0, main(["scan", target]))

    def test_json_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = self._write(tmp, "c.rs", "let x = a.unwrap();\n")
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["scan", target, "--format", "json"])
            self.assertEqual(0, code)  # medium finding, default fail-on is high
            payload = json.loads(buf.getvalue())
            self.assertEqual("chain-guard", payload["tool"])
            self.assertIn("version", payload)
            self.assertIn("summary", payload)
            self.assertEqual(1, len(payload["findings"]))
            finding = payload["findings"][0]
            for key in ("rule_id", "severity", "path", "line", "message", "suggestion"):
                self.assertIn(key, finding)
            self.assertEqual("CG-SC-002", finding["rule_id"])
            self.assertEqual(1, payload["summary"]["medium"])


if __name__ == "__main__":
    unittest.main()
