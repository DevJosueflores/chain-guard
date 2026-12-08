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

    def test_secret_with_type_annotation(self):
        # CG-GN-002 must still fire when a type annotation sits between the
        # variable name and the string literal, and stay silent on lookups
        # and comparisons.
        for snippet in (
            'let secret_key: String = "abcd1234efgh";',
            'const mnemonic: &str = "legal winner thank year wave sausage";',
        ):
            with self.subTest(snippet=snippet):
                self.assertIn("CG-GN-002", scan_snippet(snippet, ".rs"))
        for snippet in (
            "let secret_key: String = load_from_env();",
            'if secret_key == "abcd1234efgh" { return; }',
        ):
            with self.subTest(snippet=snippet):
                self.assertNotIn("CG-GN-002", scan_snippet(snippet, ".rs"))


class FalsePositiveTests(unittest.TestCase):
    """Pattern rules must not fire inside comments or string literals."""

    def assertSilent(self, content: str, suffix: str, rule_id: str) -> None:
        self.assertNotIn(rule_id, scan_snippet(content, suffix),
                         f"{rule_id} fired on {content!r}")

    def test_trailing_comment(self):
        self.assertSilent("let x = compute(); // never use .unwrap() here\n",
                          ".rs", "CG-SC-002")

    def test_string_literal(self):
        content = 'let s = "unsafe panic!( f64 .unwrap()";\n'
        for rule_id in ("CG-SC-002", "CG-SC-003", "CG-SC-004", "CG-SC-005"):
            self.assertSilent(content, ".rs", rule_id)

    def test_block_and_nested_comments(self):
        self.assertSilent("/* .unwrap() panic!( unsafe */\nlet y = 1;\n",
                          ".rs", "CG-SC-002")
        self.assertSilent("/* outer /* inner .unwrap() */ still .unwrap() */\n",
                          ".rs", "CG-SC-002")

    def test_raw_string(self):
        self.assertSilent('let s = r#"unsafe .unwrap()"#;\n', ".rs", "CG-SC-004")
        self.assertSilent('let s = r#"unsafe .unwrap()"#;\n', ".rs", "CG-SC-002")

    def test_escaped_quote_and_backslash(self):
        self.assertSilent('let s = "a\\" .unwrap()";\n', ".rs", "CG-SC-002")
        # "\\" is an escaped backslash: the string ends right after it,
        # so real code following it must still be checked.
        self.assertIn("CG-SC-002",
                      scan_snippet('let s = "a\\\\"; let x = b.unwrap();\n', ".rs"))

    def test_code_after_string_still_checked(self):
        hits = scan_snippet('let s = "unsafe";\nunsafe {}\n', ".rs")
        self.assertIn("CG-SC-004", hits)

    def test_lifetime_is_not_a_char_literal(self):
        content = "fn f<'a>(x: &'a str) -> &'a str { x }\nlet y = a.unwrap();\n"
        self.assertIn("CG-SC-002", scan_snippet(content, ".rs"))

    def test_move_comment_and_string(self):
        self.assertSilent("// public entry fun reset(x: u64) {}\n", ".move", "CG-MV-001")
        self.assertSilent('let s = "assert!(x > 0, 7)";\n', ".move", "CG-MV-003")

    def test_literal_rules_keep_working(self):
        # CG-GN-002 / CG-SC-006 look *for* literals: blanking comments only
        # must keep them firing on real assignments, and stay silent on
        # commented-out ones. CG-GN-001 markers live in comments by design.
        self.assertIn("CG-GN-002", scan_snippet('let secret_key = "abcd1234";\n', ".rs"))
        self.assertSilent('// let secret_key = "abcd1234";\n', ".rs", "CG-GN-002")
        self.assertIn("CG-GN-001", scan_snippet("// TODO: finish\n", ".rs"))

    def test_panic_skip_is_root_relative(self):
        # A project that merely *lives* under a tests/ ancestor must still
        # get panic checks; a tests/ dir below the scan root is skipped.
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "tests" / "proj"
            proj.mkdir(parents=True)
            (proj / "c.rs").write_text('pub fn f() { panic!("x"); }\n')
            self.assertIn("CG-SC-003", {f.rule_id for f in scan_path(proj)})
            self.assertNotIn("CG-SC-003", {f.rule_id for f in scan_path(tmp)})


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

    def test_scan_root_named_like_skip_dir(self):
        # A scan root (or ancestor) named like a skip dir must not silently
        # disqualify every file; only noise dirs *below* the root are skipped.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "build"
            root.mkdir()
            (root / "c.rs").write_text("let x = a.unwrap();\n")
            nested = root / "target"
            nested.mkdir()
            (nested / "n.rs").write_text("let x = a.unwrap();\n")
            findings = scan_path(root)
            self.assertTrue(any(f.path.endswith("c.rs") for f in findings))
            self.assertFalse(any("target" in f.path for f in findings))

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

    def test_bad_path_is_usage_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = str(Path(tmp) / "nope.rs")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(2, main(["scan", missing]))
            unsupported = self._write(tmp, "notes.txt", "let x = a.unwrap();\n")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(2, main(["scan", unsupported]))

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
