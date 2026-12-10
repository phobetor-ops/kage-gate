import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from kage_sarif import generate_sarif_report
from kage_scanner import KageScanner

SCANNER_PATH = Path(__file__).resolve().parents[1] / "kage_scanner.py"


class TestKageScanner(unittest.TestCase):
    def test_detect_secrets_and_rule_id(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "test_secret.py"
            p.write_text('SECRET_KEY = "AKIAIOSFODNN7EXAMPLE"', encoding="utf-8")

            scanner = KageScanner()
            findings = scanner.scan_directory(tmpdir)

            self.assertTrue(len(findings) > 0)
            for f in findings:
                self.assertIn("ruleId", f)
                self.assertEqual(f["ruleId"], "KAGE-SEC-001")

            sarif_raw = generate_sarif_report(findings)
            parsed = json.loads(sarif_raw) if isinstance(sarif_raw, str) else sarif_raw
            self.assertEqual(parsed["version"], "2.1.0")
            self.assertTrue(len(parsed["runs"][0]["results"]) > 0)

    def test_zero_trust_gate_blocks_unsafe_pickle(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "unsafe.py"
            p.write_text("import pickle\ndef load_data(raw):\n    return pickle.loads(raw)\n", encoding="utf-8")

            scanner = KageScanner()
            verdict = scanner.scan_file_zero_trust(p)
            self.assertEqual(verdict["verdict"], "BLOCK")
            self.assertEqual(verdict["exit_code"], 1)
            cwes = {f["cwe_id"] for f in verdict["sast"]["findings"]}
            self.assertIn("CWE-502", cwes)

    def test_cli_fail_closed_default_without_extra_flags(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            vuln_file = Path(tmpdir) / "leaked.py"
            vuln_file.write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")
            clean_file = Path(tmpdir) / "clean.py"
            clean_file.write_text("def ok(x):\n    return x + 1\n", encoding="utf-8")

            res_vuln = subprocess.run(
                [sys.executable, str(SCANNER_PATH), str(vuln_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_vuln.returncode, 1, res_vuln.stdout + res_vuln.stderr)
            self.assertGreaterEqual(json.loads(res_vuln.stdout)["findings_count"], 1)

            res_clean = subprocess.run(
                [sys.executable, str(SCANNER_PATH), str(clean_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_clean.returncode, 0, res_clean.stdout + res_clean.stderr)
            self.assertEqual(json.loads(res_clean.stdout)["findings_count"], 0)

            res_advisory = subprocess.run(
                [sys.executable, str(SCANNER_PATH), str(vuln_file), "--advisory-only"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_advisory.returncode, 0, res_advisory.stdout + res_advisory.stderr)
            self.assertGreaterEqual(json.loads(res_advisory.stdout)["findings_count"], 1)

    def test_cli_zero_trust_fail_closed_without_opt_in_flag(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pickle_file = Path(tmpdir) / "unsafe.py"
            pickle_file.write_text("import pickle\ndef load_data(raw):\n    return pickle.loads(raw)\n", encoding="utf-8")

            res = subprocess.run(
                [sys.executable, str(SCANNER_PATH), str(pickle_file), "--zero-trust"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            payload = json.loads(res.stdout)
            self.assertGreaterEqual(payload["findings_count"], 1)
            self.assertTrue(any(f.get("name") == "CWE-502" for f in payload["findings"]))

    def test_private_key_regex_no_self_trigger_and_real_detection(self):
        self_scan = subprocess.run(
            [sys.executable, str(SCANNER_PATH), str(SCANNER_PATH)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(self_scan.returncode, 0, self_scan.stdout + self_scan.stderr)
        self.assertEqual(json.loads(self_scan.stdout)["findings_count"], 0)

        with tempfile.TemporaryDirectory() as tmpdir:
            pem_file = Path(tmpdir) / "key.pem"
            pem_header = ("-" * 5) + "BEGIN PRIVATE KEY" + ("-" * 5)
            pem_file.write_text(f"{pem_header}\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ==\n", encoding="utf-8")

            pem_scan = subprocess.run(
                [sys.executable, str(SCANNER_PATH), str(pem_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(pem_scan.returncode, 1, pem_scan.stdout + pem_scan.stderr)
            payload = json.loads(pem_scan.stdout)
            self.assertTrue(any(f.get("ruleId") == "KAGE-SEC-002" for f in payload["findings"]))

    def test_tests_scanned_by_default_and_exclude_glob_is_explicit(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "app.py").write_text("def healthy(x):\n    return x\n", encoding="utf-8")
            tests_dir = root / "tests"
            tests_dir.mkdir()
            (tests_dir / "fixture.py").write_text('FIXTURE_KEY = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")

            default_scan = subprocess.run(
                [sys.executable, str(SCANNER_PATH), str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(default_scan.returncode, 1, default_scan.stdout + default_scan.stderr)
            self.assertGreaterEqual(json.loads(default_scan.stdout)["findings_count"], 1)

            excluded_scan = subprocess.run(
                [sys.executable, str(SCANNER_PATH), str(root), "--exclude", "tests/fixture.py"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(excluded_scan.returncode, 0, excluded_scan.stdout + excluded_scan.stderr)
            self.assertEqual(json.loads(excluded_scan.stdout)["findings_count"], 0)


if __name__ == "__main__":
    unittest.main()
