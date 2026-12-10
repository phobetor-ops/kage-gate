import argparse
import fnmatch
import json
import re
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Sequence

from kage_gate.policy_gate import VERDICT_EXIT_CODES, evaluate_policy_gate
from kage_gate.sanitizer import ASTSanitizerError, SUPPORTED_EXTENSIONS, sanitize_source

SECRET_PATTERNS = [
    {
        "ruleId": "KAGE-SEC-001",
        "name": "AWS Access Key ID",
        "pattern": r"AKIA[0-9A-Z]{16}",
    },
    {
        "ruleId": "KAGE-SEC-002",
        "name": "Generic Private Key",
        "pattern": r"-{5}BEGIN PRIVATE KEY-{5}",
    },
    {
        "ruleId": "KAGE-SEC-003",
        "name": "Slack Token",
        "pattern": r"xox[baprs]-[0-9a-zA-Z]{10,48}",
    },
]


def _is_excluded(path: Path, root: Path, exclude_globs: Sequence[str]) -> bool:
    """Return True if path matches any user-supplied exclusion glob pattern."""
    if not exclude_globs:
        return False
    try:
        rel_posix = path.relative_to(root).as_posix()
    except ValueError:
        rel_posix = path.as_posix()

    for raw in exclude_globs:
        norm = raw.strip().replace("\\", "/")
        if norm.startswith("./"):
            norm = norm[2:]
        if not norm:
            continue
        if fnmatch.fnmatch(rel_posix, norm) or PurePosixPath(rel_posix).match(norm):
            return True
    return False


class KageScanner:
    """Secret + Zero-Trust `kage_gate` deterministic scanner."""

    def __init__(self) -> None:
        self.patterns = SECRET_PATTERNS

    def scan_file(self, file_path: Path) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            for line_no, line in enumerate(content.splitlines(), start=1):
                for p in self.patterns:
                    if re.search(p["pattern"], line):
                        findings.append(
                            {
                                "ruleId": p["ruleId"],
                                "name": p["name"],
                                "file": str(file_path),
                                "line": line_no,
                                "severity": "HIGH",
                                "message": f"Secret detected matching {p['name']}",
                            }
                        )
        except Exception:
            pass
        return findings

    def scan_directory(self, root_dir: str, exclude_globs: Optional[Sequence[str]] = None) -> List[Dict[str, Any]]:
        all_findings: List[Dict[str, Any]] = []
        root = Path(root_dir)
        globs = exclude_globs or ()
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            if any(part.startswith(".") or part == "__pycache__" for part in path.parts):
                continue
            if _is_excluded(path, root, globs):
                continue
            all_findings.extend(self.scan_file(path))
        return all_findings

    def scan_file_zero_trust(self, file_path: Path) -> Dict[str, Any]:
        """Run deterministic Ring 1 AST sanitizer + Ring 4 kage_gate Policy Gate on a file."""
        p = Path(file_path)
        source = p.read_text(encoding="utf-8", errors="replace")
        try:
            sanitized = sanitize_source(p.name, source)
        except ASTSanitizerError as exc:
            sanitized = {"ok": False, "blocked": True, "reason": exc.reason, "error": str(exc)}
        return evaluate_policy_gate(
            filename=str(p),
            source=source,
            sanitization_result=sanitized,
        )

    def scan_directory_zero_trust(
        self, root_dir: str, exclude_globs: Optional[Sequence[str]] = None
    ) -> Dict[str, Any]:
        """Scan supported source files in directory with deterministic kage_gate PEP."""
        root = Path(root_dir)
        globs = exclude_globs or ()
        gate_results: List[Dict[str, Any]] = []
        overall = "ALLOW"
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            if any(part.startswith(".") or part == "__pycache__" for part in path.parts):
                continue
            if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
                continue
            if _is_excluded(path, root, globs):
                continue
            res = self.scan_file_zero_trust(path)
            gate_results.append(res)
            if res["verdict"] == "BLOCK":
                overall = "BLOCK"
            elif res["verdict"] == "ESCALATE_TO_HUMAN" and overall != "BLOCK":
                overall = "ESCALATE_TO_HUMAN"

        return {
            "schema_version": "1.0",
            "verdict": overall,
            "decision": overall,
            "exit_code": VERDICT_EXIT_CODES[overall],
            "files_scanned": len(gate_results),
            "results": gate_results,
        }


def _collect_zero_trust_findings(zt_item: Dict[str, Any], default_file: str) -> List[Dict[str, Any]]:
    collected: List[Dict[str, Any]] = []
    item_findings = zt_item.get("findings", [])
    item_file = zt_item.get("filename", default_file)
    for f in item_findings:
        collected.append(
            {
                "ruleId": f.get("rule_id", "KAGE-GATE"),
                "name": f.get("cwe_id", "CWE"),
                "file": item_file,
                "line": f.get("sink_line", 1),
                "severity": f.get("severity", "HIGH"),
                "message": f.get("message", "Zero-trust policy gate finding"),
            }
        )
    if zt_item.get("verdict") != "ALLOW" and not item_findings:
        collected.append(
            {
                "ruleId": "KAGE-GATE-FAIL-CLOSED",
                "name": zt_item.get("verdict", "BLOCK"),
                "file": item_file,
                "line": 1,
                "severity": "HIGH",
                "message": "; ".join(zt_item.get("reasons", ["Zero-trust policy gate fail-closed block"])),
            }
        )
    return collected


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Kage Shadow Scanner (Secrets + kage_gate Zero Trust)")
    parser.add_argument("target", nargs="?", default=".", help="Directory or file path to scan")
    parser.add_argument("--sarif", dest="sarif_path", help="Optional path to write SARIF 2.1.0 report")
    parser.add_argument("--zero-trust", action="store_true", help="Include kage_gate Ring 1 + Ring 4 gate scan")
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Glob pattern to exclude from scanning (repeatable)",
    )
    parser.add_argument(
        "--advisory-only",
        action="store_true",
        help="Opt-out non-blocking mode: exit 0 even when findings are detected",
    )
    args = parser.parse_args(argv)

    scanner = KageScanner()
    target = Path(args.target)
    findings: List[Dict[str, Any]] = []

    if target.is_file():
        if not _is_excluded(target, target.parent, args.exclude):
            findings = scanner.scan_file(target)
            if args.zero_trust:
                zt_res = scanner.scan_file_zero_trust(target)
                findings.extend(_collect_zero_trust_findings(zt_res, str(target)))
    else:
        findings = scanner.scan_directory(str(target), exclude_globs=args.exclude)
        if args.zero_trust:
            zt_res = scanner.scan_directory_zero_trust(str(target), exclude_globs=args.exclude)
            for item in zt_res.get("results", []):
                findings.extend(_collect_zero_trust_findings(item, str(target)))

    if args.sarif_path:
        from kage_sarif import generate_sarif_report

        sarif = generate_sarif_report(findings)
        Path(args.sarif_path).write_text(json.dumps(sarif, indent=2), encoding="utf-8")

    print(json.dumps({"findings_count": len(findings), "findings": findings}, indent=2))
    if args.advisory_only:
        return 0
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
