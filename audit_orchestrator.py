"""
Hardened Zero-Trust Audit Orchestrator for `kage-gate`.

Replaces legacy synthetic `random` audit scoring: delegates deterministically
directly to local `kage_gate` (`sanitize_source` + `evaluate_policy_gate`) on
real source files, or fails closed with `DeprecatedAuditOrchestratorError`.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Iterable, List, Optional

from kage_gate.policy_gate import VERDICT_EXIT_CODES, evaluate_policy_gate
from kage_gate.sanitizer import ASTSanitizerError, sanitize_source


class DeprecatedAuditOrchestratorError(RuntimeError):
    """Raised fail-closed when synthetic audit generation is requested or called without targets."""


def generate_synthetic_audit(*_args, **_kwargs):
    """Explicitly deprecated: synthetic random audits are permanently disabled (fail-closed)."""
    raise DeprecatedAuditOrchestratorError(
        "SYNTHETIC_AUDIT_DISABLED: Random mock audit generation was removed. "
        "Use run_deterministic_audit(paths) backed by kage_gate."
    )


def run_deterministic_audit(target_paths: Optional[Iterable[str]] = None) -> dict:
    """Run deterministic Ring 1 AST sanitizer + Ring 4 kage_gate Policy Gate on real files."""
    targets: List[str] = list(target_paths or [])
    if not targets:
        raise DeprecatedAuditOrchestratorError(
            "FAIL_CLOSED_NO_TARGETS: Provide explicit file paths to run deterministic kage_gate audit."
        )

    results = []
    overall_decision = "ALLOW"
    for raw_path in targets:
        p = Path(raw_path)
        if not p.is_file():
            results.append(
                {
                    "filename": str(raw_path),
                    "verdict": "BLOCK",
                    "decision": "BLOCK",
                    "reason": "FILE_NOT_FOUND",
                }
            )
            overall_decision = "BLOCK"
            continue

        source = p.read_text(encoding="utf-8")
        try:
            sanitized = sanitize_source(p.name, source)
        except ASTSanitizerError as exc:
            sanitized = {"ok": False, "blocked": True, "reason": exc.reason, "error": str(exc)}

        verdict = evaluate_policy_gate(
            filename=p.name,
            source=source,
            sanitization_result=sanitized,
        )
        results.append(verdict)
        if verdict.get("decision") == "BLOCK":
            overall_decision = "BLOCK"
        elif verdict.get("decision") == "ESCALATE_TO_HUMAN" and overall_decision != "BLOCK":
            overall_decision = "ESCALATE_TO_HUMAN"

    return {
        "schema_version": "1.0",
        "ok": overall_decision == "ALLOW",
        "mode": "DETERMINISTIC_POLICY_GATE",
        "measured_revenue_usd": 0.0,
        "verdict": overall_decision,
        "decision": overall_decision,
        "exit_code": VERDICT_EXIT_CODES.get(overall_decision, 1),
        "files_audited": len(results),
        "results": results,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic Kage Gate Audit Orchestrator")
    parser.add_argument("files", nargs="*", help="Source files to audit (.py, .js, .ts)")
    args = parser.parse_args(argv)
    try:
        report = run_deterministic_audit(args.files)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return int(report["exit_code"])
    except DeprecatedAuditOrchestratorError as exc:
        print(
            json.dumps(
                {"ok": False, "verdict": "BLOCK", "decision": "BLOCK", "exit_code": 2, "error": str(exc)},
                ensure_ascii=False,
            )
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
