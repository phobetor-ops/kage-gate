"""
Kage Gate CLI Entrypoint (`kage-gate`) — JSON stdin/stdout & file mode.

Strict Gate Exit Codes:
  0 = ALLOW
  1 = BLOCK
  2 = ESCALATE_TO_HUMAN
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .policy_gate import VERDICT_EXIT_CODES, evaluate_policy_gate
from .sanitizer import ASTSanitizerError, sanitize_source
from .sast_runner import run_deterministic_sast

SCHEMA_VERSION = "1.0"


def _configure_stdio() -> None:
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")


def sanitize_cli_main(argv: Optional[List[str]] = None) -> int:
    """Dedicated CLI entrypoint for Ring 1 AST Sanitizer (exit 0 on ok, 2 on fail-closed error)."""
    _configure_stdio()
    parser = argparse.ArgumentParser(description="Kage Gate Ring 1 Deterministic AST Sanitizer")
    parser.add_argument("--file", dest="file_path", help="Optional path to source file instead of stdin JSON")
    args = parser.parse_args(argv)

    try:
        if args.file_path:
            p = Path(args.file_path)
            filename = p.name
            source = p.read_text(encoding="utf-8")
        else:
            raw = sys.stdin.read()
            if not raw.strip():
                raise ValueError("Empty JSON stdin payload")
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                raise ValueError("Stdin payload must be a JSON object")
            filename = payload.get("filename", "")
            source = payload.get("source")
            if source is None:
                raise ValueError("Missing 'source' field in stdin JSON")

        result = sanitize_source(filename=filename, source=source)
        sys.stdout.write(json.dumps(result, ensure_ascii=False) + "\n")
        return 0
    except ASTSanitizerError as exc:
        err_obj = {
            "schema_version": SCHEMA_VERSION,
            "ok": False,
            "blocked": True,
            "reason": exc.reason,
            "error": str(exc),
        }
        sys.stdout.write(json.dumps(err_obj, ensure_ascii=False) + "\n")
        return 2
    except Exception as exc:
        err_obj = {
            "schema_version": SCHEMA_VERSION,
            "ok": False,
            "blocked": True,
            "reason": "SANITIZER_INPUT_ERROR",
            "error": str(exc),
        }
        sys.stdout.write(json.dumps(err_obj, ensure_ascii=False) + "\n")
        return 2


def main(argv: Optional[List[str]] = None) -> int:
    """Main `kage-gate` CLI entrypoint returning 0=ALLOW, 1=BLOCK, 2=ESCALATE_TO_HUMAN."""
    _configure_stdio()
    parser = argparse.ArgumentParser(description="Kage Gate Zero-Trust Code Gate CLI")
    parser.add_argument("--mode", choices=("gate", "sanitize", "sast"), default="gate", help="Execution mode")
    parser.add_argument("--file", dest="file_path", help="Optional source file path instead of stdin JSON")
    args = parser.parse_args(argv)

    if args.mode == "sanitize":
        forward = ["--file", args.file_path] if args.file_path else []
        return sanitize_cli_main(forward)

    try:
        if args.file_path:
            p = Path(args.file_path)
            payload = {
                "filename": p.name,
                "source": p.read_text(encoding="utf-8"),
            }
        else:
            raw = sys.stdin.read()
            payload = json.loads(raw or "{}")
            if not isinstance(payload, dict):
                raise ValueError("Stdin payload must be a JSON object")

        filename = str(payload.get("filename", ""))
        source = payload.get("source")
        if source is None:
            raise ValueError("Missing 'source' field in payload")

        if args.mode == "sast":
            sast_res = run_deterministic_sast(filename, str(source))
            sys.stdout.write(json.dumps(sast_res, ensure_ascii=False) + "\n")
            return 1 if sast_res["has_high_or_critical"] else 0

        sanitization_result = payload.get("sanitization_result")
        if sanitization_result is None:
            try:
                sanitization_result = sanitize_source(filename, str(source))
            except ASTSanitizerError as exc:
                fail_res = {
                    "schema_version": SCHEMA_VERSION,
                    "ok": False,
                    "verdict": "BLOCK",
                    "decision": "BLOCK",
                    "exit_code": VERDICT_EXIT_CODES["BLOCK"],
                    "blocked": True,
                    "escalate_to_human": False,
                    "reason": exc.reason,
                    "error": str(exc),
                }
                sys.stdout.write(json.dumps(fail_res, ensure_ascii=False) + "\n")
                return VERDICT_EXIT_CODES["BLOCK"]

        res = evaluate_policy_gate(
            filename=filename,
            source=str(source),
            sanitization_result=sanitization_result,
            quorum_result=payload.get("quorum_result"),
            diff_guard_result=payload.get("diff_guard_result"),
            latent_telemetry_result=payload.get("latent_telemetry_result"),
            run_poc_sandbox=bool(payload.get("run_poc_sandbox", False)),
            poc_pytest=str(payload.get("poc_pytest") or ""),
        )
        sys.stdout.write(json.dumps(res, ensure_ascii=False) + "\n")
        return int(res["exit_code"])
    except Exception as exc:
        err_res = {
            "schema_version": SCHEMA_VERSION,
            "ok": False,
            "verdict": "BLOCK",
            "decision": "BLOCK",
            "exit_code": 1,
            "blocked": True,
            "escalate_to_human": False,
            "error": str(exc),
        }
        sys.stdout.write(json.dumps(err_res, ensure_ascii=False) + "\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
