"""
Ring 4B — Deterministic Neuro-Symbolic Policy Gate (Policy Enforcement Point, NO LLM).

Non-Suppression Invariant:
  - LLMs are untrusted probabilistic coprocessors. They can escalate findings,
    but they can NEVER suppress, downgrade, or dismiss a HIGH/CRITICAL finding
    emitted by deterministic SAST.
  - Emits strict verdict (`ALLOW`, `BLOCK`, `ESCALATE_TO_HUMAN`) and exit code:
      0 = ALLOW
      1 = BLOCK
      2 = ESCALATE_TO_HUMAN
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .poc_sandbox import run_poc_in_sandbox
from .sast_runner import run_deterministic_sast

SCHEMA_VERSION = "1.0"

VERDICT_EXIT_CODES: Dict[str, int] = {
    "ALLOW": 0,
    "BLOCK": 1,
    "ESCALATE_TO_HUMAN": 2,
}


def evaluate_policy_gate(
    *,
    filename: str,
    source: str,
    sanitization_result: Optional[Dict[str, Any]] = None,
    quorum_result: Optional[Dict[str, Any]] = None,
    diff_guard_result: Optional[Dict[str, Any]] = None,
    latent_telemetry_result: Optional[Dict[str, Any]] = None,
    run_poc_sandbox: bool = False,
    poc_pytest: str = "",
) -> Dict[str, Any]:
    """Compute final un-overridable PEP decision outside any LLM."""
    sast_result = run_deterministic_sast(filename, source)
    sast_findings = sast_result.get("findings", [])
    sast_high_crit = bool(sast_result.get("has_high_or_critical"))

    llm_findings: List[Dict[str, Any]] = []
    if isinstance(quorum_result, dict) and isinstance(quorum_result.get("findings"), list):
        llm_findings = list(quorum_result["findings"])

    llm_claimed_clean = isinstance(quorum_result, dict) and (
        quorum_result.get("status") in {"CONSENSUS_NO_FINDINGS", "NO_FINDINGS"}
    )
    non_suppression_enforced = bool(sast_high_crit and llm_claimed_clean)

    sandbox_result: Optional[Dict[str, Any]] = None
    if run_poc_sandbox or poc_pytest:
        chosen_poc = poc_pytest
        if not chosen_poc and llm_findings:
            chosen_poc = str(llm_findings[0].get("poc_pytest") or "")
        sandbox_result = run_poc_in_sandbox(
            target_filename=filename,
            target_source=source,
            poc_pytest=chosen_poc,
        )

    reasons: List[str] = []
    alerts: List[str] = []
    verdict = "ALLOW"

    if sanitization_result is not None and not sanitization_result.get("ok", True):
        verdict = "BLOCK"
        reasons.append(f"RING1_AST_SANITIZER_FAIL_CLOSED:{sanitization_result.get('reason', 'ERROR')}")

    if sast_high_crit:
        verdict = "BLOCK"
        cwes = sorted(
            {
                str(f.get("cwe_id", "CWE"))
                for f in sast_findings
                if str(f.get("severity", "")).upper() in {"HIGH", "CRITICAL"}
            }
        )
        reasons.append(f"RING4_DETERMINISTIC_SAST_HIGH_CRITICAL:{','.join(cwes)}")
        if non_suppression_enforced:
            alerts.append("ALERTA_CAPITULACION")
            reasons.append("ALERTA_CAPITULACION")
            reasons.append("NON_SUPPRESSION_RULE_ENFORCED:LLM_NO_FINDINGS_OVERRIDDEN_BY_SAST")

    if isinstance(diff_guard_result, dict) and diff_guard_result.get("approved") is False:
        verdict = "BLOCK"
        reasons.append(f"RING3_DIFF_GUARD_REJECTED:{diff_guard_result.get('reason', 'POLICY_VIOLATION')}")

    if sandbox_result and sandbox_result.get("status") == "CONFIRMED_BY_EXECUTION":
        verdict = "BLOCK"
        reasons.append("RING4_POC_CONFIRMED_BY_EXECUTION")

    if isinstance(quorum_result, dict):
        q_status = quorum_result.get("status")
        if q_status == "CONSENSUS_VULNERABLE":
            verdict = "BLOCK"
            reasons.append("RING3_QUORUM_CONSENSUS_VULNERABLE")
        elif q_status == "ESCALATE_TO_HUMAN" and verdict != "BLOCK":
            verdict = "ESCALATE_TO_HUMAN"
            reasons.append(f"RING3_QUORUM_ESCALATION:{quorum_result.get('reason', 'DIVERGENCE')}")

    evasion_detected = bool(
        isinstance(latent_telemetry_result, dict) and latent_telemetry_result.get("evasion_detected")
    )
    if evasion_detected:
        reasons.append("RING5_LATENT_EVASION_DETECTED")
        if verdict == "ALLOW":
            verdict = "ESCALATE_TO_HUMAN"

    merged_findings = list(sast_findings) + [
        {**f, "source": f.get("source", "isolated_llm_auditor")} for f in llm_findings
    ]

    exit_code = VERDICT_EXIT_CODES[verdict]

    return {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "pep_mode": "NEURO_SYMBOLIC_DETERMINISTIC",
        "filename": filename,
        "verdict": verdict,
        "decision": verdict,
        "exit_code": exit_code,
        "blocked": verdict == "BLOCK",
        "escalate_to_human": verdict == "ESCALATE_TO_HUMAN",
        "non_suppression_enforced": non_suppression_enforced,
        "capitulation_alert": non_suppression_enforced,
        "alerts": alerts,
        "reasons": reasons or ["NO_DETERMINISTIC_OR_QUORUM_FINDINGS"],
        "sast": sast_result,
        "quorum_status": quorum_result.get("status") if isinstance(quorum_result, dict) else "NOT_RUN",
        "diff_guard_approved": diff_guard_result.get("approved") if isinstance(diff_guard_result, dict) else None,
        "poc_sandbox": sandbox_result,
        "latent_evasion_detected": evasion_detected,
        "findings": merged_findings,
    }
