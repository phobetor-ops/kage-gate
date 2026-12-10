"""
Kage Gate — Canonical Self-Contained Zero-Trust Code Gate Package.

Dependency Inversion Invariant:
  `kage_gate` is strictly standalone with zero imports or references to
  external evaluator repositories or internal C2 governance suites.
"""

from .auditor import (
    AUDITOR_OUTPUT_JSON_SCHEMA,
    FORBIDDEN_CONTEXT_MARKERS,
    HIGH_SEVERITIES,
    REQUIRED_FINDING_FIELDS,
    VALID_SEVERITIES,
    VALID_STATUSES,
    build_assume_breach_prompt,
    evaluate_cross_model_quorum,
    run_cross_model_quorum,
    validate_auditor_finding_schema,
    validate_auditor_output,
    verify_assume_breach_prompt,
)
from .poc_sandbox import (
    DEFAULT_SANDBOX_IMAGE,
    build_sandbox_docker_command,
    run_poc_in_sandbox,
)
from .policy_gate import VERDICT_EXIT_CODES, evaluate_policy_gate
from .sanitizer import (
    ASTSanitizerError,
    JS_TS_EXTENSIONS,
    MAX_LITERAL_LEN,
    MAX_STRING_LITERAL_LEN,
    PYTHON_EXTENSIONS,
    SUPPORTED_EXTENSIONS,
    SanitizationParseError,
    UnsupportedLanguageError,
    sanitize_source,
)
from .sast_runner import (
    PQC_ENFORCED_PATH_MARKERS,
    RULES_PATH,
    run_deterministic_sast,
)

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "AUDITOR_OUTPUT_JSON_SCHEMA",
    "FORBIDDEN_CONTEXT_MARKERS",
    "HIGH_SEVERITIES",
    "REQUIRED_FINDING_FIELDS",
    "VALID_SEVERITIES",
    "VALID_STATUSES",
    "build_assume_breach_prompt",
    "evaluate_cross_model_quorum",
    "run_cross_model_quorum",
    "validate_auditor_finding_schema",
    "validate_auditor_output",
    "verify_assume_breach_prompt",
    "DEFAULT_SANDBOX_IMAGE",
    "build_sandbox_docker_command",
    "run_poc_in_sandbox",
    "VERDICT_EXIT_CODES",
    "evaluate_policy_gate",
    "ASTSanitizerError",
    "JS_TS_EXTENSIONS",
    "MAX_LITERAL_LEN",
    "MAX_STRING_LITERAL_LEN",
    "PYTHON_EXTENSIONS",
    "SUPPORTED_EXTENSIONS",
    "SanitizationParseError",
    "UnsupportedLanguageError",
    "sanitize_source",
    "PQC_ENFORCED_PATH_MARKERS",
    "RULES_PATH",
    "run_deterministic_sast",
]
