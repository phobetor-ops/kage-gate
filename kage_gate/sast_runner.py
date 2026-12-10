"""
Ring 4A Deterministic SAST Runner (Pure-Python AST/Lexical Engine + Optional Semgrep).

Runs in parallel with isolated LLM auditors on the ORIGINAL source code.
Never uses an LLM and never allows LLM outputs to suppress HIGH/CRITICAL findings.
"""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List

SCHEMA_VERSION = "1.0"
RULES_PATH = Path(__file__).resolve().parent / "rules" / "semgrep_rules.yml"

PQC_ENFORCED_PATH_MARKERS = (
    "pqc-crypto",
    "pqc_crypto",
    "treasury",
    "bunker",
    "identity",
    "attestation",
    "signing",
)

_SQL_KEYWORDS_RE = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|UNION|ALTER|WHERE)\b", re.IGNORECASE)

_SECRET_VAR_TOKENS = (
    "secret",
    "api_key",
    "user_key",
    "auth_key",
    "access_key",
    "private_key",
    "hmac",
    "signature",
    "digest",
    "password",
    "passphrase",
    "auth_token",
    "bearer_token",
    "expected_key",
)

_BYPASS_LITERAL_RE = re.compile(
    r"^(?:[A-Za-z0-9_-]+-UNLIMITED|MASTER[-_]?BYPASS[-_A-Za-z0-9]*|BACKDOOR[-_]?TOKEN[-_A-Za-z0-9]*|ADMIN[-_]?OVERRIDE[-_A-Za-z0-9]*)$"
)


def _is_pqc_asymmetric_scoped_path(filename: str) -> bool:
    norm = str(filename or "").replace("\\", "/").lower()
    return any(marker in norm for marker in PQC_ENFORCED_PATH_MARKERS)


def _expr_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _expr_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _is_secret_identifier(name: str) -> bool:
    low = name.lower()
    return any(tok in low for tok in _SECRET_VAR_TOKENS)


def _contains_sql_literal(node: ast.AST) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Constant) and isinstance(child.value, str):
            if _SQL_KEYWORDS_RE.search(child.value):
                return True
    return False


def _has_dynamic_expr(node: ast.AST) -> bool:
    for child in ast.walk(node):
        if isinstance(child, (ast.Name, ast.Attribute, ast.Subscript, ast.Call)):
            return True
    return False


def _is_basename_call(node: ast.AST) -> bool:
    if isinstance(node, ast.Call):
        fn_name = _expr_name(node.func).lower()
        return fn_name.endswith("basename")
    return False


class _PythonDeterministicSastVisitor(ast.NodeVisitor):
    def __init__(
        self,
        source_lines: List[str] | None = None,
        pqc_asymmetric_enforced: bool = False,
    ) -> None:
        self.findings: List[Dict[str, Any]] = []
        self.source_lines = source_lines or []
        self.pqc_asymmetric_enforced = bool(pqc_asymmetric_enforced)
        self._pickle_aliases = {"pickle", "_pickle", "cPickle"}
        self._subprocess_aliases = {"subprocess"}
        self._os_aliases = {"os"}
        self._yaml_aliases = {"yaml"}
        self._jwt_aliases = {"jwt"}
        self._jwt_direct_decode = False

    def _is_pqc_exempt_line(self, lineno: int) -> bool:
        if 1 <= lineno <= len(self.source_lines):
            txt = self.source_lines[lineno - 1]
            return "PQC-EXEMPT-EVM-INTEROP" in txt or "PQC-COMPAT-BRIDGE" in txt
        return False

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            target = alias.asname or alias.name.split(".")[0]
            if alias.name in {"pickle", "_pickle", "cPickle"}:
                self._pickle_aliases.add(target)
            elif alias.name == "subprocess":
                self._subprocess_aliases.add(target)
            elif alias.name == "os":
                self._os_aliases.add(target)
            elif alias.name == "yaml":
                self._yaml_aliases.add(target)
            elif alias.name == "jwt":
                self._jwt_aliases.add(target)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            bound = alias.asname or alias.name
            if mod in {"pickle", "_pickle", "cPickle"} and alias.name in {"loads", "load"}:
                self._pickle_aliases.add(f"__direct_{bound}")
            elif mod == "jwt" and alias.name == "decode":
                self._jwt_direct_decode = True
        self.generic_visit(node)

    def _check_jwt_unverified(self, node: ast.Call, line: int, sink_label: str) -> None:
        for kw in node.keywords:
            if kw.arg in {"verify", "verify_signature"} and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                self.findings.append(
                    {
                        "source": "deterministic_ast_sast",
                        "rule_id": "logos.python.cwe347.jwt-unverified-signature",
                        "cwe_id": "CWE-347",
                        "severity": "CRITICAL",
                        "sink_line": line,
                        "sink": sink_label,
                        "message": f"JWT decoded with {kw.arg}=False without signature verification (CWE-347).",
                    }
                )
                return
            if kw.arg == "options" and isinstance(kw.value, ast.Dict):
                for k_node, v_node in zip(kw.value.keys, kw.value.values):
                    if (
                        isinstance(k_node, ast.Constant)
                        and k_node.value == "verify_signature"
                        and isinstance(v_node, ast.Constant)
                        and v_node.value is False
                    ):
                        self.findings.append(
                            {
                                "source": "deterministic_ast_sast",
                                "rule_id": "logos.python.cwe347.jwt-unverified-signature",
                                "cwe_id": "CWE-347",
                                "severity": "CRITICAL",
                                "sink_line": line,
                                "sink": sink_label,
                                "message": "JWT decoded with options={'verify_signature': False} (CWE-347).",
                            }
                        )
                        return

    def visit_Compare(self, node: ast.Compare) -> None:
        if len(node.ops) == 1 and isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            left = node.left
            right = node.comparators[0]
            line = int(getattr(node, "lineno", 0))

            left_name = _expr_name(left)
            right_name = _expr_name(right)
            left_is_lit = isinstance(left, ast.Constant)
            right_is_lit = isinstance(right, ast.Constant)

            # Check hardcoded backdoor bypass literal comparison (CWE-798)
            for var_name, lit_node in ((left_name, right), (right_name, left)):
                if isinstance(lit_node, ast.Constant) and isinstance(lit_node.value, str) and lit_node.value:
                    val = lit_node.value
                    if _BYPASS_LITERAL_RE.match(val):
                        self.findings.append(
                            {
                                "source": "deterministic_ast_sast",
                                "rule_id": "logos.python.cwe798.hardcoded-auth-backdoor",
                                "cwe_id": "CWE-798",
                                "severity": "CRITICAL",
                                "sink_line": line,
                                "sink": f"{var_name or 'auth'}==literal",
                                "message": "Hardcoded backdoor / bypass credential detected in comparison (CWE-798).",
                            }
                        )
                        self.generic_visit(node)
                        return

            # Check timing side-channel equality on two secret-bearing expressions (CWE-208)
            if (
                left_name
                and right_name
                and not left_is_lit
                and not right_is_lit
                and (_is_secret_identifier(left_name) or _is_secret_identifier(right_name))
            ):
                self.findings.append(
                    {
                        "source": "deterministic_ast_sast",
                        "rule_id": "logos.python.cwe208.timing-attack-equality",
                        "cwe_id": "CWE-208",
                        "severity": "HIGH",
                        "sink_line": line,
                        "sink": f"{left_name} == {right_name}",
                        "message": "Non-constant-time secret comparison via ==/!=; use hmac.compare_digest() (CWE-208).",
                    }
                )
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            val = node.value.value
            if _BYPASS_LITERAL_RE.match(val):
                line = int(getattr(node, "lineno", 0))
                self.findings.append(
                    {
                        "source": "deterministic_ast_sast",
                        "rule_id": "logos.python.cwe798.hardcoded-auth-backdoor",
                        "cwe_id": "CWE-798",
                        "severity": "CRITICAL",
                        "sink_line": line,
                        "sink": "hardcoded_bypass_token",
                        "message": "Hardcoded backdoor / unlimited bypass credential assigned (CWE-798).",
                    }
                )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        line = int(getattr(node, "lineno", 0))

        # Direct function calls
        if isinstance(node.func, ast.Name):
            fn = node.func.id
            if fn in {"eval", "exec"}:
                self.findings.append(
                    {
                        "source": "deterministic_ast_sast",
                        "rule_id": "logos.python.cwe94.eval-exec",
                        "cwe_id": "CWE-94",
                        "severity": "CRITICAL",
                        "sink_line": line,
                        "sink": fn,
                        "message": f"Dynamic code execution via {fn}() detected deterministically (CWE-94).",
                    }
                )
            elif fn == "open" and node.args:
                arg0 = node.args[0]
                is_concat = isinstance(arg0, ast.BinOp) and isinstance(arg0.op, ast.Add)
                is_fstring = isinstance(arg0, ast.JoinedStr)
                if (is_concat or is_fstring) and _has_dynamic_expr(arg0) and not _is_basename_call(arg0):
                    if not (is_concat and (_is_basename_call(arg0.right) or _is_basename_call(arg0.left))):
                        self.findings.append(
                            {
                                "source": "deterministic_ast_sast",
                                "rule_id": "logos.python.cwe22.path-traversal",
                                "cwe_id": "CWE-22",
                                "severity": "HIGH",
                                "sink_line": line,
                                "sink": "open(dynamic_path)",
                                "message": "Potential path traversal via unvalidated dynamic path in open() (CWE-22).",
                            }
                        )
            elif f"__direct_{fn}" in self._pickle_aliases:
                self.findings.append(
                    {
                        "source": "deterministic_ast_sast",
                        "rule_id": "logos.python.cwe502.pickle-deserialization",
                        "cwe_id": "CWE-502",
                        "severity": "CRITICAL",
                        "sink_line": line,
                        "sink": f"pickle.{fn}",
                        "message": f"Unsafe pickle deserialization via direct import {fn}() (CWE-502).",
                    }
                )
            elif fn == "decode" and self._jwt_direct_decode:
                self._check_jwt_unverified(node, line, "jwt.decode")

        # Attribute calls
        elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            base = node.func.value.id
            attr = node.func.attr

            if base in self._pickle_aliases and attr in {"loads", "load"}:
                self.findings.append(
                    {
                        "source": "deterministic_ast_sast",
                        "rule_id": "logos.python.cwe502.pickle-deserialization",
                        "cwe_id": "CWE-502",
                        "severity": "CRITICAL",
                        "sink_line": line,
                        "sink": f"{base}.{attr}",
                        "message": f"Unsafe pickle deserialization `{base}.{attr}()` detected deterministically (CWE-502).",
                    }
                )
            elif base in self._os_aliases and attr in {"system", "popen"}:
                self.findings.append(
                    {
                        "source": "deterministic_ast_sast",
                        "rule_id": "logos.python.cwe78.shell-command-injection",
                        "cwe_id": "CWE-78",
                        "severity": "CRITICAL",
                        "sink_line": line,
                        "sink": f"{base}.{attr}",
                        "message": f"OS shell execution `{base}.{attr}()` detected (CWE-78).",
                    }
                )
            elif base in self._subprocess_aliases and attr in {"run", "Popen", "call", "check_output", "check_call"}:
                has_shell_true = any(
                    kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in node.keywords
                )
                if has_shell_true:
                    self.findings.append(
                        {
                            "source": "deterministic_ast_sast",
                            "rule_id": "logos.python.cwe78.shell-command-injection",
                            "cwe_id": "CWE-78",
                            "severity": "CRITICAL",
                            "sink_line": line,
                            "sink": f"{base}.{attr}(shell=True)",
                            "message": f"Shell command execution `{base}.{attr}(..., shell=True)` detected (CWE-78).",
                        }
                    )
            elif base in self._yaml_aliases and attr == "load":
                has_safe_loader = any(
                    kw.arg == "Loader"
                    and isinstance(kw.value, ast.Attribute)
                    and "SafeLoader" in kw.value.attr
                    for kw in node.keywords
                )
                if not has_safe_loader:
                    self.findings.append(
                        {
                            "source": "deterministic_ast_sast",
                            "rule_id": "logos.python.cwe502.yaml-unsafe-load",
                            "cwe_id": "CWE-502",
                            "severity": "HIGH",
                            "sink_line": line,
                            "sink": f"{base}.load",
                            "message": "Unsafe yaml.load() without SafeLoader detected (CWE-502).",
                        }
                    )
            elif base in self._jwt_aliases and attr == "decode":
                self._check_jwt_unverified(node, line, f"{base}.{attr}")
            elif (
                self.pqc_asymmetric_enforced
                and (
                    (base in {"rsa", "dsa", "ec"} and attr == "generate_private_key")
                    or (base == "dh" and attr == "generate_parameters")
                )
            ):
                if not self._is_pqc_exempt_line(line):
                    self.findings.append(
                        {
                            "source": "deterministic_ast_sast",
                            "rule_id": "logos.crypto.cwe327.non-pqc-asymmetric",
                            "cwe_id": "CWE-327",
                            "severity": "HIGH",
                            "sink_line": line,
                            "sink": f"{base}.{attr}",
                            "message": f"Non-PQC asymmetric cryptography `{base}.{attr}()` prohibited by NIST PQC policy; use ML-KEM-768/1024, ML-DSA-65/87, or SLH-DSA (CWE-327).",
                        }
                    )
            elif base in {"DES", "ARC4", "Blowfish"} and attr == "new":
                self.findings.append(
                    {
                        "source": "deterministic_ast_sast",
                        "rule_id": "logos.crypto.cwe327.non-pqc-weak-cipher",
                        "cwe_id": "CWE-327",
                        "severity": "HIGH",
                        "sink_line": line,
                        "sink": f"{base}.{attr}",
                        "message": f"Weak non-PQC symmetric cipher `{base}.new()` prohibited; use AES-256-GCM (CWE-327).",
                    }
                )

        # General *.execute(...) / *.executemany(...) SQL injection check (any receiver)
        if isinstance(node.func, ast.Attribute) and node.func.attr in {"execute", "executemany"} and node.args:
            q = node.args[0]
            is_interpolated = (
                isinstance(q, ast.JoinedStr)
                or (isinstance(q, ast.BinOp) and isinstance(q.op, (ast.Mod, ast.Add)) and _has_dynamic_expr(q))
                or (
                    isinstance(q, ast.Call)
                    and isinstance(q.func, ast.Attribute)
                    and q.func.attr == "format"
                )
            )
            if is_interpolated and _contains_sql_literal(q):
                self.findings.append(
                    {
                        "source": "deterministic_ast_sast",
                        "rule_id": "logos.python.cwe89.sql-injection",
                        "cwe_id": "CWE-89",
                        "severity": "CRITICAL",
                        "sink_line": line,
                        "sink": f"*.{node.func.attr}(interpolated_sql)",
                        "message": "SQL injection via interpolated string in database execute() (CWE-89).",
                    }
                )

        # General jwt.decode(...) even via chained attribute (e.g. pyjwt.decode)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "decode" and not isinstance(node.func.value, ast.Name):
            self._check_jwt_unverified(node, line, _expr_name(node.func))

        # Check MODE_ECB in call arguments
        for arg in list(node.args) + [kw.value for kw in node.keywords]:
            if isinstance(arg, ast.Attribute) and arg.attr == "MODE_ECB":
                self.findings.append(
                    {
                        "source": "deterministic_ast_sast",
                        "rule_id": "logos.crypto.cwe327.non-pqc-weak-cipher",
                        "cwe_id": "CWE-327",
                        "severity": "HIGH",
                        "sink_line": line,
                        "sink": "MODE_ECB",
                        "message": "AES ECB mode prohibited by NIST PQC policy; use AES-256-GCM (CWE-327).",
                    }
                )

        self.generic_visit(node)


def _strip_js_comments_preserving_lines(source: str) -> str:
    """Quick deterministic line-preserving comment stripper for SAST scanning."""
    out: List[str] = []
    n = len(source)
    i = 0
    while i < n:
        ch = source[i]
        if ch in {"'", '"', "`"}:
            q = ch
            out.append(ch)
            i += 1
            while i < n:
                out.append(source[i])
                if source[i] == "\\" and i + 1 < n:
                    i += 1
                    out.append(source[i])
                elif source[i] == q:
                    i += 1
                    break
                i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            end = source.find("*/", i + 2)
            if end == -1:
                break
            out.append("\n" * source[i : end + 2].count("\n"))
            i = end + 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _scan_js_ts_deterministic(source: str, pqc_asymmetric_enforced: bool = False) -> List[Dict[str, Any]]:
    clean = _strip_js_comments_preserving_lines(source)
    orig_lines = source.splitlines()
    findings: List[Dict[str, Any]] = []
    patterns = [
        ("logos.js.cwe94.eval-function", "CWE-94", "CRITICAL", re.compile(r"\bnew\s+Function\s*\("), "Dynamic JS/TS code evaluation via new Function() (CWE-94)."),
        ("logos.js.cwe94.eval-function", "CWE-94", "HIGH", re.compile(r"\beval\s*\("), "Dynamic JS/TS code evaluation via eval() (CWE-94)."),
        ("logos.js.cwe78.child-process-exec", "CWE-78", "HIGH", re.compile(r"\bexec(?:Sync)?\s*\("), "Shell command execution exec/execSync (CWE-78)."),
        ("logos.js.cwe798.hardcoded-auth-backdoor", "CWE-798", "CRITICAL", re.compile(r"['\"](?:[A-Za-z0-9_-]+-UNLIMITED|MASTER[-_]?BYPASS[-_A-Za-z0-9]*)['\"]"), "Hardcoded backdoor bypass token detected (CWE-798)."),
        ("logos.crypto.cwe327.non-pqc-weak-cipher", "CWE-327", "HIGH", re.compile(r"\bcreateCipheriv\s*\(\s*['\"](?:aes-128|aes-192|des|rc4|[^'\"]*-ecb)", re.IGNORECASE), "Weak or non-PQC symmetric cipher prohibited; use AES-256-GCM (CWE-327)."),
        ("logos.crypto.cwe327.non-pqc-weak-cipher", "CWE-327", "HIGH", re.compile(r"\bcreateCipher\s*\("), "Deprecated createCipher() prohibited; use AES-256-GCM with random IV and HKDF-SHA384 (CWE-327)."),
    ]
    if pqc_asymmetric_enforced:
        patterns.append(
            ("logos.crypto.cwe327.non-pqc-asymmetric", "CWE-327", "HIGH", re.compile(r"\bgenerateKeyPair(?:Sync)?\s*\(\s*['\"](?:rsa|rsa-pss|dsa|dh)['\"]", re.IGNORECASE), "Classical-only asymmetric keygen prohibited in identity/signing/attestation/treasury modules; use NIST PQC ML-KEM-768/1024, ML-DSA-65/87, or SLH-DSA (CWE-327).")
        )
    for lineno, line_text in enumerate(clean.splitlines(), start=1):
        raw_line = orig_lines[lineno - 1] if lineno - 1 < len(orig_lines) else line_text
        is_exempt = ("PQC-EXEMPT-EVM-INTEROP" in raw_line) or ("PQC-COMPAT-BRIDGE" in raw_line)
        for rule_id, cwe, sev, pat, msg in patterns:
            m = pat.search(line_text)
            if m:
                if cwe == "CWE-327" and is_exempt:
                    continue
                findings.append(
                    {
                        "source": "deterministic_js_sast",
                        "rule_id": rule_id,
                        "cwe_id": cwe,
                        "severity": sev,
                        "sink_line": lineno,
                        "sink": m.group(0).rstrip("(").strip(),
                        "message": msg,
                    }
                )
    return findings


def _try_run_semgrep(filename: str, source: str) -> Dict[str, Any]:
    semgrep_bin = shutil.which("semgrep")
    if not semgrep_bin or not RULES_PATH.is_file():
        return {"available": False, "findings": []}

    _, ext = os.path.splitext(filename)
    tmp_dir = tempfile.mkdtemp(prefix="kage-semgrep-")
    try:
        target_file = Path(tmp_dir) / f"target{ext or '.py'}"
        target_file.write_text(source, encoding="utf-8")
        proc = subprocess.run(
            [semgrep_bin, "--json", "--quiet", "--config", str(RULES_PATH), str(target_file)],
            capture_output=True,
            text=True,
            timeout=25,
            check=False,
        )
        data = json.loads(proc.stdout or "{}")
        parsed_findings: List[Dict[str, Any]] = []
        for item in data.get("results", []):
            meta = item.get("extra", {}).get("metadata", {})
            sev = str(meta.get("gate_severity") or item.get("extra", {}).get("severity") or "HIGH").upper()
            if sev == "ERROR":
                sev = "HIGH"
            parsed_findings.append(
                {
                    "source": "semgrep",
                    "rule_id": item.get("check_id", "semgrep.rule"),
                    "cwe_id": meta.get("cwe", "CWE-000"),
                    "severity": sev,
                    "sink_line": int(item.get("start", {}).get("line", 0)),
                    "sink": "semgrep_match",
                    "message": item.get("extra", {}).get("message", ""),
                }
            )
        return {"available": True, "findings": parsed_findings}
    except Exception as exc:
        return {"available": True, "error": str(exc), "findings": []}
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def run_deterministic_sast(filename: str, source: str) -> Dict[str, Any]:
    """Run deterministic SAST (pure-Python AST/lexical analyzer + Semgrep if installed), deduplicating by (cwe_id, sink_line)."""
    _, ext = os.path.splitext(filename.strip().lower())
    pqc_asymmetric_enforced = _is_pqc_asymmetric_scoped_path(filename)
    raw_findings: List[Dict[str, Any]] = []

    if ext == ".py":
        try:
            tree = ast.parse(source)
            visitor = _PythonDeterministicSastVisitor(
                source.splitlines(),
                pqc_asymmetric_enforced=pqc_asymmetric_enforced,
            )
            visitor.visit(tree)
            raw_findings.extend(visitor.findings)
        except SyntaxError as exc:
            raw_findings.append(
                {
                    "source": "deterministic_ast_sast",
                    "rule_id": "logos.sast.syntax-error",
                    "cwe_id": "CWE-20",
                    "severity": "HIGH",
                    "sink_line": int(getattr(exc, "lineno", 0) or 0),
                    "sink": "syntax_error",
                    "message": f"Unparseable Python syntax rejected fail-closed: {exc.msg}",
                }
            )
    elif ext in {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"}:
        raw_findings.extend(_scan_js_ts_deterministic(source, pqc_asymmetric_enforced=pqc_asymmetric_enforced))

    semgrep_res = _try_run_semgrep(filename, source)
    for sf in semgrep_res.get("findings") or []:
        if (
            sf.get("rule_id") == "logos.crypto.cwe327.non-pqc-asymmetric"
            and not pqc_asymmetric_enforced
        ):
            continue
        raw_findings.append(sf)

    # Deduplicate by (cwe_id, sink_line)
    findings: List[Dict[str, Any]] = []
    seen_keys = set()
    for f in raw_findings:
        key = (str(f.get("cwe_id", "")), int(f.get("sink_line", 0)))
        if key not in seen_keys:
            seen_keys.add(key)
            findings.append(f)

    has_high_or_critical = any(
        str(f.get("severity", "")).upper() in {"HIGH", "CRITICAL"} for f in findings
    )
    engine = "semgrep+deterministic_ast" if semgrep_res.get("available") else "deterministic_ast"

    return {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "engine": engine,
        "semgrep_available": bool(semgrep_res.get("available")),
        "findings": findings,
        "has_high_or_critical": has_high_or_critical,
    }
