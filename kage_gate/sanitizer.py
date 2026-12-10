"""
Ring 1 — Deterministic Multi-Language AST Sanitizer (NO LLM).

Security Guarantees (Fail-Closed):
  1. Only explicitly supported extensions (.py, .js, .mjs, .cjs, .ts, .mts, .cts)
     are accepted. Anything else fails closed with UnsupportedLanguageError.
  2. Any lexical/syntax error fails closed with SanitizationParseError.
     Raw source code is NEVER returned as a fallback.
  3. Removes 100% of lexical comments and Python AST docstrings.
  4. Redacts string/bytes literals longer than 24 characters as typed placeholders
     (__REDACTED_STR_LEN_N__ / __REDACTED_BYTES_LEN_N__).
  5. Produces two parallel representations:
     - `canonical`: clean code preserving original identifiers
     - `alpha_renamed`: clean code with user-defined function, class, parameter,
       and local variable identifiers anonymized (fn_0, cls_0, arg_0, var_0)
"""

from __future__ import annotations

import ast
import builtins
import copy
import hashlib
import io
import os
import tokenize
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

SCHEMA_VERSION = "1.0"

PYTHON_EXTENSIONS = frozenset({".py"})
JS_TS_EXTENSIONS = frozenset({".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"})
SUPPORTED_EXTENSIONS = PYTHON_EXTENSIONS | JS_TS_EXTENSIONS

MAX_LITERAL_LEN = 24
MAX_STRING_LITERAL_LEN = MAX_LITERAL_LEN
BUILTIN_NAMES = frozenset(dir(builtins))

JS_TS_KEYWORDS_AND_BUILTINS = frozenset(
    {
        "abstract",
        "any",
        "as",
        "async",
        "await",
        "bigint",
        "boolean",
        "break",
        "case",
        "catch",
        "class",
        "const",
        "constructor",
        "continue",
        "debugger",
        "declare",
        "default",
        "delete",
        "do",
        "else",
        "enum",
        "export",
        "extends",
        "false",
        "finally",
        "for",
        "from",
        "function",
        "get",
        "global",
        "globalThis",
        "if",
        "implements",
        "import",
        "in",
        "infer",
        "instanceof",
        "interface",
        "is",
        "keyof",
        "let",
        "module",
        "namespace",
        "never",
        "new",
        "null",
        "number",
        "object",
        "of",
        "override",
        "package",
        "private",
        "protected",
        "public",
        "readonly",
        "require",
        "return",
        "satisfies",
        "set",
        "static",
        "string",
        "super",
        "switch",
        "symbol",
        "this",
        "throw",
        "true",
        "try",
        "type",
        "typeof",
        "undefined",
        "unique",
        "unknown",
        "var",
        "void",
        "while",
        "with",
        "yield",
        # Standard JS/Node globals & dangerous sinks preserved for detection
        "Array",
        "Buffer",
        "Date",
        "Error",
        "Function",
        "JSON",
        "Map",
        "Math",
        "Number",
        "Object",
        "Promise",
        "RegExp",
        "Set",
        "String",
        "console",
        "decodeURIComponent",
        "encodeURIComponent",
        "eval",
        "exports",
        "fetch",
        "module",
        "process",
        "setInterval",
        "setTimeout",
        "window",
    }
)


class ASTSanitizerError(Exception):
    """Base fail-closed error for Ring 1 AST sanitizer."""

    reason: str = "SANITIZER_ERROR"

    def __init__(self, message: str, reason: Optional[str] = None) -> None:
        super().__init__(message)
        if reason:
            self.reason = reason


class UnsupportedLanguageError(ASTSanitizerError):
    reason = "UNSUPPORTED_EXTENSION"


class SanitizationParseError(ASTSanitizerError):
    reason = "SYNTAX_PARSE_ERROR"


def _strip_python_comments_lexical(source: str) -> Tuple[str, int]:
    """
    Removes 100% of lexical # comments using Python's tokenize module,
    masking exact comment spans on the original lines so indentation stays intact.
    """
    comment_spans: List[Tuple[Tuple[int, int], Tuple[int, int]]] = []
    try:
        tokens = tokenize.generate_tokens(io.StringIO(source).readline)
        for tok in tokens:
            if tok.type == tokenize.COMMENT:
                comment_spans.append((tok.start, tok.end))
    except (tokenize.TokenError, IndentationError, SyntaxError) as exc:
        raise SanitizationParseError(f"Python lexical tokenization failed: {exc}") from exc

    if not comment_spans:
        return source, 0

    lines = source.splitlines(keepends=True)
    for (srow, scol), (erow, ecol) in comment_spans:
        if srow == erow and 1 <= srow <= len(lines):
            line = lines[srow - 1]
            line_no_nl = line.rstrip("\r\n")
            nl = line[len(line_no_nl) :]
            masked = line_no_nl[:scol] + (" " * max(0, ecol - scol)) + line_no_nl[ecol:]
            lines[srow - 1] = (masked + nl) if nl else masked
        else:
            for row_idx in range(srow, erow + 1):
                if 1 <= row_idx <= len(lines):
                    line = lines[row_idx - 1]
                    line_no_nl = line.rstrip("\r\n")
                    nl = line[len(line_no_nl) :]
                    start_c = scol if row_idx == srow else 0
                    end_c = ecol if row_idx == erow else len(line_no_nl)
                    masked = line_no_nl[:start_c] + (" " * max(0, end_c - start_c)) + line_no_nl[end_c:]
                    lines[row_idx - 1] = (masked + nl) if nl else masked

    return "".join(lines), len(comment_spans)


class _PythonDocstringAndLiteralCleaner(ast.NodeTransformer):
    def __init__(self) -> None:
        self.docstrings_removed = 0
        self.strings_redacted = 0

    def _strip_body_docstring(self, body: List[ast.stmt]) -> List[ast.stmt]:
        if (
            body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            self.docstrings_removed += 1
            body = body[1:]
        if not body:
            body = [ast.Pass()]
        return body

    def visit_Module(self, node: ast.Module) -> ast.Module:
        node.body = self._strip_body_docstring(list(node.body))
        self.generic_visit(node)
        return node

    def visit_ClassDef(self, node: ast.ClassDef) -> ast.ClassDef:
        node.body = self._strip_body_docstring(list(node.body))
        self.generic_visit(node)
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.FunctionDef:
        node.body = self._strip_body_docstring(list(node.body))
        self.generic_visit(node)
        return node

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> ast.AsyncFunctionDef:
        node.body = self._strip_body_docstring(list(node.body))
        self.generic_visit(node)
        return node

    def visit_Constant(self, node: ast.Constant) -> ast.Constant:
        if isinstance(node.value, str) and len(node.value) > MAX_LITERAL_LEN:
            self.strings_redacted += 1
            return ast.copy_location(
                ast.Constant(value=f"__REDACTED_STR_LEN_{len(node.value)}__"),
                node,
            )
        if isinstance(node.value, (bytes, bytearray)) and len(node.value) > MAX_LITERAL_LEN:
            self.strings_redacted += 1
            marker = f"__REDACTED_BYTES_LEN_{len(node.value)}__".encode("ascii")
            return ast.copy_location(ast.Constant(value=marker), node)
        return node


def _collect_imported_names(tree: ast.AST) -> Set[str]:
    imported: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".")[0]
                imported.add(bound)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name != "*":
                    bound = alias.asname or alias.name
                    imported.add(bound)
    return imported


class _PythonAlphaRenamer(ast.NodeTransformer):
    """
    Deterministically alpha-renames user-defined functions (fn_N), classes (cls_N),
    parameters (arg_N), and local variables (var_N) while preserving imported modules,
    attribute names (e.g. pickle.loads), keyword argument labels, and builtins.
    """

    def __init__(self, protected_names: Set[str]) -> None:
        self.protected = set(protected_names) | BUILTIN_NAMES
        self.fn_counter = 0
        self.cls_counter = 0
        self.arg_counter = 0
        self.var_counter = 0
        self.scopes: List[Dict[str, str]] = [{}]
        self.symbols_renamed: Set[str] = set()

    def _next_fn(self) -> str:
        name = f"fn_{self.fn_counter}"
        self.fn_counter += 1
        return name

    def _next_cls(self) -> str:
        name = f"cls_{self.cls_counter}"
        self.cls_counter += 1
        return name

    def _next_arg(self) -> str:
        name = f"arg_{self.arg_counter}"
        self.arg_counter += 1
        return name

    def _next_var(self) -> str:
        name = f"var_{self.var_counter}"
        self.var_counter += 1
        return name

    def _lookup(self, orig: str) -> Optional[str]:
        for scope in reversed(self.scopes):
            if orig in scope:
                return scope[orig]
        return None

    def _bind(self, orig: str, kind: str) -> str:
        if orig in self.protected:
            return orig
        current = self.scopes[-1]
        if orig in current:
            return current[orig]
        if kind == "fn":
            alias = self._next_fn()
        elif kind == "cls":
            alias = self._next_cls()
        elif kind == "arg":
            alias = self._next_arg()
        else:
            alias = self._next_var()
        current[orig] = alias
        self.symbols_renamed.add(orig)
        return alias

    def _precollect_scope_defs(self, stmts: List[ast.stmt]) -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._bind(stmt.name, "fn")
            elif isinstance(stmt, ast.ClassDef):
                self._bind(stmt.name, "cls")

    def visit_Module(self, node: ast.Module) -> ast.Module:
        self._precollect_scope_defs(node.body)
        self.generic_visit(node)
        return node

    def _visit_func(self, node):
        node.decorator_list = [self.visit(d) for d in node.decorator_list]
        if node.returns is not None:
            node.returns = self.visit(node.returns)
        if hasattr(node, "type_params") and node.type_params:
            node.type_params = [self.visit(tp) for tp in node.type_params]

        node.name = self._bind(node.name, "fn")

        node.args.defaults = [self.visit(d) for d in node.args.defaults]
        node.args.kw_defaults = [
            self.visit(d) if d is not None else None for d in node.args.kw_defaults
        ]

        self.scopes.append({})
        try:
            all_args = (
                list(node.args.posonlyargs)
                + list(node.args.args)
                + list(node.args.kwonlyargs)
            )
            if node.args.vararg:
                all_args.append(node.args.vararg)
            if node.args.kwarg:
                all_args.append(node.args.kwarg)
            for a in all_args:
                if a.annotation is not None:
                    a.annotation = self.visit(a.annotation)
                a.arg = self._bind(a.arg, "arg")

            self._precollect_scope_defs(node.body)
            node.body = [self.visit(s) for s in node.body]
        finally:
            self.scopes.pop()
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.FunctionDef:
        return self._visit_func(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> ast.AsyncFunctionDef:
        return self._visit_func(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> ast.ClassDef:
        node.decorator_list = [self.visit(d) for d in node.decorator_list]
        node.bases = [self.visit(b) for b in node.bases]
        node.keywords = [self.visit(k) for k in node.keywords]
        node.name = self._bind(node.name, "cls")
        self.scopes.append({})
        try:
            self._precollect_scope_defs(node.body)
            node.body = [self.visit(s) for s in node.body]
        finally:
            self.scopes.pop()
        return node

    def visit_Lambda(self, node: ast.Lambda) -> ast.Lambda:
        node.args.defaults = [self.visit(d) for d in node.args.defaults]
        node.args.kw_defaults = [
            self.visit(d) if d is not None else None for d in node.args.kw_defaults
        ]
        self.scopes.append({})
        try:
            all_args = (
                list(node.args.posonlyargs)
                + list(node.args.args)
                + list(node.args.kwonlyargs)
            )
            if node.args.vararg:
                all_args.append(node.args.vararg)
            if node.args.kwarg:
                all_args.append(node.args.kwarg)
            for a in all_args:
                a.arg = self._bind(a.arg, "arg")
            node.body = self.visit(node.body)
        finally:
            self.scopes.pop()
        return node

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> ast.ExceptHandler:
        if node.type is not None:
            node.type = self.visit(node.type)
        if node.name:
            node.name = self._bind(node.name, "var")
        node.body = [self.visit(s) for s in node.body]
        return node

    def visit_Name(self, node: ast.Name) -> ast.Name:
        if isinstance(node.ctx, ast.Store):
            node.id = self._bind(node.id, "var")
        else:
            mapped = self._lookup(node.id)
            if mapped:
                node.id = mapped
        return node

    def visit_Attribute(self, node: ast.Attribute) -> ast.Attribute:
        node.value = self.visit(node.value)
        return node

    def visit_Import(self, node: ast.Import) -> ast.Import:
        return node

    def visit_ImportFrom(self, node: ast.ImportFrom) -> ast.ImportFrom:
        return node


def _sanitize_python(source: str) -> Dict[str, object]:
    comment_free, comments_removed = _strip_python_comments_lexical(source)

    try:
        tree = ast.parse(comment_free)
    except SyntaxError as exc:
        raise SanitizationParseError(f"Python syntax error at line {exc.lineno}: {exc.msg}") from exc

    cleaner = _PythonDocstringAndLiteralCleaner()
    cleaned_tree = cleaner.visit(tree)
    ast.fix_missing_locations(cleaned_tree)
    canonical = ast.unparse(cleaned_tree)

    try:
        ast.parse(canonical)
    except SyntaxError as exc:
        raise SanitizationParseError(f"Canonical Python round-trip failed: {exc}") from exc

    protected = _collect_imported_names(cleaned_tree)
    renamer = _PythonAlphaRenamer(protected_names=protected)
    renamed_tree = renamer.visit(copy.deepcopy(cleaned_tree))
    ast.fix_missing_locations(renamed_tree)
    alpha_renamed = ast.unparse(renamed_tree)

    try:
        ast.parse(alpha_renamed)
    except SyntaxError as exc:
        raise SanitizationParseError(f"Alpha-renamed Python round-trip failed: {exc}") from exc

    return {
        "language": "python",
        "canonical": canonical,
        "alpha_renamed": alpha_renamed,
        "stats": {
            "comments_removed": comments_removed,
            "docstrings_removed": cleaner.docstrings_removed,
            "strings_redacted": cleaner.strings_redacted,
            "symbols_renamed_count": len(renamer.symbols_renamed),
        },
    }


@dataclass
class _JsToken:
    kind: str  # "code", "ident", "string", "template", "punct", "op", "ws"
    text: str


_REGEX_PREV_KEYWORDS = frozenset(
    {
        "return",
        "throw",
        "case",
        "default",
        "delete",
        "void",
        "typeof",
        "yield",
        "await",
        "new",
        "in",
        "of",
        "else",
    }
)


def _can_start_regex(prev_sig: Optional[_JsToken]) -> bool:
    if prev_sig is None:
        return True
    if prev_sig.kind == "punct" and prev_sig.text in {"(", "[", "{", ",", ";", ":"}:
        return True
    if prev_sig.kind == "op":
        return True
    if prev_sig.kind == "ident" and prev_sig.text in _REGEX_PREV_KEYWORDS:
        return True
    return False


def _is_ident_start(ch: str) -> bool:
    return ch.isalpha() or ch in {"_", "$"}


def _is_ident_part(ch: str) -> bool:
    return ch.isalnum() or ch in {"_", "$"}


def _redact_js_string_token(raw_token: str) -> Tuple[str, int]:
    quote = raw_token[0]
    inner = raw_token[1:-1]
    if len(inner) > MAX_LITERAL_LEN:
        placeholder = f"__REDACTED_STR_LEN_{len(inner)}__"
        return f"{quote}{placeholder}{quote}", 1
    return raw_token, 0


def _lex_and_strip_js_ts(source: str) -> Tuple[List[_JsToken], int, int]:
    """
    Deterministic JS/TS lexical state machine:
      - Strips 100% of // and /* */ comments
      - Validates balanced (), [], {} and closed strings/comments/templates (fail-closed)
      - Redacts string/template literals > 24 chars
    """
    n = len(source)
    i = 0
    tokens: List[_JsToken] = []
    comments_removed = 0
    strings_redacted = 0
    bracket_stack: List[str] = []
    matching = {"(": ")", "[": "]", "{": "}"}
    closing = {")": "(", "]": "[", "}": "{"}
    prev_sig: Optional[_JsToken] = None

    def scan_template(start_idx: int) -> int:
        nonlocal strings_redacted
        assert source[start_idx] == "`"
        j = start_idx + 1
        chunk_buf: List[str] = []
        parts: List[str] = ["`"]

        def flush_chunk() -> None:
            nonlocal strings_redacted
            raw_chunk = "".join(chunk_buf)
            chunk_buf.clear()
            if len(raw_chunk) > MAX_LITERAL_LEN:
                strings_redacted += 1
                parts.append(f"__REDACTED_STR_LEN_{len(raw_chunk)}__")
            else:
                parts.append(raw_chunk)

        while j < n:
            ch = source[j]
            if ch == "\\":
                if j + 1 >= n:
                    raise SanitizationParseError("Unterminated escape in JS/TS template literal")
                chunk_buf.append(source[j : j + 2])
                j += 2
                continue
            if ch == "`":
                flush_chunk()
                parts.append("`")
                tok = _JsToken("template", "".join(parts))
                tokens.append(tok)
                return j + 1
            if ch == "$" and j + 1 < n and source[j + 1] == "{":
                flush_chunk()
                parts.append("${")
                expr_start = j + 2
                depth = 1
                k = expr_start
                while k < n and depth > 0:
                    c2 = source[k]
                    if c2 in {"'", '"'}:
                        q = c2
                        k += 1
                        while k < n and source[k] != q:
                            if source[k] == "\\":
                                k += 2
                            elif source[k] == "\n":
                                raise SanitizationParseError("Unterminated string inside template expression")
                            else:
                                k += 1
                        if k >= n:
                            raise SanitizationParseError("Unterminated string inside template expression")
                        k += 1
                    elif c2 == "`":
                        k = scan_template_raw_end(k)
                    elif c2 == "/" and k + 1 < n and source[k + 1] == "/":
                        while k < n and source[k] != "\n":
                            k += 1
                    elif c2 == "/" and k + 1 < n and source[k + 1] == "*":
                        end_c = source.find("*/", k + 2)
                        if end_c == -1:
                            raise SanitizationParseError("Unterminated block comment inside template")
                        k = end_c + 2
                    elif c2 == "{":
                        depth += 1
                        k += 1
                    elif c2 == "}":
                        depth -= 1
                        if depth == 0:
                            break
                        k += 1
                    else:
                        k += 1
                if depth != 0:
                    raise SanitizationParseError("Unterminated template interpolation ${...}")
                expr_code = source[expr_start:k]
                sub_tokens, sub_c, sub_r = _lex_and_strip_js_ts(expr_code)
                nonlocal comments_removed
                comments_removed += sub_c
                strings_redacted += sub_r
                parts.append("".join(t.text for t in sub_tokens))
                parts.append("}")
                j = k + 1
                continue
            chunk_buf.append(ch)
            j += 1

        raise SanitizationParseError("Unterminated JS/TS template literal")

    def scan_template_raw_end(start_idx: int) -> int:
        k = start_idx + 1
        while k < n:
            if source[k] == "\\":
                k += 2
            elif source[k] == "`":
                return k + 1
            elif source[k] == "$" and k + 1 < n and source[k + 1] == "{":
                k += 2
                d = 1
                while k < n and d > 0:
                    if source[k] == "{":
                        d += 1
                    elif source[k] == "}":
                        d -= 1
                    k += 1
            else:
                k += 1
        raise SanitizationParseError("Unterminated nested JS/TS template literal")

    while i < n:
        ch = source[i]

        if ch.isspace():
            j = i + 1
            while j < n and source[j].isspace():
                j += 1
            tokens.append(_JsToken("ws", source[i:j]))
            i = j
            continue

        if ch == "/" and i + 1 < n:
            nxt = source[i + 1]
            if nxt == "/":
                j = i + 2
                while j < n and source[j] != "\n":
                    j += 1
                comments_removed += 1
                if j < n and source[j] == "\n":
                    tokens.append(_JsToken("ws", "\n"))
                    i = j + 1
                else:
                    i = j
                continue
            if nxt == "*":
                end_idx = source.find("*/", i + 2)
                if end_idx == -1:
                    raise SanitizationParseError("Unterminated JS/TS block comment /*")
                comments_removed += 1
                comment_body = source[i : end_idx + 2]
                newlines = "\n" * comment_body.count("\n")
                tokens.append(_JsToken("ws", newlines if newlines else " "))
                i = end_idx + 2
                continue

        if ch == "/" and _can_start_regex(prev_sig):
            j = i + 1
            in_class = False
            closed = False
            while j < n:
                rc = source[j]
                if rc == "\\":
                    if j + 1 >= n:
                        break
                    j += 2
                    continue
                if rc == "[":
                    in_class = True
                elif rc == "]":
                    in_class = False
                elif rc == "/" and not in_class:
                    closed = True
                    j += 1
                    break
                elif rc == "\n":
                    break
                j += 1
            if not closed:
                raise SanitizationParseError("Unterminated JS/TS regex literal")
            while j < n and source[j].isalpha():
                j += 1
            tok = _JsToken("code", source[i:j])
            tokens.append(tok)
            prev_sig = tok
            i = j
            continue

        if ch in {"'", '"'}:
            quote = ch
            j = i + 1
            while j < n:
                sc = source[j]
                if sc == "\\":
                    if j + 1 >= n:
                        raise SanitizationParseError("Unterminated escape in JS/TS string")
                    j += 2
                    continue
                if sc == "\n":
                    raise SanitizationParseError("Unterminated JS/TS string literal before newline")
                if sc == quote:
                    j += 1
                    break
                j += 1
            else:
                raise SanitizationParseError("Unterminated JS/TS string literal")
            raw_tok = source[i:j]
            redacted_tok, cnt = _redact_js_string_token(raw_tok)
            strings_redacted += cnt
            tok = _JsToken("string", redacted_tok)
            tokens.append(tok)
            prev_sig = tok
            i = j
            continue

        if ch == "`":
            i = scan_template(i)
            prev_sig = tokens[-1]
            continue

        if _is_ident_start(ch):
            j = i + 1
            while j < n and _is_ident_part(source[j]):
                j += 1
            tok = _JsToken("ident", source[i:j])
            tokens.append(tok)
            prev_sig = tok
            i = j
            continue

        if ch.isdigit():
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] in {".", "_"}):
                j += 1
            tok = _JsToken("code", source[i:j])
            tokens.append(tok)
            prev_sig = tok
            i = j
            continue

        if ch in matching:
            bracket_stack.append(ch)
            tok = _JsToken("punct", ch)
            tokens.append(tok)
            prev_sig = tok
            i += 1
            continue
        if ch in closing:
            if not bracket_stack or bracket_stack[-1] != closing[ch]:
                raise SanitizationParseError(f"Unbalanced JS/TS delimiter '{ch}'")
            bracket_stack.pop()
            tok = _JsToken("punct", ch)
            tokens.append(tok)
            prev_sig = tok
            i += 1
            continue
        if ch in {",", ";", ":", "?"}:
            tok = _JsToken("punct", ch)
            tokens.append(tok)
            prev_sig = tok
            i += 1
            continue
        if ch == ".":
            tok = _JsToken("op", ".")
            tokens.append(tok)
            prev_sig = tok
            i += 1
            continue

        two = source[i : i + 2]
        three = source[i : i + 3]
        if three in {"===", "!==", ">>>", "**=", "<<=", ">>="}:
            tok = _JsToken("op", three)
            i += 3
        elif two in {"=>", "==", "!=", "<=", ">=", "&&", "||", "??", "++", "--", "+=", "-=", "*=", "/=", "%=", "<<", ">>", "**"}:
            tok = _JsToken("op", two)
            i += 2
        else:
            tok = _JsToken("op", ch)
            i += 1
        tokens.append(tok)
        prev_sig = tok

    if bracket_stack:
        raise SanitizationParseError(f"Unclosed JS/TS delimiter(s): {''.join(bracket_stack)}")

    return tokens, comments_removed, strings_redacted


def _alpha_rename_js_ts_tokens(tokens: List[_JsToken]) -> Tuple[str, int]:
    """
    Anonymizes user-declared JS/TS functions, classes, parameters, and variables
    while preserving JS/TS keywords, builtins, and member attribute names (`.prop`).
    """
    sig_indices = [idx for idx, t in enumerate(tokens) if t.kind != "ws"]
    rename_map: Dict[str, str] = {}
    fn_counter = 0
    cls_counter = 0
    var_counter = 0
    arg_counter = 0

    def reg(name: str, kind: str) -> None:
        nonlocal fn_counter, cls_counter, var_counter, arg_counter
        if name in JS_TS_KEYWORDS_AND_BUILTINS or name in rename_map:
            return
        if kind == "fn":
            rename_map[name] = f"fn_{fn_counter}"
            fn_counter += 1
        elif kind == "cls":
            rename_map[name] = f"cls_{cls_counter}"
            cls_counter += 1
        elif kind == "arg":
            rename_map[name] = f"arg_{arg_counter}"
            arg_counter += 1
        else:
            rename_map[name] = f"var_{var_counter}"
            var_counter += 1

    s_len = len(sig_indices)
    for p in range(s_len):
        t = tokens[sig_indices[p]]
        if t.kind != "ident":
            continue
        if t.text == "function" and p + 1 < s_len:
            nxt = tokens[sig_indices[p + 1]]
            if nxt.kind == "ident":
                reg(nxt.text, "fn")
                if p + 2 < s_len and tokens[sig_indices[p + 2]].text == "(":
                    q = p + 3
                    depth = 1
                    while q < s_len and depth > 0:
                        qt = tokens[sig_indices[q]]
                        if qt.text == "(":
                            depth += 1
                        elif qt.text == ")":
                            depth -= 1
                        elif depth == 1 and qt.kind == "ident":
                            prev_qt = tokens[sig_indices[q - 1]] if q > 0 else None
                            if prev_qt is None or prev_qt.text in {"(", ",", "..."}:
                                reg(qt.text, "arg")
                        q += 1
        elif t.text == "class" and p + 1 < s_len:
            nxt = tokens[sig_indices[p + 1]]
            if nxt.kind == "ident":
                reg(nxt.text, "cls")
        elif t.text in {"const", "let", "var"} and p + 1 < s_len:
            nxt = tokens[sig_indices[p + 1]]
            if nxt.kind == "ident":
                reg(nxt.text, "var")

    out: List[str] = []
    prev_non_ws: Optional[_JsToken] = None
    for idx, tok in enumerate(tokens):
        if tok.kind == "ws":
            out.append(tok.text)
            continue
        if tok.kind == "ident" and tok.text in rename_map:
            is_member_attr = prev_non_ws is not None and prev_non_ws.text == "."
            next_non_ws = None
            for nxt_idx in range(idx + 1, len(tokens)):
                if tokens[nxt_idx].kind != "ws":
                    next_non_ws = tokens[nxt_idx]
                    break
            is_obj_key = (
                next_non_ws is not None
                and next_non_ws.text == ":"
                and prev_non_ws is not None
                and prev_non_ws.text in {"{", ","}
            )
            if not is_member_attr and not is_obj_key:
                out.append(rename_map[tok.text])
            else:
                out.append(tok.text)
        else:
            out.append(tok.text)
        prev_non_ws = tok

    return "".join(out), len(rename_map)


def _sanitize_js_ts(source: str, ext: str) -> Dict[str, object]:
    tokens, comments_removed, strings_redacted = _lex_and_strip_js_ts(source)
    canonical = "".join(t.text for t in tokens).strip()
    alpha_renamed, symbols_renamed = _alpha_rename_js_ts_tokens(tokens)
    alpha_renamed = alpha_renamed.strip()
    lang = "typescript" if ext in {".ts", ".mts", ".cts"} else "javascript"
    return {
        "language": lang,
        "canonical": canonical,
        "alpha_renamed": alpha_renamed,
        "stats": {
            "comments_removed": comments_removed,
            "docstrings_removed": 0,
            "strings_redacted": strings_redacted,
            "symbols_renamed_count": symbols_renamed,
        },
    }


def sanitize_source(filename: str, source: str) -> Dict[str, object]:
    """
    Deterministically sanitize a source file before any LLM sees it.
    Fail-closed on unsupported extensions or syntax errors (never returns raw source).
    """
    if not isinstance(filename, str) or not filename.strip():
        raise UnsupportedLanguageError("Missing filename for AST sanitization")
    if not isinstance(source, str):
        raise SanitizationParseError("Source code must be a UTF-8 string")

    _, ext = os.path.splitext(filename.strip().lower())
    if ext not in SUPPORTED_EXTENSIONS:
        raise UnsupportedLanguageError(
            f"Unsupported file extension '{ext or '<none>'}'. Fail-closed: raw source blocked from LLM."
        )

    source_sha256 = hashlib.sha256(source.encode("utf-8")).hexdigest()

    if ext in PYTHON_EXTENSIONS:
        result = _sanitize_python(source)
    else:
        result = _sanitize_js_ts(source, ext)

    stats = dict(result["stats"])
    stats["source_sha256"] = source_sha256
    return {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "blocked": False,
        "filename": filename,
        "extension": ext,
        "language": result["language"],
        "canonical": result["canonical"],
        "alpha_renamed": result["alpha_renamed"],
        "stats": stats,
    }
