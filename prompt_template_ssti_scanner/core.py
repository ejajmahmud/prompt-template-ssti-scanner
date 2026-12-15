"""Core Jinja2, Mustache, and Python str.format SSTI and system-block taint scanner."""
import re
import string
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Set, Tuple


ALLOWED_DIALECTS = frozenset({"auto", "jinja2", "mustache", "python_format"})

DANGEROUS_DUNDERS = frozenset({
    "__class__",
    "__mro__",
    "__subclasses__",
    "__globals__",
    "__builtins__",
    "__init__",
    "__dict__",
    "__code__",
    "__closure__",
    "__import__",
    "__getattribute__",
    "__reduce__",
})

DANGEROUS_GADGETS = frozenset({
    "cycler",
    "joiner",
    "namespace",
    "lipsum",
    "os",
    "subprocess",
    "eval",
    "exec",
    "open",
    "getattr",
    "setattr",
    "popen",
    "system",
})

JINJA_EXPR_RE = re.compile(r"\{\{(?P<expr>[\s\S]*?)\}\}")
JINJA_STMT_RE = re.compile(r"\{%(?P<stmt>[\s\S]*?)%\}")
MUSTACHE_UNESCAPED_RE = re.compile(r"\{\{\{(?P<expr>[\s\S]*?)\}\}\}|\{\{&(?P<amp>[\s\S]*?)\}\}")
SYSTEM_BLOCK_RE = re.compile(
    r"(?:<\s*(?:system|developer)\s*>[\s\S]*?<\s*/\s*(?:system|developer)\s*>|"
    r"(?:^|\n)\s*(?:SYSTEM|DEVELOPER)\s*:[\s\S]*?(?=\n\s*(?:USER|ASSISTANT)\s*:|\Z))",
    re.IGNORECASE,
)
IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
DUNDER_TOKEN_RE = re.compile(r"__[A-Za-z0-9_]+__")
ATTR_OR_SUBSCRIPT_RE = re.compile(r"(?:\.|\[['\"]?)([A-Za-z_][A-Za-z0-9_]*)")
UNSAFE_FILTER_RE = re.compile(r"\|\s*(?:safe|raw|mark_safe)\b", re.IGNORECASE)
DYNAMIC_FORMAT_EXEC_RE = re.compile(r"(?:\.render|\.format|Template)\s*\(\s*f[\"']", re.IGNORECASE)


class SstiScannerError(Exception):
    """Raised when invalid scanner configuration or template input is provided."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class SstiFinding:
    """Single SSTI, unsafe attribute traversal, or tainted system-block finding."""

    severity: str  # "critical", "high", "medium", "low"
    code: str
    dialect: str
    line: int
    expression: str
    message: str
    remediation: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "severity": self.severity,
            "code": self.code,
            "dialect": self.dialect,
            "line": self.line,
            "expression": self.expression,
            "message": self.message,
            "remediation": self.remediation,
        }


@dataclass(frozen=True)
class SstiScanReport:
    """Result of scanning a prompt template for SSTI and role-boundary taint."""

    safe: bool
    dialect: str
    max_severity: str
    findings: Tuple[SstiFinding, ...]
    variables_referenced: Tuple[str, ...]

    def to_dict(self) -> Dict[str, object]:
        return {
            "safe": self.safe,
            "dialect": self.dialect,
            "max_severity": self.max_severity,
            "variables_referenced": list(self.variables_referenced),
            "findings": [f.to_dict() for f in self.findings],
        }


def detect_template_dialect(template: str) -> str:
    """Heuristically identify template dialect (jinja2, mustache, or python_format)."""
    if "{{" in template or "{%" in template:
        if "{{{" in template or "{{&" in template or "{{#" in template or "{{/" in template:
            return "mustache"
        if "{%" in template or "|" in template or "{" in template:
            return "jinja2"
    if re.search(r"\{[A-Za-z0-9_.\[\]]+(?:![rsa])?(?::[^}]*)?\}", template):
        return "python_format"
    return "jinja2"


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _in_system_block(pos: int, system_spans: Sequence[Tuple[int, int]]) -> bool:
    return any(start <= pos < end for start, end in system_spans)


def _check_expression_hazards(
    expr: str,
    dialect: str,
    line: int,
    findings: List[SstiFinding],
    in_system: bool,
    user_vars: Set[str],
) -> Set[str]:
    referenced: Set[str] = set()
    root_match = IDENT_RE.match(expr.strip())
    if root_match:
        referenced.add(root_match.group(0))

    for dunder in DUNDER_TOKEN_RE.findall(expr):
        if dunder in DANGEROUS_DUNDERS or dunder.startswith("__"):
            findings.append(
                SstiFinding(
                    severity="critical",
                    code="DUNDER_ATTRIBUTE_TRAVERSAL",
                    dialect=dialect,
                    line=line,
                    expression=expr.strip()[:80],
                    message=f"Unsafe dunder attribute '{dunder}' enables Python object-graph SSTI escape.",
                    remediation="Remove dunder traversal and pass only flat primitive fields to templates.",
                )
            )

    tokens = set(IDENT_RE.findall(expr))
    for gadget in sorted(tokens & DANGEROUS_GADGETS):
        findings.append(
            SstiFinding(
                severity="critical",
                code="DANGEROUS_TEMPLATE_GADGET",
                dialect=dialect,
                line=line,
                expression=expr.strip()[:80],
                message=f"Dangerous SSTI gadget or builtin '{gadget}' referenced inside template expression.",
                remediation="Use a sandboxed environment and disallow builtin/gadget identifiers.",
            )
        )

    if UNSAFE_FILTER_RE.search(expr):
        findings.append(
            SstiFinding(
                severity="high",
                code="UNESCAPED_SAFE_FILTER",
                dialect=dialect,
                line=line,
                expression=expr.strip()[:80],
                message="Raw '|safe' or '|raw' filter disables autoescaping on template output.",
                remediation="Remove '|safe'/'|raw' filters from prompt placeholders.",
            )
        )

    if in_system and (not user_vars or bool(tokens & user_vars)):
        findings.append(
            SstiFinding(
                severity="high",
                code="USER_VAR_IN_SYSTEM_BLOCK",
                dialect=dialect,
                line=line,
                expression=expr.strip()[:80],
                message="Dynamic or user-controlled placeholder interpolated inside privileged system prompt block.",
                remediation="Move untrusted user variables to a spotlighted user/data message block.",
            )
        )
    return referenced


def scan_prompt_template(
    template: str,
    dialect: str = "auto",
    user_controlled_vars: Optional[Sequence[str]] = None,
) -> SstiScanReport:
    """Scan a prompt template for SSTI gadgets, dunder traversal, and unescaped system-block taint."""
    if not isinstance(template, str):
        raise SstiScannerError("INVALID_TEMPLATE", "Template must be a string.")
    d_norm = dialect.strip().lower()
    if d_norm not in ALLOWED_DIALECTS:
        raise SstiScannerError("INVALID_DIALECT", f"Unsupported dialect '{dialect}'.")

    active_dialect = detect_template_dialect(template) if d_norm == "auto" else d_norm
    user_vars = {v.strip() for v in (user_controlled_vars or ()) if v.strip()}
    system_spans = [(m.start(), m.end()) for m in SYSTEM_BLOCK_RE.finditer(template)]

    findings: List[SstiFinding] = []
    referenced_vars: Set[str] = set()

    for m in DYNAMIC_FORMAT_EXEC_RE.finditer(template):
        findings.append(
            SstiFinding(
                severity="critical",
                code="DYNAMIC_TEMPLATE_COMPOSITION",
                dialect=active_dialect,
                line=_line_of(template, m.start()),
                expression=m.group(0),
                message="F-string dynamically concatenated into template render/format call.",
                remediation="Pass variables as template context arguments rather than building template source dynamically.",
            )
        )

    if active_dialect in {"jinja2", "mustache"}:
        for m in MUSTACHE_UNESCAPED_RE.finditer(template):
            expr = (m.group("expr") or m.group("amp") or "").strip()
            line = _line_of(template, m.start())
            findings.append(
                SstiFinding(
                    severity="high",
                    code="UNESCAPED_MUSTACHE_TAG",
                    dialect="mustache",
                    line=line,
                    expression=expr[:80],
                    message="Triple-brace {{{...}}} or {{&...}} bypasses HTML/delimiter escaping.",
                    remediation="Use double-brace {{...}} or explicit delimiter neutralization.",
                )
            )
            referenced_vars.update(
                _check_expression_hazards(expr, "mustache", line, findings, _in_system_block(m.start(), system_spans), user_vars)
            )

        for m in JINJA_EXPR_RE.finditer(template):
            # Skip triple-brace matches already scanned
            start = m.start()
            if template[start : start + 3] == "{{{" or template[start : start + 3] == "{{&":
                continue
            expr = m.group("expr")
            line = _line_of(template, start)
            referenced_vars.update(
                _check_expression_hazards(expr, active_dialect, line, findings, _in_system_block(start, system_spans), user_vars)
            )

        for m in JINJA_STMT_RE.finditer(template):
            stmt = m.group("stmt")
            line = _line_of(template, m.start())
            if re.search(r"\b(?:import|include|from|macro|call)\b", stmt):
                findings.append(
                    SstiFinding(
                        severity="high",
                        code="UNSAFE_JINJA_STATEMENT",
                        dialect="jinja2",
                        line=line,
                        expression=stmt.strip()[:80],
                        message="Template statement uses import/include/macro directive.",
                        remediation="Restrict prompt templates to inert variable substitution without control/import statements.",
                    )
                )
            referenced_vars.update(
                _check_expression_hazards(stmt, "jinja2", line, findings, _in_system_block(m.start(), system_spans), user_vars)
            )

    if active_dialect == "python_format":
        formatter = string.Formatter()
        # Use regex position tracking alongside Formatter parsing
        for m in re.finditer(r"\{([^{}]+)\}", template):
            field_expr = m.group(1).split("!")[0].split(":")[0]
            line = _line_of(template, m.start())
            in_sys = _in_system_block(m.start(), system_spans)
            referenced_vars.update(
                _check_expression_hazards(field_expr, "python_format", line, findings, in_sys, user_vars)
            )
            attrs = ATTR_OR_SUBSCRIPT_RE.findall(field_expr)
            if attrs and not any(a in DANGEROUS_DUNDERS for a in attrs):
                findings.append(
                    SstiFinding(
                        severity="medium",
                        code="FORMAT_ATTRIBUTE_ACCESS",
                        dialect="python_format",
                        line=line,
                        expression=field_expr[:80],
                        message="Python str.format accesses object attributes/items directly on format arguments.",
                        remediation="Flatten object attributes into simple string keys before calling str.format().",
                    )
                )
        try:
            list(formatter.parse(template))
        except ValueError as exc:
            findings.append(
                SstiFinding(
                    severity="low",
                    code="MALFORMED_FORMAT_STRING",
                    dialect="python_format",
                    line=1,
                    expression="",
                    message=f"Malformed Python format string syntax: {exc}",
                    remediation="Escape literal braces as '{{' and '}}'.",
                )
            )

    rank = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    max_sev = max((f.severity for f in findings), key=lambda s: rank.get(s, 0), default="none")
    safe = not any(f.severity in {"critical", "high", "medium"} for f in findings)
    return SstiScanReport(
        safe=safe,
        dialect=active_dialect,
        max_severity=max_sev,
        findings=tuple(findings),
        variables_referenced=tuple(sorted(referenced_vars)),
    )
