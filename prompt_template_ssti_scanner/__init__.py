"""Prompt Template SSTI Scanner: Jinja2/Mustache/Python-format injection & taint scanner."""
from .core import (
    DANGEROUS_DUNDERS,
    DANGEROUS_GADGETS,
    SstiFinding,
    SstiScanReport,
    SstiScannerError,
    detect_template_dialect,
    scan_prompt_template,
)

__version__ = "0.1.0"
__all__ = [
    "DANGEROUS_DUNDERS",
    "DANGEROUS_GADGETS",
    "SstiFinding",
    "SstiScanReport",
    "SstiScannerError",
    "detect_template_dialect",
    "scan_prompt_template",
]
