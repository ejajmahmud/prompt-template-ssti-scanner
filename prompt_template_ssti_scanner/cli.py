"""CLI entrypoint for prompt-template-ssti-scanner."""
import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .core import SstiScannerError, scan_prompt_template


DEMO_TEMPLATE = """<system>
You are a helpful assistant. User role: {{ user_role | safe }}
</system>
<user>
{{ user_input.__class__.__mro__[1].__subclasses__() }}
</user>"""


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="prompt-template-ssti-scanner",
        description="Scan Jinja2/Mustache/Python format prompt templates for SSTI and system-block taint.",
    )
    parser.add_argument("--template-file", default=None, help="Path to prompt template file")
    parser.add_argument("--template", default=None, help="Inline prompt template string")
    parser.add_argument("--dialect", default="auto", choices=["auto", "jinja2", "mustache", "python_format"], help="Template dialect")
    parser.add_argument("--user-var", action="append", default=[], help="User-controlled variable name (repeatable)")
    parser.add_argument("--strict", action="store_true", help="Exit 1 if template is unsafe")
    parser.add_argument("--demo", action="store_true", help="Run built-in Jinja2 SSTI & system-taint demo")
    args = parser.parse_args(argv)

    try:
        tpl = Path(args.template_file).read_text(encoding="utf-8") if args.template_file else (args.template if args.template is not None else DEMO_TEMPLATE)
        user_vars = args.user_var if args.user_var else ["user_role", "user_input"]
        report = scan_prompt_template(tpl, dialect=args.dialect, user_controlled_vars=user_vars)
        print(json.dumps(report.to_dict(), indent=2))
        if args.strict and not report.safe:
            return 1
        return 0
    except (SstiScannerError, OSError) as exc:
        print(json.dumps({"status": "error", "message": str(exc)}, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
