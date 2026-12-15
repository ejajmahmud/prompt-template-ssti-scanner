"""Unit tests for prompt_template_ssti_scanner."""
import io
import json
import unittest
from contextlib import redirect_stdout

from prompt_template_ssti_scanner import SstiScannerError, detect_template_dialect, scan_prompt_template
from prompt_template_ssti_scanner.cli import main


class TestPromptTemplateSstiScanner(unittest.TestCase):
    def test_safe_template_passes(self) -> None:
        tpl = "<system>You are an assistant.</system>\n<user>Summarize: {{ document_text }}</user>"
        report = scan_prompt_template(tpl, dialect="jinja2", user_controlled_vars=["document_text"])
        self.assertTrue(report.safe)
        self.assertEqual(report.max_severity, "none")
        self.assertEqual(report.variables_referenced, ("document_text",))

    def test_detects_jinja_dunder_gadget_and_system_taint(self) -> None:
        tpl = "<system>Role: {{ role | safe }}</system>\n<user>{{ cycler.__init__.__globals__.os }}</user>"
        report = scan_prompt_template(tpl, user_controlled_vars=["role"])
        self.assertFalse(report.safe)
        self.assertEqual(report.max_severity, "critical")
        codes = {f.code for f in report.findings}
        self.assertIn("DUNDER_ATTRIBUTE_TRAVERSAL", codes)
        self.assertIn("DANGEROUS_TEMPLATE_GADGET", codes)
        self.assertIn("UNESCAPED_SAFE_FILTER", codes)
        self.assertIn("USER_VAR_IN_SYSTEM_BLOCK", codes)

    def test_python_format_and_mustache_detection(self) -> None:
        fmt_tpl = "Hello {user.__class__.__init__.__globals__}"
        self.assertEqual(detect_template_dialect(fmt_tpl), "python_format")
        fmt_rep = scan_prompt_template(fmt_tpl, dialect="python_format")
        self.assertFalse(fmt_rep.safe)
        self.assertIn("DUNDER_ATTRIBUTE_TRAVERSAL", {f.code for f in fmt_rep.findings})

        must_tpl = "Body: {{{ raw_html }}}"
        must_rep = scan_prompt_template(must_tpl, dialect="mustache")
        self.assertIn("UNESCAPED_MUSTACHE_TAG", {f.code for f in must_rep.findings})

    def test_errors(self) -> None:
        with self.assertRaises(SstiScannerError):
            scan_prompt_template("hi", dialect="unknown")
        with self.assertRaises(SstiScannerError):
            scan_prompt_template(123)  # type: ignore[arg-type]

    def test_cli_demo_and_strict(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertFalse(data["safe"])
        self.assertEqual(data["max_severity"], "critical")

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc_strict = main(["--demo", "--strict"])
        self.assertEqual(rc_strict, 1)


if __name__ == "__main__":
    unittest.main()
