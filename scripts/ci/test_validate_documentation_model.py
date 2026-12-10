"""Offline regression tests for scripts/validate_documentation_model.py.

The backlog and human decisions live on the CNA Total Workboard, so a tracked
TODO.md or REVIEW.md must fail the documentation model. Each case builds a
throwaway git repository; nothing here touches this repository or the network.
"""

import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import tempfile
import unittest


VALIDATOR = Path(__file__).resolve().parent.parent / "validate_documentation_model.py"
BASELINE = ("README.md", "CHANGELOG.md", "CLAUDE.md")


def load_validator():
    spec = importlib.util.spec_from_file_location("validate_documentation_model", VALIDATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DocumentationModelTests(unittest.TestCase):
    def run_validator(self, tracked):
        """Track `tracked` in a scratch git repository; return (passed, stderr)."""
        module = load_validator()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
            for name in tracked:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("# scratch\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
            module.REPO_ROOT = root
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
                passed = module.validate()
        return passed, stderr.getvalue()

    def test_baseline_documents_pass(self):
        passed, _ = self.run_validator(BASELINE)
        self.assertTrue(passed)

    def test_claude_md_is_optional(self):
        passed, _ = self.run_validator(("README.md", "CHANGELOG.md"))
        self.assertTrue(passed)

    def test_issue_templates_are_allowed(self):
        passed, _ = self.run_validator(BASELINE + (".github/ISSUE_TEMPLATE/bug.md",))
        self.assertTrue(passed)

    def test_tracked_todo_md_fails(self):
        passed, stderr = self.run_validator(BASELINE + ("TODO.md",))
        self.assertFalse(passed)
        self.assertIn("TODO.md", stderr)

    def test_tracked_review_md_fails(self):
        passed, stderr = self.run_validator(BASELINE + ("REVIEW.md",))
        self.assertFalse(passed)
        self.assertIn("REVIEW.md", stderr)

    def test_case_variants_of_retired_files_fail(self):
        for name in ("todo.md", "Review.MD"):
            with self.subTest(name=name):
                passed, _ = self.run_validator(BASELINE + (name,))
                self.assertFalse(passed)

    def test_missing_required_document_fails(self):
        passed, stderr = self.run_validator(("README.md", "CLAUDE.md"))
        self.assertFalse(passed)
        self.assertIn("CHANGELOG.md", stderr)

    def test_error_text_does_not_offer_the_retired_files(self):
        _, stderr = self.run_validator(BASELINE + ("TODO.md", "NOTES.md"))
        self.assertIn("README.md, CHANGELOG.md and CLAUDE.md", stderr)
        self.assertNotIn("REVIEW.md, TODO.md", stderr)


if __name__ == "__main__":
    unittest.main()
