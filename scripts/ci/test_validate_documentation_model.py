"""Offline regression tests for scripts/validate_documentation_model.py.

Each case builds a throwaway git repository, so nothing here touches the real
working tree. TODO.md and REVIEW.md are retired: the backlog and human
decisions live on the CNA Total Workboard, and a tracked copy must fail.
"""

import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import tempfile
import unittest


VALIDATOR = Path(__file__).resolve().parents[1] / "validate_documentation_model.py"


def load_validator():
    spec = importlib.util.spec_from_file_location("validate_documentation_model", VALIDATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DocumentationModelTests(unittest.TestCase):
    def run_validator(self, files):
        """Return (passed, stderr) for a git repository tracking `files`."""
        validator = load_validator()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            for name in files:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("x\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
            validator.REPO_ROOT = root
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
                passed = validator.validate()
            return passed, stderr.getvalue()

    def test_readme_changelog_and_claude_pass(self):
        passed, _ = self.run_validator(["README.md", "CHANGELOG.md", "CLAUDE.md"])
        self.assertTrue(passed)

    def test_tracked_todo_fails(self):
        passed, stderr = self.run_validator(["README.md", "CHANGELOG.md", "CLAUDE.md", "TODO.md"])
        self.assertFalse(passed)
        self.assertIn("TODO.md", stderr)

    def test_tracked_review_fails(self):
        passed, stderr = self.run_validator(["README.md", "CHANGELOG.md", "CLAUDE.md", "REVIEW.md"])
        self.assertFalse(passed)
        self.assertIn("REVIEW.md", stderr)

    def test_case_folded_todo_fails(self):
        passed, _ = self.run_validator(["README.md", "CHANGELOG.md", "todo.MD"])
        self.assertFalse(passed)

    def test_missing_changelog_fails(self):
        passed, _ = self.run_validator(["README.md", "CLAUDE.md"])
        self.assertFalse(passed)

    def test_issue_templates_are_allowed(self):
        passed, _ = self.run_validator(
            ["README.md", "CHANGELOG.md", ".github/ISSUE_TEMPLATE/bug.md"]
        )
        self.assertTrue(passed)

    def test_error_text_names_only_current_documents(self):
        _, stderr = self.run_validator(["README.md", "CHANGELOG.md", "NOTES.md"])
        self.assertNotIn("REVIEW.md", stderr)
        self.assertNotIn("TODO.md", stderr)
        self.assertIn("CLAUDE.md", stderr)


if __name__ == "__main__":
    unittest.main()
