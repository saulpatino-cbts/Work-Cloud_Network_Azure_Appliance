"""Regression tests for `scripts/ci/tf_source.py`, the shared Terraform reader.

Every Terraform guard in `scripts/ci/` now reads through this module, so a
defect here is a defect in all of them at once -- and the way it would show up
is a guard passing vacuously, which looks exactly like a guard passing.

Two cases in particular are not hypothetical. Both appear in
`infra/terraform/modules/security/main.tf` and both broke an earlier
single-regex stripper, in opposite directions: `patterns_to_match = ["/*"]`
(the argument that makes the Front Door WAF security policy cover every path)
must stay CODE, and `# ... /auth/* ...` must stay a COMMENT. Getting either
wrong deletes the rest of the file and turns every assertion after it green.

Standard library only: CI runs this with a bare `python3`.
"""

import contextlib
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402


class ClassificationTests(unittest.TestCase):
    def kinds(self, text, needle):
        index = text.index(needle)
        return set(tf_source.classify(text)[index:index + len(needle)])

    def test_a_block_comment_opener_inside_a_string_stays_code(self):
        text = 'patterns_to_match = ["/*"]\nmode = "Prevention"\n'
        self.assertEqual(self.kinds(text, '"/*"'), {tf_source.STRING})
        self.assertIn('mode = "Prevention"', tf_source.code_lines(text))

    def test_a_block_comment_opener_inside_a_line_comment_stays_a_comment(self):
        text = '# the /auth/* path\nmode = "Prevention"\n'
        self.assertEqual(self.kinds(text, "/auth/*"), {tf_source.COMMENT})
        self.assertEqual(tf_source.code_lines(text), ['mode = "Prevention"'])

    def test_a_multi_line_block_comment_is_removed_entirely(self):
        text = 'a = 1\n/*\nmode = "Prevention"\n*/\nmode = "Detection"\n'
        self.assertEqual(tf_source.code_lines(text), ["a = 1", 'mode = "Detection"'])

    def test_a_single_line_block_comment_is_removed_and_the_rest_of_the_line_kept(self):
        # The comment's characters go and the code around them stays, in
        # place: the gap the comment occupied is left as leading whitespace
        # rather than closed up, which is what the `^\\s*` anchors every guard
        # uses already tolerate. Closing it up would move a trailing-comment
        # case onto a different column and is not worth a behaviour change.
        text = '/* mode = "Prevention" */ mode = "Detection"\n'
        self.assertEqual(
            [line.strip() for line in tf_source.code_lines(text)],
            ['mode = "Detection"'],
        )

    def test_a_double_slash_comment_is_a_comment(self):
        text = '// mode = "Prevention"\nmode = "Detection"\n'
        self.assertEqual(tf_source.code_lines(text), ['mode = "Detection"'])

    def test_a_hash_comment_is_a_comment(self):
        self.assertEqual(tf_source.code_lines('# x = 1\ny = 2\n'), ["y = 2"])

    def test_a_trailing_comment_is_cut_and_the_code_kept(self):
        self.assertEqual(tf_source.code_lines("y = 2 # why\n"), ["y = 2"])

    def test_a_heredoc_body_and_its_opening_line_are_dropped(self):
        text = 'description = <<-EOT\n  mode = "Detection"\nEOT\nmode = "Prevention"\n'
        self.assertEqual(tf_source.code_lines(text), ['mode = "Prevention"'])

    def test_an_unindented_heredoc_is_dropped_too(self):
        text = 'description = <<EOT\nfalse\nEOT\nx = 1\n'
        self.assertEqual(tf_source.code_lines(text), ["x = 1"])

    def test_a_brace_in_a_string_is_not_code(self):
        text = 'name = "${var.x}-{"\n'
        mask = tf_source.code_mask(text)
        self.assertFalse(mask[text.index("{")])

    def test_a_brace_in_a_comment_is_not_code(self):
        text = "# resource {\nx = 1\n"
        self.assertFalse(tf_source.code_mask(text)[text.index("{")])

    def test_an_escaped_quote_does_not_end_a_string(self):
        text = 'a = "x\\"# y"\nb = 2\n'
        self.assertEqual(tf_source.code_lines(text), ['a = "x\\"# y"', "b = 2"])

    def test_an_unterminated_string_does_not_swallow_the_file(self):
        text = 'a = "oops\nb = 2\n'
        self.assertIn("b = 2", tf_source.code_lines(text))

    def test_an_unterminated_block_comment_swallows_only_to_the_end(self):
        text = "a = 1\n/* b = 2\n"
        self.assertEqual(tf_source.code_lines(text), ["a = 1"])

    def test_strip_comments_preserves_offsets_and_leaves_strings_alone(self):
        text = 'a = "/*" # why\n'
        stripped = tf_source.strip_comments(text)
        self.assertEqual(len(stripped), len(text))
        self.assertIn('a = "/*"', stripped)
        self.assertNotIn("why", stripped)


class ReadTests(unittest.TestCase):
    def test_crlf_and_lone_cr_are_normalised_to_lf(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "a.tf"
            path.write_bytes(b'a = 1\r\nb = 2\rc = 3\n')
            self.assertEqual(tf_source.read(path), "a = 1\nb = 2\nc = 3\n")

    def test_the_same_source_reads_identically_under_both_endings(self):
        body = 'resource "x" "y" {\n  /*\n  mode = "Prevention"\n  */\n  mode = "Detection"\n}\n'
        with tempfile.TemporaryDirectory() as directory:
            lf = Path(directory) / "lf.tf"
            crlf = Path(directory) / "crlf.tf"
            lf.write_bytes(body.encode("utf-8"))
            crlf.write_bytes(body.replace("\n", "\r\n").encode("utf-8"))
            self.assertEqual(tf_source.code_lines(lf), tf_source.code_lines(crlf))
            self.assertEqual(tf_source.code_lines(lf), ['resource "x" "y" {', '  mode = "Detection"', "}"])


class DiscoveryTests(unittest.TestCase):
    def test_the_repository_tree_is_found(self):
        found = tf_source.terraform_files()
        self.assertGreater(len(found), 20)
        self.assertTrue(all(path.suffix == ".tf" for path in found))

    def test_lock_files_and_test_files_are_not_terraform_source(self):
        """`.terraform.lock.hcl` and `*.tftest.hcl` are tracked at the roots.

        Neither is HCL this reader's callers can parse as configuration, and a
        guard handed one would report nonsense about it.
        """
        names = {path.name for path in tf_source.terraform_files()}
        self.assertNotIn(".terraform.lock.hcl", names)
        self.assertFalse([name for name in names if name.endswith(".tftest.hcl")])

    def test_the_provider_cache_is_excluded(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".terraform" / "modules").mkdir(parents=True)
            (root / ".terraform" / "modules" / "vendored.tf").write_text("x = 1\n")
            (root / "main.tf").write_text("y = 1\n")
            self.assertEqual(
                [path.name for path in tf_source.terraform_files(root)], ["main.tf"]
            )

    def test_the_directory_form_does_not_descend(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "nested").mkdir()
            (root / "nested" / "deep.tf").write_text("x = 1\n")
            (root / "main.tf").write_text("y = 1\n")
            self.assertEqual(
                [path.name for path in tf_source.terraform_files_in(root)], ["main.tf"]
            )
            self.assertEqual(
                [path.name for path in tf_source.terraform_files(root)],
                ["main.tf", "deep.tf"],
            )


class RootDiscoveryTests(unittest.TestCase):
    """`terraform_roots()` -- the one answer to "which directories are roots?"

    `300-validate.yml` and `TerraformToolchainPinTests` both ask this question,
    and before issue #109 they answered it separately: the guard discovered,
    the workflow listed four paths. The cases below are the properties both
    sides now depend on, so a change that quietly narrows discovery is caught
    here rather than by a root silently losing its validation.
    """

    def tree(self, directory, files):
        root = Path(directory)
        for relative, body in files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
        return root

    def names(self, root, found):
        return sorted(path.relative_to(root).as_posix() for path in found)

    def test_the_repository_roots_are_the_four_environment_stacks(self):
        roots = sorted(
            path.relative_to(tf_source.TERRAFORM).as_posix()
            for path in tf_source.terraform_roots()
        )
        self.assertEqual(
            roots,
            [
                "environments/dev/platform",
                "environments/dev/workload",
                "environments/prod/platform",
                "environments/prod/workload",
            ],
        )

    def test_a_called_module_is_not_a_root(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.tree(
                directory,
                {
                    "stack/main.tf": 'module "m" {\n  source = "../mod"\n}\n',
                    "mod/main.tf": "x = 1\n",
                },
            )
            self.assertEqual(self.names(root, tf_source.terraform_roots(root)), ["stack"])

    def test_a_module_that_lost_its_caller_becomes_a_root(self):
        """Loud and correct: an unreferenced directory is no longer a module."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.tree(
                directory, {"stack/main.tf": "x = 1\n", "mod/main.tf": "y = 1\n"}
            )
            self.assertEqual(
                self.names(root, tf_source.terraform_roots(root)), ["mod", "stack"]
            )

    def test_a_commented_out_module_call_does_not_hide_a_root(self):
        """The escape that would excuse a root from a lock file and validation."""
        for comment in ("# ", "// ", "/* ", ""):
            closing = " */" if comment == "/* " else ""
            with self.subTest(comment=comment or "uncommented"):
                with tempfile.TemporaryDirectory() as directory:
                    root = self.tree(
                        directory,
                        {
                            "stack/main.tf": "x = 1\n",
                            "mod/main.tf": '%ssource = "../stack"%s\n'
                            % (comment, closing),
                        },
                    )
                    found = self.names(root, tf_source.terraform_roots(root))
                    if comment:
                        self.assertIn("stack", found)
                    else:
                        self.assertNotIn("stack", found)

    def test_a_json_root_is_discovered(self):
        """`.tf.json` is loaded exactly like `.tf` and matches no `*.tf` glob."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.tree(directory, {"stack/main.tf.json": '{"x": 1}\n'})
            self.assertEqual(self.names(root, tf_source.terraform_roots(root)), ["stack"])

    def test_the_provider_cache_is_not_a_root(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.tree(
                directory,
                {"stack/main.tf": "x = 1\n", "stack/.terraform/modules/v.tf": "y = 1\n"},
            )
            self.assertEqual(self.names(root, tf_source.terraform_roots(root)), ["stack"])


class RootDiscoveryCommandTests(unittest.TestCase):
    """`scripts/ci/terraform_roots.py`, which is how a shell asks the same thing."""

    def setUp(self):
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import terraform_roots  # noqa: PLC0415

        self.module = terraform_roots

    def test_the_command_prints_what_the_reader_discovers(self):
        self.assertEqual(
            self.module.discovered_roots(),
            [
                path.resolve().relative_to(tf_source.ROOT).as_posix()
                for path in tf_source.terraform_roots()
            ],
        )

    def test_with_tests_is_a_subset_that_is_not_empty(self):
        every = set(self.module.discovered_roots())
        tested = set(self.module.discovered_roots(with_tests=True))
        self.assertTrue(tested <= every)
        self.assertNotEqual(
            tested, set(), "no root carries a *.tftest.hcl suite; 300 would test nothing"
        )
        for root in tested:
            self.assertTrue(
                self.module.has_tests(tf_source.ROOT / root),
                "%s was reported as having tests and has none" % root,
            )

    def test_an_unknown_argument_is_refused(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.module.main(["terraform_roots.py", "--everything"]), 2)

    def test_the_command_prints_every_root_and_exits_zero(self):
        """The contract 300-validate's `while IFS= read -r` depends on."""
        stream = io.StringIO()
        status = self.module.main(["terraform_roots.py"], stream=stream)
        self.assertEqual(status, 0)
        self.assertEqual(stream.getvalue().split(), self.module.discovered_roots())

    def test_the_output_is_lf_separated_on_every_platform(self):
        """Observed, not feared: a bare `print` writes CRLF on Windows, `read
        -r` keeps the carriage return, and `terraform -chdir=<dir>\r` fails
        with "The filename, directory name, or volume label syntax is
        incorrect". CI is Linux and would never have shown it."""
        completed = subprocess.run(
            [sys.executable, str(Path(__file__).resolve().parent / "terraform_roots.py")],
            capture_output=True,
            timeout=60,
            cwd=str(tf_source.ROOT),
        )
        self.assertEqual(completed.returncode, 0, completed.stderr.decode("utf-8"))
        self.assertNotIn(b"\r", completed.stdout)
        self.assertEqual(
            completed.stdout.decode("utf-8").split("\n")[:-1],
            self.module.discovered_roots(),
        )


if __name__ == "__main__":
    unittest.main()
