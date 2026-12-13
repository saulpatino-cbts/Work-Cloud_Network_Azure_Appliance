"""Repo-wide, fail-closed refusal of the Terraform shapes no guard can see.

Every other Terraform guard here reads named files and named blocks. Three
mutations defeat that whole family at once, and a sandbox probe
(`test_terraform_guard_mutations.py`, issue #105, mirroring the AWS appliance's
#140 / PR #144) measured it rather than assuming it. On the sibling repository
two of the three were total -- every guard blind. Here the measured before
state was: `override.tf`, `_override.tf` and `.tf.json` caught by exactly one
guard of nine, and `count = 0` / `for_each = {}` caught on one resource of five
and by nothing anywhere else.

The reason is structural, not a bug anyone can fix in the individual guards:

  * `override.tf` and `<name>_override.tf` MERGE over the blocks they name.
    A guard that reads `modules/security/main.tf` cannot see an override beside
    it, by construction. No better glob exists, because the guard's whole
    subject is that one file.
  * `.tf.json` is loaded exactly like `.tf` and matches no `*.tf` glob. Teaching
    nine guards a second grammar is nine chances to get it wrong.
  * `count = 0` and `for_each = {}` leave the block declared -- so every
    "this protective resource IS declared" assertion still passes -- and create
    none of it. This is the dangerous direction: the guard is satisfied by a
    declaration that never instantiates.

So this file does not try to understand what the mutation means. It refuses the
shapes outright, repo-wide, for every Terraform file. Nothing in this repository
uses any of them today, which is what makes an outright refusal affordable; the
assertions below say so and would have to be revisited deliberately, in a pull
request, rather than drifting open.

THE META-CHECK. `test_every_guard_discovers_terraform_source_through_the_shared_reader`
is what keeps the refusal reachable. A guard that finds Terraform files
with a glob of its own has quietly reopened the discovery hole for itself, and the refusal above would
still pass while that guard reads a subset of the tree. Discovery lives in
`scripts/ci/tf_source.py` or it is a finding.

Standard library only: CI runs this with a bare `python3`.
"""

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402

ROOT = tf_source.ROOT
CI = ROOT / "scripts" / "ci"

#: Directories that hold no repository source.
_SKIPPED = {".git", ".terraform", "node_modules", "__pycache__", ".venv", ".mypy_cache"}

#: Suffixes and names Terraform loads that no guard here can read safely.
_OVERRIDE_NAMES = ("override.tf", "override.tf.json")
_OVERRIDE_SUFFIXES = ("_override.tf", "_override.tf.json")
_JSON_SUFFIX = ".tf.json"

#: An argument whose value is written out in full on one line. `count` and
#: `for_each` are the only two that matter here and both are single-line in
#: every form this refuses; a multi-line expression is by definition not a
#: literal empty one.
_META_ARGUMENT = re.compile(r"^\s*(?P<name>count|for_each)\s*=\s*(?P<value>.+?)\s*$")

#: The values that instantiate nothing. Conditional expressions are NOT here:
#: `count = var.enabled ? 1 : 0` and `for_each = x ? [y] : []` are the normal,
#: correct way this repository gates optional resources, and both appear in the
#: tree today. Only an expression that can never produce an instance is
#: refused. A deliberately obfuscated equivalent (`count = local.off ? 0 : 0`)
#: is out of reach of a textual guard and is NOT claimed to be caught.
_EMPTY_VALUES = {"0", "{}", "[]", "toset([])", "toset({})", "tomap({})", "[ ]", "{ }"}

#: Files allowed to name a `.tf` glob in their own source. `tf_source` IS the
#: discovery, and the mutation probe globs a temporary sandbox it built itself,
#: never the repository.
SELF_GLOB_EXEMPT = {
    "tf_source.py",
    "test_terraform_guard_mutations.py",
}

#: Any spelling of "find Terraform files myself".
_SELF_GLOB = re.compile(r"\br?glob\(\s*[\"'][^\"']*\*\.tf[\"']")


def _repository_files():
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if set(path.parts) & _SKIPPED:
            continue
        yield path


class TerraformSourceIntegrityTests(unittest.TestCase):
    maxDiff = None

    def test_the_scan_sees_the_repository(self):
        """Without this every refusal below passes on an empty file list."""
        found = list(_repository_files())
        self.assertGreater(len(found), 50, "the repository scan found %d files" % len(found))
        self.assertGreater(
            len(tf_source.terraform_files()),
            20,
            "tf_source.terraform_files() found almost nothing; the refusals "
            "about block contents below would all pass vacuously",
        )

    def test_no_override_or_json_terraform_file_exists(self):
        offenders = []
        for path in _repository_files():
            name = path.name
            relative = path.relative_to(ROOT).as_posix()
            if name in _OVERRIDE_NAMES or name.endswith(_OVERRIDE_SUFFIXES):
                offenders.append(
                    "%s: a Terraform override file. Terraform MERGES it over the "
                    "block it names, so it is the last word on an attribute while "
                    "every guard that reads the named file still sees the safe "
                    "value. Put the change in the file it belongs to." % relative
                )
            elif name.endswith(_JSON_SUFFIX):
                offenders.append(
                    "%s: Terraform loads .tf.json exactly like .tf, and it matches "
                    "no *.tf glob, so every guard in scripts/ci/ is blind to it. "
                    "Write the configuration in HCL." % relative
                )
        self.assertEqual(offenders, [], "\n".join(offenders))

    def test_no_block_is_declared_and_never_instantiated(self):
        """`count = 0` / `for_each = {}`: declared, and not created.

        Read through `tf_source.code_lines`, so the same line written inside a
        comment, a string or a heredoc is not a finding -- and so a `#` in
        front of it is not an escape either, because a commented line is simply
        not there.
        """
        offenders = []
        for path in tf_source.terraform_files():
            relative = path.relative_to(ROOT).as_posix()
            for line in tf_source.code_lines(path):
                match = _META_ARGUMENT.match(line)
                if match is None:
                    continue
                if match.group("value") not in _EMPTY_VALUES:
                    continue
                offenders.append(
                    "%s: %s = %s instantiates nothing. The block stays declared, "
                    "so every guard that asserts the resource is present still "
                    "passes, and the resource it protects is simply not created. "
                    "Delete the block, or gate it on a condition that can be "
                    "true." % (relative, match.group("name"), match.group("value"))
                )
        self.assertEqual(offenders, [], "\n".join(offenders))

    def test_every_guard_discovers_terraform_source_through_the_shared_reader(self):
        """A guard that globs for itself has reopened the hole for itself."""
        scanned = sorted(CI.glob("*.py"))
        self.assertGreater(len(scanned), 10, "the scripts/ci scan found almost nothing")
        offenders = []
        for path in scanned:
            if path.name in SELF_GLOB_EXEMPT:
                continue
            for number, line in enumerate(tf_source.read(path).splitlines(), start=1):
                if _SELF_GLOB.search(line):
                    offenders.append(
                        "%s:%d: finds Terraform files itself (%s). Call "
                        "tf_source.terraform_files() instead: discovery in one "
                        "place is what makes the override and .tf.json refusals "
                        "above reach every guard."
                        % (path.name, number, line.strip())
                    )
        self.assertEqual(offenders, [], "\n".join(offenders))

    def test_the_shared_reader_is_what_every_terraform_guard_imports(self):
        """The inverse of the meta-check: a guard that reads `.tf` must import
        the reader. Without this a guard could drop discovery altogether and
        hardcode a path list, which is the same blind spot with no glob to find.
        """
        missing = []
        for path in sorted(CI.glob("test_*.py")):
            source = tf_source.read(path)
            if "infra" not in source or '"*.tf"' in source:
                continue
            reads_terraform = "terraform_files(" in source or "code_lines(" in source
            if not reads_terraform:
                continue
            if "tf_source" in source:
                continue
            # Importing the reader indirectly, through the guard that re-exports
            # it, is the same single reader.
            if "from test_container_apps_private_origin import" in source:
                continue
            missing.append(path.name)
        self.assertEqual(
            missing,
            [],
            "these guards read Terraform source without going through "
            "scripts/ci/tf_source.py: %s" % missing,
        )


if __name__ == "__main__":
    unittest.main()
