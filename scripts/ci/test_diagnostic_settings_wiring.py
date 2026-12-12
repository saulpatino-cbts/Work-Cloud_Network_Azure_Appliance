"""Offline guard: `manage_diagnostic_settings` is never a switch that does nothing.

Issue #85 reported the variable as declared, passed and inert. Read against the tree, the
Terraform half of that is not true and the workflow half is:

  * `modules/observability` is the only module that declares the variable, and it does act
    on it — `local.managed_diagnostic_targets` gates `azurerm_monitor_diagnostic_setting`
    (the repository's only one) and `time_sleep.diagnostic_settle`. All four roots declare
    the variable and pass it. That chain works.

  * `210-deploy` exported the ALZ detection as a `policy-gates` job output that no job read,
    and never exports `TF_VAR_manage_diagnostic_settings`. So `ALZ_DIAGNOSTICS_MANAGE`,
    which every variable description named as the way to turn diagnostics on, reached
    nothing. That half was exactly the defect the issue describes, one layer up.

The non-wiring is deliberate and documented (the detection runs as the deploy identity,
which cannot read a management-group-scoped ALZ policy assignment, so it false-negatives).
What is not acceptable is leaving behind the shape of a switch. Hence four assertions:

  1. Every module declaring `manage_diagnostic_settings` has at least one resource gated on
     it. This is the assertion issue #85 asked for: a module that declares the flag and
     reads it nowhere is a diagnostics switch that ships nothing.

  2. Every root declaring the variable passes it to the observability module. The existing
     `test_workload_root_parity.py` covers the workload roots from the other direction
     (targets passed without the flag); this covers all four roots, including the platform
     roots, from the variable's side.

  3. No workflow declares a job output named `manage_diagnostic_settings` unless some job
     reads it through `needs.<job>.outputs.manage_diagnostic_settings`.

  4. The repository does not claim `ALZ_DIAGNOSTICS_MANAGE` sets the Terraform variable
     while no workflow exports `TF_VAR_manage_diagnostic_settings`. Either the export
     exists, or no file may pair the two names in a way that reads as a wiring.

Each assertion is preceded by a discovery check, because every one of them passes trivially
on an empty file set, and "the glob stopped matching" is the way a guard of this kind dies
quietly.

Parsing is shared with test_container_apps_private_origin.py: block-anchored, with heredoc
bodies and whole-line comments discarded, so a sentence inside a `description` is never
mistaken for code.

Standard library only: CI runs this with a bare `python3`.
"""

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_container_apps_private_origin import (  # noqa: E402
    ROOT,
    TERRAFORM,
    WORKFLOWS,
    block_body,
    code_lines,
)

FLAG = "manage_diagnostic_settings"
TF_VAR = "TF_VAR_manage_diagnostic_settings"
OVERRIDE_VARIABLE = "ALZ_DIAGNOSTICS_MANAGE"

MODULES = TERRAFORM / "modules"
ENVIRONMENTS = TERRAFORM / "environments"

# `manage_diagnostic_settings: ${{ ... }}` under a job's `outputs:` mapping.
_JOB_OUTPUT = re.compile(r"^\s{4,}%s\s*:" % re.escape(FLAG))
_OUTPUTS_KEY = re.compile(r"^\s{4}outputs\s*:\s*$")
_JOB_HEADER = re.compile(r"^\s{2}(?P<job>[A-Za-z0-9_-]+)\s*:\s*$")
_NEEDS_OUTPUT = re.compile(
    r"needs\.(?P<job>[A-Za-z0-9_-]+)\.outputs\.%s\b" % re.escape(FLAG)
)


def terraform_files(directory):
    return sorted(directory.rglob("*.tf"))


def module_directories():
    return sorted(path for path in MODULES.iterdir() if path.is_dir())


def root_directories():
    return sorted(
        path
        for path in ENVIRONMENTS.glob("*/*")
        if path.is_dir() and (path / "main.tf").is_file()
    )


def declares_variable(directory, name):
    """True when any .tf in `directory` declares `variable "<name>"`."""
    header = re.compile(r'^variable\s+"%s"\s*\{' % re.escape(name))
    return any(
        any(header.search(line) for line in code_lines(path))
        for path in terraform_files(directory)
    )


def references(directory, expression):
    """Files in `directory` whose code (not comments, not heredocs) contains `expression`."""
    return [
        path
        for path in terraform_files(directory)
        if any(expression in line for line in code_lines(path))
    ]


def resource_or_data_blocks(path):
    """Every `resource`/`data` block in `path`, as (header, body-lines)."""
    lines = code_lines(path)
    header = re.compile(r'^(?P<kind>resource|data)\s+"(?P<type>[^"]+)"\s+"(?P<name>[^"]+)"\s*\{')
    blocks = []
    for index, line in enumerate(lines):
        match = header.match(line)
        if match is None:
            continue
        body = block_body(lines[index:], header.pattern)
        if body is None:
            raise AssertionError("unterminated %s block in %s" % (match.group("kind"), path))
        blocks.append(("%s %s" % (match.group("type"), match.group("name")), body))
    return blocks


def locals_text(path):
    """Every `locals { ... }` body in `path`, joined."""
    lines = code_lines(path)
    bodies = []
    for index, line in enumerate(lines):
        if re.match(r"^locals\s*\{", line) is None:
            continue
        body = block_body(lines[index:], r"^locals\s*\{")
        if body is None:
            raise AssertionError("unterminated locals block in %s" % path)
        bodies.extend(body)
    return "\n".join(bodies)


def workflow_files():
    return sorted(
        path for pattern in ("*.yml", "*.yaml") for path in WORKFLOWS.glob(pattern)
    )


class ModuleWiringTests(unittest.TestCase):
    def test_modules_are_discovered(self):
        directories = module_directories()
        self.assertTrue(directories, "no module directories under %s" % MODULES)
        declaring = [path.name for path in directories if declares_variable(path, FLAG)]
        self.assertTrue(
            declaring,
            "no module under %s declares %r. If the variable was removed on purpose, remove "
            "this guard with it; if a module was renamed, this glob stopped protecting it."
            % (MODULES, FLAG),
        )

    def test_every_declaring_module_acts_on_the_flag(self):
        # Issue #85's assertion. A module that declares the flag and reads it nowhere ships
        # no diagnostics however it is set, and reads to a caller as though it does.
        inert = []
        for directory in module_directories():
            if not declares_variable(directory, FLAG):
                continue
            reading = references(directory, "var.%s" % FLAG)
            if not reading:
                inert.append(directory.name)
                continue
            # Reading it into a local is only wiring if something downstream creates a
            # diagnostic setting. Require both, in the same module.
            creates = [
                name
                for path in terraform_files(directory)
                for name, _ in resource_or_data_blocks(path)
                if name.startswith("azurerm_monitor_diagnostic_setting ")
            ]
            if not creates:
                inert.append(directory.name)
        self.assertEqual(
            inert,
            [],
            "these modules declare %r and either never read it or declare no "
            "azurerm_monitor_diagnostic_setting for it to gate, so the flag ships nothing "
            "whatever a caller sets (issue #85). Wire it to the diagnostic settings the "
            "module should manage, or remove the variable from the module and from every "
            "root that passes it: %s" % (FLAG, inert),
        )

    def test_the_observability_gate_is_the_one_the_resource_depends_on(self):
        # The assertion above would accept a module that reads var.manage_diagnostic_settings
        # in an unrelated expression while the diagnostic settings are created from an
        # ungated map. Pin the actual gate.
        main = MODULES / "observability" / "main.tf"
        self.assertTrue(main.is_file(), main)
        self.assertRegex(
            locals_text(main),
            r"managed_diagnostic_targets\s*=\s*var\.%s\s*\?" % re.escape(FLAG),
            "%s must keep local.managed_diagnostic_targets conditional on var.%s: that "
            "expression is what makes the flag mean anything." % (main, FLAG),
        )
        body = "\n".join(
            dict(resource_or_data_blocks(main))["azurerm_monitor_diagnostic_setting target"]
        )
        self.assertIn(
            "local.diagnostic_targets",
            body,
            "%s: azurerm_monitor_diagnostic_setting.target must iterate the gated map, not "
            "var.diagnostic_targets directly, or the flag stops gating it." % main,
        )


class RootWiringTests(unittest.TestCase):
    def test_roots_are_discovered(self):
        roots = root_directories()
        self.assertTrue(roots, "no environments/*/* roots with a main.tf under %s" % ENVIRONMENTS)
        self.assertGreaterEqual(
            len(roots), 4, "expected the four platform/workload roots, found %r" % [
                str(path.relative_to(TERRAFORM)) for path in roots
            ]
        )

    def test_every_root_declaring_the_variable_passes_it_on(self):
        orphans = []
        declaring = []
        for root in root_directories():
            if not declares_variable(root, FLAG):
                continue
            declaring.append(root)
            if not references(root, "var.%s" % FLAG):
                orphans.append(str(root.relative_to(TERRAFORM)))
        self.assertTrue(
            declaring,
            "no root under %s declares %r; this guard would pass vacuously."
            % (ENVIRONMENTS, FLAG),
        )
        self.assertEqual(
            orphans,
            [],
            "these roots declare the %r variable and never pass it to a module, so the "
            "module default decides and the root's own input is dead (issue #85). Pass "
            "manage_diagnostic_settings = var.%s to the observability module, or delete the "
            "variable from the root: %s" % (FLAG, FLAG, orphans),
        )


class WorkflowWiringTests(unittest.TestCase):
    def setUp(self):
        self.workflows = workflow_files()
        self.assertTrue(self.workflows, "no workflows under %s" % WORKFLOWS)

    def test_no_job_output_is_declared_with_nothing_reading_it(self):
        # 210's policy-gates job exported the ALZ detection decision and no job consumed it.
        # An output nothing reads is a switch that is not connected to anything.
        # Per file, not across all workflows: `needs.<job>` only resolves inside the
        # workflow that declares the job, so a job named `policy-gates` whose output is
        # read in workflow A must not excuse an orphan output on a same-named job in
        # workflow B.
        orphans = []
        for path in self.workflows:
            text = path.read_text(encoding="utf-8")
            consumed = {match.group("job") for match in _NEEDS_OUTPUT.finditer(text)}
            job = None
            in_outputs = False
            for line in text.splitlines():
                header = _JOB_HEADER.match(line)
                if header is not None:
                    job = header.group("job")
                    in_outputs = False
                    continue
                if _OUTPUTS_KEY.match(line):
                    in_outputs = True
                    continue
                if in_outputs and line.strip() and not line.startswith(" " * 6):
                    in_outputs = False
                if in_outputs and _JOB_OUTPUT.match(line) and job not in consumed:
                    orphans.append("%s: job %r" % (path.name, job))
        self.assertEqual(
            orphans,
            [],
            "these jobs expose %r as a job output and no job reads "
            "needs.<job>.outputs.%s. The ALZ detection that feeds it is advisory only — it "
            "runs as the deploy identity, which cannot read the management-group-scoped "
            "policy assignment and so false-negatives — so the output must not exist, or it "
            "must be consumed (issue #85): %s" % (FLAG, FLAG, orphans),
        )

    def test_the_override_variable_is_not_advertised_as_wiring(self):
        # Every variable description used to say "set ALZ_DIAGNOSTICS_MANAGE" to turn
        # diagnostics on. Nothing exports TF_VAR_manage_diagnostic_settings, so it does not.
        exports = [
            path.name
            for path in self.workflows
            if re.search(
                r"^\s*%s\s*:" % re.escape(TF_VAR), path.read_text(encoding="utf-8"), re.MULTILINE
            )
        ]
        # No skipTest. An export appearing is a reason to *re-read* this assertion, not a
        # reason for it to go quiet: a skip still exits 0 and `300-validate` stays green
        # while the misleading wording comes back. Fail loudly and make a human decide.
        self.assertEqual(
            exports,
            [],
            "a workflow now exports %s (%r). That may be correct — but it changes what the "
            "repository may say about %s, so this assertion must be rewritten deliberately "
            "rather than left to pass. Re-read it against the new wiring (issue #85)."
            % (TF_VAR, exports, OVERRIDE_VARIABLE),
        )
        searched = sorted(TERRAFORM.rglob("*.tf")) + self.workflows + [
            ROOT / "scripts" / "ci" / "detect_alz_diagnostic_policies.sh",
            ROOT / "README.md",
            ROOT / "CLAUDE.md",
        ]
        searched = [path for path in searched if path.is_file()]
        self.assertTrue(searched, "nothing to search for the %s claim" % OVERRIDE_VARIABLE)
        self.assertIn(
            ROOT / "README.md",
            searched,
            "README.md is one of three documents this repository permits and the place a "
            "client reads what a variable does; it must be in the search set.",
        )
        # The property, not one historical sentence. The first version of this assertion
        # matched only the exact pre-fix wording of the five variable descriptions, and an
        # independent review broke it in one try by saying the same false thing in new
        # words. It now works per SENTENCE, because these descriptions are single very long
        # lines: a disclaimer anywhere on the line would otherwise excuse a false claim
        # written at the other end of it, which is exactly how the reworded mutation passed.
        claim = re.compile(
            r"Terraform\s+(?:will\s+|can\s+|still\s+)?manages?"
            r"|manage\s+(?:them|it|diagnostics)\b"
            r"|to\s+manage\b"
            r"|\bturn(?:s|ed|ing)?\b[^;.|]{0,40}?\bon\b"
            r"|\bopt(?:s|ed|ing)?\b[^;.|]{0,20}\bin\b"
            r"|\bset\s+true\b"
            r"|\benables?\b",
            re.IGNORECASE,
        )
        disclaimer = re.compile(
            r"advisory|does\s+not|do\s+not|changes\s+(?:nothing|only)|not\s+reach|nothing\s+else"
            r"|reports?\b|no\s+workflow\s+exports|only\s+the\s+line|not\s+the\s+deploy",
            re.IGNORECASE,
        )
        legacy = re.compile(
            r"[Ss]et\s+true\s*\([^)]*%s|%s\s*/\s*%s|%s\s*/\s*%s"
            % (
                re.escape(OVERRIDE_VARIABLE),
                re.escape(TF_VAR),
                re.escape(OVERRIDE_VARIABLE),
                re.escape(OVERRIDE_VARIABLE),
                re.escape(TF_VAR),
            )
        )
        offenders = []
        for path in searched:
            for number, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), start=1
            ):
                if OVERRIDE_VARIABLE not in line:
                    continue
                if legacy.search(line):
                    offenders.append("%s:%d" % (path.relative_to(ROOT), number))
                    continue
                # `|` is a sentence boundary too: these claims live in markdown table cells
                # as well as in prose.
                for sentence in re.split(r"(?<=[.;:])\s|\|", line):
                    if OVERRIDE_VARIABLE not in sentence:
                        continue
                    if claim.search(sentence) and not disclaimer.search(sentence):
                        offenders.append("%s:%d" % (path.relative_to(ROOT), number))
                        break
        self.assertEqual(
            offenders,
            [],
            "these lines present %s as a way to set the Terraform input %r, and no workflow "
            "exports %s, so it is not. Either export it from 210-deploy, or describe %s for "
            "what it is: an input to the advisory detection step only (issue #85): %s"
            % (OVERRIDE_VARIABLE, FLAG, TF_VAR, OVERRIDE_VARIABLE, offenders),
        )


if __name__ == "__main__":
    unittest.main()
