"""Offline guard: every guard in scripts/ci stays wired, and the README keeps
saying what the private-origin design does and does not stop.

Azure #87 question 1, the sibling notification from AWS #96 / AWS PR #126. AWS
added `scripts/ci/test_origin_protection_contract.py`, whose wiring half is
cloud-agnostic, and asked whether this appliance wanted it. It does, and for
the same reason: a guard that is not run is not a guard. Every finding this
repository has closed with a `scripts/ci/test_*` file — the private origin
(#54), the destructive-plan refusal, the secrets-on-a-command-line rule (#62,
#90), the Front Door rule sets and header strip (#60), the database tier
(#78), the alert delivery (#80), the diagnostic settings (#85), the
prerequisite role checks (#47) — can be reopened with no Terraform edit at
all, simply by deleting or neutralizing its step in `300-validate.yml`.
Nothing else in the tree would notice.

Two halves, matching the AWS file so the two do not drift:

1. WIRING. Every `scripts/ci/test_*` guard, Python and shell alike, must have
   its own real invocation in `.github/workflows/300-validate.yml` —
   `python3 scripts/ci/<file>` or `bash scripts/ci/<file>` — in a step that
   can still fail the build. Ways of leaving the text in place while killing
   the check are findings too: `continue-on-error` (any truthy value,
   including an `${{ }}` expression) or an `if:` condition, **on the step or
   on the job that holds it**; a swallowed exit status on the invoking line
   (`|| true`, `|| :`, `|| exit 0`, `; true`, with or without a trailing
   comment); and, for a shell guard, `bash -n`, which parses the file and
   runs nothing. This workflow writes `bash -n` and `bash` on the same path
   for `validate_core_source.sh`, so the two forms have to be told apart.
   (That particular `bash -n` is not in scope: `validate_core_source.sh` is
   not a `test_*` file. Its behaviour is covered by
   `test_workflow_regressions.py`, which IS in scope.)

   The job level matters more than the step level and was missed in the first
   draft of this file: one `continue-on-error: true` under
   `jobs.repository-guardrails` disables every guard at once while each
   `run:` line stays intact. The workflow is therefore parsed with PyYAML,
   not sliced as text. The AWS sibling,
   `scripts/ci/test_origin_protection_contract.py`, still has that gap; it is
   reported there rather than fixed only here.

2. STATEMENT. `README.md` must keep the phrases that carry the private-origin
   design and its limits. "Front Door is the only way in" is worth nothing to
   a reader who is not also told that the WAF sits on the profile rather than
   the container app, that a direct request to the container app FQDN failing
   is the intended behaviour and not a fault, and that changing the virtual IP
   recreates the environment. Each pinned phrase is one fact an operator
   needs. Azure #87 question 3 asked for a sentence stating that the guard is
   a required, non-neutralizable step; it is pinned here too, so the claim and
   the mechanism that makes it true cannot part company.

WHAT THIS DOES NOT PROVE:

  * Nothing about a live environment. No plan, no apply, no Azure call.
  * Nothing about what any other guard asserts — each owns its own subject.
    This file only proves each one is still run.
  * It checks that a step exists and is not neutralized in one of the ways
    above. NOT that the workflow succeeded, NOT that the job holding the step
    is reachable from the workflow's triggers, and NOT that `300-validate` is
    a required check on the branch. Branch protection lives outside the tree
    and nothing here can see it. "Non-neutralizable" means "not by the forms
    listed above", not "impossible to switch off".
  * `all_guards()` derives the inventory from the very directory it polices,
    so deleting a guard file AND its step together is invisible to it.
    `REQUIRED_GUARDS` is the answer: each name there must exist on disk, so
    that pair is a finding for the guards that close a named issue.

Python standard library plus PyYAML, which `300-validate` already installs
for the other workflow guards. This step must therefore run after the one
that installs it.
  * It reads the README as text. Prose around a pinned phrase can still be
    rewritten into something misleading; the phrases are a tripwire, not a
    proof of meaning.

No Terraform, no cloud, no network.
"""

import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
CI_DIR = ROOT / "scripts" / "ci"
VALIDATE_WORKFLOW = ROOT / ".github" / "workflows" / "300-validate.yml"
README = ROOT / "README.md"

PRIVATE_ORIGIN_GUARD = "test_container_apps_private_origin.py"

#: Guards that must EXIST, named rather than discovered. `all_guards()` reads
#: the directory it polices, so a guard file deleted together with its step
#: leaves no trace there. Each name below closes a named finding, so losing
#: one silently reopens it. Add a name when a guard closes an issue; remove
#: one only when the finding it covers is genuinely gone.
REQUIRED_GUARDS = (
    PRIVATE_ORIGIN_GUARD,
    "test_container_apps_peer_encryption.py",
    "test_no_secrets_on_command_lines.py",
    "test_refuse_destructive_plan.py",
    "test_frontdoor_managed_rule_sets.py",
    "test_frontdoor_viewer_header_strip.py",
    "test_database_tier_network.py",
    "test_alarm_delivery.py",
    "test_diagnostic_settings_wiring.py",
    "test_prereq_role_checks.py",
    "test_least_privilege_rbac.py",
    "test_workload_root_parity.py",
    "test_runtime_secret_parity.py",
    "test_workflow_regressions.py",
    "test_sibling_shared_files.py",
    "test_terraform_toolchain_pin_mutations.py",
    "test_verify_image_signature.sh",
    "test_validate_client_config.sh",
    "test_assert_distinct_azure_subscriptions.sh",
    "test_runner_firewall_window.sh",
    "test_credential_keyring_wiring.py",
    "test_api_identity_wiring.py",
    "test_refuse_credential_keyring_plan.py",
    "test_bootstrap_preflight.sh",
)

#: Each phrase is one fact the "How the appliance is reached" section has to
#: keep. Losing any of them leaves a reader with a design they cannot operate
#: or cannot judge.
README_REQUIRED = (
    # the design, and the values that make it true
    "Azure Front Door is the only way in",
    "container_apps_internal_only = true",
    "frontdoor_private_link_enabled = true",
    # why the WAF placement matters
    "any route that reaches the container app directly is a route with no WAF",
    # the behaviour an operator will otherwise file as a fault
    "A direct request to the container app FQDN is expected to fail",
    # the cost of changing it
    "Changing the virtual IP recreates the environment",
    # the guard, and that it cannot be quietly switched off (Azure #87 Q3)
    "scripts/ci/test_container_apps_private_origin.py",
    "a required step of `300-validate`, and cannot be switched off in the usual\n  ways",
    # and the honest limit of that claim, which must not be dropped either
    "**What it does not cover:**",
    "a required check on `main`",
)


def all_guards(directory=CI_DIR):
    """Every scripts/ci/test_* guard, Python and shell, sorted.

    The shell guards are in scope deliberately: `300-validate` runs three of
    them, and an inventory that globbed `test_*.py` alone would have let
    `test_verify_image_signature.sh` be dropped in silence — the exact failure
    this file exists to prevent.
    """
    return sorted(
        path.name
        for path in directory.iterdir()
        if path.is_file()
        and path.name.startswith("test_")
        and path.suffix in (".py", ".sh")
    )


def interpreter(guard):
    """How the workflow must invoke this guard so that it can fail the build."""
    return "python3" if guard.endswith(".py") else "bash"


def invocation_pattern(guard):
    """A real run of the guard.

    `bash -n <file>` is a SYNTAX check, not a run, and must not satisfy the
    wiring requirement: this workflow uses both forms, so the pattern admits
    no flags between the interpreter and the path.
    """
    head = r"python3?[ \t]+" if guard.endswith(".py") else r"bash[ \t]+"
    return re.compile(
        head + r"(?:\./)?scripts/ci/" + re.escape(guard) + r"(?![A-Za-z0-9_.-])"
    )


#: Ways to swallow a command's exit status on the line that runs it. The
#: trailing `[^\n]*` matters: `... || true  # temporary` defeated an
#: end-anchored pattern, and a trailing comment is exactly how such a line
#: gets written.
SWALLOWED = re.compile(r"(\|\|[ \t]*(true|:|exit[ \t]+0)|;[ \t]*true)[ \t]*(#[^\n]*)?$")


def _neutralizer(mapping, where):
    """The reason `mapping` (a job or a step) cannot fail the build, or None.

    `continue-on-error` is judged by presence and truthiness rather than by
    the literal `true`: YAML gives us a bool for `true`, and an expression
    form such as `${{ github.event_name == 'push' }}` arrives as a string
    that an end-anchored text match missed entirely.
    """
    if not isinstance(mapping, dict):
        return None
    if "continue-on-error" in mapping:
        value = mapping["continue-on-error"]
        if value is not False and value is not None and value != "false":
            return f"continue-on-error: {value!r} on the {where}"
    if "if" in mapping:
        return f"an `if:` condition on the {where}"
    return None


def _run_bodies(workflow_text):
    """Yield (job_mapping, step_mapping, run_body) for every step with a run.

    Parsed as YAML rather than sliced as text. The first draft of this guard
    searched only within a step's own lines, so a JOB-level
    `continue-on-error: true` — one line that disables every guard in the job
    at once — produced no finding while each `run:` stayed intact.
    """
    document = yaml.safe_load(workflow_text)
    if not isinstance(document, dict):
        return
    for job in (document.get("jobs") or {}).values():
        if not isinstance(job, dict):
            continue
        for step in job.get("steps") or []:
            if not isinstance(step, dict):
                continue
            body = step.get("run")
            if isinstance(body, str):
                yield job, step, body


def wiring_findings(workflow_text, guards):
    """Guards with no step that actually runs them and can fail the build."""
    findings = []
    entries = list(_run_bodies(workflow_text))
    for guard in guards:
        pattern = invocation_pattern(guard)
        running = [
            (job, step, body) for job, step, body in entries if pattern.search(body)
        ]
        if not running:
            findings.append(
                f"{guard} has no `{interpreter(guard)} scripts/ci/{guard}` step "
                f"in {VALIDATE_WORKFLOW.name}. A guard that is not run is not a "
                "guard: the finding it was written for can come back with the "
                "build still green."
            )
            continue
        for job, step, body in running:
            for mapping, where in ((job, "job"), (step, "step")):
                reason = _neutralizer(mapping, where)
                if reason:
                    findings.append(
                        f"{guard} is invoked in a step carrying {reason}, so it "
                        "cannot fail the build. Leaving the text in place while "
                        "neutralizing it is the same outcome as deleting it."
                    )
            for line in body.splitlines():
                if pattern.search(line) and SWALLOWED.search(line.rstrip()):
                    findings.append(
                        f"{guard}'s exit status is swallowed on its own line, so "
                        "it cannot fail the build."
                    )
    return findings


def readme_findings(readme_text):
    return [
        f"README.md no longer contains {phrase!r}; without it an operator "
        "cannot tell what the private-origin design does, or what it costs."
        for phrase in README_REQUIRED
        if phrase not in readme_text
    ]


# ─── Tests over the real tree ────────────────────────────────────────────────


class RepositoryTests(unittest.TestCase):
    def test_every_guard_is_a_step_of_300_validate(self):
        guards = all_guards()
        self.assertIn(
            PRIVATE_ORIGIN_GUARD, guards, f"{PRIVATE_ORIGIN_GUARD} is gone"
        )
        self.assertIn(
            Path(__file__).name,
            guards,
            "this file must hold itself to the rule it enforces",
        )
        self.assertTrue(
            any(name.endswith(".sh") for name in guards),
            "the shell guards vanished from scripts/ci/, or the glob stopped "
            "seeing them — either way this test would go vacuous",
        )
        self.assertGreater(len(guards), 10, "too few guards found; glob suspect")
        findings = wiring_findings(
            VALIDATE_WORKFLOW.read_text(encoding="utf-8"), guards
        )
        self.assertEqual(findings, [], "\n".join(findings))

    def test_the_private_origin_guard_in_particular_is_wired(self):
        findings = wiring_findings(
            VALIDATE_WORKFLOW.read_text(encoding="utf-8"), [PRIVATE_ORIGIN_GUARD]
        )
        self.assertEqual(findings, [], "\n".join(findings))

    def test_every_required_guard_still_exists_on_disk(self):
        """Catches a guard file deleted TOGETHER with its step.

        The wiring test above derives its inventory from the directory, so
        that pair leaves it nothing to miss. These names are written down.
        """
        present = set(all_guards())
        missing = [name for name in REQUIRED_GUARDS if name not in present]
        self.assertEqual(
            [],
            missing,
            "guard files that close a named finding are gone from scripts/ci/: "
            + ", ".join(missing),
        )

    def test_the_readme_still_states_the_private_origin_design(self):
        findings = readme_findings(README.read_text(encoding="utf-8"))
        self.assertEqual(findings, [], "\n".join(findings))


# ─── Negative self-tests ─────────────────────────────────────────────────────

WORKFLOW = """name: "300 · Validate"
jobs:
  repository-guardrails:
    steps:
      - name: Container Apps private-origin guard
        run: python3 scripts/ci/test_container_apps_private_origin.py
      - name: Least-privilege RBAC guard
        run: python3 scripts/ci/test_least_privilege_rbac.py
      - name: Image signature verifier
        run: |
          bash -n scripts/ci/test_verify_image_signature.sh
          bash scripts/ci/test_verify_image_signature.sh
"""
WIRED = (
    PRIVATE_ORIGIN_GUARD,
    "test_least_privilege_rbac.py",
    "test_verify_image_signature.sh",
)


class GuardCatchesTheDefectTests(unittest.TestCase):
    def test_the_real_shape_passes(self):
        self.assertEqual(wiring_findings(WORKFLOW, list(WIRED)), [])

    def test_a_shell_guard_only_syntax_checked_is_a_finding(self):
        text = (
            "jobs:\n  g:\n    steps:\n"
            "      - run: bash -n scripts/ci/test_verify_image_signature.sh\n"
        )
        findings = wiring_findings(text, ["test_verify_image_signature.sh"])
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("bash scripts/ci/", findings[0])

    def test_a_guard_with_no_step_at_all_is_a_finding(self):
        findings = wiring_findings(WORKFLOW, ["test_workload_root_parity.py"])
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("is not a guard", findings[0])

    def test_continue_on_error_neutralizes_a_step(self):
        text = WORKFLOW.replace(
            "      - name: Container Apps private-origin guard\n",
            "      - name: Container Apps private-origin guard\n"
            "        continue-on-error: true\n",
        )
        findings = wiring_findings(text, [PRIVATE_ORIGIN_GUARD])
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("continue-on-error", findings[0])
        self.assertIn("on the step", findings[0])

    def test_an_if_condition_neutralizes_a_step(self):
        text = WORKFLOW.replace(
            "        run: python3 scripts/ci/test_container_apps_private_origin.py\n",
            "        if: github.ref == 'refs/heads/never'\n"
            "        run: python3 scripts/ci/test_container_apps_private_origin.py\n",
        )
        findings = wiring_findings(text, [PRIVATE_ORIGIN_GUARD])
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("`if:` condition", findings[0])

    def test_a_swallowed_exit_status_is_a_finding(self):
        text = WORKFLOW.replace(
            "        run: python3 scripts/ci/test_container_apps_private_origin.py\n",
            "        run: python3 scripts/ci/test_container_apps_private_origin.py || true\n",
        )
        findings = wiring_findings(text, [PRIVATE_ORIGIN_GUARD])
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("swallowed", findings[0])

    # ─── job-level neutralizers: one line disables every guard ──────────────

    def test_continue_on_error_on_the_JOB_neutralizes_every_guard(self):
        """The gap the first draft of this file had.

        A step-text search sees nothing here: every `run:` is intact and no
        step carries a key. The job carries it, and the whole job's guards
        stop being able to fail the build.
        """
        text = WORKFLOW.replace(
            "  repository-guardrails:\n",
            "  repository-guardrails:\n    continue-on-error: true\n",
        )
        findings = wiring_findings(text, list(WIRED))
        self.assertEqual(len(findings), len(WIRED), findings)
        for finding in findings:
            self.assertIn("on the job", finding)

    def test_an_if_condition_on_the_JOB_neutralizes_every_guard(self):
        text = WORKFLOW.replace(
            "  repository-guardrails:\n",
            "  repository-guardrails:\n    if: false\n",
        )
        findings = wiring_findings(text, [PRIVATE_ORIGIN_GUARD])
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("`if:` condition on the job", findings[0])

    def test_an_expression_valued_continue_on_error_is_a_finding(self):
        """`true` is a bool to YAML; an expression is a string."""
        text = WORKFLOW.replace(
            "      - name: Container Apps private-origin guard\n",
            "      - name: Container Apps private-origin guard\n"
            "        continue-on-error: ${{ github.event_name == 'push' }}\n",
        )
        findings = wiring_findings(text, [PRIVATE_ORIGIN_GUARD])
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("continue-on-error", findings[0])

    def test_continue_on_error_false_is_not_a_finding(self):
        """Spelling the default out loud must not be punished."""
        text = WORKFLOW.replace(
            "      - name: Container Apps private-origin guard\n",
            "      - name: Container Apps private-origin guard\n"
            "        continue-on-error: false\n",
        )
        self.assertEqual(wiring_findings(text, [PRIVATE_ORIGIN_GUARD]), [])

    # ─── other ways to swallow the exit status ──────────────────────────────

    def test_a_swallowed_status_behind_a_trailing_comment_is_a_finding(self):
        text = (
            "jobs:\n  g:\n    steps:\n"
            "      - run: python3 scripts/ci/"
            + PRIVATE_ORIGIN_GUARD
            + " || true  # temporary\n"
        )
        findings = wiring_findings(text, [PRIVATE_ORIGIN_GUARD])
        self.assertEqual(len(findings), 1, findings)

    def test_a_semicolon_true_is_a_finding(self):
        text = (
            "jobs:\n  g:\n    steps:\n"
            "      - run: python3 scripts/ci/" + PRIVATE_ORIGIN_GUARD + "; true\n"
        )
        self.assertEqual(len(wiring_findings(text, [PRIVATE_ORIGIN_GUARD])), 1)

    def test_an_or_exit_zero_is_a_finding(self):
        text = (
            "jobs:\n  g:\n    steps:\n"
            "      - run: python3 scripts/ci/" + PRIVATE_ORIGIN_GUARD + " || exit 0\n"
        )
        self.assertEqual(len(wiring_findings(text, [PRIVATE_ORIGIN_GUARD])), 1)

    def test_an_or_colon_is_a_finding(self):
        # A block scalar: `foo || :` is not valid YAML as a plain scalar, so
        # this is the only way the form can reach a real workflow.
        text = (
            "jobs:\n  g:\n    steps:\n"
            "      - run: |\n"
            "          python3 scripts/ci/" + PRIVATE_ORIGIN_GUARD + " || :\n"
        )
        self.assertEqual(len(wiring_findings(text, [PRIVATE_ORIGIN_GUARD])), 1)

    def test_a_pipeline_into_another_command_is_not_mistaken_for_swallowing(self):
        text = (
            "jobs:\n  g:\n    steps:\n"
            "      - run: python3 scripts/ci/" + PRIVATE_ORIGIN_GUARD + " | tee out.log\n"
        )
        self.assertEqual(wiring_findings(text, [PRIVATE_ORIGIN_GUARD]), [])

    def test_a_neutralizer_on_a_different_step_is_not_a_finding(self):
        """The step boundary has to be real, or one `if:` would condemn all."""
        text = WORKFLOW.replace(
            "      - name: Least-privilege RBAC guard\n",
            "      - name: Least-privilege RBAC guard\n        if: always()\n",
        )
        self.assertEqual(wiring_findings(text, [PRIVATE_ORIGIN_GUARD]), [])

    def test_dropping_the_step_is_a_finding(self):
        text = WORKFLOW.replace(
            "        run: python3 scripts/ci/test_container_apps_private_origin.py\n",
            "",
        )
        findings = wiring_findings(text, [PRIVATE_ORIGIN_GUARD])
        self.assertEqual(len(findings), 1, findings)
        self.assertIn(PRIVATE_ORIGIN_GUARD, findings[0])

    def test_a_commented_out_step_does_not_count(self):
        text = WORKFLOW.replace(
            "        run: python3 scripts/ci/test_container_apps_private_origin.py",
            "      # - run: python3 scripts/ci/test_container_apps_private_origin.py",
        )
        self.assertEqual(len(wiring_findings(text, [PRIVATE_ORIGIN_GUARD])), 1)

    def test_a_step_naming_the_guard_only_in_its_name_does_not_count(self):
        text = (
            "jobs:\n  g:\n    steps:\n"
            f"      - name: scripts/ci/{PRIVATE_ORIGIN_GUARD}\n"
            "        run: echo skipped\n"
        )
        self.assertEqual(len(wiring_findings(text, [PRIVATE_ORIGIN_GUARD])), 1)

    def test_a_longer_filename_does_not_satisfy_a_shorter_one(self):
        text = (
            "jobs:\n  g:\n    steps:\n"
            "      - run: python3 scripts/ci/test_least_privilege_rbac_extra.py\n"
        )
        self.assertEqual(
            len(wiring_findings(text, ["test_least_privilege_rbac.py"])), 1
        )

    def test_plain_python_and_a_leading_dot_slash_both_count(self):
        text = (
            "jobs:\n  g:\n    steps:\n"
            "      - run: python ./scripts/ci/test_least_privilege_rbac.py\n"
        )
        self.assertEqual(wiring_findings(text, ["test_least_privilege_rbac.py"]), [])

    def test_a_multiline_run_block_counts(self):
        text = (
            "jobs:\n  g:\n    steps:\n"
            "      - run: |\n"
            '          pip install "pyyaml==6.0.3"\n'
            "          python3 scripts/ci/test_least_privilege_rbac.py\n"
        )
        self.assertEqual(wiring_findings(text, ["test_least_privilege_rbac.py"]), [])

    # ─── the README statement ────────────────────────────────────────────────

    def test_a_readme_that_drops_a_required_phrase_is_a_finding(self):
        text = "\n".join(
            phrase
            for phrase in README_REQUIRED
            if phrase != "A direct request to the container app FQDN is expected to fail"
        )
        findings = readme_findings(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("expected to fail", findings[0])

    def test_a_readme_with_every_phrase_passes(self):
        self.assertEqual(readme_findings("\n".join(README_REQUIRED)), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
