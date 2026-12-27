"""AZURE #164: the schema leads the web image on every Azure deploy path.

- 210 runs the migrator before `Terraform apply (workload)` on an existing
  environment, and runs it again after the apply only for a greenfield one.
- 220, which runs no migrator, refuses a web image newer than Core's last
  commit before the shared rate-limit migration.

Offline: the Core history is a stub, and no workflow runs.
"""

import io
import os
import pathlib
import shutil
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout

import yaml

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import check_fast_web_redeploy as gate  # noqa: E402
from check_rollback_schema_floor import CONTAINS, DIVERGED, PRECEDES, CannotVerify  # noqa: E402

WORKFLOWS = HERE.parent.parent / ".github" / "workflows"
MIGRATE = "Run database migrations"
DRAIN = "Check older web and migrator releases are drained"
APPLY = "Terraform apply (workload)"
WEB = "docker.io/ns/cna:web-sha-%s@sha256:" + "0" * 64


class StubHistory:
    def __init__(self, relation):
        self.answer = relation
        self.asked = []

    def relation(self, floor, commit):
        self.asked.append((floor, commit))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def run_gate(reference, relation):
    history = StubHistory(relation)
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = gate.main([reference], {"CORE_OWNER": "o", "CORE_REPO": "r", "GH_TOKEN": "t"}, lambda *a: history)
    return code, err.getvalue(), history


def migration_order_findings(steps):
    """Findings for one job's steps: the migration must precede the apply."""
    names = [step.get("name") for step in steps]
    if APPLY not in names:
        return ["no workload apply"]
    apply_at = names.index(APPLY)
    before = [i for i, name in enumerate(names) if name == MIGRATE and i < apply_at]
    after = [i for i, name in enumerate(names) if name == MIGRATE and i > apply_at]
    findings = []
    if not before:
        findings.append("the migration does not run before the workload apply")
    if len(before) > 1 or len(after) > 1:
        findings.append("the migration step appears more than once on one side of the apply")
    conditions = {steps[i].get("if") for i in before + after}
    if after and conditions != {"env.CNA_MIGRATION_READY == 'true' && env.CNA_MIGRATION_DONE != 'true'"}:
        findings.append("the two migration copies are not guarded to run at most once")
    if before and 'CNA_MIGRATION_DONE=true' not in steps[before[0]].get("run", ""):
        findings.append("the migration does not record that it ran")
    return findings


class FastWebRedeployGateTests(unittest.TestCase):
    def test_an_older_web_image_is_accepted(self):
        code, _, history = run_gate(WEB % "1234567", PRECEDES)
        self.assertEqual(code, 0)
        self.assertEqual(history.asked, [(gate.PRE_MIGRATION_MAIN, "1234567")])

    def test_the_pre_migration_commit_itself_is_accepted(self):
        code, _, history = run_gate(WEB % gate.PRE_MIGRATION_MAIN[:7], CannotVerify("not asked"))
        self.assertEqual(code, 0)
        self.assertEqual(history.asked, [])

    def test_newer_diverged_or_unverifiable_web_images_are_refused(self):
        for relation in (CONTAINS, DIVERGED, CannotVerify("GitHub answered HTTP 500")):
            with self.subTest(relation=relation):
                code, err, _ = run_gate(WEB % "abcdef0", relation)
                self.assertEqual(code, 1)
                self.assertIn("Use 210 Deploy", err)

    def test_a_non_web_or_untagged_reference_is_refused(self):
        for reference in ("docker.io/ns/cna:api-sha-1234567", "docker.io/ns/cna@sha256:" + "0" * 64):
            with self.subTest(reference=reference):
                self.assertEqual(run_gate(reference, PRECEDES)[0], 1)


class MigrationOrderTests(unittest.TestCase):
    def test_210_migrates_before_the_workload_apply(self):
        workflow = yaml.safe_load((WORKFLOWS / "210-deploy.yml").read_text(encoding="utf-8"))
        jobs = [job for job in workflow["jobs"].values() if APPLY in [s.get("name") for s in job.get("steps") or []]]
        self.assertEqual(len(jobs), 1)
        self.assertEqual(migration_order_findings(jobs[0]["steps"]), [])

    def test_the_order_guard_catches_a_post_apply_only_migration(self):
        guarded = "env.CNA_MIGRATION_READY == 'true' && env.CNA_MIGRATION_DONE != 'true'"
        steps = [{"name": APPLY}, {"name": MIGRATE, "if": guarded, "run": "echo CNA_MIGRATION_DONE=true"}]
        self.assertIn("the migration does not run before the workload apply", migration_order_findings(steps))

    def test_the_order_guard_catches_an_unguarded_second_run(self):
        steps = [{"name": MIGRATE, "run": "echo CNA_MIGRATION_DONE=true"}, {"name": APPLY}, {"name": MIGRATE}]
        self.assertIn("the two migration copies are not guarded to run at most once", migration_order_findings(steps))

    def test_210_gates_every_migration_on_drained_older_releases(self):
        """CORE #341: the drain gate runs directly before each migration copy."""
        workflow = yaml.safe_load((WORKFLOWS / "210-deploy.yml").read_text(encoding="utf-8"))
        steps = workflow["jobs"]["apply"]["steps"]
        migrations = [i for i, step in enumerate(steps) if step.get("name") == MIGRATE]
        self.assertEqual(len(migrations), 2)
        for i in migrations:
            with self.subTest(step=i):
                gate_step = steps[i - 1]
                self.assertEqual(gate_step.get("name"), DRAIN)
                self.assertEqual(gate_step.get("if"), steps[i].get("if"))
                self.assertNotIn("continue-on-error", gate_step)
                self.assertIn("scripts/ci/check_release_drained.sh", gate_step.get("run", ""))
                self.assertNotIn("||", gate_step["run"].split("check_release_drained.sh", 1)[1])

    def test_220_gates_a_web_swap_before_azure_login(self):
        workflow = yaml.safe_load((WORKFLOWS / "220-fast-redeploy.yml").read_text(encoding="utf-8"))
        steps = [step for job in workflow["jobs"].values() for step in job.get("steps") or []]
        names = [step.get("name") for step in steps]
        gate_at = next(i for i, s in enumerate(steps) if "check_fast_web_redeploy.py" in s.get("run", ""))
        self.assertEqual(steps[gate_at].get("if"), "inputs.web_image != ''")
        self.assertLess(gate_at, names.index("Azure login with OIDC"))

    def test_220_refuses_a_web_image_up_front(self):
        """AZURE #194 (AWS #240): 220 is api-only from the 44003d0 floor on."""
        workflow = yaml.safe_load((WORKFLOWS / "220-fast-redeploy.yml").read_text(encoding="utf-8"))
        steps = workflow["jobs"]["refresh"]["steps"]
        self.assertEqual(steps[0]["name"], "Validate — at least one image must be specified")
        self.assertIn("Refused", workflow[True]["workflow_dispatch"]["inputs"]["web_image"]["description"])


@unittest.skipIf(os.name == "nt" or not shutil.which("bash"), "needs a POSIX bash")
class FastRedeployApiOnlyShellTests(unittest.TestCase):
    """The 220 validate step's real shell: a web image never gets past it."""

    def run_validate(self, api, web):
        workflow = yaml.safe_load((WORKFLOWS / "220-fast-redeploy.yml").read_text(encoding="utf-8"))
        script = workflow["jobs"]["refresh"]["steps"][0]["run"]
        env = dict(os.environ, INPUT_API_IMAGE=api, INPUT_WEB_IMAGE=web, DOCKERHUB_NAMESPACE="ns")
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, timeout=60)

    def test_api_only_passes(self):
        result = self.run_validate("docker.io/ns/cna:api-sha-1234567@sha256:" + "0" * 64, "")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_a_web_image_is_refused_with_the_210_route(self):
        for api in ("", "docker.io/ns/cna:api-sha-1234567@sha256:" + "0" * 64):
            with self.subTest(api=bool(api)):
                result = self.run_validate(api, WEB % "1234567")
                self.assertEqual(result.returncode, 1)
                self.assertIn("220 no longer replaces web", result.stdout + result.stderr)
                self.assertIn("210 Deploy", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
