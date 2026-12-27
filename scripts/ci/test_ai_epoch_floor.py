"""AZURE #175 / #188: a byo-api deploy refuses an api or web image older than
Core #332 (AI configuration epoch) or Core #357 (independent BYO keyring).

- check_ai_epoch_floor.py accepts only images whose Core commit contains both
  floors, and fails closed otherwise.
- 210 runs it in byo-api mode on the effective api and web references.
- 220 reads CNA_AI_MODE from the live Container Apps and runs it when either
  is byo-api; an unreadable mode refuses the redeploy.

Offline: the Core history is a stub, and no workflow runs.
"""

import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import yaml

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import check_ai_epoch_floor as gate  # noqa: E402
from check_rollback_schema_floor import CONTAINS, DIVERGED, PRECEDES, CannotVerify  # noqa: E402

WORKFLOWS = HERE.parent.parent / ".github" / "workflows"
API = "docker.io/ns/cna:api-sha-%s@sha256:" + "0" * 64
WEB = "docker.io/ns/cna:web-sha-%s@sha256:" + "1" * 64
STEP_210 = "Require epoch-aware images in BYO mode"
STEP_220 = "Require epoch-aware images when the live AI mode is byo-api"


class StubHistory:
    def __init__(self, relation):
        self.answer = relation
        self.asked = []

    def relation(self, floor, commit):
        self.asked.append((floor, commit))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def run_gate(references, relation):
    history = StubHistory(relation)
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = gate.main(references, {"CORE_OWNER": "o", "CORE_REPO": "r", "GH_TOKEN": "t"}, lambda *a: history)
    return code, err.getvalue(), history


def steps_of(file, job):
    workflow = yaml.safe_load((WORKFLOWS / file).read_text(encoding="utf-8"))
    return workflow["jobs"][job]["steps"]


def step_named(steps, name):
    (step,) = [s for s in steps if s.get("name") == name]
    return step


class AIEpochFloorGateTests(unittest.TestCase):
    def test_images_containing_the_floors_are_accepted(self):
        code, _, history = run_gate([API % "1234567", WEB % "abcdef0"], CONTAINS)
        self.assertEqual(code, 0)
        self.assertEqual(
            history.asked,
            [
                (gate.AI_EPOCH_FLOOR, "1234567"),
                (gate.BYO_KEYRING_FLOOR, "1234567"),
                (gate.AI_EPOCH_FLOOR, "abcdef0"),
                (gate.BYO_KEYRING_FLOOR, "abcdef0"),
            ],
        )

    def test_a_floor_commit_itself_is_not_asked_about_that_floor(self):
        code, _, history = run_gate([API % gate.BYO_KEYRING_FLOOR[:7]], CONTAINS)
        self.assertEqual(code, 0)
        self.assertEqual(history.asked, [(gate.AI_EPOCH_FLOOR, gate.BYO_KEYRING_FLOOR[:7])])

    def test_an_epoch_aware_image_older_than_the_byo_keyring_is_refused(self):
        # AZURE #188: the web-only --check-keyrings step does not cover an
        # independently selected api built before Core PR #357.
        class EpochOnly(StubHistory):
            def relation(self, floor, commit):
                return CONTAINS if floor == gate.AI_EPOCH_FLOOR else PRECEDES

        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = gate.main([API % "1234567"], {}, lambda *a: EpochOnly(None))
        self.assertEqual(code, 1)
        self.assertIn("does not enforce the independent BYO keyring (Core PR #357)", err.getvalue())

    def test_older_diverged_or_unverifiable_images_are_refused(self):
        for relation in (PRECEDES, DIVERGED, CannotVerify("GitHub answered HTTP 500")):
            with self.subTest(relation=relation):
                code, err, _ = run_gate([WEB % "abcdef0"], relation)
                self.assertEqual(code, 1)
                self.assertIn("BYO AI image refused", err)

    def test_one_pre_epoch_image_refuses_the_whole_set(self):
        class Mixed(StubHistory):
            def relation(self, floor, commit):
                return CONTAINS if commit == "1234567" else PRECEDES

        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = gate.main([API % "1234567", WEB % "7654321"], {}, lambda *a: Mixed(None))
        self.assertEqual(code, 1)

    def test_a_migrator_untagged_or_missing_reference_is_refused(self):
        for references in (
            ["docker.io/ns/cna:migrator-sha-1234567@sha256:" + "0" * 64],
            ["docker.io/ns/cna@sha256:" + "0" * 64],
        ):
            with self.subTest(references=references):
                self.assertEqual(run_gate(references, CONTAINS)[0], 1)
        for references in ([], [""]):
            with self.subTest(references=references):
                self.assertEqual(run_gate(references, CONTAINS)[0], 2)

    def test_the_floors_are_core_prs_332_and_357(self):
        self.assertTrue(gate.AI_EPOCH_FLOOR.startswith("d7f7688"))
        self.assertTrue(gate.BYO_KEYRING_FLOOR.startswith("01f7e72"))
        for floor in (gate.AI_EPOCH_FLOOR, gate.BYO_KEYRING_FLOOR):
            self.assertEqual(len(floor), 40)


class AIEpochFloorWiringTests(unittest.TestCase):
    def test_210_checks_api_and_web_only_in_byo_mode_before_any_plan(self):
        steps = steps_of("210-deploy.yml", "policy-gates")
        names = [s.get("name") for s in steps]
        step = step_named(steps, STEP_210)
        self.assertEqual(step["if"], "inputs.ai_mode == 'byo-api'")
        self.assertIn('python3 scripts/ci/check_ai_epoch_floor.py "$EFFECTIVE_API_IMAGE" "$EFFECTIVE_WEB_IMAGE"', step["run"])
        # AZURE #188 (mirror of AWS #239): one Core build answers for both tiers.
        self.assertIn(
            'python3 scripts/ci/byo_keyring_gates.py same-build "$EFFECTIVE_API_IMAGE" "$EFFECTIVE_WEB_IMAGE"',
            step["run"],
        )
        self.assertIn("set -euo pipefail", step["run"])
        self.assertEqual(step["env"]["GH_TOKEN"], "${{ steps.core-token.outputs.token }}")
        self.assertLess(names.index("Generate GitHub App token (core repository, read)"), names.index(STEP_210))

    def test_220_checks_before_any_image_swap(self):
        steps = steps_of("220-fast-redeploy.yml", "refresh")
        names = [s.get("name") for s in steps]
        step = step_named(steps, STEP_220)
        self.assertNotIn("if", step)
        self.assertLess(names.index("Derive Container App names from environment"), names.index(STEP_220))
        for role in ("api", "web"):
            self.assertLess(names.index(STEP_220), names.index(f"Update cna-{role} image"))


@unittest.skipUnless(os.name != "nt" and shutil.which("bash") and shutil.which("jq"), "needs POSIX bash and jq (CI: ubuntu-latest)")
class FastRedeployAIEpochShellTests(unittest.TestCase):
    """The 220 step's real shell, against a stubbed az and a stubbed gate."""

    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="cna-ai-epoch-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        (self.dir / "bin").mkdir()
        (self.dir / "scripts" / "ci").mkdir(parents=True)
        self.calls = self.dir / "gate.log"
        gate_stub = self.dir / "scripts" / "ci" / "check_ai_epoch_floor.py"
        gate_stub.write_text(
            f"import sys\nopen({self.calls.as_posix()!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n",
            encoding="utf-8",
        )
        self.script = step_named(steps_of("220-fast-redeploy.yml", "refresh"), STEP_220)["run"]

    def run_step(self, modes, api="", web=""):
        containers = {
            app: '[{"name":"cna-%s","env":%s}]' % (role, env)
            for app, role, env in (("api-app", "api", modes.get("api")), ("web-app", "web", modes.get("web")))
        }
        az = self.dir / "bin" / "az"
        az.write_text(
            "#!/usr/bin/env bash\n"
            'case "$*" in\n'
            + "".join(f"  *'--name {app} '*) echo '{body}' ;;\n" for app, body in containers.items())
            + "esac\n",
            encoding="utf-8",
            newline="\n",
        )
        az.chmod(0o755)
        python = self.dir / "bin" / "python3"
        python.write_text(f'#!/usr/bin/env bash\nexec "{sys.executable}" "$@"\n', encoding="utf-8", newline="\n")
        python.chmod(0o755)
        env = dict(os.environ)
        env.update(
            PATH=str(self.dir / "bin") + os.pathsep + env.get("PATH", ""),
            GITHUB_WORKSPACE=str(self.dir),
            INPUT_API_IMAGE=api,
            INPUT_WEB_IMAGE=web,
            API_APP="api-app",
            WEB_APP="web-app",
            RESOURCE_GROUP="rg",
        )
        result = subprocess.run(["bash", "-c", self.script], capture_output=True, text=True, env=env, timeout=60)
        called = self.calls.read_text(encoding="utf-8").splitlines() if self.calls.exists() else []
        return result, called

    @staticmethod
    def env_of(mode, byo_ref="byo-key-encryption-key"):
        env = [{"name": "CNA_AI_MODE", "value": mode}]
        if mode == "byo-api" and byo_ref is not None:
            env.append({"name": "CNA_BYO_KEY_ENCRYPTION_KEY", "secretRef": byo_ref})
        return json.dumps(env)

    def test_saas_skips_the_gate(self):
        result, called = self.run_step({"api": self.env_of("saas")}, api=API % "1234567")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(called, [])

    def test_byo_on_either_app_gates_every_supplied_image(self):
        modes = {"api": self.env_of("saas"), "web": self.env_of("byo-api")}
        result, called = self.run_step(modes, api=API % "1234567", web=WEB % "abcdef0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(called, [f"{API % '1234567'} {WEB % 'abcdef0'}"])

    def test_a_missing_or_ambiguous_mode_refuses(self):
        for env in ("[]", '[{"name":"CNA_AI_MODE","value":"other"}]',
                    '[{"name":"CNA_AI_MODE","value":"saas"},{"name":"CNA_AI_MODE","value":"byo-api"}]',
                    '[{"name":"CNA_AI_MODE"}]'):
            with self.subTest(env=env):
                result, called = self.run_step({"api": env}, api=API % "1234567")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Could not read one CNA_AI_MODE", result.stdout)
                self.assertEqual(called, [])

    def test_a_byo_app_without_the_byo_keyring_refuses(self):
        for ref in (None, ""):
            with self.subTest(ref=ref):
                result, called = self.run_step({"api": self.env_of("byo-api", ref)}, api=API % "1234567")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("without the CNA_BYO_KEY_ENCRYPTION_KEY secret reference", result.stdout)
                self.assertEqual(called, [])


if __name__ == "__main__":
    unittest.main()
