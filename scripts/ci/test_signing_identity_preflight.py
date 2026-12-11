"""The 100 preflight must accept exactly what 230 · Image Update enforces.

T-117: a client configuration used to pass `100 · Validate Prerequisites` —
which only checked that IMAGE_SIGNING_IDENTITY was set — and then fail at
`230 · Image Update`, which requires the identity to be the exact core
200-build-images workflow ref derived from CORE_OWNER/CORE_REPO. A preflight
that passes where the real gate fails is worse than no preflight.

These tests pin the agreement itself rather than restating the rule a third
time: the expected-identity template is read out of 230 (the gate that owns
it), every case is fed to 230's guard, to 100's variable check and to
`validate_client_config.sh`, and the three verdicts are compared.

Offline, standard library plus PyYAML (already installed by 300 · Validate).
"""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
GUARD = ROOT / "scripts" / "ci" / "validate_client_config.sh"


def step_by_name(workflow_file, job, prefix):
    workflow = yaml.safe_load((WORKFLOWS / workflow_file).read_text(encoding="utf-8"))
    for step in workflow["jobs"][job]["steps"]:
        if str(step.get("name", "")).startswith(prefix):
            return step
    raise AssertionError(f"{workflow_file}: no step named {prefix!r} in job {job}")


PREFLIGHT = step_by_name("100-validate-prereqs.yml", "validate", "Check required GitHub Variables")
IMAGE_UPDATE = step_by_name("230-image-update.yml", "detect", "Validate upstream source")

# The one declaration of the expected identity lives in 230; the cases below are
# rendered from it, so this file never becomes a third copy of the rule.
TEMPLATE = next(
    line.split("=", 1)[1].strip().strip('"')
    for line in IMAGE_UPDATE["run"].splitlines()
    if line.strip().startswith("EXPECTED_IDENTITY=")
)


def identity(owner, repo):
    return TEMPLATE.replace("${CORE_OWNER}", owner).replace("${CORE_REPO}", repo)


GOOD_OWNER = "acme-core"
GOOD_REPO = "cna-core"
GOOD = identity(GOOD_OWNER, GOOD_REPO)
OWNER_39 = "a" * 39

# (label, CORE_OWNER, CORE_REPO, IMAGE_SIGNING_IDENTITY, accepted)
CASES = (
    ("correct identity", GOOD_OWNER, GOOD_REPO, GOOD, True),
    ("shortest owner", "a", GOOD_REPO, identity("a", GOOD_REPO), True),
    ("longest owner", OWNER_39, GOOD_REPO, identity(OWNER_39, GOOD_REPO), True),
    ("over-long owner", OWNER_39 + "a", GOOD_REPO, identity(OWNER_39 + "a", GOOD_REPO), False),
    ("wrong branch", GOOD_OWNER, GOOD_REPO, GOOD.replace("refs/heads/main", "refs/heads/dev"), False),
    ("release branch", GOOD_OWNER, GOOD_REPO, GOOD.replace("refs/heads/main", "refs/heads/release/1.0"), False),
    ("tag instead of branch", GOOD_OWNER, GOOD_REPO, GOOD.replace("@refs/heads/main", "@refs/tags/v1"), False),
    ("wrong workflow file", GOOD_OWNER, GOOD_REPO, GOOD.replace("200-build-images", "999-build-images"), False),
    ("wrong repository", GOOD_OWNER, GOOD_REPO, identity(GOOD_OWNER, "someone-elses-repo"), False),
    ("wrong owner", GOOD_OWNER, GOOD_REPO, identity("attacker", GOOD_REPO), False),
    ("empty identity", GOOD_OWNER, GOOD_REPO, "", False),
    ("not a github url", GOOD_OWNER, GOOD_REPO, GOOD.replace("https://github.com", "https://example.test"), False),
    ("owner leading dash", "-acme", GOOD_REPO, identity("-acme", GOOD_REPO), False),
    ("owner trailing dash", "acme-", GOOD_REPO, identity("acme-", GOOD_REPO), False),
    ("owner with slash", "acme/evil", GOOD_REPO, identity("acme/evil", GOOD_REPO), False),
    ("repo is dot", GOOD_OWNER, ".", identity(GOOD_OWNER, "."), False),
    ("repo is dotdot", GOOD_OWNER, "..", identity(GOOD_OWNER, ".."), False),
    ("repo with space", GOOD_OWNER, "cna core", identity(GOOD_OWNER, "cna core"), False),
    ("multi-line owner", "ok\nzz", GOOD_REPO, identity("ok\nzz", GOOD_REPO), False),
    ("multi-line repo", GOOD_OWNER, "r\nbad repo", identity(GOOD_OWNER, "r\nbad repo"), False),
    ("empty owner", "", GOOD_REPO, GOOD, False),
    ("empty repo", GOOD_OWNER, "", GOOD, False),
    ("coordinates disagree with identity", "other-core", GOOD_REPO, GOOD, False),
)


def run_bash(script, env, cwd=None):
    return subprocess.run(
        ["bash", "-e", "-o", "pipefail", "-c", script],
        capture_output=True,
        text=True,
        timeout=30,
        cwd=cwd,
        env={**os.environ, **env},
    )


class ImageUpdateGate(unittest.TestCase):
    """What 230 enforces — the behaviour 100 has to match."""

    def verdict(self, owner, repo, ident):
        result = run_bash(IMAGE_UPDATE["run"], {"CORE_OWNER": owner, "CORE_REPO": repo, "IMAGE_SIGNING_IDENTITY": ident})
        return result.returncode == 0, result.stdout + result.stderr

    def test_gate_matches_the_expected_matrix(self):
        self.assertNotIn("${{", IMAGE_UPDATE["run"])
        for label, owner, repo, ident, accepted in CASES:
            with self.subTest(case=label):
                got, output = self.verdict(owner, repo, ident)
                self.assertEqual(got, accepted, output)


class PreflightAgreement(unittest.TestCase):
    """100 must reject everything 230 rejects, using the same inputs."""

    def verdict(self, owner, repo, ident):
        # Every other variable this step reads is given a benign configured
        # value, so only the three under test decide the outcome.
        env = {name: "configured" for name in PREFLIGHT["env"]}
        env.update(CORE_OWNER=owner, CORE_REPO=repo, IMAGE_SIGNING_IDENTITY=ident)
        with tempfile.TemporaryDirectory() as directory:
            env["GITHUB_STEP_SUMMARY"] = str(Path(directory) / "summary.md")
            result = run_bash(PREFLIGHT["run"], env)
        return result.returncode == 0, result.stdout + result.stderr

    def test_preflight_reads_the_upstream_coordinates(self):
        self.assertNotIn("${{", PREFLIGHT["run"])
        for name in ("CORE_OWNER", "CORE_REPO", "IMAGE_SIGNING_IDENTITY"):
            self.assertIn(name, PREFLIGHT["env"], f"100 must read {name} to validate the signing identity")

    def test_preflight_agrees_with_the_image_update_gate(self):
        gate = ImageUpdateGate("test_gate_matches_the_expected_matrix")
        for label, owner, repo, ident, _ in CASES:
            with self.subTest(case=label):
                preflight_ok, preflight_output = self.verdict(owner, repo, ident)
                gate_ok, _ = gate.verdict(owner, repo, ident)
                self.assertEqual(
                    preflight_ok,
                    gate_ok,
                    f"100 {'accepts' if preflight_ok else 'rejects'} but 230 "
                    f"{'accepts' if gate_ok else 'rejects'}:\n{preflight_output}",
                )

    def test_a_passing_preflight_can_never_fail_the_gate(self):
        # The property T-117 asks for, stated directly and independently of the
        # table above: acceptance by 100 implies acceptance by 230.
        gate = ImageUpdateGate("test_gate_matches_the_expected_matrix")
        for label, owner, repo, ident, _ in CASES:
            with self.subTest(case=label):
                preflight_ok, _ = self.verdict(owner, repo, ident)
                if preflight_ok:
                    gate_ok, output = gate.verdict(owner, repo, ident)
                    self.assertTrue(gate_ok, f"100 passed a configuration 230 rejects:\n{output}")


class ClientConfigGuard(unittest.TestCase):
    """validate_client_config.sh (210/220/350/360) holds the same line."""

    BASE = {
        "ENVIRONMENT": "dev",
        "DEFAULT_BRANCH": "trunk",
        "GITHUB_REF": "refs/heads/trunk",
        "ARM_CLIENT_ID": "11111111-1111-4111-8111-111111111111",
        "ARM_TENANT_ID": "22222222-2222-4222-8222-222222222222",
        "ARM_SUBSCRIPTION_ID": "33333333-3333-4333-8333-333333333333",
        "TFSTATE_RESOURCE_GROUP": "rg-cna-dev-weu-tfstate",
        "TFSTATE_STORAGE_ACCOUNT": "clientstate1234",
        "TFSTATE_CONTAINER": "tfstate",
        "AZURE_REGION_SHORT": "weu",
        "DOCKERHUB_NAMESPACE": "upstream",
        "DOCKERHUB_TOKEN": "synthetic-test-only",
    }

    def verdict(self, owner, repo, ident):
        env = dict(self.BASE, CORE_OWNER=owner, CORE_REPO=repo, IMAGE_SIGNING_IDENTITY=ident)
        result = run_bash(f'bash "{GUARD.as_posix()}" refresh', env)
        return result.returncode == 0, result.stdout + result.stderr

    def test_guard_agrees_when_the_coordinates_are_supplied(self):
        for label, owner, repo, ident, _ in CASES:
            if not owner or not repo:
                # Without both coordinates the guard cannot compare them; the
                # next test covers what it still enforces on its own.
                continue
            with self.subTest(case=label):
                gate_ok, _ = ImageUpdateGate("test_gate_matches_the_expected_matrix").verdict(owner, repo, ident)
                guard_ok, output = self.verdict(owner, repo, ident)
                self.assertEqual(guard_ok, gate_ok, output)

    def test_guard_pins_the_exact_form_without_the_coordinates(self):
        for label, ident, accepted in (
            ("correct identity", GOOD, True),
            ("wrong branch", GOOD.replace("refs/heads/main", "refs/heads/dev"), False),
            ("tag instead of branch", GOOD.replace("@refs/heads/main", "@refs/tags/v1"), False),
            ("wrong workflow file", GOOD.replace("200-build-images", "999-build-images"), False),
            ("not a github url", GOOD.replace("https://github.com", "https://example.test"), False),
            ("empty identity", "", False),
        ):
            with self.subTest(case=label):
                env = dict(self.BASE, IMAGE_SIGNING_IDENTITY=ident)
                result = run_bash(f'bash "{GUARD.as_posix()}" refresh', env)
                self.assertEqual(result.returncode == 0, accepted, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
