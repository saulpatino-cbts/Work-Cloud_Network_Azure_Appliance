"""Offline tests of the workflow shell bodies and their safety assertions."""

import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import textwrap
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
TERRAFORM = ROOT / "infra" / "terraform"
WORKER = re.compile(r"\bworker", re.IGNORECASE)


class _NoDuplicateKeysLoader(yaml.SafeLoader):
    """SafeLoader that records a repeated mapping key instead of silently keeping the last."""

    duplicates: list

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            if key in seen:
                self.duplicates.append((key, key_node.start_mark.line + 1))
            seen.add(key)
        return super().construct_mapping(node, deep)


def duplicate_keys(text):
    loader = _NoDuplicateKeysLoader(text)
    loader.duplicates = []
    try:
        loader.get_single_data()
    finally:
        loader.dispose()
    return loader.duplicates


class WorkflowRegressionTests(unittest.TestCase):
    def run_purge(self, *, status=0, accounts=""):
        workflow = (WORKFLOWS / "330-teardown.yml").read_text(encoding="utf-8")
        block = workflow.split("      - name: Wait for RG deletion, then purge\n        run: |\n", 1)[1]
        script = textwrap.dedent(block.split("\n  #", 1)[0]).replace(
            "${{ needs.terraform-destroy.outputs.workload_rg }}", "rg-synthetic"
        )
        self.assertNotIn("${{", script)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            az = path / "az"
            az.write_text(
                '#!/usr/bin/env bash\nset -euo pipefail\n'
                'case "$1 $2 $3" in\n'
                '  "group exists --name") printf false ;;\n'
                '  "cognitiveservices account list-deleted") printf "%s" "$MOCK_ACCOUNTS"; exit "$MOCK_STATUS" ;;\n'
                '  "cognitiveservices account purge") printf purge >> "$MOCK_CALLS" ;;\n'
                '  *) exit 99 ;;\nesac\n',
                encoding="utf-8",
            )
            az.chmod(0o755)
            calls = path / "calls"
            result = subprocess.run(
                ["bash", "-e", "-o", "pipefail", "-c", script],
                capture_output=True,
                text=True,
                timeout=10,
                env={
                    **os.environ,
                    "PATH": f"{path}{os.pathsep}{os.environ['PATH']}",
                    "MOCK_STATUS": str(status),
                    "MOCK_ACCOUNTS": accounts,
                    "MOCK_CALLS": str(calls),
                },
            )
            return result, calls.read_text() if calls.exists() else ""

    def test_purge_listing_failure_is_not_success(self):
        result, calls = self.run_purge(status=23)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unable to list", result.stdout)
        self.assertNotIn("No soft-deleted", result.stdout)
        self.assertEqual(calls, "")

    def test_purge_empty_listing_is_success(self):
        result, calls = self.run_purge()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("No soft-deleted", result.stdout)
        self.assertEqual(calls, "")

    def test_purge_successful_listing_is_processed(self):
        result, calls = self.run_purge(accounts="synthetic-account\twesteurope\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, "purge")

    def test_preflight_secret_punctuation_and_placeholder_rejection(self):
        workflow = (WORKFLOWS / "100-validate-prereqs.yml").read_text(encoding="utf-8")
        body = workflow.split("          check_secret() {", 1)[1].split("\n          }", 1)[0]
        function = "check_secret() {" + body + "\n}\n"
        with tempfile.TemporaryDirectory() as directory:
            for value, expected in (("synthetic<test>only", 0), ("PLACEHOLDER", 1), ("", 1)):
                with self.subTest(value=value):
                    result = subprocess.run(
                        ["bash", "-e", "-c", function + 'FAILED=0; check_secret fixture "$FIXTURE"; exit "$FAILED"'],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        env={**os.environ, "FIXTURE": value, "GITHUB_STEP_SUMMARY": str(Path(directory) / "summary")},
                    )
                    self.assertEqual(result.returncode, expected, result.stderr)

    def test_workflow_files_have_no_duplicate_keys(self):
        # GitHub rejects a workflow whose mapping repeats a key: the whole file is
        # invalid, every push fails and the workflow cannot be dispatched.
        files = sorted(WORKFLOWS.glob("*.yml"))
        self.assertTrue(files)
        for path in files:
            with self.subTest(workflow=path.name):
                self.assertEqual(duplicate_keys(path.read_text(encoding="utf-8")), [])

    def test_duplicate_key_detector_catches_a_repeat(self):
        self.assertEqual(duplicate_keys("env:\n  A: 1\n  B: 2\n  A: 3\n"), [("A", 4)])
        self.assertEqual(duplicate_keys("env:\n  A: 1\n  B: 2\n"), [])

    def test_upstream_source_validation_accepts_only_the_core_signing_identity(self):
        # 230 runs this before any App token is requested: a wrong owner/repo/identity
        # variable must stop the run, not reach the token request or a deploy.
        workflow = yaml.safe_load((WORKFLOWS / "230-image-update.yml").read_text(encoding="utf-8"))
        steps = workflow["jobs"]["detect"]["steps"]
        names = [step.get("name", "") for step in steps]
        index = next(n for n, name in enumerate(names) if name.startswith("Validate upstream source"))
        token = next(n for n, step in enumerate(steps) if str(step.get("uses", "")).startswith("actions/create-github-app-token@"))
        self.assertLess(index, token, "validation must run before the App token is requested")
        self.assertNotIn("if", steps[index], "validation must run on every trigger, including repository_dispatch")
        script = steps[index]["run"]

        def identity(owner, repo):
            return f"https://github.com/{owner}/{repo}/.github/workflows/200-build-images.yml@refs/heads/main"

        good = identity("acme-core", "cna-core")
        owner39 = "a" * 39
        cases = (
            ("acme-core", "cna-core", good, 0),
            ("a", "cna-core", identity("a", "cna-core"), 0),
            (owner39, "cna-core", identity(owner39, "cna-core"), 0),
            (owner39 + "a", "cna-core", identity(owner39 + "a", "cna-core"), 1),
            ("acme-core", "cna-core", good.replace("@refs/heads/main", "@refs/heads/dev"), 1),
            ("acme-core", "cna-core", good.replace("200-build", "999-build"), 1),
            ("acme-core", "cna-core", good.replace("acme-core/cna-core", "other/cna-core"), 1),
            ("acme-core", "cna-core", "", 1),
            ("", "cna-core", good, 1),
            ("acme-core", "", good, 1),
            ("-acme", "cna-core", good, 1),
            ("acme-", "cna-core", good, 1),
            ("acme-core", "..", identity("acme-core", ".."), 1),
            ("acme-core", ".", identity("acme-core", "."), 1),
            ("acme-core", "cna core", identity("acme-core", "cna core"), 1),
            ("ok\nzz", "cna-core", identity("ok\nzz", "cna-core"), 1),
            ("acme-core", "r\nbad repo", identity("acme-core", "r\nbad repo"), 1),
        )
        for owner, repo, ident, expected in cases:
            with self.subTest(owner=owner, repo=repo, identity=ident):
                result = subprocess.run(
                    ["bash", "-e", "-o", "pipefail", "-c", script],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    env={
                        **os.environ,
                        "CORE_OWNER": owner,
                        "CORE_REPO": repo,
                        "IMAGE_SIGNING_IDENTITY": ident,
                    },
                )
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)

    def test_app_tokens_are_scoped_to_one_repository(self):
        # An unscoped App token spans every repository the App is installed on.
        # 230 deliberately targets the upstream core repository; every other
        # token must name its repository. Checked per step on the parsed `with:`.
        found = 0
        for path in sorted(WORKFLOWS.glob("*.yml")):
            workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
            for job_name, job in (workflow.get("jobs") or {}).items():
                for step in job.get("steps") or []:
                    if not str(step.get("uses", "")).startswith("actions/create-github-app-token@"):
                        continue
                    found += 1
                    with self.subTest(workflow=path.name, job=job_name):
                        self.assertTrue(str((step.get("with") or {}).get("repositories", "")).strip())
        self.assertGreaterEqual(found, 3)

    def test_drift_workload_plans_use_scoped_app_tokens(self):
        for path in (WORKFLOWS / "350-drift-dev.yml", WORKFLOWS / "360-drift-prod.yml"):
            with self.subTest(workflow=path.name):
                workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
                steps = workflow["jobs"]["drift-detection"]["steps"]
                token_index = next(
                    n
                    for n, step in enumerate(steps)
                    if str(step.get("uses", "")).startswith("actions/create-github-app-token@")
                )
                plan_index = next(
                    n
                    for n, step in enumerate(steps)
                    if step.get("name") == "Terraform drift plan (workload)"
                )
                self.assertLess(token_index, plan_index)
                self.assertEqual(
                    steps[plan_index]["env"]["TF_VAR_github_token"],
                    "${{ steps.app-token.outputs.token }}",
                )

    def test_firewall_negative_assertion_detects_mutation(self):
        source = (ROOT / "scripts" / "ci" / "test_runner_firewall_window.sh").read_text(encoding="utf-8")
        source = source.replace(
            'ROOT="$(cd "$(dirname "$0")/../.." && pwd)"',
            f"ROOT={shlex.quote(str(ROOT))}",
            1,
        ).replace("absent 'operation Delete'", "absent ''", 1)
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "mutation.sh"
            script.write_text(source, encoding="utf-8")
            result = subprocess.run(["bash", str(script)], capture_output=True, text=True, timeout=30)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Unexpected mocked operation matched", result.stderr)


class RetiredWorkerTests(unittest.TestCase):
    """The cna-worker image is retired (core REVIEW.md R-016); nothing may deploy one again."""

    def compare_step(self):
        workflow = yaml.safe_load((WORKFLOWS / "230-image-update.yml").read_text(encoding="utf-8"))
        return next(step for step in workflow["jobs"]["detect"]["steps"] if step.get("id") == "compare")["run"]

    def test_image_update_guard_does_not_require_a_worker_image(self):
        # The core's manifest has carried no images.worker since R-016; a guard
        # that requires it fails every 230 run at the detect step.
        script = self.compare_step()
        guard = next(line for line in script.splitlines() if "jq -e" in line and ".sha_tag" in line)
        self.assertIn(".images.api", guard)
        self.assertIn(".images.web", guard)
        self.assertNotIn("worker", guard)
        self.assertIsNone(WORKER.search(script), "230's compare step must not read, loop over or emit a worker image")
        workflow = yaml.safe_load((WORKFLOWS / "230-image-update.yml").read_text(encoding="utf-8"))
        self.assertNotIn("worker_image", workflow["jobs"]["detect"]["outputs"])
        self.assertNotIn("worker_image", workflow["jobs"]["update-dev"]["with"])

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_image_update_accepts_a_manifest_with_or_without_worker(self):
        def image(role):
            return f"docker.io/example/cna:{role}-sha-abcdef1"

        def digest(digit):
            return f"docker.io/example/cna@sha256:{digit * 64}"

        current = {
            "sha_tag": "sha-abcdef1",
            "run_id": "1",
            "images": {"api": image("api"), "web": image("web"), "migrator": image("migrator")},
            "digests": {"api": digest("1"), "web": digest("2"), "migrator": digest("3")},
        }
        # A manifest published before the core change still carries the worker.
        legacy = json.loads(json.dumps(current))
        legacy["images"]["worker"] = image("worker")
        legacy["digests"]["worker"] = digest("4")
        no_web = json.loads(json.dumps(current))
        del no_web["images"]["web"]
        script = self.compare_step()
        self.assertIn("M=/tmp/latest-build.json", script)
        for label, manifest, expected in (("current", current, 0), ("legacy", legacy, 0), ("no web", no_web, 1)):
            with self.subTest(manifest=label), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "latest-build.json"
                path.write_text(json.dumps(manifest), encoding="utf-8")
                output = Path(directory) / "output"
                result = subprocess.run(
                    ["bash", "-e", "-o", "pipefail", "-c", script.replace("M=/tmp/latest-build.json", f"M='{path.as_posix()}'")],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    cwd=directory,
                    env={
                        **os.environ,
                        "CORE_OWNER": "acme-core",
                        "CORE_REPO": "cna-core",
                        "DOCKERHUB_NAMESPACE": "example",
                        "FORCE": "false",
                        "GITHUB_OUTPUT": str(output),
                    },
                )
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                if expected == 0:
                    outputs = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
                    self.assertEqual(outputs["api_image"], image("api") + "@sha256:" + "1" * 64)
                    self.assertEqual(outputs["web_image"], image("web") + "@sha256:" + "2" * 64)
                    self.assertEqual(outputs["migrator_image"], image("migrator") + "@sha256:" + "3" * 64)
                    self.assertNotIn("worker_image", outputs)

    def test_no_workflow_script_or_template_references_a_worker(self):
        paths = [
            *sorted(WORKFLOWS.glob("*.yml")),
            *sorted((ROOT / ".github" / "ISSUE_TEMPLATE").glob("*")),
            *sorted((ROOT / "scripts" / "ci").glob("*.sh")),
        ]
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                hits = [n for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1) if WORKER.search(line)]
                self.assertEqual(hits, [])

    def test_terraform_declares_no_worker(self):
        # Azure needs no `removed` block: nothing the worker owned is a protected
        # type, so its Container App and role assignments are destroyed normally.
        # Comment lines may still explain the retirement.
        files = [path for path in sorted(TERRAFORM.rglob("*.tf")) if ".terraform" not in path.parts]
        self.assertTrue(files)
        for path in files:
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                hits = [
                    number
                    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
                    if WORKER.search(line) and not line.strip().startswith("#")
                ]
                self.assertEqual(hits, [])


def _bash_runs():
    """True when `bash` on PATH can actually execute a script.

    On a Windows checkout `bash` usually resolves to the WSL stub, which is on
    PATH but cannot run anything (`execvpe(/bin/bash) failed`).
    """
    if not shutil.which("bash"):
        return False
    try:
        return subprocess.run(["bash", "-c", "exit 0"], capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


BASH_RUNS = _bash_runs()
BOARD_URL = "https://github.com/users/synthetic-owner/projects/1"
BOARD_ITEM_URL = "https://github.com/synthetic-owner/synthetic-repo/issues/1"
# Not a credential: the step only checks this is non-empty before calling the
# mocked `gh`, which never authenticates.
BOARD_TOKEN = "synthetic-value-not-a-real-credential"


class ProjectBoardShellTests(unittest.TestCase):
    """380 files new items on the shared board; it must never gate one.

    The board is user-owned, and the App installation token behind it cannot
    write a user-owned Project (board issue #162). Before these tests the add
    step let `gh`'s non-zero exit propagate, so every newly opened issue and
    pull request got a red `380 - Project Board` run that said nothing about
    the item: every run that reached the add has failed, in both appliances.
    """

    def setUp(self):
        # Skipping is a developer convenience on a machine without a usable
        # shell. In CI it would delete the only guard this fix has.
        if not BASH_RUNS:
            if os.environ.get("CI"):
                self.fail("CI is set but `bash` cannot execute: these guards would skip silently.")
            self.skipTest("no usable bash on PATH (this is an error under CI)")

    def add_step(self):
        workflow = yaml.safe_load((WORKFLOWS / "380-project-board.yml").read_text(encoding="utf-8"))
        script = workflow["jobs"]["add-to-board"]["steps"][0]["run"]
        # The body must read its inputs from env, so it is testable as written.
        self.assertNotIn("${{", script)
        return script

    def run_add(self, *, gh_status=0, gh_stderr="", board_url=BOARD_URL, token=BOARD_TOKEN):
        script = self.add_step()
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        path = Path(directory)
        gh = path / "gh"
        # Records the argv it was given, so a test can assert what the step
        # asked for rather than a string this mock invented, and renders the
        # success line the way `gh` would: it is `gh` that applies --jq, so the
        # mock supplies the one field real item-add output would have.
        gh.write_text(
            "#!/usr/bin/env bash\n"
            'printf "%s\\n" "$*" > "$MOCK_GH_ARGV"\n'
            'printf "%s" "$MOCK_GH_STDERR" >&2\n'
            '[ "$MOCK_GH_STATUS" -eq 0 ] && printf "Added %s as item PVTI_synthetic\\n" "$MOCK_ITEM_URL"\n'
            'exit "$MOCK_GH_STATUS"\n',
            encoding="utf-8",
        )
        gh.chmod(0o755)
        self.argv_file = path / "argv"
        result = subprocess.run(
            ["bash", "-e", "-c", script],
            capture_output=True,
            text=True,
            timeout=10,
            env={
                **os.environ,
                "PATH": f"{path}{os.pathsep}{os.environ['PATH']}",
                "PROJECT_BOARD_URL": board_url,
                "GH_TOKEN": token,
                "ITEM_URL": BOARD_ITEM_URL,
                "MOCK_GH_STATUS": str(gh_status),
                "MOCK_GH_STDERR": gh_stderr,
                "MOCK_GH_ARGV": str(self.argv_file),
                "MOCK_ITEM_URL": BOARD_ITEM_URL,
            },
        )
        return result

    def gh_argv(self):
        """What the step actually invoked `gh` with, or "" if it never did."""
        return self.argv_file.read_text(encoding="utf-8") if self.argv_file.exists() else ""

    def test_a_board_that_rejects_the_token_is_a_warning_not_a_failure(self):
        # The regression itself: this is the live state of both appliances.
        result = self.run_add(gh_status=1, gh_stderr="unknown owner type\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("::warning::", result.stdout)
        self.assertIn("unknown owner type", result.stdout)

    def test_a_failure_that_is_not_the_known_gap_is_not_blamed_on_it(self):
        result = self.run_add(gh_status=1, gh_stderr="HTTP 401: Bad credentials\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Bad credentials", result.stdout)
        self.assertIn("NOT the known entitlement gap", result.stdout)

    def test_a_multi_line_gh_failure_produces_exactly_one_annotation(self):
        # A newline inside an annotation starts a second one, which would let
        # gh's output forge a line of its own.
        result = self.run_add(
            gh_status=1, gh_stderr="unknown owner type\n::error::forged\nthird line\n"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        annotations = [line for line in result.stdout.splitlines() if line.startswith("::")]
        self.assertEqual(len(annotations), 1, result.stdout)
        self.assertIn("third line", annotations[0])

    def test_a_successful_add_reports_the_item_url_the_step_asked_gh_for(self):
        result = self.run_add()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("::warning::", result.stdout)
        # Not a literal the mock invented: the mock echoes the url it was told
        # to render, so an expression that dropped it would show up here.
        self.assertEqual(result.stdout.strip(), f"Added {BOARD_ITEM_URL} as item PVTI_synthetic")
        self.assertIn(f"--url {BOARD_ITEM_URL}", self.gh_argv())

    def test_the_jq_expression_reads_only_fields_item_add_emits(self):
        # `gh project item-add --format json` exports {id, title, body, type,
        # url}. `.content` is item-list's shape; reading it here is not an
        # error -- jq returns null and "Added " + null is "Added " -- so the
        # success line silently loses the item URL, which is the one fact it
        # exists to report. Both appliances shipped exactly that.
        expression = self.add_step().split("--jq '", 1)[1].split("'", 1)[0]
        self.assertNotIn(".content", expression)
        self.assertIn(".url", expression)
        self.assertIn(".id", expression)

    def test_a_missing_token_is_a_notice_and_gh_is_never_called(self):
        result = self.run_add(token="", gh_status=99)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("::notice::", result.stdout)
        self.assertEqual(self.gh_argv(), "")

    def test_a_malformed_board_url_still_fails_the_run(self):
        # A variable the owner set wrong is a real misconfiguration, not a
        # missing entitlement: it must stay loud rather than warn and pass.
        result = self.run_add(board_url="https://example.invalid/not-a-project")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("::error::", result.stdout)
        self.assertEqual(self.gh_argv(), "")

    def test_a_credential_in_the_board_url_is_not_echoed_back(self):
        # A repository variable is never masked the way a secret is, so a value
        # pasted into the wrong settings field would reach the run log.
        pasted_value = "synthetic-basic-auth-value-0123"
        result = self.run_add(
            board_url=f"https://user:{pasted_value}@github.com/users/synthetic-owner/projects/1"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(pasted_value, result.stdout)
        self.assertNotIn(pasted_value, result.stderr)
        self.assertIn("<redacted>", result.stdout)


if __name__ == "__main__":
    unittest.main()
