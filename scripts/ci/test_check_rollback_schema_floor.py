"""Offline tests of check_rollback_schema_floor.py; no network, no workflow run."""

import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_rollback_schema_floor as floor_check  # noqa: E402

CHECKER = Path(__file__).with_name("check_rollback_schema_floor.py")
CORE_GUARD = Path(__file__).with_name("validate_core_source.sh")
#: A synthetic value, never a real credential; asserted absent from all output.
TOKEN = "synthetic-token-value-not-a-credential"
FLOOR = floor_check.floor_commit(floor_check.SCHEMA_FLOORS[0])


def ref(role, digit):
    tag = f"sha-{digit * 7}" if role == "cli" else f"{role}-sha-{digit * 7}"
    return f"docker.io/example/cna:{tag}@sha256:{digit * 64}"


ENV = {"CORE_OWNER": "example-owner", "CORE_REPO": "example-core", "GH_TOKEN": TOKEN}


class FakeGitHub:
    """Answers the compare API from a {short sha: (HTTP code, body)} table."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def __call__(self, url, headers, timeout):
        self.calls.append((url, dict(headers)))
        short = url.split("...", 1)[1].split("?", 1)[0]
        answer = self.answers[short]
        if isinstance(answer, Exception):
            raise answer
        code, body, *rest = answer
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        return code, body, (rest[0] if rest else {})


def status(value):
    return (200, {"status": value})


class CheckRollbackSchemaFloorTests(unittest.TestCase):
    def run_check(self, args, answers=None, env=ENV):
        github = FakeGitHub(answers or {})
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as directory:
            summary = Path(directory) / "summary.md"
            environ = dict(env, GITHUB_STEP_SUMMARY=str(summary))
            code = floor_check.main(args, environ, fetch=github, out=out, sleep=lambda _: None)
            written = summary.read_text(encoding="utf-8") if summary.exists() else ""
        self.assertNotIn(TOKEN, out.getvalue() + written, "the token reached the output")
        return code, out.getvalue(), written, github

    # --- passes -------------------------------------------------------------

    def test_an_image_ahead_of_or_at_the_floor_passes(self):
        code, out, summary, github = self.run_check(
            ["api", ref("api", "a"), "web", ref("web", "b")],
            {"aaaaaaa": status("ahead"), "bbbbbbb": status("identical")},
        )
        self.assertEqual(code, 0, out)
        self.assertEqual(summary, "")
        url, headers = github.calls[0]
        self.assertEqual(
            url,
            f"https://api.github.com/repos/example-owner/example-core/compare/{FLOOR}...aaaaaaa?per_page=1",
        )
        self.assertEqual(headers["Authorization"], f"Bearer {TOKEN}")
        self.assertEqual(headers["X-GitHub-Api-Version"], "2022-11-28")

    def test_the_cli_tag_has_no_role_prefix(self):
        code, out, _, _ = self.run_check(["cli", ref("cli", "c")], {"ccccccc": status("ahead")})
        self.assertEqual(code, 0, out)

    # --- refusals that are an answer --------------------------------------------

    def test_an_image_behind_the_floor_is_refused_with_the_consequence(self):
        code, out, summary, _ = self.run_check(["api", ref("api", "a")], {"aaaaaaa": status("behind")})
        self.assertEqual(code, 1)
        floor = floor_check.SCHEMA_FLOORS[0]
        self.assertIn("::error::", out)
        for expected in ("api", "aaaaaaa", floor.migration, "stops all sign-in"):
            self.assertIn(expected, out)
        self.assertIn("Deploy refused: schema floor", summary)

    def test_an_image_on_a_line_that_never_merged_the_floor_is_refused(self):
        code, out, _, _ = self.run_check(["web", ref("web", "b")], {"bbbbbbb": status("diverged")})
        self.assertEqual(code, 1)
        self.assertIn("diverged", out)

    def test_one_failing_reference_fails_the_whole_set(self):
        code, out, _, _ = self.run_check(
            ["api", ref("api", "a"), "web", ref("web", "a"), "migrator", ref("migrator", "b")],
            {"aaaaaaa": status("ahead"), "bbbbbbb": status("behind")},
        )
        self.assertEqual(code, 1)
        self.assertEqual(out.count("::error::"), 1, out)
        self.assertIn("migrator", out)

    # --- refusals because no answer could be had (fail closed) ----------------

    def test_an_http_error_refuses(self):
        # 404/422 is what GitHub answers for an unknown or ambiguous short sha.
        code, out, _, github = self.run_check(["api", ref("api", "a")], {"aaaaaaa": (404, b"{}")})
        self.assertEqual(code, 1)
        self.assertIn("could not be checked", out)
        self.assertEqual(len(github.calls), 1, "a 4xx is an answer, not a transient failure")

    def test_a_persistent_transport_failure_refuses_after_bounded_retries(self):
        code, out, _, github = self.run_check(["api", ref("api", "a")], {"aaaaaaa": OSError("unreachable")})
        self.assertEqual(code, 1)
        self.assertIn("could not be checked", out)
        self.assertEqual(len(github.calls), floor_check.ATTEMPTS)

    def test_a_rate_limited_403_is_retried_and_a_plain_403_names_rate_limiting(self):
        for headers in ({"X-RateLimit-Remaining": "0"}, {"Retry-After": "60"}):
            with self.subTest(headers=headers):
                code, out, _, github = self.run_check(
                    ["api", ref("api", "a")], {"aaaaaaa": (403, b"{}", headers)}
                )
                self.assertEqual(code, 1)
                self.assertIn("rate limited", out)
                self.assertEqual(len(github.calls), floor_check.ATTEMPTS)
        code, out, _, github = self.run_check(["api", ref("api", "a")], {"aaaaaaa": (403, b"{}")})
        self.assertEqual(code, 1)
        self.assertIn("rate limiting", out)
        self.assertEqual(len(github.calls), 1, "a 403 without rate-limit headers is not retried")

    def test_a_reply_without_a_known_status_refuses(self):
        for body in (b"not json", {"status": "sideways"}, {"message": "no status"}, [1]):
            with self.subTest(body=body):
                code, out, _, _ = self.run_check(["api", ref("api", "a")], {"aaaaaaa": (200, body)})
                self.assertEqual(code, 1)
                self.assertIn("could not be checked", out)

    def test_a_reference_without_a_parseable_commit_refuses_without_asking_github(self):
        cases = (
            ("api", "docker.io/example/cna:api-latest"),
            ("api", "docker.io/example/cna:api-sha-aaaaaaa"),
            ("api", ref("web", "a")),
            ("cli", ref("api", "a")),
            ("api", ref("api", "a") + "\n::stop-commands::x"),
            ("worker", ref("api", "a")),
        )
        for role, reference in cases:
            with self.subTest(role=role, reference=reference):
                code, out, _, github = self.run_check([role, reference])
                self.assertEqual(code, 1)
                self.assertEqual(github.calls, [])
                self.assertNotIn("\n::stop-commands::", out, "an untrusted value injected a workflow command")

    def test_missing_configuration_refuses_without_asking_github(self):
        for name in ("CORE_OWNER", "CORE_REPO", "GH_TOKEN"):
            with self.subTest(missing=name):
                env = {key: value for key, value in ENV.items() if key != name}
                code, out, _, github = self.run_check(["api", ref("api", "a")], env=env)
                self.assertEqual(code, 1)
                self.assertIn(name, out)
                self.assertEqual(github.calls, [])

    def test_an_illegal_core_owner_or_repo_never_reaches_a_url(self):
        cases = (
            {"CORE_REPO": ".."},
            {"CORE_REPO": "core/../../x"},
            {"CORE_REPO": "core\n"},
            {"CORE_OWNER": "-owner"},
            {"CORE_OWNER": "own/er"},
            {"GITHUB_API_URL": "http://api.github.com"},
        )
        for override in cases:
            with self.subTest(override=override):
                code, _, _, github = self.run_check(["api", ref("api", "a")], env=dict(ENV, **override))
                self.assertEqual(code, 1)
                self.assertEqual(github.calls, [])

    # --- the script as the workflows run it -----------------------------------

    def test_the_command_line_refuses_when_unconfigured(self):
        env = {key: value for key, value in os.environ.items() if key not in ENV}
        env.pop("GITHUB_STEP_SUMMARY", None)
        result = subprocess.run(
            [sys.executable, str(CHECKER), "api", ref("api", "a")],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("::error::", result.stdout)

    # --- the table itself -------------------------------------------------------

    def test_the_recorded_floor_is_core_pr_258(self):
        floor = floor_check.SCHEMA_FLOORS[0]
        self.assertEqual(floor.migration, "20261213000017_audit_event_and_drop_oauth_tokens")
        self.assertTrue(FLOOR.startswith("cf4d389"))
        for entry in floor_check.SCHEMA_FLOORS:
            self.assertRegex(floor_check.floor_commit(entry), r"^[0-9a-f]{40}$")

    def test_the_owner_and_repo_patterns_match_the_shared_guard(self):
        source = CORE_GUARD.read_text(encoding="utf-8")
        declared = dict(re.findall(r"^(RE_CORE_\w+)='([^']*)'$", source, re.MULTILINE))
        self.assertEqual(declared["RE_CORE_REPO"], floor_check.RE_CORE_REPO)
        self.assertEqual(declared["RE_CORE_OWNER"], floor_check.RE_CORE_OWNER)


if __name__ == "__main__":
    unittest.main()
