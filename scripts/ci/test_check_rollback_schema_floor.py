"""Tests for scripts/ci/check_rollback_schema_floor.py.

Offline: the GitHub API is replaced by a fake history, and the one test of the
real client hands it a fake opener, so nothing here reaches the network.

Cloud-neutral, like the script it tests, and meant to be the same bytes in the
sibling appliance (AWS #168 / AZURE #127).
"""

import http.client
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
import urllib.error

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_rollback_schema_floor as floor_check  # noqa: E402

#: Real core commits, written in groups like the floor data (see Floor in the
#: script for why), and one synthetic commit for the diverged case.
FLOOR = "cf4d389b-f85ac3ee-04853e5d-353abd08-20264624".replace("-", "")
BEFORE = "6902b316-f4d5b5e2-29db4452-da7d32d0-a0848292".replace("-", "")  # cf4d389's parent
AFTER = "f56dad0b-5612f955-88767325-2e5d6f04-dcd82923".replace("-", "")
SIDE = "abcdef01-23456789-abcdef01-23456789-abcdef01".replace("-", "")
#: The CORE #165 v2 credential-ciphertext reader, the CORE #304 floor.
READER = "9aab3d53-60d1cd86-6d36676d-3b0a1df4-4b472112".replace("-", "")
#: The CORE #341 audited break-glass revocation (core pull request #356).
REVOCATION = "44003d08-3c31d563-993b5d9c-b09f466e-47361444".replace("-", "")

CONSEQUENCE = "all sign-in stops; existing sessions survive; roll forward to restore"
READER_CONSEQUENCE = "cannot decrypt any stored cloud credential or BYO AI key"
REVOCATION_CONSEQUENCE = "can accept, a revoked local-admin login"


def floor_row(commit):
    return next(floor for floor in floor_check.MIGRATION_FLOORS if floor.commit == commit)


def reference(role, commit, namespace="synthetic-namespace"):
    return "docker.io/%s/cna:%s-sha-%s@sha256:%s" % (namespace, role, commit[:7], "0" * 64)


class FakeHistory:
    """Ancestry as a table keyed by short commit. Anything else cannot be verified."""

    def __init__(self, relations):
        self.relations = {commit[:7]: relation for commit, relation in relations.items()}
        self.calls = []

    def relation(self, floor, commit):
        self.calls.append(("relation", floor, commit))
        if commit not in self.relations:
            raise floor_check.CannotVerify("GitHub answered HTTP 404 for %s" % commit)
        return self.relations[commit]


def history():
    return FakeHistory(
        {
            FLOOR: floor_check.CONTAINS,
            AFTER: floor_check.CONTAINS,
            BEFORE: floor_check.PRECEDES,
            SIDE: floor_check.DIVERGED,
        }
    )


def release(commit):
    return [reference(role, commit) for role in ("api", "web", "migrator")]


class FloorDataTests(unittest.TestCase):
    def test_the_oauth_token_column_drop_is_a_floor(self):
        rows = {floor.commit: floor for floor in floor_check.MIGRATION_FLOORS}
        self.assertIn(FLOOR, rows, "the CORE #166 floor (cf4d389) must stay in the list")
        row = rows[FLOOR]
        self.assertEqual(row.migration, "20261213000017_audit_event_and_drop_oauth_tokens")
        self.assertIn("CORE #166", row.origin)
        self.assertIn(CONSEQUENCE, row.consequence)

    def test_the_shipped_floor_data_is_usable(self):
        self.assertEqual(floor_check.floor_problems(floor_check.MIGRATION_FLOORS), [])

    def test_the_v2_credential_reader_is_a_floor_in_order(self):
        commits = [floor.commit for floor in floor_check.MIGRATION_FLOORS]
        self.assertLess(commits.index(FLOOR), commits.index(READER), "floors are listed oldest first")
        self.assertLess(commits.index(READER), commits.index(REVOCATION), "floors are listed oldest first")
        row = floor_row(READER)
        self.assertIn("CORE #304", row.origin)
        self.assertIn("#306", row.origin)
        self.assertIn(READER_CONSEQUENCE, row.consequence)

    def test_the_break_glass_revocation_is_the_newest_floor(self):
        commits = [floor.commit for floor in floor_check.MIGRATION_FLOORS]
        self.assertEqual(commits[-1], REVOCATION, "CORE #341: #356 (44003d0) must be the newest floor")
        row = floor_row(REVOCATION)
        self.assertIn("CORE #341", row.origin)
        self.assertIn("#356", row.origin)
        self.assertEqual(row.committed_at, "2026-12-27T02:30:25Z")
        self.assertIn(REVOCATION_CONSEQUENCE, row.consequence)

    def test_an_empty_or_malformed_floor_list_refuses(self):
        self.assertTrue(floor_check.floor_problems(()))
        bad = floor_check.Floor(
            commit_grouped="cf4d389", committed_at="", migration="m", origin="o", consequence="c"
        )
        self.assertTrue(floor_check.floor_problems((bad,)))
        refusals, verified = floor_check.check(release(AFTER), (), history())
        self.assertTrue(refusals)
        self.assertEqual(verified, [])


class CheckTests(unittest.TestCase):
    # The single-floor behaviour, against the CORE #166 row alone; every floor
    # together is ReaderFloorTests below.
    floors = (floor_row(FLOOR),)

    def test_refuses_an_image_built_before_the_floor(self):
        refusals, verified = floor_check.check(release(BEFORE), self.floors, history())
        self.assertEqual(len(refusals), 3, refusals)
        self.assertEqual(verified, [])
        for refusal in refusals:
            self.assertIn("20261213000017_audit_event_and_drop_oauth_tokens", refusal)
            self.assertIn(FLOOR, refusal)
            self.assertIn(CONSEQUENCE, refusal)
            self.assertIn("predates", refusal)

    def test_refuses_an_image_on_history_that_never_included_the_floor(self):
        refusals, verified = floor_check.check(release(SIDE), self.floors, history())
        self.assertEqual(len(refusals), 3, refusals)
        self.assertEqual(verified, [])
        self.assertIn("never included", refusals[0])

    def test_allows_an_image_built_after_the_floor(self):
        refusals, verified = floor_check.check(release(AFTER), self.floors, history())
        self.assertEqual(refusals, [])
        self.assertEqual([role for role, _, _ in verified], ["api", "web", "migrator"])

    def test_allows_an_image_built_from_the_floor_commit_itself(self):
        refusals, _ = floor_check.check(release(FLOOR), self.floors, history())
        self.assertEqual(refusals, [])

    def test_one_old_image_among_new_ones_still_refuses(self):
        mixed = [reference("api", AFTER), reference("web", BEFORE)]
        refusals, verified = floor_check.check(mixed, self.floors, history())
        self.assertEqual(len(refusals), 1)
        self.assertIn("web", refusals[0])
        self.assertEqual(len(verified), 1)

    def test_refuses_when_the_order_cannot_be_determined(self):
        unknown = FakeHistory({})
        refusals, verified = floor_check.check(release(AFTER), self.floors, unknown)
        self.assertEqual(len(refusals), 3)
        self.assertEqual(verified, [])
        for refusal in refusals:
            self.assertIn("cannot verify", refusal)
            self.assertIn(CONSEQUENCE, refusal)

    def test_the_floor_is_compared_with_the_tag_commit(self):
        fake = history()
        floor_check.check([reference("web", AFTER)], self.floors, fake)
        self.assertEqual(fake.calls, [("relation", FLOOR, AFTER[:7])])

    def test_refuses_missing_data(self):
        cases = {
            "no references": [],
            "an empty reference": [""],
            "no tag": ["docker.io/synthetic-namespace/cna@sha256:" + "0" * 64],
            "a floating tag": ["docker.io/synthetic-namespace/cna:web-latest"],
            "a registry port and no tag": ["registry:5000/synthetic-namespace/cna@sha256:" + "0" * 64],
        }
        for name, references in cases.items():
            with self.subTest(case=name):
                refusals, verified = floor_check.check(references, self.floors, history())
                self.assertTrue(refusals, "%s was not refused" % name)
                self.assertEqual(verified, [])

    def test_each_commit_is_compared_once(self):
        fake = history()
        floor_check.check(release(AFTER), self.floors, fake)
        self.assertEqual(fake.calls.count(("relation", FLOOR, AFTER[:7])), 1)

    def test_the_cli_tag_is_read_too(self):
        self.assertEqual(
            floor_check.core_commit_of("docker.io/ns/cna:sha-f56dad0@sha256:" + "0" * 64),
            ("cli", "f56dad0"),
        )


class FloorAwareHistory:
    """Ancestry keyed by (floor, short commit), for checks against every floor."""

    def __init__(self, relations):
        self.relations = {(floor, commit[:7]): relation for (floor, commit), relation in relations.items()}

    def relation(self, floor, commit):
        if (floor, commit) not in self.relations:
            raise floor_check.CannotVerify("GitHub answered HTTP 404 for %s" % commit)
        return self.relations[(floor, commit)]


def real_history():
    """The real core order: BEFORE < FLOOR (cf4d389) < READER (9aab3d5) < REVOCATION (44003d0)."""
    order = (BEFORE, FLOOR, READER, REVOCATION)
    return FloorAwareHistory(
        {
            (floor, commit): (
                floor_check.CONTAINS if order.index(commit) >= order.index(floor) else floor_check.PRECEDES
            )
            for floor in order[1:]
            for commit in order
        }
    )


class ReaderFloorTests(unittest.TestCase):
    """CORE #304: no deploy, rollback included, may reach an image before the v2 reader."""

    floors = floor_check.MIGRATION_FLOORS

    def test_rejects_a_pre_reader_image_that_satisfies_the_old_floor(self):
        # The published sha-cf4d389 release passed the CORE #166 floor alone.
        refusals, verified = floor_check.check(release(FLOOR), (floor_row(FLOOR), floor_row(READER)), real_history())
        self.assertEqual(len(refusals), 3, refusals)
        self.assertEqual(verified, [])
        for refusal in refusals:
            self.assertIn("predates", refusal)
            self.assertIn(READER, refusal)
            self.assertIn(READER_CONSEQUENCE, refusal)
            self.assertNotIn(CONSEQUENCE, refusal)

    def test_rejects_a_reader_image_that_predates_the_revocation(self):
        # CORE #341: a 9aab3d5 web/migrator pair misses the audited revocation.
        refusals, verified = floor_check.check(release(READER), self.floors, real_history())
        self.assertEqual(len(refusals), 3, refusals)
        self.assertEqual(verified, [])
        for refusal in refusals:
            self.assertIn("predates", refusal)
            self.assertIn(REVOCATION, refusal)
            self.assertIn(REVOCATION_CONSEQUENCE, refusal)
            self.assertNotIn(READER_CONSEQUENCE, refusal)

    def test_accepts_an_image_built_from_the_revocation(self):
        refusals, verified = floor_check.check(release(REVOCATION), self.floors, real_history())
        self.assertEqual(refusals, [])
        self.assertEqual([role for role, _, _ in verified], ["api", "web", "migrator"])

    def test_an_image_before_every_floor_is_refused_by_each(self):
        refusals, _ = floor_check.check([reference("web", BEFORE)], self.floors, real_history())
        self.assertEqual(len(refusals), 3, refusals)
        self.assertIn(CONSEQUENCE, refusals[0])
        self.assertIn(READER_CONSEQUENCE, refusals[1])
        self.assertIn(REVOCATION_CONSEQUENCE, refusals[2])


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class TruncatedResponse(Response):
    """A response whose body ends early, as http.client reports it."""

    def read(self, *args):
        raise http.client.IncompleteRead(b'{"status": "ah', 40)


class GitHubCoreHistoryTests(unittest.TestCase):
    def client(self, answers):
        self.requests = []

        def opener(request, timeout):
            self.requests.append(request)
            for fragment, answer in answers.items():
                if fragment in request.full_url:
                    if isinstance(answer, Exception):
                        raise answer
                    if isinstance(answer, Response):
                        return answer
                    return Response(answer if isinstance(answer, bytes) else json.dumps(answer).encode())
            raise urllib.error.URLError("no fake answer for %s" % request.full_url)

        return floor_check.GitHubCoreHistory("acme", "core", "synthetic-token", opener=opener)

    def test_compare_statuses_map_to_relations(self):
        for status, expected in (
            ("ahead", floor_check.CONTAINS),
            ("identical", floor_check.CONTAINS),
            ("behind", floor_check.PRECEDES),
            ("diverged", floor_check.DIVERGED),
        ):
            with self.subTest(status=status):
                client = self.client({"/compare/": {"status": status, "merge_base_commit": {"sha": FLOOR}}})
                self.assertEqual(client.relation(FLOOR, AFTER), expected)

    def test_a_pass_requires_the_merge_base_to_be_the_floor(self):
        # `ahead`/`identical` mean "contains the floor" only when the merge
        # base is the floor commit itself; any other merge base is a body that
        # does not answer the question asked, and is refused.
        bad_bodies = {
            "no merge base": {},
            "merge base not an object": {"merge_base_commit": FLOOR},
            "merge base without sha": {"merge_base_commit": {}},
            "merge base sha not a string": {"merge_base_commit": {"sha": 7}},
            "another commit": {"merge_base_commit": {"sha": AFTER}},
            "short floor sha": {"merge_base_commit": {"sha": FLOOR[:7]}},
        }
        for status in ("ahead", "identical"):
            for name, extra in bad_bodies.items():
                with self.subTest(status=status, case=name):
                    client = self.client({"/compare/": dict({"status": status}, **extra)})
                    with self.assertRaises(floor_check.CannotVerify):
                        client.relation(FLOOR, AFTER)

    def test_the_merge_base_comparison_ignores_case(self):
        client = self.client({"/compare/": {"status": "ahead", "merge_base_commit": {"sha": FLOOR.upper()}}})
        self.assertEqual(client.relation(FLOOR, AFTER), floor_check.CONTAINS)

    def test_the_token_travels_in_a_header_and_never_in_the_url(self):
        client = self.client({"/compare/": {"status": "ahead", "merge_base_commit": {"sha": FLOOR}}})
        self.assertEqual(client.relation(FLOOR, AFTER[:7]), floor_check.CONTAINS)
        request = self.requests[0]
        self.assertNotIn("synthetic-token", request.full_url)
        self.assertEqual(request.get_header("Authorization"), "Bearer synthetic-token")
        self.assertEqual(
            request.full_url.split("?", 1)[0],
            "https://api.github.com/repos/acme/core/compare/%s...%s" % (FLOOR, AFTER[:7]),
        )

    def test_every_failure_is_cannot_verify(self):
        cases = {
            "unknown status": {"/compare/": {"status": "weird"}},
            "no status": {"/compare/": {}},
            "not an object": {"/compare/": []},
            "not json": {"/compare/": b"<html>"},
            "not found": {
                "/compare/": urllib.error.HTTPError("u", 404, "Not Found", {}, None)
            },
            "ambiguous": {
                "/compare/": urllib.error.HTTPError("u", 422, "Unprocessable", {}, None)
            },
            "network error": {"/compare/": urllib.error.URLError("down")},
            "truncated body": {"/compare/": TruncatedResponse()},
            "protocol error": {"/compare/": http.client.BadStatusLine("garbage")},
            "not utf-8": {"/compare/": b"\xff\xfe\x00"},
            "top level a string": {"/compare/": "ahead"},
            "top level null": {"/compare/": None},
            "status a list": {"/compare/": {"status": []}},
            "status an object": {"/compare/": {"status": {"ahead": True}}},
            "status a number": {"/compare/": {"status": 1}},
            "status a boolean": {"/compare/": {"status": True}},
        }
        for name, answers in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(floor_check.CannotVerify):
                    self.client(answers).relation(FLOOR, AFTER)

    def test_missing_or_invalid_configuration_is_cannot_verify(self):
        for owner, repo, token in (
            ("", "core", "t"),
            ("acme", "", "t"),
            ("acme", "..", "t"),
            ("acme", "core", ""),
            ("acme/evil", "core", "t"),
        ):
            with self.subTest(owner=owner, repo=repo, token=bool(token)):
                with self.assertRaises(floor_check.CannotVerify):
                    floor_check.GitHubCoreHistory(owner, repo, token)


class MainTests(unittest.TestCase):
    def run_main(self, argv, environ, fake=None, factory=None, floors=floor_check.MIGRATION_FLOORS):
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        summary_path = Path(directory) / "summary.md"
        environ = {**environ, "GITHUB_STEP_SUMMARY": str(summary_path)}

        def default_factory(owner, repo, token):
            # Build the real client first so its configuration checks run.
            floor_check.GitHubCoreHistory(owner, repo, token)
            return fake or history()

        chosen = factory or default_factory

        stderr = io.StringIO()
        stdout = io.StringIO()
        real_err, real_out = sys.stderr, sys.stdout
        sys.stderr, sys.stdout = stderr, stdout
        try:
            code = floor_check.main(argv, environ, history_factory=chosen, floors=floors)
        finally:
            sys.stderr, sys.stdout = real_err, real_out
        text = summary_path.read_text(encoding="utf-8") if summary_path.exists() else ""
        return code, stderr.getvalue(), text

    good_env = {"CORE_OWNER": "acme", "CORE_REPO": "core", "GH_TOKEN": "synthetic-token"}

    def test_a_pre_floor_rollback_target_exits_1_with_an_error_annotation(self):
        code, stderr, summary_text = self.run_main(release(BEFORE), self.good_env)
        self.assertEqual(code, 1)
        self.assertIn("::error::Deploy refused", stderr)
        self.assertIn(CONSEQUENCE, stderr)
        self.assertIn("Deploy refused by the migration floor", summary_text)

    def test_a_post_floor_target_exits_0(self):
        code, stderr, summary_text = self.run_main(release(AFTER), self.good_env)
        self.assertEqual(code, 0, stderr)
        self.assertIn("Migration floor", summary_text)

    def test_the_real_floor_order_through_the_cli(self):
        for commit, newest_missing, consequence in (
            (FLOOR, READER, READER_CONSEQUENCE),
            (READER, REVOCATION, REVOCATION_CONSEQUENCE),
        ):
            with self.subTest(commit=commit[:7]):
                code, stderr, summary_text = self.run_main(release(commit), self.good_env, fake=real_history())
                self.assertEqual(code, 1)
                self.assertIn("::error::Deploy refused", stderr)
                self.assertIn(newest_missing, stderr)
                self.assertIn(consequence, stderr)
                self.assertIn("Deploy refused by the migration floor", summary_text)
        code, stderr, summary_text = self.run_main(release(REVOCATION), self.good_env, fake=real_history())
        self.assertEqual(code, 0, stderr)
        self.assertIn("Migration floor", summary_text)

    def test_no_references_exits_1(self):
        code, stderr, _ = self.run_main([], self.good_env)
        self.assertEqual(code, 1)
        self.assertIn("::error::", stderr)

    def test_missing_token_or_core_repository_exits_1(self):
        for missing in ("GH_TOKEN", "CORE_OWNER", "CORE_REPO"):
            with self.subTest(missing=missing):
                environ = {key: value for key, value in self.good_env.items() if key != missing}
                code, stderr, _ = self.run_main(release(AFTER), environ)
                self.assertEqual(code, 1)
                self.assertIn("cannot verify", stderr)

    def test_a_truncated_github_body_is_the_migration_refusal_not_a_traceback(self):
        def opener(request, timeout):
            return TruncatedResponse()

        def factory(owner, repo, token):
            return floor_check.GitHubCoreHistory(owner, repo, token, opener=opener)

        code, stderr, summary_text = self.run_main(
            release(AFTER), self.good_env, factory=factory
        )
        self.assertEqual(code, 1)
        self.assertIn("IncompleteRead", stderr)
        self.assertIn("20261213000017_audit_event_and_drop_oauth_tokens", stderr)
        self.assertIn(CONSEQUENCE, stderr)
        self.assertNotIn("Traceback", stderr)
        self.assertIn("Deploy refused by the migration floor", summary_text)

    def test_any_unexpected_error_is_still_an_annotated_refusal(self):
        class Exploding:
            def relation(self, floor, commit):
                raise TypeError("unhashable type: 'list'")

        code, stderr, summary_text = self.run_main(release(AFTER), self.good_env, fake=Exploding())
        self.assertEqual(code, 1)
        self.assertIn("::error::Deploy refused", stderr)
        self.assertIn("TypeError", stderr)
        self.assertIn(CONSEQUENCE, stderr)
        self.assertNotIn("Traceback", stderr)
        self.assertIn("Deploy refused by the migration floor", summary_text)

    def test_an_unexpected_error_with_broken_floor_data_still_refuses(self):
        def factory(owner, repo, token):
            raise RuntimeError("boom")

        code, stderr, _ = self.run_main(
            release(AFTER), self.good_env, factory=factory, floors=[object()]
        )
        self.assertEqual(code, 1)
        self.assertIn("::error::Deploy refused", stderr)
        self.assertIn("RuntimeError", stderr)

    def test_a_line_break_in_a_reference_cannot_start_another_command(self):
        code, stderr, _ = self.run_main(
            [reference("web", BEFORE) + "\n::set-env name=X::y"], self.good_env
        )
        self.assertEqual(code, 1)
        for line in stderr.splitlines():
            self.assertTrue(line.startswith("::error::"), line)


class FullCommitHistory:
    """Ancestry keyed by the FULL commit, recording what was compared."""

    def __init__(self, relations):
        self.relations = dict(relations)
        self.calls = []

    def relation(self, floor, commit):
        self.calls.append(commit)
        if commit not in self.relations:
            raise floor_check.CannotVerify("GitHub answered HTTP 404 for %s" % commit)
        return self.relations[commit]


class SignedCommitTests(unittest.TestCase):
    """REQUIRE_SIGNED_IMAGE_COMMIT: the compared commit is the signed one (core #361)."""

    run_main = MainTests.run_main
    good_env = MainTests.good_env

    def signed_env(self, lines, setting="true"):
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        path = Path(directory) / "verified-commits"
        path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
        return {**self.good_env, "REQUIRE_SIGNED_IMAGE_COMMIT": setting, "SIGNED_COMMITS_FILE": str(path)}

    def signed_lines(self, commit, roles=("api", "web", "migrator")):
        return ["%s=%s" % (role, commit) for role in roles]

    def test_the_compare_api_is_called_with_the_signed_full_commit(self):
        fake = FullCommitHistory({AFTER: floor_check.CONTAINS})
        code, stderr, _ = self.run_main(release(AFTER), self.signed_env(self.signed_lines(AFTER)), fake=fake)
        self.assertEqual(code, 0, stderr)
        self.assertTrue(fake.calls)
        self.assertEqual(set(fake.calls), {AFTER})

    def test_the_same_commit_recorded_twice_is_accepted(self):
        # 210 verifies a role on Docker Hub and again on ECR.
        lines = self.signed_lines(AFTER) * 2
        code, stderr, _ = self.run_main(
            release(AFTER), self.signed_env(lines), fake=FullCommitHistory({AFTER: floor_check.CONTAINS})
        )
        self.assertEqual(code, 0, stderr)

    def assert_refused(self, references, environ, *fragments):
        fake = FullCommitHistory({AFTER: floor_check.CONTAINS})
        code, stderr, summary_text = self.run_main(references, environ, fake=fake)
        self.assertEqual(code, 1, stderr)
        self.assertIn("::error::Deploy refused", stderr)
        for fragment in fragments:
            self.assertIn(fragment, stderr)
        self.assertIn("Deploy refused by the migration floor", summary_text)
        return fake

    def test_a_role_without_a_signed_commit_is_refused(self):
        self.assert_refused(
            release(AFTER),
            self.signed_env(self.signed_lines(AFTER, roles=("api", "migrator"))),
            "no verified signed commit for role web",
        )

    def test_a_tag_that_does_not_prefix_the_signed_commit_is_refused(self):
        # A pre-floor digest relabelled with a post-floor tag.
        fake = self.assert_refused(
            release(AFTER),
            self.signed_env(self.signed_lines(BEFORE)),
            "tag names %s, signature names %s" % (AFTER[:7], BEFORE),
        )
        self.assertEqual(fake.calls, [])

    def test_bad_signed_commit_files_are_refused(self):
        cases = {
            "conflicting duplicate": (self.signed_lines(AFTER) + ["web=" + SIDE], "two core commits for the web image"),
            "short commit": (["api=" + AFTER[:7]], "is not <role>=<40-hex commit>"),
            "unknown role": (["proxy=" + AFTER], "is not <role>=<40-hex commit>"),
            "uppercase commit": (["api=" + AFTER.upper()], "is not <role>=<40-hex commit>"),
            "blank line": (self.signed_lines(AFTER) + [""], "is not <role>=<40-hex commit>"),
        }
        for name, (lines, fragment) in cases.items():
            with self.subTest(name):
                fake = self.assert_refused(release(AFTER), self.signed_env(lines), fragment)
                self.assertEqual(fake.calls, [])

    def test_an_invalid_requirement_value_is_refused(self):
        for setting in ("True", "TRUE", "yes", "1", "on"):
            with self.subTest(setting=setting):
                self.assert_refused(
                    release(AFTER),
                    self.signed_env(self.signed_lines(AFTER), setting=setting),
                    "REQUIRE_SIGNED_IMAGE_COMMIT is %r" % setting,
                )

    def test_a_missing_or_unset_file_is_refused(self):
        environ = self.signed_env(self.signed_lines(AFTER))
        unset = {key: value for key, value in environ.items() if key != "SIGNED_COMMITS_FILE"}
        self.assert_refused(release(AFTER), unset, "SIGNED_COMMITS_FILE is not set")
        missing = {**environ, "SIGNED_COMMITS_FILE": environ["SIGNED_COMMITS_FILE"] + ".absent"}
        self.assert_refused(release(AFTER), missing, "could not read the verified signed commits")

    def test_off_the_tag_commit_is_compared_and_the_file_is_ignored(self):
        for setting in ("", "false"):
            with self.subTest(setting=setting):
                environ = self.signed_env(["not a commit line"], setting=setting)
                fake = history()
                code, stderr, _ = self.run_main(release(AFTER), environ, fake=fake)
                self.assertEqual(code, 0, stderr)
                self.assertEqual({call[2] for call in fake.calls}, {AFTER[:7]})
                code, stderr, _ = self.run_main(release(BEFORE), environ)
                self.assertEqual(code, 1)
                self.assertIn("predates", stderr)


if __name__ == "__main__":
    unittest.main()
