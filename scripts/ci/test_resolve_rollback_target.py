"""Offline tests of resolve_rollback_target.py; no cloud, no workflow run."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


RESOLVER = Path(__file__).with_name("resolve_rollback_target.py")
CHECKS = (
    "terraform_apply",
    "post_deploy_probe",
    "independent_verification",
    "promotion_ready",
    "external_health_validation",
    "certificate_monitoring",
    "canary_telemetry",
    "staged_promotion",
    "certificate_rotation",
)


def ref(role, digit):
    return f"docker.io/example/cna:{role}-sha-{digit * 7}@sha256:{digit * 64}"


def record(run_id, digit, *, worker=False, approved=True):
    data = {
        "deploy_mode": "release",
        "approval_status": "approved" if approved else "pending",
        "health_status": "healthy",
        "workflow_run_id": str(run_id),
        "commit_sha": (digit * 40)[:40],
        "api_image": ref("api", digit),
        "web_image": ref("web", digit),
        "migrator_image": ref("migrator", digit),
        "validation_checks": {check: "passed" for check in CHECKS},
    }
    if worker:
        # A record written before the worker image was retired (core R-016).
        data["worker_image"] = ref("worker", digit)
    return data


# A pointer naming a run newer than every record in this file. `resolve()`
# writes it unless a test asks for something else, so selection tests run with
# the running-release exclusion in force and every record still eligible.
#
# It cannot simply be left out. Since AWS #136 / Azure #96 a catalog whose
# latest.json is absent, unreadable or carries no usable workflow_run_id is
# REFUSED rather than resolved, so a helper that wrote no pointer would quietly
# turn every selection test below into a refusal test that passes for the wrong
# reason.
POINTER_ABOVE_EVERY_RECORD = {"deploy_mode": "release", "workflow_run_id": "999999999"}


class ResolveRollbackTargetTests(unittest.TestCase):
    def resolve(self, records, latest=POINTER_ABOVE_EVERY_RECORD, raw=None, env_seed=""):
        """Run the resolver over `records`, with `latest` as latest.json.

        `latest` is the deployment that is running: 210 copies every
        successful manifest to both <run_id>.json and latest.json. Pass a
        record to make it the running release, or None to write no latest.json
        at all. `raw` writes file name -> exact text after the records, for a
        pointer that is corrupt rather than merely wrong. `env_seed` is the
        starting content of $GITHUB_ENV.

        Also captures what the resolver appended to $GITHUB_STEP_SUMMARY in
        `self.summary_text`, because the run summary is the only operator-
        facing surface on this path before the apply approval.
        """
        self.summary_text = ""
        with tempfile.TemporaryDirectory() as directory:
            catalog = Path(directory) / "catalog"
            catalog.mkdir()
            for data in records:
                (catalog / f"{data['workflow_run_id']}.json").write_text(json.dumps(data), encoding="utf-8")
            if latest is not None:
                (catalog / "latest.json").write_text(json.dumps(latest), encoding="utf-8")
            for name, text in (raw or {}).items():
                (catalog / name).write_text(text, encoding="utf-8")
            env_file = Path(directory) / "github_env"
            env_file.write_text(env_seed, encoding="utf-8")
            summary_file = Path(directory) / "step_summary"
            summary_file.write_text("", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(RESOLVER)],
                capture_output=True,
                text=True,
                timeout=10,
                env={
                    **os.environ,
                    "CATALOG_DIR": str(catalog),
                    "GITHUB_ENV": str(env_file),
                    "GITHUB_STEP_SUMMARY": str(summary_file),
                },
            )
            self.env_text = env_file.read_text(encoding="utf-8")
            self.summary_text = summary_file.read_text(encoding="utf-8")
        return result, dict(line.split("=", 1) for line in self.env_text.splitlines())

    def assertRefused(self, result, env):
        """The resolver refused: nothing resolved, nothing written, said why."""
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(env, {})
        self.assertIn("::error::Rollback refused", result.stderr)

    def test_newest_record_without_worker_is_resolved(self):
        result, env = self.resolve([record(100, "1", worker=True), record(200, "2")])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            env,
            {
                "EFFECTIVE_API_IMAGE": ref("api", "2"),
                "EFFECTIVE_WEB_IMAGE": ref("web", "2"),
                "EFFECTIVE_MIGRATOR_IMAGE": ref("migrator", "2"),
                "EFFECTIVE_ROLLBACK_EXCLUDED_RUN_ID": "999999999",
            },
        )

    def test_record_from_before_the_worker_retirement_is_still_a_target(self):
        result, env = self.resolve([record(300, "3", worker=True)])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(env["EFFECTIVE_API_IMAGE"], ref("api", "3"))
        self.assertEqual(env["EFFECTIVE_WEB_IMAGE"], ref("web", "3"))
        self.assertNotIn("EFFECTIVE_WORKER_IMAGE", env)
        self.assertNotIn("worker", result.stdout + result.stderr)

    def test_unapproved_records_are_skipped(self):
        result, env = self.resolve([record(400, "4"), record(500, "5", approved=False)])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(env["EFFECTIVE_API_IMAGE"], ref("api", "4"))

    def test_no_eligible_record_fails(self):
        result, env = self.resolve([record(600, "6", approved=False)])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(env, {})

    # Board AZURE ARCH-20 (issue #63, from CORE T-716). The rollback path
    # cannot be driven against Azure from CI, so what is exercised below is
    # the decision the rollback rests on: which catalog record becomes the
    # rollback target. None of this proves a rollback succeeds against Azure.

    def test_an_empty_catalog_fails_rather_than_resolving_nothing(self):
        # A rollback with no target must stop the run, not emit blank
        # references that the workflow would then try to validate.
        result, env = self.resolve([])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(env, {})
        self.assertIn("::error::", result.stderr)

    def test_a_record_that_failed_any_single_check_is_not_a_target(self):
        # Every check is load-bearing: a record that skipped one was never
        # proven healthy, so rolling back to it trades one outage for another.
        for check in CHECKS:
            with self.subTest(check=check):
                broken = record(700, "7")
                broken["validation_checks"][check] = "failed"
                result, env = self.resolve([broken])
                self.assertEqual(result.returncode, 1, f"{check}: {result.stdout}{result.stderr}")
                self.assertEqual(env, {})

    def test_a_record_missing_the_checks_block_entirely_is_not_a_target(self):
        broken = record(710, "7")
        del broken["validation_checks"]
        result, env = self.resolve([broken])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(env, {})

    def test_an_unhealthy_record_is_not_a_target(self):
        unhealthy = record(720, "7")
        unhealthy["health_status"] = "unknown"
        result, env = self.resolve([unhealthy, record(730, "8")])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(env["EFFECTIVE_API_IMAGE"], ref("api", "8"))

    def test_a_previous_rollback_is_not_itself_a_rollback_target(self):
        # Rolling back to a rollback record would chase the chain backwards:
        # only a release that was approved and healthy is a target.
        rolled_back = record(740, "9")
        rolled_back["deploy_mode"] = "rollback"
        result, env = self.resolve([rolled_back])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(env, {})

    def test_the_newest_run_id_wins_even_when_it_sorts_lower_as_text(self):
        # Run ids are numbers written as strings: "9" sorts after "10" as
        # text, which would pick the older record as the rollback target.
        result, env = self.resolve([record(9, "1"), record(10, "2")])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(env["EFFECTIVE_API_IMAGE"], ref("api", "2"))

    def test_the_catalog_pointer_files_are_not_read_as_records(self):
        # latest.json and deployment-manifest.json are copies of a record and
        # of the staged plan; counting them would resolve a duplicate, or the
        # staged (not yet deployed) images, as the rollback target.
        with tempfile.TemporaryDirectory() as directory:
            catalog = Path(directory) / "catalog"
            catalog.mkdir()
            archive = record(800, "a")
            (catalog / "800.json").write_text(json.dumps(archive), encoding="utf-8")
            for pointer in ("latest.json", "deployment-manifest.json"):
                impostor = record(900, "b")
                (catalog / pointer).write_text(json.dumps(impostor), encoding="utf-8")
            env_file = Path(directory) / "github_env"
            env_file.write_text("", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(RESOLVER)],
                capture_output=True,
                text=True,
                timeout=10,
                env={**os.environ, "CATALOG_DIR": str(catalog), "GITHUB_ENV": str(env_file)},
            )
            env = dict(
                line.split("=", 1) for line in env_file.read_text(encoding="utf-8").splitlines()
            )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(env["EFFECTIVE_API_IMAGE"], ref("api", "a"))

    # --- the running release is not a rollback target (reviewer F-02) ------

    def test_the_currently_deployed_release_is_not_resolved(self):
        # The defect this exclusion exists for. 210 marks the release it has
        # just deployed approved, healthy and promotion-ready and copies it to
        # latest.json, so the newest qualifying record IS the running release.
        # Resolving it would make a rollback a no-op during the incident it
        # was called for -- and on prod only after burning a `hub` approval.
        running = record(900, "n")
        previous = record(800, "p")
        result, env = self.resolve([previous, running], latest=running)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(env["EFFECTIVE_API_IMAGE"], ref("api", "p"))
        self.assertEqual(env["EFFECTIVE_WEB_IMAGE"], ref("web", "p"))
        self.assertEqual(env["EFFECTIVE_MIGRATOR_IMAGE"], ref("migrator", "p"))

    def test_a_catalog_holding_only_the_running_release_fails(self):
        # Rolling back to what is already deployed is not a rollback; saying
        # so is better than succeeding and changing nothing.
        running = record(900, "n")
        result, env = self.resolve([running], latest=running)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(env, {})
        self.assertIn("nothing to roll back to", result.stderr)

    def test_a_record_newer_than_the_running_release_is_not_a_target(self):
        # A rollback must never roll the environment FORWARD into something
        # that was never the live release -- a half-written archive, or a
        # manifest restored out of order.
        running = record(900, "n")
        newer = record(950, "f")
        previous = record(800, "p")
        result, env = self.resolve([previous, running, newer], latest=running)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(env["EFFECTIVE_API_IMAGE"], ref("api", "p"))

    # --- an unknown running release refuses, it does not guess -------------
    #
    # These replace two tests that pinned the opposite behaviour:
    # test_an_unreadable_latest_pointer_leaves_every_record_eligible and
    # test_a_latest_pointer_with_an_unreadable_run_id_excludes_nothing. Both
    # are INVERTED rather than deleted -- the scenario they describe is still
    # reachable and still needs a guard; only the right answer changed, from
    # "resolve something" to "refuse and say so" (AWS #136 / Azure #96).

    def test_an_unreadable_latest_pointer_refuses_the_rollback(self):
        # The defect. A truncated or half-written pointer left every record
        # eligible and printed nothing, so the newest qualifying record won --
        # normally the release already running. The rollback then finished
        # green having changed nothing, in the incident it was called for.
        result, env = self.resolve(
            [record(830, "q")], latest=None, raw={"latest.json": "{ not json"}
        )
        self.assertRefused(result, env)
        self.assertIn("could not be read or parsed", result.stderr)

    def test_an_empty_latest_pointer_refuses_the_rollback(self):
        # A zero-byte file is what a pointer write interrupted mid-flight
        # leaves behind.
        result, env = self.resolve([record(830, "q")], latest=None, raw={"latest.json": ""})
        self.assertRefused(result, env)
        self.assertIn("could not be read or parsed", result.stderr)

    def test_a_latest_pointer_that_is_an_empty_object_refuses_the_rollback(self):
        # `{}` parses, so it never reached the old warning either: it was
        # falsy, took the "absent" path and failed open in silence.
        result, env = self.resolve([record(830, "q")], latest={})
        self.assertRefused(result, env)
        self.assertIn("no usable deployment record", result.stderr)

    def test_a_latest_pointer_that_is_not_an_object_refuses_the_rollback(self):
        # A JSON list parses but has no .get(); the resolver must refuse, not
        # raise an AttributeError that reads as an infrastructure fault.
        result, env = self.resolve(
            [record(830, "q")], latest=None, raw={"latest.json": '["not", "a", "record"]'}
        )
        self.assertRefused(result, env)
        self.assertNotIn("Traceback", result.stderr)

    def test_an_absent_latest_pointer_refuses_the_rollback(self):
        # 210 commits latest.json beside every record it writes, so records
        # with no pointer means the pointer was lost, not that the environment
        # is pristine. Either way the running release is unknown.
        result, env = self.resolve([record(830, "q")], latest=None)
        self.assertRefused(result, env)
        self.assertIn("latest.json is absent", result.stderr)

    def test_a_latest_pointer_with_an_unreadable_run_id_refuses_the_rollback(self):
        # run_id() returns 0 for a missing or non-numeric id, and 0 is never a
        # real run id. This used to fail open to the full candidate set with a
        # ::warning:: -- the one unknown state of three that said anything.
        running = record(900, "n")
        del running["workflow_run_id"]
        result, env = self.resolve([record(800, "p")], latest=running)
        self.assertRefused(result, env)
        self.assertIn("no usable workflow_run_id", result.stderr)

    def test_a_refusal_names_the_candidates_the_operator_can_paste(self):
        # Refusing is only defensible because the explicit route stays open,
        # and that route is only usable if the operator is not left to go
        # hunting for references in the middle of an incident.
        result, env = self.resolve(
            [record(800, "p"), record(700, "r")], latest=None, raw={"latest.json": "{ not json"}
        )
        self.assertRefused(result, env)
        for digit in ("p", "r"):
            self.assertIn(ref("api", digit), result.stderr)
            self.assertIn(ref("web", digit), result.stderr)
            self.assertIn(ref("migrator", digit), result.stderr)

    def test_a_refusal_names_the_route_that_does_not_read_the_pointer(self):
        # previous_api_image + previous_web_image never reach this script, so
        # a corrupt pointer cannot block a rollback outright. The refusal has
        # to say so or it reads as "rollback is impossible".
        result, env = self.resolve([record(800, "p")], latest=None)
        self.assertRefused(result, env)
        self.assertIn("previous_api_image", result.stderr)
        self.assertIn("previous_web_image", result.stderr)

    def test_a_refusal_reaches_the_run_summary_and_not_only_the_log(self):
        # The run summary is the only operator-facing surface on this path
        # before the apply approval; a ::error:: annotation buried in a step
        # log is not a control.
        result, env = self.resolve(
            [record(800, "p")], latest=None, raw={"latest.json": "{ not json"}
        )
        self.assertRefused(result, env)
        self.assertIn("Rollback refused", self.summary_text)
        self.assertIn("could not be read or parsed", self.summary_text)
        self.assertIn(ref("api", "p"), self.summary_text)

    def test_a_missing_step_summary_is_not_an_error(self):
        # The script runs outside Actions in these tests and in local triage.
        with tempfile.TemporaryDirectory() as directory:
            catalog = Path(directory) / "catalog"
            catalog.mkdir()
            (catalog / "830.json").write_text(json.dumps(record(830, "q")), encoding="utf-8")
            env_file = Path(directory) / "github_env"
            env_file.write_text("", encoding="utf-8")
            environment = {
                key: value for key, value in os.environ.items() if key != "GITHUB_STEP_SUMMARY"
            }
            environment.update({"CATALOG_DIR": str(catalog), "GITHUB_ENV": str(env_file)})
            result = subprocess.run(
                [sys.executable, str(RESOLVER)],
                capture_output=True,
                text=True,
                timeout=10,
                env=environment,
            )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("::error::Rollback refused", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_an_empty_catalog_is_reported_as_empty_even_with_a_corrupt_pointer(self):
        # "There is nothing to roll back to" is the useful message when the
        # catalog holds no record; the pointer is beside the point then.
        result, env = self.resolve([], latest=None, raw={"latest.json": "{ not json"})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(env, {})
        self.assertIn("No monitored and promotion-ready", result.stderr)

    def test_the_excluded_running_release_is_published_for_the_run_summary(self):
        # 210 prints this in the rollback summary, so the operator approving
        # the apply can see the exclusion actually ran rather than trust it.
        running = record(900, "n")
        result, env = self.resolve([record(800, "p"), running], latest=running)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(env["EFFECTIVE_ROLLBACK_EXCLUDED_RUN_ID"], "900")

    def test_an_unreadable_record_does_not_stop_the_resolution(self):
        result, env = self.resolve([record(810, "c")], raw={"bad.json": "{ not json"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(env["EFFECTIVE_API_IMAGE"], ref("api", "c"))

    def test_a_record_that_is_not_an_object_does_not_stop_the_resolution(self):
        # Parseable but not a record: .get() would raise and take the whole
        # resolution down over one bad file.
        result, env = self.resolve([record(810, "c")], raw={"list.json": "[1, 2, 3]"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(env["EFFECTIVE_API_IMAGE"], ref("api", "c"))

    def test_a_record_whose_checks_block_is_not_an_object_is_not_a_target(self):
        # A second, good record so that skipping the broken one cleanly and
        # crashing on it produce different outcomes: without it the guard
        # could be deleted and this test would still pass on the traceback's
        # exit code (reviewer F-03).
        broken = record(815, "s")
        broken["validation_checks"] = "passed"
        result, env = self.resolve([broken, record(805, "t")])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(env["EFFECTIVE_API_IMAGE"], ref("api", "t"))
        self.assertNotIn("Traceback", result.stderr)

    def test_a_record_with_no_api_or_web_reference_is_not_a_target(self):
        # Reviewer F-04: such a record used to pass every gate and then raise
        # KeyError at the write. Mid-incident a traceback reads as "the
        # tooling is broken", not "one catalog record is malformed".
        for missing in ("api_image", "web_image"):
            with self.subTest(missing=missing):
                broken = record(816, "s")
                del broken[missing]
                result, env = self.resolve([broken, record(806, "t")])
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(env["EFFECTIVE_API_IMAGE"], ref("api", "t"))
                self.assertNotIn("Traceback", result.stderr)

    def test_a_reference_carrying_a_line_break_is_refused_not_written(self):
        # Reviewer F-07. $GITHUB_ENV is NAME=value lines, so a reference with
        # a newline would define further variables for every later step of a
        # job that also holds the cloud deployment session.
        poisoned = record(817, "u")
        poisoned["api_image"] = ref("api", "u") + "\nPATH=/tmp/evil"
        result, env = self.resolve([poisoned])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(env, {})
        self.assertIn("line break", result.stderr)
        self.assertNotIn("PATH", self.env_text)

    def test_two_records_sharing_a_run_id_resolve_deterministically(self):
        # Reviewer F-08: the catalog glob is sorted, which is what makes the
        # tie-break stable. Nothing pinned it, so reverting the sort was a
        # silent behaviour change.
        first = record(818, "v")
        second = record(818, "w")
        second["workflow_run_id"] = "818"
        with tempfile.TemporaryDirectory() as directory:
            catalog = Path(directory) / "catalog"
            catalog.mkdir()
            (catalog / "a-818.json").write_text(json.dumps(first), encoding="utf-8")
            (catalog / "b-818.json").write_text(json.dumps(second), encoding="utf-8")
            (catalog / "latest.json").write_text(
                json.dumps(POINTER_ABOVE_EVERY_RECORD), encoding="utf-8"
            )
            env_file = Path(directory) / "github_env"
            env_file.write_text("", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(RESOLVER)],
                capture_output=True,
                text=True,
                timeout=10,
                env={**os.environ, "CATALOG_DIR": str(catalog), "GITHUB_ENV": str(env_file)},
            )
            env = dict(
                line.split("=", 1) for line in env_file.read_text(encoding="utf-8").splitlines()
            )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(env["EFFECTIVE_API_IMAGE"], ref("api", "v"))

    # --- latest.json is not always a release (reviewer F-01) ---------------
    #
    # 210's "Persist release catalog entry" step copies the manifest to
    # latest.json with no deploy_mode condition, and the manifest carries
    # deploy_mode: $DEPLOY_MODE. A successful ROLLBACK therefore leaves a
    # rollback record in latest.json, whose run id is newer than every
    # release in the catalog -- so excluding "at or above the pointer's run
    # id" excluded nothing, and the next rollback resolved the release the
    # first rollback escaped from while reporting that it had excluded the
    # deployment running now.

    def test_a_rollback_pointer_excludes_the_release_whose_images_it_carries(self):
        good = record(100, "1")
        bad = record(200, "2")
        older = record(50, "3")
        # The rollback that moved the environment from `bad` back to `good`.
        rolled_back = record(300, "1")
        rolled_back["deploy_mode"] = "rollback"
        result, env = self.resolve([older, good, bad], latest=rolled_back)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            env["EFFECTIVE_API_IMAGE"],
            ref("api", "3"),
            "a second rollback resolved something other than the release "
            "older than the one the first rollback restored",
        )
        self.assertEqual(env["EFFECTIVE_ROLLBACK_EXCLUDED_RUN_ID"], "100")

    def test_a_rollback_pointer_never_resolves_the_release_it_escaped_from(self):
        # The defect itself, stated as the thing that must not happen.
        good = record(100, "1")
        bad = record(200, "2")
        rolled_back = record(300, "1")
        rolled_back["deploy_mode"] = "rollback"
        result, env = self.resolve([good, bad], latest=rolled_back)
        self.assertNotEqual(
            env.get("EFFECTIVE_API_IMAGE"),
            ref("api", "2"),
            "the rollback resolved the broken release the previous rollback "
            "was launched to get away from",
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("nothing to roll back to", result.stderr)

    def test_a_rollback_pointer_whose_images_match_no_release_refuses(self):
        # The running release cannot be identified, so it cannot be excluded.
        orphan = record(300, "z")
        orphan["deploy_mode"] = "rollback"
        result, env = self.resolve([record(100, "1"), record(200, "2")], latest=orphan)
        self.assertRefused(result, env)
        self.assertIn("no release record in the catalog carries its images", result.stderr)

    def test_a_rollback_pointer_matches_the_release_even_when_it_is_unhealthy(self):
        # The release that is running is the release that is running, whether
        # or not a later check marked its record unhealthy. Matching only
        # healthy records would leave it eligible as a rollback target.
        sick = record(200, "2")
        sick["health_status"] = "unknown"
        rolled_back = record(300, "2")
        rolled_back["deploy_mode"] = "rollback"
        result, env = self.resolve([record(100, "1"), sick], latest=rolled_back)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(env["EFFECTIVE_API_IMAGE"], ref("api", "1"))
        self.assertEqual(env["EFFECTIVE_ROLLBACK_EXCLUDED_RUN_ID"], "200")

    def test_a_release_redeployed_twice_excludes_the_newer_of_its_records(self):
        # Two records carry the same images; the newer one is what is live,
        # and excluding from the older would leave the newer eligible.
        first = record(100, "1")
        second = record(400, "1")
        second["workflow_run_id"] = "400"
        rolled_back = record(500, "1")
        rolled_back["deploy_mode"] = "rollback"
        result, env = self.resolve([record(50, "3"), first, second], latest=rolled_back)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(env["EFFECTIVE_ROLLBACK_EXCLUDED_RUN_ID"], "400")
        self.assertEqual(env["EFFECTIVE_API_IMAGE"], ref("api", "3"))

    def test_a_refusal_names_the_commit_of_each_candidate(self):
        # Reviewer F-02: the candidate list is ordered newest first, and when
        # the pointer is unreadable the newest is often the release that is
        # running -- the very thing the control exists to keep out. The
        # operator needs something to tell the rows apart by.
        result, env = self.resolve([record(800, "p")], latest=None)
        self.assertRefused(result, env)
        self.assertIn("may be one of them", result.stderr)
        self.assertIn("commit=", result.stderr)
        self.assertIn("may be one of these rows", self.summary_text)
        self.assertIn("| Commit |", self.summary_text)

    def test_a_record_with_no_migrator_resolves_an_empty_migrator(self):
        # The workflow validates what is written here and refuses an empty
        # reference; the resolver must not invent one.
        no_migrator = record(820, "d")
        del no_migrator["migrator_image"]
        result, env = self.resolve([no_migrator])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(env["EFFECTIVE_MIGRATOR_IMAGE"], "")

    def test_the_resolver_appends_to_github_env_instead_of_replacing_it(self):
        # $GITHUB_ENV carries earlier steps' variables; truncating it would
        # drop them silently.
        self.resolve([record(830, "e")], env_seed="SET_BY_AN_EARLIER_STEP=kept\n")
        self.assertIn("SET_BY_AN_EARLIER_STEP=kept", self.env_text)
        self.assertIn(f"EFFECTIVE_API_IMAGE={ref('api', 'e')}", self.env_text)

    def test_the_three_images_of_one_record_are_resolved_together(self):
        # Mixing roles across records would deploy an api and a web from
        # different releases; the resolver picks one record and emits its own
        # three references.
        result, env = self.resolve([record(840, "f"), record(850, "0")])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            env,
            {
                "EFFECTIVE_API_IMAGE": ref("api", "0"),
                "EFFECTIVE_WEB_IMAGE": ref("web", "0"),
                "EFFECTIVE_MIGRATOR_IMAGE": ref("migrator", "0"),
                "EFFECTIVE_ROLLBACK_EXCLUDED_RUN_ID": "999999999",
            },
        )

    # --- the remaining shapes a pointer can take -------------------------
    #
    # Issue #96 asks for the refusal to be asserted for corrupt JSON, an empty
    # file and `{}`; those are above. These are the shapes left over, each of
    # which reaches `not current_run_id` by a different route. A fail-closed
    # control is only fail-closed for the inputs someone tried.

    def test_a_latest_pointer_that_is_json_null_refuses_the_rollback(self):
        # `null` parses, so load() cannot tell it from an unreadable file --
        # and must not: both leave the running release unknown.
        result, env = self.resolve([record(830, "q")], latest=None, raw={"latest.json": "null"})
        self.assertRefused(result, env)
        self.assertIn("could not be read or parsed", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_a_latest_pointer_whose_run_id_is_null_refuses_the_rollback(self):
        # int(None) raises TypeError, which run_id() turns into 0, not into a
        # traceback and not into a real run id.
        running = record(900, "n")
        running["workflow_run_id"] = None
        result, env = self.resolve([record(800, "p")], latest=running)
        self.assertRefused(result, env)
        self.assertIn("no usable workflow_run_id", result.stderr)

    def test_a_latest_pointer_whose_run_id_is_an_empty_string_refuses(self):
        running = record(900, "n")
        running["workflow_run_id"] = ""
        result, env = self.resolve([record(800, "p")], latest=running)
        self.assertRefused(result, env)
        self.assertIn("no usable workflow_run_id", result.stderr)

    def test_a_latest_pointer_whose_run_id_is_zero_refuses(self):
        # 0 is the value run_id() returns for "unknown". A pointer that really
        # said 0 would otherwise be read as a run id, and `run_id < 0` leaves
        # nothing eligible -- "no rollback is possible" dressed up as a
        # catalog answer.
        running = record(900, "n")
        running["workflow_run_id"] = "0"
        result, env = self.resolve([record(800, "p")], latest=running)
        self.assertRefused(result, env)
        self.assertIn("no usable workflow_run_id", result.stderr)

    def test_a_latest_pointer_whose_run_id_is_the_wrong_type_refuses(self):
        running = record(900, "n")
        running["workflow_run_id"] = ["900"]
        result, env = self.resolve([record(800, "p")], latest=running)
        self.assertRefused(result, env)
        self.assertNotIn("Traceback", result.stderr)

    def test_a_pointer_carrying_no_images_refuses_rather_than_matching(self):
        # A rollback pointer with no api/web reference cannot be matched to a
        # release, so the running release is unknown.
        running = record(900, "n")
        running["deploy_mode"] = "rollback"
        del running["api_image"]
        result, env = self.resolve([record(800, "p")], latest=running)
        self.assertRefused(result, env)
        self.assertIn("no usable deployment record", result.stderr)

    def test_a_line_break_in_any_reference_is_refused_not_written(self):
        # The api case is above. The guard loops over all four values, and a
        # record repaired in one field and not another is exactly how a
        # loop-over-one-field version of it would survive review.
        for field in ("web_image", "migrator_image"):
            with self.subTest(field=field):
                poisoned = record(819, "u")
                poisoned[field] = poisoned[field] + "\nPATH=/tmp/evil"
                result, env = self.resolve([poisoned])
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertEqual(env, {})
                self.assertIn("line break", result.stderr)
                self.assertNotIn("PATH", self.env_text)

    def test_a_reference_that_is_not_a_string_does_not_crash_the_resolver(self):
        # `character in value` raises TypeError on a number, and a traceback
        # mid-incident reads as "the tooling is broken". Coerced, the value
        # reaches validate_image_ref in 210, which refuses it by name.
        odd = record(821, "u")
        odd["api_image"] = 12345
        result, env = self.resolve([odd])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(env["EFFECTIVE_API_IMAGE"], "12345")


if __name__ == "__main__":
    unittest.main()
