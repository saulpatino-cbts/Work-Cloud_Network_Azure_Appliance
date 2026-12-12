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
        "api_image": ref("api", digit),
        "web_image": ref("web", digit),
        "migrator_image": ref("migrator", digit),
        "validation_checks": {check: "passed" for check in CHECKS},
    }
    if worker:
        # A record written before the worker image was retired (core R-016).
        data["worker_image"] = ref("worker", digit)
    return data


class ResolveRollbackTargetTests(unittest.TestCase):
    def resolve(self, records, latest=None):
        """Run the resolver over `records`, with `latest` as latest.json.

        `latest` is the deployment that is running: 210 copies every
        successful manifest to both <run_id>.json and latest.json. Most tests
        below leave it None, which is a catalog no 210 run has written, and
        then every record is a candidate.
        """
        with tempfile.TemporaryDirectory() as directory:
            catalog = Path(directory) / "catalog"
            catalog.mkdir()
            for data in records:
                (catalog / f"{data['workflow_run_id']}.json").write_text(json.dumps(data), encoding="utf-8")
            if latest is not None:
                (catalog / "latest.json").write_text(json.dumps(latest), encoding="utf-8")
            env_file = Path(directory) / "github_env"
            env_file.write_text("", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(RESOLVER)],
                capture_output=True,
                text=True,
                timeout=10,
                env={**os.environ, "CATALOG_DIR": str(catalog), "GITHUB_ENV": str(env_file)},
            )
            lines = env_file.read_text(encoding="utf-8").splitlines()
        return result, dict(line.split("=", 1) for line in lines)

    def test_newest_record_without_worker_is_resolved(self):
        result, env = self.resolve([record(100, "1", worker=True), record(200, "2")])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            env,
            {
                "EFFECTIVE_API_IMAGE": ref("api", "2"),
                "EFFECTIVE_WEB_IMAGE": ref("web", "2"),
                "EFFECTIVE_MIGRATOR_IMAGE": ref("migrator", "2"),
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

    def test_an_unreadable_latest_pointer_leaves_every_record_eligible(self):
        # A corrupt latest.json must not silently narrow the candidate set to
        # nothing: that would turn a bad pointer file into "no rollback is
        # possible" during an incident.
        with tempfile.TemporaryDirectory() as directory:
            catalog = Path(directory) / "catalog"
            catalog.mkdir()
            (catalog / "latest.json").write_text("{ not json", encoding="utf-8")
            (catalog / "830.json").write_text(json.dumps(record(830, "q")), encoding="utf-8")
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
        self.assertEqual(env["EFFECTIVE_API_IMAGE"], ref("api", "q"))

    def test_a_latest_pointer_with_an_unreadable_run_id_excludes_nothing(self):
        # run_id() returns 0 for a missing or non-numeric id. Treated as a
        # real id that would exclude every record, since every run id is > 0.
        running = record(900, "n")
        del running["workflow_run_id"]
        previous = record(800, "p")
        # Fail open to the full candidate set, and say so: an unreadable
        # pointer must not become "no rollback is possible" mid-incident.
        result, env = self.resolve([previous], latest=running)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(env["EFFECTIVE_API_IMAGE"], ref("api", "p"))
        self.assertIn("could not be excluded", result.stdout)

    def test_an_unreadable_record_does_not_stop_the_resolution(self):
        with tempfile.TemporaryDirectory() as directory:
            catalog = Path(directory) / "catalog"
            catalog.mkdir()
            (catalog / "bad.json").write_text("{ not json", encoding="utf-8")
            (catalog / "810.json").write_text(json.dumps(record(810, "c")), encoding="utf-8")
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
        self.assertEqual(env["EFFECTIVE_API_IMAGE"], ref("api", "c"))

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
        with tempfile.TemporaryDirectory() as directory:
            catalog = Path(directory) / "catalog"
            catalog.mkdir()
            (catalog / "830.json").write_text(json.dumps(record(830, "e")), encoding="utf-8")
            env_file = Path(directory) / "github_env"
            env_file.write_text("SET_BY_AN_EARLIER_STEP=kept\n", encoding="utf-8")
            subprocess.run(
                [sys.executable, str(RESOLVER)],
                capture_output=True,
                text=True,
                timeout=10,
                env={**os.environ, "CATALOG_DIR": str(catalog), "GITHUB_ENV": str(env_file)},
            )
            written = env_file.read_text(encoding="utf-8")
        self.assertIn("SET_BY_AN_EARLIER_STEP=kept", written)
        self.assertIn(f"EFFECTIVE_API_IMAGE={ref('api', 'e')}", written)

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
            },
        )


if __name__ == "__main__":
    unittest.main()
