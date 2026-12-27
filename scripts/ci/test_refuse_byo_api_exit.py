"""Tests for refuse_byo_api_exit.py (AZURE #198, mirroring AWS #243), on mocked state and release catalog JSON."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import refuse_byo_api_exit as guard  # noqa: E402

SCRIPT = Path(__file__).resolve().parent / "refuse_byo_api_exit.py"


def state(mode="byo-api"):
    document = {"version": 4, "resources": [{"mode": "managed", "type": "x", "name": "y", "instances": []}], "outputs": {}}
    if mode is not None:
        document["outputs"]["ai_mode"] = {"value": mode, "type": "string"}
    return json.dumps(document)


class ByoExitGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def catalog(self, record):
        path = Path(self.tmp.name) / "latest.json"
        path.write_text(record if isinstance(record, str) else json.dumps(record), encoding="utf-8")
        return str(path)

    def assertRefused(self, fragment, requested="saas", confirmation="", raw=None, catalog=""):
        with self.assertRaises(guard.Refusal) as raised:
            guard.check(requested, confirmation, state() if raw is None else raw, catalog)
        self.assertIn(fragment, str(raised.exception))
        return str(raised.exception)

    def test_leaving_byo_api_without_confirmation_is_refused_with_the_recovery(self):
        for confirmation in ("", "false"):
            message = self.assertRefused("nothing confirms", confirmation=confirmation)
            for step in ("Admin -> AI Engine", "CNA_BYO_EXIT_CONFIRMED", "`true`", "run 210", "delete the variable"):
                self.assertIn(step, message)
            self.assertIn("run 210 in byo-api", message)

    def test_the_catalog_alone_naming_byo_api_is_enough(self):
        message = self.assertRefused("release catalog", raw=state("saas"), catalog=self.catalog({"ai_mode": "byo-api"}))
        self.assertNotIn("workload state", message)
        self.assertRefused("release catalog", raw="", catalog=self.catalog({"ai_mode": "byo-api"}))

    def test_confirmation_true_lets_the_exit_through(self):
        info, unused = guard.check("saas", "true", state(), self.catalog({"ai_mode": "byo-api"}))
        self.assertIn("byo-api -> saas", info[0])
        self.assertFalse(unused)

    def test_other_confirmation_values_fail_the_run_in_every_mode(self):
        for value in ("True", "TRUE", "yes", "1", " true", "true ", "false\n"):
            for requested, raw in (("saas", state()), ("byo-api", state()), ("saas", state("saas")), ("saas", "")):
                with self.subTest(value=value, requested=requested):
                    self.assertRefused("must be empty, `false` or `true`", requested, value, raw)

    def test_releases_that_do_not_leave_byo_api_pass(self):
        cases = (
            ("byo-api", state(), ""),
            ("saas", state("saas"), ""),
            ("saas", "", ""),
            ("saas", json.dumps({"version": 4, "resources": []}), ""),
            ("byo-api", state("saas"), self.catalog({"ai_mode": "saas"})),
            ("saas", state("saas"), self.catalog({"run_id": "1"})),
        )
        for requested, raw, catalog in cases:
            with self.subTest(requested=requested):
                info, unused = guard.check(requested, "", raw, catalog)
                self.assertIn("does not leave byo-api", info[0])
                self.assertFalse(unused)

    def test_an_empty_state_that_still_records_byo_api_is_refused(self):
        empty = {"version": 4, "resources": [], "outputs": {"ai_mode": {"value": "byo-api", "type": "string"}}}
        message = self.assertRefused("nothing confirms", raw=json.dumps(empty))
        self.assertIn("workload state", message)
        empty["outputs"]["ai_mode"]["value"] = "saas"
        info, _ = guard.check("saas", "", json.dumps(empty), "")
        self.assertIn("does not leave byo-api", info[0])
        for value in ("unknown", None, ""):
            with self.subTest(value=value):
                empty["outputs"]["ai_mode"]["value"] = value
                self.assertRefused("no readable `ai_mode`", raw=json.dumps(empty))

    def test_an_unused_true_is_reported(self):
        _, unused = guard.check("byo-api", "true", state(), "")
        self.assertTrue(unused)

    def test_unreadable_records_fail_closed(self):
        self.assertRefused("no readable `ai_mode`", raw=state(None))
        self.assertRefused("not JSON", raw="{")
        self.assertRefused("not readable JSON", raw="", catalog=self.catalog("{"))
        self.assertRefused("not a JSON object", raw="", catalog=self.catalog([]))
        self.assertRefused("unknown ai_mode", raw="", catalog=self.catalog({"ai_mode": "byo"}))
        self.assertRefused("neither", requested="")

    def run_script(self, env, stdin):
        return subprocess.run(
            [sys.executable, str(SCRIPT)],
            input=stdin,
            capture_output=True,
            text=True,
            env={**os.environ, "STATE_LABEL": "dev/workload", "CATALOG_FILE": "", **env},
            check=False,
        )

    def test_the_script_exits_non_zero_with_an_error_annotation(self):
        result = self.run_script({"AI_MODE": "saas", "CNA_BYO_EXIT_CONFIRMED": ""}, state())
        self.assertEqual(result.returncode, 1)
        self.assertIn("::error::dev/workload: BYO exit guard refused:", result.stderr)

    def test_the_script_passes_and_warns_on_an_unused_true(self):
        result = self.run_script({"AI_MODE": "saas", "CNA_BYO_EXIT_CONFIRMED": "true"}, state())
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.run_script({"AI_MODE": "byo-api", "CNA_BYO_EXIT_CONFIRMED": "true"}, state())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("::warning::CNA_BYO_EXIT_CONFIRMED", result.stdout)


if __name__ == "__main__":
    unittest.main()
