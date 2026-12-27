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


WEB = "cna-dev-eus-ca-web"
API = "cna-dev-eus-ca-api"
REF_FIELD = "".join(("sec", "retRef"))
CANARY = "-".join(("canary", "do", "not", "print", "0123456789"))


def template(mode="saas"):
    env = [{"name": "DATABASE_URL", "value": CANARY}, {"name": "BYO_PROVIDER_REF", REF_FIELD: "provider-ref"}]
    if mode is not None:
        env.append({"name": "CNA_AI_MODE", "value": mode})
    return {"containers": [{"name": "app", "image": "docker.io/x/cna:api-sha-abc1234", "env": env}]}


def revision(name, mode="saas", active=True):
    return {"name": name, "properties": {"active": active, "template": template(mode)}}


class LiveContainerAppSourceTests(unittest.TestCase):
    """AZURE #201: the live app templates and active revisions are a third source."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        for app in (WEB, API):
            self.write(app, "show", {"name": app, "properties": {"template": template()}})
            self.write(app, "revisions", [revision(f"{app}--r1")])

    def write(self, app, kind, payload, rc=0, err=""):
        stem = self.dir / f"{app}.{kind}"
        text = payload if isinstance(payload, str) else json.dumps(payload)
        Path(f"{stem}.json").write_text(text, encoding="utf-8")
        Path(f"{stem}.err").write_text(err, encoding="utf-8")
        Path(f"{stem}.rc").write_text(f"{rc}\n", encoding="utf-8")

    def check(self, confirmation="", requested="saas"):
        return guard.check(requested, confirmation, state("saas"), "", (str(self.dir), (WEB, API)))

    def assertLiveRefused(self, fragment):
        with self.assertRaises(guard.Refusal) as raised:
            self.check()
        message = str(raised.exception)
        self.assertIn(fragment, message)
        self.assertNotIn(CANARY, message)
        return message

    def test_all_saas_passes(self):
        info, _ = self.check()
        self.assertIn("does not leave byo-api", info[0])

    def test_an_app_template_still_on_byo_api_is_refused_and_named(self):
        self.write(API, "show", {"name": API, "properties": {"template": template("byo-api")}})
        message = self.assertLiveRefused("nothing confirms")
        self.assertIn(f"live Container App `{API}`", message)
        self.assertNotIn("workload state", message)

    def test_an_active_byo_api_revision_is_refused_and_named(self):
        self.write(WEB, "revisions", [revision(f"{WEB}--r1"), revision(f"{WEB}--old", "byo-api")])
        message = self.assertLiveRefused(f"active revision `{WEB}--old`")
        self.assertNotIn(f"live Container App `{WEB}`", message)

    def test_an_inactive_byo_api_revision_is_ignored(self):
        self.write(WEB, "revisions", [revision(f"{WEB}--r1"), revision(f"{WEB}--old", "byo-api", active=False)])
        info, _ = self.check()
        self.assertIn("does not leave byo-api", info[0])

    def test_confirmation_true_allows_a_live_exit(self):
        self.write(WEB, "show", {"name": WEB, "properties": {"template": template("byo-api")}})
        info, unused = self.check("true")
        self.assertIn(f"live Container App `{WEB}`", info[0])
        self.assertFalse(unused)

    def test_a_byo_api_release_is_not_refused_by_live_byo_api(self):
        self.write(WEB, "show", {"name": WEB, "properties": {"template": template("byo-api")}})
        info, _ = self.check(requested="byo-api")
        self.assertIn("does not leave byo-api", info[0])

    def test_greenfield_not_found_passes(self):
        for code in ("ResourceNotFound", "ResourceGroupNotFound"):
            with self.subTest(code=code):
                for app in (WEB, API):
                    for kind in ("show", "revisions"):
                        self.write(app, kind, "", rc=3, err=f"ERROR: ({code}) The resource was not found.")
                info, _ = self.check()
                self.assertIn("does not leave byo-api", info[0])

    def test_an_app_found_by_one_read_and_not_the_other_fails_closed(self):
        for kind in ("show", "revisions"):
            with self.subTest(kind=kind):
                self.setUp()
                self.write(WEB, kind, "", rc=3, err="ERROR: (ResourceNotFound) The resource was not found.")
                self.assertLiveRefused(f"`{WEB}` is found by one live read and not found by the other")

    def test_an_az_error_fails_closed(self):
        for kind in ("show", "revisions"):
            with self.subTest(kind=kind):
                self.setUp()
                self.write(WEB, kind, "", rc=1, err=f"ERROR: (AuthorizationFailed) {CANARY}")
                self.assertLiveRefused(f"`az containerapp {kind}` failed for `{WEB}`")

    def test_malformed_or_missing_reads_fail_closed(self):
        cases = (
            ("show", "{", "is not JSON"),
            ("show", "", "is not JSON"),
            ("show", "null", "is null"),
            ("revisions", "null", "is null"),
            ("show", [], "not the JSON object az returns"),
            ("show", {"properties": {"template": {"containers": []}}}, "no readable template containers"),
            ("show", {"properties": {"template": {"containers": [{"env": {}}]}}}, "env is not the JSON array"),
            ("revisions", {}, "not the JSON array az returns"),
            ("revisions", [{"properties": {"active": True}}], "not the named JSON object"),
            ("revisions", [{"name": "r", "properties": {"active": "true"}}], "no boolean `active` flag"),
        )
        for kind, payload, fragment in cases:
            with self.subTest(kind=kind, fragment=fragment):
                self.setUp()
                self.write(WEB, kind, payload)
                self.assertLiveRefused(fragment)
        self.setUp()
        (self.dir / f"{API}.revisions.rc").unlink()
        self.assertLiveRefused("is missing")

    def test_an_unknown_or_secret_mode_fails_closed_without_printing_it(self):
        cases = (
            ({"name": "CNA_AI_MODE", "value": CANARY}, "something other than `saas` or `byo-api`"),
            ({"name": "CNA_AI_MODE", REF_FIELD: "ai-mode-ref"}, "reads CNA_AI_MODE from a secret"),
            ({"name": "CNA_AI_MODE", "value": "saas", REF_FIELD: "ai-mode-ref"}, "reads CNA_AI_MODE from a secret"),
        )
        for entry, fragment in cases:
            with self.subTest(entry=entry):
                self.setUp()
                bad = template(None)
                bad["containers"][0]["env"].append(entry)
                self.write(WEB, "show", {"properties": {"template": bad}})
                self.assertLiveRefused(fragment)

    def test_the_script_reads_the_live_directory_and_never_prints_a_secret(self):
        self.write(WEB, "revisions", [revision(f"{WEB}--old", "byo-api")])
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--live-dir", str(self.dir), "--live-app", WEB, "--live-app", API],
            input=state("saas"),
            capture_output=True,
            text=True,
            env={**os.environ, "STATE_LABEL": "dev/workload", "CATALOG_FILE": "", "AI_MODE": "saas",
                 "CNA_BYO_EXIT_CONFIRMED": ""},
            check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"active revision `{WEB}--old`", result.stderr)
        self.assertNotIn(CANARY, result.stderr + result.stdout)

    def test_live_apps_without_a_directory_or_with_a_bad_name_fail_closed(self):
        with self.assertRaises(guard.Refusal):
            guard.check("saas", "", "", "", ("", (WEB,)))
        with self.assertRaises(guard.Refusal):
            guard.check("saas", "", "", "", (str(self.dir), ("../etc",)))


if __name__ == "__main__":
    unittest.main()
