"""Offline cases for scripts/ci/byo_keyring_gates.py (AZURE #188, mirror of AWS #239)."""

import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import byo_keyring_gates as gates  # noqa: E402

DIGEST = "@sha256:" + "a" * 64
API = "docker.io/ns/cna:api-sha-%s" + DIGEST
WEB = "docker.io/ns/cna:web-sha-%s" + DIGEST


def plan(*changes):
    return {
        "resource_changes": [{"address": address, "change": {"actions": actions}} for address, actions in changes]
    }


class DecideTests(unittest.TestCase):
    def test_byo_api_runs_on_every_release(self):
        self.assertEqual(gates.decide(plan(), "byo-api", True)[0], True)

    def test_byo_api_without_a_byo_key_is_refused(self):
        with self.assertRaises(ValueError):
            gates.decide(plan(), "byo-api", False)

    def test_saas_without_a_keyring_change_does_not_run(self):
        unchanged = plan((gates.CURRENT, ["no-op"]), ("module.compute.azurerm_container_app.web", ["update"]))
        self.assertEqual(gates.decide(unchanged, "saas", True)[0], False)

    def test_saas_runs_when_any_keyring_secret_changes(self):
        for address in gates.KEYRING_ADDRESSES:
            for actions in (["update"], ["create"], ["delete"], ["delete", "create"]):
                with self.subTest(address=address, actions=actions):
                    self.assertEqual(gates.decide(plan((address, actions)), "saas", True)[0], True)

    def test_saas_keyring_change_without_a_byo_ring_skips_with_a_reason(self):
        run, reason = gates.decide(plan((gates.CURRENT, ["update"])), "saas", False)
        self.assertFalse(run)
        self.assertIn("no BYO keyring", reason)

    def test_unknown_mode_and_unreadable_plan_fail_closed(self):
        with self.assertRaises(ValueError):
            gates.decide(plan(), "other", True)
        with self.assertRaises(ValueError):
            gates.decide({"resource_changes": "x"}, "saas", True)
        with self.assertRaises(ValueError):
            gates.decide({"resource_changes": [{"address": gates.CURRENT, "change": {}}]}, "saas", True)


class SameBuildTests(unittest.TestCase):
    def test_one_build_passes(self):
        self.assertEqual(gates.same_build(API % "abcdef0", WEB % "abcdef0"), "abcdef0")

    def test_mismatches_fail_closed(self):
        cases = {
            "different commits": (API % "abcdef0", WEB % "1234567"),
            "different repositories": (API % "abcdef0", "docker.io/other/cna:web-sha-abcdef0" + DIGEST),
            "roles swapped": (WEB % "abcdef0", API % "abcdef0"),
            "floating tag": ("docker.io/ns/cna:api-latest", WEB % "abcdef0"),
            "not digest-pinned": ("docker.io/ns/cna:api-sha-abcdef0", "docker.io/ns/cna:web-sha-abcdef0"),
        }
        for label, (api, web) in cases.items():
            with self.subTest(label):
                with self.assertRaises(gates.CannotVerify):
                    gates.same_build(api, web)


class MainTests(unittest.TestCase):
    def run_main(self, argv, environ=None, stdin=""):
        with tempfile.TemporaryDirectory() as tmp:
            output = os.path.join(tmp, "output")
            env = {"GITHUB_OUTPUT": output, **(environ or {})}
            code = gates.main(argv, env, io.StringIO(stdin))
            written = open(output, encoding="utf-8").read() if os.path.exists(output) else ""
        return code, written

    def test_decide_writes_run_true_only_after_the_same_build_check(self):
        env = {"AI_MODE": "byo-api", "BYO_KEY_PRESENT": "true"}
        ok = dict(env, EFFECTIVE_API_IMAGE=API % "abcdef0", EFFECTIVE_WEB_IMAGE=WEB % "abcdef0")
        self.assertEqual(self.run_main(["decide"], ok, '{"resource_changes": []}'), (0, "run=true\n"))
        bad = dict(env, EFFECTIVE_API_IMAGE=API % "abcdef0", EFFECTIVE_WEB_IMAGE=WEB % "1234567")
        self.assertEqual(self.run_main(["decide"], bad, '{"resource_changes": []}'), (1, ""))

    def test_saas_without_change_writes_run_false_and_skips_the_image_check(self):
        env = {"AI_MODE": "saas", "BYO_KEY_PRESENT": "true", "EFFECTIVE_API_IMAGE": "", "EFFECTIVE_WEB_IMAGE": ""}
        self.assertEqual(self.run_main(["decide"], env, '{"resource_changes": []}'), (0, "run=false\n"))

    def test_unreadable_plan_and_bad_usage_fail(self):
        self.assertEqual(self.run_main(["decide"], {"AI_MODE": "saas"}, "not json")[0], 1)
        self.assertEqual(self.run_main([], {})[0], 2)
        self.assertEqual(self.run_main(["same-build", API % "abcdef0", WEB % "abcdef0"])[0], 0)


if __name__ == "__main__":
    unittest.main()
