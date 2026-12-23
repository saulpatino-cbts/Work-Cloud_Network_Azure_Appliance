"""Offline synthetic-plan tests for refuse_credential_keyring_plan.py (issue #140).

Each case builds the two resource changes the check reads, the current key and
the previous-keys list, in the shape `terraform show -json` gives them, and
asserts the verdict. The keys are fixture strings, not real keys; the check
compares them and must never print them, which `test_messages_never_contain_a_key`
pins. The cases that refuse would pass without the check, which is the point:
Terraform's own preconditions cannot see them.

No Terraform, no cloud, no network.
"""

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("refuse_credential_keyring_plan.py")
sys.path.insert(0, str(SCRIPT.parent))

import refuse_credential_keyring_plan as guard  # noqa: E402

KEY_OLD = "fixture-key-old"
KEY_NEW = "fixture-key-new"
KEY_OLDER = "fixture-key-older"


def secret(actions, before, after, before_version="v-before", after_unknown=False):
    def side(value, version):
        if value is None:
            return None
        return {"value": value, "version": version}

    return {
        "actions": actions,
        "before": side(before, before_version),
        "after": side(after, None),
        "after_unknown": {"value": True} if after_unknown else {"version": True},
    }


def plan(current=None, previous=None, previous_env_attached=False):
    changes = []
    if current is not None:
        changes.append({"address": guard.CURRENT, "change": current})
    if previous is not None:
        changes.append({"address": guard.PREVIOUS, "change": previous})
        if "delete" in (previous.get("actions") or []) and "create" not in (previous.get("actions") or []):
            template = {"template": [{"container": [{"env": []}]}]}
            if previous_env_attached:
                template["template"][0]["container"][0]["env"].append({"name": guard.PREVIOUS_ENV})
            for address in (
                "module.compute.azurerm_container_app.web",
                'module.compute.azurerm_container_app_job.credential_reencrypt["dry_run"]',
                'module.compute.azurerm_container_app_job.credential_reencrypt["apply"]',
            ):
                changes.append(
                    {
                        "address": address,
                        "change": {
                            "actions": ["update"],
                            "before": template,
                            "after": {"template": [{"container": [{"env": []}]}]},
                        },
                    }
                )
    return {"resource_changes": changes}


def steady(key=KEY_OLD, version="cur1"):
    return secret(["no-op"], key, key, version)


class RuleOneCurrentKeyKept(unittest.TestCase):
    def test_greenfield_create_is_allowed(self):
        self.assertEqual(guard.check(plan(secret(["create"], None, KEY_OLD)), "", "t"), [])

    def test_steady_state_is_allowed(self):
        self.assertEqual(guard.check(plan(steady()), "", "t"), [])

    def test_first_deploy_out_of_sync_secret_is_refused(self):
        # The first deploy after AZURE #140 on an existing environment: no previous keys and
        # a GitHub secret that differs from the vault. Terraform has no
        # fingerprint yet, so only the plan can show it.
        errors = guard.check(plan(secret(["update"], KEY_OLD, KEY_NEW)), "", "t")
        self.assertEqual(len(errors), 1)
        self.assertIn("without keeping it", errors[0])

    def test_emptying_previous_and_changing_key_in_one_deploy_is_refused(self):
        p = plan(
            secret(["update"], KEY_OLD, KEY_NEW, "cur1"),
            secret(["delete"], KEY_OLD, None, "prev1"),
        )
        errors = guard.check(p, "cur1+prev1", "t")
        self.assertTrue(any("without keeping it" in e for e in errors))

    def test_rotation_step_two_is_allowed(self):
        # New key promoted to current, old key kept as retired.
        p = plan(
            secret(["update"], KEY_OLD, KEY_NEW, "cur1"),
            secret(["update"], KEY_NEW, KEY_OLD, "prev1"),
        )
        self.assertEqual(guard.check(p, "", "t"), [])

    def test_promoting_an_unstaged_key_is_refused(self):
        p = plan(
            secret(["update"], KEY_OLD, KEY_NEW, "cur1"),
            secret(["create"], None, KEY_OLD),
        )
        errors = guard.check(p, "", "t")
        self.assertEqual(len(errors), 1)
        self.assertIn("not staged as decrypt-only", errors[0])

    def test_key_change_keeping_old_key_among_others_is_allowed(self):
        p = plan(
            secret(["update"], KEY_OLD, KEY_NEW, "cur1"),
            secret(["update"], f"{KEY_NEW},{KEY_OLDER}", f"{KEY_OLD},{KEY_OLDER}", "prev1"),
        )
        self.assertEqual(guard.check(p, "", "t"), [])

    def test_replace_of_current_key_is_held_to_the_same_rule(self):
        errors = guard.check(plan(secret(["delete", "create"], KEY_OLD, KEY_NEW)), "", "t")
        self.assertEqual(len(errors), 1)

    def test_delete_of_current_key_is_refused(self):
        errors = guard.check(plan(secret(["delete"], KEY_OLD, None)), "", "t")
        self.assertEqual(len(errors), 1)

    def test_unknown_value_is_refused(self):
        errors = guard.check(plan(secret(["update"], KEY_OLD, None, after_unknown=True)), "", "t")
        self.assertEqual(len(errors), 1)
        self.assertIn("unknown at plan time", errors[0])

    def test_plan_without_current_key_is_refused(self):
        self.assertEqual(len(guard.check(plan(), "", "t")), 1)


class RuleTwoRetirementConfirmed(unittest.TestCase):
    def retire(self, confirmed, prev_actions=("delete",), prev_after=None):
        p = plan(steady(KEY_NEW, "cur2"), secret(list(prev_actions), KEY_OLD, prev_after, "prev2"))
        return guard.check(p, confirmed, "t", "cur2+prev2")

    def test_step_one_adding_a_decrypt_only_key_needs_no_confirmation(self):
        p = plan(steady(KEY_OLD, "cur1"), secret(["create"], None, KEY_NEW))
        self.assertEqual(guard.check(p, "", "t"), [])

    def test_retirement_without_confirmation_is_refused(self):
        errors = self.retire("")
        self.assertEqual(len(errors), 1)
        self.assertIn("is not set", errors[0])

    def test_retirement_with_confirmation_from_another_environment_is_refused(self):
        # dev's versions can never equal prod's: Key Vault versions are per vault.
        errors = self.retire("devcur+devprev")
        self.assertEqual(len(errors), 1)
        self.assertIn("does not match", errors[0])

    def test_stale_confirmation_from_an_earlier_rotation_is_refused(self):
        self.assertEqual(len(self.retire("cur1+prev1")), 1)

    def test_retirement_with_matching_confirmation_is_allowed(self):
        self.assertEqual(self.retire("cur2+prev2"), [])
        self.assertEqual(self.retire(" cur2+prev2\n"), [])

    def test_final_deletion_without_drained_version_is_refused(self):
        p = plan(steady(KEY_NEW, "cur2"), secret(["delete"], KEY_OLD, None, "prev2"))
        errors = guard.check(p, "cur2+prev2", "t")
        self.assertEqual(len(errors), 1)
        self.assertIn("PREVIOUS_DRAINED_VERSION", errors[0])

    def test_same_apply_detachment_and_deletion_is_refused(self):
        p = plan(
            steady(KEY_NEW, "cur2"),
            secret(["delete"], KEY_OLD, None, "prev2"),
            previous_env_attached=True,
        )
        errors = guard.check(p, "cur2+prev2", "t", "cur2+prev2")
        self.assertEqual(len(errors), 1)
        self.assertIn("still has or is removing", errors[0])

    def test_dropping_one_of_several_retired_keys_needs_confirmation(self):
        p = plan(steady(KEY_NEW, "cur2"), secret(["update"], f"{KEY_OLD},{KEY_OLDER}", KEY_OLD, "prev2"))
        self.assertEqual(len(guard.check(p, "", "t")), 1)
        self.assertEqual(guard.check(p, "cur2+prev2", "t"), [])

    def test_reordering_the_list_needs_no_confirmation(self):
        p = plan(steady(KEY_NEW, "cur2"), secret(["update"], f"{KEY_OLD},{KEY_OLDER}", f"{KEY_OLDER},{KEY_OLD}", "prev2"))
        self.assertEqual(guard.check(p, "", "t"), [])


class FailClosedOnUnreadableValues(unittest.TestCase):
    """A secret in state whose value the plan does not carry is refused, not read as absent."""

    def test_current_key_in_state_without_a_value_is_refused(self):
        change = {
            "actions": ["update"],
            "before": {"version": "v1", "value": None},
            "after": {"value": KEY_NEW, "version": None},
            "after_unknown": {"version": True},
        }
        errors = guard.check(plan(change), "", "t")
        self.assertEqual(len(errors), 1)
        self.assertIn("without a readable value", errors[0])

    def test_current_key_in_state_with_a_non_string_value_is_refused(self):
        change = {"actions": ["no-op"], "before": {"version": "v1", "value": 1}, "after": {"value": 1}, "after_unknown": {}}
        self.assertEqual(len(guard.check(plan(change), "", "t")), 1)

    def test_current_key_written_without_a_value_is_refused(self):
        change = {"actions": ["update"], "before": {"version": "v1", "value": KEY_OLD}, "after": {"version": None}, "after_unknown": {}}
        self.assertEqual(len(guard.check(plan(change), "", "t")), 1)

    def test_previous_keys_in_state_without_a_value_are_refused(self):
        # Without this, a dropped list would read as "nothing to retire" and skip rule 2.
        previous = {"actions": ["delete"], "before": {"version": "prev2"}, "after": None, "after_unknown": {}}
        errors = guard.check(plan(steady(KEY_NEW, "cur2"), previous), "", "t")
        self.assertEqual(len(errors), 1)
        self.assertIn("previous-keys list as stored", errors[0])

    def test_previous_keys_written_without_a_value_are_refused(self):
        previous = {"actions": ["update"], "before": {"version": "prev2", "value": KEY_OLD}, "after": {"value": None}, "after_unknown": {}}
        self.assertEqual(len(guard.check(plan(steady(KEY_NEW, "cur2"), previous), "", "t")), 1)


class CommandLine(unittest.TestCase):
    def run_script(self, p, confirmed=""):
        env = dict(
            os.environ,
            PLAN_LABEL="dev/workload",
            CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION=confirmed,
            CNA_CREDENTIAL_KEYRING_PREVIOUS_DRAINED_VERSION="cur2+prev2",
        )
        return subprocess.run(
            [sys.executable, str(SCRIPT)],
            input=json.dumps(p),
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_exit_status(self):
        self.assertEqual(self.run_script(plan(steady())).returncode, 0)
        self.assertEqual(self.run_script(plan(secret(["update"], KEY_OLD, KEY_NEW))).returncode, 1)

    def test_messages_never_contain_a_key_or_the_expected_version(self):
        cases = [
            plan(secret(["update"], KEY_OLD, KEY_NEW, "cur1")),
            plan(steady(KEY_NEW, "cur2"), secret(["delete"], KEY_OLD, None, "prev2")),
        ]
        for p in cases:
            result = self.run_script(p, "wrong")
            self.assertEqual(result.returncode, 1)
            output = result.stdout + result.stderr
            for forbidden in (KEY_OLD, KEY_NEW, "cur2+prev2"):
                self.assertNotIn(forbidden, output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
