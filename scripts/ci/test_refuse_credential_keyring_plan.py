"""Offline synthetic-plan tests for refuse_credential_keyring_plan.py (issue #140).

Each case builds the relevant secret, template and rollout changes in the
shape `terraform show -json` gives them, and asserts the verdict. The keys
are fixture strings, not real keys; the check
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
ROLLOUT_ID = "fixture-rollout"
STAGED_VERSION = "cur1+prev1"
WEB_REVISION = "web--fixture-staged"
API_REVISION = "api--fixture-staged"
SAAS_STAGE_PROOF = f"{STAGED_VERSION}+{WEB_REVISION}"
BYO_STAGE_PROOF = f"{SAAS_STAGE_PROOF}+{API_REVISION}"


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


def plan(current=None, previous=None):
    changes = []
    if current is not None:
        changes.append({"address": guard.CURRENT, "change": current})
    if previous is not None:
        changes.append({"address": guard.PREVIOUS, "change": previous})
    return {"resource_changes": changes}


def add_consumers(p, *, version, before_attached=True, after_attached=True,
                  before_rollout=None, after_rollout=None, ai_mode="byo-api", delete_secret=False,
                  legacy_api=True):
    # CORE #346 / AZURE #188: a planned (after) API template never reads the
    # cloud keyring. legacy_api models a deployed pre-#346 byo-api API template,
    # which still does; legacy_api=False models one already on the BYO keyring.
    # A byo-api API keeps the (unreferenced) cloud app secrets until
    # api_cloud_keyring_secrets_retired, so rule 4 lets its env go first.
    def template(address, attached, rollout, side):
        env = [{"name": "CNA_AI_MODE", "value": ai_mode}]
        secrets = []
        if address == guard.API and ai_mode == "byo-api" and not (side == "before" and legacy_api):
            secrets.extend(
                {"name": name, "key_vault_secret_id": f"https://fixture.test/secrets/cna-{name}/{v}"}
                for name, v in zip((guard.CURRENT_REF_NAME, guard.PREVIOUS_REF_NAME), version.split("+"))
            )
        if address != guard.API or (ai_mode == "byo-api" and side == "before" and legacy_api):
            env.extend([
                {"name": guard.VERSION_ENV, "value": version},
                {"name": guard.CURRENT_ENV, "secret_name": guard.CURRENT_REF_NAME},
            ])
            secrets.extend(
                {"name": name, "key_vault_secret_id": f"https://fixture.test/secrets/cna-{name}/{v}"}
                for name, v in zip((guard.CURRENT_REF_NAME, guard.PREVIOUS_REF_NAME), version.split("+"))
            )
            if attached:
                env.append({"name": guard.PREVIOUS_ENV, "secret_name": guard.PREVIOUS_REF_NAME})
            if rollout is not None:
                entry = {"name": guard.ROLLOUT_ENV}
                if rollout:
                    entry["value"] = rollout
                env.append(entry)
        return {"template": [{"container": [{"env": env}]}], "secret": secrets}

    for address in guard.CONSUMERS:
        before = template(address, before_attached, before_rollout, "before")
        if address in (guard.WEB, guard.API):
            before["latest_revision_name"] = WEB_REVISION if address == guard.WEB else API_REVISION
        after = template(address, after_attached, after_rollout, "after")
        if delete_secret:
            after["secret"] = [s for s in after["secret"] if s["name"] != guard.PREVIOUS_REF_NAME]
        if after_rollout == "" and address != guard.API:
            env = after["template"][0]["container"][0]["env"]
            mask = {"template": [{"container": [{"env": [{}] * (len(env) - 1) + [{"value": True}]}]}]}
        else:
            mask = {}
        p["resource_changes"].append({
            "address": address,
            "change": {
                "actions": ["update"], "before": before, "after": after, "after_unknown": mask,
            },
        })
    return p


def add_rollout(p, action, rollout_id=ROLLOUT_ID):
    marker = {"id": rollout_id, "input": "cur2+prev2"}
    p["resource_changes"].append({
        "address": guard.ROLLOUT,
        "change": {
            "actions": [action],
            "before": None if action == "create" else marker.copy(),
            "after": marker.copy() if action == "no-op" else {} if action == "create" else None,
            "after_unknown": {"id": True} if action == "create" else {},
        },
    })
    return p


def promotion(ai_mode="byo-api", **changes):
    p = plan(
        secret(["update"], KEY_OLD, KEY_NEW, "cur1"),
        secret(["update"], KEY_NEW, KEY_OLD, "prev1"),
    )
    return add_consumers(p, version=STAGED_VERSION, ai_mode=ai_mode, **changes)


def retirement(action, ai_mode="byo-api", rollout_id=ROLLOUT_ID, legacy_api=True):
    deleting = action == "delete"
    p = plan(
        steady(KEY_NEW, "cur2"),
        secret(["delete"] if deleting else ["no-op"], KEY_OLD, None if deleting else KEY_OLD, "prev2"),
    )
    return add_consumers(
        add_rollout(p, "no-op" if deleting else action, rollout_id), version="cur2+prev2", ai_mode=ai_mode,
        before_attached=action == "create", after_attached=False,
        before_rollout=None if action == "create" else rollout_id,
        after_rollout="" if action == "create" else rollout_id, delete_secret=deleting, legacy_api=legacy_api,
    )


def steady(key=KEY_OLD, version="cur1"):
    return secret(["no-op"], key, key, version)


class RuleOneCurrentKeyKept(unittest.TestCase):
    def test_greenfield_create_is_allowed(self):
        self.assertEqual(guard.check(plan(secret(["create"], None, KEY_OLD)), "", "t"), [])

    def test_steady_state_is_allowed(self):
        self.assertEqual(guard.check(plan(steady()), "", "t"), [])

    def test_api_mode_switch_waits_for_previous_key_secret_cleanup(self):
        for attached, still_configured in ((True, True), (False, True), (False, False)):
            with self.subTest(attached=attached, still_configured=still_configured):
                previous = secret(["no-op"], KEY_NEW, KEY_NEW, "prev1") if still_configured else None
                p = add_consumers(plan(steady(), previous), version=STAGED_VERSION, before_attached=attached)
                api = guard._find(p, guard.API)
                api["after"]["template"][0]["container"][0]["env"] = [{"name": "CNA_AI_MODE", "value": "saas"}]
                api["after"]["secret"] = []
                if still_configured:
                    self.assertIn("cannot switch to saas", guard.check(p, "", "t")[0])
                else:
                    api["before"]["secret"].pop()
                    self.assertEqual(guard.check(p, "", "t"), [])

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
        for ai_mode in ("byo-api", "saas"):
            with self.subTest(ai_mode=ai_mode):
                proof = BYO_STAGE_PROOF if ai_mode == "byo-api" else SAAS_STAGE_PROOF
                self.assertEqual(guard.check(promotion(ai_mode), "", "t", staged_version=proof), [])

    def test_promotion_requires_active_revision_confirmation(self):
        for staged in ("", STAGED_VERSION, f"wrong+prev1+{WEB_REVISION}+{API_REVISION}"):
            with self.subTest(staged=staged):
                errors = guard.check(promotion(), "", "t", staged_version=staged)
                self.assertIn("STAGE_CONFIRMED_VERSION", errors[0])
        self.assertEqual(guard.check(promotion(), "", "t", staged_version=f" {BYO_STAGE_PROOF}\n"), [])

    def test_promotion_rejects_replayed_proof_after_reattachment(self):
        for address, prior in ((guard.WEB, WEB_REVISION), (guard.API, API_REVISION)):
            with self.subTest(address=address):
                p = promotion()
                before = guard._find(p, address)["before"]
                before["latest_revision_name"] = f"{prior}-reattached"
                errors = guard.check(p, "", "t", staged_version=BYO_STAGE_PROOF)
                self.assertIn("STAGE_CONFIRMED_VERSION", errors[0])
                fresh = BYO_STAGE_PROOF.replace(prior, before["latest_revision_name"])
                self.assertEqual(guard.check(p, "", "t", staged_version=fresh), [])
                del before["latest_revision_name"]
                self.assertTrue(guard.check(p, "", "t", staged_version=fresh))

    def test_promotion_without_successful_staging_is_refused(self):
        for address in (guard.WEB, guard.API):
            with self.subTest(address=address):
                p = promotion()
                before = guard._find(p, address)["before"]
                env = before["template"][0]["container"][0]["env"]
                next(e for e in env if e["name"] == guard.VERSION_ENV)["value"] = "cur1+stale"
                self.assertIn("prior template", guard.check(p, "", "t", staged_version=BYO_STAGE_PROOF)[0])
        errors = guard.check(promotion(before_attached=False), "", "t", staged_version=BYO_STAGE_PROOF)
        self.assertIn("prior template", errors[0])

    def test_promotion_requires_prior_pinned_vault_secret(self):
        p = promotion()
        secrets = guard._find(p, guard.WEB)["before"]["secret"]
        secrets[-1]["key_vault_secret_id"] += "-stale"
        self.assertIn("does not pin", guard.check(p, "", "t", staged_version=BYO_STAGE_PROOF)[0])

    def test_promotion_refuses_if_a_planned_consumer_loses_outgoing_key(self):
        for address in guard.CONSUMERS:
            if address == guard.API:
                continue
            with self.subTest(address=address):
                p = promotion()
                guard._find(p, address)["after"]["template"][0]["container"][0]["env"].pop()
                self.assertIn("planned template", guard.check(p, "", "t", staged_version=BYO_STAGE_PROOF)[0])

    def test_planned_api_carrying_the_cloud_keyring_is_refused(self):
        # CORE #346 / AZURE #188: the planned API reads only the BYO keyring.
        for entry in (
            {"name": guard.CURRENT_ENV, "secret_name": guard.CURRENT_REF_NAME},
            {"name": guard.VERSION_ENV, "value": STAGED_VERSION},
        ):
            with self.subTest(entry=entry["name"]):
                p = promotion()
                guard._find(p, guard.API)["after"]["template"][0]["container"][0]["env"].append(entry)
                self.assertIn("planned template", guard.check(p, "", "t", staged_version=BYO_STAGE_PROOF)[0])
        p = promotion()
        guard._find(p, guard.API)["after"]["secret"].append({"name": guard.PREVIOUS_REF_NAME})
        self.assertIn("planned secrets", guard.check(p, "", "t", staged_version=BYO_STAGE_PROOF)[0])

    def test_byo_keyring_api_is_not_a_cloud_keyring_consumer(self):
        # A deployed API already on the BYO keyring is not staged, pinned or
        # named in the stage confirmation, exactly like a saas API.
        p = promotion(legacy_api=False)
        self.assertEqual(guard.check(p, "", "t", staged_version=SAAS_STAGE_PROOF), [])
        self.assertTrue(guard.check(p, "", "t", staged_version=BYO_STAGE_PROOF))
        for action in ("create", "delete"):
            with self.subTest(action=action):
                p = retirement(action, legacy_api=False)
                self.assertEqual(guard.check(p, "cur2+prev2", "t", f"cur2+prev2+{ROLLOUT_ID}"), [])

    def test_promotion_refuses_unknown_template_blocks(self):
        p = promotion()
        guard._find(p, guard.API)["after_unknown"] = {"template": [{"container": [{"env": True}]}]}
        self.assertTrue(guard.check(p, "", "t", staged_version=BYO_STAGE_PROOF))

    def test_promotion_refuses_missing_planned_app_secret(self):
        p = promotion()
        guard._find(p, guard.WEB)["after"]["secret"].pop()
        self.assertIn("planned secrets", guard.check(p, "", "t", staged_version=BYO_STAGE_PROOF)[0])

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
        self.assertEqual(
            guard.check(add_consumers(p, version=STAGED_VERSION), "", "t", staged_version=BYO_STAGE_PROOF),
            [],
        )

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
    def retire(self, confirmed):
        p = retirement("delete")
        return guard.check(p, confirmed, "t", f"cur2+prev2+{ROLLOUT_ID}")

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

    def test_dropping_one_of_several_retired_keys_needs_confirmation(self):
        p = plan(steady(KEY_NEW, "cur2"), secret(["update"], f"{KEY_OLD},{KEY_OLDER}", KEY_OLD, "prev2"))
        self.assertEqual(len(guard.check(p, "", "t")), 1)
        self.assertEqual(guard.check(p, "cur2+prev2", "t"), [])

    def test_reordering_the_list_needs_no_confirmation(self):
        p = plan(steady(KEY_NEW, "cur2"), secret(["update"], f"{KEY_OLD},{KEY_OLDER}", f"{KEY_OLDER},{KEY_OLD}", "prev2"))
        self.assertEqual(guard.check(p, "", "t"), [])


class DetachedRollout(unittest.TestCase):
    def test_first_detach_requires_reencryption_even_if_values_do_not_change(self):
        for ai_mode in ("byo-api", "saas"):
            with self.subTest(ai_mode=ai_mode):
                p = retirement("create", ai_mode)
                self.assertIn("is not set", guard.check(p, "", "t")[0])
                self.assertIn("does not match", guard.check(p, "cur2+stale", "t")[0])
                self.assertEqual(guard.check(p, "cur2+prev2", "t"), [])

    def test_detachment_and_reattachment_cannot_change_secrets(self):
        for action in ("create", "delete", "no-op"):
            for address in (guard.CURRENT, guard.PREVIOUS):
                with self.subTest(action=action, address=address):
                    p = retirement("no-op" if action == "delete" else action)
                    guard._find(p, guard.ROLLOUT)["actions"] = [action]
                    guard._find(p, address)["actions"] = ["update"]
                    self.assertIn("keep both Key Vault secrets unchanged", guard.check(p, "cur2+prev2", "t")[0])

    def test_detach_refuses_a_key_promotion_or_an_added_previous_key(self):
        p = add_rollout(promotion(), "create")
        self.assertIn("keep both Key Vault secrets unchanged", guard.check(p, "cur1+prev1", "t")[0])
        p = retirement("create")
        guard._find(p, guard.PREVIOUS).update(
            secret(["update"], KEY_OLD, f"{KEY_OLD},{KEY_OLDER}", "prev2"),
        )
        self.assertIn("keep both Key Vault secrets unchanged", guard.check(p, "cur2+prev2", "t")[0])

    def test_detached_state_is_stable(self):
        self.assertEqual(guard.check(retirement("no-op"), "", "t"), [])

    def test_detach_flag_without_valid_marker_is_refused(self):
        p = retirement("create")
        p["variables"] = {"credential_keyring_previous_detached": {"value": True}}
        p["resource_changes"] = [item for item in p["resource_changes"] if item["address"] != guard.ROLLOUT]
        self.assertIn("valid applied detached rollout marker", guard.check(p, "cur2+prev2", "t")[0])

    def test_partial_reattachment_must_finish_before_another_detach(self):
        p = retirement("no-op")
        p_attached = promotion()
        guard._find(p, guard.WEB)["before"] = guard._find(p_attached, guard.WEB)["before"]
        self.assertIn("prior template", guard.check(p, "cur2+prev2", "t")[0])

        guard._find(p, guard.ROLLOUT)["actions"] = ["delete"]
        guard._find(p, guard.ROLLOUT)["after"] = None
        for address in guard.CONSUMERS:
            guard._find(p, address)["after"] = guard._find(p_attached, address)["after"]
        self.assertEqual(guard.check(p, "", "t"), [])

    def test_delete_requires_current_rollout_confirmation(self):
        p = retirement("delete", ai_mode="saas", rollout_id="fixture-new-rollout")
        for stale in ("", "cur2+prev2", f"cur2+prev2+{ROLLOUT_ID}", "cur2+stale+fixture-new-rollout"):
            with self.subTest(stale=stale):
                self.assertIn("PREVIOUS_DRAINED_VERSION", guard.check(p, "cur2+prev2", "t", stale)[0])
        self.assertEqual(guard.check(p, "cur2+prev2", "t", "cur2+prev2+fixture-new-rollout"), [])

    def test_delete_requires_a_separate_applied_detachment(self):
        p = retirement("delete")
        p["resource_changes"] = [item for item in p["resource_changes"] if item["address"] != guard.ROLLOUT]
        errors = guard.check(p, "cur2+prev2", "t", f"cur2+prev2+{ROLLOUT_ID}")
        self.assertIn("valid applied detached rollout marker", errors[0])

    def test_first_delete_must_keep_rollout_marker(self):
        p = retirement("delete")
        guard._find(p, guard.ROLLOUT).update(actions=["delete"], after=None)
        errors = guard.check(p, "cur2+prev2", "t", f"cur2+prev2+{ROLLOUT_ID}")
        self.assertIn("reset it only in a separate deployment", errors[0])

    def test_delete_requires_all_prior_and_planned_templates(self):
        for address in guard.CONSUMERS:
            with self.subTest(address=address):
                p = retirement("delete")
                change = guard._find(p, address)
                prior = change["before"]["template"][0]["container"][0]["env"]
                prior.append({"name": guard.PREVIOUS_ENV, "secret_name": guard.PREVIOUS_REF_NAME})
                drained = f"cur2+prev2+{ROLLOUT_ID}"
                self.assertIn("prior template", guard.check(p, "cur2+prev2", "t", drained)[0])
                prior.pop()
                change["after"]["template"][0]["container"][0]["env"].append(
                    {"name": "ANOTHER_NAME", "secret_name": guard.PREVIOUS_REF_NAME},
                )
                self.assertTrue(guard.check(p, "cur2+prev2", "t", drained))

    def test_delete_requires_same_rollout_in_prior_job_templates(self):
        p = retirement("delete")
        change = guard._find(p, guard.CONSUMERS[-1])
        env = change["before"]["template"][0]["container"][0]["env"]
        next(e for e in env if e["name"] == guard.ROLLOUT_ENV)["value"] = "fixture-other-rollout"
        self.assertIn("prior template", guard.check(p, "cur2+prev2", "t", f"cur2+prev2+{ROLLOUT_ID}")[0])

    def test_delete_refuses_replacement_that_would_remove_previous_secret(self):
        p = plan(steady(KEY_NEW, "cur2"), secret(["delete", "create"], KEY_OLD, KEY_OLD, "prev2"))
        self.assertIn("replacing the previous-key secret", guard.check(p, "cur2+prev2", "t")[0])


class DeletionRetry(unittest.TestCase):
    @staticmethod
    def cleaned(side, *, keep_marker=True):
        env = side["template"][0]["container"][0]["env"]
        for entry in env:
            if entry["name"] == guard.VERSION_ENV:
                entry["value"] = "cur2+none"
        if not keep_marker:
            env[:] = [e for e in env if e["name"] != guard.ROLLOUT_ENV]
        side["secret"] = [s for s in side["secret"] if s["name"] != guard.PREVIOUS_REF_NAME]

    def retry(self, *, vault_deleted, reset=False):
        p = retirement("delete")
        if vault_deleted:
            p["resource_changes"] = [item for item in p["resource_changes"] if item["address"] != guard.PREVIOUS]
        for address in guard.CONSUMERS:
            change = guard._find(p, address)
            self.cleaned(change["after"], keep_marker=not reset)
            if address == guard.WEB or reset:
                self.cleaned(change["before"])
        if reset:
            guard._find(p, guard.ROLLOUT).update(actions=["delete"], after=None)
        return p

    def test_retry_after_web_cleanup_with_or_without_vault_secret(self):
        for vault_deleted in (False, True):
            with self.subTest(vault_deleted=vault_deleted):
                p = self.retry(vault_deleted=vault_deleted)
                self.assertEqual(guard.check(p, "cur2+prev2", "t", f"cur2+prev2+{ROLLOUT_ID}"), [])
                self.assertTrue(guard.check(p, "cur2+prev2", "t", "cur2+prev2+other-rollout"))
                self.assertTrue(guard.check(p, "", "t", f"cur2+prev2+{ROLLOUT_ID}"))

    def test_retry_refuses_previous_key_reference_even_after_vault_deletion(self):
        p = self.retry(vault_deleted=True)
        env = guard._find(p, guard.WEB)["before"]["template"][0]["container"][0]["env"]
        env.append({"name": guard.PREVIOUS_ENV, "secret_name": guard.PREVIOUS_REF_NAME})
        errors = guard.check(p, "cur2+prev2", "t", f"cur2+prev2+{ROLLOUT_ID}")
        self.assertIn("prior template", errors[0])

    def test_retry_refuses_changed_current_key_version(self):
        p = self.retry(vault_deleted=True)
        guard._find(p, guard.CURRENT)["before"]["version"] = "wrong-current"
        errors = guard.check(p, "cur2+prev2", "t", f"cur2+prev2+{ROLLOUT_ID}")
        self.assertIn("does not match the prior Key Vault versions", errors[0])

    def test_delete_refuses_if_previous_vault_version_changed_after_detach(self):
        p = self.retry(vault_deleted=False)
        guard._find(p, guard.PREVIOUS)["before"]["version"] = "wrong-prev"
        errors = guard.check(p, "cur2+wrong-prev", "t", f"cur2+wrong-prev+{ROLLOUT_ID}")
        self.assertIn("does not match the prior Key Vault versions", errors[0])

    def test_reset_waits_until_cleanup_is_complete(self):
        p = self.retry(vault_deleted=True, reset=True)
        prior_web = guard._find(p, guard.WEB)["before"]
        self.cleaned(prior_web, keep_marker=False)  # Partial reset; other consumers still carry it.
        self.assertEqual(guard.check(p, "cur2+prev2", "t", f"cur2+prev2+{ROLLOUT_ID}"), [])
        prior_web["secret"].append({"name": guard.PREVIOUS_REF_NAME})
        self.assertTrue(guard.check(p, "cur2+prev2", "t", f"cur2+prev2+{ROLLOUT_ID}"))

    def test_steady_state_after_completed_reset_needs_no_retirement_proof(self):
        p = self.retry(vault_deleted=True, reset=True)
        p["resource_changes"] = [item for item in p["resource_changes"] if item["address"] != guard.ROLLOUT]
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


class PrePlatformModeTransition(unittest.TestCase):
    def state(self, *, mode="byo-api", attached=True, configured=True):
        p = add_consumers(plan(steady()), version=STAGED_VERSION, ai_mode=mode, before_attached=attached)
        api = guard._find(p, guard.API)["before"]
        if not configured:
            api["secret"] = [s for s in api["secret"] if s["name"] != guard.PREVIOUS_REF_NAME]
        return {
            "format_version": "1.0",
            "values": {"root_module": {"child_modules": [{
                "resources": [
                    {"address": guard.API, "values": api},
                    {"address": guard.CURRENT, "values": {"value": KEY_OLD}},
                ],
            }]}},
        }

    def test_attached_or_detached_api_secret_blocks_platform_saas_switch(self):
        for attached, configured in ((True, True), (False, True), (True, False)):
            with self.subTest(attached=attached, configured=configured):
                errors = guard.check_platform_ai_mode(
                    self.state(attached=attached, configured=configured), "saas", "t", current_key=KEY_OLD,
                )
                self.assertIn("cannot switch to saas", errors[0])

    def test_cleanup_and_unchanged_modes_are_allowed(self):
        self.assertEqual(guard.check_platform_ai_mode(
            self.state(attached=False, configured=False), "saas", "t", current_key=KEY_OLD,
        ), [])
        self.assertEqual(guard.check_platform_ai_mode(self.state(), "byo-api", "t", current_key=""), [])
        for target in ("byo-api", "saas"):
            self.assertEqual(guard.check_platform_ai_mode(self.state(mode="saas"), target, "t", current_key=""), [])

    def test_platform_switch_requires_the_recorded_current_key(self):
        state = self.state(attached=False, configured=False)
        for candidate in ("", KEY_NEW):
            errors = guard.check_platform_ai_mode(state, "saas", "t", current_key=candidate)
            self.assertIn("does not match", errors[0])
            self.assertNotIn(KEY_NEW, errors[0])
            self.assertNotIn(KEY_OLD, errors[0])
        state["values"]["root_module"]["child_modules"][0]["resources"].pop()
        self.assertTrue(guard.check_platform_ai_mode(state, "saas", "t", current_key=KEY_OLD))

    def test_platform_switch_requires_a_separate_rollout_reset(self):
        state = self.state(attached=False, configured=False)
        self.assertIn("rollout reset", guard.check_platform_ai_mode(
            state, "saas", "t", current_key=KEY_OLD, detach_requested=True,
        )[0])
        state["values"]["root_module"]["resources"] = [{"address": guard.ROLLOUT, "values": {}}]
        self.assertIn("rollout reset", guard.check_platform_ai_mode(state, "saas", "t", current_key=KEY_OLD)[0])
        self.assertEqual(guard.check_platform_ai_mode(state, "byo-api", "t", current_key=KEY_OLD), [])

    def test_greenfield_backend_and_partial_workload_without_api_are_allowed(self):
        self.assertEqual(guard.check_platform_ai_mode({"format_version": "1.0"}, "saas", "t", current_key=""), [])
        state = self.state()
        state["values"]["root_module"]["child_modules"][0]["resources"] = []
        self.assertEqual(guard.check_platform_ai_mode(state, "saas", "t", current_key=""), [])

    def test_unreadable_or_ambiguous_state_fails_closed(self):
        for state in (None, {}, {"format_version": "1.0", "values": None}, {
            "format_version": "1.0", "resource_changes": [],
        }, {"format_version": "1.0", "values": {"root_module": {"child_modules": [None]}}}):
            with self.subTest(state=state):
                self.assertIn("unreadable", guard.check_platform_ai_mode(state, "saas", "t", current_key="")[0])
        state = self.state()
        module = state["values"]["root_module"]["child_modules"][0]
        module["resources"] *= 2
        self.assertIn("unreadable", guard.check_platform_ai_mode(state, "saas", "t", current_key="")[0])
        state = self.state(mode="unknown")
        self.assertIn("unreadable", guard.check_platform_ai_mode(state, "saas", "t", current_key="")[0])


class ByoKeyringRules(unittest.TestCase):
    """Rules 4 and 5 (AZURE #188): app secret removal ordering and BYO promotion staging."""

    BYO_KEY_OLD = "fixture-byo-old"
    BYO_KEY_NEW = "fixture-byo-new"
    BYO_REF = "byo-key-encryption-key"
    BYO_PREVIOUS_REF = "byo-key-encryption-keys-previous"

    BYO_STAGE_PROOF = f"bcur1+bprev1+{WEB_REVISION}+{API_REVISION}"

    def byo_plan(self, current, previous=None, *, version="bcur1+bprev1", attached=True, legacy_api=True):
        p = add_consumers(plan(steady(), steady(KEY_OLDER, "prev1")), version="cur1+prev1", legacy_api=legacy_api)
        p["resource_changes"].append({"address": guard.BYO_CURRENT, "change": current})
        if previous is not None:
            p["resource_changes"].append({"address": guard.BYO_PREVIOUS, "change": previous})
        refs = ((guard.BYO_CURRENT_ENV, self.BYO_REF), (guard.BYO_PREVIOUS_ENV, self.BYO_PREVIOUS_REF))
        # The re-encrypt jobs carry the web environment and secrets.
        for address in guard.CONSUMERS:
            change = guard._find(p, address)
            for side in ("before", "after"):
                env = change[side]["template"][0]["container"][0]["env"]
                env.append({"name": guard.BYO_VERSION_ENV, "value": version})
                for (name, ref), pinned in zip(refs, version.split("+")):
                    if ref == self.BYO_PREVIOUS_REF and previous is None:
                        continue
                    if attached or ref == self.BYO_REF:
                        env.append({"name": name, "secret_name": ref})
                    change[side]["secret"].append(
                        {"name": ref, "key_vault_secret_id": f"https://fixture.test/secrets/cna-{ref}/{pinned}"}
                    )
        return p

    def promote(self, **kwargs):
        return self.byo_plan(
            secret(["update"], self.BYO_KEY_OLD, self.BYO_KEY_NEW, "bcur1"),
            secret(["update"], self.BYO_KEY_NEW, self.BYO_KEY_OLD, "bprev1"),
            **kwargs,
        )

    def switch_to_saas(self):
        p = self.byo_plan(
            secret(["delete"], self.BYO_KEY_OLD, None, "bcur1"),
            secret(["delete"], self.BYO_KEY_NEW, None, "bprev1"),
            legacy_api=False,
        )
        # The API's cloud app secrets were retired first (api_cloud_keyring_secrets_retired).
        api = guard._find(p, guard.API)
        for side in ("before", "after"):
            api[side]["secret"] = [s for s in api[side]["secret"] if s["name"] in guard.BYO_REF_NAMES]
        for address in guard.CONSUMERS:
            after = guard._find(p, address)["after"]
            after["template"][0]["container"][0]["env"] = [{"name": "CNA_AI_MODE", "value": "saas"}]
            after["secret"] = [s for s in after["secret"] if s["name"] not in guard.BYO_REF_NAMES]
        return p

    def test_steady_byo_keyring_is_allowed(self):
        p = self.byo_plan(steady(self.BYO_KEY_OLD, "bcur1"))
        self.assertEqual(guard.check(p, "", "t"), [])

    def test_first_byo_key_create_is_allowed(self):
        p = self.byo_plan(secret(["create"], None, self.BYO_KEY_OLD))
        self.assertEqual(guard.check(p, "", "t"), [])

    def test_staged_byo_promotion_with_confirmation_is_allowed(self):
        self.assertEqual(guard.check(self.promote(), "", "t", byo_staged_version=self.BYO_STAGE_PROOF), [])

    def test_byo_promotion_without_confirmation_is_refused(self):
        # A bare vault version survives a detach and reattach; it no longer confirms.
        for staged in ("", "bcur1+wrong", "bcur1+bprev1", f"bcur1+bprev1+{WEB_REVISION}+api--older"):
            with self.subTest(staged=staged):
                errors = guard.check(self.promote(), "", "t", byo_staged_version=staged)
                self.assertIn("CNA_BYO_KEYRING_STAGE_CONFIRMED_VERSION", errors[0])

    def test_unstaged_byo_promotion_is_refused(self):
        p = self.byo_plan(
            secret(["update"], self.BYO_KEY_OLD, self.BYO_KEY_NEW, "bcur1"),
            secret(["update"], "fixture-byo-other", self.BYO_KEY_OLD, "bprev1"),
        )
        errors = guard.check(p, "", "t", byo_staged_version=self.BYO_STAGE_PROOF)
        self.assertIn("not in the deployed CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS", errors[0])

    def test_byo_promotion_needs_both_apps_on_the_staged_keyring(self):
        for address in (guard.WEB, guard.API):
            with self.subTest(address=address):
                p = self.promote()
                env = guard._find(p, address)["before"]["template"][0]["container"][0]["env"]
                next(e for e in env if e["name"] == guard.BYO_VERSION_ENV)["value"] = "bcur0+bprev0"
                errors = guard.check(p, "", "t", byo_staged_version=self.BYO_STAGE_PROOF)
                self.assertIn("does not run the staged BYO keyring", errors[0])

    def test_byo_promotion_needs_both_deployed_keys_attached_and_pinned(self):
        errors = guard.check(self.promote(attached=False), "", "t", byo_staged_version=self.BYO_STAGE_PROOF)
        self.assertIn("does not run the staged BYO keyring", errors[0])
        for address in (guard.WEB, guard.API):
            with self.subTest(address=address):
                p = self.promote()
                for entry in guard._find(p, address)["before"]["secret"]:
                    if entry["name"] == self.BYO_PREVIOUS_REF:
                        entry["key_vault_secret_id"] = entry["key_vault_secret_id"].replace("bprev1", "bprev0")
                errors = guard.check(p, "", "t", byo_staged_version=self.BYO_STAGE_PROOF)
                self.assertIn("does not run the staged BYO keyring", errors[0])

    def test_byo_promotion_must_keep_both_planned_keys_attached(self):
        for address in (guard.WEB, guard.API):
            with self.subTest(address=address):
                p = self.promote()
                env = guard._find(p, address)["after"]["template"][0]["container"][0]["env"]
                env[:] = [e for e in env if e["name"] != guard.BYO_PREVIOUS_ENV]
                errors = guard.check(p, "", "t", byo_staged_version=self.BYO_STAGE_PROOF)
                self.assertIn("drops a BYO key reference", errors[0])

    def test_byo_promotion_must_keep_the_outgoing_key(self):
        for previous in (
            secret(["update"], self.BYO_KEY_NEW, "fixture-byo-other", "bprev1"),
            secret(["delete"], self.BYO_KEY_NEW, None, "bprev1"),
        ):
            with self.subTest(actions=previous["actions"]):
                p = self.promote()
                guard._find(p, guard.BYO_PREVIOUS).update(previous)
                errors = guard.check(p, "", "t", byo_staged_version=self.BYO_STAGE_PROOF)
                self.assertIn("without keeping the outgoing key", errors[0])
                self.assertNotIn(self.BYO_KEY_OLD, errors[0])

    def test_unprepared_byo_to_saas_switch_is_refused(self):
        errors = guard.check(self.switch_to_saas(), "", "t")
        self.assertIn("CNA_BYO_KEYRING_SAAS_SWITCH_CONFIRMED", errors[0])
        stale = guard.check(self.switch_to_saas(), "", "t", byo_saas_switch_confirmed=f"web--older+{API_REVISION}")
        self.assertIn("CNA_BYO_KEYRING_SAAS_SWITCH_CONFIRMED", stale[0])

    def test_confirmed_byo_to_saas_switch_is_allowed(self):
        confirmed = f" {WEB_REVISION}+{API_REVISION}+jobs-drained\n"
        self.assertEqual(guard.check(self.switch_to_saas(), "", "t", byo_saas_switch_confirmed=confirmed), [])
        # The re-encrypt jobs hold BYO secrets too; their drainage is part of the confirmation.
        apps_only = f"{WEB_REVISION}+{API_REVISION}"
        self.assertIn("CNA_BYO_KEYRING_SAAS_SWITCH_CONFIRMED", guard.check(
            self.switch_to_saas(), "", "t", byo_saas_switch_confirmed=apps_only)[0])

    def test_byo_switch_with_an_unknown_deployed_mode_is_refused(self):
        for address in (guard.API, guard.CONSUMERS[2]):
            with self.subTest(address=address):
                p = self.switch_to_saas()
                env = guard._find(p, address)["before"]["template"][0]["container"][0]["env"]
                env[:] = [e for e in env if e["name"] != "CNA_AI_MODE"]
                errors = guard.check(
                    p, "", "t", byo_saas_switch_confirmed=f"{WEB_REVISION}+{API_REVISION}+jobs-drained")
                self.assertTrue(errors)
                self.assertIn("CNA_AI_MODE", errors[0])

    def test_removing_a_keyring_secret_with_an_unreadable_mode_is_refused(self):
        for side in ("before", "after"):
            with self.subTest(side=side):
                p = self.byo_plan(steady(self.BYO_KEY_OLD, "bcur1"))
                web = guard._find(p, guard.WEB)
                env = web[side]["template"][0]["container"][0]["env"]
                env[:] = [e for e in env if e["name"] != "CNA_AI_MODE"]
                errors = guard.check(p, "", "t")
                self.assertTrue(errors)
                self.assertIn("CNA_AI_MODE", errors[0])

    def detach_byo_previous(self, *, delete_secret=True):
        p = self.byo_plan(
            steady(self.BYO_KEY_OLD, "bcur1"),
            secret(["delete"], self.BYO_KEY_NEW, None, "bprev1") if delete_secret
            else steady(self.BYO_KEY_NEW, "bprev1"),
            attached=False,
        )
        for address in guard.CONSUMERS:
            after = guard._find(p, address)["after"]
            after["secret"] = [s for s in after["secret"] if s["name"] != self.BYO_PREVIOUS_REF]
        return p

    def test_deleting_the_retired_byo_keys_requires_a_drained_confirmation(self):
        drained = f"{WEB_REVISION}+{API_REVISION}+jobs-drained"
        for delete_secret in (True, False):
            with self.subTest(delete_secret=delete_secret):
                for stale in ("", f"web--older+{API_REVISION}+jobs-drained", f"{WEB_REVISION}+{API_REVISION}"):
                    errors = guard.check(self.detach_byo_previous(delete_secret=delete_secret), "", "t",
                                         byo_previous_drained=stale)
                    self.assertIn("CNA_BYO_KEYRING_PREVIOUS_DRAINED_CONFIRMED", errors[0])
                self.assertEqual(guard.check(self.detach_byo_previous(delete_secret=delete_secret), "", "t",
                                             byo_previous_drained=f" {drained}\n"), [])

    def test_unprepared_byo_to_saas_switch_is_refused_before_the_platform_apply(self):
        p = self.byo_plan(steady(self.BYO_KEY_OLD, "bcur1"))
        resources = [{"address": a, "values": guard._find(p, a)["before"]} for a in (guard.WEB, guard.API)]
        api = resources[1]["values"]
        api["secret"] = [s for s in api["secret"] if s["name"] not in (guard.CURRENT_REF_NAME, guard.PREVIOUS_REF_NAME)]
        env = api["template"][0]["container"][0]["env"]
        env[:] = [e for e in env if e["name"] not in (guard.CURRENT_ENV, guard.PREVIOUS_ENV, guard.VERSION_ENV)]
        resources.append({"address": guard.CURRENT, "values": {"value": KEY_OLD}})
        state = {"format_version": "1.0", "values": {"root_module": {"child_modules": [{"resources": resources}]}}}
        errors = guard.check_platform_ai_mode(state, "saas", "t", current_key=KEY_OLD)
        self.assertIn("CNA_BYO_KEYRING_SAAS_SWITCH_CONFIRMED", errors[0])
        self.assertEqual(guard.check_platform_ai_mode(
            state, "saas", "t", current_key=KEY_OLD, byo_saas_switch_confirmed=f"{WEB_REVISION}+{API_REVISION}",
        ), [])
        self.assertEqual(guard.check_platform_ai_mode(state, "byo-api", "t", current_key=KEY_OLD), [])

    def test_byo_web_without_api_is_still_guarded_before_the_platform_apply(self):
        # A partial apply can leave a BYO web without an api.
        p = self.byo_plan(steady(self.BYO_KEY_OLD, "bcur1"))
        resources = [{"address": guard.WEB, "values": guard._find(p, guard.WEB)["before"]}]
        state = {"format_version": "1.0", "values": {"root_module": {"resources": resources}}}
        errors = guard.check_platform_ai_mode(state, "saas", "t", current_key=KEY_OLD)
        self.assertIn("CNA_BYO_KEYRING_SAAS_SWITCH_CONFIRMED", errors[0])
        self.assertEqual(guard.check_platform_ai_mode(
            state, "saas", "t", current_key=KEY_OLD, byo_saas_switch_confirmed=WEB_REVISION,
        ), [])

    def test_unreadable_templates_or_secrets_fail_closed(self):
        cases = {
            "unknown planned secrets": lambda c: c.setdefault("after_unknown", {}).update(secret=True),
            "malformed deployed secrets": lambda c: c["before"].update({"secret": 0}),
            "unknown planned template": lambda c: c.setdefault("after_unknown", {}).update(template=True),
        }
        for name, mutate in cases.items():
            with self.subTest(case=name):
                p = self.byo_plan(steady(self.BYO_KEY_OLD, "bcur1"))
                mutate(guard._find(p, guard.WEB))
                errors = guard.check(p, "", "t")
                self.assertTrue(errors)
                self.assertIn("unreadable", errors[0])

    def test_unknown_byo_key_is_refused(self):
        p = self.byo_plan(secret(["update"], self.BYO_KEY_OLD, None, "bcur1", after_unknown=True))
        self.assertIn("unknown", guard.check(p, "", "t")[0])

    def test_removing_a_referenced_byo_secret_is_refused(self):
        p = self.byo_plan(steady(self.BYO_KEY_OLD, "bcur1"))
        api = guard._find(p, guard.API)
        api["after"]["secret"] = [s for s in api["after"]["secret"] if s["name"] != self.BYO_REF]
        self.assertIn("still references", guard.check(p, "", "t")[0])

    def test_removing_a_referenced_byo_secret_from_a_reencrypt_job_is_refused(self):
        for job in guard.CONSUMERS[2:]:
            with self.subTest(job=job):
                p = self.byo_plan(steady(self.BYO_KEY_OLD, "bcur1"))
                change = guard._find(p, job)
                change["after"]["secret"] = [s for s in change["after"]["secret"] if s["name"] != self.BYO_REF]
                errors = guard.check(p, "", "t")
                self.assertIn("still references", errors[0])
                self.assertIn(job, errors[0])

    def test_removing_an_unreferenced_secret_is_allowed(self):
        # Staged API cloud-secret retirement: the env vars left first.
        p = add_consumers(plan(steady(), steady(KEY_OLDER, "prev1")), version="cur1+prev1", legacy_api=False)
        guard._find(p, guard.API)["after"]["secret"] = []
        self.assertEqual(guard.check(p, "", "t"), [])

    def test_removing_cloud_secrets_with_their_env_in_one_apply_is_refused(self):
        p = add_consumers(plan(steady(), steady(KEY_OLDER, "prev1")), version="cur1+prev1")
        guard._find(p, guard.API)["after"]["secret"] = []
        self.assertIn("still references", guard.check(p, "", "t")[0])


class CommandLine(unittest.TestCase):
    def run_script(self, p, confirmed="", staged="", platform_mode=None, current_key=KEY_OLD):
        env = dict(
            os.environ,
            PLAN_LABEL="dev/workload",
            CNA_CREDENTIAL_KEYRING_STAGE_CONFIRMED_VERSION=staged,
            CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION=confirmed,
            CNA_CREDENTIAL_KEYRING_PREVIOUS_DRAINED_VERSION="cur2+prev2",
            CREDENTIAL_ENCRYPTION_KEY=current_key,
            TF_VAR_credential_keyring_previous_detached="false",
        )
        command = [sys.executable, str(SCRIPT)]
        if platform_mode is not None:
            command.extend(["--platform-ai-mode", platform_mode])
        return subprocess.run(
            command,
            input=json.dumps(p),
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_exit_status(self):
        self.assertEqual(self.run_script(plan(steady())).returncode, 0)
        self.assertEqual(self.run_script(plan(secret(["update"], KEY_OLD, KEY_NEW))).returncode, 1)

    def test_stage_confirmation_is_read_from_environment(self):
        result = self.run_script(promotion())
        self.assertEqual(result.returncode, 1)
        self.assertIn("STAGE_CONFIRMED_VERSION", result.stderr)
        self.assertNotIn(STAGED_VERSION, result.stderr)
        self.assertEqual(self.run_script(promotion(), staged=BYO_STAGE_PROOF).returncode, 0)

    def test_platform_preflight_refuses_before_mutation_without_printing_state(self):
        state = PrePlatformModeTransition().state()
        result = self.run_script(state, platform_mode="saas")
        self.assertEqual(result.returncode, 1)
        self.assertIn("cannot switch to saas", result.stderr)
        self.assertNotIn(KEY_OLD, result.stdout + result.stderr)
        self.assertNotIn(STAGED_VERSION, result.stdout + result.stderr)
        self.assertEqual(self.run_script(state, platform_mode="byo-api").returncode, 0)
        self.assertEqual(self.run_script({"format_version": "1.0"}, platform_mode="saas").returncode, 0)
        clean = PrePlatformModeTransition().state(attached=False, configured=False)
        result = self.run_script(clean, platform_mode="saas", current_key=KEY_NEW)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn(KEY_NEW, result.stdout + result.stderr)
        self.assertEqual(self.run_script(clean, platform_mode="saas").returncode, 0)

    def test_messages_never_contain_a_key_or_the_expected_version(self):
        cases = [
            (plan(secret(["update"], KEY_OLD, KEY_NEW, "cur1")), ""),
            (retirement("delete"), "wrong"),
            (retirement("delete"), "cur2+prev2"),
        ]
        for p, confirmed in cases:
            result = self.run_script(p, confirmed)
            self.assertEqual(result.returncode, 1)
            output = result.stdout + result.stderr
            for forbidden in (KEY_OLD, KEY_NEW, "cur2+prev2", ROLLOUT_ID):
                self.assertNotIn(forbidden, output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
