"""
Refuse a workload plan that would lose a credential encryption key (issue #140).

210-deploy runs this on each saved workload plan right before `terraform apply`,
beside refuse_destructive_plan.py. The current key
(module.runtime.azurerm_key_vault_secret.credential_encryption_key) and the
retired, decrypt-only keys
(module.runtime.azurerm_key_vault_secret.credential_encryption_keys_previous[0])
are both managed from GitHub secrets, so a wrong secret edit is a wrong Key
Vault write. Terraform's own preconditions cover what can be checked inside the
configuration; this check covers what can only be seen in the plan, because it
compares the state Terraform refreshed from the vault (`before`) with what the
apply would leave (`after`):

Rule 1 - a current key is never dropped. When the plan changes or deletes the
  current key that exists in the vault, the outgoing key must be in the
  previous-keys list the apply leaves behind. This closes the cases the
  Terraform guards cannot see: the first #140 deploy on an existing environment
  (no fingerprint recorded yet) with a GitHub secret out of sync with the vault,
  and a single deploy that empties the previous-keys list and changes the
  current key. Also require the incoming key to be staged in the deployed
  web template (and in a deployed pre-CORE #346 byo-api API template, the
  only kind of API template that still reads the cloud keyring) and the
  planned consumers to keep the outgoing key. Require an environment-scoped
  confirmation of the staged versions and the latest revision names of those
  templates after older, unstaged revisions have been drained. A planned API
  template never carries the cloud keyring (AZURE #188).
  A first deploy, where the secret is created, is allowed.

Rule 2 - a retired key is only dropped or detached after re-encryption. When
  the plan removes a key from the list (other than the key being promoted)
  or first detaches the list from its consumers, the environment variable
  CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION must equal the keyring version
  the apply is replacing: "<current-key version>+<previous-keys version>", which
  is the CNA_CREDENTIAL_KEYRING_VERSION the re-encrypt jobs ran under. 210 reads
  it from the GitHub variable of the deployment environment (`dev`, or `hub` for
  prod). Key Vault versions are per vault, so a confirmation recorded for one
  environment can never satisfy another, and a confirmation left over from an
  earlier rotation never matches a later one.

Rule 3 - deletion must follow detachment and drainage. The previous-key
  secret stays in place during detachment. Deletion requires prior app/job
  templates with the same detached rollout ID and a drain confirmation
  "<current version>+<previous version>+<detached rollout ID>". Keep the
  marker and its original versions through deletion and cleanup retries.
  Reattaching the list or finishing retirement removes the marker.

Rule 4 - a keyring secret leaves an app only after its template stops using it
  (AZURE #188). For cna-web and cna-api, with the AI mode unchanged, a cloud or
  BYO keyring secret the plan removes from the app must not be referenced by
  the deployed (before) template: drop the env var in one apply (detach, or
  the first byo-api apply for cna-api) and the secret in a later one. The
  re-encrypt jobs are held to the same rule, and a deployed or planned
  template whose CNA_AI_MODE cannot be read is refused rather than treated as
  a mode change.

Rule 5 - a BYO key is promoted only after it was staged (AZURE #188). When
  the plan changes the BYO current key
  (module.runtime.azurerm_key_vault_secret.byo_key_encryption_key[0]), the
  incoming key must already be in the deployed retired BYO list, both deployed
  templates must run that staged keyring (CNA_BYO_KEYRING_VERSION
  "<current version>+<retired version>"), and CNA_BYO_KEYRING_STAGE_CONFIRMED_VERSION
  must equal "<that version>+<latest web revision>+<latest api revision>",
  recorded after older revisions were drained (a vault version survives a
  detach and reattach; a revision name does not). The deployed web and api
  must reference and pin both BYO keys, the planned ones must keep both
  attached, and the planned retired list must keep the outgoing key.

Rule 6 - byo-api -> saas keeps no BYO secret a running revision references
  (AZURE #188). The switch removes the BYO keyring secrets from web and api in
  the same apply that changes their templates, so the deployed revisions that
  reference them lose them. It is refused, both before the platform apply and
  on the workload plan, unless CNA_BYO_KEYRING_SAAS_SWITCH_CONFIRMED equals the
  "+"-joined latest revision names of the deployed apps that reference them
  (web first), followed by "+jobs-drained" when a re-encrypt job references
  them too, set after the owner exported or re-encrypted the BYO data and no
  re-encrypt job execution is running. A deployed web, api or job that holds
  a BYO secret with an unreadable CNA_AI_MODE is refused.

Rule 7 - the retired BYO list is deleted only after drainage (AZURE #188).
  Detaching CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS changes only the latest
  templates; older active revisions and running re-encrypt job executions can
  still reference the secret. A byo-api plan that deletes the retired BYO list
  (or removes its secret from any app or job) is refused unless
  CNA_BYO_KEYRING_PREVIOUS_DRAINED_CONFIRMED equals
  "<latest web revision>+<latest api revision>+jobs-drained", set after older
  revisions are deactivated and no re-encrypt job execution is running. A
  revision name changes with every rollout, so a stale confirmation fails.

Fail closed: a plan that records either secret (in state or in the result)
without a string value, or with an unknown value, is refused rather than read as
"no key", which would let either rule pass vacuously.

Nothing printed here contains a key: the plan JSON holds the sensitive values,
and only their comparison results are reported. The expected version is not
printed either, so the confirmation has to come from the re-encrypt evidence.

Usage:
  terraform show -json tfplan | python3 refuse_credential_keyring_plan.py
  terraform show -json | python3 refuse_credential_keyring_plan.py --platform-ai-mode saas
  python3 refuse_credential_keyring_plan.py plan.json

Environment:
  PLAN_LABEL                                     optional name for messages.
  CNA_CREDENTIAL_KEYRING_STAGE_CONFIRMED_VERSION   optional; see rule 1.
  CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION  optional; see rule 2.
  CNA_CREDENTIAL_KEYRING_PREVIOUS_DRAINED_VERSION  optional; see rule 3.
  CNA_BYO_KEYRING_STAGE_CONFIRMED_VERSION          optional; see rule 5.
  CNA_BYO_KEYRING_SAAS_SWITCH_CONFIRMED            optional; see rule 6.
  CNA_BYO_KEYRING_PREVIOUS_DRAINED_CONFIRMED       optional; see rule 7.

Exit status 0 when the plan keeps every key it must keep, 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass

CURRENT = "module.runtime.azurerm_key_vault_secret.credential_encryption_key"
PREVIOUS = "module.runtime.azurerm_key_vault_secret.credential_encryption_keys_previous[0]"
ROLLOUT = "terraform_data.credential_keyring_detached_rollout[0]"
API = "module.compute.azurerm_container_app.api"
WEB = "module.compute.azurerm_container_app.web"
CONSUMERS = (
    WEB,
    API,
    'module.compute.azurerm_container_app_job.credential_reencrypt["dry_run"]',
    'module.compute.azurerm_container_app_job.credential_reencrypt["apply"]',
)
JOBS = CONSUMERS[2:]
JOBS_DRAINED = "jobs-drained"
CURRENT_ENV = "CREDENTIAL_ENCRYPTION_KEY"
PREVIOUS_ENV = "CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS"
VERSION_ENV = "CNA_CREDENTIAL_KEYRING_VERSION"
ROLLOUT_ENV = "CNA_CREDENTIAL_KEYRING_DETACHED_ROLLOUT_ID"
CURRENT_REF_NAME = "credential-encryption-key"
PREVIOUS_REF_NAME = "credential-encryption-keys-previous"
RUNBOOK = "See the README credential-key rotation runbook."
BYO_CURRENT = "module.runtime.azurerm_key_vault_secret.byo_key_encryption_key[0]"
BYO_PREVIOUS = "module.runtime.azurerm_key_vault_secret.byo_key_encryption_keys_previous[0]"
BYO_VERSION_ENV = "CNA_BYO_KEYRING_VERSION"
BYO_CURRENT_ENV = "CNA_BYO_KEY_ENCRYPTION_KEY"
BYO_PREVIOUS_ENV = "CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS"
BYO_CURRENT_REF_NAME = "byo-key-encryption-key"
BYO_PREVIOUS_REF_NAME = "byo-key-encryption-keys-previous"
BYO_REF_NAMES = (BYO_CURRENT_REF_NAME, BYO_PREVIOUS_REF_NAME)
KEYRING_REF_NAMES = (CURRENT_REF_NAME, PREVIOUS_REF_NAME, *BYO_REF_NAMES)
BYO_RUNBOOK = "See the README BYO keyring runbook."


def _find(plan: dict, address: str) -> dict | None:
    for change in plan.get("resource_changes") or []:
        if change.get("address") == address and not change.get("deposed"):
            return change.get("change") or {}
    return None


def _value(side: dict | None) -> str | None:
    if not isinstance(side, dict):
        return None
    value = side.get("value")
    return value if isinstance(value, str) else None


def _malformed(side: object) -> bool:
    """True when a plan side describes an existing object without a string value.

    A side that is null is a create (`before`) or a delete (`after`). A side that
    is an object stands for a secret in state or in the result, and must carry its
    value as a string; anything else is a plan this check cannot read, and the
    check fails closed rather than treating the key as absent.
    """
    return isinstance(side, dict) and not isinstance(side.get("value"), str)


def _unknown(change: dict | None, attribute: str) -> bool:
    if not change:
        return False
    after_unknown = change.get("after_unknown")
    return isinstance(after_unknown, dict) and bool(after_unknown.get(attribute))


def _keys(value: str | None) -> set[str]:
    if not value:
        return set()
    return {key.strip() for key in value.split(",") if key.strip()}


def _after_value(change: dict | None) -> str | None:
    """The value the apply leaves: none for a pure delete, else the planned value."""
    if change is None:
        return None
    actions = set(change.get("actions") or [])
    if "delete" in actions and "create" not in actions:
        return None
    return _value(change.get("after"))


def _named_blocks(blocks: object) -> dict | None:
    if not isinstance(blocks, list):
        return None
    result = {}
    for block in blocks:
        name = block.get("name") if isinstance(block, dict) else None
        if not isinstance(name, str) or not name or name in result:
            return None
        result[name] = block
    return result


def _template_env(change: dict, side: str) -> dict | None:
    # Terraform emits known blocks alongside a parallel mask. Read the actual
    # container env list, not arbitrary name fields elsewhere in the plan.
    node = change.get(side)
    mask = change.get("after_unknown") if side == "after" else {}
    for attr in ("template", "container"):
        blocks = node.get(attr) if isinstance(node, dict) else None
        if not isinstance(blocks, list) or len(blocks) != 1:
            return None
        node = blocks[0]
        mask = mask.get(attr) if isinstance(mask, dict) else None
        if mask is True:
            return None
        mask = mask[0] if isinstance(mask, list) and len(mask) == 1 else {}
    if not isinstance(node, dict):
        return None
    mask = mask.get("env") if isinstance(mask, dict) else None
    if mask is True or (isinstance(mask, list) and any(
        entry is True or isinstance(entry, dict) and (entry.get("name") or entry.get("secret_name"))
        for entry in mask
    )):
        return None
    return _named_blocks(node.get("env"))


def _plain(env: dict, name: str) -> str | None:
    entry = env.get(name, {})
    value = entry.get("value")
    return value if isinstance(value, str) and value and not entry.get("secret_name") else None


def _prior_version(change: dict | None) -> str | None:
    version = ((change or {}).get("before") or {}).get("version")
    return version if isinstance(version, str) and version else None


def _version(current: dict, previous: dict | None) -> str | None:
    current_version, previous_version = _prior_version(current), _prior_version(previous)
    return f"{current_version}+{previous_version}" if current_version and previous_version else None


def _api_reads_cloud_keys(change: dict) -> bool:
    """True when the deployed (before) API template is a cloud keyring consumer.

    Before CORE #346 the API read the cloud keyring in byo-api mode. Since then it
    reads only the independent BYO keyring (AZURE #188), so it is a consumer only
    while a template from before that change is still deployed; a planned (after)
    API template is never one.
    """
    env = _template_env(change, "before") or {}
    return _plain(env, "CNA_AI_MODE") == "byo-api" and CURRENT_ENV in env


def _stage_confirmation(plan: dict, version: str) -> str | None:
    parts = [version]
    for address in (WEB, API):
        change = _find(plan, address) or {}
        if address == API and not _api_reads_cloud_keys(change):
            continue
        revision = (change.get("before") or {}).get("latest_revision_name")
        if not isinstance(revision, str) or not revision or "+" in revision:
            return None
        parts.append(revision)
    return "+".join(parts)


def _api_mode_change_errors(plan: dict, label: str) -> list[str]:
    api = _find(plan, API) or {}
    before_env = _template_env(api, "before") or {}
    after_env = _template_env(api, "after") or {}
    if _plain(before_env, "CNA_AI_MODE") != "byo-api" or _plain(after_env, "CNA_AI_MODE") != "saas":
        return []
    before_secrets = _named_blocks(api["before"].get("secret"))
    if before_secrets is None or PREVIOUS_REF_NAME in before_secrets or any(
        entry.get("secret_name") == PREVIOUS_REF_NAME for entry in before_env.values()
    ):
        return [
            f"{label}: the API cannot switch to saas while its prior revisions may still reference the "
            f"previous-key secret. Finish approved retirement before switching modes. Nothing is applied. {RUNBOOK}"
        ]
    return []


def _invalid_state(label: str) -> str:
    return f"{label}: workload state is unreadable; refusing the platform mode change. Nothing is applied. {RUNBOOK}"


def _collect_tracked(root: dict) -> dict | None:
    pending = [root]
    tracked = {API: [], WEB: [], CURRENT: [], ROLLOUT: [], **{job: [] for job in JOBS}}
    while pending:
        module = pending.pop()
        resources = module.get("resources", []) if isinstance(module, dict) else None
        children = module.get("child_modules", []) if isinstance(module, dict) else None
        if not isinstance(resources, list) or not isinstance(children, list):
            return None
        for resource in resources:
            if not isinstance(resource, dict) or not isinstance(resource.get("address"), str):
                return None
            tracked.get(resource["address"], []).append(resource.get("values"))
        pending.extend(children)
    return tracked


def _state_resources(state: object) -> dict | None:
    """The tracked resources of committed workload state; None when it cannot be read."""
    if not isinstance(state, dict) or not isinstance(state.get("format_version"), str):
        return None
    if "values" not in state:
        # `terraform show -json` on a new backend emits only format_version.
        return _collect_tracked({}) if set(state) <= {"format_version", "terraform_version"} else None
    values = state["values"]
    root = values.get("root_module") if isinstance(values, dict) else None
    tracked = _collect_tracked(root) if isinstance(root, dict) else None
    if tracked is None or any(
        len(tracked[address]) > 1 or not all(isinstance(item, dict) for item in tracked[address])
        for address in (API, WEB, *JOBS)
    ):
        return None
    return tracked


def check_platform_ai_mode(
    state: dict, target: str, label: str, *, current_key: str, detach_requested: bool = False,
) -> list[str]:
    """Check committed workload state before platform egress can change."""
    tracked = _state_resources(state)
    if tracked is None:
        return [_invalid_state(label)]
    if not tracked[API]:
        return []
    before_env = _template_env({"before": tracked[API][0]}, "before")
    before_mode = _plain(before_env or {}, "CNA_AI_MODE")
    if before_mode not in ("byo-api", "saas"):
        return [_invalid_state(label)]
    if before_mode != "byo-api" or target != "saas":
        return []
    return _api_saas_switch_errors(tracked, before_env, label, current_key, detach_requested)


def _api_saas_switch_errors(
    tracked: dict, before_env: dict, label: str, current_key: str, detach_requested: bool,
) -> list[str]:
    transition = {
        "resource_changes": [{
            "address": API,
            "change": {
                "before": tracked[API][0],
                "after": {"template": [{"container": [{"env": [{"name": "CNA_AI_MODE", "value": "saas"}]}]}]},
            },
        }],
    }
    if errors := _api_mode_change_errors(transition, label):
        return errors
    if tracked[ROLLOUT] or detach_requested or ROLLOUT_ENV in before_env:
        return [
            f"{label}: finish the detached keyring rollout reset in a separate BYO deployment "
            f"before switching to saas. Nothing is applied. {RUNBOOK}"
        ]
    keys = tracked[CURRENT]
    if len(keys) != 1 or not current_key or _value(keys[0]) != current_key:
        return [
            f"{label}: the proposed current key is missing or does not match the recorded workload key. "
            f"Resolve key alignment before switching to saas. Nothing is applied. {RUNBOOK}"
        ]
    return []


def check_platform_byo(state: dict, target: str, label: str, confirmed: str) -> list[str]:
    """Rule 6 before the platform apply; run it before check_platform_ai_mode."""
    if target != "saas":
        return []
    tracked = _state_resources(state)
    if tracked is None:
        return [_invalid_state(label)]
    # A partial apply can leave a BYO web without an api, and its secrets go in
    # the same workload apply.
    apps = {address: tracked[address][0] for address in CONSUMERS if tracked[address]}
    return _byo_saas_switch_errors(apps, label, confirmed)


def _pinned_before(change: dict, version: str, *, cleanup: bool = False) -> bool:
    secrets = _named_blocks(change["before"].get("secret"))
    if secrets is None:
        return False
    for name, pinned_version in zip((CURRENT_REF_NAME, PREVIOUS_REF_NAME), version.split("+")):
        if name == PREVIOUS_REF_NAME:
            if pinned_version == "none":
                return name not in secrets
            if cleanup and name not in secrets:
                # This consumer may have removed its app-level secret during
                # an interrupted deletion, without touching its rollout tag.
                return True
        uri = secrets.get(name, {}).get("key_vault_secret_id")
        if not isinstance(uri, str) or not uri.endswith(f"/secrets/cna-{name}/{pinned_version}"):
            return False
    return True


def _consumer_state(
    change: dict, side: str, uses_keys: bool, attached: bool, *,
    versions: tuple[str, ...] = (), rollout_id: str | None = None,
    starting_detach: bool = False, resetting: bool = False,
) -> bool:
    env = _template_env(change, side)
    if env is None:
        return False
    prev_ref = any(entry.get("secret_name") == PREVIOUS_REF_NAME for entry in env.values())
    if not uses_keys:
        return not prev_ref and not {CURRENT_ENV, PREVIOUS_ENV, VERSION_ENV, ROLLOUT_ENV}.intersection(env)
    if env.get(CURRENT_ENV, {}).get("secret_name") != CURRENT_REF_NAME:
        return False
    if VERSION_ENV not in env or env[VERSION_ENV].get("secret_name"):
        return False
    if attached:
        if env.get(PREVIOUS_ENV, {}).get("secret_name") != PREVIOUS_REF_NAME:
            return False
    elif PREVIOUS_ENV in env or prev_ref:
        return False
    if versions and _plain(env, VERSION_ENV) not in versions:
        return False
    if starting_detach:
        # A new terraform_data ID is assigned at apply. We only require its
        # template slot now, and compare the actual values on the next plan.
        return ROLLOUT_ENV in env and not env[ROLLOUT_ENV].get("secret_name")
    if rollout_id is not None and not (resetting and ROLLOUT_ENV not in env):
        return _plain(env, ROLLOUT_ENV) == rollout_id
    return ROLLOUT_ENV not in env


def _planned_secrets_match(address: str, change: dict, phase: str, keeps_previous: bool) -> bool:
    planned = _named_blocks((change.get("after") or {}).get("secret"))
    if planned is None:
        return False
    # A deployed API may still hold the cloud secrets (unreferenced) until the
    # apply that drops them (AZURE #199: every apply from that release on); it
    # never may once deleted.
    api_may_hold = address == API and phase not in ("deletion", "reset") and PREVIOUS_REF_NAME in planned
    return api_may_hold or (PREVIOUS_REF_NAME in planned) == keeps_previous


def _check_consumers(
    plan: dict, label: str, phase: str, version: str, rollout_id: str | None = None,
) -> list[str]:
    versions = (version, f"{version.split('+', 1)[0]}+none") if phase == "deletion" else (version,)
    for address in CONSUMERS:
        change = _find(plan, address) or {}
        uses_keys = after_uses_keys = True
        if address == API:
            before_mode = _plain(_template_env(change, "before") or {}, "CNA_AI_MODE")
            after_mode = _plain(_template_env(change, "after") or {}, "CNA_AI_MODE")
            if before_mode not in ("byo-api", "saas") or before_mode != after_mode:
                return [f"{label}: the API mode is missing, unknown or changing during {phase}. Nothing is applied. {RUNBOOK}"]
            # CORE #346: the planned API never reads the cloud keyring; a
            # deployed pre-#346 byo-api template still must prove its keys.
            uses_keys = _api_reads_cloud_keys(change)
            after_uses_keys = False
        if phase != "reattachment" and not (phase == "promotion" and address not in (WEB, API)):
            before_attached = phase in ("promotion", "detachment")
            if not _consumer_state(
                change, "before", uses_keys, before_attached,
                versions=versions, rollout_id=rollout_id, resetting=phase == "reset",
            ):
                recovery = {
                    "promotion": "Finish staging before retrying.",
                    "deletion": "Verify the detached templates; leave the detach switch set.",
                    "reset": "Finish deletion cleanup with the detach switch set before resetting.",
                }.get(phase, "Reattach an interrupted detach before retrying.")
                return [
                    f"{label}: prior template for {address} does not prove the expected keyring or detached rollout "
                    f"for {phase}. {recovery} Nothing is applied. {RUNBOOK}"
                ]
            if uses_keys and not _pinned_before(change, version, cleanup=phase == "deletion"):
                return [f"{label}: {address} does not pin the expected prior Key Vault versions for {phase}. Nothing is applied. {RUNBOOK}"]
        if not _planned_secrets_match(address, change, phase, after_uses_keys and phase not in ("deletion", "reset")):
            return [f"{label}: planned secrets for {address} do not match {phase}. Nothing is applied. {RUNBOOK}"]
        if not _consumer_state(
            change, "after", after_uses_keys, phase in ("promotion", "reattachment"),
            rollout_id=rollout_id if phase in ("detached deployment", "deletion") else None,
            starting_detach=phase == "detachment",
        ):
            return [f"{label}: planned template for {address} has incorrect or unknown keyring references for {phase}. Nothing is applied. {RUNBOOK}"]
    return []


def _secret_removal_errors(plan: dict, label: str) -> list[str]:
    """Rule 4: a keyring secret leaves an app or job only after its template stops using it."""
    # The re-encrypt jobs carry the web environment and the full Key Vault
    # secret list, so they hold the BYO secrets exactly as web does.
    for address in CONSUMERS:
        if errors := _secret_removal_errors_for(address, _find(plan, address), label):
            return errors
    return []


def _holds_keyring_secrets(change: dict | None) -> bool:
    if not change or not isinstance(change.get("before"), dict) or not isinstance(change.get("after"), dict):
        return False
    before_secrets = _named_blocks(change["before"].get("secret", []))
    return before_secrets is None or any(name in before_secrets for name in KEYRING_REF_NAMES)


def _secret_removal_errors_for(address: str, change: dict | None, label: str) -> list[str]:
    if not _holds_keyring_secrets(change):
        return []
    before_secrets = _named_blocks(change["before"].get("secret", []))
    after_unknown = (change.get("after_unknown") or {}).get("secret") is True
    after_secrets = None if after_unknown else _named_blocks(change["after"].get("secret", []))
    before_env = _template_env(change, "before")
    after_env = _template_env(change, "after")
    if any(part is None for part in (before_secrets, after_secrets, before_env, after_env)):
        # Fail closed: without both secret lists and both templates the plan
        # cannot show that a removed keyring secret is no longer referenced.
        return [
            f"{label}: the deployed or planned secrets or template of {address} are unreadable while it holds "
            f"keyring secrets; refusing. Nothing is applied. {BYO_RUNBOOK}"
        ]
    before_mode = _plain(before_env, "CNA_AI_MODE")
    after_mode = _plain(after_env, "CNA_AI_MODE")
    if before_mode is None or after_mode is None:
        return [
            f"{label}: the deployed or planned CNA_AI_MODE of {address} is unreadable while it holds keyring "
            f"secrets, so a removed secret cannot be shown unused; refusing. Nothing is applied. {BYO_RUNBOOK}"
        ]
    if before_mode != after_mode:
        # A mode switch: rule 6 owns byo-api -> saas.
        return []
    referenced = {entry.get("secret_name") for entry in before_env.values()}
    removed = sorted(name for name in KEYRING_REF_NAMES if name in before_secrets and name not in after_secrets and name in referenced)
    return [
        f"{label}: this plan removes the keyring secret(s) {', '.join(removed)} from {address} while its "
        "deployed template still references them. Remove the environment variable in one apply (detach, or "
        "for cna-api, deploy the release before AZURE #199 first) and the secret in a later one. "
        f"Nothing is applied. {BYO_RUNBOOK}"
    ] if removed else []


def _byo_promotion_errors(plan: dict, label: str, staged_version: str) -> list[str]:
    """Rule 5: the BYO current key changes only after the incoming key was staged."""
    current = _find(plan, BYO_CURRENT)
    if current is None:
        return []
    previous = _find(plan, BYO_PREVIOUS)
    errors = _byo_key_errors(current, previous, label)
    if errors is not None:
        return errors
    version = _version(current, previous)
    if version is None:
        return [f"{label}: the staged BYO Key Vault versions are missing; cannot verify promotion. Nothing is applied. {BYO_RUNBOOK}"]
    return _first(
        lambda: _byo_rollout_errors(plan, label, version),
        lambda: _byo_stage_errors(plan, label, version, staged_version),
    )


def _byo_key_errors(current: dict, previous: dict | None, label: str) -> list[str] | None:
    """The BYO key errors of a promotion: [] when nothing is promoted, None when the keys allow it."""
    if _malformed(current.get("before")) or (previous is not None and _malformed(previous.get("before"))):
        return [f"{label}: the BYO keyring in Key Vault is recorded without a readable value. Nothing is applied. {BYO_RUNBOOK}"]
    before = _value(current.get("before"))
    actions = set(current.get("actions") or [])
    if before is None or ("delete" in actions and "create" not in actions):
        # Created (first byo-api deploy), or removed with the mode (README).
        return []
    if _unknown(current, "value") or _malformed(current.get("after")):
        return [f"{label}: the BYO key this apply writes is unknown. Nothing is applied. {BYO_RUNBOOK}"]
    after = _value(current.get("after"))
    return [] if after == before else _byo_staging_errors(before, after, previous, label)


def _byo_staging_errors(before: str, after: str | None, previous: dict | None, label: str) -> list[str] | None:
    if after not in _keys(_value((previous or {}).get("before"))):
        return [
            f"{label}: this plan promotes a BYO key that is not in the deployed CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS. "
            f"Stage it there while the current BYO key stays unchanged first. Nothing is applied. {BYO_RUNBOOK}"
        ]
    if (previous is not None and _malformed(previous.get("after"))) or _unknown(previous, "value"):
        return [f"{label}: the retired BYO keys this apply writes are unknown. Nothing is applied. {BYO_RUNBOOK}"]
    if before not in _keys(_after_value(previous)):
        return [
            f"{label}: this plan promotes a BYO key without keeping the outgoing key in "
            f"CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS, so existing rows would become unreadable. "
            f"Nothing is applied. {BYO_RUNBOOK}"
        ]
    return None


def _byo_rollout_errors(plan: dict, label: str, version: str) -> list[str]:
    for address in (WEB, API):
        change = _find(plan, address) or {}
        env = _template_env(change, "before") or {}
        if _plain(env, BYO_VERSION_ENV) != version or not _byo_pinned_before(change, version):
            return [
                f"{label}: the deployed {address} does not run the staged BYO keyring with both BYO keys attached and "
                f"pinned. Deploy the staged keyring (CNA_BYO_KEYRING_PREVIOUS_DETACHED unset) and let both apps roll "
                f"onto it before promoting. Nothing is applied. {BYO_RUNBOOK}"
            ]
        if not _byo_attached(change, "after"):
            return [
                f"{label}: the planned {address} drops a BYO key reference during promotion; keep both attached "
                f"(CNA_BYO_KEYRING_PREVIOUS_DETACHED unset) until the re-encryption is verified. "
                f"Nothing is applied. {BYO_RUNBOOK}"
            ]
    return []


def _byo_stage_errors(plan: dict, label: str, version: str, staged_version: str) -> list[str]:
    expected = _byo_stage_confirmation(plan, version)
    if expected is not None and staged_version.strip() == expected:
        return []
    return [
        f"{label}: BYO promotion requires CNA_BYO_KEYRING_STAGE_CONFIRMED_VERSION to match the staged BYO keyring "
        f"and the latest web and api revision names, after verifying both apps run it and older revisions are "
        f"drained. Nothing is applied. {BYO_RUNBOOK}"
    ]


def _byo_attached(change: dict, side: str) -> bool:
    """Both BYO keys are referenced by the template and present as app secrets."""
    env = _template_env(change, side)
    secrets = _named_blocks((change.get(side) or {}).get("secret"))
    if env is None or secrets is None:
        return False
    return all(
        env.get(name, {}).get("secret_name") == ref and ref in secrets
        for name, ref in ((BYO_CURRENT_ENV, BYO_CURRENT_REF_NAME), (BYO_PREVIOUS_ENV, BYO_PREVIOUS_REF_NAME))
    )


def _byo_pinned_before(change: dict, version: str) -> bool:
    if not _byo_attached(change, "before"):
        return False
    secrets = _named_blocks(change["before"].get("secret")) or {}
    for name, pinned_version in zip(BYO_REF_NAMES, version.split("+")):
        uri = secrets[name].get("key_vault_secret_id")
        if not isinstance(uri, str) or not uri.endswith(f"/secrets/cna-{name}/{pinned_version}"):
            return False
    return True


def _byo_stage_confirmation(plan: dict, version: str) -> str | None:
    # Vault versions survive a detach and reattach; the revision names do not,
    # so an old confirmation cannot vouch for a newer, possibly detached, rollout.
    parts = [version]
    for address in (WEB, API):
        revision = ((_find(plan, address) or {}).get("before") or {}).get("latest_revision_name")
        if not isinstance(revision, str) or not revision or "+" in revision:
            return None
        parts.append(revision)
    return "+".join(parts)


def _byo_referencing_revisions(apps: dict) -> list[str] | None:
    """Latest revision names of the deployed apps whose templates reference a BYO secret.

    A re-encrypt job has no revision name; when one references a BYO secret the
    list ends with JOBS_DRAINED, which the owner sets only after its executions
    are drained. None when a referencing template or revision name cannot be read.
    """
    revisions = []
    jobs_reference = False
    for address in CONSUMERS:
        deployed = apps.get(address)
        if deployed is None:
            continue
        env = _template_env({"before": deployed}, "before")
        if env is None:
            return None
        if not any(entry.get("secret_name") in BYO_REF_NAMES for entry in env.values()):
            continue
        if address in JOBS:
            jobs_reference = True
            continue
        revision = deployed.get("latest_revision_name")
        if not isinstance(revision, str) or not revision or "+" in revision:
            return None
        revisions.append(revision)
    return [*revisions, JOBS_DRAINED] if jobs_reference else revisions


def _byo_saas_switch_errors(apps: dict, label: str, confirmed: str) -> list[str]:
    """Rule 6: byo-api -> saas removes the BYO secrets the deployed revisions still reference."""
    revisions = _byo_referencing_revisions(apps)
    if revisions is None:
        return [f"{label}: the deployed web or api template is unreadable; refusing the byo-api -> saas switch. Nothing is applied. {BYO_RUNBOOK}"]
    if revisions and confirmed.strip() != "+".join(revisions):
        return [
            f"{label}: switching byo-api -> saas removes the BYO keyring secrets that the deployed web and api "
            "revisions and re-encrypt jobs still reference. Scale them down or accept their failure, drain the "
            "re-encrypt job executions, export or re-encrypt the BYO data first, then set "
            f"CNA_BYO_KEYRING_SAAS_SWITCH_CONFIRMED to those revision names (+{JOBS_DRAINED} when a job holds them). "
            f"Nothing is applied. {BYO_RUNBOOK}"
        ]
    return []


def _byo_mode_switch_errors(plan: dict, label: str, confirmed: str) -> list[str]:
    apps = {}
    for address in CONSUMERS:
        change = _find(plan, address)
        if not change or not isinstance(change.get("before"), dict):
            continue
        switching = _byo_switching(address, change, label)
        if isinstance(switching, list):
            return switching
        if switching:
            apps[address] = change["before"]
    return _byo_saas_switch_errors(apps, label, confirmed) if apps else []


def _byo_switching(address: str, change: dict, label: str) -> bool | list[str]:
    """Whether a deployed consumer takes part in a byo-api -> saas switch, or why that cannot be ruled out."""
    before_env = _template_env(change, "before")
    before_secrets = _named_blocks(change["before"].get("secret", []))
    holds_byo = before_secrets is None or any(name in before_secrets for name in BYO_REF_NAMES)
    if before_env is None:
        # _byo_saas_switch_errors refuses an unreadable deployed template.
        return holds_byo
    before_mode = _plain(before_env, "CNA_AI_MODE")
    if before_mode != "byo-api":
        unknown_mode = before_mode != "saas"
        return [
            f"{label}: the deployed {address} holds BYO keyring secrets but its CNA_AI_MODE is missing or "
            f"unknown, so a byo-api -> saas switch cannot be ruled out; refusing. Nothing is applied. {BYO_RUNBOOK}"
        ] if unknown_mode and holds_byo else False
    after_env = _template_env(change, "after")
    if after_env is None:
        return [
            f"{label}: the planned template of byo-api {address} is unreadable, so a byo-api -> saas switch "
            f"cannot be ruled out; refusing. Nothing is applied. {BYO_RUNBOOK}"
        ]
    return _plain(after_env, "CNA_AI_MODE") != "byo-api"


def _byo_previous_deletion_errors(plan: dict, label: str, confirmed: str) -> list[str]:
    """Rule 7: the retired BYO list leaves the vault only after its readers are drained."""
    previous = _find(plan, BYO_PREVIOUS)
    deleting = previous is not None and "delete" in (previous.get("actions") or [])
    for address in CONSUMERS:
        change = _find(plan, address) or {}
        before_secrets = _named_blocks((change.get("before") or {}).get("secret"))
        after_secrets = _named_blocks((change.get("after") or {}).get("secret"))
        if before_secrets and BYO_PREVIOUS_REF_NAME in before_secrets and (
            after_secrets is None or BYO_PREVIOUS_REF_NAME not in after_secrets
        ):
            deleting = True
    if not deleting:
        return []
    planned_modes = set()
    for address in (WEB, API):
        change = _find(plan, address) or {}
        if change.get("after") is not None:
            planned_modes.add(_plain(_template_env(change, "after") or {}, "CNA_AI_MODE"))
    if planned_modes == {"saas"}:
        # byo-api -> saas (rule 6) or a teardown; rule 6 owns the switch.
        return []
    parts = []
    for address in (WEB, API):
        revision = ((_find(plan, address) or {}).get("before") or {}).get("latest_revision_name")
        if not isinstance(revision, str) or not revision or "+" in revision:
            return [
                f"{label}: deleting the retired BYO keys needs the deployed web and api revision names, which the "
                f"plan does not carry; refusing. Nothing is applied. {BYO_RUNBOOK}"
            ]
        parts.append(revision)
    if confirmed.strip() != "+".join([*parts, JOBS_DRAINED]):
        return [
            f"{label}: this plan deletes the retired BYO keys (CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS), which older "
            "active revisions or running re-encrypt job executions may still read. After the detached apply, "
            "deactivate older web and api revisions and wait for every re-encrypt job execution to finish, then set "
            f"CNA_BYO_KEYRING_PREVIOUS_DRAINED_CONFIRMED to the latest web and api revision names followed by "
            f"+{JOBS_DRAINED}. Nothing is applied. {BYO_RUNBOOK}"
        ]
    return []


def _retirement_rollout_errors(
    plan: dict, current: dict, previous: dict | None, confirmed_version: str, drained_version: str, label: str,
) -> list[str]:
    rollout = _find(plan, ROLLOUT) or {}
    actions = rollout.get("actions")
    prior = rollout.get("before") or {}
    rollout_id = prior.get("id")
    original_version = prior.get("input")
    version = _version(current, previous)
    previous_actions = (previous or {}).get("actions") or []
    deleting = previous_actions == ["delete"]
    previous_absent = previous is None
    if "delete" in previous_actions and not deleting:
        return [f"{label}: replacing the previous-key secret would delete it without staged retirement. Nothing is applied. {RUNBOOK}"]
    detached = (plan.get("variables") or {}).get("credential_keyring_previous_detached", {}).get("value")
    if not actions and not deleting and detached is not True:
        return []
    if current.get("actions") != ["no-op"] or (not previous_absent and previous_actions not in (["no-op"], ["delete"])):
        return [f"{label}: keep both Key Vault secrets unchanged when detaching or reattaching; deletion may remove only the previous secret. Nothing is applied. {RUNBOOK}"]
    if actions == ["create"] and previous_actions == ["no-op"]:
        if errors := _rule_two(label, version, confirmed_version):
            return errors
        return _check_consumers(plan, label, "detachment", version)
    if actions not in (["no-op"], ["delete"]) or not isinstance(rollout_id, str) or not rollout_id:
        return [f"{label}: the plan does not contain a valid applied detached rollout marker. Nothing is applied. {RUNBOOK}"]
    current_version = _prior_version(current)
    recorded = original_version.split("+") if isinstance(original_version, str) else []
    if (
        len(recorded) != 2 or not all(recorded) or recorded[1] == "none"
        or current_version != recorded[0] or (not previous_absent and version != original_version)
    ):
        return [f"{label}: the detached rollout does not match the prior Key Vault versions. Nothing is applied. {RUNBOOK}"]
    if deleting or previous_absent:
        if deleting and actions != ["no-op"]:
            return [
                f"{label}: retain the applied detached rollout marker through deletion and cleanup; "
                f"reset it only in a separate deployment. Nothing is applied. {RUNBOOK}"
            ]
        if errors := _rule_two(label, original_version, confirmed_version):
            return errors
        if drained_version.strip() != f"{original_version}+{rollout_id}":
            return [
                f"{label}: deleting the final previous-key secret requires CNA_CREDENTIAL_KEYRING_PREVIOUS_DRAINED_VERSION "
                f"for the current detached rollout, after revisions are deactivated and job executions drained. Nothing is applied. {RUNBOOK}"
            ]
        if actions == ["delete"]:
            return _check_consumers(plan, label, "reset", f"{current_version}+none", rollout_id)
        return _check_consumers(plan, label, "deletion", original_version, rollout_id)
    if actions == ["no-op"]:
        return _check_consumers(plan, label, "detached deployment", version, rollout_id)
    return _check_consumers(plan, label, "reattachment", version)


def _unreadable(current: dict, previous: dict | None, current_after_unknown: bool, previous_after_unknown: bool) -> list[str]:
    # Fail closed on a secret that exists but whose value the plan does not
    # carry: reading it as "no key" would let rule 1 or rule 2 pass vacuously.
    unreadable = []
    if _malformed(current.get("before")):
        unreadable.append("the current key as stored in Key Vault")
    if previous is not None and _malformed(previous.get("before")):
        unreadable.append("the previous-keys list as stored in Key Vault")
    # A pure delete has a null `after`, which is not malformed.
    if not current_after_unknown and _malformed(current.get("after")):
        unreadable.append("the current key this apply writes")
    if previous is not None and not previous_after_unknown and _malformed(previous.get("after")):
        unreadable.append("the previous-keys list this apply writes")
    return unreadable


def _rule_one(
    label: str, current_before: str | None, current_after: str | None, previous_before: set[str], previous_after: set[str]
) -> list[str]:
    """The outgoing current key is kept as a retired key."""
    if current_before is None or current_before == current_after:
        return []
    if current_after is not None and current_before in previous_after:
        if current_after in previous_before:
            return []
        return [
            f"{label}: this plan promotes a credential key that was not staged as decrypt-only. "
            "Deploy it in CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS while the current key stays unchanged "
            f"before promoting it. Nothing is applied. {RUNBOOK}"
        ]
    return [
        f"{label}: this plan replaces or removes the credential key currently stored in Key Vault "
        "(cna-credential-encryption-key) without keeping it in CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS. "
        "Either CNA_CREDENTIAL_ENCRYPTION_KEY is out of sync with the vault for this environment, or the "
        "previous-keys list was emptied in the same deploy that changes the current key. Applying would make "
        f"stored credentials unreadable. Nothing is applied. {RUNBOOK}"
    ]


def _rule_two(label: str, version: str | None, confirmed_version: str) -> list[str]:
    """A retired key leaves the consumers or the list only after re-encryption."""
    if not version:
        return [
            f"{label}: this plan retires a credential key but the keyring version it replaces is not "
            f"recorded in the plan, so the retirement cannot be confirmed. Nothing is applied. {RUNBOOK}"
        ]
    if confirmed_version.strip() == version:
        return []
    state = "is not set" if not confirmed_version.strip() else "does not match the keyring version this apply replaces"
    return [
        f"{label}: this plan detaches or removes a retired key, but "
        f"CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION {state}. Set that variable on this environment "
        "to the CNA_CREDENTIAL_KEYRING_VERSION the re-encrypt jobs ran under, and only after a dry run in "
        f"this environment exited 0 with stale=0 and failed=0. Nothing is applied. {RUNBOOK}"
    ]


def _first(*checks) -> list[str]:
    """The errors of the first check that reports any, evaluated lazily in order."""
    for run in checks:
        if errors := run():
            return errors
    return []


def check(
    plan: dict, confirmed_version: str, label: str, drained_version: str = "", staged_version: str = "",
) -> list[str]:
    """Rules 1 to 4: the cloud keyring, and keyring secrets leaving an app or job."""
    return (
        _cloud_keyring_errors(plan, confirmed_version, label, drained_version, staged_version)
        or _secret_removal_errors(plan, label)
    )


@dataclass(frozen=True)
class ByoConfirmations:
    staged_version: str = ""
    saas_switch_confirmed: str = ""
    previous_drained: str = ""


def check_byo(plan: dict, label: str, confirmations: ByoConfirmations) -> list[str]:
    """Rules 5 to 7: the BYO keyring; run it after check."""
    return _first(
        lambda: _byo_mode_switch_errors(plan, label, confirmations.saas_switch_confirmed),
        lambda: _byo_promotion_errors(plan, label, confirmations.staged_version),
        lambda: _byo_previous_deletion_errors(plan, label, confirmations.previous_drained),
    )


def _cloud_keyring_errors(
    plan: dict, confirmed_version: str, label: str, drained_version: str, staged_version: str,
) -> list[str]:
    current = _find(plan, CURRENT)
    previous = _find(plan, PREVIOUS)
    if current is None:
        # The workload configuration always declares the current key; a plan
        # without it is not a plan this check understands.
        return [f"{label}: the plan has no {CURRENT}; refusing rather than guessing."]
    if errors := _cloud_value_errors(current, previous, label):
        return errors
    current_before = _value(current.get("before"))
    current_after = _after_value(current)
    # The previous-keys list as it is now and as the apply leaves it.
    previous_before = _keys(_value((previous or {}).get("before")))
    previous_after = _keys(_after_value(previous))
    version = _version(current, previous)
    dropped = previous_before - previous_after - ({current_after} if current_after else set())
    return _first(
        lambda: _rule_one(label, current_before, current_after, previous_before, previous_after),
        lambda: _rule_two(label, version, confirmed_version) if dropped else [],
        lambda: _api_mode_change_errors(plan, label),
        lambda: _retirement_rollout_errors(plan, current, previous, confirmed_version, drained_version, label),
        lambda: _cloud_promotion_errors(plan, label, current, version, staged_version),
    )


def _cloud_value_errors(current: dict, previous: dict | None, label: str) -> list[str]:
    current_after_unknown = _unknown(current, "value")
    previous_after_unknown = _unknown(previous, "value")
    unreadable = _unreadable(current, previous, current_after_unknown, previous_after_unknown)
    if unreadable:
        return [
            f"{label}: the plan records " + " and ".join(unreadable) + " without a readable value, so it cannot be "
            f"checked for a lost key. Refusing rather than treating the key as absent. Nothing is applied. {RUNBOOK}"
        ]
    if current_after_unknown or previous_after_unknown:
        return [
            f"{label}: a credential key value is unknown at plan time, so the plan cannot be checked "
            f"for a lost key. Credential keys come only from GitHub secrets and are always known. {RUNBOOK}"
        ]
    return []


def _cloud_promotion_errors(
    plan: dict, label: str, current: dict, version: str | None, staged_version: str,
) -> list[str]:
    current_before = _value(current.get("before"))
    if current_before is None or _after_value(current) == current_before:
        return []
    if version is None:
        return [f"{label}: the staged Key Vault versions are missing; cannot verify promotion. Nothing is applied. {RUNBOOK}"]
    expected = _stage_confirmation(plan, version)
    if expected is None or staged_version.strip() != expected:
        return [
            f"{label}: promotion requires CNA_CREDENTIAL_KEYRING_STAGE_CONFIRMED_VERSION to match the staged "
            "keyring and latest required app revisions, after verifying they are active and draining older revisions. "
            f"Nothing is applied. {RUNBOOK}"
        ]
    return _check_consumers(plan, label, "promotion", version)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan_file", nargs="?")
    parser.add_argument("--platform-ai-mode", choices=("saas", "byo-api"))
    args = parser.parse_args()
    label = os.environ.get("PLAN_LABEL", "workload plan")
    confirmed = os.environ.get("CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION", "")
    drained = os.environ.get("CNA_CREDENTIAL_KEYRING_PREVIOUS_DRAINED_VERSION", "")
    staged = os.environ.get("CNA_CREDENTIAL_KEYRING_STAGE_CONFIRMED_VERSION", "")
    byo_staged = os.environ.get("CNA_BYO_KEYRING_STAGE_CONFIRMED_VERSION", "")
    byo_switch = os.environ.get("CNA_BYO_KEYRING_SAAS_SWITCH_CONFIRMED", "")
    byo_drained = os.environ.get("CNA_BYO_KEYRING_PREVIOUS_DRAINED_CONFIRMED", "")

    if args.plan_file:
        with open(args.plan_file, encoding="utf-8") as f:
            plan = json.load(f)
    else:
        plan = json.load(sys.stdin)

    if args.platform_ai_mode:
        errors = check_platform_byo(plan, args.platform_ai_mode, label, byo_switch) or check_platform_ai_mode(
            plan, args.platform_ai_mode, label,
            current_key=os.environ.get(CURRENT_ENV, ""),
            detach_requested=os.environ.get("TF_VAR_credential_keyring_previous_detached", "false") != "false",
        )
    else:
        errors = check(plan, confirmed, label, drained, staged) or check_byo(
            plan, label, ByoConfirmations(byo_staged, byo_switch, byo_drained),
        )
    if errors:
        for error in errors:
            print(f"::error::{error}", file=sys.stderr)
        return 1
    if args.platform_ai_mode:
        print(f"{label}: workload state permits the platform AI mode transition.")
    else:
        print(f"{label}: no credential encryption key is lost by this plan.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
