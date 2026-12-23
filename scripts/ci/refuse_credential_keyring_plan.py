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
  current key. Also require the incoming key to be staged as decrypt-only by
  the previous deploy, so both keys are readable during revision overlap.
  A first deploy, where the secret is created, is allowed.

Rule 2 - a retired key is only dropped after re-encryption. When the plan
  removes a key from the previous-keys list (or deletes the list), other than
  the key being promoted to current, the environment variable
  CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION must equal the keyring version
  the apply is replacing: "<current-key version>+<previous-keys version>", which
  is the CNA_CREDENTIAL_KEYRING_VERSION the re-encrypt jobs ran under. 210 reads
  it from the GitHub variable of the deployment environment (`dev`, or `hub` for
  prod). Key Vault versions are per vault, so a confirmation recorded for one
  environment can never satisfy another, and a confirmation left over from an
  earlier rotation never matches a later one.

Fail closed: a plan that records either secret (in state or in the result)
without a string value, or with an unknown value, is refused rather than read as
"no key", which would let either rule pass vacuously.

Nothing printed here contains a key: the plan JSON holds the sensitive values,
and only their comparison results are reported. The expected version is not
printed either, so the confirmation has to come from the re-encrypt evidence.

Usage:
  terraform show -json tfplan | python3 refuse_credential_keyring_plan.py
  python3 refuse_credential_keyring_plan.py plan.json

Environment:
  PLAN_LABEL                                     optional name for messages.
  CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION  optional; see rule 2.

Exit status 0 when the plan keeps every key it must keep, 1 otherwise.
"""

from __future__ import annotations

import json
import os
import sys

CURRENT = "module.runtime.azurerm_key_vault_secret.credential_encryption_key"
PREVIOUS = "module.runtime.azurerm_key_vault_secret.credential_encryption_keys_previous[0]"
PREVIOUS_ENV = "CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS"
RUNBOOK = "See the README credential-key rotation runbook."


def _find(plan: dict, address: str) -> dict | None:
    for change in plan.get("resource_changes") or []:
        if change.get("address") == address:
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


def _contains_previous_env(value: object) -> bool:
    if isinstance(value, dict):
        if value.get("name") == PREVIOUS_ENV:
            return True
        return any(_contains_previous_env(item) for item in value.values())
    if isinstance(value, list):
        return any(_contains_previous_env(item) for item in value)
    return False


def _previous_secret_deletion_errors(plan: dict, previous: dict, drained_version: str, label: str) -> list[str]:
    actions = set(previous.get("actions") or [])
    if "delete" not in actions or "create" in actions:
        return []

    current_change = _find(plan, CURRENT)
    current_version = ((current_change or {}).get("before") or {}).get("version") or ""
    previous_version = (previous.get("before") or {}).get("version") or ""
    expected_version = f"{current_version}+{previous_version}"
    if not current_version or not previous_version or drained_version.strip() != expected_version:
        return [
            f"{label}: deleting the final previous-key secret requires "
            "CNA_CREDENTIAL_KEYRING_PREVIOUS_DRAINED_VERSION to match the keyring version being retired, "
            f"after revisions are deactivated and job executions are drained. Nothing is applied. {RUNBOOK}"
        ]

    changes = {item.get("address"): item.get("change") or {} for item in plan.get("resource_changes") or []}
    required = (
        "module.compute.azurerm_container_app.web",
        'module.compute.azurerm_container_app_job.credential_reencrypt["dry_run"]',
        'module.compute.azurerm_container_app_job.credential_reencrypt["apply"]',
    )
    addresses = list(required)
    api_address = "module.compute.azurerm_container_app.api"
    if api_address in changes:
        addresses.append(api_address)
    for address in addresses:
        change = changes.get(address)
        if change is None or not isinstance(change.get("before"), dict):
            return [
                f"{label}: the plan does not contain prior state for {address}, so it cannot verify that "
                f"the previous-key reference was removed before secret deletion. Nothing is applied. {RUNBOOK}"
            ]
        if _contains_previous_env(change.get("before")) or _contains_previous_env(change.get("after")):
            return [
                f"{label}: {address} still has or is removing the previous-key environment reference in "
                "the same plan that deletes the Key Vault secret. Deploy without that reference first, "
                f"deactivate older revisions, and drain job executions. Nothing is applied. {RUNBOOK}"
            ]
    return []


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


def _rule_two(label: str, current: dict, previous: dict | None, dropped: set[str], confirmed_version: str) -> list[str]:
    """A retired key leaves the list only after re-encryption."""
    if not dropped:
        return []
    current_version = (current.get("before") or {}).get("version") or ""
    previous_version = ((previous or {}).get("before") or {}).get("version") or ""
    if not current_version or not previous_version:
        return [
            f"{label}: this plan retires a credential key but the keyring version it replaces is not "
            f"recorded in the plan, so the retirement cannot be confirmed. Nothing is applied. {RUNBOOK}"
        ]
    if confirmed_version.strip() == f"{current_version}+{previous_version}":
        return []
    state = "is not set" if not confirmed_version.strip() else "does not match the keyring version this apply replaces"
    return [
        f"{label}: this plan removes a retired key from CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS, but "
        f"CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION {state}. Set that variable on this environment "
        "to the CNA_CREDENTIAL_KEYRING_VERSION the re-encrypt jobs ran under, and only after a dry run in "
        f"this environment exited 0 with stale=0 and failed=0. Nothing is applied. {RUNBOOK}"
    ]


def check(plan: dict, confirmed_version: str, label: str, drained_version: str = "") -> list[str]:
    current = _find(plan, CURRENT)
    previous = _find(plan, PREVIOUS)

    if current is None:
        # The workload configuration always declares the current key; a plan
        # without it is not a plan this check understands.
        return [f"{label}: the plan has no {CURRENT}; refusing rather than guessing."]

    current_before = _value(current.get("before"))
    current_after = _after_value(current)
    current_after_unknown = _unknown(current, "value")

    # The previous-keys list as it is now and as the apply leaves it.
    previous_before = _keys(_value((previous or {}).get("before")))
    previous_after = _keys(_after_value(previous))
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

    dropped = previous_before - previous_after - ({current_after} if current_after else set())
    errors = _rule_one(label, current_before, current_after, previous_before, previous_after) + _rule_two(
        label, current, previous, dropped, confirmed_version
    )
    if errors:
        return errors
    return _previous_secret_deletion_errors(plan, previous, drained_version, label) if previous is not None else []

def main() -> int:
    label = os.environ.get("PLAN_LABEL", "workload plan")
    confirmed = os.environ.get("CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION", "")
    drained = os.environ.get("CNA_CREDENTIAL_KEYRING_PREVIOUS_DRAINED_VERSION", "")

    if len(sys.argv) > 1:
        with open(sys.argv[1], encoding="utf-8") as f:
            plan = json.load(f)
    else:
        plan = json.load(sys.stdin)

    errors = check(plan, confirmed, label, drained)
    if errors:
        for error in errors:
            print(f"::error::{error}", file=sys.stderr)
        return 1
    print(f"{label}: no credential encryption key is lost by this plan.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
