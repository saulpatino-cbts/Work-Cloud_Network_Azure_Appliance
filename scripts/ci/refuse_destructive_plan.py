"""
Refuse a Terraform plan that would destroy a resource holding irreplaceable data.

210-deploy runs this on each saved plan right before `terraform apply` (platform
and workload). A release must never delete or replace the log store or the
database: on Azure that is what a stale state layout would have done to the Log
Analytics workspace (TODO.md → T-103, "applying without migrating state first
makes workload destroy the workspace"), and no release has a reason to
destroy the database. If a plan does, the apply is refused and a human decides
— by fixing state (`terraform state rm` / `import`) or, knowingly, by removing
the type from the protected list for that one run.

Divergence from the AWS appliance's copy (AZURE #29, AWS #52): the AWS
module also documents a TEARDOWN path, where 330 feeds it a saved
`terraform plan -destroy` with PROTECTED_RESOURCE_ADDRESSES naming the deploy
identity. That path does not exist here: Azure 330-teardown runs no Terraform
and deletes whole resource groups with `az group delete` (issue #94), so this
guard only ever sees deploy-path plans: its three call sites in 210 are the
platform plan and the published workload plan in `apply_platform`, and the
re-planned workload plan in `apply`. The fail-closed check
on the input document below is shared with the AWS copy; the module is not a
byte-identical shared file and is deliberately absent from
scripts/ci/sibling_shared_files.py.

Usage:
  terraform show -json tfplan | python3 refuse_destructive_plan.py
  python3 refuse_destructive_plan.py plan.json

Environment:
  PROTECTED_RESOURCE_TYPES  comma-separated Terraform resource types that must
                            never be deleted or replaced by this plan, e.g.
                            "azurerm_log_analytics_workspace,azurerm_postgresql_flexible_server"
                            or "aws_cloudwatch_log_group,aws_db_instance".
  PLAN_LABEL                optional name for messages (e.g. "dev/workload").
  PROTECTED_RESOURCE_ADDRESSES  optional comma-separated exact Terraform resource
                               addresses, independent of protected types.
                               Quoted instance keys are unsupported and refused.

Exit status is 0 when no protected resource is destroyed, 1 otherwise; output is
plain text so it reads well in a workflow log.
"""

from __future__ import annotations

import json
import os
import sys

PLAN_FORMAT_VERSION = "1.2"


def _protected_targets() -> tuple[set[str], set[str], str] | None:
    """Read the protected types and addresses, or print why and return None."""
    types = {t.strip() for t in os.environ.get("PROTECTED_RESOURCE_TYPES", "").split(",") if t.strip()}
    raw_addresses = os.environ.get("PROTECTED_RESOURCE_ADDRESSES", "")
    label = os.environ.get("PLAN_LABEL", "plan")
    if '"' in raw_addresses:
        print("::error::PROTECTED_RESOURCE_ADDRESSES does not support quoted instance keys; use protected resource types.", file=sys.stderr)
        return None
    addresses = {
        address.strip()
        for address in raw_addresses.split(",")
        if address.strip()
    }
    if not types and not addresses:
        print(f"::error::No protected resource types or addresses configured for {label}.", file=sys.stderr)
        return None
    return types, addresses, label


def _load_plan():
    if len(sys.argv) > 1:
        with open(sys.argv[1], encoding="utf-8") as f:
            return json.load(f)
    return json.load(sys.stdin)


def _invalid_plan_keys(plan) -> list[str]:
    # Fail closed on anything that is not a Terraform plan document. Without
    # this the guard reports success on `{}`, `[]`, `null` or a JSON fragment:
    # `resource_changes` is absent, nothing is examined and the apply proceeds.
    #
    #   * `format_version` must match the Terraform plan schema this guard
    #     understands; unknown versions fail closed.
    #   * `planned_values` rules out a STATE document, which is what
    #     `terraform show -json` prints when the plan-file argument is left
    #     off; it has `format_version` but no `resource_changes`.
    #   * `resource_changes` must NOT be required: Terraform omits it when the
    #     configuration and state hold no resources at all (a plan whose
    #     resources are all unchanged still lists them with a `no-op` action).
    #     `planned_values` is present in every plan, empty or not.
    #
    # Behaviour as verified by the AWS appliance on Terraform v1.17.2 (AWS #52);
    # this appliance's pinned v1.17.3 emits the same format_version, 1.2.
    if not isinstance(plan, dict):
        return ["format_version", "planned_values"]
    invalid = []
    if plan.get("format_version") != PLAN_FORMAT_VERSION:
        invalid.append("format_version")
    planned_values = plan.get("planned_values")
    if not isinstance(planned_values, dict):
        invalid.append("planned_values")
    elif not isinstance(planned_values.get("root_module"), dict):
        invalid.append("planned_values.root_module")
    if "resource_changes" in plan:
        changes = plan["resource_changes"]
        if not isinstance(changes, list) or not all(_is_valid_change(change) for change in changes):
            invalid.append("resource_changes")
    return invalid


def _is_nonempty_string(value) -> bool:
    return isinstance(value, str) and bool(value)


def _is_valid_change(change) -> bool:
    # One `resource_changes` entry: a non-empty address and type, and a
    # non-empty list of non-empty action strings. Anything else fails closed.
    if not isinstance(change, dict):
        return False
    if not (_is_nonempty_string(change.get("address")) and _is_nonempty_string(change.get("type"))):
        return False
    body = change.get("change")
    actions = body.get("actions") if isinstance(body, dict) else None
    return isinstance(actions, list) and bool(actions) and all(_is_nonempty_string(a) for a in actions)


def _offending_changes(plan, types: set[str], addresses: set[str]) -> list[tuple[str, str, str]]:
    offending = []
    for change in plan.get("resource_changes") or []:
        actions = set((change.get("change") or {}).get("actions") or [])
        if "delete" in actions and (
            change.get("type") in types or change.get("address") in addresses
        ):
            kind = "replaced" if "create" in actions else "destroyed"
            offending.append((change.get("address", "?"), change.get("type"), kind))
    return offending


def main() -> int:
    targets = _protected_targets()
    if targets is None:
        return 1
    types, addresses, label = targets

    plan = _load_plan()
    invalid = _invalid_plan_keys(plan)
    if invalid:
        print(
            f"::error::{label}: input is not a Terraform plan document "
            f"(missing or invalid {', '.join('`' + key + '`' for key in invalid)}). "
            "Refusing rather than reporting a pass on a plan that was never "
            "read — check that `terraform show -json` was given the plan file "
            "(without it, it prints the state instead).",
            file=sys.stderr,
        )
        return 1

    offending = _offending_changes(plan, types, addresses)
    if offending:
        for address, rtype, kind in offending:
            print(
                f"::error::{label}: {address} ({rtype}) would be {kind}. "
                "This plan is refused — it would delete data a release must never delete. "
                "Fix the state (terraform state rm / import) or knowingly lift the guard for one run.",
                file=sys.stderr,
            )
        return 1

    print(f"{label}: no protected resource ({', '.join(sorted(types | addresses))}) is destroyed or replaced.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
