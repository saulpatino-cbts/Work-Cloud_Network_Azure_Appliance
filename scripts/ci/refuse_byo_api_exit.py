#!/usr/bin/env python3
"""Refuse a byo-api -> saas release until the BYO credentials are confirmed removed (AZURE #198).

Mirrors the AWS appliance's guard (AWS #243 / AWS PR #244). Leaving byo-api
removes the BYO provider FQDNs from the platform's HTTPS egress rules, and a
saas environment holds no BYO keyring, so no saas job carries the database
together with every keyring the Core #346 BYO cutover needs (README 'Leaving
`byo-api`'). So the stored BYO credentials have to be removed on Admin -> AI
Engine while the environment is still in byo-api. Nothing in the pipeline can
see whether an admin did that, so a release that changes ai_mode from byo-api
to saas is refused until a human records it: the variable
CNA_BYO_EXIT_CONFIRMED set to exactly `true` (the owner decision on AWS #243,
adopted for #198; the same confirm-then-proceed pattern as the keyring
confirmations).

The deployed mode is read from two records, and either one naming byo-api is
enough to count as leaving it:

* the workload state's `ai_mode` output (stdin, `terraform state pull` in the
  workload root);
* the release catalog's latest record (CATALOG_FILE, `.ai_mode`), which is
  what 230 and the drift plans replay.

A greenfield (empty state, no catalog record) passes; a state with no resources
that still carries a readable `ai_mode` output is judged by that output. A state with resources
but no readable `ai_mode` output, or a catalog record that is not JSON, fails
closed. 230 passes the recorded mode through unchanged, so it never trips this.

Environment:
  AI_MODE                 the requested ai_mode (required).
  CNA_BYO_EXIT_CONFIRMED  empty or `false` refuses; `true` allows; any other
                          value fails the run.
  CATALOG_FILE            path of the release catalog's latest.json; may be absent.
  STATE_LABEL             optional name for messages.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

SAAS = "saas"
BYO = "byo-api"
CONFIRM_VARIABLE = "CNA_BYO_EXIT_CONFIRMED"

RECOVERY = (
    "Recovery: while the environment is still in byo-api, put every provider it ever allowed back in "
    "CNA_BYO_AI_PROVIDERS so none is hidden, freeze BYO credential saves until the saas release has finished, "
    "and have an admin remove every stored BYO AI credential on Admin -> AI Engine (or the owner accepts losing "
    f"them); then set {CONFIRM_VARIABLE} to `true` on the GitHub environment this job runs in (`dev`, or `hub` "
    "for prod), run 210 with ai_mode=saas, and delete the variable once the release has succeeded "
    "(README 'Leaving `byo-api`')."
)


class Refusal(Exception):
    """A reason to refuse the release."""


def parse_confirmation(value: str) -> bool:
    """True only for the literal `true`; False for empty or `false`; refuse anything else."""
    if value in ("", "false"):
        return False
    if value == "true":
        return True
    raise Refusal(
        f"{CONFIRM_VARIABLE} must be empty, `false` or `true` (exactly, lower case); refusing to guess what it means."
    )


def state_mode(raw: str):
    """The deployed ai_mode from a state document; None for a greenfield."""
    if not raw.strip():
        return None
    try:
        state = json.loads(raw)
    except ValueError:
        raise Refusal("the workload state is not JSON.") from None
    if not isinstance(state, dict) or not isinstance(state.get("resources", []), list):
        raise Refusal("the workload state is not a Terraform state document.")
    outputs = state.get("outputs")
    deployed = outputs.get("ai_mode") if isinstance(outputs, dict) else None
    mode = deployed.get("value") if isinstance(deployed, dict) else None
    if not state.get("resources"):
        # No resources is a greenfield, unless an ai_mode output survived: then it is the record.
        return mode if mode in (SAAS, BYO) else None
    if mode not in (SAAS, BYO):
        raise Refusal("the workload state has no readable `ai_mode` output, so leaving byo-api cannot be ruled out.")
    return mode


def catalog_mode(path: str):
    """The ai_mode in the release catalog's latest record; None when there is no record or no mode."""
    if not path:
        return None
    catalog = Path(path)
    if not catalog.is_file():
        return None
    try:
        record = json.loads(catalog.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise Refusal("the release catalog's latest record is not readable JSON.") from None
    if not isinstance(record, dict):
        raise Refusal("the release catalog's latest record is not a JSON object.")
    mode = record.get("ai_mode")
    if mode is None:
        return None
    if mode not in (SAAS, BYO):
        raise Refusal(f"the release catalog's latest record names an unknown ai_mode `{mode}`.")
    return mode


def check(requested: str, confirmation: str, raw_state: str, catalog_path: str) -> tuple:
    """Return (informational lines, whether a `true` confirmation went unused); raise Refusal to refuse."""
    confirmed = parse_confirmation(confirmation)
    if requested not in (SAAS, BYO):
        raise Refusal(f"the requested ai_mode `{requested}` is neither `{SAAS}` nor `{BYO}`.")
    recorded = {"workload state": state_mode(raw_state), "release catalog": catalog_mode(catalog_path)}
    leaving = [source for source, mode in recorded.items() if mode == BYO]
    if requested != SAAS or not leaving:
        return ["this release does not leave byo-api."], confirmed
    if not confirmed:
        raise Refusal(
            "ai_mode would change from byo-api (recorded in the "
            + " and ".join(leaving)
            + ") to saas, and nothing confirms that the stored BYO AI credentials were removed. "
            + RECOVERY
        )
    return [
        f"ai_mode changes byo-api -> saas; {CONFIRM_VARIABLE}=true confirms the BYO credentials were removed. "
        "Delete the variable after this release."
    ], False


def main() -> int:
    label = os.environ.get("STATE_LABEL", "state")
    try:
        raw = sys.stdin.read()
    except (OSError, ValueError):
        print(f"::error::{label}: the workload state could not be read; refusing.", file=sys.stderr)
        return 1
    try:
        info, unused_confirmation = check(
            os.environ.get("AI_MODE", "").strip(),
            os.environ.get(CONFIRM_VARIABLE, ""),
            raw,
            os.environ.get("CATALOG_FILE", ""),
        )
    except Refusal as refusal:
        print(f"::error::{label}: BYO exit guard refused: {refusal}", file=sys.stderr)
        return 1
    for line in info:
        print(f"{label}: {line}")
    if unused_confirmation:
        print(
            f"::warning::{CONFIRM_VARIABLE} is `true` but this release does not leave byo-api; delete it so it "
            "cannot approve a later exit."
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
