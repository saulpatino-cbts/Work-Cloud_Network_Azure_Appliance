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

The deployed mode is read from three sources, and any one naming byo-api is
enough to count as leaving it:

* the workload state's `ai_mode` output (stdin, `terraform state pull` in the
  workload root);
* the release catalog's latest record (CATALOG_FILE, `.ai_mode`), which is
  what 230 and the drift plans replay;
* the live web and api Container Apps (AZURE #201, mirror of AWS #245): the
  app template and every ACTIVE revision's template, read by the workflow with
  `az containerapp show` and `az containerapp revision list --all` and passed
  in with --live-dir/--live-app. The state and the catalog are both written by
  an apply, so a failed apply can leave them saying saas while BYO-capable
  replicas still run; the live templates are what is actually serving.
  Inactive revisions are ignored.

For each --live-app NAME the workflow writes NAME.show.{json,err,rc} and
NAME.revisions.{json,err,rc} into --live-dir: the az stdout, stderr and exit
code. An exit code of 0 needs the JSON az returns; a non-zero code whose stderr
names ResourceNotFound or ResourceGroupNotFound is an app that does not exist
(greenfield); any other failure, a missing file or unparseable output fails
closed. Only the mode and app or revision names are ever printed, never another
environment value.

A greenfield (empty state, no catalog record, no live app) passes; a state with no resources
that still carries an `ai_mode` output is judged by that output, and an unknown
value there fails closed. A state with resources
but no readable `ai_mode` output, or a catalog record that is not JSON, fails
closed. 230 passes the recorded mode through unchanged, so it never trips this.

Environment:
  AI_MODE                 the requested ai_mode (required).
  CNA_BYO_EXIT_CONFIRMED  empty or `false` refuses; `true` allows; any other
                          value fails the run.
  CATALOG_FILE            path of the release catalog's latest.json; may be absent.
  STATE_LABEL             optional name for messages.

Arguments (optional; 210 passes them when AI_MODE is saas):
  --live-dir DIR          directory holding the az reads described above.
  --live-app NAME         a live web or api Container App; repeat for each.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

SAAS = "saas"
BYO = "byo-api"
CONFIRM_VARIABLE = "CNA_BYO_EXIT_CONFIRMED"
MODE_VARIABLE = "CNA_AI_MODE"
NOT_FOUND = re.compile(r"\bResource(?:Group)?NotFound\b")
APP_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*$")

RECOVERY = (
    "Recovery: while the environment is still in byo-api, put every provider it ever allowed back in "
    "CNA_BYO_AI_PROVIDERS so none is hidden and run 210 in byo-api so the AI Engine page shows them, "
    "freeze BYO credential saves until the saas release has finished, "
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
    if not state.get("resources") and deployed is None:
        return None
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


def container_runs_byo(container, where: str) -> bool:
    """True when one template container sets CNA_AI_MODE=byo-api; refuse a shape az never returns."""
    if not isinstance(container, dict):
        raise Refusal(f"{where} has a template container that is not the JSON object az returns.")
    env = container.get("env")
    env = [] if env is None else env
    if not isinstance(env, list) or not all(isinstance(entry, dict) for entry in env):
        raise Refusal(f"{where} has a template container whose env is not the JSON array of objects az returns.")
    values = {entry.get("value") for entry in env if entry.get("name") == MODE_VARIABLE}
    if not values <= {SAAS, BYO}:
        raise Refusal(f"{where} sets {MODE_VARIABLE} to something other than `{SAAS}` or `{BYO}`.")
    return BYO in values


def template_runs_byo(template, where: str) -> bool:
    """True when any container of a Container App template sets CNA_AI_MODE=byo-api."""
    containers = template.get("containers") if isinstance(template, dict) else None
    if not isinstance(containers, list) or not containers:
        raise Refusal(f"{where} has no readable template containers, so a live byo-api cannot be ruled out.")
    return any([container_runs_byo(container, where) for container in containers])


def read_live(live_dir: Path, app: str, kind: str):
    """The parsed az answer for one read; None when the app or its resource group does not exist."""
    stem = live_dir / f"{app}.{kind}"
    try:
        code = Path(f"{stem}.rc").read_text(encoding="utf-8").strip()
        out = Path(f"{stem}.json").read_text(encoding="utf-8")
        err = Path(f"{stem}.err").read_text(encoding="utf-8", errors="replace")
    except OSError:
        raise Refusal(f"the live `az containerapp {kind}` read for `{app}` is missing.") from None
    if code != "0":
        if code.isdigit() and NOT_FOUND.search(err):
            return None
        raise Refusal(
            f"`az containerapp {kind}` failed for `{app}` (exit {code[:16]!r}), so a live byo-api cannot be ruled out."
        )
    try:
        return json.loads(out)
    except ValueError:
        raise Refusal(f"the live `az containerapp {kind}` answer for `{app}` is not JSON.") from None


def revision_runs_byo(revision, app: str):
    """The revision's name when it is active and runs byo-api; None otherwise."""
    props = revision.get("properties") if isinstance(revision, dict) else None
    name = revision.get("name") if isinstance(revision, dict) else None
    if not isinstance(props, dict) or not isinstance(name, str) or not APP_NAME.match(name):
        raise Refusal(f"a revision of `{app}` is not the named JSON object az returns.")
    active = props.get("active")
    if not isinstance(active, bool):
        raise Refusal(f"revision `{name}` of `{app}` has no boolean `active` flag.")
    if active and template_runs_byo(props.get("template"), f"active revision `{name}`"):
        return name
    return None


def app_byo_sources(directory: Path, app: str) -> list:
    """Name the template and active revisions of one live app that run byo-api."""
    if not APP_NAME.match(app):
        raise Refusal(f"`{app}` is not a Container App name.")
    sources = []
    shown = read_live(directory, app, "show")
    if shown is not None:
        if not isinstance(shown, dict) or not isinstance(shown.get("properties"), dict):
            raise Refusal(f"the live Container App `{app}` is not the JSON object az returns.")
        if template_runs_byo(shown["properties"].get("template"), f"the live Container App `{app}`"):
            sources.append(f"live Container App `{app}`")
    revisions = read_live(directory, app, "revisions")
    if revisions is None:
        return sources
    if not isinstance(revisions, list):
        raise Refusal(f"the revision list of `{app}` is not the JSON array az returns.")
    names = [revision_runs_byo(revision, app) for revision in revisions]
    return sources + [f"active revision `{name}` of `{app}`" for name in names if name]


def live_byo_sources(live_dir: str, apps) -> list:
    """Name every live app template and active revision that still runs CNA_AI_MODE=byo-api."""
    if not apps:
        return []
    if not live_dir:
        raise Refusal("live Container Apps were named without a directory holding their az reads.")
    return [source for app in apps for source in app_byo_sources(Path(live_dir), app)]


def check(requested: str, confirmation: str, raw_state: str, catalog_path: str, live=("", ())) -> tuple:
    """Return (informational lines, whether a `true` confirmation went unused); raise Refusal to refuse.

    `live` is the (directory, app names) pair of the az reads; the default reads no live app.
    """
    confirmed = parse_confirmation(confirmation)
    if requested not in (SAAS, BYO):
        raise Refusal(f"the requested ai_mode `{requested}` is neither `{SAAS}` nor `{BYO}`.")
    recorded = {"workload state": state_mode(raw_state), "release catalog": catalog_mode(catalog_path)}
    leaving = [source for source, mode in recorded.items() if mode == BYO]
    leaving += live_byo_sources(*live)
    if requested != SAAS or not leaving:
        return ["this release does not leave byo-api."], confirmed
    if not confirmed:
        raise Refusal(
            "ai_mode would change from byo-api (per the "
            + " and the ".join(leaving)
            + ") to saas, and nothing confirms that the stored BYO AI credentials were removed. "
            + RECOVERY
        )
    return [
        f"ai_mode changes byo-api -> saas (per the {' and the '.join(leaving)}); {CONFIRM_VARIABLE}=true "
        "confirms the BYO credentials were removed. Delete the variable after this release."
    ], False


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--live-dir", default="", help="directory holding the az reads of the live apps")
    parser.add_argument("--live-app", action="append", default=[], help="a live web or api Container App name")
    args = parser.parse_args(argv)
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
            (args.live_dir, args.live_app),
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
