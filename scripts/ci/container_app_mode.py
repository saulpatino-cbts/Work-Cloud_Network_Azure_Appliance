#!/usr/bin/env python3
"""The ai_mode the live web and api Container Apps run, for refuse_byo_api_exit.py (AZURE #201).

Reads the az answers the 210 workflow saved for each app (see
refuse_byo_api_exit.py) and names every app template and ACTIVE revision whose
containers set CNA_AI_MODE=byo-api. Inactive revisions are ignored; an app or
resource group that does not exist is a greenfield; any other az failure or a
shape az never returns raises Refusal. Only app and revision names are ever put
in a message, never an environment value.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

SAAS = "saas"
BYO = "byo-api"
MODE_VARIABLE = "CNA_AI_MODE"
NOT_FOUND = re.compile(r"\bResource(?:Group)?NotFound\b")
APP_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*$")


class Refusal(Exception):
    """A reason to refuse the release."""


def container_runs_byo(container, where: str) -> bool:
    """True when one template container sets CNA_AI_MODE=byo-api; refuse a shape az never returns."""
    if not isinstance(container, dict):
        raise Refusal(f"{where} has a template container that is not the JSON object az returns.")
    env = container.get("env")
    env = [] if env is None else env
    if not isinstance(env, list) or not all(isinstance(entry, dict) for entry in env):
        raise Refusal(f"{where} has a template container whose env is not the JSON array of objects az returns.")
    entries = [entry for entry in env if entry.get("name") == MODE_VARIABLE]
    if any(entry.get("secretRef") for entry in entries):
        raise Refusal(f"{where} reads {MODE_VARIABLE} from a secret, so its mode cannot be read.")
    values = {entry.get("value") for entry in entries}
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
        answer = json.loads(out)
    except ValueError:
        raise Refusal(f"the live `az containerapp {kind}` answer for `{app}` is not JSON.") from None
    if answer is None:
        raise Refusal(f"the live `az containerapp {kind}` answer for `{app}` is null; only a not-found error means absent.")
    return answer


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
    revisions = read_live(directory, app, "revisions")
    if (shown is None) != (revisions is None):
        raise Refusal(f"`{app}` is found by one live read and not found by the other, so a live byo-api cannot be ruled out.")
    if shown is not None:
        if not isinstance(shown, dict) or not isinstance(shown.get("properties"), dict):
            raise Refusal(f"the live Container App `{app}` is not the JSON object az returns.")
        if template_runs_byo(shown["properties"].get("template"), f"the live Container App `{app}`"):
            sources.append(f"live Container App `{app}`")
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
