"""Decide whether 210 runs its BYO keyring gates, and require one Core build.

AZURE #188 (CORE #346, mirror of AWS #239 / AWS #231). Two web-image gates
protect the BYO keyring: `--check-keyrings` (the cloud and BYO rings are valid
and disjoint; no database) and the BYO readiness job (`--byo` dry run: every
stored BYO value opens with the BYO ring alone). The owner decision recorded on
AWS #231 is that they run in every AI mode:

- byo-api: on every release.
- saas: only when the plan changes a keyring, i.e. creates, updates, replaces
  or deletes one of the cloud or BYO keyring Key Vault secrets. In Azure the
  BYO Key Vault secrets exist only in byo-api, so a saas environment has a BYO
  ring to compare only while the owner still holds the CNA_BYO_KEY_ENCRYPTION_KEY
  environment secret; without it there is nothing to compare and the gates are
  skipped with a notice (the AWS appliance keeps its BYO ring in every mode).

Whenever the gates run, the web image speaks for the api, so the two must be
digest-pinned from the same Core build: same repository and same
`<role>-sha-<commit>` commit. An image older than Core #357 is never skipped:
it rejects both flags (exit 2) and the gate step fails closed.

  terraform show -json tfplan | byo_keyring_gates.py decide
      env: AI_MODE, BYO_KEY_PRESENT (true/false), EFFECTIVE_API_IMAGE,
           EFFECTIVE_WEB_IMAGE, GITHUB_OUTPUT (optional). Writes run=true|false.
  byo_keyring_gates.py same-build API_IMAGE WEB_IMAGE

Prints no key material: it reads only resource actions from the plan.
"""

import json
import os
import sys

from check_rollback_schema_floor import CannotVerify, core_commit_of
from refuse_credential_keyring_plan import BYO_CURRENT, BYO_PREVIOUS, CURRENT, PREVIOUS

KEYRING_ADDRESSES = (CURRENT, PREVIOUS, BYO_CURRENT, BYO_PREVIOUS)
UNCHANGED = {"no-op", "read"}


def repository_of(reference):
    """The image repository (registry/namespace/name), without tag or digest."""
    return str(reference).split("@", 1)[0].rsplit(":", 1)[0]


def same_build(api_image, web_image):
    """Raise CannotVerify unless the api and web images come from one Core build."""
    api_role, api_commit = core_commit_of(api_image)
    web_role, web_commit = core_commit_of(web_image)
    if (api_role, web_role) != ("api", "web"):
        raise CannotVerify(f"expected an api and a web image, got {api_role} and {web_role}")
    for reference in (api_image, web_image):
        if "@sha256:" not in str(reference):
            raise CannotVerify(f"image {reference!r} is not digest-pinned")
    if repository_of(api_image) != repository_of(web_image):
        raise CannotVerify("the api and web images come from different repositories")
    if api_commit != web_commit:
        raise CannotVerify(f"the api image is Core {api_commit} but the web image is Core {web_commit}")
    return api_commit


def keyring_changes(plan):
    """Addresses of the keyring secrets the plan changes. Raises ValueError when unreadable."""
    if not isinstance(plan, dict) or not isinstance(plan.get("resource_changes", []), list):
        raise ValueError("the plan JSON has no resource_changes list")
    changed = []
    for resource in plan.get("resource_changes") or []:
        if not isinstance(resource, dict) or resource.get("address") not in KEYRING_ADDRESSES:
            continue
        actions = (resource.get("change") or {}).get("actions")
        if not isinstance(actions, list) or not actions:
            raise ValueError(f"{resource['address']} has no readable actions")
        if not set(actions) <= UNCHANGED:
            changed.append(resource["address"])
    return changed


def decide(plan, ai_mode, byo_present):
    """`(run, reason)`. Raises ValueError on an unknown mode or an unreadable plan."""
    changed = keyring_changes(plan)
    if ai_mode == "byo-api":
        if not byo_present:
            raise ValueError("byo-api needs the CNA_BYO_KEY_ENCRYPTION_KEY environment secret")
        return True, "byo-api: the BYO keyring gates run on every release"
    if ai_mode != "saas":
        raise ValueError(f"unknown AI mode {ai_mode!r}")
    if not changed:
        return False, "saas: no keyring change is planned, so the BYO keyring gates do not run"
    if not byo_present:
        return False, (
            "saas: a keyring change is planned, but this environment holds no BYO keyring "
            "(CNA_BYO_KEY_ENCRYPTION_KEY is not set), so there is nothing to compare it with"
        )
    return True, f"saas: the plan changes {', '.join(changed)}, so the BYO keyring gates run"


def _write_output(environ, run):
    path = environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(f"run={'true' if run else 'false'}\n")


def main(argv=None, environ=None, stdin=None):
    argv = sys.argv[1:] if argv is None else argv
    environ = os.environ if environ is None else environ
    stdin = sys.stdin if stdin is None else stdin
    if argv[:1] == ["same-build"] and len(argv) == 3:
        api_image, web_image = argv[1:]
    elif argv == ["decide"]:
        api_image = environ.get("EFFECTIVE_API_IMAGE", "")
        web_image = environ.get("EFFECTIVE_WEB_IMAGE", "")
        try:
            run, reason = decide(
                json.load(stdin), environ.get("AI_MODE", ""), environ.get("BYO_KEY_PRESENT") == "true"
            )
        except (ValueError, KeyError) as error:
            print(f"::error::BYO keyring gates: {error}. Refusing the deploy.", file=sys.stderr)
            return 1
        print(reason)
        if not run:
            _write_output(environ, False)
            return 0
    else:
        print("usage: byo_keyring_gates.py decide | same-build API_IMAGE WEB_IMAGE", file=sys.stderr)
        return 2
    try:
        commit = same_build(api_image, web_image)
    except CannotVerify as error:
        print(
            f"::error::BYO keyring gates: {error}. The web image proves the keyrings for the api, so "
            "both must be digest-pinned from the same Core build.",
            file=sys.stderr,
        )
        return 1
    print(f"api and web images are the same Core build ({commit}).")
    if argv == ["decide"]:
        _write_output(environ, True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
