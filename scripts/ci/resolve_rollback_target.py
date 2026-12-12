"""
Resolve the most recent promotion-ready release catalog entry for rollback.

Reads:
  CATALOG_DIR  — path to the deployment catalog directory
  GITHUB_ENV   — path to the GitHub Actions environment file (auto-set by runner)

Writes EFFECTIVE_API_IMAGE, EFFECTIVE_WEB_IMAGE and EFFECTIVE_MIGRATOR_IMAGE to
GITHUB_ENV. The values are whatever the catalog recorded (pinned references);
the workflow validates them before use.

Records written before the worker image was retired (core REVIEW.md R-016) also
carry a `worker_image` key. They stay valid rollback targets: the key is read
past and never emitted, because no deployment has a worker any more.

THE CURRENTLY DEPLOYED RELEASE IS NOT A ROLLBACK TARGET. `210`'s "Persist
release catalog entry" step copies each successful manifest to both
`<run_id>.json` and `latest.json`, and `evaluate_deployment_evidence.py` sets
`approval_status=approved`, `health_status=healthy` and every validation check
to `passed` on the release it has just deployed. So the newest qualifying
record is normally the release that is running right now, and selecting it
would make a rollback a no-op — during the incident it was called for, and on
prod after burning a `hub` approval. The record `latest.json` names is
therefore excluded by its `workflow_run_id`, and the newest qualifying record
strictly older than it is chosen. This was dead code until the dispatch dialog
could reach it (AWS issue #53 / Azure issue #31), which is why it had never
shown.

Shared with the Azure appliance — keep byte-identical across both.
"""

import json
import os
import sys
from pathlib import Path

catalog_dir = Path(os.environ["CATALOG_DIR"])
github_env = Path(os.environ["GITHUB_ENV"])


def load(path):
    """The JSON at `path`, or None when it is absent or unreadable."""
    try:
        with path.open() as handle:
            return json.load(handle)
    except Exception:  # noqa: S112
        return None


def run_id(record):
    """A record's run id as an int, 0 when it is absent or not a number."""
    try:
        return int(record.get("workflow_run_id", 0))
    except (TypeError, ValueError):
        return 0


# The deployment that is running now, if the environment has ever deployed.
# Absent on a first rollback attempt against a catalog written by hand, which
# is not an error: every record is then a candidate.
#
# `None` means "the running release is unknown", NOT "run 0". run_id() returns
# 0 for a missing or non-numeric id, and every real run id is greater than 0,
# so treating that 0 as the current deployment would exclude every record and
# turn an unreadable pointer file into "no rollback is possible" in the middle
# of an incident. Unknown must fail open to the full candidate set, with the
# operator told that the running release could not be excluded.
current = load(catalog_dir / "latest.json")
current_run_id = run_id(current) if current else None
if current is not None and not current_run_id:
    print(
        "::warning::latest.json carries no usable workflow_run_id, so the "
        "release that is currently deployed could not be excluded from the "
        "rollback candidates. Check the reference this run resolves before "
        "approving the apply."
    )
    current_run_id = None

records = []
for file in catalog_dir.glob("*.json"):
    if file.name in {"latest.json", "deployment-manifest.json"}:
        continue
    data = load(file)
    if data is None:
        continue
    checks = data.get("validation_checks", {})
    if (
        data.get("deploy_mode") == "release"
        and data.get("approval_status") == "approved"
        and data.get("health_status") == "healthy"
        and checks.get("terraform_apply") == "passed"
        and checks.get("post_deploy_probe") == "passed"
        and checks.get("independent_verification") == "passed"
        and checks.get("promotion_ready") == "passed"
        and checks.get("external_health_validation") == "passed"
        and checks.get("certificate_monitoring") == "passed"
        and checks.get("canary_telemetry") == "passed"
        and checks.get("staged_promotion") == "passed"
        and checks.get("certificate_rotation") == "passed"
    ):
        records.append(data)

records.sort(key=run_id, reverse=True)

if current_run_id is not None:
    # Strictly older, by run id. `>=` rather than `==` so a catalog holding a
    # record newer than latest.json — a half-written archive, or a manifest
    # restored out of order — cannot roll the environment FORWARD into
    # something that was never the live release.
    eligible = [record for record in records if run_id(record) < current_run_id]
else:
    eligible = records

if not eligible:
    if records and current_run_id is not None:
        print(
            "::error::The only promotion-ready release catalog entries are the "
            "deployment that is already running (run %s) or newer, so there is "
            "nothing to roll back to. Supply previous_api_image and "
            "previous_web_image explicitly if you mean to deploy a specific "
            "earlier release." % current_run_id,
            file=sys.stderr,
        )
    else:
        print(
            "::error::No monitored and promotion-ready release catalog entries found for rollback resolution",
            file=sys.stderr,
        )
    sys.exit(1)

selected = eligible[0]
print(f"Resolved rollback target: run_id={selected.get('workflow_run_id')}")
print(f"  api_image={selected['api_image']}")
print(f"  web_image={selected['web_image']}")
print(f"  migrator_image={selected.get('migrator_image', '')}")

with github_env.open("a") as env:
    env.write(f"EFFECTIVE_API_IMAGE={selected['api_image']}\n")
    env.write(f"EFFECTIVE_WEB_IMAGE={selected['web_image']}\n")
    env.write(f"EFFECTIVE_MIGRATOR_IMAGE={selected.get('migrator_image', '')}\n")
