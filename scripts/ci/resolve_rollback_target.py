"""
Resolve the most recent promotion-ready release catalog entry for rollback.

Reads:
  CATALOG_DIR  — path to the deployment catalog directory
  GITHUB_ENV   — path to the GitHub Actions environment file (auto-set by runner)

Optional:
  GITHUB_STEP_SUMMARY — appended to when the runner set it, so that a refusal
  reaches the operator in the run summary and not only in the step log.

Writes EFFECTIVE_API_IMAGE, EFFECTIVE_WEB_IMAGE, EFFECTIVE_MIGRATOR_IMAGE and
EFFECTIVE_ROLLBACK_EXCLUDED_RUN_ID to GITHUB_ENV. The image values are whatever
the catalog recorded (pinned references); the workflow validates them before
use. The excluded run id is the RELEASE that is running and was therefore kept
out of the candidate set; 210 prints it in the rollback summary, so the
operator can see on the page they approve from that the exclusion really ran.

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
therefore excluded, and the newest qualifying record strictly older than it is
chosen. This was dead code until the dispatch dialog could reach it (AWS issue
#53 / Azure issue #31), which is why it had never shown.

`latest.json` IS NOT ALWAYS A RELEASE (AWS issue #136 / Azure issue #96). That
"Persist release catalog entry" step has no `deploy_mode` condition, and the
manifest carries `deploy_mode: $DEPLOY_MODE`, so a successful ROLLBACK also
overwrites `latest.json` — with a record whose `workflow_run_id` is the
rollback run's, newer than every release record in the catalog. Excluding
everything at or above that run id excludes nothing at all, and the newest
qualifying release then wins: the release the previous rollback escaped from.
The second rollback of an incident would redeploy the broken release while
reporting that it had excluded the deployment running now. So the running
release is identified by the IMAGES the pointer carries, not by the pointer's
own run id: for a `release` pointer the two coincide, and for anything else the
release record carrying the same api and web references is the one that is
live. No match means the running release is unknown, and unknown refuses.

AN UNREADABLE POINTER REFUSES; IT DOES NOT GUESS. `latest.json` fails in
several ways — absent, present but unparseable (truncated, empty, half-written,
or JSON that is not an object), parsed but carrying no usable
`workflow_run_id`, and the case above where it names a run whose images no
release record matches. All of them leave the running release unknown. This
script used to fail OPEN on every one of them and warn on only one, so a
corrupt pointer let the newest qualifying record win: normally the release
already running. The rollback then finished green having changed nothing,
during the incident it was called for, with the summary reporting a clean
catalog resolution. An exclusion that cannot be performed is not reported as
performed.

Refusing does not take rollback away from the operator. This script runs only
when EVERY previous_* reference was left empty — previous_api_image,
previous_web_image and previous_migrator_image alike — that is, when the
operator asked the catalog to choose. The migrator joined that condition in
AWS #136 / AZURE #96: a workflow_call passing it on its own is refused rather
than silently displaced. Naming the references explicitly never reaches this
script and never selects a target from `latest.json`, so that route stays open
at every moment, and the refusal below prints the candidate references so
re-dispatching is a copy and paste rather than a transcription from memory. A
mistyped reference is refused loudly by validate_image_ref in 210; a wrongly
inferred one is not refused at all.

There is deliberately no override flag and no dev/prod split. An exception is
how a control comes back off by accident, and a control that behaves one way in
dev is one the operator meets for the first time in prod.

Shared with the Azure appliance — keep byte-identical across both.
"""

import json
import os
import sys
from pathlib import Path

# Catalog file names that are pointers or workflow scratch, never records.
POINTER_NAME = "latest.json"
NON_RECORD_NAMES = frozenset({POINTER_NAME, "deployment-manifest.json"})
# How many candidates a refusal lists, so the operator can paste one back in
# without going to look for the catalog under incident pressure.
CANDIDATES_SHOWN = 5
# Every check `evaluate_deployment_evidence.py` records, all of which must have
# passed before a record is a rollback target.
REQUIRED_CHECKS = (
    "terraform_apply",
    "post_deploy_probe",
    "independent_verification",
    "promotion_ready",
    "external_health_validation",
    "certificate_monitoring",
    "canary_telemetry",
    "staged_promotion",
    "certificate_rotation",
)
# References are written to $GITHUB_ENV as NAME=value lines, so a value holding
# a line break would add environment variables to every later step in a job
# that also holds the cloud deployment session.
FORBIDDEN_IN_REFERENCE = ("\n", "\r")

catalog_dir = Path(os.environ["CATALOG_DIR"])
github_env = Path(os.environ["GITHUB_ENV"])
pointer = catalog_dir / POINTER_NAME


def load(path):
    """The JSON at `path`, or None when it is absent or unreadable."""
    try:
        with path.open() as handle:
            return json.load(handle)
    except Exception:  # noqa: S112
        return None


def run_id(record):
    """A record's run id as an int, 0 when it is absent, mistyped or not a number.

    0 is never a real run id, so every caller reads 0 as "unknown".
    """
    if not isinstance(record, dict):
        return 0
    try:
        return int(record.get("workflow_run_id", 0))
    except (TypeError, ValueError):
        return 0


def is_rollback_target(record):
    """Whether `record` is an approved, healthy, fully verified release."""
    checks = record.get("validation_checks", {})
    if not isinstance(checks, dict):
        return False
    return (
        record.get("deploy_mode") == "release"
        and record.get("approval_status") == "approved"
        and record.get("health_status") == "healthy"
        # A record with no api or web reference is not a deployable target;
        # requiring them here keeps the write below from raising KeyError on a
        # malformed record, mid-incident, where a traceback reads as "the
        # tooling is broken" rather than "one catalog record is bad".
        and record.get("api_image")
        and record.get("web_image")
        and all(checks.get(check) == "passed" for check in REQUIRED_CHECKS)
    )


def running_release_run_id(current, releases):
    """Run id of the RELEASE deployed right now, or 0 when it cannot be told.

    `latest.json` is a copy of the manifest of the last successful 210 run in
    ANY mode, so after a rollback it is a `rollback` record whose run id is
    newer than every release in the catalog. Its IMAGES, however, always name
    what is running. A `release` pointer is its own answer; anything else is
    resolved through the release record carrying the same api and web
    references. `max` because a release redeployed twice has two records and
    the newer one is the one that is live.
    """
    if not isinstance(current, dict):
        return 0
    if current.get("deploy_mode") == "release":
        return run_id(current)
    api = current.get("api_image")
    web = current.get("web_image")
    if not api or not web:
        return 0
    matches = [
        release
        for release in releases
        if release.get("api_image") == api and release.get("web_image") == web
    ]
    if not matches:
        return 0
    return max(run_id(release) for release in matches)


def summary(lines):
    """Append `lines` to the run summary, when the runner provided one.

    Absent outside Actions (and in these tests), which is not an error: the
    same text always goes to the log as well, so nothing is only in the
    summary.
    """
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")


def describe(record):
    """Run id, commit and the three references of one candidate record."""
    return (
        str(record.get("workflow_run_id", "")),
        str(record.get("commit_sha", ""))[:7],
        str(record.get("api_image", "")),
        str(record.get("web_image", "")),
        str(record.get("migrator_image", "")),
    )


all_records = []
for file in sorted(catalog_dir.glob("*.json")):
    if file.name in NON_RECORD_NAMES:
        continue
    data = load(file)
    # A record that parses to something other than an object is as unusable as
    # one that does not parse, and must not crash the resolution.
    if isinstance(data, dict):
        all_records.append(data)

# Every release ever recorded, healthy or not: this is the set the pointer's
# images are matched against, and a release that later failed a check is still
# the release that is running.
releases = [record for record in all_records if record.get("deploy_mode") == "release"]
records = [record for record in all_records if is_rollback_target(record)]
records.sort(key=run_id, reverse=True)

current = load(pointer)
current_run_id = running_release_run_id(current, releases)

if not records:
    print(
        "::error::No monitored and promotion-ready release catalog entries found for rollback resolution",
        file=sys.stderr,
    )
    sys.exit(1)

if not current_run_id:
    if current is None:
        reason = (
            "%s could not be read or parsed" % POINTER_NAME
            if pointer.exists()
            else "%s is absent" % POINTER_NAME
        )
    elif not isinstance(current, dict) or not current.get("api_image"):
        reason = "%s carries no usable deployment record" % POINTER_NAME
    elif current.get("deploy_mode") == "release":
        reason = "%s carries no usable workflow_run_id" % POINTER_NAME
    else:
        reason = (
            "%s records a %r run and no release record in the catalog carries "
            "its images"
            % (POINTER_NAME, str(current.get("deploy_mode", "")))
        )
    shown = records[:CANDIDATES_SHOWN]
    print(
        "::error::Rollback refused: %s, so the release deployed right now "
        "cannot be identified and cannot be kept out of the candidates. "
        "Resolving anyway could pick the release you are rolling away from, "
        "and the rollback would finish green having changed nothing. Re-run "
        "this workflow with previous_api_image and previous_web_image set to "
        "the release you want; that route does not select a target from %s. "
        "The %d newest promotion-ready records are listed below and in the "
        "run summary — the release running now could NOT be identified, so it "
        "may be one of them: check the commit against the deployment you are "
        "trying to leave before you paste."
        % (reason, POINTER_NAME, len(shown)),
        file=sys.stderr,
    )
    for record in shown:
        print(
            "  run_id=%s commit=%s api=%s web=%s migrator=%s" % describe(record),
            file=sys.stderr,
        )
    summary(
        [
            "## Rollback refused",
            "",
            "No target was resolved and nothing will be deployed: %s, so the "
            "release deployed right now could not be identified and could not "
            "be excluded from the candidates." % reason,
            "",
            "Resolving from the catalog anyway could have picked the release "
            "you are rolling away from, and the rollback would have finished "
            "green having changed nothing.",
            "",
            "Re-run **210 · Deploy** in `rollback` mode with "
            "`previous_api_image` and `previous_web_image` set to one of the "
            "releases below. That route does not select a target from `%s`."
            % POINTER_NAME,
            "",
            "> The release running now could **not** be identified, so it may "
            "be one of these rows. Compare the commit against the deployment "
            "you are trying to leave before you paste.",
            "",
            "| Run | Commit | api | web | migrator |",
            "|---|---|---|---|---|",
        ]
        + [
            "| `%s` | `%s` | `%s` | `%s` | `%s` |" % describe(record)
            for record in shown
        ]
    )
    sys.exit(1)

# Strictly older, by run id. `<` rather than `!=` so a catalog holding a record
# newer than the running release — a half-written archive, or a manifest
# restored out of order — cannot roll the environment FORWARD into something
# that was never live.
#
# And never a record that deploys the images running right now, whatever its
# run id. The same release can be deployed twice and so have two records: the
# older one is below the exclusion threshold but rolling back to it would
# deploy exactly what is already there, which is the no-op this whole control
# exists to prevent.
running_api = current.get("api_image") if isinstance(current, dict) else None
running_web = current.get("web_image") if isinstance(current, dict) else None


def deploys_what_is_running(record):
    if not running_api or not running_web:
        return False
    return record.get("api_image") == running_api and record.get("web_image") == running_web


eligible = [
    record
    for record in records
    if run_id(record) < current_run_id and not deploys_what_is_running(record)
]

if not eligible:
    print(
        "::error::The only promotion-ready release catalog entries are the "
        "release that is already running (run %s), records that deploy the "
        "same images, or newer ones, so there is "
        "nothing to roll back to. Supply previous_api_image and "
        "previous_web_image explicitly if you mean to deploy a specific "
        "earlier release." % current_run_id,
        file=sys.stderr,
    )
    sys.exit(1)

selected = eligible[0]
# str() on every value: a record whose api_image is a JSON number, list or
# object is malformed, but `character in value` would raise TypeError on it and
# a traceback mid-incident reads as "the tooling is broken" rather than "one
# catalog record is bad". Coerced, it reaches validate_image_ref in 210, which
# refuses it by name. The line-break guard below runs on the coerced value, so
# nothing escapes it.
resolved = {
    "EFFECTIVE_API_IMAGE": str(selected["api_image"]),
    "EFFECTIVE_WEB_IMAGE": str(selected["web_image"]),
    "EFFECTIVE_MIGRATOR_IMAGE": str(selected.get("migrator_image", "") or ""),
    "EFFECTIVE_ROLLBACK_EXCLUDED_RUN_ID": str(current_run_id),
}

for name, value in resolved.items():
    if any(character in value for character in FORBIDDEN_IN_REFERENCE):
        print(
            "::error::Rollback refused: the catalog record for run %s carries "
            "a line break in its %s value. Writing it to the step environment "
            "would define further variables for every later step of a job "
            "holding the deployment session. Supply previous_api_image and "
            "previous_web_image explicitly, and repair the record."
            % (selected.get("workflow_run_id", ""), name),
            file=sys.stderr,
        )
        sys.exit(1)

print(f"Resolved rollback target: run_id={selected.get('workflow_run_id')}")
print(f"  api_image={resolved['EFFECTIVE_API_IMAGE']}")
print(f"  web_image={resolved['EFFECTIVE_WEB_IMAGE']}")
print(f"  migrator_image={resolved['EFFECTIVE_MIGRATOR_IMAGE']}")
print(f"  excluded the release deployed now: run_id={current_run_id}")

with github_env.open("a") as env:
    for name, value in resolved.items():
        env.write(f"{name}={value}\n")
