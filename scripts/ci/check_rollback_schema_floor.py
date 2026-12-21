"""
Refuse to deploy an image built from a core commit older than a schema floor.

Usage:
  check_rollback_schema_floor.py <role> <reference> [<role> <reference> ...]

Reads:
  CORE_OWNER, CORE_REPO  the upstream image producer (the core repository)
  GH_TOKEN               a token that can read that repository's commits
Optional:
  GITHUB_API_URL         default https://api.github.com
  GITHUB_STEP_SUMMARY    appended to on refusal, so the operator sees why on
                         the run page and not only in the step log

<role> is api, web, migrator or cli. <reference> is the pinned reference the
appliance deploys: `docker.io/<ns>/cna:<role>-sha-<7 hex>@sha256:<64 hex>`,
or `docker.io/<ns>/cna:sha-<7 hex>@sha256:<64 hex>` for the cli image. The
seven hex characters are the core commit the image was built from.

Exits 0 only when every reference was proved to contain every floor's
migration. Anything else exits 1 with one `::error::` line per problem.

THE HAZARD. Database migrations only move forward. A rollback replaces the
images and leaves the database where it is, so an image older than an
irreversible migration runs against a schema it has never seen. Core migration
20261213000017_audit_event_and_drop_oauth_tokens (core commit cf4d389, CORE
#166, AZURE #127) drops three `Account` columns. The NextAuth Prisma adapter's
getUserByAccount reads `Account` with `include: { user: true }`, which selects
every scalar the image's Prisma schema declares, so every image built before
cf4d389 names the dropped columns in its SELECT and every sign-in fails.
Sessions that already exist keep working, so the failure surfaces hours later
as "I can't log in", long after the rollback reported green. Nothing in the
release catalog, the image tag or the signature records which migrations an
image expects, so neither resolve_rollback_target.py nor validate_image_ref
can see this. This script is the place that knows.

WHY ANCESTRY, NOT DATES OR TAG ORDER. An image contains a migration exactly
when the commit it was built from descends from the commit that added it. The
seven-character tag names that commit, and GitHub's compare API answers the
ancestry question directly: comparing floor...image returns `ahead` or
`identical` when the image's commit descends from (or is) the floor, `behind`
when it is an ancestor, and `diverged` when it is on another line of history
that never merged the floor. Build times, run ids and catalog order are
proxies for that answer and can each be wrong (a rebuild of an old commit is
newer by every clock).

WHY FAIL CLOSED. The question this script answers is "can anyone sign in
after this deploy?". When it cannot get an answer -- the token is missing,
GitHub is unreachable or rate-limited, the short sha is unknown or ambiguous,
the reference carries no parseable tag, the reply is not the JSON it should
be -- it refuses. A guard that waves a rollback through whenever it cannot
check is a guard that is off on exactly the day the network is bad. The
refusal names the reason, and the remedy is to re-run once GitHub answers or
to name a reference built from a commit at or after every floor.

There is deliberately no override flag and no dev/prod split, for the reason
resolve_rollback_target.py gives: an exception is how a control comes back off
by accident, and a control that behaves one way in dev is one the operator
meets for the first time in prod. A deliberate deploy below a floor (for
instance after restoring the database from a backup taken before the
migration) is a code change to SCHEMA_FLOORS reviewed like any other.

ADDING A FLOOR. When the core merges a migration that an older image cannot
run against (a dropped or renamed column or table, a NOT NULL without a
default that old code does not write, a changed enum), append one SchemaFloor
to SCHEMA_FLOORS: the FULL 40-character core commit that added the migration
(the merge commit on main, so that every image built from main after it
descends from it), the migration's directory name, and one line saying what
breaks. Never remove a floor: the oldest image still deployable only moves
forward. The commit is written in hyphen-separated groups of four, as
sibling_shared_files.py writes its digests, because an unbroken hex string of
this length is a detect-secrets HexHighEntropyString finding; the hyphens are
removed before use.

The HTTP fetch is a parameter of main() so the tests never touch the network.
The token is sent only in the Authorization header and never printed.

CORE_OWNER and CORE_REPO are re-checked here, with the same patterns
scripts/ci/validate_core_source.sh holds, because they are spliced into a URL
path. The workflows run that guard first and it remains the authority; this
is only refusing to build a URL out of a value that is not a path segment.
test_check_rollback_schema_floor.py fails if the two copies of the patterns
drift apart.

Cloud-neutral and shared surface: the AWS appliance carries the same hazard
(saulpatino-cbts/Work-Cloud_Network_AWS_Appliance#168) and is meant to receive
this file and its test unchanged. It is not yet a sibling_shared_files.py row:
that manifest records a file only once both copies exist and agree.
"""

import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from typing import NamedTuple


class SchemaFloor(NamedTuple):
    commit: str
    migration: str
    consequence: str


SCHEMA_FLOORS = (
    SchemaFloor(
        commit="cf4d-389b-f85a-c3ee-0485-3e5d-353a-bd08-2026-4624",
        migration="20261213000017_audit_event_and_drop_oauth_tokens",
        consequence=(
            "rolling back past it stops all sign-in (Account columns dropped; "
            "CORE #166, AZURE #127)"
        ),
    ),
)

DEFAULT_API_URL = "https://api.github.com"
TIMEOUT_SECONDS = 30
#: Transient failures (network, 5xx, 429) are retried this many times in
#: total before the check gives up and refuses.
ATTEMPTS = 3
RETRY_DELAY_SECONDS = 5

#: The same patterns as scripts/ci/validate_core_source.sh (RE_CORE_REPO,
#: RE_CORE_OWNER), byte for byte. Applied with re.fullmatch, so a trailing
#: newline cannot slip past `$` the way it can with re.match.
RE_CORE_REPO = r"^[A-Za-z0-9_.-]{1,100}$"
RE_CORE_OWNER = r"^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?$"

ROLES = ("api", "web", "migrator", "cli")
REFERENCE = re.compile(
    r"docker\.io/[A-Za-z0-9][A-Za-z0-9._-]*/cna:"
    r"(?:(?P<role>[a-z]+)-)?sha-(?P<short>[0-9a-f]{7})@sha256:[0-9a-f]{64}"
)
PASSING = frozenset({"ahead", "identical"})
FAILING = frozenset({"behind", "diverged"})


class Unchecked(Exception):
    """The floor could not be checked; the caller refuses."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: urllib would resend the Authorization header
    to wherever it points. A redirect surfaces as its 3xx code and refuses."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def urllib_fetch(url, headers, timeout):
    """(url, headers, timeout) -> (HTTP status, body); OSError on transport failure.

    main() takes any callable of this shape as `fetch`.
    """
    request = urllib.request.Request(url, headers=dict(headers), method="GET")
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read() or b""


def floor_commit(floor):
    commit = floor.commit.replace("-", "")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError(f"schema floor {floor.migration} has a malformed commit")
    return commit


def escape(value):
    """Make an untrusted value safe inside a workflow command line."""
    return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def short_sha(role, reference):
    """The core short commit a pinned reference was built from, or None."""
    match = REFERENCE.fullmatch(reference)
    if not match:
        return None
    tag_role = match.group("role")
    expected = None if role == "cli" else role
    if tag_role != expected:
        return None
    return match.group("short")


def compare_status(api_url, owner, repo, base, head, token, fetch, sleep):
    url = f"{api_url}/repos/{owner}/{repo}/compare/{base}...{head}?per_page=1"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "cna-check-rollback-schema-floor",
    }
    last = "no attempt was made"
    for attempt in range(1, ATTEMPTS + 1):
        if attempt > 1:
            sleep(RETRY_DELAY_SECONDS * (attempt - 1))
        try:
            code, body = fetch(url, headers, TIMEOUT_SECONDS)
        except OSError as error:
            # The exception text never carries the request headers.
            last = f"network error ({type(error).__name__})"
            continue
        if code == 429 or code >= 500:
            last = f"GitHub answered HTTP {code}"
            continue
        if code != 200:
            raise Unchecked(
                f"GitHub answered HTTP {code} (an unknown or ambiguous short "
                "sha, a token without read access to the core, or a wrong "
                "CORE_OWNER/CORE_REPO)"
            )
        try:
            document = json.loads(body)
        except ValueError:
            raise Unchecked("GitHub's reply was not JSON") from None
        status = document.get("status") if isinstance(document, dict) else None
        if status in PASSING or status in FAILING:
            return status
        raise Unchecked(f"GitHub's reply carried no known comparison status ({escape(status)!r})")
    raise Unchecked(f"{last} after {ATTEMPTS} attempts")


def main(argv, environ, fetch=urllib_fetch, out=None, sleep=time.sleep):
    out = out if out is not None else sys.stdout
    problems = []  # (role, reference, reason) rows for the summary

    def refuse(role, reference, reason):
        print(f"::error::Rollback schema floor: {role} {escape(reference)}: {escape(reason)}", file=out)
        problems.append((role, reference, reason))

    args = list(argv)
    if not args or len(args) % 2:
        refuse("-", "-", "usage: check_rollback_schema_floor.py <role> <reference> [<role> <reference> ...]")
        return finish(problems, environ, out)
    pairs = [(args[i], args[i + 1]) for i in range(0, len(args), 2)]

    owner = environ.get("CORE_OWNER", "")
    repo = environ.get("CORE_REPO", "")
    token = environ.get("GH_TOKEN", "")
    api_url = (environ.get("GITHUB_API_URL") or DEFAULT_API_URL).rstrip("/")
    setup = []
    if not re.fullmatch(RE_CORE_OWNER, owner):
        setup.append("CORE_OWNER is missing or is not a GitHub login")
    if not re.fullmatch(RE_CORE_REPO, repo) or repo in (".", ".."):
        setup.append("CORE_REPO is missing or is not a GitHub repository name")
    if not token:
        setup.append("GH_TOKEN is empty, so the core's history cannot be read")
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[A-Za-z0-9._/-]*)?", api_url):
        setup.append("GITHUB_API_URL is not an https URL")
    if setup:
        for role, reference in pairs:
            refuse(role, reference, "the schema floor could not be checked: " + "; ".join(setup))
        return finish(problems, environ, out)

    floors = [(floor, floor_commit(floor)) for floor in SCHEMA_FLOORS]
    answers = {}  # (floor commit, short sha) -> status or Unchecked
    for role, reference in pairs:
        if role not in ROLES:
            refuse(role, reference, f"the schema floor could not be checked: unknown role (expected one of {', '.join(ROLES)})")
            continue
        short = short_sha(role, reference)
        if short is None:
            refuse(
                role,
                reference,
                "the schema floor could not be checked: the reference carries no "
                "parseable core commit in its tag (expected a pinned "
                f"{'sha-' if role == 'cli' else role + '-sha-'}<7 hex>@sha256:<64 hex> reference)",
            )
            continue
        for floor, commit in floors:
            key = (commit, short)
            if key not in answers:
                try:
                    answers[key] = compare_status(api_url, owner, repo, commit, short, token, fetch, sleep)
                except Unchecked as error:
                    answers[key] = error
            answer = answers[key]
            if isinstance(answer, Unchecked):
                refuse(
                    role,
                    reference,
                    f"the schema floor {floor.migration} could not be checked for core "
                    f"commit {short}: {answer}. Refusing rather than risking a deploy below it",
                )
            elif answer in FAILING:
                refuse(
                    role,
                    reference,
                    f"core commit {short} is {answer} core commit {commit[:7]}, so this image "
                    f"predates migration {floor.migration}, which the database already has: "
                    f"{floor.consequence}. Choose a release built from {commit[:7]} or later",
                )
            else:
                print(f"Schema floor {floor.migration}: {role} at core {short} contains it ({answer}).", file=out)
    return finish(problems, environ, out)


def finish(problems, environ, out):
    if not problems:
        print("Every reference is at or above every recorded schema floor.", file=out)
        return 0
    summary = environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        lines = [
            "## Rollback refused: schema floor",
            "",
            "A database migration cannot be undone by deploying older images. These "
            "references could not be shown to contain every recorded schema floor "
            "(scripts/ci/check_rollback_schema_floor.py):",
            "",
            "| Role | Reference | Reason |",
            "|---|---|---|",
        ]
        for role, reference, reason in problems:
            cells = [escape(value).replace("|", "\\|").replace("`", "'") for value in (role, reference, reason)]
            lines.append(f"| {cells[0]} | `{cells[1]}` | {cells[2]} |")
        try:
            with open(summary, "a", encoding="utf-8") as handle:
                handle.write("\n".join(lines) + "\n")
        except OSError:
            print("::warning::Could not append the refusal to GITHUB_STEP_SUMMARY.", file=out)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], os.environ))
