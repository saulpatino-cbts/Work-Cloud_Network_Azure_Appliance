"""
Refuse to deploy a core image built before an irreversible database migration.

    python3 scripts/ci/check_rollback_schema_floor.py <reference> [<reference> ...]

Environment:
  CORE_OWNER, CORE_REPO  (required) the core repository the images are built
                         from; every workflow validates both with
                         scripts/ci/validate_core_source.sh first.
  GH_TOKEN               (required) a read-only token for that repository.
                         Read from the environment only, never from argv, and
                         sent only in an Authorization header.
  GITHUB_STEP_SUMMARY    (optional) appended to, so a refusal reaches the
                         operator in the run summary and not only in the log.
  REQUIRE_SIGNED_IMAGE_COMMIT
                         (optional) `true` takes each image's core commit from
                         its verified signature instead of its tag; empty or
                         `false` leaves it off; anything else is a refusal.
                         Read exactly as verify_image_signature.sh reads it.
  SIGNED_COMMITS_FILE    (required when the above is `true`) the file
                         verify_image_signature.sh appended `<role>=<40-hex>`
                         to (its VERIFIED_COMMIT_FILE) after verifying each
                         digest with `-a commit=<sha>` in this same job.

Exits 0 only when EVERY reference was positively shown to be built from a core
commit that contains EVERY floor below. Anything else exits 1 with one
`::error::` per problem.

WHY THIS EXISTS
---------------
Core #166 (core pull request #258, core commit cf4d389) added the migration
`20261213000017_audit_event_and_drop_oauth_tokens`, which drops the
`refresh_token`, `access_token` and `id_token` columns from the `Account`
table. It cannot be undone by deploying an older image: the migrator only ever
moves the schema forward. An image built before that commit still runs the
NextAuth Prisma adapter's `getUserByAccount`, whose `include` selects every
`Account` scalar, the three dropped columns among them -- so every sign-in
fails. Sessions already issued keep working, which is what makes the failure
quiet: the environment looks healthy to everyone already signed in.

Any deploy path can reach an older image: a rollback (resolved from the
release catalog or with pasted references), a release with pasted references,
a stale update notice or a re-run of an old update run, and the emergency
image swap. None of them knew about migration order. This script is the one
check every deploy path calls, before anything is deployed, and it is general:
MIGRATION_FLOORS is a list, and the next irreversible migration is one more
row.

A floor need not be a schema migration. CORE #304 makes the core write
credentials in the v2 keyring ciphertext (`v2:<kid>:iv:tag:ct`), which only
images built from the CORE #165 reader (core pull request #306, core commit
9aab3d5) or later can decrypt. Once one value is written that way, an older
image is as stranded as one facing a dropped column, so the reader commit is a
floor row too, and no deploy path -- a rollback above all -- can reach an image
from before it.

CORE #341 (core pull request #356, core commit 44003d0) is the same kind of
row: its migrator records an audited, durable break-glass revocation that an
older web/migrator pair neither honours nor keeps, so no deploy path may go
back across it.

HOW ORDER IS DECIDED
--------------------
By ANCESTRY in the core repository, never by date. A floor is "contained" by an
image when the floor commit is the image's core commit or one of its
ancestors. Commit and build timestamps can disagree with history (a rebuild of
an old commit has a new build time; a rebased commit keeps its author date), so
`committed_at` below is recorded for the reader and never compared.

The image's core commit is the one thing every path carries: the core tags
every image `<role>-sha-<7>` (the CLI `sha-<7>`) from the commit it was built
from, and every deploy path requires that tagged, digest-pinned form. The
release catalog does not record a core commit at all -- its `commit_sha` is the
appliance's own -- so it cannot answer this. The tag's short commit is
compared with the floor through the GitHub REST API (with
REQUIRE_SIGNED_IMAGE_COMMIT on, the signed full commit the tag's short commit
must prefix -- see below):

  GET /repos/{owner}/{repo}/compare/{floor}...{short}   -> status, merge base

`ahead` and `identical` mean the image contains the floor -- and are accepted
only when the response's `merge_base_commit.sha` is the full floor commit,
which is what containment means. `behind` means it
predates it. `diverged` means it is on history that never included it; that is
refused too, because the migration is not in its migrator either. Any other
answer, a short commit that does not resolve (or resolves ambiguously -- a
404 or 422), an HTTP or network error, or a body that is not what was asked for, means the
order CANNOT BE VERIFIED -- and "cannot verify" is a refusal, not a pass.

WHAT THIS DOES NOT PROVE
------------------------
With REQUIRE_SIGNED_IMAGE_COMMIT on, the commit compared is not the tag's: since
core #361 the core signs every digest with `-a commit=<40-hex core commit>`,
verify_image_signature.sh verifies the digest with that annotation and records
`<role>=<commit>`, and this script orders THAT commit -- refusing when the
role has no recorded commit or the tag's short commit does not prefix it. A
digest mislabelled with a later tag is then refused, and the full commit also
removes any short-commit ambiguity. What remains trusted is the core's signing
identity, and that the verifier and this step ran in the same job.

With it off, the commit is still read from the TAG, which is registry
metadata; the signature and provenance checks bind the DIGEST, not the tag. A
reference whose tag names a post-floor commit while its digest is a pre-floor
image would pass. Every legitimate source of a reference (the core's manifest,
the update-available issue, the release catalog) writes the tag the core
applied, so this catches every honest mistake; it is not proof against a
deliberately mislabelled reference. Digests published before core #361 carry
no commit annotation, so they cannot pass with the requirement on.

There is deliberately no override flag and no dev/prod split, for the reason
the rollback resolver gives: an exception is how a control comes back off by
accident. Restoring sign-in after this refusal means rolling FORWARD to an
image that contains the floor.

Cloud-neutral, and meant to be the same bytes in the sibling appliance
(AWS #168 / AZURE #127). It joins scripts/ci/sibling_shared_files.py as a
recorded row once both copies have merged; until then nothing here checks that
the two copies agree.
"""

from dataclasses import dataclass
import http.client
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request


@dataclass(frozen=True)
class Floor:
    """One irreversible migration, and the core commit that introduced it."""

    #: The full 40-character core commit that added the migration, written in
    #: dash-separated groups of eight. Every image built from this commit or a
    #: descendant carries the migration. Grouped for the reason
    #: scripts/ci/sibling_shared_files.py groups its digests: an unbroken
    #: 40-character hex literal is a detect-secrets finding, and a public
    #: commit id is not a secret worth a baseline row. `commit` strips the
    #: dashes; the groups carry no meaning.
    commit_grouped: str
    #: When that commit was made. For the reader only; order is ancestry.
    committed_at: str
    #: The migration directory name, as the core's migrator applies it.
    migration: str
    #: Where the change is recorded.
    origin: str
    #: What deploying an image older than the floor does. Printed verbatim.
    consequence: str

    @property
    def commit(self):
        """The floor commit as the 40 hex characters GitHub uses."""
        return str(self.commit_grouped or "").replace("-", "")


#: Every irreversible migration floor, oldest first. A new row is a change to
#: both appliances: make it identically in each copy of this file.
MIGRATION_FLOORS = (
    Floor(
        commit_grouped="cf4d389b-f85ac3ee-04853e5d-353abd08-20264624",
        committed_at="2026-12-13T08:44:34Z",
        migration="20261213000017_audit_event_and_drop_oauth_tokens",
        origin="CORE #166 (core pull request #258)",
        consequence=(
            "dropped the refresh_token, access_token and id_token columns from "
            "the Account table, and an image built before it still selects them "
            "on every sign-in: all sign-in stops; existing sessions survive; "
            "roll forward to restore"
        ),
    ),
    Floor(
        commit_grouped="9aab3d53-60d1cd86-6d36676d-3b0a1df4-4b472112",
        committed_at="2026-12-21T15:16:58Z",
        migration="credential ciphertext v2 reader (no schema migration)",
        origin="CORE #165 Phase 1 reader (core pull request #306), required by CORE #304",
        consequence=(
            "is the first core build that can read the v2 keyring credential "
            "ciphertext CORE #304 makes the core write, and an image built before "
            "it cannot decrypt any stored cloud credential or BYO AI key written "
            "in that form: assessments and BYO chat that need one fail; roll "
            "forward to restore"
        ),
    ),
    Floor(
        commit_grouped="44003d08-3c31d563-993b5d9c-b09f466e-47361444",
        committed_at="2026-12-27T02:30:25Z",
        migration="audited break-glass revocation reconciler (no schema migration)",
        origin="CORE #341 (core pull request #356)",
        consequence=(
            "is the first core build whose migrator records a durable, audited "
            "revocation of the break-glass local admin, and an image built before "
            "it misses that marker and audit: its migrator can re-seed, and its web "
            "can accept, a revoked local-admin login; roll forward to restore"
        ),
    ),
)

#: Relations a floor can have to an image's core commit.
CONTAINS = "contains"
PRECEDES = "precedes"
DIVERGED = "diverged"

#: GitHub compare `status` -> relation. Anything not listed cannot be verified.
COMPARE_STATUS = {
    "ahead": CONTAINS,
    "identical": CONTAINS,
    "behind": PRECEDES,
    "diverged": DIVERGED,
}

FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
#: One line scripts/ci/verify_image_signature.sh appends to VERIFIED_COMMIT_FILE.
SIGNED_COMMIT_LINE = re.compile(r"^(cli|api|web|migrator)=([0-9a-f]{40})$")
#: The tag the core applies: `<role>-sha-<hex>` for a role image, `sha-<hex>`
#: for the CLI. Seven is what is published; up to forty is accepted.
TAG = re.compile(r"^(?:(?P<role>[a-z][a-z0-9]*)-)?sha-(?P<commit>[0-9a-f]{7,40})$")
#: The same owner and repository rules scripts/ci/validate_core_source.sh
#: enforces, repeated so this script never builds a URL from an unchecked value.
CORE_OWNER_PATTERN = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
CORE_REPO_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")

API_ROOT = "https://api.github.com"
TIMEOUT_SECONDS = 20


class CannotVerify(Exception):
    """The order of an image and a floor could not be established."""


def annotation(text):
    """`text` made safe to put on one workflow-command line.

    The escaping the Actions runner itself applies to command data, so a
    reference holding a line break cannot start a second command.
    """
    return str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def floor_problems(floors):
    """Problems with the floor data itself. Empty means it is usable."""
    if not floors:
        return [
            "the migration floor list is empty, so this check would pass every "
            "image without examining one; a floor is removed by a reviewed "
            "change, never by emptying the list"
        ]
    problems = []
    seen = set()
    for index, floor in enumerate(floors):
        where = "migration floor %d" % index
        if not isinstance(floor, Floor):
            problems.append("%s is not a Floor record" % where)
            continue
        if not FULL_SHA.match(floor.commit or ""):
            problems.append("%s has no full 40-character core commit" % where)
        if floor.commit in seen:
            problems.append("%s repeats core commit %s" % (where, floor.commit))
        seen.add(floor.commit)
        for field in ("migration", "origin", "consequence"):
            if not str(getattr(floor, field) or "").strip():
                problems.append("%s has no %s" % (where, field))
    return problems


def core_commit_of(reference):
    """`(role, short commit)` read from a reference's tag.

    Raises CannotVerify when the reference carries no tag in the core's shape,
    because then there is nothing to order.
    """
    text = str(reference)
    without_digest = text.split("@", 1)[0]
    # Only the last path segment may carry the tag, so a registry port
    # (host:5000/ns/cna) is never mistaken for one.
    last_segment = without_digest.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        raise CannotVerify("reference %r carries no tag naming the core commit it was built from" % text)
    match = TAG.match(last_segment.rsplit(":", 1)[1])
    if not match:
        raise CannotVerify(
            "the tag of reference %r is not the core's <role>-sha-<commit> form, so "
            "the core commit it was built from is unknown" % text
        )
    return match.group("role") or "cli", match.group("commit")


class GitHubCoreHistory:
    """Commit ancestry in the core repository, read through the GitHub REST API."""

    def __init__(self, owner, repo, token, opener=None, timeout=TIMEOUT_SECONDS):
        if not CORE_OWNER_PATTERN.match(owner or ""):
            raise CannotVerify("CORE_OWNER is not a valid GitHub login")
        if not CORE_REPO_PATTERN.match(repo or "") or repo in (".", ".."):
            raise CannotVerify("CORE_REPO is not a valid repository name")
        if not token:
            raise CannotVerify("no token was provided to read the core repository's history (GH_TOKEN is empty)")
        self.owner = owner
        self.repo = repo
        self._token = token
        self._open = opener or urllib.request.urlopen
        self._timeout = timeout

    def _get(self, path):
        url = "%s/repos/%s/%s/%s" % (
            API_ROOT,
            urllib.parse.quote(self.owner, safe=""),
            urllib.parse.quote(self.repo, safe=""),
            path,
        )
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": "Bearer %s" % self._token,
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "cna-rollback-schema-floor",
            },
        )
        try:
            with self._open(request, timeout=self._timeout) as response:
                body = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            raise CannotVerify("GitHub answered HTTP %s for %s" % (error.code, path)) from None
        # http.client.HTTPException covers a body cut short (IncompleteRead)
        # and a malformed response, neither of which is an OSError; ValueError
        # covers bytes that are not UTF-8 (UnicodeDecodeError) and text that is
        # not JSON. Each is an answer that cannot be read, so it is refused.
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as error:
            raise CannotVerify(
                "could not read %s from GitHub: %s: %s" % (path, type(error).__name__, error)
            ) from None
        if not isinstance(body, dict):
            raise CannotVerify("GitHub returned something other than an object for %s" % path)
        return body

    def relation(self, floor_commit, commit):
        """CONTAINS, PRECEDES or DIVERGED: how `commit` stands to the floor."""
        body = self._get(
            "compare/%s...%s?per_page=1"
            % (urllib.parse.quote(floor_commit, safe=""), urllib.parse.quote(commit, safe=""))
        )
        status = body.get("status")
        # Type first: a non-string status (a list, an object) is unhashable or
        # simply not an answer, and must refuse rather than raise TypeError.
        if not isinstance(status, str) or status not in COMPARE_STATUS:
            raise CannotVerify(
                "GitHub's comparison of %s with %s returned status %r" % (floor_commit[:7], commit[:7], status)
            )
        relation = COMPARE_STATUS[status]
        if relation == CONTAINS:
            # A pass has to be about the floor that was asked for: when the
            # image contains the floor, the merge base IS the floor commit. A
            # body that says otherwise is not the answer to this question.
            merge_base = body.get("merge_base_commit")
            merge_base_sha = merge_base.get("sha") if isinstance(merge_base, dict) else None
            if not isinstance(merge_base_sha, str) or merge_base_sha.lower() != floor_commit.lower():
                raise CannotVerify(
                    "GitHub's comparison of %s with %s said %r but its merge base is %r, not the floor commit"
                    % (floor_commit[:7], commit[:7], status, merge_base_sha)
                )
        return relation


def signed_commits(environ):
    """`{role: 40-hex commit}` from the verifier, or None when not required.

    REQUIRE_SIGNED_IMAGE_COMMIT is read exactly as
    scripts/ci/verify_image_signature.sh reads it: `true` is on, empty or
    `false` is off, and anything else is refused rather than read as off.
    SIGNED_COMMITS_FILE holds the `<role>=<sha>` lines that script appended
    after each successful verification.
    """
    setting = environ.get("REQUIRE_SIGNED_IMAGE_COMMIT", "")
    if setting in ("", "false"):
        return None
    if setting != "true":
        raise CannotVerify(
            "REQUIRE_SIGNED_IMAGE_COMMIT is %r; it must be 'true' to require the signed "
            "core commit, or 'false' or unset to leave it off" % setting
        )
    path = environ.get("SIGNED_COMMITS_FILE", "")
    if not path:
        raise CannotVerify("REQUIRE_SIGNED_IMAGE_COMMIT is true but SIGNED_COMMITS_FILE is not set")
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except (OSError, ValueError) as error:
        raise CannotVerify(
            "could not read the verified signed commits (%s): %s" % (type(error).__name__, error)
        ) from None
    signed = {}
    for number, line in enumerate(lines, 1):
        match = SIGNED_COMMIT_LINE.match(line)
        if not match:
            raise CannotVerify(
                "line %d of the verified signed commits is not <role>=<40-hex commit>: %r" % (number, line)
            )
        role, commit = match.groups()
        if signed.setdefault(role, commit) != commit:
            raise CannotVerify(
                "the verified signed commits name two core commits for the %s image: %s and %s"
                % (role, signed[role], commit)
            )
    return signed


def signed_commit_of(role, short, signed):
    """The verified signed commit for `role`, which the tag's `short` must prefix."""
    commit = signed.get(role)
    if not isinstance(commit, str) or not FULL_SHA.match(commit):
        raise CannotVerify(
            "no verified signed commit for role %s: its signature was not verified with a "
            "core commit annotation in this job" % role
        )
    if not commit.startswith(short):
        raise CannotVerify("tag names %s, signature names %s" % (short, commit))
    return commit


def check(references, floors, history, signed=None):
    """`(refusals, verified)` for every reference against every floor.

    `history` answers `relation(floor, commit)` and raises
    CannotVerify when it cannot. Nothing here returns a pass by default: a
    reference reaches `verified` only after every floor said CONTAINS.
    `signed`, when not None, is the `{role: commit}` map from signed_commits()
    and replaces the tag's short commit with the signed full one.
    """
    refusals = list(floor_problems(floors))
    verified = []
    if refusals:
        return ["cannot verify any image: " + problem for problem in refusals], verified
    if not references:
        return [
            "cannot verify: no image reference reached the migration floor check, "
            "so there is nothing to show is at or after %s" % floors[-1].commit[:7]
        ], verified
    relations = {}
    for reference in references:
        if not str(reference).strip():
            refusals.append(
                "cannot verify: an empty image reference reached the migration floor check"
            )
            continue
        try:
            role, full = core_commit_of(reference)
            if signed is not None:
                full = signed_commit_of(role, full, signed)
        except CannotVerify as reason:
            for floor in floors:
                refusals.append(cannot_verify_message(reference, floor, reason))
            continue
        passed = True
        for floor in floors:
            key = (floor.commit, full)
            try:
                if key not in relations:
                    relations[key] = history.relation(floor.commit, full)
                relation = relations[key]
            except CannotVerify as reason:
                refusals.append(cannot_verify_message(reference, floor, reason))
                passed = False
                continue
            if relation != CONTAINS:
                refusals.append(predates_message(role, reference, full, floor, relation))
                passed = False
        if passed:
            verified.append((role, reference, full))
    return refusals, verified


def predates_message(role, reference, full, floor, relation):
    how = (
        "predates"
        if relation == PRECEDES
        else "is on core history that never included"
    )
    return (
        "Deploy refused: the %s image %s was built from core commit %s, which %s "
        "core commit %s (%s), the commit that added the irreversible migration %s. "
        "That migration %s. Deploy an image built from core %s or a later commit."
        % (role, reference, full[:7], how, floor.commit, floor.origin, floor.migration,
           floor.consequence, floor.commit[:7])
    )


def cannot_verify_message(reference, floor, reason):
    return (
        "Deploy refused: cannot verify that image %s was built at or after core commit "
        "%s (%s), which added the irreversible migration %s: %s. An order that cannot "
        "be verified is refused, not passed, because that migration %s."
        % (reference, floor.commit, floor.origin, floor.migration, reason, floor.consequence)
    )


def summary(lines, environ):
    path = environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")


def unexpected_refusals(references, floors, error):
    """Refusals for an error nobody anticipated; never raises itself."""
    reason = "the check failed unexpectedly (%s: %s)" % (type(error).__name__, error)
    try:
        refusals = [
            cannot_verify_message(reference, floor, reason) for reference in references for floor in floors
        ]
    except Exception:  # the floor data itself may be what is broken
        refusals = []
    return refusals or [
        "Deploy refused: cannot verify any image against the irreversible migration floors: %s. "
        "An order that cannot be verified is refused, not passed." % reason
    ]


def main(argv=None, environ=None, history_factory=GitHubCoreHistory, floors=MIGRATION_FLOORS):
    argv = sys.argv[1:] if argv is None else argv
    environ = os.environ if environ is None else environ
    try:
        try:
            history = history_factory(
                environ.get("CORE_OWNER", ""),
                environ.get("CORE_REPO", ""),
                environ.get("GH_TOKEN", ""),
            )
            signed = signed_commits(environ)
        except CannotVerify as reason:
            refusals = [cannot_verify_message(reference, floor, reason) for reference in argv for floor in floors]
            refusals = refusals or ["cannot verify any image: %s" % reason]
            verified = []
        else:
            refusals, verified = check(list(argv), floors, history, signed)
    except Exception as error:
        # A traceback must never be the only signal: anything unanticipated
        # becomes the same annotated, summarised refusal as a known failure.
        refusals, verified = unexpected_refusals(list(argv), floors, error), []

    if refusals:
        for refusal in refusals:
            print("::error::%s" % annotation(refusal), file=sys.stderr)
        summary(
            ["## Deploy refused by the migration floor", ""]
            + ["- %s" % refusal for refusal in refusals],
            environ,
        )
        return 1

    names = ", ".join("%s (%s)" % (floor.commit[:7], floor.migration) for floor in floors)
    lines = ["## Migration floor", "", "Every image contains: %s." % names, ""]
    for role, reference, full in verified:
        print("%s: %s built from core %s, at or after every migration floor" % (role, reference, full[:7]))
        lines.append("- %s: `%s` (core `%s`)" % (role, reference, full[:7]))
    summary(lines, environ)
    return 0


if __name__ == "__main__":
    sys.exit(main())
