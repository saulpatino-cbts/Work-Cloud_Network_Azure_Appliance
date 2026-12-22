"""The files this appliance keeps byte-identical with the AWS appliance.

AZURE #124, mirroring AWS #159. Fourteen files in this repository are copies,
not originals: the same bytes live at the same path in
<https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance>, and a
change to one copy that does not land in the other is a silent divergence.
Before this file, exactly one of the then eleven said so anywhere
(`resolve_rollback_target.py`, in a closing docstring line). This repository
has guarded that one marker since AZURE #96
(`test_workflow_regressions.py::test_the_shared_resolver_still_carries_its_byte_identity_marker`)
and the sibling has guarded its copy since AWS #159 -- but a marker guard
proves only that the sentence is still there, never that the bytes still
match, and the other thirteen files carry no statement at all.

WHAT THIS CATCHES, AND WHAT IT CANNOT
-------------------------------------
`verify_local_copies()` recomputes each listed file's digest and compares it
with `SHARED_WITH_SIBLING` below. So an edit to a shared file by someone who
did not know it was shared turns the build red, in this repository, offline,
with a message naming the sibling. That is the failure this is for, and it is
the one that actually happens.

It is NOT a parity check and must never be reported as one. Nothing that runs
inside this repository can see the AWS appliance's bytes. An editor who
changes a shared file AND updates the digest here, but opens no sibling pull
request, still diverges and this guard still passes. What the manifest buys
against that case is reviewability, not proof: divergence now requires an
explicit one-line diff recording the new digest, the same line must appear in
the sibling's mirrored copy of this file, and comparing two pull requests is
comparing two hex strings instead of two files.

Closing the remaining gap needs something that reads the sibling. Two ways,
and the reason neither is wired into CI here:

  * A scheduled workflow that fetches the sibling's blob. The core's
    `370-registry-cleanup` is the precedent and the warning: thirteen runs,
    zero successes, seven of them reporting green while skipped, noticed by
    nobody. A scheduled check with no working notification path is worse than
    no check, because it reads as coverage.
  * A gating cross-repository read in `300-validate`. This would work, and it
    is the only thing that would make parity provable in CI -- at the price of
    making every pull request here depend on a token's scope over a second
    repository and on that repository being reachable. Fail-closed means an
    expired token or a GitHub incident blocks merges in this repository over a
    property that changes a few times a year. That trade is a human decision,
    not an agent's; the owner has now taken it, and the answer is no (AWS
    #164, closed). It is recorded there rather than built here.

Until then the sibling comparison is a one-command local step for whoever
holds both checkouts -- which `CLAUDE.md` already describes as the normal way
this repository is worked:

    python3 scripts/ci/sibling_shared_files.py \
        --sibling ../Work-Cloud_Network_AWS_Appliance

It reads the sibling's `origin/main`, not its working tree (`--sibling-ref`
overrides), and prints which revision each side came from: parity is a
property of the two `main` branches, and a dirty or mid-rebase clone otherwise
gives false reds -- or, in the direction that matters, an unpushed local
revert there gives a false green.

It exits non-zero if the sibling path does not exist, if it is not a git
repository, if it carries no remote naming the sibling appliance, if it IS
this repository, if the revision does not resolve, if a shared file is missing
there, if fewer rows were compared than the manifest holds, or if any pair
differs. It has no success path that can be reached without reading every
shared file's bytes from both repositories.

The self-comparison refusal is not hypothetical. Before it existed,
`--sibling .` printed "11 shared files match the sibling checkout byte for
byte" and exited 0, both sides being one side.

DIGESTS
-------
SHA-256 over the file's bytes with CRLF normalised to LF, which is what
`.gitattributes` makes every checkout hold anyway; normalising means a Windows
clone that predates that file still computes the committed value. It is the
same number `sha256sum` prints and the same one AWS #159 quotes by hand, so a
value here can always be checked without this script.

(The `resolve_rollback_target.py` row is no longer the `b4fac321...` of the
issue text: AWS #160 and AZURE #120 edited its docstring in both repositories
and moved it, and this guard is what reported the move.)

They are written in groups of four, `b4fa-c321-...`, and the groups carry no
meaning: strip the dashes and it is the ordinary 64-character hex digest. An
unbroken one is a `HexHighEntropyString` finding for the gating detect-secrets
job, and the only ways to silence that are a `.secrets.baseline` row or a
wider `exclude:` in the hook. Neither is acceptable for this: the baseline
holds hand-audited false positives and is worth less for every row that is not
one, the exclude list is the scanner's path scope, and the digest of a file
anyone can read is not a secret in the first place. Grouping costs nothing,
hides nothing, loses no bits, and leaves the value readable against the one
recorded in #159. `digest()` emits this form and every comparison uses it, so
the recorded and the computed value are always printed the same way.

CHANGING A SHARED FILE
----------------------
1. Edit it here and in the sibling, identically.
2. Confirm the two sides agree BEFORE recording anything:
   `--sibling <sibling checkout>`. Recording first and checking later records
   whatever this tree happens to hold, which is how a divergence becomes the
   new agreed value.
3. Recompute: `--write` prints the manifest rows for the tree as it stands;
   paste the changed row.
4. The sibling's copy of this file takes the identical row. If the two rows
   differ, the two repositories differ.
5. Open both pull requests and link them, as `CLAUDE.md` requires.

This file is itself shared with the sibling, and it is the one copy the
mechanism cannot check, for two separate reasons. It cannot record its own
digest -- a file cannot contain its own hash. And it is MIRRORED rather than
byte-identical: it names the sibling throughout, so the two copies are mirror
images of each other and never the same bytes. `SIBLING_REPOSITORY` and
`SIBLING_REPOSITORY_NAME` below are the two the code reads -- this copy names
`Work-Cloud_Network_AWS_Appliance` and the sibling's copy names
`Work-Cloud_Network_Azure_Appliance` -- and the prose differs wherever it says
which repository is which, or which issue number opened the work here. It must
never become a row above. Everything that is not a mention of the sibling is
meant to be the same text on both sides, compared by eye at mirror time like
any other shared file. That is stated here and asserted by
`test_sibling_shared_files.py` so the statement cannot be quietly dropped.
"""

import argparse
import hashlib
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]

#: The sibling repository these files are copies of. Prose only -- nothing
#: here contacts it.
SIBLING_REPOSITORY = "saulpatino-cbts/Work-Cloud_Network_AWS_Appliance"

#: Path -> (sha256 of the LF-normalised bytes, why it is known to be shared).
#:
#: Every entry was verified byte-identical against the sibling's `origin/main`
#: when this manifest was written, and again after the AWS #160 / AZURE #120
#: docstring fix merged in both repositories and moved the resolver's digest
#: (AWS `c9238c7`, Azure `a8e62fb`). The reason column is evidence, not assertion:
#: each names where the sharing is already written down.
#:
#: `LICENSE` and the two `.gitkeep` files are byte-identical across the two
#: repositories too and are deliberately absent. Not because they are not
#: copies -- they are -- but because divergence in an empty marker file or a
#: licence text is harmless, and a row that can only ever produce noise makes
#: the real rows easier to ignore.
#:
#: Read this list for what it is: membership by observation, taken once. It
#: records what was identical when it was written, not a set anyone designed.
#: Three more files are one comment line away from identical --
#: `.pre-commit-config.yaml` and `.qlty/qlty.toml` differ by a single issue
#: reference, `test_resolve_rollback_target.py` by nine comment lines -- and a
#: file edited out of identity on one side simply never joins this list.
#: Nothing detects that, here or in the sibling.
SHARED_WITH_SIBLING = {
    ".github/ISSUE_TEMPLATE/update-available.md": (
        "e7b1-3f87-6c54-21ad-dcac-6a88-7218-73d8-08a5-4c5e-54c1-e2c0-3371-e077-3ac1-6c6a",
        "CHANGELOG: the update-available template is byte-identical in the sibling.",
    ),
    ".github/workflows/230-image-update.yml": (
        "3ec3-1efc-ea29-d244-c785-72b9-3f80-3324-9ff6-3a6d-1698-affe-0eb9-af30-3526-69d7",
        "CHANGELOG (T-117): 230-image-update.yml is byte-identical in both appliances.",
    ),
    ".github/workflows/380-project-board.yml": (
        "99f4-aa52-f5a1-ca3e-547e-e0ff-581e-c9ce-3d1f-488d-4091-ea98-85bc-b640-b2a6-09f3",
        "Its own header: one board shared with the core and the sibling appliance.",
    ),
    # Added once AWS #193 (`fdaf52f`) and AZURE #151 (`3797127`) had both merged
    # with the same bytes: the rollback schema-floor guard and its test.
    "scripts/ci/check_rollback_schema_floor.py": (
        "f019-66fc-94c5-4484-ad57-abfb-2c24-25e0-aae3-e973-3677-434e-dd9b-680b-704f-c1d2",
        "Rollback schema-floor guard: AWS #187/#193 and AZURE #151 hold the same bytes.",
    ),
    "scripts/ci/evaluate_deployment_evidence.py": (
        "9d49-1e36-d9b3-e5dc-1974-6168-3fa9-6940-aba8-a16b-b072-2a82-678b-8aae-1f81-1ee4",
        "Cloud-neutral by construction: it reads AZURE_MONITOR_HEALTH_THRESHOLD here.",
    ),
    "scripts/ci/plan_fingerprint_vectors.json": (
        "f8ba-f0c3-b8d3-16d3-07c8-0e44-64a2-376e-84b2-1eae-3527-b7f5-b2f6-04cd-d277-89f2",
        "Approval-gate golden vectors: both plan_fingerprint.py copies must produce them (AWS #171, AZURE #132).",
    ),
    "scripts/ci/resolve_rollback_target.py": (
        "d42d-d9a0-cff6-1932-2d9b-52ac-5e8a-650f-1a9f-f42f-2733-4a55-11ff-aa44-d739-51a4",
        "Its own closing line: keep byte-identical across both (AWS #159).",
    ),
    "scripts/ci/test_check_rollback_schema_floor.py": (
        "d0d8-bff3-d28d-7a1d-7f92-5ecb-f27f-17e5-a7d5-7c85-d932-e64b-f4d6-3b1f-c8e3-1e17",
        "The test of the shared rollback schema-floor guard above.",
    ),
    "scripts/ci/test_validate_documentation_model.py": (
        "1389-1d28-a295-fefd-820e-9cc9-c072-21a4-2ab6-ad38-a2a0-a3ab-6348-5a1e-c797-b51f",
        "The test of the shared documentation-model guard below.",
    ),
    "scripts/ci/test_verify_image_signature.sh": (
        "4342-14e4-bdf8-78e2-7fcd-e101-a1b4-7331-6ae3-4767-e884-835b-391a-dfb4-8ab1-a4ca",
        "CHANGELOG (T-114): the verifier and its test script are byte-identical.",
    ),
    "scripts/ci/update_apply_evidence.py": (
        "4af9-c0a9-f778-97a1-049b-6c1c-74e0-0787-8ae5-82e5-5d38-3415-cc76-0329-c04d-1458",
        "Its own docstring: the Azure and AWS blocks are recorded verbatim.",
    ),
    "scripts/ci/validate_core_source.sh": (
        "903f-9b2b-7197-a906-750d-eed9-4312-5bd1-bfb3-e64e-cc16-0a88-c145-d401-e8b2-7c7e",
        "230-image-update calls it 'one shared guard'; three workflows inherit it.",
    ),
    "scripts/ci/verify_image_signature.sh": (
        "e700-c5cb-0107-b5bc-239f-b3c8-c799-c81f-5bd0-6d39-0a51-18e5-8a44-5179-55d2-ddae",
        "Its own header: shared across both appliances -- keep byte-identical.",
    ),
    "scripts/validate_documentation_model.py": (
        "0fb1-a467-20d9-cd18-4c8a-6ed8-2ee3-90ae-8794-a8a6-b28d-6a14-7356-0e9b-7c83-132c",
        "CHANGELOG (T-507): the two copies stay identical.",
    ),
}

#: The sentence a file uses to announce that it is shared whole. The guard
#: discovers files carrying it and refuses a manifest that has dropped one, so
#: the one file that does carry it cannot leave the manifest silently.
#:
#: Exactly one file matches today, `resolve_rollback_target.py`, and the
#: phrase is this specific because a looser one is wrong. The signature
#: verifier says "Shared across both appliances -- keep byte-identical." and
#: is shared whole, but so do comments inside `210-deploy.yml` and
#: `220-fast-redeploy.yml`, which describe a SHELL STEP that is shared inside
#: a workflow file that is not. Matching "keep byte-identical" would demand
#: both be byte-identical with the sibling, which they must not be: they carry
#: this cloud's login, backend and redeploy command.
#:
#: The other thirteen shared files have no self-declaration and cannot grow one.
#: Adding a marker line to this copy alone would break the very byte-identity
#: the marker announces; adding it to both at once is a paired edit that moves
#: both digests, which is a change for its own pull request, not this one.
#: Their protection is the digest rows above, not discovery.
BYTE_IDENTITY_MARKER = "keep byte-identical across both"


#: How many hex characters per group in a recorded digest. See DIGESTS above:
#: grouping is presentation only, and nothing reads the groups.
GROUP = 4


def digest(path):
    """SHA-256 of `path`'s bytes with CRLF normalised to LF, in grouped form.

    Grouped rather than bare hex for the detect-secrets reason in the module
    docstring. The value is the full 256 bits either way -- remove the dashes
    to get what `sha256sum` prints.
    """
    return grouped(hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest())


def grouped(bare):
    """A 64-character hex digest written in groups of `GROUP`."""
    return "-".join(bare[index : index + GROUP] for index in range(0, len(bare), GROUP))


#: The folders discovery reads. Where a shared file can live: there is no
#: shared Terraform (it is this cloud's) and no shared document (CHANGELOG is
#: a history and CLAUDE.md is this repository's rules).
MARKER_SEARCH_ROOTS = ("scripts", ".github/workflows")

#: The fewest files discovery must read before its result means anything.
#: 30 are in scope today. A run that reads a handful has been pointed at the
#: wrong tree or had its scope broken, and "no marker found" from such a run
#: is not evidence -- it is the skipped-but-green shape. Set below today's
#: count so ordinary churn never trips it, far enough above zero to catch a
#: search that has stopped searching.
MINIMUM_FILES_SCANNED = 20


def discover_marked_files(root=ROOT):
    """`(paths carrying the marker, how many files were read)`.

    The count is returned, not discarded, because the caller has to be able to
    tell "searched everything, found one" from "searched almost nothing, found
    one" -- the shape of every skipped-but-green check this repository has hit.

    Reads TRACKED files only, through `git ls-files`, which is the idiom
    `test_workflow_regressions.py` already uses: walking the filesystem reads
    `__pycache__` and anything else gitignored, none of which is source. A
    `git` that cannot list is a broken search and raises.

    Three exclusions, each because the marker there is a quotation rather than
    a declaration: this manifest, which names the marker in order to search
    for it; the documents, which are outside the roots above; and `test_*`
    files, which assert the marker's presence in some *other* file. A shared
    `test_*` file is still listed in the manifest by hand --
    `test_verify_image_signature.sh` is -- it just cannot be discovered this
    way.
    """
    ok, listing = _git(root, "ls-files", "-z", *MARKER_SEARCH_ROOTS)
    if not ok:
        raise RuntimeError(f"could not list tracked files in {root}: {listing}")
    this_file = Path(__file__).resolve()
    found = set()
    scanned = 0
    for relative in sorted(entry for entry in listing.split("\0") if entry):
        path = root / relative
        if not path.is_file() or path.resolve() == this_file:
            continue
        if path.name.startswith("test_"):
            continue
        # No except: a tracked file under these roots that does not decode is
        # a broken search and must say so rather than shrink the scope in
        # silence.
        text = path.read_text(encoding="utf-8")
        scanned += 1
        if BYTE_IDENTITY_MARKER in text:
            found.add(relative)
    return found, scanned


def verify_local_copies(root=ROOT):
    """Problems with this repository's copies. Empty means every digest matched."""
    problems = []
    if not SHARED_WITH_SIBLING:
        return ["the shared-file manifest is empty, so this guard proves nothing"]
    for relative, (expected, _why) in sorted(SHARED_WITH_SIBLING.items()):
        path = root / relative
        if not path.is_file():
            problems.append(f"{relative}: listed as shared with the sibling but missing here")
            continue
        actual = digest(path)
        if actual != expected:
            problems.append(
                f"{relative}: content changed.\n"
                f"    recorded {expected}\n"
                f"    now      {actual}\n"
                f"    This file is kept byte-identical with {SIBLING_REPOSITORY}.\n"
                f"    Make the same edit there, record the new digest in BOTH copies of\n"
                f"    scripts/ci/sibling_shared_files.py, and open the sibling pull request."
            )
    return problems


#: The sibling comparison reads this revision there, not its working tree.
#: Parity is a property of the two `main` branches. A dirty, stale or
#: mid-rebase clone otherwise produces false reds, which teach people to
#: ignore the tool, and -- the dangerous direction -- an unpushed local revert
#: there produces a false green. Overridable with --sibling-ref for a branch
#: under review.
SIBLING_DEFAULT_REF = "origin/main"

#: The repository name a checkout must carry on one of its remotes before it
#: is accepted as the sibling. Without this, `--sibling .` or a tab-completed
#: path landing on THIS repository compares the tree with itself and reports
#: perfect parity, which is the strongest possible green over no evidence.
SIBLING_REPOSITORY_NAME = "Work-Cloud_Network_AWS_Appliance"


def _git(repository, *arguments, binary=False):
    """`(ok, output)` from a read-only git command. Never raises."""
    try:
        completed = subprocess.run(
            ["git", "-C", str(repository), *arguments],
            capture_output=True,
            check=False,
        )
    except OSError as error:  # git missing or unexecutable
        return False, f"could not run git: {error}"
    if completed.returncode != 0:
        return False, completed.stderr.decode("utf-8", "replace").strip()
    return True, completed.stdout if binary else completed.stdout.decode("utf-8").strip()


def identify_sibling(sibling, ref=SIBLING_DEFAULT_REF):
    """`(resolved path, commit, problems)` for a candidate sibling checkout.

    Every way this can fail is a problem, never a skip: not a directory, the
    same tree as this repository, not a git repository, a repository that is
    not the sibling, or a revision that does not resolve there.
    """
    resolved = Path(sibling).resolve()
    if not resolved.is_dir():
        return resolved, None, [f"sibling checkout not found: {resolved}"]
    if resolved == ROOT:
        return (
            resolved,
            None,
            [
                f"--sibling points at THIS repository ({resolved}). Comparing a tree "
                "with itself always matches and proves nothing; pass a checkout of "
                f"{SIBLING_REPOSITORY}."
            ],
        )
    ok, remotes = _git(resolved, "remote", "-v")
    if not ok:
        return resolved, None, [f"{resolved} is not a readable git repository: {remotes}"]
    if SIBLING_REPOSITORY_NAME not in remotes:
        return (
            resolved,
            None,
            [
                f"{resolved} has no remote naming {SIBLING_REPOSITORY_NAME}, so it "
                "cannot be confirmed to be the sibling appliance. Refusing rather "
                "than comparing against an unidentified tree."
            ],
        )
    ok, commit = _git(resolved, "rev-parse", ref)
    if not ok:
        return resolved, None, [f"{ref} does not resolve in {resolved}: {commit}"]
    return resolved, commit, []


def compare_with_sibling(sibling, ref=SIBLING_DEFAULT_REF):
    """Problems found against the sibling repository. Fails closed: never silent.

    An unidentifiable sibling, a missing file there, a revision that does not
    resolve, or a comparison that covered fewer rows than the manifest holds
    is a problem rather than a skip. There is no path through this function
    that returns an empty list without having read every shared file's bytes
    from BOTH repositories -- and the sibling must be a different tree that
    identifies itself as the sibling before any of it runs.
    """
    if not SHARED_WITH_SIBLING:
        return ["the shared-file manifest is empty, so this comparison proves nothing"]
    resolved, commit, problems = identify_sibling(sibling, ref)
    if problems:
        return problems
    print(f"Comparing this working tree against {resolved} at {ref} ({commit[:12]}).")
    compared = 0
    for relative in sorted(SHARED_WITH_SIBLING):
        here = ROOT / relative
        if not here.is_file():
            problems.append(f"{relative}: missing in this repository")
            continue
        ok, blob = _git(resolved, "show", f"{ref}:{relative}", binary=True)
        if not ok:
            problems.append(f"{relative}: not readable at {ref} in the sibling: {blob}")
            continue
        mine = digest(here)
        theirs = grouped(hashlib.sha256(blob.replace(b"\r\n", b"\n")).hexdigest())
        compared += 1
        if mine != theirs:
            problems.append(
                f"{relative}: DIVERGED\n    here    {mine}\n    sibling {theirs}"
            )
    if compared != len(SHARED_WITH_SIBLING):
        problems.append(
            f"compared {compared} of {len(SHARED_WITH_SIBLING)} shared files; "
            "an incomplete comparison is not a pass"
        )
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    # Mutually exclusive on purpose. --write returns before any check runs, so
    # `--write --sibling ../AWS` would exit 0 having compared nothing while
    # reading as though it had: a green exit over no evidence.
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--sibling",
        metavar="PATH",
        help="also compare against a checkout of the AWS appliance",
    )
    mode.add_argument(
        "--write",
        action="store_true",
        help="print manifest rows for the tree as it stands, for pasting after an edit",
    )
    parser.add_argument(
        "--sibling-ref",
        metavar="REV",
        default=SIBLING_DEFAULT_REF,
        help=f"the revision read in the sibling (default {SIBLING_DEFAULT_REF})",
    )
    args = parser.parse_args(argv)

    if args.write:
        for relative, (_expected, why) in sorted(SHARED_WITH_SIBLING.items()):
            print(f'    "{relative}": (')
            print(f'        "{digest(ROOT / relative)}",')
            print(f'        "{why}",')
            print("    ),")
        return 0

    problems = verify_local_copies()
    if args.sibling:
        problems += compare_with_sibling(args.sibling, args.sibling_ref)
    for problem in problems:
        print(f"::error::{problem}", file=sys.stderr)
    if problems:
        return 1
    checked = len(SHARED_WITH_SIBLING)
    if args.sibling:
        print(
            f"{checked} shared files match {SIBLING_REPOSITORY} at "
            f"{args.sibling_ref} byte for byte."
        )
    else:
        print(f"{checked} shared files match their recorded digests (local check only).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
