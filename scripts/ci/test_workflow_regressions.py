"""Offline tests of the workflow shell bodies and their safety assertions."""

import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
TERRAFORM = ROOT / "infra" / "terraform"
WORKER = re.compile(r"\bworker", re.IGNORECASE)

#: The single guard on the upstream image producer. Every workflow that trusts
#: `vars.CORE_OWNER` / `vars.CORE_REPO` calls this one script. Inline copies
#: drifted in the sibling appliance -- its 100 accepted a CORE_REPO of `.` and
#: `..` while its 230 and 320 rejected them (board AWS ARCH-17) -- and this
#: repository mirrors the structural fix (issue #77) so the same cannot start
#: here. One file cannot drift from itself.
CORE_SOURCE_GUARD = "scripts/ci/validate_core_source.sh"
#: The three values the guard owns. Matched as whole identifiers, so
#: `CORE_REPO_URL` in verify_image_signature.sh is not one of them.
CORE_SOURCE_VARIABLE = re.compile(
    r"(?<![A-Z0-9_])(?:CORE_OWNER|CORE_REPO|IMAGE_SIGNING_IDENTITY)(?![A-Z0-9_])"
)
#: Any construct that *decides something* about a value, rather than merely
#: passing it on. A rule looking only for `"$CORE_REPO" =~` misses every other
#: way the same check can be written -- an unquoted left side, reversed
#: operands, `case`, POSIX `[ ]`, and a `grep` pipeline, which is the very form
#: the guard script's own comment warns against. Deny the whole family.
#: `\s=\s` is the POSIX `[ "$x" = "y" ]` form. A shell assignment never has
#: spaces around its `=`, so this does not fire on one.
VALUE_DECISION = re.compile(r"=~|==|!=|\s=\s|\bgrep\b|\bcase\b|\s-eq\b|\s-ne\b|\bexpr\b")
#: Re-deriving the expected signing identity is the other half of what drifted,
#: and it needs no comparison operator to do it. A plain `=` would be far too
#: noisy -- `?ref=main` inside the manifest URL, and reading the variable into a
#: local -- so match the identity itself. Only the guard may build this string.
IDENTITY_DERIVATION = re.compile(r"200-build-images\.yml@refs/heads/\w+")
#: Files the inline-guard sweep reads. The guard script is the one place the
#: patterns are allowed to live; this file has to spell the shapes out to
#: detect them.
INLINE_SWEEP_EXCLUDED = frozenset(
    {CORE_SOURCE_GUARD, "scripts/ci/test_workflow_regressions.py"}
)
#: A workflow that binds either variable from a repository variable is a
#: workflow that trusts the upstream producer, so it must run the guard.
CORE_SOURCE_CONSUMER = re.compile(r"\$\{\{\s*vars\.CORE_(?:OWNER|REPO)\s*\}\}")
#: The same trust, reached through a shell variable -- what a workflow-level
#: `env:` binding looks like from inside a job that only reads it.
SHELL_CORE_READ = re.compile(r"\$\{?CORE_(?:OWNER|REPO)(?![A-Z0-9_])")
#: The real upstream producer, from CLAUDE.md. The guard must accept it.
REAL_CORE_OWNER = "saulpatino-cbts"
REAL_CORE_REPO = "Work-Cloud_Network_Core"
APP_TOKEN_ACTION = "actions/create-github-app-token@"


def _resolve_bash():
    """A bash that can actually start a process, or None.

    On Windows a bare `bash` can resolve to the WSL launcher, which answers
    every invocation with `execvpe(/bin/bash) failed` and exit 1. That turns
    every positive fixture below into a false failure and -- worse -- every
    negative one into a false pass, so a guard regression would look green.
    Probe for a bash that returns the exit code it was asked for, and skip
    rather than pretend when none is found.
    """
    seen = []
    for candidate in (
        shutil.which("bash"),
        "/bin/bash",
        r"C:\Program Files\Git\bin\bash.exe",
    ):
        if not candidate or candidate in seen:
            continue
        seen.append(candidate)
        try:
            probe = subprocess.run(
                [candidate, "-c", "exit 7"], capture_output=True, timeout=10
            )
        except OSError:
            continue
        if probe.returncode == 7:
            return candidate
    return None


BASH = _resolve_bash()


def require_bash(case):
    """Skip a shell test when no bash on this host can run one -- never in CI."""
    if BASH is None:
        if os.environ.get("CI"):
            case.fail("CI is set but no bash can execute: these guards would skip silently.")
        case.skipTest("no bash on this host that can start a process")


def require_jq(case):
    """Skip a test whose shell body shells out to `jq` when it is absent.

    Same discipline as require_bash: a missing local tool is a skip that says
    so, never a pass and never a failure blamed on the code under test. CI
    (ubuntu-latest) ships jq, so a skip there is a fault.
    """
    if not shutil.which("jq"):
        if os.environ.get("CI"):
            case.fail("CI is set but `jq` is absent: this guard would skip silently.")
        case.skipTest("jq is not installed on this host (GitHub-hosted runners have it)")


def invokes_core_source_guard(step):
    """True when the step *runs* the guard, not merely mentions it.

    Every call site carries a comment naming the script, and a mutation showed
    that an `in step["run"]` check is satisfied by the comment alone -- so
    reverting the call while leaving the comment looked compliant.
    """
    body = str(step.get("run", ""))
    return any(
        CORE_SOURCE_GUARD in line.split("#", 1)[0] for line in body.splitlines()
    )


def run_core_source_guard(owner, repo, identity):
    """Run the real guard script with the three variables the workflows give it."""
    return subprocess.run(
        [BASH, str(ROOT / CORE_SOURCE_GUARD)],
        capture_output=True,
        text=True,
        timeout=10,
        cwd=str(ROOT),
        env={
            **os.environ,
            "CORE_OWNER": owner,
            "CORE_REPO": repo,
            "IMAGE_SIGNING_IDENTITY": identity,
        },
    )

APP_TOKEN_ACTION = "actions/create-github-app-token@"
# A credential on a command line is visible in /proc/<pid>/cmdline to every
# process in the job; CLAUDE.md forbids it. Both forms below put one there.
# The `(` lets the guard see a header built inside a bash array: H=(-H "...").
CURL_HEADER_ARGUMENT = re.compile(r"(?:^|[\s(])(?:-H|--header)\s+[\"']?Authorization:")
CURL_USER_ARGUMENT = re.compile(r"(?:^|[\s(])(?:-u|--user)\s+[\"']?[^\s\"']*\$")
# `RE_NAME='...'` declarations inside a workflow's shell body.
SHELL_PATTERN_DECLARATION = re.compile(r"^\s*(RE_[A-Z0-9_]+)=(.+)$", re.MULTILINE)
INTERPOLATED_NAMESPACE = "${DOCKERHUB_NAMESPACE}"

#: The only `permission-*` grants above `read` this repository allows, as
#: (workflow, job, permission) — every other App token must be read-only.
#: 210's apply job creates and updates the workload's two
#: `github_actions_environment_variable` resources; nothing else writes.
ALLOWED_APP_TOKEN_WRITES = frozenset(
    {
        ("210-deploy.yml", "apply", "permission-environments"),
    }
)


def github_output(text):
    """Parse a $GITHUB_OUTPUT file the way the Actions runner does.

    Two forms are legal and 230 writes the second: `KEY=VALUE` on one line, and
    a heredoc `KEY<<DELIMITER` whose value runs until a line equal to DELIMITER.
    230's `emit` helper uses the heredoc with a random delimiter so a value can
    neither forge a second key nor close its own block (AZURE ARCH-13); a parser
    that only understood `KEY=VALUE` would read the delimiter line as a key and
    miss the value entirely, which is how this parser came to exist.
    """
    values = {}
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        if not line:
            continue
        if "<<" in line and ("=" not in line or line.index("<<") < line.index("=")):
            key, delimiter = line.split("<<", 1)
            body = []
            while index < len(lines) and lines[index] != delimiter:
                body.append(lines[index])
                index += 1
            if index >= len(lines):
                raise AssertionError(f"heredoc for {key!r} is never closed by {delimiter!r}")
            index += 1
            values[key] = "\n".join(body)
        elif "=" in line:
            key, value = line.split("=", 1)
            values[key] = value
        else:
            raise AssertionError(f"line is neither KEY=VALUE nor KEY<<DELIMITER: {line!r}")
    return values


def top_level_alternatives(pattern):
    """Split an ERE on its top-level `|`, leaving groups and classes intact."""
    parts, depth, current = [], 0, ""
    for character in pattern:
        if character in "([":
            depth += 1
        elif character in ")]":
            depth -= 1
        if character == "|" and depth == 0:
            parts.append(current)
            current = ""
        else:
            current += character
    parts.append(current)
    return parts


def step_scripts(workflow):
    """Every shell body in a parsed workflow, as (job, step name, script)."""
    for job_name, job in (workflow.get("jobs") or {}).items():
        for step in job.get("steps") or []:
            if "run" in step:
                yield job_name, step.get("name", step.get("id", "")), step["run"]



class _NoDuplicateKeysLoader(yaml.SafeLoader):
    """SafeLoader that records a repeated mapping key instead of silently keeping the last."""

    duplicates: list

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            if key in seen:
                self.duplicates.append((key, key_node.start_mark.line + 1))
            seen.add(key)
        return super().construct_mapping(node, deep)


def duplicate_keys(text):
    loader = _NoDuplicateKeysLoader(text)
    loader.duplicates = []
    try:
        loader.get_single_data()
    finally:
        loader.dispose()
    return loader.duplicates


#: Three-digit workflow numbers this repository may name *as bare numbers*
#: although no file for them exists here, because another repository owns them.
#:
#: - 200: the core's `200-build-images.yml`. This appliance points operators at
#:   it in prose that does not always spell the slug out -- "Run workflow 200,
#:   then workflow 210 for the first deployment"
#:   (scripts/Initialize-CnaGitHubSecrets.ps1), "run workflow
#:   `200 · Build Container Images`" (100-validate-prereqs).
#:
#: This allowance is deliberately narrow: it applies only to a *bare* reference
#: (see STRUCTURED_SHAPES). A reference that spells out a filename or a slug,
#: such as `200-build-everything.yml`, is never excused by it -- it has to match
#: EXTERNAL_WORKFLOW_SLUGS instead. Without that split, excusing the number 200
#: would excuse every 200-something on every line, and a real dangling
#: reference would hide behind the allowance. That is not hypothetical: the
#: first version of this guard did exactly that, and an adversarial review of
#: the port to the sibling appliance proved `200-build-everything.yml` passing
#: in silence.
EXTERNAL_WORKFLOW_NUMBERS = frozenset({"200"})

#: Workflow slugs that a *structured* reference may name although no file for
#: them exists here. Each entry is matched whole: the text must be the slug and
#: then stop, or continue with something that cannot be part of a slug (`.yml`,
#: a space, a backtick). A bare `startswith` would excuse `390-scan-images-v2`,
#: which is exactly the shape a rename takes -- the same review proved that too.
#:
#: - 200-build-images, 390-scan-images: the core's, per the core's CLAUDE.md --
#:   it signs in one and re-verifies the published digests in the other.
#:   A bare `390` in this repository is still a finding, which is what caught
#:   the original: CLAUDE.md gained `390-scan-images.yml` (contract item 5, the
#:   cosign pin inventory) in the same merge window that added this guard, and
#:   the two were green apart and red together.
#: - 370-registry-cleanup: the core's, and named here only as a cautionary
#:   precedent -- thirteen runs, zero successes, seven reporting green while
#:   skipped. AZURE #124 cites it in `sibling_shared_files.py` and its guard as
#:   the reason no scheduled cross-repository check was added. Allowing the
#:   slug rather than the number 370 keeps a real dangling `370-something`
#:   here detectable.
#: - 999-build-images: the reserved "this must never resolve" number that the
#:   negative fixtures feed to the signing-identity guards, expecting
#:   rejection (scripts/ci/test_validate_client_config.sh,
#:   scripts/ci/test_signing_identity_preflight.py -- both outside the excluded
#:   file, so the allowance is load-bearing here). Allowing the slug rather
#:   than the number 999 keeps the hole exactly the size of the fixture.
#:   test_no_workflow_uses_a_reserved_fixture_number keeps the number unreal.
EXTERNAL_WORKFLOW_SLUGS = frozenset(
    {
        "200-build-images",
        "370-registry-cleanup",
        "390-scan-images",
        "999-build-images",
    }
)

#: Reserved for negative fixtures; no workflow here may ever take one.
RESERVED_FIXTURE_NUMBERS = frozenset({"999"})

#: Files the workflow-number guard does not read.
#:
#: CHANGELOG.md is excluded on purpose. It is a history, and a history must keep
#: naming workflows that were retired (the key-sync workflow, the split deploy
#: pair imported from the core). Rewriting those entries to point at today's
#: files would make the record false, so the guard must not force it.
#:
#: This file is excluded because it is the detector: it has to spell out retired
#: numbers in its own docstrings and fixtures for the tests below to mean
#: anything. Nothing is lost — every workflow it opens is opened by name, so a
#: rename breaks those tests directly. Everything else tracked is in scope.
WORKFLOW_NUMBER_EXCLUDED_FILES = frozenset(
    {"CHANGELOG.md", "scripts/ci/test_workflow_regressions.py"}
)

#: Tracked files skipped by name because they are machine-written, not prose:
#: the Terraform lock file is pages of hex provider hashes. Named exactly
#: rather than by `.hcl` suffix — a `.tflint.hcl` or a policy file is prose a
#: human wrote and must stay in scope.
WORKFLOW_NUMBER_EXCLUDED_BASENAMES = frozenset({".terraform.lock.hcl"})

#: Binary suffixes. The decode failure below would skip these anyway; naming
#: them keeps that path reserved for files that are *unexpectedly* undecodable,
#: which is now an error rather than a silent skip.
WORKFLOW_NUMBER_EXCLUDED_SUFFIXES = frozenset(
    {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".woff", ".woff2"}
)

#: The shapes that mean "this three digits is a workflow". A bare `\d{3}` would
#: match ports (5432), HTTP statuses (404), byte counts and years, so each
#: pattern requires a token that only a workflow reference carries.
#:
#: Each pattern opens with `(?<![-\w.])` so a three-digit group that is part of a
#: longer identifier is never read as a workflow: the backlog ids `R-006` and
#: `T-741`, a version like `1.210`, a hyphenated word.
#:
#: What this catches:
#:   * `210-deploy.yml`, `.github/workflows/230-image-update.yml`  — filename
#:   * `340-sync-keys` written without the extension                — NNN-slug
#:   * `workflow 210`, `workflows 350`, "workflow \`210\`"          — the word
#:   * `210 · Deploy` (the display-name form, backticked or bare)  — the dot
#:   * `210's plan job`                                            — possessive
#:
#: What it does NOT catch, by design, so the next reader does not over-trust it:
#:   * a backticked bare number on its own, \`211\`. A shape for it existed and
#:     was removed: it is the one shape carrying no workflow-specific token, so
#:     it reads every backticked port, HTTP status, file mode and exit code as
#:     a workflow — \`443\`, \`404\`, \`503\`, \`600\`, \`127\` all matched. A census
#:     over every tracked file in this repository and the sibling found it
#:     contributing no real detection in either: its one unique match was the
#:     band label in README ("\`200\` deploy/update"), itself a false positive.
#:     It cost false failures and bought nothing;
#:   * the later members of a slash-joined run such as `350/360` or `211/212`:
#:     only the first is next to the cue. A shape for the run itself was tried
#:     and removed — it matched the HTTP status list `200/302/307` in 210, which
#:     is exactly the false positive this design is meant to avoid;
#:   * a bare number in running prose ("run 211 next", "the 211 job") with no
#:     `·`, no possessive, no slug and no preceding "workflow" —
#:     a number only ever written that way can still rot;
#:   * a number spelled with a name but no separator, e.g. `211deploy`;
#:   * a number reached through a variable or built by concatenation;
#:   * anything in an excluded file or a skipped suffix above.
#:
#: Roughly half of this repository's real references are in forms no shape
#: catches ("the same inputs as the AWS appliance's 210"). This guard covers
#: the structured forms; it is not a claim of total coverage.
FILENAME_SHAPE = re.compile(r"(?<![-\w.])(?P<number>\d{3})-[A-Za-z0-9._-]*\.ya?ml\b")
SLUG_SHAPE = re.compile(r"(?<![-\w.])(?P<number>\d{3})-[a-z][a-z0-9]{2,}(?:-[a-z0-9]+)*\b")

#: Shapes whose matched text names a *particular* workflow, not just a number.
#: Only EXTERNAL_WORKFLOW_SLUGS can excuse one of these; the bare-number
#: allowance must not, or `200-build-everything.yml` rides in on `200`.
STRUCTURED_SHAPES = (FILENAME_SHAPE, SLUG_SHAPE)

#: Shapes that identify a bare number by the company it keeps. The bare-number
#: allowance applies to these.
BARE_SHAPES = (
    re.compile(r"\bworkflows?\s+[`\"']?(?<![-\w.])(?P<number>\d{3})\b"),
    re.compile(r"(?<![-\w.])(?P<number>\d{3})\s+·"),
    re.compile(r"(?<![-\w.])(?P<number>\d{3})'s\b"),
)

WORKFLOW_NUMBER_SHAPES = STRUCTURED_SHAPES + BARE_SHAPES

#: A slug allowance ends at the slug. Anything that could continue it —
#: another letter, digit or hyphen — means this is a different workflow.
SLUG_CONTINUES = re.compile(r"[A-Za-z0-9-]")


def existing_workflow_numbers():
    """The three-digit prefixes of the workflow files that actually exist."""
    numbers = set()
    for path in WORKFLOWS.glob("*.y*ml"):
        match = re.match(r"(\d{3})-", path.name)
        if match:
            numbers.add(match.group(1))
    return numbers


def tracked_text_files(root):
    """Tracked files the workflow-number guard reads, as paths relative to root."""
    listing = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    ).stdout
    paths = []
    for name in listing.split("\0"):
        if not name or name in WORKFLOW_NUMBER_EXCLUDED_FILES:
            continue
        relative = PurePosixPath(name)
        if relative.name in WORKFLOW_NUMBER_EXCLUDED_BASENAMES:
            continue
        if relative.suffix.lower() in WORKFLOW_NUMBER_EXCLUDED_SUFFIXES:
            continue
        if (root / relative).is_file():
            paths.append(relative)
    return sorted(paths)


def names_an_allowed_slug(text_matched):
    """True when the matched text is exactly one of the allowed slugs.

    Anchored at both ends. `startswith` alone would excuse
    `390-scan-images-v2`, and a rename is precisely that shape.
    """
    for slug in EXTERNAL_WORKFLOW_SLUGS:
        if not text_matched.startswith(slug):
            continue
        rest = text_matched[len(slug) :]
        if not rest or not SLUG_CONTINUES.match(rest):
            return True
    return False


def workflow_numbers_in_line(line):
    """The workflow numbers a line refers to, split by how they were written.

    Returns (structured, bare): numbers named by a filename or slug, and
    numbers identified only by the company they keep. The split is what keeps
    the bare-number allowance from excusing a named workflow that does not
    exist — see EXTERNAL_WORKFLOW_NUMBERS.

    Two shapes can match the same number on the same line (`workflow 211 ·
    Deploy`), so these are sets and the caller reports the location once.
    """
    structured, bare = set(), set()
    for shape in STRUCTURED_SHAPES:
        for match in shape.finditer(line):
            if names_an_allowed_slug(match.group(0).lstrip("`\"'")):
                continue
            structured.add(match.group("number"))
    for shape in BARE_SHAPES:
        for match in shape.finditer(line):
            bare.add(match.group("number"))
    return structured, bare


def findings_in_line(line, known_numbers):
    """The numbers on this line that resolve to no workflow file."""
    structured, bare = workflow_numbers_in_line(line)
    known = set(known_numbers)
    return (structured - known) | (bare - known - EXTERNAL_WORKFLOW_NUMBERS)


def stale_workflow_references(root, known_numbers):
    """(path, line number, number, line) for every workflow number with no file.

    Returns the findings and the files that could not be decoded. A file the
    guard cannot read is not a pass: it used to be skipped in silence, so a
    UTF-16 file (PowerShell 5.1 writes those with `>`, and this repository
    tracks .ps1 files) or one stray cp1252 byte took a whole file out of
    coverage with no signal. The caller asserts the skip list is empty.
    """
    stale = []
    undecodable = []
    for relative in tracked_text_files(root):
        try:
            text = (root / relative).read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError) as error:
            undecodable.append((relative.as_posix(), type(error).__name__))
            continue
        for number, line in enumerate(text.splitlines(), 1):
            for value in sorted(findings_in_line(line, known_numbers)):
                stale.append((relative.as_posix(), number, value, line.strip()))
    return stale, undecodable


class WorkflowNumberReferenceTests(unittest.TestCase):
    """Every workflow number a tracked file names must resolve to a real file.

    Azure ARCH-05: `100-validate-prereqs` told the operator, in its step summary,
    to "run workflow 211 · Deploy Azure Platform (Split)" next. There has been no
    211 since the import from the core — the deploy workflow is 210 — so the one
    instruction the preflight exists to give pointed at nothing. Terraform output
    descriptions, the bootstrap script's runtime warnings and a Checkov skip
    justification named 211 and the removed 340 the same way.
    """

    def test_every_workflow_number_named_in_a_tracked_file_exists(self):
        known = existing_workflow_numbers()
        self.assertIn("210", known, "the workflow directory did not parse as expected")
        stale, undecodable = stale_workflow_references(ROOT, known)
        self.assertEqual(
            stale,
            [],
            "these tracked files name a workflow number with no file in .github/workflows:\n"
            + "\n".join(f"  {path}:{line} -> {number}: {text}" for path, line, number, text in stale),
        )
        self.assertEqual(
            undecodable,
            [],
            "these tracked files could not be read as UTF-8, so the guard did not scan "
            "them; re-save them as UTF-8 or add the suffix to the excluded list:\n"
            + "\n".join(f"  {path} ({error})" for path, error in undecodable),
        )

    def test_a_core_owned_workflow_named_in_full_is_not_a_finding(self):
        """The appliance must be able to name the core's workflows.

        CLAUDE.md contract item 5 names 200-build-images (signs) and
        390-scan-images (re-verifies). Neither file exists here.
        """
        line = (
            "two in the sibling appliance, and the core's `200-build-images.yml` (signs) "
            "and `390-scan-images.yml` (re-verifies)."
        )
        self.assertEqual(findings_in_line(line, existing_workflow_numbers()), set())

    def test_a_named_workflow_that_does_not_exist_is_a_finding_even_at_200(self):
        """The bare-number allowance must never excuse a named workflow.

        `200` is allowed as a bare number because this appliance tells
        operators to "Run workflow 200, then workflow 210". The first version
        of this guard put that number in one list and let it excuse structured
        references too, so `200-build-everything.yml` -- a workflow that exists
        in no repository of the platform -- passed in silence. An adversarial
        review of the port to the sibling appliance proved it. Since 200 is
        among the most-referenced numbers here, that was the largest hole.
        """
        known = existing_workflow_numbers()
        for text in (
            "run `200-build-everything.yml` next",
            "see 200-deploy-nowhere for the details",
            "the core's `390-scan-images-v2.yml` runs weekly",
            "`200-build-images-next` replaced it",
            "run 390-scan-everything next",
            "the fixture feeds `999-build-images-v2.yml`",
        ):
            with self.subTest(text=text):
                self.assertNotEqual(
                    findings_in_line(text, known), set(), f"{text!r} should be a finding"
                )

    def test_the_bare_number_allowance_still_works_for_the_core(self):
        """The forms this repository actually uses must stay clean."""
        known = existing_workflow_numbers()
        for text in (
            "Run workflow 200, then workflow 210 for the first deployment.",
            "run workflow `200 · Build Container Images`, then workflow 210",
            'expect_failure IMAGE_SIGNING_IDENTITY=.../999-build-images.yml',
        ):
            with self.subTest(text=text):
                self.assertEqual(findings_in_line(text, known), set())

    def test_a_backticked_number_that_is_not_a_workflow_is_not_a_finding(self):
        """Ports, statuses, modes and exit codes are not workflow numbers.

        A shape for a backticked bare number read all of these as workflows,
        and this repository's prose is full of them -- Front Door, Container
        Apps probes, storage data-plane polling -- so the shape was removed;
        see WORKFLOW_NUMBER_SHAPES.
        """
        known = existing_workflow_numbers()
        for text in (
            "the probe accepts `443` and redirects from `080`",
            "returns `404` when the engagement is unknown",
            "a `503` from the registry is retried",
            "HTTP `200`/`302`/`307` are accepted",
            "chmod `600` on the key, exit code `127` means not found",
            "- **Numbered workflows in bands** (`000` bootstrap, `200` deploy/update)",
        ):
            with self.subTest(text=text):
                self.assertEqual(findings_in_line(text, known), set())

    def test_every_external_slug_names_a_number_absent_from_this_repository(self):
        """An entry that shadows a real local workflow would be a hole."""
        for slug in EXTERNAL_WORKFLOW_SLUGS:
            number = slug.split("-", 1)[0]
            self.assertNotIn(
                number,
                existing_workflow_numbers(),
                f"{slug} is excused as another repository's, but {number} exists here",
            )

    def test_no_workflow_uses_a_reserved_fixture_number(self):
        # The negative fixtures name 999-build-images and expect rejection. If a
        # real workflow ever took the number, those fixtures would start naming a
        # live workflow and the slug allowance would become a hole.
        self.assertEqual(existing_workflow_numbers() & RESERVED_FIXTURE_NUMBERS, set())

    def test_the_guard_reads_a_useful_number_of_files_and_sees_real_references(self):
        """Non-vacuity, on what was read rather than what was listed.

        If `git ls-files` returned nothing, or every file failed to decode,
        every assertion above would pass while reading no bytes. Counting the
        listing is not enough -- it does not notice files dropped at the decode
        step -- so this also requires the scan to have actually found the
        references this repository is known to contain.
        """
        paths = tracked_text_files(ROOT)
        self.assertGreater(len(paths), 50, paths)
        self.assertIn("README.md", [path.as_posix() for path in paths])
        self.assertNotIn("CHANGELOG.md", [path.as_posix() for path in paths])

        seen = 0
        for relative in paths:
            try:
                text = (ROOT / relative).read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            for line in text.splitlines():
                structured, bare = workflow_numbers_in_line(line)
                seen += len(structured) + len(bare)
        self.assertGreater(
            seen, 50, "the scan found almost no workflow references; it is not reading the files"
        )

    def test_each_shape_matches_what_it_claims_and_nothing_else(self):
        def numbers(text):
            return sorted(
                {m.group("number") for shape in WORKFLOW_NUMBER_SHAPES for m in shape.finditer(text)}
            )

        self.assertEqual(numbers("see .github/workflows/211-deploy.yml for this"), ["211"])
        self.assertEqual(numbers("the 340-sync-keys workflow is gone"), ["340"])
        self.assertEqual(numbers("run workflow 211 next"), ["211"])
        self.assertEqual(numbers("workflow `211 · Deploy Azure Platform (Split)`"), ["211"])
        self.assertEqual(numbers("211's plan job"), ["211"])
        # A backticked bare number is NOT a shape: it matched ports, statuses,
        # file modes and exit codes, and a census found it catching no real
        # reference in either appliance. See the note on the shapes.
        self.assertEqual(numbers("`340` removed"), [])
        self.assertEqual(numbers("the probe accepts `443` and returns `404`"), [])
        # A slash-joined run yields only its first member, and an HTTP status
        # list yields nothing — the two go together, see the note on the shapes.
        self.assertEqual(numbers("the 211/212 split, workflow 211/212"), ["211"])
        self.assertEqual(numbers("# 200/302/307 = success; 401/403 = auth; 404/503 = not ready"), [])
        # Not workflow references: a port, an HTTP status, a byte count, a year,
        # a backlog id, a date, a version, a digest.
        self.assertEqual(numbers("postgres listens on 5432 and returns 404"), [])
        self.assertEqual(numbers("retain 400 days from 2026 at 256 bytes"), [])
        self.assertEqual(numbers("R-006's plan artifacts and T-741's rule"), [])
        self.assertEqual(numbers("released 2026-11-04 as v1.210-beta"), [])
        self.assertEqual(numbers("sha256:" + "a" * 64), [])
        self.assertEqual(numbers("timeout 300 seconds, retry 3 times"), [])

    def test_the_guard_fails_on_a_reference_with_no_workflow_file(self):
        # Non-vacuity for the guard itself: a scratch tree whose tracked file names
        # a workflow that does not exist must be reported, and the same tree with
        # the number corrected must come back clean.
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            (scratch / ".github" / "workflows").mkdir(parents=True)
            (scratch / ".github" / "workflows" / "210-deploy.yml").write_text("name: 210\n", encoding="utf-8")
            note = scratch / "NOTES.txt"
            note.write_text("Next step: run workflow 211 · Deploy.\n", encoding="utf-8")
            # CHANGELOG.md keeps a retired number and must stay invisible to the guard.
            (scratch / "CHANGELOG.md").write_text("- `340-sync-keys` is removed.\n", encoding="utf-8")
            # A file the guard cannot decode must be reported, not skipped.
            undecodable_note = scratch / "NOTES-utf16.md"
            undecodable_note.write_text("run workflow 212 next\n", encoding="utf-16")
            for argv in (
                ["git", "-C", str(scratch), "init", "-q"],
                ["git", "-C", str(scratch), "add", "-A"],
            ):
                subprocess.run(argv, check=True, capture_output=True, timeout=60)
            known = {"210"}
            stale, undecodable = stale_workflow_references(scratch, known)
            self.assertEqual([(p, n) for p, _, n, _ in stale], [("NOTES.txt", "211")], stale)
            self.assertEqual(undecodable, [("NOTES-utf16.md", "UnicodeDecodeError")])

            undecodable_note.unlink()
            note.write_text("Next step: run workflow 210 · Deploy.\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(scratch), "add", "-A"], check=True, capture_output=True, timeout=60
            )
            self.assertEqual(stale_workflow_references(scratch, known), ([], []))

            # And a named workflow that does not exist is caught even at 200,
            # which the bare-number allowance covers.
            note.write_text("Run workflow 200, then `200-build-everything.yml`.\n", encoding="utf-8")
            stale, _ = stale_workflow_references(scratch, known)
            self.assertEqual([(p, n) for p, _, n, _ in stale], [("NOTES.txt", "200")], stale)


class WorkflowRegressionTests(unittest.TestCase):
    def report_retained_accounts(self, *, status=0, accounts=""):
        require_bash(self)
        steps = parsed_workflow("330-teardown.yml")["jobs"]["purge-soft-deleted"]["steps"]
        script = next(s["run"] for s in steps if s.get("name") == "Report retained AI accounts after RG deletion")
        self.assertNotIn("${{", script)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            az = path / "az"
            az.write_text(
                '#!/usr/bin/env bash\nset -euo pipefail\n'
                'case "$1 $2 $3" in\n'
                '  "group exists --name") printf false ;;\n'
                '  "cognitiveservices account list-deleted") printf "%s" "$MOCK_ACCOUNTS"; exit "$MOCK_STATUS" ;;\n'
                '  "cognitiveservices account purge") printf purge >> "$MOCK_CALLS" ;;\n'
                '  *) exit 99 ;;\nesac\n',
                encoding="utf-8",
            )
            az.chmod(0o755)
            calls = path / "calls"
            env = {
                **os.environ,
                "PATH": f"{path}{os.pathsep}{os.environ['PATH']}",
                "MOCK_STATUS": str(status),
                "MOCK_ACCOUNTS": accounts,
                "MOCK_CALLS": str(calls),
                "RG": "rg-synthetic",
                "GITHUB_STEP_SUMMARY": str(path / "summary"),
            }
            result = subprocess.run(
                [BASH, "-e", "-o", "pipefail", "-c", script],
                capture_output=True,
                text=True,
                timeout=10,
                env=env,
            )
            return result, calls.read_text() if calls.exists() else ""

    def test_purge_listing_failure_is_not_success(self):
        result, calls = self.report_retained_accounts(status=23)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unable to list", result.stdout)
        self.assertNotIn("No soft-deleted", result.stdout)
        self.assertEqual(calls, "")

    def test_purge_empty_listing_is_success(self):
        result, calls = self.report_retained_accounts()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("No soft-deleted", result.stdout)
        self.assertEqual(calls, "")

    def run_state_soft_delete(self, **mock):
        """Run the 000 blob-protection step against a stateful fake `az`.

        Keywords: `retention` (the variable, default "30"); `current`, the
        account's state before the step as the tsv the step queries
        (versioning, blob enabled, blob days, container enabled, container
        days); `update_rc` / `show_rc` (fake exit codes); `update_noop` (an
        update that does not change the state).
        """
        unknown = set(mock) - {"retention", "current", "update_rc", "show_rc", "update_noop"}
        if unknown:
            raise TypeError("run_state_soft_delete: unknown keyword(s) %s" % sorted(unknown))
        retention = mock.get("retention")
        current = mock.get("current")
        require_bash(self)
        workflow = yaml.safe_load((WORKFLOWS / "000-bootstrap-backend.yml").read_text(encoding="utf-8"))
        step = next(
            s for s in workflow["jobs"]["bootstrap"]["steps"]
            if s.get("name") == "Enable blob versioning and soft-delete on the state account"
        )
        self.assertEqual(
            step["env"]["TFSTATE_SOFT_DELETE_RETENTION_DAYS"],
            "${{ vars.TFSTATE_SOFT_DELETE_RETENTION_DAYS || '30' }}",
        )
        script = step["run"].replace("${{ secrets.AZURE_SUBSCRIPTION_ID }}", "sub-synthetic")
        self.assertNotIn("${{", script)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            az = path / "az"
            az.write_text(
                '#!/usr/bin/env bash\n'
                'flag() { local want="$1"; shift; while [[ $# -gt 0 ]]; do [[ "$1" == "$want" ]] && { echo "$2"; return; }; shift; done; }\n'
                'case "$*" in\n'
                '  *"blob-service-properties update"*)\n'
                '    printf "%s\\n" "$*" >> "$MOCK_CALLS"\n'
                '    [[ "$MOCK_UPDATE_RC" == 0 ]] || exit "$MOCK_UPDATE_RC"\n'
                '    [[ -n "$MOCK_UPDATE_NOOP" ]] && exit 0\n'
                '    printf "true\\ttrue\\t%s\\ttrue\\t%s\\n" "$(flag --delete-retention-days "$@")" '
                '"$(flag --container-delete-retention-days "$@")" > "$MOCK_STATE" ;;\n'
                '  *"blob-service-properties show"*) [[ "$MOCK_SHOW_RC" == 0 ]] || exit "$MOCK_SHOW_RC"; cat "$MOCK_STATE" ;;\n'
                '  *) exit 99 ;;\nesac\n',
                encoding="utf-8",
            )
            az.chmod(0o755)
            calls = path / "calls"
            state = path / "state"
            days = retention if retention is not None else "30"
            state.write_text((current or "true\ttrue\t30\ttrue\t30") + "\n", encoding="utf-8")
            result = subprocess.run(
                [BASH, "-e", "-c", script],
                capture_output=True,
                text=True,
                timeout=10,
                env={
                    **os.environ,
                    "PATH": f"{path}{os.pathsep}{os.environ['PATH']}",
                    "TFSTATE_SOFT_DELETE_RETENTION_DAYS": days,
                    "TFSTATE_STORAGE_ACCOUNT": "stsynthetic",
                    "TFSTATE_RG": "rg-synthetic",
                    "MOCK_STATE": str(state),
                    "MOCK_CALLS": str(calls),
                    "MOCK_UPDATE_RC": mock.get("update_rc", "0"),
                    "MOCK_UPDATE_NOOP": "1" if mock.get("update_noop") else "",
                    "MOCK_SHOW_RC": mock.get("show_rc", "0"),
                },
            )
            return result, calls.read_text() if calls.exists() else ""

    def test_a_failed_protection_read_is_reported_as_one(self):
        # GitHub runs the step with `bash -e` and no pipefail (the harness
        # mirrors that), so the step must not let `tr` hide a failed read.
        result, calls = self.run_state_soft_delete(show_rc="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Could not read the blob-service properties", result.stdout)
        self.assertEqual(calls, "")

    def test_state_backend_soft_delete_defaults_to_thirty_days(self):
        # #35: blob and container soft-delete protect the state backend.
        result, calls = self.run_state_soft_delete(current="false\tfalse\tNone\tfalse\tNone")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        for flag in ("--enable-versioning true",
                     "--enable-delete-retention true", "--delete-retention-days 30",
                     "--enable-container-delete-retention true", "--container-delete-retention-days 30"):
            self.assertIn(flag, calls)
        result, calls = self.run_state_soft_delete(retention="90")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("--delete-retention-days 90", calls)
        self.assertIn("--container-delete-retention-days 90", calls)

    def test_state_backend_protection_is_verified_without_a_write(self):
        # #157: the steady-state identity holds no blobServices/write, so a
        # compliant account must pass on a read alone, including one an
        # operator set to MORE than the variable asks for.
        for current in ("true\ttrue\t30\ttrue\t30", "true\ttrue\t90\ttrue\t365"):
            with self.subTest(current=current):
                result, calls = self.run_state_soft_delete(current=current, update_rc="1")
                self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                self.assertEqual(calls, "")

    def test_state_backend_retention_is_never_shortened(self):
        result, calls = self.run_state_soft_delete(current="true\ttrue\t10\ttrue\t60")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("--delete-retention-days 30", calls)
        self.assertIn("--container-delete-retention-days 60", calls)

    def test_state_backend_protection_names_the_operator_step_when_it_cannot_write(self):
        result, calls = self.run_state_soft_delete(current="false\ttrue\t30\ttrue\t30", update_rc="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Initialize-CnaGitHubSecrets.ps1 -TfstateSoftDeleteRetentionDays 30", result.stdout)
        self.assertIn("blob-service-properties update", calls)

    def test_state_backend_soft_delete_rejects_bad_retention_and_readback(self):
        for bad in ("0", "366", "30d", "", "08", "030", "1000"):
            result, calls = self.run_state_soft_delete(retention=bad)
            self.assertNotEqual(result.returncode, 0, bad)
            self.assertEqual(calls, "", bad)
        result, _ = self.run_state_soft_delete(current="true\ttrue\t7\ttrue\t7", update_noop=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Soft-delete retention", result.stdout)
        result, _ = self.run_state_soft_delete(current="false\ttrue\t30\ttrue\t30", update_noop=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Blob versioning", result.stdout)

    DATA_ROLE_GUID = "0f0e0d0c-1111-4222-8333-944455556666"
    BLOB_DATA_CONTRIBUTOR_GUID = "ba92f5b4-2d11-453d-a403-e96b0029c9fe"

    def run_state_data_role_check(
        self, *, covering="", data_role_id=None, qualified_role_id="", create_rc="0",
        invalid_data_role=False, invalid_qualified_role=False, mixed_case_scope=False,
        definition_mutation=None, multi_scope_unsuffixed=False, duplicate_unsuffixed=False
    ):
        require_bash(self)
        require_jq(self)
        workflow = yaml.safe_load((WORKFLOWS / "000-bootstrap-backend.yml").read_text(encoding="utf-8"))
        step = next(
            s for s in workflow["jobs"]["bootstrap"]["steps"]
            if s.get("name") == "Ensure a state data role covers the state container"
        )
        self.assertEqual(step["env"]["STATE_DATA_ROLE_NAME"], "CNA Terraform State Data Operator")
        self.assertEqual(step["env"]["BUILT_IN_BLOB_DATA_CONTRIBUTOR_ID"], self.BLOB_DATA_CONTRIBUTOR_GUID)
        script = (
            step["run"]
            .replace("${{ secrets.AZURE_SUBSCRIPTION_ID }}", "sub-synthetic")
            .replace("${{ secrets.AZURE_CLIENT_ID }}", "client-synthetic")
        )
        self.assertNotIn("${{", script)

        def role_definition(role_id, role_name, invalid):
            if not role_id:
                return "[]"
            actions = ["Microsoft.Storage/storageAccounts/blobServices/containers/read"]
            if invalid:
                actions.append("Microsoft.Storage/storageAccounts/*")
            assignable_scope = "/subscriptions/sub-synthetic"
            if mixed_case_scope:
                assignable_scope = "/SUBSCRIPTIONS/SUB-SYNTHETIC"
            assignable_scopes = [assignable_scope]
            if multi_scope_unsuffixed and role_name == step["env"]["STATE_DATA_ROLE_NAME"]:
                assignable_scopes.append("/subscriptions/sub-other")
            definition = {
                "id": role_id,
                "roleName": role_name,
                "assignableScopes": assignable_scopes,
                "permissions": [{
                    "actions": actions,
                    "notActions": [],
                    "dataActions": [
                        "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",
                        "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write",
                        "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete",
                    ],
                    "notDataActions": [],
                }],
            }
            if definition_mutation is not None:
                definition_mutation(definition)
            definitions = [definition]
            if duplicate_unsuffixed and role_name == step["env"]["STATE_DATA_ROLE_NAME"]:
                definitions.append(dict(definition))
            return json.dumps(definitions)

        data_role_name = step["env"]["STATE_DATA_ROLE_NAME"]
        qualified_role_name = f"{data_role_name} sub-synthetic"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            az = path / "az"
            az.write_text(
                '#!/usr/bin/env bash\n'
                'case "$*" in\n'
                '  "storage account show"*) echo "/subscriptions/sub-synthetic/rg/st" ;;\n'
                '  "ad sp show"*) echo "oid-synthetic" ;;\n'
                '  "role definition list"*) if [[ "$*" == *"--name CNA Terraform State Data Operator sub-synthetic"* ]]; then printf "%s" "$MOCK_QUALIFIED_ROLE_JSON"; else printf "%s" "$MOCK_DATA_ROLE_JSON"; fi ;;\n'
                '  "role assignment list"*) printf "%b" "$MOCK_COVERING" ;;\n'
                '  "role assignment create"*) printf "%s\\n" "$*" >> "$MOCK_CALLS"; exit "$MOCK_CREATE_RC" ;;\n'
                '  *) exit 99 ;;\nesac\n',
                encoding="utf-8",
            )
            az.chmod(0o755)
            calls = path / "calls"
            result = subprocess.run(
                [BASH, "-e", "-o", "pipefail", "-c", script],
                capture_output=True,
                text=True,
                timeout=10,
                env={
                    **os.environ,
                    "PATH": f"{path}{os.pathsep}{os.environ['PATH']}",
                    "STATE_DATA_ROLE_NAME": step["env"]["STATE_DATA_ROLE_NAME"],
                    "BUILT_IN_BLOB_DATA_CONTRIBUTOR_ID": step["env"]["BUILT_IN_BLOB_DATA_CONTRIBUTOR_ID"],
                    "TFSTATE_STORAGE_ACCOUNT": "stsynthetic",
                    "TFSTATE_CONTAINER": "tfstate",
                    "TFSTATE_RG": "rg-synthetic",
                    "MOCK_DATA_ROLE_JSON": role_definition(
                        self.DATA_ROLE_GUID if data_role_id is None else data_role_id,
                        data_role_name,
                        invalid_data_role,
                    ),
                    "MOCK_QUALIFIED_ROLE_JSON": role_definition(
                        qualified_role_id, qualified_role_name, invalid_qualified_role
                    ),
                    "MOCK_COVERING": covering,
                    "MOCK_CREATE_RC": create_rc,
                    "MOCK_CALLS": str(calls),
                },
            )
            return result, calls.read_text() if calls.exists() else ""

    def test_the_state_data_role_is_recognised_by_role_id(self):
        # #157 item 2: by ID (case-insensitively), at any covering scope.
        covering = "/subscriptions/sub-synthetic/providers/Microsoft.Authorization/roleDefinitions/%s\t/scope\\n" % (
            self.DATA_ROLE_GUID.upper())
        result, calls = self.run_state_data_role_check(covering=covering)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(calls, "")
        self.assertNotIn("::warning::", result.stdout)

    def test_subscription_qualified_data_role_is_recognised_and_assigned(self):
        qualified_id = "b2b2b2b2-2222-4222-8222-222222222222"
        covering = "/providers/Microsoft.Authorization/roleDefinitions/%s\t/scope\\n" % qualified_id.upper()
        result, calls = self.run_state_data_role_check(
            covering=covering, data_role_id="", qualified_role_id=qualified_id
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(calls, "")
        result, calls = self.run_state_data_role_check(data_role_id="", qualified_role_id=qualified_id)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("--role %s" % qualified_id, calls)

    def test_unused_unsuffixed_multi_scope_definition_does_not_block_qualified_role(self):
        qualified_id = "b2b2b2b2-2222-4222-8222-222222222222"
        result, calls = self.run_state_data_role_check(
            qualified_role_id=qualified_id,
            multi_scope_unsuffixed=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("Ignoring unused 'CNA Terraform State Data Operator' definition", result.stdout)
        self.assertIn("--role %s" % qualified_id, calls)

    def test_unused_unsuffixed_multi_scope_definition_ignores_widened_permissions(self):
        qualified_id = "b2b2b2b2-2222-4222-8222-222222222222"
        result, calls = self.run_state_data_role_check(
            qualified_role_id=qualified_id,
            multi_scope_unsuffixed=True,
            invalid_data_role=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("Ignoring unused 'CNA Terraform State Data Operator' definition", result.stdout)
        self.assertIn("--role %s" % qualified_id, calls)

    def test_held_unsuffixed_multi_scope_definition_fails_closed(self):
        covering = (
            "/providers/Microsoft.Authorization/roleDefinitions/%s\t/scope\\n" % self.DATA_ROLE_GUID
        )
        result, calls = self.run_state_data_role_check(
            covering=covering,
            multi_scope_unsuffixed=True,
            invalid_data_role=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unexpected ID, scope, or permission set", result.stdout)
        self.assertEqual(calls, "")

    def test_malformed_or_ambiguous_unsuffixed_multi_scope_definition_fails_closed(self):
        def malformed_id(definition):
            definition["id"] = "not-a-role-guid"

        for kwargs in (
            {"definition_mutation": malformed_id},
            {"duplicate_unsuffixed": True},
        ):
            with self.subTest(kwargs=kwargs):
                result, calls = self.run_state_data_role_check(
                    multi_scope_unsuffixed=True,
                    **kwargs,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("unexpected ID, scope, or permission set", result.stdout)
                self.assertEqual(calls, "")

    def test_unused_unsuffixed_multi_scope_definition_is_never_assigned(self):
        result, calls = self.run_state_data_role_check(multi_scope_unsuffixed=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("No state data role covers", result.stdout)
        self.assertEqual(calls, "")

    def test_selected_qualified_multi_scope_definition_fails_closed(self):
        qualified_id = "b2b2b2b2-2222-4222-8222-222222222222"

        def broaden_qualified(definition):
            if definition["roleName"].endswith(" sub-synthetic"):
                definition["assignableScopes"].append("/subscriptions/sub-other")

        result, calls = self.run_state_data_role_check(
            data_role_id="",
            qualified_role_id=qualified_id,
            definition_mutation=broaden_qualified,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unexpected ID, scope, or permission set", result.stdout)
        self.assertEqual(calls, "")

    def test_either_data_role_assignment_is_recognised_when_both_definitions_exist(self):
        qualified_id = "b2b2b2b2-2222-4222-8222-222222222222"
        for role_id in (self.DATA_ROLE_GUID, qualified_id):
            with self.subTest(role_id=role_id):
                covering = "/providers/Microsoft.Authorization/roleDefinitions/%s\t/scope\\n" % role_id
                result, calls = self.run_state_data_role_check(covering=covering, qualified_role_id=qualified_id)
                self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                self.assertEqual(calls, "")
        result, calls = self.run_state_data_role_check(qualified_role_id=qualified_id)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Multiple state data role definitions", result.stdout)
        self.assertEqual(calls, "")

    def test_a_built_in_blob_data_contributor_works_but_is_flagged(self):
        covering = "/providers/Microsoft.Authorization/roleDefinitions/%s\t/scope\\n" % self.BLOB_DATA_CONTRIBUTOR_GUID
        result, calls = self.run_state_data_role_check(covering=covering)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(calls, "")
        self.assertIn("::warning::Storage Blob Data Contributor still covers the state container", result.stdout)

    def test_invalid_candidate_role_definitions_are_never_assigned(self):
        qualified_id = "b2b2b2b2-2222-4222-8222-222222222222"
        for kwargs in (
            {"invalid_data_role": True},
            {"data_role_id": "", "qualified_role_id": qualified_id, "invalid_qualified_role": True},
        ):
            with self.subTest(kwargs=kwargs):
                result, calls = self.run_state_data_role_check(**kwargs)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("unexpected ID, scope, or permission set", result.stdout)
                self.assertEqual(calls, "")

    def test_drift_fails_closed_even_when_a_valid_custom_role_covers(self):
        qualified_id = "b2b2b2b2-2222-4222-8222-222222222222"
        covering = "/providers/Microsoft.Authorization/roleDefinitions/%s\t/scope\\n" % qualified_id
        result, calls = self.run_state_data_role_check(
            covering=covering, qualified_role_id=qualified_id, invalid_data_role=True
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("installer refuses to overwrite drifted definitions", result.stdout)
        self.assertEqual(calls, "")

    def test_mutated_data_role_definitions_reject_held_grants_and_new_assignments(self):
        blob_action_prefix = "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/"
        mutations = (
            ("version-delete", ("permissions", 0, "dataActions"), "append",
             blob_action_prefix + "deleteBlobVersion/action"),
            ("not-data-actions", ("permissions", 0, "notDataActions"), "append",
             blob_action_prefix + "delete"),
            ("multiple-permission-blocks", ("permissions",), "append",
             {"actions": [], "notActions": [], "dataActions": [], "notDataActions": []}),
            ("wrong-assignable-scope", ("assignableScopes",), "replace",
             ["/subscriptions/other-subscription"]),
        )
        qualified_id = "b2b2b2b2-2222-4222-8222-222222222222"
        for name, field_path, operation, value in mutations:
            def mutate(definition):
                target = definition
                for field in field_path[:-1]:
                    target = target[field]
                if operation == "append":
                    target[field_path[-1]].append(value)
                else:
                    target[field_path[-1]] = value

            for role_id, kwargs in (
                (self.DATA_ROLE_GUID, {}),
                (qualified_id, {"data_role_id": "", "qualified_role_id": qualified_id}),
            ):
                for held in (False, True):
                    with self.subTest(mutation=name, role_id=role_id, held=held):
                        covering = (
                            "/providers/Microsoft.Authorization/roleDefinitions/%s\t/scope\\n" % role_id
                            if held else ""
                        )
                        result, calls = self.run_state_data_role_check(
                            covering=covering, definition_mutation=mutate, **kwargs
                        )
                        self.assertNotEqual(result.returncode, 0, result.stderr + result.stdout)
                        self.assertIn("unexpected ID, scope, or permission set", result.stdout)
                        self.assertNotIn("covers the state container through:", result.stdout)
                        self.assertEqual(calls, "")

    def test_drift_fails_closed_even_with_builtin_compatibility_grant(self):
        covering = "/providers/Microsoft.Authorization/roleDefinitions/%s\t/scope\\n" % self.BLOB_DATA_CONTRIBUTOR_GUID
        result, calls = self.run_state_data_role_check(covering=covering, invalid_data_role=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("installer refuses to overwrite drifted definitions", result.stdout)
        self.assertEqual(calls, "")

    def test_assignable_scope_comparison_is_case_insensitive(self):
        result, calls = self.run_state_data_role_check(mixed_case_scope=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("--role %s" % self.DATA_ROLE_GUID, calls)

    def test_only_the_narrow_data_role_is_ever_assigned(self):
        # Another role (even one named like ours) does not count, and the fix
        # is the custom role by ID, never the built-in one.
        covering = "/providers/Microsoft.Authorization/roleDefinitions/11111111-2222-4333-8444-555555555555\t/scope\\n"
        result, calls = self.run_state_data_role_check(covering=covering)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("--role %s" % self.DATA_ROLE_GUID, calls)
        self.assertIn("--scope /subscriptions/sub-synthetic/rg/st/blobServices/default/containers/tfstate", calls)
        self.assertNotIn("Storage Blob Data Contributor", calls)

    SHARED_KEY_ROLE_GUID = "a1a2a3a4-1111-4222-8333-944455556666"
    STORAGE_ACCOUNT_CONTRIBUTOR_GUID = "17d1049b-9a84-46fb-8f53-869881c3d3ab"

    def run_post_cutover_role_check(
        self, *, shared_key="false", held="", list_rc="0", lookup_rc="0",
        lookup_id=None, qualified_lookup_id=None, step_name=None
    ):
        require_bash(self)
        workflow = yaml.safe_load((WORKFLOWS / "000-bootstrap-backend.yml").read_text(encoding="utf-8"))
        step_name = step_name or "Flag a write-capable state role left after the Shared Key cutover"
        step = next(
            s
            for job in workflow["jobs"].values()
            for s in job.get("steps", [])
            if s.get("name") == step_name
        )
        self.assertEqual(step["env"]["BUILT_IN_STORAGE_ACCOUNT_CONTRIBUTOR_ID"], self.STORAGE_ACCOUNT_CONTRIBUTOR_GUID)
        script = (
            step["run"]
            .replace("${{ secrets.AZURE_SUBSCRIPTION_ID }}", "sub-synthetic")
            .replace("${{ secrets.AZURE_CLIENT_ID }}", "client-synthetic")
        )
        self.assertNotIn("${{", script)
        if step_name == "Warn if a write-capable state role remains after Shared Key cutover":
            script = script.replace("$ARM_SUBSCRIPTION_ID", "sub-synthetic")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            az = path / "az"
            az.write_text(
                '#!/usr/bin/env bash\n'
                'printf "%s\\n" "$*" >> "$MOCK_CALLS"\n'
                'case "$*" in\n'
                '  "storage account show"*) if [[ "$*" == *"--query id"* ]]; then echo "/subscriptions/sub-synthetic/rg/st"; else printf "/subscriptions/sub-synthetic/rg/st\\n%s\\n" "$MOCK_SHARED_KEY"; fi ;;\n'
                '  "ad sp show"*) echo "oid-synthetic" ;;\n'
                '  "role definition list"*) [[ "$MOCK_ROLE_LOOKUP_RC" == 0 ]] || exit "$MOCK_ROLE_LOOKUP_RC"; if [[ "$*" == *"--name CNA Terraform State Operator sub-synthetic"* ]]; then echo "$MOCK_QUALIFIED_ROLE_ID"; else echo "$MOCK_SHARED_KEY_ROLE_ID"; fi ;;\n'
                '  "role assignment list"*) [[ "$MOCK_LIST_RC" == 0 ]] || exit "$MOCK_LIST_RC"; printf "%b" "$MOCK_HELD" ;;\n'
                '  *) exit 99 ;;\nesac\n',
                encoding="utf-8",
            )
            az.chmod(0o755)
            calls = path / "calls"
            summary = path / "summary"
            result = subprocess.run(
                [BASH, "-e", "-c", script],
                capture_output=True,
                text=True,
                timeout=10,
                env={
                    **os.environ,
                    "PATH": f"{path}{os.pathsep}{os.environ['PATH']}",
                    "SHARED_KEY_STATE_ROLE_NAME": step["env"]["SHARED_KEY_STATE_ROLE_NAME"],
                    "BUILT_IN_STORAGE_ACCOUNT_CONTRIBUTOR_ID": step["env"]["BUILT_IN_STORAGE_ACCOUNT_CONTRIBUTOR_ID"],
                    "TFSTATE_STORAGE_ACCOUNT": "stsynthetic",
                    "TFSTATE_RG": "rg-synthetic",
                    "MOCK_SHARED_KEY": shared_key,
                    "MOCK_SHARED_KEY_ROLE_ID": lookup_id if lookup_id is not None else self.SHARED_KEY_ROLE_GUID,
                    "MOCK_QUALIFIED_ROLE_ID": qualified_lookup_id if qualified_lookup_id is not None else self.SHARED_KEY_ROLE_GUID,
                    "MOCK_HELD": held,
                    "MOCK_LIST_RC": list_rc,
                    "MOCK_ROLE_LOOKUP_RC": lookup_rc,
                    "MOCK_CALLS": str(calls),
                    "GITHUB_STEP_SUMMARY": str(summary),
                },
            )
            return result, calls.read_text() if calls.exists() else ""

    def test_a_shared_key_state_role_left_after_the_cutover_is_flagged(self):
        # #157 review F2: a skipped step 5 leaves storageAccounts/write behind.
        held = "/providers/Microsoft.Authorization/roleDefinitions/%s\\n" % self.SHARED_KEY_ROLE_GUID.upper()
        result, calls = self.run_post_cutover_role_check(held=held)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("::warning::Shared Key is disabled", result.stdout)
        self.assertIn("CNA Terraform State Operator", result.stdout)
        self.assertIn("step 5", result.stdout)
        self.assertIn("--include-inherited", calls)
        self.assertIn("--name CNA Terraform State Operator sub-synthetic", calls)
        held = "/providers/Microsoft.Authorization/roleDefinitions/%s\\n" % self.STORAGE_ACCOUNT_CONTRIBUTOR_GUID
        result, _ = self.run_post_cutover_role_check(held=held)
        self.assertIn("still holds: Storage Account Contributor", result.stdout)
        qualified_id = "b2b2b2b2-2222-4222-8222-222222222222"
        held = "/providers/Microsoft.Authorization/roleDefinitions/%s\\n" % qualified_id.upper()
        result, calls = self.run_post_cutover_role_check(held=held, qualified_lookup_id=qualified_id)
        self.assertIn("CNA Terraform State Operator sub-synthetic", result.stdout)
        self.assertIn("--name CNA Terraform State Operator sub-synthetic", calls)

    def test_role_definition_lookup_failure_warns_and_skips_assignment_check(self):
        result, calls = self.run_post_cutover_role_check(lookup_rc="1")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("::warning::Could not resolve state role", result.stdout)
        self.assertNotIn("role assignment list", calls)
        result, calls = self.run_post_cutover_role_check(lookup_id="", qualified_lookup_id="")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("::warning::Could not resolve either Shared Key state-role definition", result.stdout)
        self.assertNotIn("role assignment list", calls)

    def test_actual_cutover_runs_the_post_cutover_role_check(self):
        workflow = yaml.safe_load((WORKFLOWS / "000-bootstrap-backend.yml").read_text(encoding="utf-8"))
        steps = workflow["jobs"]["cutover"]["steps"]
        names = [step.get("name") for step in steps]
        self.assertLess(
            names.index("Verify Shared Key is disabled and Entra ID access still works"),
            names.index("Warn if a write-capable state role remains after Shared Key cutover"),
        )
        held = "/providers/Microsoft.Authorization/roleDefinitions/%s\\n" % self.SHARED_KEY_ROLE_GUID.upper()
        result, _ = self.run_post_cutover_role_check(
            held=held,
            step_name="Warn if a write-capable state role remains after Shared Key cutover",
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("::warning::Shared Key is disabled, but this identity still holds", result.stdout)

    def test_the_post_cutover_check_is_quiet_when_step_five_was_done(self):
        held = "/providers/Microsoft.Authorization/roleDefinitions/0f0e0d0c-1111-4222-8333-944455556666\\n"
        for step in (None, "Warn if a write-capable state role remains after Shared Key cutover"):
            with self.subTest(step=step):
                result, _ = self.run_post_cutover_role_check(held=held, step_name=step)
                self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                self.assertNotIn("::warning::", result.stdout)
                self.assertIn("other write-capable roles were not checked", result.stdout)

    def test_the_post_cutover_check_only_reads_and_skips_before_the_cutover(self):
        result, calls = self.run_post_cutover_role_check(shared_key="true")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertNotIn("role assignment list", calls)
        result, calls = self.run_post_cutover_role_check(list_rc="1")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("::warning::Could not list", result.stdout)
        for verb in ("create", "delete", "update", "set"):
            self.assertNotRegex(calls, r"(?m)^\S+ \S+ %s\b" % verb)

        result, calls = self.run_state_data_role_check(data_role_id="")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, "")
        self.assertIn("Run scripts/Initialize-CnaGitHubSecrets.ps1", result.stdout)

        result, _ = self.run_state_data_role_check(create_rc="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cannot create one", result.stdout)

    def run_shared_key_disable(self, allowed):
        require_bash(self)
        workflow = yaml.safe_load((WORKFLOWS / "000-bootstrap-backend.yml").read_text(encoding="utf-8"))
        step = next(s for s in workflow["jobs"]["cutover"]["steps"] if s.get("id") == "disable_shared_key")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            az = path / "az"
            az.write_text(
                '#!/usr/bin/env bash\n'
                'case "$*" in\n'
                '  "storage account show"*) echo "$MOCK_ALLOWED" ;;\n'
                '  "storage account update"*) printf "%s\\n" "$*" >> "$MOCK_CALLS" ;;\n'
                '  *) exit 99 ;;\nesac\n',
                encoding="utf-8",
            )
            az.chmod(0o755)
            calls = path / "calls"
            result = subprocess.run(
                [BASH, "-e", "-o", "pipefail", "-c", step["run"]],
                capture_output=True,
                text=True,
                timeout=10,
                env={
                    **os.environ,
                    "PATH": f"{path}{os.pathsep}{os.environ['PATH']}",
                    "ENTRA_PROVED": "true",
                    "PEER_CLEARED": "true",
                    "TFSTATE_BACKEND_AUTH_MODE": "entra-id",
                    "BOOTSTRAP_PROOF_ATTEMPT": "1",
                    "PEER_PROOF_ATTEMPT": "1",
                    "GITHUB_RUN_ATTEMPT": "1",
                    "TFSTATE_STORAGE_ACCOUNT": "stsynthetic",
                    "TFSTATE_RG": "rg-synthetic",
                    "ARM_SUBSCRIPTION_ID": "sub-synthetic",
                    "MOCK_ALLOWED": allowed,
                    "MOCK_CALLS": str(calls),
                },
            )
            return result, calls.read_text() if calls.exists() else ""

    def test_a_repeated_cutover_needs_no_account_write(self):
        # #157: after the cutover the identity holds the read-only state role.
        result, calls = self.run_shared_key_disable("false")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(calls, "")
        result, calls = self.run_shared_key_disable("true")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("--allow-shared-key-access false", calls)

    def test_fast_redeploy_names_the_follow_up_release(self):
        # #40: 220 is emergency-only and must hand off to a 210 release, even
        # when a later step fails after the swap.
        workflow = yaml.safe_load((WORKFLOWS / "220-fast-redeploy.yml").read_text(encoding="utf-8"))
        steps = workflow["jobs"]["refresh"]["steps"]
        follow_up = next(s for s in steps if s.get("name") == "Follow-up 210 release required")
        self.assertEqual(follow_up["if"], "${{ !cancelled() }}")
        self.assertIs(steps[-1], follow_up)
        self.assertIn("210-deploy", follow_up["run"])
        self.assertIn("::warning::Emergency image swap", follow_up["run"])

    def test_break_glass_admin_is_not_seeded_by_default(self):
        # #38: Entra-only administration unless the owner opts in.
        script = (ROOT / "scripts" / "Initialize-CnaGitHubSecrets.ps1").read_text(encoding="utf-8")
        self.assertIn("[switch]$ProvisionBreakGlassAdmin", script)
        seeding = re.findall(r"^if \((.*)\) \{\n\s+\$localAdminPlaintextPassword = New-RandomBase64", script, re.M)
        self.assertEqual(len(seeding), 1, seeding)
        self.assertTrue(seeding[0].startswith("$ProvisionBreakGlassAdmin -and "), seeding[0])

    def test_preflight_rejects_legacy_true_before_login(self):
        steps = parsed_workflow("330-teardown.yml")["jobs"]["preflight"]["steps"]
        index = next(i for i, step in enumerate(steps) if step.get("name") == "Validate purge mode")
        login = next(i for i, step in enumerate(steps) if step.get("uses", "").startswith("azure/login@"))
        self.assertLess(index, login)
        require_bash(self)
        for mode, run, digest, backend, expected in (
            ("true", "", "", "false", "Unsupported AI purge mode"),
            ("purge-only", "", "", "false", "requires a prior preview"),
            ("purge-only", "11", "", "false", "requires a prior preview"),
            ("purge-only", "12", "a" * 64, "false", "requires a prior preview"),
            ("purge-only", "11", "a" * 64, "true", "cannot be combined"),
            ("purge-preview", "", "", "true", "cannot be combined"),
        ):
            result = subprocess.run(
                [BASH, "-eu", "-c", steps[index]["run"]],
                env={**os.environ, "PURGE_MODE": mode, "DESTROY_BACKEND": backend, "DELETE_DRIFTED": "false",
                     "PURGE_PREVIEW_RUN_ID": run, "APPROVED_PURGE_DIGEST": digest, "GITHUB_RUN_ID": "12"},
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(expected, result.stdout)

    def test_soft_deleted_ai_accounts_are_retained_by_default(self):
        result, calls = self.report_retained_accounts(accounts="synthetic-account\twesteurope\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Retained soft-deleted AI account", result.stdout)
        self.assertEqual(calls, "")

    def test_purge_requires_the_same_reviewed_tombstone(self):
        import hashlib
        import json

        require_bash(self)
        subscription = "44444444-4444-4444-8444-444444444444"
        account_id = f"/subscriptions/{subscription}/resourceGroups/RG-SYNTHETIC/providers/Microsoft.CognitiveServices/accounts/synthetic"
        account = {"id": account_id, "name": "synthetic", "location": "eastus2",
                   "properties": {"deletionDate": "2026-12-20T10:00:00.123Z"}}
        script = ROOT / "scripts" / "ci" / "teardown_ai_purge.sh"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            az = path / "az"
            az.write_text(
                '#!/usr/bin/env bash\nset -eu\n'
                'case "$1 $2 $3" in\n'
                '  "cognitiveservices account list-deleted") printf "%s" "$MOCK_ACCOUNTS" ;;\n'
                '  "cognitiveservices account purge") printf "%s\\n" "$*" >> "$MOCK_CALLS" ;;\n'
                '  *) exit 99 ;;\nesac\n',
                encoding="utf-8",
            )
            az.chmod(0o755)
            calls = path / "calls"
            inventory = path / "inventory.tsv"
            summary = path / "summary"

            def run(mode, records, digest=""):
                return subprocess.run(
                    [BASH, str(script), mode, str(inventory)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    env={
                        **os.environ, "PATH": f"{path}{os.pathsep}{os.environ['PATH']}",
                        "MOCK_ACCOUNTS": json.dumps(records), "MOCK_CALLS": str(calls),
                        "RG": "rg-synthetic", "ENVIRONMENT": "dev", "PURGE_SUBSCRIPTION_ID": subscription,
                        "GITHUB_REPOSITORY": "synthetic/appliance", "GITHUB_RUN_ID": "11",
                        "GITHUB_STEP_SUMMARY": str(summary), "APPROVED_PURGE_DIGEST": digest,
                    },
                )

            other = {**account, "id": account_id.replace("RG-SYNTHETIC", "rg-synthetic-other")}
            result = run("preview", [other, account])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(calls.exists())
            contents = inventory.read_bytes()
            digest = hashlib.sha256(contents).hexdigest()
            self.assertIn(digest, summary.read_text(encoding="utf-8"))
            self.assertNotIn(subscription.encode(), contents)
            self.assertIn(hashlib.sha256(account_id.lower().encode()).hexdigest().encode(), contents)
            self.assertEqual(contents.count(b"\tsynthetic\teastus2\t2026-12-20T10:00:00.123Z"), 1)

            for records, confirmation, expected in (
                ([account], "", "exact SHA-256"),
                ([account], "0" * 64, "does not match the preview artifact"),
                ([], digest, "no longer match the reviewed inventory"),
                ([{**account, "properties": {"deletionDate": "2026-12-21T10:00:00.123Z"}}],
                 digest, "no longer match the reviewed inventory"),
                ([{**account, "properties": {}}], digest, "Cannot establish exact"),
            ):
                with self.subTest(records=records, confirmation=confirmation):
                    result = run("purge", records, confirmation)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(expected, result.stderr)
                    self.assertFalse(calls.exists())

            result = run("purge", [account, other], digest)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(calls.read_text(encoding="utf-8").splitlines(), [
                f"cognitiveservices account purge --subscription {subscription} --location eastus2 "
                "--resource-group rg-synthetic --name synthetic --only-show-errors",
            ])

    def test_purge_is_an_explicit_default_false_dispatch_input(self):
        workflow = yaml.safe_load((WORKFLOWS / "330-teardown.yml").read_text(encoding="utf-8"))
        inputs = workflow[True]["workflow_dispatch"]["inputs"]
        purge = inputs["purge_soft_deleted_ai_accounts"]
        self.assertEqual(purge["default"], "false")
        self.assertEqual(purge["options"], ["false", "purge-preview", "purge-only"])
        self.assertNotIn("az lock delete", (WORKFLOWS / "330-teardown.yml").read_text(encoding="utf-8"))

    def test_preflight_secret_punctuation_and_placeholder_rejection(self):
        require_bash(self)
        workflow = (WORKFLOWS / "100-validate-prereqs.yml").read_text(encoding="utf-8")
        body = workflow.split("          check_secret() {", 1)[1].split("\n          }", 1)[0]
        function = "check_secret() {" + body + "\n}\n"
        with tempfile.TemporaryDirectory() as directory:
            for value, expected in (
                ("synthetic<test>only", 0),
                ("PLACEHOLDER", 1),
                ("", 1),
                ("Change_Me-later", 1),
                ("your-secret", 1),
            ):
                with self.subTest(value=value):
                    result = subprocess.run(
                        [BASH, "-e", "-c", function + 'FAILED=0; check_secret fixture "$FIXTURE"; exit "$FAILED"'],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        env={**os.environ, "FIXTURE": value, "GITHUB_STEP_SUMMARY": str(Path(directory) / "summary")},
                    )
                    self.assertEqual(result.returncode, expected, result.stderr)
            # Issue #147: an optional secret may be unset, but never a placeholder.
            for value, expected in (("", 0), ("replace-me", 1)):
                with self.subTest(optional=value):
                    result = subprocess.run(
                        [BASH, "-e", "-c", function + 'FAILED=0; check_secret fixture "$FIXTURE" "optional use"; exit "$FAILED"'],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        env={**os.environ, "FIXTURE": value, "GITHUB_STEP_SUMMARY": str(Path(directory) / "summary")},
                    )
                    self.assertEqual(result.returncode, expected, result.stderr)

    def test_preflight_runtime_secrets_use_the_shared_rules(self):
        # Issue #147: 100 must judge the three runtime secrets by the same
        # helper validate_client_config.sh (210) uses, not a private copy.
        require_bash(self)
        workflow = (WORKFLOWS / "100-validate-prereqs.yml").read_text(encoding="utf-8")
        body = workflow.split("          check_secret() {", 1)[1].split("\n          }", 1)[0]
        function = "check_secret() {" + body + "\n}\n"
        self.assertIn("source scripts/ci/runtime_secret_rules.sh", workflow)
        helper = ROOT / "scripts" / "ci" / "runtime_secret_rules.sh"
        good_key = "A" * 43 + "="
        with tempfile.TemporaryDirectory() as directory:
            for name, value, expected in (
                ("CNA_NEXTAUTH_SECRET", "s" * 31, 1),
                ("CNA_NEXTAUTH_SECRET", "s" * 32, 0),
                ("CNA_POSTGRES_ADMIN_PASSWORD", "short1A", 1),
                ("CNA_POSTGRES_ADMIN_PASSWORD", "alllowercaseletters", 1),
                ("CNA_POSTGRES_ADMIN_PASSWORD", "Aa1" + "x" * 10, 0),
                ("CNA_CREDENTIAL_ENCRYPTION_KEY", "A" * 44, 1),
                ("CNA_CREDENTIAL_ENCRYPTION_KEY", good_key, 0),
            ):
                with self.subTest(name=name, value=value):
                    result = subprocess.run(
                        [BASH, "-e", "-c", f'source "{helper.as_posix()}"; ' + function
                         + f'FAILED=0; V_{name}="$FIXTURE"; check_secret {name} "$FIXTURE"; exit "$FAILED"'],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        env={**os.environ, "FIXTURE": value, "GITHUB_STEP_SUMMARY": str(Path(directory) / "summary")},
                    )
                    self.assertEqual(result.returncode, expected, result.stderr)
                    self.assertNotIn(value, result.stdout + result.stderr)

    def test_workflow_files_have_no_duplicate_keys(self):
        # GitHub rejects a workflow whose mapping repeats a key: the whole file is
        # invalid, every push fails and the workflow cannot be dispatched.
        files = sorted(WORKFLOWS.glob("*.yml"))
        self.assertTrue(files)
        for path in files:
            with self.subTest(workflow=path.name):
                self.assertEqual(duplicate_keys(path.read_text(encoding="utf-8")), [])

    def test_duplicate_key_detector_catches_a_repeat(self):
        self.assertEqual(duplicate_keys("env:\n  A: 1\n  B: 2\n  A: 3\n"), [("A", 4)])
        self.assertEqual(duplicate_keys("env:\n  A: 1\n  B: 2\n"), [])

    def test_upstream_source_validation_accepts_only_the_core_signing_identity(self):
        # 230 runs this before any App token is requested: a wrong owner/repo/identity
        # variable must stop the run, not reach the token request or a deploy.
        workflow = yaml.safe_load((WORKFLOWS / "230-image-update.yml").read_text(encoding="utf-8"))
        steps = workflow["jobs"]["detect"]["steps"]
        names = [step.get("name", "") for step in steps]
        index = next(n for n, name in enumerate(names) if name.startswith("Validate upstream source"))
        token = next(n for n, step in enumerate(steps) if str(step.get("uses", "")).startswith("actions/create-github-app-token@"))
        self.assertLess(index, token, "validation must run before the App token is requested")
        self.assertNotIn("if", steps[index], "validation must run on every trigger, including repository_dispatch")
        self.assertTrue(
            invokes_core_source_guard(steps[index]),
            f"230 must validate through {CORE_SOURCE_GUARD}, not an inline copy of the pattern",
        )
        require_bash(self)

        def identity(owner, repo):
            return f"https://github.com/{owner}/{repo}/.github/workflows/200-build-images.yml@refs/heads/main"

        good = identity("acme-core", "cna-core")
        owner39 = "a" * 39
        cases = (
            ("acme-core", "cna-core", good, 0),
            ("a", "cna-core", identity("a", "cna-core"), 0),
            (owner39, "cna-core", identity(owner39, "cna-core"), 0),
            (owner39 + "a", "cna-core", identity(owner39 + "a", "cna-core"), 1),
            ("acme-core", "cna-core", good.replace("@refs/heads/main", "@refs/heads/dev"), 1),
            ("acme-core", "cna-core", good.replace("200-build", "999-build"), 1),
            ("acme-core", "cna-core", good.replace("acme-core/cna-core", "other/cna-core"), 1),
            ("acme-core", "cna-core", "", 1),
            ("", "cna-core", good, 1),
            ("acme-core", "", good, 1),
            ("-acme", "cna-core", good, 1),
            ("acme-", "cna-core", good, 1),
            ("acme-core", "..", identity("acme-core", ".."), 1),
            ("acme-core", ".", identity("acme-core", "."), 1),
            ("acme-core", "cna core", identity("acme-core", "cna core"), 1),
            ("ok\nzz", "cna-core", identity("ok\nzz", "cna-core"), 1),
            ("acme-core", "r\nbad repo", identity("acme-core", "r\nbad repo"), 1),
        )
        for owner, repo, ident, expected in cases:
            with self.subTest(owner=owner, repo=repo, identity=ident):
                result = run_core_source_guard(owner, repo, ident)
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)

    # ── The one shared upstream-source guard (issue #77, AWS ARCH-17) ────────

    def inline_core_source_decisions(self, text, identity=True):
        """Lines that decide something about a guarded value instead of passing it on.

        `identity` turns off the expected-identity sweep for `scripts/`, where
        `verify_image_signature.sh` and `test_validate_client_config.sh`
        legitimately carry the string. No workflow does, and no workflow may.
        """
        found = []
        for number, line in enumerate(text.splitlines(), start=1):
            code = line.split("#", 1)[0]
            decided = CORE_SOURCE_VARIABLE.search(code) and VALUE_DECISION.search(code)
            if decided or (identity and IDENTITY_DERIVATION.search(code)):
                found.append((number, line.strip()))
        return found

    def test_no_file_decides_anything_about_the_core_variables_outside_the_guard(self):
        # AWS ARCH-17: the pattern was written out by hand in three workflows
        # and one copy fell behind, so a CORE_REPO of `.` or `..` passed that
        # appliance's 100 and failed its 230. This repository had four copies
        # of the same rule -- 100, 230 and two in validate_client_config.sh --
        # which had not yet disagreed. A fifth hand-rolled copy would reopen
        # exactly that gap, so no file but the guard may compare, match, case,
        # grep or rebuild any of the three values. Naming one and passing it
        # on is still fine.
        candidates = sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml"))
        candidates += sorted((ROOT / "scripts").rglob("*.sh"))
        offenders = []
        read = 0
        for path in candidates:
            relative = path.relative_to(ROOT).as_posix()
            if relative in INLINE_SWEEP_EXCLUDED:
                continue
            read += 1
            found = self.inline_core_source_decisions(
                path.read_text(encoding="utf-8"),
                identity=relative.startswith(".github/workflows/"),
            )
            for number, line in found:
                offenders.append(f"{relative}:{number}: {line}")
        self.assertGreater(read, 10, "the sweep must actually be reading the workflows and scripts")
        self.assertEqual(
            offenders,
            [],
            f"only {CORE_SOURCE_GUARD} may validate CORE_OWNER, CORE_REPO or "
            "IMAGE_SIGNING_IDENTITY; these decide about one inline: " + "; ".join(offenders),
        )

    def test_the_inline_sweep_catches_every_shape_the_guard_can_be_rewritten_in(self):
        # A sweep that looked only for `"$CORE_REPO" =~` would miss all of
        # these, and each one is a working re-implementation of the guard.
        shapes = (
            'if [[ ! "$CORE_REPO" =~ ^[A-Za-z0-9_.-]+$ ]]; then',
            'if [[ $CORE_REPO == "." ]]; then',
            'if [[ "." == "$CORE_REPO" ]]; then',
            'case "$CORE_REPO" in .|..) exit 1;; esac',
            'if [ "$CORE_REPO" = "." ]; then',
            'echo "$CORE_REPO" | grep -qE \'^[A-Za-z0-9_.-]+$\'',
            'repo="$CORE_REPO"; [[ ! "$repo" =~ ^[A-Za-z0-9_.-]+$ ]]',
            'if [[ "$IMAGE_SIGNING_IDENTITY" != "https://github.com/x/y" ]]; then',
            'EXPECTED_IDENTITY="https://github.com/${CORE_OWNER}/${CORE_REPO}'
            '/.github/workflows/200-build-images.yml@refs/heads/main"',
            'if [[ ! "$CORE_OWNER" =~ ^[A-Za-z0-9-]+$ ]]; then',
        )
        for shape in shapes:
            with self.subTest(shape=shape):
                self.assertTrue(self.inline_core_source_decisions(shape), "not detected")

    def test_the_inline_sweep_leaves_alone_the_lines_that_only_pass_the_values_on(self):
        # A sweep that fired on an `env:` binding or a presence check would be
        # turned off within a week, so prove it does not. The last three are
        # lines this repository actually holds.
        innocent = (
            "          CORE_REPO: ${{ vars.CORE_REPO }}",
            "          owner: ${{ vars.CORE_OWNER }}",
            '          check_var "CORE_REPO"              "$CORE_REPO"',
            '            echo "source_repo=${CORE_OWNER}/${CORE_REPO:-unknown}"',
            '# if [[ "$CORE_REPO" == "." ]]; then  -- a comment quoting the old code',
            '            "https://api.github.com/repos/${CORE_OWNER}/${CORE_REPO}/contents/x?ref=main" \\',
            'CORE_REPO_URL="${IDENTITY%%/.github/*}"',
            '  if [[ -n "${CORE_OWNER:-}" || -n "${CORE_REPO:-}" ]]; then',
            '  CORE_OWNER="$guard_owner" CORE_REPO="$guard_repo" \\',
        )
        for line in innocent:
            with self.subTest(line=line):
                self.assertEqual(self.inline_core_source_decisions(line), [], "false positive")

    def test_every_workflow_that_trusts_the_core_variables_runs_the_guard(self):
        # Reading vars.CORE_OWNER/CORE_REPO means trusting them. The guard has
        # to run in the same job, and before the App token that those variables
        # scope -- a bad value must stop the run, not reach the core's API.
        checked = []
        for path in sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml")):
            text = path.read_text(encoding="utf-8")
            if not CORE_SOURCE_CONSUMER.search(text):
                continue
            workflow = yaml.safe_load(text)
            for job_name, job in (workflow.get("jobs") or {}).items():
                steps = job.get("steps") or []
                # `width` defaults to 80 and folds a plain scalar at a space,
                # which would split `${{ vars.CORE_OWNER }}` across two lines
                # and hide the job from this sweep.
                job_text = yaml.safe_dump(job, width=10**9)
                # Either the job binds the repository variable itself, or it
                # reads the value as a shell variable -- which is what a
                # workflow-level `env:` binding looks like from inside a job.
                if not CORE_SOURCE_CONSUMER.search(job_text) and not SHELL_CORE_READ.search(job_text):
                    continue
                if not steps:
                    continue
                guard = next(
                    (n for n, step in enumerate(steps) if invokes_core_source_guard(step)),
                    None,
                )
                self.assertIsNotNone(
                    guard,
                    f"{path.name}:{job_name} reads the core variables without running {CORE_SOURCE_GUARD}",
                )
                checkout = next(
                    (n for n, step in enumerate(steps) if str(step.get("uses", "")).startswith("actions/checkout@")),
                    None,
                )
                self.assertIsNotNone(checkout, f"{path.name}:{job_name} must check out before running the guard")
                self.assertLess(checkout, guard, f"{path.name}:{job_name} runs the guard before the checkout")
                token = next(
                    (n for n, step in enumerate(steps) if str(step.get("uses", "")).startswith(APP_TOKEN_ACTION)),
                    None,
                )
                if token is not None:
                    self.assertLess(
                        guard, token, f"{path.name}:{job_name} requests an App token before validating the core variables"
                    )
                # The guard reads all three values out of the environment. A
                # binding it is missing fails closed -- the empty string never
                # matches -- but it fails for the wrong reason, with an error
                # that blames the repository variable instead of the workflow.
                visible = dict((workflow.get("env") or {}), **(job.get("env") or {}))
                visible.update(steps[guard].get("env") or {})
                for name in ("CORE_OWNER", "CORE_REPO", "IMAGE_SIGNING_IDENTITY"):
                    self.assertIn(
                        name,
                        visible,
                        f"{path.name}:{job_name} runs the guard without binding {name}",
                    )
                checked.append(f"{path.name}:{job_name}")
        self.assertEqual(
            sorted(checked),
            [
                "100-validate-prereqs.yml:validate",
                "210-deploy.yml:policy-gates",
                "220-fast-redeploy.yml:refresh",
                "230-image-update.yml:detect",
            ],
            "exactly these four jobs trust the core variables today; 210 and 220 "
            "joined for the rollback schema floor (AZURE #127). 320-publish-portal "
            "has no upstream-source guard at all (the separate ARCH-11 gap); when it "
            "gets one it must call the shared script and join this list, not grow a "
            "another inline copy",
        )

    def test_the_shared_guard_rejects_every_illegal_core_repo(self):
        # The cases AWS ARCH-17 named, plus the real producer, which must pass.
        # https://docs.github.com/en/repositories/creating-and-managing-repositories/creating-a-new-repository
        # : ASCII letters, digits, `.`, `-`, `_`, at most 100 characters. `.`
        # and `..` match that set but GitHub refuses them as repository names.
        require_bash(self)
        cases = (
            (REAL_CORE_REPO, 0, "the real upstream producer"),
            ("a", 0, "a one-character name is legal"),
            ("x" * 100, 0, "100 characters is the documented maximum"),
            (".", 1, "`.` is not a repository name"),
            ("..", 1, "`..` is not a repository name"),
            ("", 1, "an unset or empty variable"),
            ("core\nextra", 1, "an embedded newline must not be matched line-wise"),
            ("\n" + REAL_CORE_REPO, 1, "a leading newline in front of a good value"),
            (REAL_CORE_REPO + "\n", 1, "a trailing newline after a good value"),
            ("../../etc/passwd", 1, "path traversal"),
            ("..%2F..%2Fetc", 1, "percent-encoded path traversal"),
            ("core/sub", 1, "a slash is not legal in a repository name"),
            ("core repo", 1, "a space is not legal"),
            ("x" * 101, 1, "101 characters is past the documented maximum"),
            ("core;rm -rf /", 1, "shell punctuation"),
            ("$(id)", 1, "a command substitution"),
        )
        for repo, expected, why in cases:
            with self.subTest(repo=repo, why=why):
                identity = (
                    f"https://github.com/{REAL_CORE_OWNER}/{repo}"
                    "/.github/workflows/200-build-images.yml@refs/heads/main"
                )
                result = run_core_source_guard(REAL_CORE_OWNER, repo, identity)
                self.assertEqual(
                    result.returncode,
                    expected,
                    f"{why}: " + result.stdout + result.stderr,
                )
    def test_app_tokens_narrow_their_permissions(self):
        # AZURE ARCH-14: without a `permission-*` input create-github-app-token
        # mints a token holding every permission the App installation has, for
        # the whole job — in 210, 350 and 360 that job also holds the Azure
        # session. Each call site declares the least it needs: 230 reads one
        # file from the core, and the `github` Terraform provider reads (plan,
        # drift) or writes (apply) this repository's environment variables.
        found = 0
        writes = set()
        for path in sorted(WORKFLOWS.glob("*.yml")):
            workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
            for job_name, job in (workflow.get("jobs") or {}).items():
                for step in job.get("steps") or []:
                    if not str(step.get("uses", "")).startswith(APP_TOKEN_ACTION):
                        continue
                    found += 1
                    with self.subTest(workflow=path.name, job=job_name, step=step.get("name", "")):
                        inputs = step.get("with") or {}
                        granted = {
                            key: str(value)
                            for key, value in inputs.items()
                            if key.startswith("permission-")
                        }
                        self.assertTrue(
                            granted,
                            "declare the permissions this token needs; the default is all of them",
                        )
                        self.assertEqual(
                            sorted(set(granted.values()) - {"read", "write"}),
                            [],
                            f"{granted} grants a level this guard does not know",
                        )
                        for key, value in granted.items():
                            if value == "write":
                                writes.add((path.name, job_name, key))
        self.assertGreaterEqual(found, 5)
        # A new write must be added to the allow-list deliberately, with the
        # comment at the call site saying why the step cannot do with a read.
        self.assertEqual(writes, set(ALLOWED_APP_TOKEN_WRITES))

    def test_no_workflow_puts_a_credential_on_a_curl_command_line(self):
        # AZURE ARCH-15: argv is readable by every process in the job through
        # /proc. Credentials reach curl through a config file instead.
        for path in sorted(WORKFLOWS.glob("*.yml")):
            workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
            for job_name, step_name, script in step_scripts(workflow):
                for number, line in enumerate(script.splitlines(), 1):
                    if line.lstrip().startswith("#"):
                        continue
                    where = f"{path.name} / {job_name} / {step_name} line {number}"
                    with self.subTest(where=where):
                        self.assertIsNone(CURL_HEADER_ARGUMENT.search(line), line.strip())
                        self.assertIsNone(CURL_USER_ARGUMENT.search(line), line.strip())

    def test_app_tokens_are_scoped_to_one_repository(self):
        # An unscoped App token spans every repository the App is installed on.
        # 230 deliberately targets the upstream core repository; every other
        # token must name its repository. Checked per step on the parsed `with:`.
        found = 0
        for path in sorted(WORKFLOWS.glob("*.yml")):
            workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
            for job_name, job in (workflow.get("jobs") or {}).items():
                for step in job.get("steps") or []:
                    if not str(step.get("uses", "")).startswith("actions/create-github-app-token@"):
                        continue
                    found += 1
                    with self.subTest(workflow=path.name, job=job_name):
                        self.assertTrue(str((step.get("with") or {}).get("repositories", "")).strip())
        self.assertGreaterEqual(found, 3)

    def test_drift_workload_plans_use_scoped_app_tokens(self):
        for path in (WORKFLOWS / "350-drift-dev.yml", WORKFLOWS / "360-drift-prod.yml"):
            with self.subTest(workflow=path.name):
                workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
                steps = workflow["jobs"]["drift-detection"]["steps"]
                token_index = next(
                    n
                    for n, step in enumerate(steps)
                    if str(step.get("uses", "")).startswith("actions/create-github-app-token@")
                )
                plan_index = next(
                    n
                    for n, step in enumerate(steps)
                    if step.get("name") == "Terraform drift plan (workload)"
                )
                self.assertLess(token_index, plan_index)
                self.assertEqual(
                    steps[plan_index]["env"]["TF_VAR_github_token"],
                    "${{ steps.app-token.outputs.token }}",
                )

    def test_firewall_negative_assertion_detects_mutation(self):
        require_bash(self)
        # runner_firewall_window.sh parses the mocked `az` output with jq.
        require_jq(self)
        source = (ROOT / "scripts" / "ci" / "test_runner_firewall_window.sh").read_text(encoding="utf-8")
        source = source.replace(
            'ROOT="$(cd "$(dirname "$0")/../.." && pwd)"',
            f"ROOT={shlex.quote(str(ROOT))}",
            1,
        ).replace("absent 'operation Delete'", "absent ''", 1)
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "mutation.sh"
            script.write_text(source, encoding="utf-8")
            result = subprocess.run([BASH, str(script)], capture_output=True, text=True, timeout=30)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Unexpected mocked operation matched", result.stderr)


class ManifestValueInjectionTests(unittest.TestCase):
    """AZURE ARCH-13: no value out of the core's manifest may forge a workflow key."""

    #: The environments the compare step loops over when it emits per-environment outputs.
    LOOPED_ENVIRONMENTS = ("dev", "prod")
    #: The per-environment output suffixes that loop writes.
    LOOPED_SUFFIXES = ("_behind", "_ai_mode")
    #: The outputs written once, by name.
    DIRECT_OUTPUTS = (
        "sha_tag",
        "api_image",
        "web_image",
        "migrator_image",
        "source_repo",
        "source_run_id",
    )

    def setUp(self):
        self.workflow = yaml.safe_load(
            (WORKFLOWS / "230-image-update.yml").read_text(encoding="utf-8")
        )
        self.script = next(
            step for step in self.workflow["jobs"]["detect"]["steps"] if step.get("id") == "compare"
        )["run"]
        self.code = [
            line for line in self.script.splitlines() if not line.lstrip().startswith("#")
        ]

    def test_manifest_values_are_matched_whole_not_line_by_line(self):
        # `printf '%s' "$V" | grep -Eq '^...$'` matches one LINE: a value whose
        # first line is well formed passed, carrying its remaining lines into
        # $GITHUB_OUTPUT as extra keys. Bash's [[ =~ ]] matches the whole value.
        code = "\n".join(self.code)
        self.assertNotIn("grep -Eq", code)
        self.assertNotIn("grep -q", code)
        self.assertIn('if [[ ! "$VALUE" =~ $PATTERN ]]; then', code)

    def test_every_workflow_file_write_in_the_compare_step_goes_through_emit(self):
        writes = [
            line.strip()
            for line in self.code
            if "GITHUB_OUTPUT" in line or "GITHUB_ENV" in line
        ]
        self.assertTrue(writes)
        for line in writes:
            with self.subTest(line=line):
                self.assertTrue(line.startswith('emit "$GITHUB_OUTPUT"'), line)
        for key in self.DIRECT_OUTPUTS:
            with self.subTest(key=key):
                self.assertIn(f'emit "$GITHUB_OUTPUT" {key}', self.script)
        for suffix in self.LOOPED_SUFFIXES:
            with self.subTest(key=suffix):
                self.assertIn(f'emit "$GITHUB_OUTPUT" "${{ENV_NAME}}{suffix}"', self.script)
        loop = "for ENV_NAME in " + " ".join(self.LOOPED_ENVIRONMENTS) + "; do"
        self.assertIn(loop, self.script)
        # Every declared job output is written, and nothing else is.
        emitted = {
            *self.DIRECT_OUTPUTS,
            *(
                environment + suffix
                for environment in self.LOOPED_ENVIRONMENTS
                for suffix in self.LOOPED_SUFFIXES
            ),
        }
        self.assertEqual(emitted, set(self.workflow["jobs"]["detect"]["outputs"]))
        self.assertEqual(len(writes), len(self.DIRECT_OUTPUTS) + len(self.LOOPED_SUFFIXES))

    def test_emit_refuses_a_line_break_and_writes_a_random_delimited_heredoc(self):
        self.assertIn("*$'\\n'* | *$'\\r'*", self.script)
        self.assertIn("refusing to write it to a workflow file", self.script)
        self.assertIn('DELIMITER="cna_$(openssl rand -hex 16)"', self.script)
        self.assertIn(
            """printf '%s<<%s\\n%s\\n%s\\n' "$KEY" "$DELIMITER" "$VALUE" "$DELIMITER" >> "$FILE\"""",
            self.script,
        )

    def test_every_expected_form_is_declared_once_and_anchored_end_to_end(self):
        code = "\n".join(self.code)
        declared = {}
        for name, raw in SHELL_PATTERN_DECLARATION.findall(code):
            self.assertNotIn(name, declared, f"{name} is declared twice")
            declared[name] = raw.strip().strip('"').strip("'")
        self.assertTrue(declared, "the expected forms must be declared, not spelled out inline")
        # The one shell variable a pattern may interpolate is the namespace,
        # and only after it has been matched against its own declared form.
        namespace_check = 'if [[ ! "$DOCKERHUB_NAMESPACE" =~ $RE_NAMESPACE ]]; then'
        self.assertIn(namespace_check, code)
        interpolating = [
            index
            for index, line in enumerate(self.code)
            if SHELL_PATTERN_DECLARATION.match(line) and INTERPOLATED_NAMESPACE in line
        ]
        self.assertTrue(interpolating)
        self.assertLess(
            next(index for index, line in enumerate(self.code) if namespace_check in line),
            min(interpolating),
            "the namespace must be validated before a pattern interpolates it",
        )
        for name, pattern in declared.items():
            with self.subTest(pattern=name):
                resolved = pattern.replace(INTERPOLATED_NAMESPACE, "namespace")
                for other, value in declared.items():
                    resolved = resolved.replace(
                        "${" + other + "}", value.replace(INTERPOLATED_NAMESPACE, "namespace")
                    )
                self.assertNotIn("${", resolved, "unresolved reference in a pattern")
                for branch in top_level_alternatives(resolved):
                    self.assertTrue(branch.startswith("^"), branch)
                    self.assertTrue(branch.endswith("$"), branch)
        # Every emit call must name one of the declared forms; no call site
        # spells a pattern out again (CLAUDE.md: never hardcode at a call site).
        used = re.findall(
            r'emit "\$GITHUB_OUTPUT"[^\n]*"(\$RE_[A-Z0-9_]+)"\s*$', self.script, re.MULTILINE
        )
        self.assertTrue(used)
        for reference in used:
            with self.subTest(reference=reference):
                self.assertIn(reference.lstrip("$"), declared)


#: Interpreters each published CNA image actually provides, read from the core
#: repository's Dockerfiles (saulpatino-cbts/Work-Cloud_Network_Core). The key is
#: the shell variable 210 interpolates into the job manifest's `image:` field.
#:
#: - MIGRATOR_IMAGE: apps/cna-web/Dockerfile stage `migrator` — node:<v>-alpine,
#:   libc6-compat is the only added apk package, npm/npx/corepack are deleted, and
#:   the entrypoint is `prisma migrate deploy`. Node and busybox sh; no Python.
#: - EFFECTIVE_API_IMAGE: apps/cna-api/Dockerfile stage `final` —
#:   python:<v>-slim-trixie. Python and a Debian sh; no Node.
IMAGE_INTERPRETERS = {
    "MIGRATOR_IMAGE": frozenset({"sh", "node"}),
    "EFFECTIVE_API_IMAGE": frozenset({"sh", "bash", "python3"}),
    # The api image as the Foundry probe pulls it: the same digest from the
    # selected registry (catalog v2, AZURE #134), so the same interpreters.
    "API_PULL_IMAGE": frozenset({"sh", "bash", "python3"}),
}

#: Names that denote a language runtime rather than an ordinary busybox/coreutils
#: applet. Only these are checked against IMAGE_INTERPRETERS, so the test does not
#: have to enumerate every utility a probe may use.
KNOWN_INTERPRETERS = frozenset(
    {"sh", "ash", "dash", "bash", "node", "nodejs", "python", "python2", "python3", "perl", "ruby", "php"}
)

#: Shell operators after which the next word is a new command name.
COMMAND_SEPARATORS = frozenset({"|", "||", "&&", ";", "(", "{", "!"})

_ECHO_LINE = re.compile(r'^\s*echo\s+"(?P<payload>.*)"\s*$')
_BLOCK_OPEN = re.compile(r"^\s*\{\s*$")
_BLOCK_CLOSE = re.compile(r'^\s*\}\s*>\s*"?\$\{?(?P<target>\w+)\}?"?\s*$')
_SHELL_VAR = re.compile(r"\$\{(?P<name>\w+)[^}]*\}|\$(?P<bare>\w+)")


def _unescape_double_quoted(payload):
    """Undo the backslash escaping of a shell double-quoted string."""
    out = []
    index = 0
    while index < len(payload):
        char = payload[index]
        if char == "\\" and index + 1 < len(payload) and payload[index + 1] in '"$\\`':
            out.append(payload[index + 1])
            index += 2
        else:
            out.append(char)
            index += 1
    return "".join(out)


def _substitute_variables(text):
    """Replace shell expansions with a token that still names the variable."""
    return _SHELL_VAR.sub(lambda m: "__{}__".format(m.group("name") or m.group("bare")), text)


def built_yaml_documents(script):
    """Reconstruct every `{ echo ... } > "$FILE"` YAML document a run block writes.

    Returns (target_variable, parsed_document) pairs. Variable expansions become
    `__NAME__` tokens so the document parses and the referenced variable is still
    identifiable.
    """
    documents = []
    lines = script.splitlines()
    index = 0
    while index < len(lines):
        if not _BLOCK_OPEN.match(lines[index]):
            index += 1
            continue
        payloads = []
        close = None
        cursor = index + 1
        while cursor < len(lines):
            line = lines[cursor]
            close = _BLOCK_CLOSE.match(line)
            if close:
                break
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                echo = _ECHO_LINE.match(line)
                if echo is None:
                    payloads = None
                    break
                payloads.append(_substitute_variables(_unescape_double_quoted(echo.group("payload"))))
            cursor += 1
        if close is not None and payloads:
            documents.append((close.group("target"), yaml.safe_load("\n".join(payloads))))
        index = cursor + 1
    return documents


def invoked_command_names(command, args):
    """Basenames of every program a container's command/args actually invokes."""
    names = []
    words = list(command or [])
    shell_script = None
    if args:
        remaining = list(args)
        if remaining and remaining[0] in ("-c", "-ec", "-eu", "-euc"):
            shell_script = " ".join(remaining[1:])
        else:
            words.extend(remaining)
    for word in words:
        names.append(PurePosixPath(word).name)
    if shell_script is not None:
        tokens = shlex.split(shell_script, posix=True)
        expect_command = True
        for token in tokens:
            if token in COMMAND_SEPARATORS:
                expect_command = True
                continue
            if expect_command:
                names.append(PurePosixPath(token).name)
                expect_command = False
    return names


class ContainerProbeInterpreterTests(unittest.TestCase):
    """A probe job may only invoke an interpreter its image actually ships.

    The database reachability probe in 210 used to run `python3` inside the
    migrator image, which is node:<version>-alpine and has no Python. The probe
    could never execute, so it printed its failure branch — "DB_UNREACHABLE" —
    on every deploy, regardless of real connectivity, at exactly the moment
    someone is debugging a failed migration (Azure ARCH-06).

    This asserts the property, not the wording: the manifest each run block
    writes is reconstructed and parsed, and every program invoked at a command
    position is checked against the interpreters the image provides.
    """

    def interpreter_violations(self, documents):
        """(image_variable, interpreter) pairs invoked on an image that lacks them.

        An image variable this table does not know is a test failure, not a skip:
        silently ignoring it is how a third probe job would get zero coverage and
        zero warning.

        Known limits of the resolver, so the next reader does not over-trust it.
        Neither is likely by accident, and neither is detected:
          * an interpreter nested one `sh -c` deeper, e.g.
            `... | node; sh -c "python3 -V"` — the inner script is an argument
            string here, not re-tokenised as a command position;
          * an interpreter reached through a wrapper, e.g. `... | env python3 -`
            — only `env` is read as the command name.
        """
        violations = []
        containers = 0
        for _, document in documents:
            if not isinstance(document, dict):
                continue
            template = (document.get("properties") or {}).get("template") or {}
            for container in template.get("containers") or []:
                image = str(container.get("image", ""))
                match = re.fullmatch(r"__(\w+)__", image)
                if match is None:
                    continue
                variable = match.group(1)
                provided = IMAGE_INTERPRETERS.get(variable)
                if provided is None:
                    self.fail(
                        f"{variable} is not in IMAGE_INTERPRETERS — add the interpreters that image provides"
                    )
                containers += 1
                for name in invoked_command_names(container.get("command"), container.get("args")):
                    if name in KNOWN_INTERPRETERS and name not in provided:
                        violations.append((variable, name))
        return containers, violations

    def probe_documents(self, workflow_text):
        workflow = yaml.safe_load(workflow_text)
        documents = []
        for job in (workflow.get("jobs") or {}).values():
            for step in job.get("steps") or []:
                script = step.get("run")
                if isinstance(script, str):
                    documents.extend(built_yaml_documents(script))
        return documents

    def test_probe_jobs_invoke_only_interpreters_their_image_provides(self):
        documents = self.probe_documents((WORKFLOWS / "210-deploy.yml").read_text(encoding="utf-8"))
        containers, violations = self.interpreter_violations(documents)
        self.assertGreaterEqual(
            containers,
            2,
            "expected to reconstruct the migrator and api probe manifests; the extractor found "
            f"{containers} — if the manifests moved, this check has stopped covering them",
        )
        self.assertEqual(violations, [])

    def test_detector_flags_an_interpreter_the_image_lacks(self):
        # Non-vacuity: the same extractor, on a manifest that calls python3 inside
        # the migrator image, must report the violation.
        script = textwrap.dedent(
            """\
            {
              echo "properties:"
              echo "  template:"
              echo "    containers:"
              echo "    - image: \\"${MIGRATOR_IMAGE}\\""
              echo "      command:"
              echo "      - /bin/sh"
              echo "      args:"
              echo "      - -c"
              echo "      - 'python3 -c \\"pass\\" && echo ok'"
            } > "$PROBE_YAML"
            """
        )
        documents = built_yaml_documents(script)
        self.assertEqual(len(documents), 1, documents)
        containers, violations = self.interpreter_violations(documents)
        self.assertEqual(containers, 1)
        self.assertEqual(violations, [("MIGRATOR_IMAGE", "python3")])

    def test_detector_fails_on_an_image_variable_it_does_not_know(self):
        # Non-vacuity for the fail-fast in interpreter_violations. An unknown image
        # variable used to be skipped, so a third probe job — written as
        # ${SOME_IMAGE} rather than ${MIGRATOR_IMAGE} — got no coverage and no
        # warning, and the `containers >= 2` tripwire still saw 2.
        script = textwrap.dedent(
            """\
            {
              echo "properties:"
              echo "  template:"
              echo "    containers:"
              echo "    - image: \\"${SOME_IMAGE}\\""
              echo "      command:"
              echo "      - /bin/sh"
              echo "      args:"
              echo "      - -c"
              echo "      - 'python3 -c \\"pass\\" && echo ok'"
            } > "$PROBE_YAML"
            """
        )
        documents = built_yaml_documents(script)
        self.assertEqual(len(documents), 1, documents)
        with self.assertRaises(self.failureException) as caught:
            self.interpreter_violations(documents)
        self.assertIn("SOME_IMAGE is not in IMAGE_INTERPRETERS", str(caught.exception))

    def test_database_probe_cannot_report_unreachable_without_a_verdict(self):
        # The probe is non-blocking, so its only product is the line it prints. An
        # absent verdict must read as indeterminate, never as "unreachable".
        workflow = yaml.safe_load((WORKFLOWS / "210-deploy.yml").read_text(encoding="utf-8"))
        script = next(
            step["run"]
            for job in workflow["jobs"].values()
            for step in job.get("steps") or []
            if step.get("name") == "Run database migrations"
        )
        branches = re.search(r"case \"\$PROBE_LOG\" in\n(?P<body>.*?)\n\s*esac", script, re.DOTALL)
        self.assertIsNotNone(branches, "the probe output must be classified, not just echoed")
        # The default branch is the one whose pattern is a bare `*)` at line start.
        default = re.search(r"\n\s*\*\)(?P<arm>.*)$", branches.group("body"), re.DOTALL)
        self.assertIsNotNone(default, "the classification needs a default arm")
        arm = default.group("arm")
        self.assertNotIn("DB_UNREACHABLE", arm)
        self.assertIn("indeterminate", arm.lower())

    def test_probe_script_declares_an_indeterminate_verdict(self):
        source = (ROOT / "scripts" / "ci" / "probe_db_reachable.js").read_text(encoding="utf-8")
        self.assertIn("DB_PROBE_INDETERMINATE", source)
        self.assertIn("DB_REACHABLE", source)
        # Inputs are read from the environment, not written into the probe command.
        for name in ("CNA_DB_PROBE_HOST", "CNA_DB_PROBE_PORT", "CNA_DB_PROBE_TIMEOUT_MS"):
            self.assertIn(name, source)
        self.assertNotRegex(source, r"\b5432\b", "the port must be resolved at runtime, not written here")


NODE = shutil.which("node")


@unittest.skipIf(NODE is None, "node is not installed here; GitHub's ubuntu-latest runner ships it")
class DatabaseProbeExecutionTests(unittest.TestCase):
    """Execute probe_db_reachable.js the way 210 does, and check every verdict.

    probe_db_reachable.js is the only JavaScript in this repository. The string
    assertions above would all still pass if it stopped parsing or stopped
    producing a verdict — and because the script is invoked non-blocking and the
    step classifies an absent verdict as "indeterminate", a broken probe looks
    exactly like a slow one. So the script is run: `node` reads it on stdin,
    exactly as the generated job manifest does with `base64 -d | node`.
    """

    SOURCE = ROOT / "scripts" / "ci" / "probe_db_reachable.js"

    def run_probe(self, host, port, timeout_ms=5000):
        env = dict(os.environ)
        env["CNA_DB_PROBE_HOST"] = str(host)
        env["CNA_DB_PROBE_PORT"] = str(port)
        env["CNA_DB_PROBE_TIMEOUT_MS"] = str(timeout_ms)
        result = subprocess.run(
            [NODE],
            input=self.SOURCE.read_text(encoding="utf-8"),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        # The probe must always exit 0: a non-zero exit is what the shell's `||`
        # branch used to turn into a confident, wrong "DB_UNREACHABLE".
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout.strip()

    def test_node_accepts_the_probe_as_a_program(self):
        result = subprocess.run([NODE, "--check", str(self.SOURCE)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_reports_reachable_against_a_listening_socket(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            self.assertEqual(self.run_probe("127.0.0.1", port), "DB_REACHABLE")

    def test_reports_unreachable_against_a_closed_port(self):
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            port = reserved.getsockname()[1]
        self.assertEqual(self.run_probe("127.0.0.1", port), "DB_UNREACHABLE ECONNREFUSED")

    def test_reports_indeterminate_for_inputs_it_cannot_use(self):
        for host, port in (("", 5432), ("127.0.0.1", "not-a-port")):
            with self.subTest(host=host, port=port):
                self.assertEqual(
                    self.run_probe(host, port),
                    "DB_PROBE_INDETERMINATE missing-or-invalid-probe-inputs",
                )


class RetiredWorkerTests(unittest.TestCase):
    """The cna-worker image is retired (core REVIEW.md R-016); nothing may deploy one again."""

    def compare_step(self):
        workflow = yaml.safe_load((WORKFLOWS / "230-image-update.yml").read_text(encoding="utf-8"))
        return next(step for step in workflow["jobs"]["detect"]["steps"] if step.get("id") == "compare")["run"]

    def test_image_update_guard_does_not_require_a_worker_image(self):
        # The core's manifest has carried no images.worker since R-016; a guard
        # that requires it fails every 230 run at the detect step.
        script = self.compare_step()
        guard = next(line for line in script.splitlines() if "jq -e" in line and ".sha_tag" in line)
        self.assertIn(".images.api", guard)
        self.assertIn(".images.web", guard)
        self.assertNotIn("worker", guard)
        self.assertIsNone(WORKER.search(script), "230's compare step must not read, loop over or emit a worker image")
        workflow = yaml.safe_load((WORKFLOWS / "230-image-update.yml").read_text(encoding="utf-8"))
        self.assertNotIn("worker_image", workflow["jobs"]["detect"]["outputs"])
        self.assertNotIn("worker_image", workflow["jobs"]["update-dev"]["with"])

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_image_update_accepts_a_manifest_with_or_without_worker(self):
        def image(role):
            return f"docker.io/example/cna:{role}-sha-abcdef1"

        def digest(digit):
            return f"docker.io/example/cna@sha256:{digit * 64}"

        current = {
            "sha_tag": "sha-abcdef1",
            "run_id": "1",
            "images": {"api": image("api"), "web": image("web"), "migrator": image("migrator")},
            "digests": {"api": digest("1"), "web": digest("2"), "migrator": digest("3")},
        }
        # A manifest published before the core change still carries the worker.
        legacy = json.loads(json.dumps(current))
        legacy["images"]["worker"] = image("worker")
        legacy["digests"]["worker"] = digest("4")
        no_web = json.loads(json.dumps(current))
        del no_web["images"]["web"]
        script = self.compare_step()
        self.assertIn("M=/tmp/latest-build.json", script)
        for label, manifest, expected in (("current", current, 0), ("legacy", legacy, 0), ("no web", no_web, 1)):
            with self.subTest(manifest=label), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "latest-build.json"
                path.write_text(json.dumps(manifest), encoding="utf-8")
                output = Path(directory) / "output"
                result = subprocess.run(
                    [BASH, "-e", "-o", "pipefail", "-c", script.replace("M=/tmp/latest-build.json", f"M='{path.as_posix()}'")],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    cwd=directory,
                    env={
                        **os.environ,
                        "CORE_OWNER": "acme-core",
                        "CORE_REPO": "cna-core",
                        "DOCKERHUB_NAMESPACE": "example",
                        "FORCE": "false",
                        "GITHUB_OUTPUT": str(output),
                    },
                )
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                if expected == 0:
                    outputs = github_output(output.read_text(encoding="utf-8"))
                    self.assertEqual(outputs["api_image"], image("api") + "@sha256:" + "1" * 64)
                    self.assertEqual(outputs["web_image"], image("web") + "@sha256:" + "2" * 64)
                    self.assertEqual(outputs["migrator_image"], image("migrator") + "@sha256:" + "3" * 64)
                    self.assertNotIn("worker_image", outputs)

    def run_compare(self, directory, manifest, catalogs, force="false", expect_refusal=False):
        """Run 230's compare step against `manifest` and per-env `catalogs`."""
        if BASH is None:
            self.skipTest("no bash on this host that can start a process")
        path = Path(directory) / "latest-build.json"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        for env_name, catalog in catalogs.items():
            target = Path(directory) / ".deployment-catalog" / env_name
            target.mkdir(parents=True)
            (target / "latest.json").write_text(json.dumps(catalog), encoding="utf-8")
        output = Path(directory) / "output"
        script = self.compare_step()
        self.assertIn("M=/tmp/latest-build.json", script)
        result = subprocess.run(
            [BASH, "-e", "-o", "pipefail", "-c", script.replace("M=/tmp/latest-build.json", f"M='{path.as_posix()}'")],
            capture_output=True,
            text=True,
            timeout=20,
            cwd=directory,
            env={
                **os.environ,
                "CORE_OWNER": "acme-core",
                "CORE_REPO": "cna-core",
                "DOCKERHUB_NAMESPACE": "example",
                "FORCE": force,
                "GITHUB_OUTPUT": str(output),
            },
        )
        if expect_refusal:
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("::error::", result.stdout + result.stderr)
            return result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return github_output(output.read_text(encoding="utf-8"))

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_image_update_reads_catalog_v1_and_v2_and_refuses_anything_else(self):
        # AWS #174 / Core #355: 230 accepts v1 and the strict v2 contract and
        # emits the same canonical references for both.
        roles = ("cli", "api", "web", "migrator")
        v1 = {
            "sha_tag": "sha-abcdef1",
            "commit": "a" * 40,
            "built_at": "2026-12-26T21:27:05Z",
            "run_id": "52010197405",
            "images": {
                role: "docker.io/example/cna:" + ("" if role == "cli" else f"{role}-") + "sha-abcdef1" for role in roles
            },
            "digests": {role: f"docker.io/example/cna@sha256:{digit * 64}" for role, digit in zip(roles, "0123")},
        }
        v2 = {
            "schema_version": 2,
            **v1,
            "registries": {
                "dockerhub": "docker.io/example/cna",
                "ecr": "123456789012.dkr.ecr.us-east-1.amazonaws.com/vendor/cna",
                "acr": "vendorcna-abc123.azurecr.io/cna",
            },
            "evidence": {
                "role_annotation": True,
                "provenance": "slsaprovenance02",
                "sbom": "buildkit-spdx",
                "signature_storage": "oci-referrers",
            },
        }
        expected = {
            "api_image": "docker.io/example/cna:api-sha-abcdef1@sha256:" + "1" * 64,
            "web_image": "docker.io/example/cna:web-sha-abcdef1@sha256:" + "2" * 64,
            "migrator_image": "docker.io/example/cna:migrator-sha-abcdef1@sha256:" + "3" * 64,
        }
        catalog = {"ai_mode": "byo-api", **expected}
        for label, manifest in (("v1", v1), ("v2", v2), ("v2 dockerhub only", {**v2, "registries": {"dockerhub": "docker.io/example/cna"}})):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                outputs = self.run_compare(directory, manifest, {"dev": catalog, "prod": catalog})
                for key, value in expected.items():
                    self.assertEqual(outputs[key], value)
                self.assertEqual(outputs["sha_tag"], "sha-abcdef1")
                self.assertEqual(outputs["source_run_id"], "52010197405")
                self.assertEqual(outputs["dev_behind"], "false")
                self.assertEqual(outputs["prod_ai_mode"], "byo-api")

        def changed(base, path, value):
            manifest = json.loads(json.dumps(base))
            target = manifest
            for key in path[:-1]:
                target = target[key]
            if value is KeyError:
                del target[path[-1]]
            else:
                target[path[-1]] = value
            return manifest

        refused = (
            ("v2 evidence differs", changed(v2, ("evidence", "sbom"), "cyclonedx")),
            ("v2 evidence missing", changed(v2, ("evidence",), KeyError)),
            ("v2 registries missing", changed(v2, ("registries",), KeyError)),
            ("v2 unknown registry", changed(v2, ("registries", "gcr"), "gcr.io/example/cna")),
            ("v2 foreign dockerhub", changed(v2, ("registries", "dockerhub"), "docker.io/other/cna")),
            ("v2 malformed ecr", changed(v2, ("registries", "ecr"), "evil.example.com/cna")),
            ("v2 malformed acr", changed(v2, ("registries", "acr"), "evil.example.com/cna")),
            ("v2 without cli", changed(changed(v2, ("images", "cli"), KeyError), ("digests", "cli"), KeyError)),
            ("v2 without migrator", changed(changed(v2, ("images", "migrator"), KeyError), ("digests", "migrator"), KeyError)),
            ("v2 without commit", changed(v2, ("commit",), KeyError)),
            ("v2 numeric run_id", changed(v2, ("run_id",), 52010197405)),
            ("v2 unknown top-level key", changed(v2, ("extra",), "x")),
            ("schema_version 3", changed(v2, ("schema_version",), 3)),
            ("schema_version as a string", changed(v2, ("schema_version",), "2")),
            ("schema_version 1 spelled out", changed(v1, ("schema_version",), 1)),
            ("v1 body with v2 registries", changed(v1, ("registries",), v2["registries"])),
            ("v1 body with v2 evidence", changed(v1, ("evidence",), v2["evidence"])),
        )
        for label, manifest in refused:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                self.run_compare(directory, manifest, {"dev": catalog}, expect_refusal=True)
        # AWS #207 / AZURE #164: 230 compared only the API sha tag, so an
        # environment whose catalog recorded a web or migrator from another
        # build was never reported behind.
        def ref(role, tag, digit):
            return f"docker.io/example/cna:{role}-{tag}@sha256:{digit * 64}"

        manifest = {
            "sha_tag": "sha-abcdef1",
            "run_id": "1",
            "images": {role: f"docker.io/example/cna:{role}-sha-abcdef1" for role in ("api", "web", "migrator")},
            "digests": {
                "api": "docker.io/example/cna@sha256:" + "1" * 64,
                "web": "docker.io/example/cna@sha256:" + "2" * 64,
                "migrator": "docker.io/example/cna@sha256:" + "3" * 64,
            },
        }
        current = {
            "ai_mode": "byo-api",
            "api_image": ref("api", "sha-abcdef1", "1"),
            "web_image": ref("web", "sha-abcdef1", "2"),
            "migrator_image": ref("migrator", "sha-abcdef1", "3"),
        }

        def variant(**changes):
            catalog = dict(current)
            for key, value in changes.items():
                if value is None:
                    del catalog[key]
                else:
                    catalog[key] = value
            return catalog

        cases = (
            ("all three match", current, "false"),
            ("stale web tag", variant(web_image=ref("web", "sha-0000000", "9")), "true"),
            ("web same tag, other digest", variant(web_image=ref("web", "sha-abcdef1", "9")), "true"),
            ("stale migrator", variant(migrator_image=ref("migrator", "sha-0000000", "9")), "true"),
            ("catalog predates migrator", variant(migrator_image=None), "true"),
            ("catalog migrator empty", variant(migrator_image=""), "true"),
            ("web recorded without digest", variant(web_image="docker.io/example/cna:web-sha-abcdef1"), "true"),
            ("stale api", variant(api_image=ref("api", "sha-0000000", "9")), "true"),
        )
        for label, catalog, expected in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                outputs = self.run_compare(directory, manifest, {"dev": catalog, "prod": catalog})
                self.assertEqual(outputs["dev_behind"], expected)
                self.assertEqual(outputs["prod_behind"], expected)
                # ai_mode is passed through unchanged whether or not it is behind.
                self.assertEqual(outputs["dev_ai_mode"], "byo-api")
                self.assertEqual(outputs["prod_ai_mode"], "byo-api")

        with self.subTest(case="never deployed stays skipped"), tempfile.TemporaryDirectory() as directory:
            outputs = self.run_compare(directory, manifest, {"dev": current}, force="true")
            self.assertEqual(outputs["dev_behind"], "true")
            self.assertEqual(outputs["prod_behind"], "false")
            self.assertEqual(outputs["prod_ai_mode"], "saas")

        with self.subTest(case="manifest without migrator"), tempfile.TemporaryDirectory() as directory:
            no_migrator = json.loads(json.dumps(manifest))
            del no_migrator["images"]["migrator"]
            del no_migrator["digests"]["migrator"]
            outputs = self.run_compare(directory, no_migrator, {"dev": variant(migrator_image=None)})
            self.assertEqual(outputs["dev_behind"], "false")
            self.assertEqual(outputs["migrator_image"], "")

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_image_update_refreshes_an_open_prod_request_for_the_same_tag(self):
        # AWS #207: a digest-only change makes prod behind under the same sha
        # tag, so the open request with that title must carry the new refs.
        if BASH is None:
            self.skipTest("no bash on this host that can start a process")
        workflow = yaml.safe_load((WORKFLOWS / "230-image-update.yml").read_text(encoding="utf-8"))
        script = workflow["jobs"]["request-prod"]["steps"][0]["run"]
        fake_curl = (
            "#!/usr/bin/env bash\n"
            'method=GET; prev=""; url=""\n'
            'for a in "$@"; do [ "$prev" = -X ] && method=$a; case $a in https://*) url=$a;; esac; prev=$a; done\n'
            'case "$url" in */labels) exit 0;; esac\n'
            'echo "$method $url" >> "$FAKE_DIR/calls"\n'
            'if [ "$method" = GET ]; then cat "$FAKE_DIR/issues.json"; else cat > "$FAKE_DIR/sent.json"; '
            'echo \'{"number":7,"html_url":"https://example.invalid/7"}\'; fi\n'
        )

        def run(directory, issues):
            fake = Path(directory)
            (fake / "curl").write_text(fake_curl, encoding="utf-8", newline="\n")
            (fake / "issues.json").write_text(json.dumps(issues), encoding="utf-8")
            env = {
                **os.environ,
                "FAKE_DIR": fake.as_posix(),
                "GH_TOKEN": "",
                "REPO": "acme/appliance",
                "SHA_TAG": "sha-abcdef1",
                "API_IMAGE": "docker.io/example/cna:api-sha-abcdef1@sha256:" + "1" * 64,
                "WEB_IMAGE": "docker.io/example/cna:web-sha-abcdef1@sha256:" + "2" * 64,
                "MIGRATOR_IMAGE": "docker.io/example/cna:migrator-sha-abcdef1@sha256:" + "3" * 64,
                "AI_MODE": "saas",
                "SOURCE_REPO": "acme/core",
                "SOURCE_RUN_ID": "1",
                "RUNNER_TEMP": fake.as_posix(),
            }
            prelude = (
                f"D='{fake.as_posix()}'; if command -v cygpath >/dev/null; then D=$(cygpath -u \"$D\"); fi\n"
                'chmod +x "$D/curl"; export PATH="$D:$PATH"\n'
            )
            result = subprocess.run(
                [BASH, "-e", "-o", "pipefail", "-c", prelude + script],
                capture_output=True,
                text=True,
                timeout=20,
                cwd=directory,
                env=env,
                stdin=subprocess.DEVNULL,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            calls = (fake / "calls").read_text(encoding="utf-8").split()
            sent = fake / "sent.json"
            return calls, json.loads(sent.read_text(encoding="utf-8")) if sent.exists() else None

        title = "Update available for prod: sha-abcdef1"
        with self.subTest(case="no open request"), tempfile.TemporaryDirectory() as directory:
            calls, sent = run(directory, [])
            self.assertIn("POST", calls)
            body = sent["body"]
            self.assertIn("web-sha-abcdef1@sha256:" + "2" * 64, body)
        with self.subTest(case="open request with older digest"), tempfile.TemporaryDirectory() as directory:
            stale = body.replace("2" * 64, "9" * 64)
            calls, sent = run(directory, [{"number": 7, "title": title, "body": stale}])
            self.assertIn("PATCH", calls)
            self.assertNotIn("POST", calls)
            self.assertEqual(sent["body"], body)
        with self.subTest(case="open request already current"), tempfile.TemporaryDirectory() as directory:
            calls, sent = run(directory, [{"number": 7, "title": title, "body": body}])
            self.assertEqual(calls, ["GET", "https://api.github.com/repos/acme/appliance/issues?state=open&labels=update-available&per_page=100"])
            self.assertIsNone(sent)

    def test_no_workflow_script_or_template_references_a_worker(self):
        paths = [
            *sorted(WORKFLOWS.glob("*.yml")),
            *sorted((ROOT / ".github" / "ISSUE_TEMPLATE").glob("*")),
            *sorted((ROOT / "scripts" / "ci").glob("*.sh")),
        ]
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                hits = [n for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1) if WORKER.search(line)]
                self.assertEqual(hits, [])

    def test_terraform_declares_no_worker(self):
        # Azure needs no `removed` block: nothing the worker owned is a protected
        # type, so its Container App and role assignments are destroyed normally.
        # Comment lines may still explain the retirement.
        files = tf_source.terraform_files(TERRAFORM)
        self.assertTrue(files)
        for path in files:
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                hits = [
                    number
                    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
                    if WORKER.search(line) and not line.strip().startswith("#")
                ]
                self.assertEqual(hits, [])


#: Kept as a name because the board tests read it; `_resolve_bash` above is
#: now the single probe. The old one asked `bash -c "exit 0"` through PATH,
#: which on Windows is the WSL stub: it answered 1, so the board tests skipped,
#: and -- in the tests that assert a NON-zero exit -- a stub that fails without
#: running anything would have made the assertion pass with the guard never
#: executed. `_resolve_bash` demands a specific exit code back, which a stub
#: cannot produce, and keeps looking until it finds a shell that can.
BASH_RUNS = BASH is not None
BOARD_URL = "https://github.com/users/synthetic-owner/projects/1"
BOARD_ITEM_URL = "https://github.com/synthetic-owner/synthetic-repo/issues/1"
# Not a credential: the step only checks this is non-empty before calling the
# mocked `gh`, which never authenticates.
BOARD_TOKEN = "synthetic-value-not-a-real-credential"


class ProjectBoardShellTests(unittest.TestCase):
    """380 files new items on the shared board; it must never gate one.

    The board is user-owned, and the App installation token behind it cannot
    write a user-owned Project (board issue #162). Before these tests the add
    step let `gh`'s non-zero exit propagate, so every newly opened issue and
    pull request got a red `380 - Project Board` run that said nothing about
    the item: every run that reached the add has failed, in both appliances.
    """

    def setUp(self):
        # Skipping is a developer convenience on a machine without a usable
        # shell. In CI it would delete the only guard this fix has.
        if not BASH_RUNS:
            if os.environ.get("CI"):
                self.fail("CI is set but `bash` cannot execute: these guards would skip silently.")
            self.skipTest("no usable bash on PATH (this is an error under CI)")

    def add_step(self):
        workflow = yaml.safe_load((WORKFLOWS / "380-project-board.yml").read_text(encoding="utf-8"))
        script = workflow["jobs"]["add-to-board"]["steps"][0]["run"]
        # The body must read its inputs from env, so it is testable as written.
        self.assertNotIn("${{", script)
        return script

    def run_add(self, *, gh_status=0, gh_stderr="", board_url=BOARD_URL, token=BOARD_TOKEN):
        script = self.add_step()
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        path = Path(directory)
        gh = path / "gh"
        # Records the argv it was given, so a test can assert what the step
        # asked for rather than a string this mock invented, and renders the
        # success line the way `gh` would: it is `gh` that applies --jq, so the
        # mock supplies the one field real item-add output would have.
        gh.write_text(
            "#!/usr/bin/env bash\n"
            'printf "%s\\n" "$*" > "$MOCK_GH_ARGV"\n'
            'printf "%s" "$MOCK_GH_STDERR" >&2\n'
            '[ "$MOCK_GH_STATUS" -eq 0 ] && printf "Added %s as item PVTI_synthetic\\n" "$MOCK_ITEM_URL"\n'
            'exit "$MOCK_GH_STATUS"\n',
            encoding="utf-8",
        )
        gh.chmod(0o755)
        self.argv_file = path / "argv"
        result = subprocess.run(
            [BASH, "-e", "-c", script],
            capture_output=True,
            text=True,
            timeout=10,
            env={
                **os.environ,
                "PATH": f"{path}{os.pathsep}{os.environ['PATH']}",
                "PROJECT_BOARD_URL": board_url,
                "GH_TOKEN": token,
                "ITEM_URL": BOARD_ITEM_URL,
                "MOCK_GH_STATUS": str(gh_status),
                "MOCK_GH_STDERR": gh_stderr,
                "MOCK_GH_ARGV": str(self.argv_file),
                "MOCK_ITEM_URL": BOARD_ITEM_URL,
            },
        )
        return result

    def gh_argv(self):
        """What the step actually invoked `gh` with, or "" if it never did."""
        return self.argv_file.read_text(encoding="utf-8") if self.argv_file.exists() else ""

    def test_a_board_that_rejects_the_token_is_a_warning_not_a_failure(self):
        # The regression itself: this is the live state of both appliances.
        result = self.run_add(gh_status=1, gh_stderr="unknown owner type\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("::warning::", result.stdout)
        self.assertIn("unknown owner type", result.stdout)

    def test_a_failure_that_is_not_the_known_gap_is_not_blamed_on_it(self):
        result = self.run_add(gh_status=1, gh_stderr="HTTP 401: Bad credentials\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Bad credentials", result.stdout)
        self.assertIn("NOT the known entitlement gap", result.stdout)

    def test_a_multi_line_gh_failure_produces_exactly_one_annotation(self):
        # A newline inside an annotation starts a second one, which would let
        # gh's output forge a line of its own.
        result = self.run_add(
            gh_status=1, gh_stderr="unknown owner type\n::error::forged\nthird line\n"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        annotations = [line for line in result.stdout.splitlines() if line.startswith("::")]
        self.assertEqual(len(annotations), 1, result.stdout)
        self.assertIn("third line", annotations[0])

    def test_a_successful_add_reports_the_item_url_the_step_asked_gh_for(self):
        result = self.run_add()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("::warning::", result.stdout)
        # Not a literal the mock invented: the mock echoes the url it was told
        # to render, so an expression that dropped it would show up here.
        self.assertEqual(result.stdout.strip(), f"Added {BOARD_ITEM_URL} as item PVTI_synthetic")
        self.assertIn(f"--url {BOARD_ITEM_URL}", self.gh_argv())

    def test_the_jq_expression_reads_only_fields_item_add_emits(self):
        # `gh project item-add --format json` exports {id, title, body, type,
        # url}. `.content` is item-list's shape; reading it here is not an
        # error -- jq returns null and "Added " + null is "Added " -- so the
        # success line silently loses the item URL, which is the one fact it
        # exists to report. Both appliances shipped exactly that.
        expression = self.add_step().split("--jq '", 1)[1].split("'", 1)[0]
        self.assertNotIn(".content", expression)
        self.assertIn(".url", expression)
        self.assertIn(".id", expression)

    def test_a_missing_token_is_a_notice_and_gh_is_never_called(self):
        result = self.run_add(token="", gh_status=99)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("::notice::", result.stdout)
        self.assertEqual(self.gh_argv(), "")

    def test_a_malformed_board_url_still_fails_the_run(self):
        # A variable the owner set wrong is a real misconfiguration, not a
        # missing entitlement: it must stay loud rather than warn and pass.
        result = self.run_add(board_url="https://example.invalid/not-a-project")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("::error::", result.stdout)
        self.assertEqual(self.gh_argv(), "")

    def test_a_credential_in_the_board_url_is_not_echoed_back(self):
        # A repository variable is never masked the way a secret is, so a value
        # pasted into the wrong settings field would reach the run log.
        pasted_value = "synthetic-basic-auth-value-0123"
        result = self.run_add(
            board_url=f"https://user:{pasted_value}@github.com/users/synthetic-owner/projects/1"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(pasted_value, result.stdout)
        self.assertNotIn(pasted_value, result.stderr)
        self.assertIn("<redacted>", result.stdout)


class PortalPublishImagePinningTests(unittest.TestCase):
    """AZURE ARCH-08: 320 must not run the CLI image by a floating tag.

    `320-publish-portal` pulls the CLI image and runs `cna publish` inside it
    with the workflow's Azure login handed to the container, and for prod it
    runs under the `hub` environment. It used to take an `image_tag` input that
    defaulted to `latest`, pull by that tag and run by that tag, with no digest
    and no signature check anywhere in the file -- a privileged run of whatever
    the tag happened to point at.

    These assertions are static: they read the workflow, not a run. They cover
    the shape of the gate, which is what can rot silently; whether cosign
    actually rejects a foreign image is proven by `verify_image_signature.sh`
    and its own tests, which 210 and 220 share.
    """

    WORKFLOW = WORKFLOWS / "320-publish-portal.yml"

    def setUp(self):
        self.text = self.WORKFLOW.read_text(encoding="utf-8")
        self.document = yaml.safe_load(self.text)
        # PyYAML reads the `on:` key as the boolean True.
        self.inputs = self.document[True]["workflow_dispatch"]["inputs"]

    def test_there_is_no_image_tag_input_and_no_floating_default(self):
        self.assertNotIn(
            "image_tag",
            self.inputs,
            "320 takes a pinned reference now, not a tag; a tag input invites `latest` back",
        )
        for name, spec in self.inputs.items():
            with self.subTest(input=name):
                self.assertNotEqual(
                    (spec or {}).get("default"),
                    "latest",
                    f"input '{name}' defaults to the floating tag `latest`",
                )

    def test_the_cli_image_input_is_required_and_has_no_default(self):
        """A default is how `latest` came back last time; required means the
        operator must paste a reference from the core's catalog."""
        spec = self.inputs.get("cli_image")
        self.assertIsNotNone(spec, "320 must take a cli_image input")
        self.assertTrue(spec.get("required"), "cli_image must be required")
        self.assertIsNone(spec.get("default"), "cli_image must have no default")

    def test_the_workflow_verifies_the_signature_before_it_runs_the_image(self):
        verify = self.text.find('"$REGISTRY_SCRIPT" verify cli')
        self.assertNotEqual(verify, -1, "320 must verify the CLI image signature")
        run = self.text.find("docker run")
        self.assertNotEqual(run, -1, "320 must still run the image")
        self.assertLess(
            verify,
            run,
            "the signature check must come before the container runs with the Azure login",
        )

    def test_the_image_is_never_named_by_tag_alone(self):
        """No step may build a reference from the repository plus a tag.

        The old form was `${REGISTRY}/${NS}/${IMAGE_REPOSITORY}:$IMAGE_TAG`,
        which is what made `latest` deployable.
        """
        self.assertNotIn("IMAGE_TAG", self.text)
        self.assertNotIn("${{ inputs.image_tag }}", self.text)
        self.assertNotIn("IMAGE_REPOSITORY }}:", self.text)

    def test_the_pinned_pattern_requires_a_digest_and_the_cli_tag_shape(self):
        """The validator must demand the combined form, not just any digest.

        The tag carries the role (CLAUDE.md contract item 1: the CLI image is
        `cna:sha-<7>`, with no role prefix), and verify_image_signature.sh
        checks the role against it -- the digest alone does not say which image
        this is, because the core pushes all four roles to one repository.
        """
        self.assertIn("sha-[0-9a-f]{7}@sha256:[0-9a-f]{64}$", self.text)


def fake_jwt(**claims):
    """An unsigned JWT-shaped string; 320 only reads its claims before handing it over."""
    def part(value):
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")
    payload = {
        "sub": "repo:o/r:environment:hub", "aud": "api://AzureADTokenExchange",
        "iss": "https://token.actions.githubusercontent.com",
    }
    payload.update(claims)
    return f"{part({'alg': 'RS256'})}.{part(payload)}.c2ln"


#: `sudo mount`/`umount` are no-ops here; curl answers the OIDC request only
#: with the request token on stdin and the Entra exchange audience.
OIDC_STUBS = textwrap.dedent("""\
    sudo() { [[ "$1" == mount || "$1" == umount ]]; }
    curl() {
      local header url="${@: -1}"
      header="$(cat)"
      printf 'curl %s\\n' "$*" >> curl-calls
      [[ "$*" != *reqtok* && "$header" == "Authorization: bearer reqtok" &&
         "$url" == "https://oidc.example/token?api-version=2.0&audience=api://AzureADTokenExchange" &&
         "$FIXTURE_CURL_FAIL" != 1 ]] || return 22
      printf '{"value":"%s"}\\n' "$FIXTURE_JWT"
    }
    """)


def oidc_env(**overrides):
    env = {
        "AZURE_CLIENT_ID": "11111111-2222-4333-8444-555555555555",
        "AZURE_TENANT_ID": "66666666-7777-4888-9999-aaaaaaaaaaaa",
        "AZURE_SUBSCRIPTION_ID": "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff",
        "ACTIONS_ID_TOKEN_REQUEST_URL": "https://oidc.example/token?api-version=2.0",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "reqtok",
        "GITHUB_REPOSITORY": "o/r", "OIDC_SUBJECT_ENVIRONMENT": "hub",
        "FIXTURE_JWT": fake_jwt(), "FIXTURE_CURL_FAIL": "0",
    }
    env.update(overrides)
    return env


@unittest.skipUnless(BASH, "bash is required to exercise the portal workflow steps")
class PortalPublishExpiryTests(unittest.TestCase):
    def setUp(self):
        steps = parsed_workflow("320-publish-portal.yml")["jobs"]["publish"]["steps"]
        self.ttl_step = next(step for step in steps if step.get("id") == "link_ttl")
        self.visibility_step = next(step for step in steps if step.get("name") == "Require private link delivery")
        self.publish_step = next(step for step in steps if step.get("name") == "Run cna publish")
        self.artifact_step = next(step for step in steps if step.get("name") == "Deliver the direct link as a private artifact")
        self.cleanup_step = next(step for step in steps if step.get("name") == "Remove local portal link file")
        login_index = next(i for i, step in enumerate(steps) if step.get("id") == "azure_login")
        self.assertLess(steps.index(self.ttl_step), login_index)
        self.assertLess(steps.index(self.visibility_step), login_index)
        self.assertLess(steps.index(self.publish_step), steps.index(self.artifact_step))
        self.assertLess(steps.index(self.artifact_step), steps.index(self.cleanup_step))
        self.assertEqual(
            self.ttl_step["env"]["REQUESTED_TTL_HOURS"], "${{ vars.CNA_PORTAL_LINK_TTL_HOURS }}"
        )
        self.assertEqual(
            self.publish_step["env"]["TTL_HOURS"], "${{ steps.link_ttl.outputs.ttl_hours }}"
        )

    def test_ttl_defaults_and_validates_before_publishing(self):
        script = self.ttl_step["run"] + "\nprintf 'publish reached\\n'\n"
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "step-output"
            for raw, expected in (
                (None, "1"), ("", "1"), ("1", "1"), ("24", "24"), ("168", "168"),
                ("0", None), ("01", None), ("-1", None), ("1.5", None), ("169", None),
                (" 1", None), ("10000", None), ("1\n2", None),
            ):
                with self.subTest(raw=raw):
                    output.write_text("", encoding="utf-8")
                    env = dict(os.environ, GITHUB_OUTPUT=output.name)
                    env.pop("REQUESTED_TTL_HOURS", None)
                    if raw is not None:
                        env["REQUESTED_TTL_HOURS"] = raw
                    result = subprocess.run(
                        [BASH, "-c", script], cwd=directory, env=env,
                        capture_output=True, text=True, timeout=10,
                    )
                    if expected is None:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("::error::CNA_PORTAL_LINK_TTL_HOURS", result.stdout)
                        self.assertNotIn("publish reached", result.stdout)
                        self.assertEqual(output.read_text(encoding="utf-8"), "")
                    else:
                        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                        self.assertIn("publish reached", result.stdout)
                        self.assertEqual(output.read_text(encoding="utf-8"), f"ttl_hours={expected}\n")

    def test_public_or_unknown_visibility_refuses_to_publish(self):
        self.assertEqual(
            self.visibility_step["env"]["REPOSITORY_IS_PRIVATE"], "${{ github.event.repository.private }}"
        )
        for value in ("true", "false", ""):
            with self.subTest(value=value):
                result = subprocess.run(
                    [BASH, "-e", "-c", self.visibility_step["run"] + "\nprintf 'publish reached\\n'"],
                    env=dict(os.environ, REPOSITORY_IS_PRIVATE=value),
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode == 0, value == "true")
                self.assertEqual("publish reached" in result.stdout, value == "true")

    @unittest.skipUnless(shutil.which("jq"), "jq is required to exercise the expiry record reader")
    def test_reports_only_a_valid_record_after_successful_cli(self):
        self.assertEqual(self.artifact_step["with"]["path"], "${{ runner.temp }}/cna-portal-link.txt")
        self.assertEqual(self.artifact_step["with"]["retention-days"], 1)
        self.assertEqual(self.artifact_step["with"]["if-no-files-found"], "error")
        self.assertEqual(self.cleanup_step["if"], "always()")
        docker = textwrap.dedent("""\
            docker() {
              local arg state="" ttl="" data="" record="" source_mounted=0 no_docker_log=0
              local token="" federated=0
              while (( $# )); do
                arg=$1; shift
                case "$arg" in
                  -v)
                    case "$1" in
                      *:/portal-state:rw) state=${1%:/portal-state:rw} ;;
                      ./engagements:/app/engagements:ro) source_mounted=1 ;;
                      *:/run/cna-oidc:ro) token=${1%:/run/cna-oidc:ro} ;;
                      *) return 2 ;;
                    esac
                    shift ;;
                  AZURE_FEDERATED_TOKEN_FILE=/run/cna-oidc/token) federated=1 ;;
                  --ttl-hours) ttl=$1; shift ;;
                  --data-dir) data=$1; shift ;;
                  --record-file) record=$1; shift ;;
                  --log-driver=none) no_docker_log=1 ;;
                esac
              done
              [[ "$ttl" == 168 && "$data" == /portal-state/engagements &&
                 "$record" == /portal-state/record.json && "$source_mounted" == 1 &&
                 "$no_docker_log" == 1 && "$federated" == 1 &&
                 "$(cat "$token/token")" == "$FIXTURE_JWT" &&
                 -f "$state/engagements/example/deliverable.txt" ]] || return 2
              printf '{}\\n' > "$state/engagements/example/access_record.json"
              [[ "$FIXTURE_RECORD" == missing ]] ||
                printf '%s\\n' "$FIXTURE_RECORD" > "$state/record.json"
              printf '   Portal URL: %s\\n' "$FIXTURE_URL"
              printf 'CLI private diagnostic: %s\\n' "$FIXTURE_URL" >&2
              return "$FIXTURE_EXIT"
            }
            """)
        record = '{"expires_at":"2030-01-02T03:04:05+00:00","storage_location":"not-for-summary"}'
        sas = "https://fixture.blob.core.windows.net/example/index.html?sp=r&sig=fixture%3D"
        mask = f"::add-mask::{sas.replace('%', '%25')}"
        script = OIDC_STUBS + docker + self.publish_step["run"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = root / "engagements" / "example"
            original.mkdir(parents=True)
            (original / "deliverable.txt").touch()
            (root / "temp").mkdir()
            summary = root / "summary"
            link_file = root / "temp" / "cna-portal-link.txt"
            for fixture, status, url in (
                (record, "0", sas), ("missing", "0", sas), ("{}", "0", sas),
                ('{"expires_at":"not-a-timestamp"}', "0", sas),
                ('{"expires_at":"2030-02-31T03:04:05+00:00"}', "0", sas),
                (record, "2", sas), (record, "3", sas),
                (record, "0", sas.replace("fixture.blob", "other.blob")),
                (record, "0", sas.removesuffix("fixture%3D")),
                (record, "0", f"{sas}&sig=duplicate"),
            ):
                with self.subTest(fixture=fixture, status=status, url=url):
                    summary.write_text("", encoding="utf-8")
                    result = subprocess.run(
                        [BASH, "-c", script], cwd=directory,
                        env=dict(
                            os.environ, GITHUB_WORKSPACE=".", RUNNER_TEMP="temp",
                            ENGAGEMENTS_DIR="./engagements",
                            GITHUB_STEP_SUMMARY=summary.name, ENGAGEMENT_ID="example",
                            CLOUD="azure", TTL_HOURS="168", CLI_IMAGE="fixture",
                            AZURE_STORAGE_ACCOUNT="fixture", AZURE_CONTAINER="",
                            FIXTURE_RECORD=fixture, FIXTURE_EXIT=status, FIXTURE_URL=url,
                            **oidc_env(),
                        ),
                        capture_output=True, text=True, timeout=15,
                    )
                    contents = summary.read_text(encoding="utf-8")
                    if fixture == record and status == "0" and url == sas:
                        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                        self.assertIn(mask, result.stdout.splitlines())
                        self.assertIn("::notice::Direct Azure Blob SAS", result.stdout)
                        self.assertIn("2030-01-02T03:04:05Z", contents)
                        self.assertIn("/api/portal/<token>", contents)
                        self.assertNotIn("not-for-summary", contents)
                        self.assertEqual(link_file.read_text(encoding="utf-8"), f"{sas}\n")
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertEqual(contents, "")
                        self.assertNotIn("::notice::", result.stdout)
                        self.assertNotIn("::add-mask::", result.stdout)
                        self.assertFalse(link_file.exists())
                        if fixture != record:
                            self.assertIn("no valid expiry", result.stdout)
                        elif status == "3":
                            # Core DD-019 retention refusal: passed through as
                            # exit 3 and named, not reported as a CLI fault.
                            self.assertEqual(result.returncode, 3)
                            self.assertIn("Retention window closed", result.stdout)
                            self.assertNotIn("The portal CLI failed", result.stdout)
                        elif status != "0":
                            self.assertEqual(result.returncode, int(status))
                            self.assertIn("The portal CLI failed", result.stdout)
                            self.assertNotIn("Retention window closed", result.stdout)
                        elif status == "0":
                            self.assertIn("no direct link was delivered", result.stdout)
                    transcript = "\n".join(line for line in result.stdout.splitlines() if line != mask)
                    self.assertNotIn(url, transcript + contents + result.stderr)
                    self.assertNotIn("CLI private diagnostic", result.stderr)
                    self.assertFalse((original / "access_record.json").exists())
                    cleanup = subprocess.run(
                        [BASH, "-c", self.cleanup_step["run"]], cwd=directory,
                        env=dict(os.environ, RUNNER_TEMP="temp"),
                        capture_output=True, text=True, timeout=10,
                    )
                    self.assertEqual(cleanup.returncode, 0, cleanup.stderr)
                    self.assertEqual(list((root / "temp").iterdir()), [])


PRODUCER_WORKFLOW = ".github/workflows/310-build-engagement-bundle.yml"


@unittest.skipUnless(BASH and shutil.which("jq"), "bash and jq are required to exercise the bundle trust steps")
class PortalBundleTrustTests(unittest.TestCase):
    """AZURE #167 / core #351 (contract item 6).

    320 publishes only an engagement bundle produced and attested by 310 on
    the default branch: it checks the producer run, downloads from that run
    only, verifies the build-provenance attestation, and extracts with the
    signed CLI -- all before any Azure login. 310 builds the bundle with no
    network and no cloud session, from main only, and attests what it uploads.
    """

    def setUp(self):
        self.publish = parsed_workflow("320-publish-portal.yml")
        self.steps = self.publish["jobs"]["publish"]["steps"]
        self.producer = parsed_workflow("310-build-engagement-bundle.yml")
        self.producer_steps = self.producer["jobs"]["build"]["steps"]

    def step(self, name, steps=None):
        return next(step for step in (steps or self.steps) if step.get("name") == name)

    def index(self, predicate):
        return next(i for i, step in enumerate(self.steps) if predicate(step))

    def test_320_takes_a_producer_run_not_a_free_artifact_name(self):
        inputs = self.publish[True]["workflow_dispatch"]["inputs"]
        self.assertNotIn("engagement_artifact", inputs)
        self.assertTrue(inputs["bundle_run_id"]["required"])
        self.assertEqual(self.publish["permissions"]["actions"], "read")
        self.assertEqual(self.publish["permissions"]["attestations"], "read")
        download = self.step("Download the engagement bundle")
        self.assertEqual(download["with"]["run-id"], "${{ inputs.bundle_run_id }}")
        self.assertEqual(download["with"]["name"], "${{ steps.bundle_run.outputs.artifact_name }}")
        self.assertTrue((ROOT / PRODUCER_WORKFLOW).is_file())
        for name in ("Validate the bundle producer run", "Verify the bundle attestation"):
            self.assertEqual(self.step(name)["env"]["PRODUCER_WORKFLOW_PATH"], PRODUCER_WORKFLOW)

    def test_everything_is_verified_before_the_azure_login(self):
        order = [
            self.index(lambda s: s.get("id") == "bundle_run"),
            self.index(lambda s: s.get("name") == "Download the engagement bundle"),
            self.index(lambda s: s.get("name") == "Verify the bundle attestation"),
            self.index(lambda s: s.get("name") == "Azure login for the vendor ACR pull"),
            self.index(lambda s: '"$REGISTRY_SCRIPT" verify cli' in str(s.get("run", ""))),
            self.index(lambda s: s.get("name") == "End the ACR pull session"),
            self.index(lambda s: s.get("name") == "Extract the verified bundle"),
            self.index(lambda s: s.get("id") == "azure_login"),
            self.index(lambda s: s.get("name") == "Run cna publish"),
        ]
        self.assertEqual(order, sorted(order))
        verify = self.step("Verify the bundle attestation")["run"]
        for flag in ("--signer-workflow", "--source-ref refs/heads/main", "--deny-self-hosted-runners"):
            self.assertIn(flag, verify)
        extract = self.step("Extract the verified bundle")["run"]
        self.assertIn("--network=none", extract)
        self.assertIn('--expected-sha256 "$BUNDLE_SHA256"', extract)
        self.assertNotIn("AZURE_", extract)
        publish = self.step("Run cna publish")["run"]
        self.assertIn('-v "$ENGAGEMENTS_DIR:/app/engagements:ro"', publish)
        self.assertNotIn("GITHUB_WORKSPACE/engagements", publish)

    def test_310_mounts_the_source_where_the_records_point(self):
        """The records name their files engagements/<id>/... relative to the
        CLI's /app; any other mount leaves them unresolvable (AWS #226)."""
        create = self.step("Create the bundle", self.producer_steps)["run"]
        self.assertIn('-v "$source_dir:/app/engagements:ro"', create)
        self.assertIn("--data-dir /app/engagements", create)
        self.assertNotIn("/source", create)

    def test_310_refuses_a_public_repository_first(self):
        """The bundle is client deliverables in an Actions artifact (AWS #226)."""
        first = self.producer_steps[0]
        self.assertEqual(first["name"], "Require a private repository")
        self.assertEqual(first["env"]["REPOSITORY_IS_PRIVATE"], "${{ github.event.repository.private }}")
        with tempfile.TemporaryDirectory() as directory:
            for value in ("true", "false", ""):
                with self.subTest(value=value):
                    result = self.run_script(first["run"], {"REPOSITORY_IS_PRIVATE": value}, directory)
                    self.assertEqual(result.returncode == 0, value == "true")

    def run_script(self, script, env, directory):
        return subprocess.run(
            [BASH, "-c", script], cwd=directory, env=dict(os.environ, **env),
            capture_output=True, text=True, timeout=15,
        )

    def test_only_a_successful_310_run_on_the_default_branch_is_accepted(self):
        step = self.step("Validate the bundle producer run")
        good = {
            "repository": {"full_name": "o/r"}, "head_repository": {"full_name": "o/r"},
            "path": PRODUCER_WORKFLOW, "event": "workflow_dispatch", "head_branch": "main",
            "status": "completed", "conclusion": "success",
        }
        cases = [("good", good, "42", "acme-1", True)]
        for key, value in (
            ("path", ".github/workflows/320-publish-portal.yml"), ("head_branch", "feature"),
            ("conclusion", "failure"), ("status", "in_progress"), ("event", "push"),
            ("head_repository", {"full_name": "fork/r"}), ("repository", {"full_name": "x/y"}),
        ):
            cases.append((key, dict(good, **{key: value}), "42", "acme-1", False))
        cases += [("run-id", good, "42;x", "acme-1", False), ("eid", good, "42", "../acme", False)]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "out"
            fixture = Path(directory) / "run.json"
            for label, run, run_id, eid, accepted in cases:
                with self.subTest(label=label):
                    output.write_text("", encoding="utf-8")
                    fixture.write_text(json.dumps(run), encoding="utf-8")
                    stub = 'gh() { [[ "$1 $2" == "api repos/o/r/actions/runs/42" ]] || return 1; cat run.json; }\n'
                    result = self.run_script(stub + step["run"], {
                        "GITHUB_OUTPUT": output.name, "GITHUB_REPOSITORY": "o/r",
                        "BUNDLE_RUN_ID": run_id, "ENGAGEMENT_ID": eid, "ENVIRONMENT": "dev",
                        "DEFAULT_BRANCH": "main", "PRODUCER_WORKFLOW_PATH": PRODUCER_WORKFLOW,
                    }, directory)
                    self.assertEqual(result.returncode == 0, accepted, result.stdout + result.stderr)
                    self.assertEqual(
                        output.read_text(encoding="utf-8"),
                        "artifact_name=engagement-bundle-acme-1-dev\n" if accepted else "",
                    )

    def test_an_unattested_or_padded_download_is_refused(self):
        step = self.step("Verify the bundle attestation")
        name = "engagement-bundle-acme-1-dev"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            download = root / "temp" / "cna-bundle-download"
            env_file = root / "env"
            for label, extra, attested, accepted in (
                ("good", None, True, True), ("unattested", None, False, False),
                ("extra file", "other.txt", True, False),
            ):
                with self.subTest(label=label):
                    shutil.rmtree(root / "temp", ignore_errors=True)
                    download.mkdir(parents=True)
                    (download / f"{name}.tar.gz").write_bytes(b"bundle")
                    if extra:
                        (download / extra).write_text("x", encoding="utf-8")
                    env_file.write_text("", encoding="utf-8")
                    stub = (
                        'gh() { [[ "$1 $2" == "attestation verify" && "$*" == *"--signer-workflow o/r/'
                        + PRODUCER_WORKFLOW + '"* ]] && [[ "$FIXTURE_ATTESTED" == 1 ]]; }\n'
                    )
                    result = self.run_script(stub + step["run"], {
                        "RUNNER_TEMP": "temp", "GITHUB_ENV": env_file.name, "GITHUB_REPOSITORY": "o/r",
                        "ARTIFACT_NAME": name, "PRODUCER_WORKFLOW_PATH": PRODUCER_WORKFLOW,
                        "FIXTURE_ATTESTED": "1" if attested else "0",
                    }, directory)
                    self.assertEqual(result.returncode == 0, accepted, result.stdout + result.stderr)
                    written = env_file.read_text(encoding="utf-8")
                    if accepted:
                        self.assertIn(f"BUNDLE_SHA256={hashlib.sha256(b'bundle').hexdigest()}\n", written)
                    else:
                        self.assertEqual(written, "")

    def test_310_builds_from_main_offline_and_attests_what_it_uploads(self):
        self.assertEqual(self.producer["name"], "310 · Build Engagement Bundle")
        self.assertEqual(self.producer["permissions"]["attestations"], "write")
        self.assertEqual(self.producer["permissions"]["id-token"], "write")
        uses = [str(step.get("uses", "")) for step in self.producer_steps]
        self.assertFalse(any(u.startswith("azure/login") for u in uses), "310 must never hold a cloud session")
        attest = next(s for s in self.producer_steps if str(s.get("uses", "")).startswith("actions/attest-build-provenance@"))
        upload = next(s for s in self.producer_steps if str(s.get("uses", "")).startswith("actions/upload-artifact@"))
        self.assertEqual(attest["with"]["subject-path"], "${{ steps.bundle.outputs.archive }}")
        self.assertEqual(upload["with"]["path"], "${{ steps.bundle.outputs.archive }}")
        self.assertEqual(upload["with"]["name"], "${{ steps.inputs.outputs.artifact_name }}")
        self.assertLess(self.producer_steps.index(attest), self.producer_steps.index(upload))
        create = self.step("Create the bundle", self.producer_steps)["run"]
        self.assertIn("--network=none", create)
        self.assertIn("SOURCE_DATE_EPOCH", create)
        self.assertNotIn("AZURE_", create)
        validate = self.step("Validate producer inputs", self.producer_steps)
        image = "docker.io/ns/cna:sha-0123456@sha256:" + "0" * 64
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "out"
            for ref, accepted in (("refs/heads/main", True), ("refs/heads/feature", False)):
                with self.subTest(ref=ref):
                    output.write_text("", encoding="utf-8")
                    result = self.run_script(validate["run"], {
                        "GITHUB_OUTPUT": output.name, "GITHUB_REF": ref, "DEFAULT_BRANCH": "main",
                        "ENGAGEMENT_ID": "acme-1", "ENVIRONMENT": "prod", "CLI_IMAGE": image,
                        "DOCKERHUB_NAMESPACE": "ns", "IMAGE_REPOSITORY": "cna",
                        "SOURCE_RUN_ID": "7", "SOURCE_ARTIFACT": "engagement-source",
                    }, directory)
                    self.assertEqual(result.returncode == 0, accepted, result.stdout + result.stderr)
                    self.assertEqual(
                        output.read_text(encoding="utf-8"),
                        "artifact_name=engagement-bundle-acme-1-prod\n" if accepted else "",
                    )


@unittest.skipUnless(BASH and shutil.which("jq"), "bash and jq are required to exercise the OIDC handoff")
class PortalOidcHandoffTests(unittest.TestCase):
    """AZURE #168: the CLI container gets the Azure identity only as a GitHub
    OIDC token file on a per-run tmpfs, after every check, bound to this
    repository's environment, and the file never outlives the step."""

    def setUp(self):
        steps = parsed_workflow("320-publish-portal.yml")["jobs"]["publish"]["steps"]
        self.step = next(step for step in steps if step.get("name") == "Run cna publish")

    def test_the_step_never_passes_the_token_or_the_cli_cache_to_the_container(self):
        run = self.step["run"]
        self.assertEqual(
            self.step["env"]["OIDC_SUBJECT_ENVIRONMENT"],
            "${{ inputs.environment == 'prod' && 'hub' || inputs.environment }}",
        )
        self.assertIn('-v "$token_dir:/run/cna-oidc:ro"', run)
        self.assertIn("-e AZURE_FEDERATED_TOKEN_FILE=/run/cna-oidc/token", run)
        self.assertIn("-H @-", run)
        self.assertIn("trap cleanup EXIT", run)
        for forbidden in (".azure", "AZURE_FEDERATED_TOKEN=", "--network=host"):
            self.assertNotIn(forbidden, run)

    def run_step(self, **overrides):
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        root = Path(directory)
        (root / "engagements" / "example").mkdir(parents=True)
        (root / "temp").mkdir()
        docker = 'docker() { printf "docker\\n" >> docker-calls; return 0; }\n'
        result = subprocess.run(
            [BASH, "-c", OIDC_STUBS + docker + self.step["run"]], cwd=directory,
            env=dict(
                os.environ, RUNNER_TEMP="temp", ENGAGEMENTS_DIR="./engagements",
                GITHUB_STEP_SUMMARY="summary", ENGAGEMENT_ID="example", CLOUD="azure",
                TTL_HOURS="1", CLI_IMAGE="fixture", AZURE_STORAGE_ACCOUNT="fixture",
                AZURE_CONTAINER="", **oidc_env(**overrides),
            ),
            capture_output=True, text=True, timeout=15,
        )
        return result, root

    def test_refusals_happen_before_minting_and_leave_nothing_behind(self):
        for label, overrides, minted in (
            ("bad client id", {"AZURE_CLIENT_ID": "not-a-guid"}, False),
            ("no oidc endpoint", {"ACTIONS_ID_TOKEN_REQUEST_URL": ""}, False),
            ("mint fails", {"FIXTURE_CURL_FAIL": "1"}, True),
            ("other environment", {"FIXTURE_JWT": fake_jwt(sub="repo:o/r:environment:dev")}, True),
            ("other repository", {"FIXTURE_JWT": fake_jwt(sub="repo:x/r:environment:hub")}, True),
            ("other audience", {"FIXTURE_JWT": fake_jwt(aud="sts.amazonaws.com")}, True),
            ("other issuer", {"FIXTURE_JWT": fake_jwt(iss="https://evil.example")}, True),
            ("not a jwt", {"FIXTURE_JWT": "opaque"}, True),
        ):
            with self.subTest(label=label):
                result, root = self.run_step(**overrides)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("::error::", result.stdout)
                self.assertEqual((root / "curl-calls").exists(), minted)
                self.assertFalse((root / "docker-calls").exists(), "nothing may reach the container")
                self.assertEqual(list((root / "temp").iterdir()), [], "the token tmpfs must be removed")
                self.assertNotIn(oidc_env()["FIXTURE_JWT"].split(".")[1], result.stdout + result.stderr)

    def test_the_bound_token_reaches_the_container_and_is_removed_after(self):
        result, root = self.run_step()
        # The docker stub writes no record, so the step stops at the expiry
        # check -- after the container ran and the token file was removed.
        self.assertIn("no valid expiry", result.stdout)
        self.assertTrue((root / "docker-calls").exists())
        self.assertEqual(list((root / "temp").iterdir()), [])
        self.assertNotIn("reqtok", (root / "curl-calls").read_text(encoding="utf-8"))


class CosignPinInventoryTests(unittest.TestCase):
    """Board AWS ARCH-28 / AZURE ARCH-18.

    The cosign release is pinned in eight workflow files across three
    repositories and only a human keeps them equal. Both appliances' CLAUDE.md
    said it was "pinned identically here and in the core", which reads as two
    places; this appliance alone holds three, and the core holds two more.
    Someone bumping what the sentence described would have left workflows
    verifying with a different cosign release than the one that signed the image.

    `320-publish-portal` joined the inventory when it stopped running the CLI
    image by the floating `latest` tag and started verifying a pinned digest
    (AZURE ARCH-08). It is a verification site like any other: it hands the
    container the workflow's Azure login and, for prod, runs under `hub`.

    Nothing here can read the other two repositories. These assertions cover what
    this one can prove: which of its own workflows carry a pin, that they agree,
    and that CLAUDE.md still names the right number.
    """

    PINNED_WORKFLOWS = {"210-deploy.yml", "220-fast-redeploy.yml", "320-publish-portal.yml"}
    # Three here, three in the sibling appliance, two in the core.
    TOTAL_PINS_ACROSS_THE_PLATFORM = 8

    def _pins(self):
        """Every workflow of this repository that pins a cosign release.

        Read at workflow level *and* at job level. The convention is workflow
        level, and every pin here follows it, but a job-level pin verifies
        exactly the same way and a guard that only looked at the top of the file
        would not see one -- which is how the 320 pin was nearly added without
        the inventory noticing. A pin anywhere in the file counts.
        """
        found = {}
        for path in sorted(WORKFLOWS.glob("*.yml")):
            document = yaml.safe_load(path.read_text(encoding="utf-8"))
            scopes = [document.get("env") or {}]
            for job in (document.get("jobs") or {}).values():
                if isinstance(job, dict):
                    scopes.append(job.get("env") or {})
                    for step in job.get("steps") or []:
                        if isinstance(step, dict):
                            scopes.append(step.get("env") or {})
            versions = {
                scope["COSIGN_VERSION"] for scope in scopes if scope.get("COSIGN_VERSION") is not None
            }
            if len(versions) > 1:
                raise AssertionError(f"{path.name} pins more than one cosign release: {sorted(versions)}")
            if versions:
                found[path.name] = versions.pop()
        return found

    def test_exactly_the_documented_workflows_carry_a_pin(self):
        self.assertEqual(
            set(self._pins()),
            self.PINNED_WORKFLOWS,
            "a workflow gained or lost a COSIGN_VERSION pin; update CLAUDE.md and "
            "this test together, and tell the sibling appliance and the core",
        )

    def test_the_pins_in_this_repository_agree(self):
        versions = set(self._pins().values())
        self.assertEqual(
            len(versions),
            1,
            f"this repository's workflows verify with different cosign releases: {self._pins()}",
        )

    def test_the_pins_can_verify_a_signed_role_annotation(self):
        """AZURE #86: cosign below v3.0.3 mishandles annotations in the new bundle format."""
        for name, version in self._pins().items():
            parts = tuple(int(part) for part in re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", version).groups())
            self.assertGreaterEqual(parts, (3, 0, 3), f"{name} pins cosign {version}, below v3.0.3")

    def test_every_verification_site_reads_the_role_requirement_from_the_variable(self):
        """AZURE #86: the signed-role requirement is the repository variable, nowhere else.

        A literal `true` in one workflow would make every pre-core-#207 digest
        undeployable there -- rollback included -- while the other sites still
        accepted it; a literal `false` would quietly ignore the variable.
        """
        for name in self.PINNED_WORKFLOWS:
            document = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
            self.assertEqual(
                (document.get("env") or {}).get("REQUIRE_SIGNED_IMAGE_ROLE"),
                "${{ vars.REQUIRE_SIGNED_IMAGE_ROLE }}",
                f"{name} must pass REQUIRE_SIGNED_IMAGE_ROLE from the repository variable at workflow level",
            )

    def test_claude_md_states_the_real_count_and_names_the_files(self):
        contract = (ROOT / "CLAUDE.md").read_text(encoding="utf-8")
        self.assertIn(
            "**eight**",
            contract,
            "CLAUDE.md must state how many files carry the COSIGN_VERSION pin",
        )
        for name in self.PINNED_WORKFLOWS | {"200-build-images.yml", "390-scan-images.yml"}:
            self.assertIn(
                name.removesuffix(".yml"),
                contract,
                f"CLAUDE.md does not name {name}",
            )
        self.assertEqual(
            len(self.PINNED_WORKFLOWS) * 2 + 2,
            self.TOTAL_PINS_ACROSS_THE_PLATFORM,
        )

# ---------------------------------------------------------------------------
# 210-deploy rollback decision path (board AZURE ARCH-20, issue #63, from CORE
# T-716) and the reachability of the catalog resolver (issue #31).
#
# Self-contained section: its own helpers and constants, so a merge with work
# on another workflow touches nothing above this line.
#
# A rollback against live Azure cannot be exercised here and must not be. What
# is exercised is the decision logic: which references a rollback resolves,
# which it refuses, and whether the guards can be reached at all. These tests
# run 210's two image-resolution steps as written, with `jq` stubbed, and
# assert the resolved references and exit codes.
#
# They do not prove that a rollback succeeds against Azure: no Terraform runs,
# no Container App is updated and no cloud call is made.
# ---------------------------------------------------------------------------

DEPLOY_WORKFLOW = "210-deploy.yml"
#: Synthetic references in the shape validate_image_ref accepts. Not real
#: digests: seven and sixty-four repeated hex characters.
FIXTURE_NAMESPACE = "synthetic-namespace"


def pinned(role, digit):
    return f"docker.io/{FIXTURE_NAMESPACE}/cna:{role}-sha-{digit * 7}@sha256:{digit * 64}"


def workflow_step(file_name, job, step_name):
    """One named step of one job, parsed from a workflow file."""
    workflow = yaml.safe_load((WORKFLOWS / file_name).read_text(encoding="utf-8"))
    for step in workflow["jobs"][job]["steps"]:
        if step.get("name") == step_name:
            return step
    raise AssertionError(f"{file_name}: {job} has no step named {step_name!r}")


class RollbackDecisionPathTests(unittest.TestCase):
    """210's rollback decision logic, executed rather than grepped.

    Grepping a workflow for `exit 1` proves only that the characters are
    present. These tests execute each step's real shell body with stub
    executables ahead of it on PATH, so a step that annotates and returns 0 is
    caught by its exit code.
    """

    POLICY_STEP = "Resolve Docker Hub image defaults"
    PLAN_STEP = "Resolve and validate image references"
    RESOLVER_STEP = "Resolve rollback targets from release catalog"

    def setUp(self):
        require_bash(self)
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        self.bin = Path(directory)
        self.github_env = self.bin / "github-env"
        self.github_output = self.bin / "github-output"
        self.github_summary = self.bin / "github-summary"
        self.jq_argv = self.bin / "jq-argv"
        for recorder in (
            self.github_env,
            self.github_output,
            self.github_summary,
            self.jq_argv,
        ):
            recorder.write_text("", encoding="utf-8", newline="\n")

    def stub(self, name, body):
        """Install an executable stub ahead of the real tool on PATH."""
        path = self.bin / name
        path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8", newline="\n")
        path.chmod(0o755)
        return path

    def resolve(self, step_name, job, *, jq_output="", **inputs):
        # `jq` is not installed on every development machine, and stubbing it
        # also makes the catalog lookup deterministic. What the step asked for
        # is asserted from the recorded argv; jq's own behaviour is not under
        # test here.
        self.stub(
            "jq", 'printf "%s\\n" "$*" >> "$MOCK_JQ_ARGV"\nprintf "%s" "$MOCK_JQ_OUTPUT"\n'
        )
        script = workflow_step(DEPLOY_WORKFLOW, job, step_name)["run"]
        self.assertNotIn("${{", script)
        env = {
            "DEPLOY_MODE": "release",
            "INPUT_API_IMAGE": "",
            "INPUT_WEB_IMAGE": "",
            "INPUT_MIGRATOR_IMAGE": "",
            "PREVIOUS_API_IMAGE": "",
            "PREVIOUS_WEB_IMAGE": "",
            "PREVIOUS_MIGRATOR_IMAGE": "",
            "EFFECTIVE_API_IMAGE": "",
            "EFFECTIVE_WEB_IMAGE": "",
            "EFFECTIVE_MIGRATOR_IMAGE": "",
            "EFFECTIVE_ROLLBACK_EXCLUDED_RUN_ID": "",
            "ENVIRONMENT": "dev",
            "DOCKERHUB_NAMESPACE": FIXTURE_NAMESPACE,
            "GITHUB_WORKSPACE": str(self.bin),
            "GITHUB_ENV": str(self.github_env),
            "GITHUB_OUTPUT": str(self.github_output),
            "GITHUB_STEP_SUMMARY": str(self.github_summary),
            "MOCK_JQ_ARGV": str(self.jq_argv),
            "MOCK_JQ_OUTPUT": jq_output,
        }
        env.update(inputs)
        result = subprocess.run(
            [BASH, "-e", "-c", script],
            capture_output=True,
            text=True,
            timeout=60,
            cwd=str(self.bin),
            env={
                **os.environ,
                "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
                **env,
            },
        )
        written = github_output(self.github_env.read_text(encoding="utf-8"))
        outputs = github_output(self.github_output.read_text(encoding="utf-8"))
        return result, written, outputs

    def plan(self, **kwargs):
        return self.resolve(self.PLAN_STEP, "plan", **kwargs)

    def gates(self, **kwargs):
        return self.resolve(self.POLICY_STEP, "policy-gates", **kwargs)

    # --- what a rollback resolves ------------------------------------------

    def test_a_rollback_deploys_what_the_catalog_resolver_wrote(self):
        # resolve_rollback_target.py writes EFFECTIVE_* into $GITHUB_ENV before
        # this step; those values must win over anything else in scope.
        result, written, outputs = self.plan(
            DEPLOY_MODE="rollback",
            EFFECTIVE_API_IMAGE=pinned("api", "a"),
            EFFECTIVE_WEB_IMAGE=pinned("web", "a"),
            EFFECTIVE_MIGRATOR_IMAGE=pinned("migrator", "a"),
            PREVIOUS_API_IMAGE=pinned("api", "b"),
            PREVIOUS_WEB_IMAGE=pinned("web", "b"),
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(outputs["api_image"], pinned("api", "a"))
        self.assertEqual(outputs["web_image"], pinned("web", "a"))
        self.assertEqual(outputs["migrator_image"], pinned("migrator", "a"))
        self.assertEqual(written["EFFECTIVE_API_IMAGE"], pinned("api", "a"))

    def test_a_rollback_without_a_resolver_result_uses_the_previous_references(self):
        result, _, outputs = self.plan(
            DEPLOY_MODE="rollback",
            PREVIOUS_API_IMAGE=pinned("api", "b"),
            PREVIOUS_WEB_IMAGE=pinned("web", "b"),
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(outputs["api_image"], pinned("api", "b"))
        self.assertEqual(outputs["migrator_image"], pinned("migrator", "b"))

    def test_a_rollback_never_deploys_the_release_inputs(self):
        # The regression that would make a rollback a no-op: resolving the
        # forward images while the run reports itself as a rollback.
        result, _, outputs = self.plan(
            DEPLOY_MODE="rollback",
            INPUT_API_IMAGE=pinned("api", "c"),
            INPUT_WEB_IMAGE=pinned("web", "c"),
            INPUT_MIGRATOR_IMAGE=pinned("migrator", "c"),
            PREVIOUS_API_IMAGE=pinned("api", "b"),
            PREVIOUS_WEB_IMAGE=pinned("web", "b"),
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            set(outputs.values()), {pinned(role, "b") for role in ("api", "web", "migrator")}
        )
        self.assertNotIn("c" * 7, self.github_output.read_text(encoding="utf-8"))

    def test_a_release_ignores_the_previous_references(self):
        result, _, outputs = self.plan(
            DEPLOY_MODE="release",
            INPUT_API_IMAGE=pinned("api", "c"),
            INPUT_WEB_IMAGE=pinned("web", "c"),
            INPUT_MIGRATOR_IMAGE=pinned("migrator", "c"),
            PREVIOUS_API_IMAGE=pinned("api", "b"),
            PREVIOUS_WEB_IMAGE=pinned("web", "b"),
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(outputs["api_image"], pinned("api", "c"))

    # --- what a rollback refuses -------------------------------------------
    #
    # Each case runs in BOTH jobs. An independent review of this change found
    # that driving them through the plan job alone left the policy-gates copy
    # of validate_image_ref unguarded: deleting its three calls, or its
    # floating-tag branch, survived the whole suite. policy-gates is the job
    # this change newly makes the deciding gate for a catalog-resolved
    # reference, so it is the copy that most needs the guard.

    def refused_by_both_jobs(self, **inputs):
        for job in ("policy-gates", "plan"):
            with self.subTest(job=job):
                step = self.POLICY_STEP if job == "policy-gates" else self.PLAN_STEP
                result, written, outputs = self.resolve(step, job, **inputs)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("::error::", result.stdout)
                self.assertEqual(written, {})
                self.assertEqual(outputs, {})

    def test_a_rollback_refuses_a_floating_previous_reference(self):
        self.refused_by_both_jobs(
            DEPLOY_MODE="rollback",
            PREVIOUS_API_IMAGE=f"docker.io/{FIXTURE_NAMESPACE}/cna:api-latest",
            PREVIOUS_WEB_IMAGE=pinned("web", "b"),
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
        )

    def test_a_rollback_refuses_a_reference_for_the_wrong_role(self):
        # An api reference pasted into the web field would redeploy the wrong
        # container behind the right ingress name.
        self.refused_by_both_jobs(
            DEPLOY_MODE="rollback",
            PREVIOUS_API_IMAGE=pinned("api", "b"),
            PREVIOUS_WEB_IMAGE=pinned("api", "b"),
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
        )

    def test_a_rollback_refuses_a_reference_from_another_namespace(self):
        self.refused_by_both_jobs(
            DEPLOY_MODE="rollback",
            PREVIOUS_API_IMAGE=pinned("api", "b").replace(FIXTURE_NAMESPACE, "someone-else"),
            PREVIOUS_WEB_IMAGE=pinned("web", "b"),
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
        )

    def test_a_rollback_with_an_empty_resolved_reference_is_refused_by_both_jobs(self):
        # The emptiness check and validate_image_ref overlap deliberately: the
        # check names the rollback-shaped mistake, the function refuses an
        # empty reference whatever produced it. Disabling either one alone
        # survived the suite before this case existed.
        self.refused_by_both_jobs(
            DEPLOY_MODE="rollback",
            PREVIOUS_API_IMAGE=pinned("api", "b"),
            PREVIOUS_WEB_IMAGE="",
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
        )

    def test_both_jobs_validate_image_references_with_the_same_function(self):
        # Both copies carry a "keep byte-identical" comment and nothing
        # compared them. A relaxed copy in one job is a gate that passes a
        # reference the other would refuse.
        bodies = {}
        for job, step in (
            ("policy-gates", self.POLICY_STEP),
            ("plan", self.PLAN_STEP),
        ):
            script = workflow_step(DEPLOY_WORKFLOW, job, step)["run"]
            start = script.index("validate_image_ref() {")
            end = script.index("\n}\n", start) + len("\n}\n")
            bodies[job] = script[start:end]
            for role in ("api", "web", "migrator"):
                self.assertRegex(
                    script,
                    r"validate_image_ref %s " % role,
                    "%s never validates its %s reference" % (job, role),
                )
        self.assertEqual(
            bodies["policy-gates"],
            bodies["plan"],
            "the two copies of validate_image_ref have drifted, so one job "
            "accepts a reference the other refuses",
        )

    # --- the migrator a rollback has to find for itself --------------------

    def test_a_rollback_reads_the_migrator_from_the_record_that_deployed_the_api(self):
        # workflow_dispatch has no previous_migrator_image input, so the step
        # looks the migrator up in the catalog by matching api_image.
        result, _, outputs = self.plan(
            DEPLOY_MODE="rollback",
            PREVIOUS_API_IMAGE=pinned("api", "b"),
            PREVIOUS_WEB_IMAGE=pinned("web", "b"),
            jq_output=pinned("migrator", "b"),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(outputs["migrator_image"], pinned("migrator", "b"))
        asked = self.jq_argv.read_text(encoding="utf-8").replace("\\", "/")
        self.assertIn(pinned("api", "b"), asked)
        self.assertIn(".deployment-catalog/dev", asked)

    def test_a_rollback_with_no_matching_catalog_record_fails(self):
        # Deploying api and web from one release with a migrator from another
        # is a schema mismatch; refusing is the only safe answer.
        result, _, outputs = self.plan(
            DEPLOY_MODE="rollback",
            PREVIOUS_API_IMAGE=pinned("api", "b"),
            PREVIOUS_WEB_IMAGE=pinned("web", "b"),
            jq_output="",
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(outputs, {})

    def test_the_catalog_lookup_is_not_attempted_for_a_release(self):
        self.plan(
            DEPLOY_MODE="release",
            INPUT_API_IMAGE=pinned("api", "c"),
            INPUT_WEB_IMAGE=pinned("web", "c"),
            INPUT_MIGRATOR_IMAGE=pinned("migrator", "c"),
            PREVIOUS_API_IMAGE=pinned("api", "b"),
        )
        self.assertEqual(self.jq_argv.read_text(encoding="utf-8"), "")

    # --- the guard in front of the whole path ------------------------------

    def test_the_policy_gates_accept_a_complete_rollback_request(self):
        result, written, _ = self.gates(
            DEPLOY_MODE="rollback",
            PREVIOUS_API_IMAGE=pinned("api", "b"),
            PREVIOUS_WEB_IMAGE=pinned("web", "b"),
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(written["EFFECTIVE_API_IMAGE"], pinned("api", "b"))

    def test_the_policy_gates_refuse_a_rollback_the_catalog_cannot_satisfy(self):
        # Empty inputs AND an empty resolver result: the resolver either did
        # not run or found no approved, healthy, promotion-ready record, and
        # the resolver itself exits 1 in the second case. Either way the gates
        # must refuse rather than plan an empty reference. Issue #31 relaxed
        # where the references may come from; it relaxed nothing about what
        # counts as a complete, pinned target.
        result, written, _ = self.gates(DEPLOY_MODE="rollback")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("::error::", result.stdout)
        self.assertEqual(written, {})
        # The rollback-shaped message, not the generic "reference is empty"
        # that validate_image_ref would emit if the check above it were
        # removed. Both refuse the run; only one tells an operator mid-
        # incident which of the three dialog forms to use.
        self.assertIn(
            "Rollback could not determine a complete target",
            result.stdout,
            "the rollback emptiness check no longer names the valid forms; an "
            "operator is left with a bare empty-reference error",
        )

    def test_the_policy_gates_accept_a_rollback_the_resolver_filled_in(self):
        """Board AZURE #31 (AZURE T-110) / AWS #53 (AWS T-119).

        The regression this whole change exists for. `policy-gates` used to
        exit 1 whenever the previous_* inputs were empty, while the resolver
        step -- in the plan job only -- ran in exactly that case, so
        resolve_rollback_target.py was unreachable from the Run-workflow
        dialog and the comments promised a behaviour the workflow could not
        deliver. The resolver now runs in policy-gates too, before the gate
        looks at the references, so a rollback launched with nothing pasted
        reaches the plan.

        This fixture is the state the gates see once that step has run: no
        inputs, EFFECTIVE_* written to the environment by the resolver.
        """
        result, written, _ = self.gates(
            DEPLOY_MODE="rollback",
            EFFECTIVE_API_IMAGE=pinned("api", "a"),
            EFFECTIVE_WEB_IMAGE=pinned("web", "a"),
            EFFECTIVE_MIGRATOR_IMAGE=pinned("migrator", "a"),
            EFFECTIVE_ROLLBACK_EXCLUDED_RUN_ID="900",
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for role in ("api", "web", "migrator"):
            self.assertEqual(
                written[f"EFFECTIVE_{role.upper()}_IMAGE"], pinned(role, "a")
            )

    def test_a_resolved_rollback_target_is_shown_before_the_apply_gate(self):
        # Option A's condition in issue #31: a rollback launched with empty
        # inputs targets whatever the catalog said was previous, so the
        # operator must be able to see what they are about to deploy. The
        # summary is written in policy-gates, which is the first job, long
        # before the `hub` apply gate.
        self.gates(
            DEPLOY_MODE="rollback",
            EFFECTIVE_API_IMAGE=pinned("api", "a"),
            EFFECTIVE_WEB_IMAGE=pinned("web", "a"),
            EFFECTIVE_MIGRATOR_IMAGE=pinned("migrator", "a"),
            EFFECTIVE_ROLLBACK_EXCLUDED_RUN_ID="900",
        )
        summary = self.github_summary.read_text(encoding="utf-8")
        self.assertIn("Rollback target", summary)
        self.assertIn("resolved from the release catalog", summary)
        for role in ("api", "web", "migrator"):
            self.assertIn(pinned(role, "a"), summary)

    def test_the_summary_names_the_release_the_resolver_excluded(self):
        # AWS #136 / Azure #96. The exclusion of the release deployed now is
        # the control that stops a rollback resolving to the thing the
        # operator is rolling away from. The run summary is the only
        # operator-facing surface before the apply approval, so the control
        # has to be visible there rather than taken on trust.
        self.gates(
            DEPLOY_MODE="rollback",
            EFFECTIVE_API_IMAGE=pinned("api", "a"),
            EFFECTIVE_WEB_IMAGE=pinned("web", "a"),
            EFFECTIVE_MIGRATOR_IMAGE=pinned("migrator", "a"),
            EFFECTIVE_ROLLBACK_EXCLUDED_RUN_ID="900",
        )
        summary = self.github_summary.read_text(encoding="utf-8")
        self.assertIn("excluding the release deployed now (run 900)", summary)

    def test_a_catalog_resolution_with_no_named_exclusion_is_refused(self):
        # AWS #136 / Azure #96. resolve_rollback_target.py refuses outright
        # when it cannot identify the release deployed now, and writes
        # EFFECTIVE_ROLLBACK_EXCLUDED_RUN_ID beside the references on every
        # exit 0. References arriving without it therefore mean the exclusion
        # cannot be shown -- which is precisely the state the fail-open defect
        # produced. Refuse, rather than print a summary claiming a clean
        # catalog resolution over a target nobody can examine.
        result, _, _ = self.gates(
            DEPLOY_MODE="rollback",
            EFFECTIVE_API_IMAGE=pinned("api", "a"),
            EFFECTIVE_WEB_IMAGE=pinned("web", "a"),
            EFFECTIVE_MIGRATOR_IMAGE=pinned("migrator", "a"),
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("did not report which release it excluded", result.stdout)
        self.assertNotIn(
            "resolved from the release catalog",
            self.github_summary.read_text(encoding="utf-8"),
        )

    def test_a_pasted_rollback_target_is_shown_as_pasted(self):
        # The same summary must not claim the catalog chose a target the
        # operator typed in: that would make the audit trail wrong in the one
        # direction that matters during an incident.
        self.gates(
            DEPLOY_MODE="rollback",
            PREVIOUS_API_IMAGE=pinned("api", "b"),
            PREVIOUS_WEB_IMAGE=pinned("web", "b"),
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
        )
        summary = self.github_summary.read_text(encoding="utf-8")
        self.assertIn("supplied as workflow inputs", summary)
        self.assertNotIn("resolved from the release catalog", summary)

    def test_a_half_filled_rollback_is_refused_rather_than_half_resolved(self):
        # Found by an independent review of the AWS fix. The resolver's result
        # takes precedence over the inputs, so if it ran on a dialog with one
        # reference pasted and the other forgotten, it would silently discard
        # the operator's reference and deploy the catalog's choice -- while
        # the run summary said nothing had been supplied. The resolver's
        # condition is therefore AND, and this stays a hard error.
        result, written, _ = self.gates(
            DEPLOY_MODE="rollback",
            PREVIOUS_API_IMAGE=pinned("api", "b"),
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(written, {})

    def test_a_call_passing_only_the_migrator_is_refused_not_displaced(self):
        # AWS #136 / Azure #96 finding 2. With the resolver's `if:` now also
        # requiring previous_migrator_image to be empty, a workflow_call
        # rollback that passes only that reference gets no EFFECTIVE_* at all
        # -- which is this fixture's state -- and must hit the same hard
        # error as any other half-filled rollback. Before the fix the
        # resolver ran, MIGRATOR_IMAGE took the catalog's value over the
        # caller's, and the summary said no references were supplied.
        result, written, _ = self.gates(
            DEPLOY_MODE="rollback",
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(written, {})
        self.assertIn("Rollback could not determine a complete target", result.stdout)
        self.assertNotIn(
            "resolved from the release catalog",
            self.github_summary.read_text(encoding="utf-8"),
        )

    def test_the_resolver_cannot_run_when_one_reference_was_pasted(self):
        # The static half of the test above: the behavioural fixture cannot
        # prove the step did not run, because the `if:` is evaluated by the
        # runner, not by the shell.
        for job in ("policy-gates", "plan"):
            condition = workflow_step(DEPLOY_WORKFLOW, job, self.RESOLVER_STEP)["if"]
            with self.subTest(job=job):
                self.assertNotIn(
                    "||",
                    condition,
                    "the rollback resolver in %s runs when EITHER reference is "
                    "empty. Its result wins over the inputs, so on a half-filled "
                    "dialog it discards the reference the operator pasted. The "
                    "condition must be AND: %r" % (job, condition),
                )
                self.assertIn(
                    "inputs.previous_api_image == '' && inputs.previous_web_image == ''",
                    condition,
                    "%s: the resolver must run only when BOTH references are "
                    "empty: %r" % (job, condition),
                )
                self.assertIn(
                    "inputs.previous_migrator_image == ''",
                    condition,
                    "%s: AWS #136 / Azure #96 finding 2 -- a workflow_call "
                    "rollback passing previous_migrator_image alone satisfied "
                    "this condition, the resolver ran, and its migrator "
                    "displaced the caller's while the summary reported that no "
                    "references were supplied. All THREE previous_* references "
                    "must be empty before the catalog chooses: %r"
                    % (job, condition),
                )

    def test_a_pasted_rollback_is_never_reported_as_catalog_resolved(self):
        # Belt and braces for the summary's honesty: even if EFFECTIVE_* were
        # somehow set, a run that carries pasted references must not claim the
        # catalog chose them.
        self.gates(
            DEPLOY_MODE="rollback",
            PREVIOUS_API_IMAGE=pinned("api", "b"),
            PREVIOUS_WEB_IMAGE=pinned("web", "b"),
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
            EFFECTIVE_API_IMAGE=pinned("api", "a"),
            EFFECTIVE_WEB_IMAGE=pinned("web", "a"),
            EFFECTIVE_MIGRATOR_IMAGE=pinned("migrator", "a"),
        )
        summary = self.github_summary.read_text(encoding="utf-8")
        self.assertIn("supplied as workflow inputs", summary)
        self.assertNotIn("resolved from the release catalog", summary)

    def test_a_release_writes_no_rollback_target_summary(self):
        self.gates(
            DEPLOY_MODE="release",
            INPUT_API_IMAGE=pinned("api", "c"),
            INPUT_WEB_IMAGE=pinned("web", "c"),
            INPUT_MIGRATOR_IMAGE=pinned("migrator", "c"),
        )
        self.assertNotIn(
            "Rollback target", self.github_summary.read_text(encoding="utf-8")
        )

    # --- static wiring the behavioural tests cannot see --------------------

    def test_the_resolver_step_runs_the_real_resolver_under_python3(self):
        # Both jobs, not just the plan: a resolver wired into one of them is
        # how issue #31 happened. Asserted per job so neither can be dropped.
        for job in ("policy-gates", "plan"):
            with self.subTest(job=job):
                step = workflow_step(DEPLOY_WORKFLOW, job, self.RESOLVER_STEP)
                self.assertIn("scripts/ci/resolve_rollback_target.py", step["run"])
                # `python3` is the interpreter on the runner image; `python` is
                # not guaranteed to be there.
                self.assertRegex(step["run"], r"\bpython3\b")
                self.assertIn(
                    ".deployment-catalog/${{ inputs.environment }}",
                    step["env"]["CATALOG_DIR"],
                )

    def test_the_catalog_directory_is_expanded_by_the_runner_not_by_a_shell(self):
        # A workflow `env:` value is never passed through a shell, so a
        # `$GITHUB_WORKSPACE` written there reached resolve_rollback_target.py
        # as those literal characters: the resolver globbed a directory that
        # does not exist and exited 1 on every rollback. Only `${{ ... }}` is
        # expanded in an `env:` value.
        for job in ("policy-gates", "plan"):
            with self.subTest(job=job):
                catalog = workflow_step(DEPLOY_WORKFLOW, job, self.RESOLVER_STEP)["env"][
                    "CATALOG_DIR"
                ]
                self.assertNotIn(
                    "$GITHUB_WORKSPACE",
                    catalog,
                    "%s: CATALOG_DIR is a workflow env value, which no shell "
                    "expands; use ${{ github.workspace }}: %r" % (job, catalog),
                )
                self.assertTrue(
                    catalog.startswith("${{ github.workspace }}/"),
                    "%s: CATALOG_DIR must be an absolute path the runner "
                    "expands: %r" % (job, catalog),
                )

    def test_both_jobs_resolve_the_rollback_target_under_the_same_condition(self):
        # Two different conditions would let the gates judge one reference set
        # and the plan deploy another -- the same class of defect as #31, with
        # the gate and the plan disagreeing instead of the gate and the
        # resolver.
        conditions = {
            job: workflow_step(DEPLOY_WORKFLOW, job, self.RESOLVER_STEP)["if"]
            for job in ("policy-gates", "plan")
        }
        for job, condition in conditions.items():
            with self.subTest(job=job):
                self.assertIn("inputs.deploy_mode == 'rollback'", condition)
                self.assertIn("inputs.previous_api_image == ''", condition)
                self.assertIn("inputs.previous_web_image == ''", condition)
        self.assertEqual(
            conditions["policy-gates"],
            conditions["plan"],
            "the resolver's condition differs between policy-gates and plan, so "
            "the gates can judge a reference set the plan will not resolve "
            "(issue #31): %r" % conditions,
        )

    def test_the_resolver_runs_before_the_gate_that_used_to_reject_it(self):
        # Step order is the whole fix. The resolver writing EFFECTIVE_* into
        # $GITHUB_ENV after the gate has already exited 1 would change nothing.
        workflow = yaml.safe_load((WORKFLOWS / DEPLOY_WORKFLOW).read_text(encoding="utf-8"))
        names = [
            step.get("name") for step in workflow["jobs"]["policy-gates"]["steps"]
        ]
        self.assertIn(self.RESOLVER_STEP, names)
        self.assertIn(self.POLICY_STEP, names)
        self.assertLess(
            names.index(self.RESOLVER_STEP),
            names.index(self.POLICY_STEP),
            "the rollback resolver must run before the step that rejects an "
            "incomplete rollback, or it cannot supply what that step demands "
            "(issue #31): %r" % names,
        )

    def test_the_gates_read_the_resolver_result_rather_than_only_the_inputs(self):
        # The textual half of the behavioural test above: the gate's rollback
        # branch must fall back from EFFECTIVE_* to the pasted inputs, exactly
        # as the plan job does, so both jobs resolve identically.
        script = workflow_step(DEPLOY_WORKFLOW, "policy-gates", self.POLICY_STEP)["run"]
        for role in ("API", "WEB", "MIGRATOR"):
            self.assertIn(
                "${EFFECTIVE_%s_IMAGE:-$PREVIOUS_%s_IMAGE}" % (role, role),
                script,
                "the policy gates ignore the resolver's %s result, so a rollback "
                "launched from the dispatch dialog with empty inputs is rejected "
                "before the plan ever sees it (issue #31)." % role,
            )

    def test_the_apply_job_deploys_exactly_what_the_plan_resolved(self):
        # A rollback that re-resolved its images in the apply job could apply
        # something the plan never showed a human.
        workflow = yaml.safe_load((WORKFLOWS / DEPLOY_WORKFLOW).read_text(encoding="utf-8"))
        plan_outputs = workflow["jobs"]["plan"]["outputs"]
        apply_env = workflow["jobs"]["apply"]["env"]
        for role in ("api", "web", "migrator"):
            self.assertEqual(
                plan_outputs[f"{role}_image"],
                f"${{{{ steps.resolve_images.outputs.{role}_image }}}}",
            )
            self.assertEqual(
                apply_env[f"EFFECTIVE_{role.upper()}_IMAGE"],
                f"${{{{ needs.plan.outputs.{role}_image }}}}",
            )

    def test_the_shared_resolver_still_carries_its_byte_identity_marker(self):
        # NOT a parity check, and it must not be read as one: nothing in this
        # repository can see the AWS appliance's copy, so this would pass
        # against a resolver whose logic had fully diverged. Comparing the two
        # files is a human step at merge time. All this asserts is that the
        # marker telling the next editor the file is shared survives, plus the
        # property the AWS review added: the running release is excluded.
        source = (ROOT / "scripts" / "ci" / "resolve_rollback_target.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("keep byte-identical across both", source)
        self.assertIn("latest.json", source)


# ─────────────────────────────────────────────────────────────────────────────
# Issue #94: the teardown deletes whole resource groups with the Azure CLI.
#
# `330-teardown` had a job NAMED `terraform destroy (<env>)` that ran
# `az group delete --name "$RG" --yes --no-wait` and no Terraform at all. Three
# separate defences were missing and each is pinned below:
#
#   1. The name. A reviewer who reads "terraform destroy" looks for a plan
#      gate. The author of #94 did exactly that and filed an issue against a
#      mechanism this repository has never had.
#   2. The review. A resource-group delete has no plan, so nothing enumerated
#      what was about to go. The replacement is an inventory written to the run
#      summary by a job that finishes BEFORE the deletion job's environment
#      gate opens, digested, and re-checked inside the deleting step.
#   3. The result. `--no-wait` returns when the REQUEST is accepted, so the
#      step went green whether or not the deletion happened. Success must mean
#      the group is observably gone.
#
# WHAT THESE TESTS DO NOT PROVE: nothing about a real run. No teardown has
# been dispatched, no Azure API called. The shell bodies below are executed
# against a mock `az`, which proves the control flow and nothing about how the
# Azure CLI or ARM behaves.

TEARDOWN_WORKFLOW = "330-teardown.yml"

#: A tool a job name may claim, and what actually running it looks like in a
#: step body. Keyed on a word that appears in the job id or display name.
#: `uses:` counts too -- an action can be the thing that runs the tool.
JOB_NAME_TOOL_CLAIMS = {
    "terraform": re.compile(r"(?<![\w./-])terraform\s+[a-z]"),
    "cosign": re.compile(r"(?<![\w./-])cosign\s+[a-z]"),
    "docker": re.compile(r"(?<![\w./-])docker\s+[a-z]"),
    "az group delete": re.compile(r"(?<![\w./-])az\s+group\s+delete\b"),
}

#: Every whole-resource-group deletion in this repository. Anchored at the
#: start of a command so that a comment explaining the path, and an `echo`
#: telling the operator what the path is, are not read as deletions -- the
#: first draft of this guard reported the inventory step itself.
AZ_GROUP_DELETE = re.compile(
    r"(?:^|[;&|(]\s*)[ \t]*az[ \t]+group[ \t]+delete\b", re.MULTILINE
)
#: The asynchronous form: the command returns on request acceptance.
NO_WAIT_FLAG = re.compile(r"--no-wait\b")
#: Polling the long-running operation towards a terminal state.
AZ_GROUP_WAIT = re.compile(r"(?<![\w./-])az\s+group\s+wait\b[^\n]*--deleted")
#: Reading the group's existence back, which is the only terminal FACT here.
AZ_GROUP_EXISTS = re.compile(r"(?<![\w./-])az\s+group\s+exists\b")
#: An enumeration of what a delete will take.
AZ_RESOURCE_LIST = re.compile(r"(?<![\w./-])az\s+resource\s+list\b")
STEP_SUMMARY = "$GITHUB_STEP_SUMMARY"
#: The shape of "and fail if it is still there": an existence read compared
#: against `false`, and a non-zero exit within the branch that opens. Both
#: halves matter -- a comparison whose branch only warns leaves the run green.
SURVIVING_GROUP_IS_A_FAILURE = re.compile(
    r"az\s+group\s+exists[^\n]*!=\s*\"?false[^\n]*\n(?:[^\n]*\n){0,3}?[ \t]*exit 1",
    re.MULTILINE,
)


def shell_commands(body):
    """A run body with its comment lines removed.

    A comment that NAMES a dangerous command is documentation, and an `echo`
    that prints the command name is a message to the operator. Neither runs
    anything, and reading either as an execution is how a sweep ends up
    reporting the step that writes the inventory.
    """
    return "\n".join(
        line for line in body.splitlines() if not line.lstrip().startswith("#")
    )


def parsed_workflow(name):
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def job_steps(job):
    return job.get("steps") or []


def job_text(job):
    """Everything a job executes or invokes, as one string."""
    parts = []
    for step in job_steps(job):
        if "run" in step:
            parts.append(shell_commands(step["run"]))
        if "uses" in step:
            parts.append(step["uses"])
    return "\n".join(parts)


def needs_of(job):
    needs = job.get("needs") or []
    return [needs] if isinstance(needs, str) else list(needs)


def upstream_closure(jobs, job_id):
    """Every job that must finish before `job_id` starts."""
    seen, frontier = set(), list(needs_of(jobs[job_id]))
    while frontier:
        current = frontier.pop()
        if current in seen or current not in jobs:
            continue
        seen.add(current)
        frontier.extend(needs_of(jobs[current]))
    return seen


def steps_with(workflow_name, pattern):
    """(job id, step index, step) for every step whose run body matches."""
    workflow = parsed_workflow(workflow_name)
    for job_id, job in (workflow.get("jobs") or {}).items():
        for index, step in enumerate(job_steps(job)):
            if "run" in step and pattern.search(shell_commands(step["run"])):
                yield job_id, index, step


def all_workflow_names():
    return sorted(path.name for path in WORKFLOWS.glob("*.y*ml"))


class JobNamesTellTheTruthTests(unittest.TestCase):
    """A job must not be named for a tool it does not run (issue #94 item 1)."""

    def claims_in(self, job_id, job):
        label = f"{job_id} {job.get('name') or ''}".lower()
        return [tool for tool in JOB_NAME_TOOL_CLAIMS if tool in label]

    def test_no_job_is_named_for_a_tool_it_does_not_run(self):
        findings = []
        for name in all_workflow_names():
            workflow = parsed_workflow(name)
            for job_id, job in (workflow.get("jobs") or {}).items():
                body = job_text(job)
                for tool in self.claims_in(job_id, job):
                    if not JOB_NAME_TOOL_CLAIMS[tool].search(body):
                        findings.append(f"{name}:{job_id} claims {tool!r}")
        self.assertEqual(findings, [], "\n".join(findings))

    def test_the_teardown_deletion_job_says_what_it_runs(self):
        workflow = parsed_workflow(TEARDOWN_WORKFLOW)
        jobs = workflow["jobs"]
        deleting = [
            job_id
            for job_id, job in jobs.items()
            if AZ_GROUP_DELETE.search(job_text(job))
        ]
        self.assertTrue(deleting, "no job in 330 deletes a resource group any more")
        for job_id in deleting:
            label = f"{job_id} {jobs[job_id].get('name') or ''}".lower()
            self.assertNotIn(
                "terraform",
                label,
                f"330's {job_id} deletes with the Azure CLI; naming it for "
                "Terraform tells a reviewer a plan gated it (issue #94).",
            )

    def test_the_claim_detector_catches_a_job_that_names_the_wrong_tool(self):
        # Mutation in miniature: the shape the guard must refuse.
        liar = {"name": "terraform destroy (dev)", "steps": [{"run": "az group delete -n x --yes"}]}
        self.assertEqual(self.claims_in("destroy", liar), ["terraform"])
        self.assertFalse(JOB_NAME_TOOL_CLAIMS["terraform"].search(job_text(liar)))
        honest = {"name": "terraform destroy (dev)", "steps": [{"run": "terraform destroy"}]}
        self.assertTrue(JOB_NAME_TOOL_CLAIMS["terraform"].search(job_text(honest)))
        # A path is not a command: `scripts/terraform destroy.sh` is not a run.
        self.assertFalse(
            JOB_NAME_TOOL_CLAIMS["terraform"].search("bash ./scripts/terraform destroy")
        )


class WholeGroupDeletionIsReviewableTests(unittest.TestCase):
    """Issue #94 items 2 and 3, over every `az group delete` in the tree."""

    def deleting_steps(self):
        found = []
        for name in all_workflow_names():
            found.extend(
                (name, job_id, index, step)
                for job_id, index, step in steps_with(name, AZ_GROUP_DELETE)
            )
        return found

    def test_there_is_at_least_one_whole_group_delete_to_police(self):
        # Without this the three tests below pass vacuously the day someone
        # moves the deletion somewhere the sweep cannot see.
        self.assertTrue(self.deleting_steps(), "no `az group delete` found at all")

    def test_every_whole_group_delete_ends_in_a_terminal_state_check(self):
        for name, job_id, index, step in self.deleting_steps():
            body = shell_commands(step["run"])
            where = f"{name}:{job_id} step {index} ({step.get('name', 'unnamed')})"
            self.assertRegex(
                body,
                SURVIVING_GROUP_IS_A_FAILURE,
                f"{where}: deletes a resource group without reading back "
                "whether it is gone AND failing when it is not. 'the request "
                "was accepted' is not success (issue #94 item 3).",
            )

    def test_an_asynchronous_delete_also_polls_the_operation(self):
        for name, job_id, index, step in self.deleting_steps():
            body = shell_commands(step["run"])
            if not NO_WAIT_FLAG.search(body):
                continue
            where = f"{name}:{job_id} step {index}"
            self.assertRegex(
                body,
                AZ_GROUP_WAIT,
                f"{where}: `--no-wait` with nothing polling the operation to a "
                "terminal state (issue #94 item 3).",
            )

    def test_every_whole_group_delete_is_enumerated_before_it_runs(self):
        for name, job_id, index, step in self.deleting_steps():
            workflow = parsed_workflow(name)
            jobs = workflow["jobs"]
            earlier = []
            for upstream in upstream_closure(jobs, job_id):
                earlier.extend(
                    s["run"] for s in job_steps(jobs[upstream]) if "run" in s
                )
            earlier.extend(
                s["run"]
                for position, s in enumerate(job_steps(jobs[job_id]))
                if "run" in s and position < index
            )
            inventories = [
                body
                for body in earlier
                if AZ_RESOURCE_LIST.search(shell_commands(body)) and STEP_SUMMARY in body
            ]
            self.assertTrue(
                inventories,
                f"{name}:{job_id} step {index} deletes a whole resource group "
                "with nothing listing its contents into the run summary first. "
                "An approver sees a group name, not what they are destroying "
                "(issue #94 item 2).",
            )


class TeardownInventoryContractTests(unittest.TestCase):
    """The inventory is produced where a reviewer can see it, and is binding."""

    def setUp(self):
        self.workflow = parsed_workflow(TEARDOWN_WORKFLOW)
        self.jobs = self.workflow["jobs"]

    def deleting_job_id(self):
        for job_id, job in self.jobs.items():
            if any(
                AZ_GROUP_DELETE.search(step["run"])
                for step in job_steps(job)
                if "run" in step
            ) and "workload" in (job.get("name") or "").lower():
                return job_id
        self.fail("330 has no workload resource-group deletion job")

    def test_the_inventory_job_finishes_before_the_deletion_gate_opens(self):
        # The point of the whole design: a GitHub environment approval is
        # requested when the JOB starts, so an inventory inside the gated job
        # is written after the approval it was meant to inform.
        deleting = self.deleting_job_id()
        self.assertIn("preflight", upstream_closure(self.jobs, deleting))
        inventory_job = self.jobs["preflight"]
        self.assertTrue(
            any(
                AZ_RESOURCE_LIST.search(step["run"]) and STEP_SUMMARY in step["run"]
                for step in job_steps(inventory_job)
                if "run" in step
            ),
            "preflight no longer writes the inventory the approver reads",
        )
        self.assertFalse(
            any(
                AZ_GROUP_DELETE.search(step["run"])
                for step in job_steps(inventory_job)
                if "run" in step
            ),
            "the job that produces the inventory must not also delete",
        )

    def test_the_inventory_is_published_as_outputs_the_delete_consumes(self):
        self.assertEqual(
            self.jobs["preflight"]["outputs"].get("inventory_digest"),
            "${{ steps.inventory.outputs.inventory_digest }}",
        )
        deleting = self.jobs[self.deleting_job_id()]
        step = next(
            s for s in job_steps(deleting) if "run" in s and AZ_GROUP_DELETE.search(s["run"])
        )
        self.assertEqual(
            step["env"].get("APPROVED_DIGEST"),
            "${{ needs.preflight.outputs.inventory_digest }}",
        )

    def test_the_digest_is_checked_in_the_same_step_that_deletes(self):
        # A check in an earlier step leaves a window in which the group can
        # change. This is the Azure analogue of the sibling's "apply the saved
        # plan, never a fresh destroy" (AWS PR #137).
        step = next(
            s
            for s in job_steps(self.jobs[self.deleting_job_id()])
            if "run" in s and AZ_GROUP_DELETE.search(s["run"])
        )
        body = step["run"]
        self.assertLess(
            body.index("$APPROVED_DIGEST"),
            AZ_GROUP_DELETE.search(body).start(),
            "the reviewed digest is compared after the delete, not before",
        )
        self.assertIn('if [[ "$DIGEST" != "$APPROVED_DIGEST" ]]; then', body)

    def test_the_resource_group_name_is_derived_exactly_once(self):
        # The sibling's teardown kept a second hand-written copy of a fact the
        # module already declared and it drifted silently (AWS #134). One
        # derivation cannot disagree with itself.
        derivations = [
            (job_id, index)
            for job_id, index, _ in steps_with(TEARDOWN_WORKFLOW, re.compile(r"WORKLOAD_RG=\""))
        ]
        self.assertEqual(len(derivations), 1, derivations)
        self.assertEqual(derivations[0][0], "preflight")

    def test_no_dispatch_input_reaches_the_deleting_shell_body(self):
        for job_id, _, step in steps_with(TEARDOWN_WORKFLOW, AZ_GROUP_DELETE):
            self.assertNotIn("${{", step["run"], job_id)


class TeardownDeletionBehaviourTests(unittest.TestCase):
    """Execute the deleting step against a mock `az` and prove what it does.

    NOT a live test. The mock answers the four `az` calls the step makes; it
    says nothing about how the real CLI or ARM behaves.
    """

    @classmethod
    def setUpClass(cls):
        workflow = parsed_workflow(TEARDOWN_WORKFLOW)
        cls.env = workflow["env"]
        jobs = workflow["jobs"]
        cls.delete_script = next(
            step["run"]
            for job in jobs.values()
            for step in job_steps(job)
            if "run" in step
            and AZ_GROUP_DELETE.search(step["run"])
            and "APPROVED_DIGEST" in (step.get("env") or {})
        )
        cls.inventory_script = next(
            step["run"]
            for step in job_steps(jobs["preflight"])
            if "run" in step and AZ_RESOURCE_LIST.search(step["run"])
        )

    def digest_of(self, resources):
        import hashlib

        lines = sorted("\t".join(row) for row in resources)
        payload = ("\n".join(lines) + "\n") if lines else "\n"
        return hashlib.sha256(payload.encode()).hexdigest()

    def run_script(self, script, *, resources, exists="true", after_delete="false",
                   wait_status=0, approved_digest=None, approved_count="0", locks="",
                   lock_status=0):
        require_bash(self)
        self.assertNotIn("${{", script)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            state = path / "state"
            state.write_text(exists, encoding="utf-8")
            calls = path / "calls"
            az = path / "az"
            az.write_text(
                "#!/usr/bin/env bash\n"
                'case "$1 $2" in\n'
                '  "group exists") cat "$MOCK_STATE" ;;\n'
                '  "resource list") printf "%s" "$MOCK_RESOURCES" ;;\n'
                '  "lock list") printf "lock\\n" >> "$MOCK_CALLS"; printf "%s" "$MOCK_LOCKS";'
                ' exit "$MOCK_LOCK_STATUS" ;;\n'
                '  "group delete") printf "delete\\n" >> "$MOCK_CALLS";'
                ' printf "%s" "$MOCK_AFTER_DELETE" > "$MOCK_STATE" ;;\n'
                '  "group wait") exit "$MOCK_WAIT_STATUS" ;;\n'
                "  *) exit 99 ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            az.chmod(0o755)
            summary = path / "summary.md"
            outputs = path / "outputs.txt"
            summary.write_text("", encoding="utf-8")
            outputs.write_text("", encoding="utf-8")
            listing = "".join("\t".join(row) + "\n" for row in resources)
            result = subprocess.run(
                [BASH, "-c", textwrap.dedent(script)],
                capture_output=True,
                text=True,
                timeout=30,
                env={
                    **os.environ,
                    "PATH": f"{path}{os.pathsep}{os.environ['PATH']}",
                    "MOCK_STATE": str(state),
                    "MOCK_CALLS": str(calls),
                    "MOCK_RESOURCES": listing,
                    "MOCK_LOCKS": locks,
                    "MOCK_LOCK_STATUS": str(lock_status),
                    "MOCK_AFTER_DELETE": after_delete,
                    "MOCK_WAIT_STATUS": str(wait_status),
                    "WORKLOAD_RG": "rg-synthetic",
                    "ENVIRONMENT": "dev",
                    "APPROVED_DIGEST": (
                        self.digest_of(resources)
                        if approved_digest is None
                        else approved_digest
                    ),
                    "APPROVED_COUNT": approved_count,
                    "STATEFUL_RESOURCE_TYPE_PATTERN": self.env[
                        "STATEFUL_RESOURCE_TYPE_PATTERN"
                    ],
                    "RG_DELETE_POLL_INTERVAL_SECONDS": self.env[
                        "RG_DELETE_POLL_INTERVAL_SECONDS"
                    ],
                    "RG_DELETE_TIMEOUT_SECONDS": self.env["RG_DELETE_TIMEOUT_SECONDS"],
                    "GITHUB_STEP_SUMMARY": str(summary),
                    "GITHUB_OUTPUT": str(outputs),
                },
            )
            return (
                result,
                calls.read_text(encoding="utf-8") if calls.exists() else "",
                summary.read_text(encoding="utf-8"),
                github_output(outputs.read_text(encoding="utf-8")),
            )

    RESOURCES = [
        ("Microsoft.App/containerApps", "ca-cna-dev-api"),
        ("Microsoft.DBforPostgreSQL/flexibleServers", "psql-cna-dev"),
        ("Microsoft.KeyVault/vaults", "kv-cna-dev"),
    ]

    def test_the_inventory_lists_every_resource_and_names_the_data_bearing_ones(self):
        result, _, summary, outputs = self.run_script(
            self.inventory_script, resources=self.RESOURCES
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        for _, name in self.RESOURCES:
            self.assertIn(name, summary)
        self.assertIn("Data-bearing resources in this deletion", summary)
        self.assertIn("psql-cna-dev", summary.split("Data-bearing")[1])
        self.assertIn("kv-cna-dev", summary.split("| Resource type")[0])
        self.assertNotIn("ca-cna-dev-api", summary.split("| Resource type")[0])
        self.assertEqual(outputs["resource_count"], "3")
        self.assertEqual(outputs["inventory_digest"], self.digest_of(self.RESOURCES))

    def test_a_locked_group_fails_preflight_before_any_digest(self):
        # #37: a management lock is an owner protection the teardown never removes.
        result, calls, _, outputs = self.run_script(
            self.inventory_script, resources=self.RESOURCES, locks="CanNotDelete\tkeep-db\n"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("management lock", result.stdout)
        self.assertNotIn("inventory_digest", outputs)
        self.assertEqual(calls, "lock\n")

    def test_an_unreadable_lock_list_fails_preflight(self):
        result, _, _, outputs = self.run_script(
            self.inventory_script, resources=self.RESOURCES, lock_status=3
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("inventory_digest", outputs)

    def test_an_absent_group_skips_the_lock_check(self):
        result, calls, _, _ = self.run_script(self.inventory_script, resources=[], exists="false")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, "")

    def test_the_approver_sees_that_normal_teardown_retains_accounts(self):
        result, _, summary, _ = self.run_script(self.inventory_script, resources=self.RESOURCES)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("purge requested: no", summary)

    def test_purge_modes_skip_every_other_deleting_job(self):
        jobs = parsed_workflow(TEARDOWN_WORKFLOW)["jobs"]
        self.assertEqual(
            jobs["delete-resource-group"]["if"],
            "inputs.purge_soft_deleted_ai_accounts == 'false' || inputs.purge_soft_deleted_ai_accounts == ''",
        )
        # cleanup-drift and destroy-backend depend on the delete job, so a
        # skipped delete skips them; only the purge job opts back in.
        self.assertEqual(jobs["cleanup-drift"]["needs"], "delete-resource-group")
        self.assertEqual(jobs["destroy-backend"]["needs"], "cleanup-drift")
        self.assertNotIn("always()", str(jobs["cleanup-drift"].get("if", "")))
        purge_if = " ".join(jobs["purge-soft-deleted"]["if"].split())
        self.assertTrue(purge_if.startswith("!cancelled() && "), purge_if)
        self.assertNotIn("always()", purge_if)
        self.assertIn("needs.preflight.result == 'success'", purge_if)
        self.assertIn("needs.delete-resource-group.result == 'success'", purge_if)
        self.assertIn("== 'purge-only'", purge_if)
        preflight = job_steps(jobs["preflight"])
        preview = next(s for s in preflight if s.get("name") == "Upload AI purge preview")
        self.assertEqual(preview["if"], "inputs.purge_soft_deleted_ai_accounts == 'purge-preview'")
        purge = job_steps(jobs["purge-soft-deleted"])
        downloaded = next(s for s in purge if s.get("name") == "Download reviewed purge inventory")
        run = next(s for s in purge if s.get("name") == "Purge only the reviewed tombstones")
        self.assertLess(purge.index(downloaded), purge.index(run))
        self.assertEqual(preview["with"]["name"], downloaded["with"]["name"])
        self.assertEqual(downloaded["with"]["run-id"], "${{ inputs.purge_preview_run_id }}")
        self.assertEqual(run["env"]["APPROVED_PURGE_DIGEST"], "${{ inputs.purge_inventory_sha256 }}")
        self.assertEqual(run["if"], "inputs.purge_soft_deleted_ai_accounts == 'purge-only'")

    def test_an_empty_group_still_produces_a_digest_and_a_zero_count(self):
        result, _, summary, outputs = self.run_script(
            self.inventory_script, resources=[], exists="false"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(outputs["resource_count"], "0")
        self.assertIn("_No resources found._", summary)

    def test_the_delete_runs_when_the_group_matches_what_was_reviewed(self):
        result, calls, _, _ = self.run_script(
            self.delete_script, resources=self.RESOURCES, approved_count="3"
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(calls, "delete\n")
        self.assertIn("is gone", result.stdout)

    def test_a_group_that_changed_since_the_review_is_refused(self):
        result, calls, _, _ = self.run_script(
            self.delete_script,
            resources=self.RESOURCES + [("Microsoft.Storage/storageAccounts", "stnew")],
            approved_digest=self.digest_of(self.RESOURCES),
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no longer matches the reviewed inventory", result.stdout)
        self.assertEqual(calls, "", "it deleted something nobody reviewed")

    def test_a_missing_reviewed_digest_is_refused_rather_than_ignored(self):
        result, calls, _, _ = self.run_script(
            self.delete_script, resources=self.RESOURCES, approved_digest=""
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing to delete", result.stdout)
        self.assertEqual(calls, "")

    def test_a_deletion_that_did_not_happen_fails_the_job(self):
        # The defect issue #94 called the worst part: `--no-wait` reports that
        # the REQUEST was accepted, and the run went green either way.
        result, calls, _, _ = self.run_script(
            self.delete_script,
            resources=self.RESOURCES,
            after_delete="true",
            wait_status=1,
        )
        self.assertNotEqual(result.returncode, 0, "a surviving group reported success")
        self.assertEqual(calls, "delete\n")
        self.assertIn("still exists", result.stdout)

    def test_a_group_that_is_already_gone_is_not_an_error(self):
        result, calls, _, _ = self.run_script(
            self.delete_script, resources=[], exists="false"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, "")


# ---------------------------------------------------------------------------
# 320's client environment is chosen, not written at a call site, and the
# dispatch dialog says what the choice actually selects (issue #98, the Azure
# half of AWS #89 / AWS PR #139).
#
# WHAT THE INPUT SELECTS HERE. The GitHub environment the job runs under
# (`prod` -> `hub`, the hook a reviewer gate attaches to); ENVIRONMENT, which
# `validate_client_config.sh` uses to assert that `vars.TFSTATE_RESOURCE_GROUP`
# belongs to the selected environment and that a `prod` run is on the default
# branch; and the `azure-environment-<env>` concurrency group. It does NOT
# select the portal storage account or container -- `azure_storage_account`
# and `azure_container` are separate dispatch inputs of the same form, and
# nothing derives either from the environment. The old description
# ("Client environment owning the portal storage account") promised a routing
# the job never performs.
#
# WHERE THIS DELIBERATELY DIVERGES FROM THE AWS SIBLING. AWS removed the
# environment from 320's concurrency key: its group is private to 320, its
# bucket is a repository-level secret, and both selections write one
# s3://<bucket>/<engagement_id>/ prefix, so splitting the key destroyed the
# one-writer-per-prefix exclusion. None of that holds here. This group is the
# estate lock, shared verbatim with 000, 210, 220, 330, 350 and 360, and the
# environment is what makes it exclude anything at all: drop it and every
# environment collapses into one global lock; add the engagement and the
# exclusion against a concurrent 210 is gone. The mirror is therefore the
# opposite assertion -- the environment must STAY in the key -- and that is
# a difference in the two appliances' facts, not in the strength of their
# guards.
#
# Self-contained section: its own constants, so a merge with work on another
# workflow touches nothing above this line.
# ---------------------------------------------------------------------------

#: The workflow this section is about.
PUBLISH_WORKFLOW = "320-publish-portal.yml"
#: The logical environments, in the order the dispatch form shows them.
ENVIRONMENT_CHOICES = ["dev", "prod"]
#: The one safe default: the behaviour `dev` gives, and what 000, 210, 220 and
#: the AWS sibling's 320 already declare. Written out rather than left to
#: whatever GitHub does with an omitted choice input -- that fallback is not
#: stated in the workflow_dispatch documentation and is not relied on here.
ENVIRONMENT_DEFAULT = "dev"
#: `prod` work runs under `hub`, the environment production reviewers attach
#: to. One spelling across every workflow, so the set cannot drift.
ENVIRONMENT_EXPRESSION = (
    "${{ inputs.environment == 'prod' && 'hub' || inputs.environment }}"
)
#: The estate lock. Every workflow that operates on a client environment uses
#: this exact group so that only one of them runs against it at a time.
ESTATE_LOCK_GROUP = "azure-environment-${{ inputs.environment }}"
#: The input that really does select the portal storage target.
STORAGE_ACCOUNT_INPUT = "azure_storage_account"
#: A description may mention the storage account only to disclaim it, and the
#: disclaimer is matched as a whole phrase: "storage" alone would be satisfied
#: by "state storage", and a substring test is how the sibling's header audit
#: was walked around (AWS #131).
STORAGE_CLAIM = "storage account"
STORAGE_DISCLAIMER = "Not the storage account"
#: Resolving `${{ github.event.inputs.x }}` and `${{ inputs.x }}` are the same
#: thing for a workflow_dispatch; 330 writes the longer form in two jobs. They
#: are normalised rather than excluded, so no job escapes the comparison by
#: choosing a spelling.
EVENT_INPUT_PREFIX = "github.event.inputs."


def dispatch_inputs(workflow_file):
    """The workflow_dispatch inputs of a workflow, or {} if it has none."""
    workflow = parsed_workflow(workflow_file)
    # `on` is YAML 1.1 true; PyYAML gives the key back as the boolean.
    triggers = workflow.get("on", workflow.get(True)) or {}
    dispatch = (triggers or {}).get("workflow_dispatch") or {}
    return dispatch.get("inputs") or {}


def environment_choice_workflows():
    """Every workflow whose dispatch offers a client environment choice.

    Discovered, never listed. A sixth workflow that grows the input is guarded
    the moment it is written; a list would have let it drift unseen, which is
    the failure the sibling repaired in its own header audit (AWS #131).
    """
    found = {}
    for name in all_workflow_names():
        spec = dispatch_inputs(name).get("environment")
        if isinstance(spec, dict) and spec.get("type") == "choice":
            found[name] = spec
    return found


def estate_lock_workflows():
    """Every workflow holding the shared `azure-environment-*` lock."""
    found = {}
    for name in all_workflow_names():
        concurrency = parsed_workflow(name).get("concurrency") or {}
        group = str(concurrency.get("group", ""))
        if group.startswith("azure-environment-"):
            found[name] = concurrency
    return found


def prod_to_hub_spellings():
    """Every way the prod-to-hub mapping is written, as (file, line, text)."""
    for name in all_workflow_names():
        text = (WORKFLOWS / name).read_text(encoding="utf-8")
        for number, line in enumerate(text.splitlines(), start=1):
            if "'prod' && 'hub'" not in line or ":" not in line:
                continue
            if line.lstrip().startswith("#"):
                continue
            spelling = line.split(":", 1)[1].strip().replace(EVENT_INPUT_PREFIX, "inputs.")
            yield name, number, spelling


class PublishEnvironmentIsChosenNotPinnedTests(unittest.TestCase):
    def publish_job(self):
        jobs = parsed_workflow(PUBLISH_WORKFLOW)["jobs"]
        (job,) = jobs.values()
        return job

    def test_320_offers_the_environment_as_a_choice_with_a_safe_default(self):
        spec = dispatch_inputs(PUBLISH_WORKFLOW)["environment"]
        self.assertEqual(spec["type"], "choice")
        self.assertEqual(spec["options"], ENVIRONMENT_CHOICES)
        self.assertTrue(spec.get("required"))
        self.assertEqual(
            spec.get("default"),
            ENVIRONMENT_DEFAULT,
            "320 must keep behaving as `dev` for anyone who does not choose. "
            "An omitted choice input on a REST dispatch has no documented "
            "fallback to the first option, and an empty `inputs.environment` "
            "makes the job's `environment:` expression resolve to the empty "
            "string, which fails the run at job start",
        )

    def test_no_environment_choice_declares_a_default_other_than_dev(self):
        """330 declares none on purpose -- it destroys, and asks for a typed
        confirmation instead. What nothing may do is default to `prod`.
        """
        offending = {
            name: spec["default"]
            for name, spec in environment_choice_workflows().items()
            if "default" in spec and spec["default"] != ENVIRONMENT_DEFAULT
        }
        self.assertEqual(offending, {}, "an environment input defaults away from dev")

    def test_the_environment_choices_do_not_drift_between_workflows(self):
        offered = {
            name: tuple(spec["options"])
            for name, spec in environment_choice_workflows().items()
        }
        self.assertTrue(offered, "no environment choice input was discovered at all")
        self.assertEqual(
            len(set(offered.values())),
            1,
            "the dispatch workflows offer different environments: %s" % offered,
        )

    def test_the_description_does_not_promise_the_storage_routing(self):
        """The storage target is its own input, so the dialog must not say the
        environment picks it. Mentioning the storage account is allowed only
        to disclaim it, matched as a whole phrase.
        """
        inputs = dispatch_inputs(PUBLISH_WORKFLOW)
        self.assertIn(
            STORAGE_ACCOUNT_INPUT,
            inputs,
            "this test's premise is gone: the storage account is no longer a "
            "separate dispatch input, so re-decide what the environment selects",
        )
        description = str(inputs["environment"].get("description", ""))
        self.assertTrue(description.strip(), "the environment input has no description")
        if STORAGE_CLAIM.lower() in description.lower():
            self.assertIn(
                STORAGE_DISCLAIMER.lower(),
                description.lower(),
                "the environment description claims the storage account, which "
                "the `%s` input selects: %r" % (STORAGE_ACCOUNT_INPUT, description),
            )

    def test_the_job_resolves_both_the_environment_and_ENVIRONMENT_from_the_input(self):
        job = self.publish_job()
        self.assertEqual(
            job["environment"],
            ENVIRONMENT_EXPRESSION,
            "320's job environment must be chosen, and `prod` must map to "
            "`hub`: no `prod` environment exists in this repository",
        )
        self.assertEqual(job["env"]["ENVIRONMENT"], "${{ inputs.environment }}")

    def test_the_prod_mapping_is_written_exactly_one_way(self):
        spellings = {}
        for name, number, spelling in prod_to_hub_spellings():
            spellings.setdefault(spelling, []).append("%s:%d" % (name, number))
        self.assertTrue(spellings, "the prod-to-hub mapping was not found at all")
        self.assertEqual(
            sorted(spellings),
            [ENVIRONMENT_EXPRESSION],
            "the prod-to-hub mapping is written more than one way: %s" % spellings,
        )

    def test_no_literal_environment_is_left_anywhere_in_320(self):
        code = shell_commands((WORKFLOWS / PUBLISH_WORKFLOW).read_text(encoding="utf-8"))
        for literal in ("environment: dev", "environment: prod", "ENVIRONMENT: dev",
                        "ENVIRONMENT: prod"):
            self.assertNotIn(
                literal,
                code,
                "%s is written at a call site in %s" % (literal, PUBLISH_WORKFLOW),
            )

    def test_320_keeps_the_shared_estate_lock(self):
        """The inverse of the sibling's assertion, for the opposite reason.

        AWS keeps the environment OUT of 320's key because its group is
        private to 320 and one bucket serves both selections. This group is
        shared with 000, 210, 220, 330, 350 and 360, so the environment is
        what gives it any exclusion at all: a publish opens a storage firewall
        window that a concurrent deploy, teardown or drift run in the same
        environment would move under it. Change this only together with the
        storage target it protects.
        """
        concurrency = parsed_workflow(PUBLISH_WORKFLOW).get("concurrency") or {}
        self.assertEqual(concurrency.get("group"), ESTATE_LOCK_GROUP)
        self.assertIs(
            concurrency.get("cancel-in-progress"),
            False,
            "an in-flight publish holds a storage firewall window open; "
            "cancelling it leaves the rule behind rather than superseding it",
        )

    def test_the_estate_lock_is_spelled_the_same_in_every_holder(self):
        holders = estate_lock_workflows()
        self.assertIn(PUBLISH_WORKFLOW, holders)
        drifted = {
            name: concurrency.get("group")
            for name, concurrency in holders.items()
            if concurrency.get("group") not in (ESTATE_LOCK_GROUP,
                                                "azure-environment-dev",
                                                "azure-environment-prod")
        }
        self.assertEqual(drifted, {}, "the estate lock group has drifted")
        cancelling = sorted(
            name for name, concurrency in holders.items()
            if concurrency.get("cancel-in-progress") is not False
        )
        self.assertEqual(
            cancelling, [], "a holder of the estate lock cancels in progress"
        )

# ---------------------------------------------------------------------------
# Terraform toolchain pinning (issue #97)
#
# `hashicorp/setup-terraform` installs `latest` when `terraform_version` is
# omitted, and it was omitted at all seven call sites here. The action's SHA
# pin -- which this repository does carry -- pins the INSTALLER, not what it
# installs. So two runs of the same commit could resolve different Terraform
# minors, and `terraform init` could resolve different provider builds: a plan
# reviewed on Monday was not evidence about an apply on Friday.
#
# The fix has two halves and this section guards both.
#
#   CLI. One composite action, `.github/actions/setup-terraform`, holds the
#   version. No workflow may call the upstream action directly and no call
#   site may pass `with:` at all, so there is exactly one literal to bump.
#   COSIGN_VERSION is the cautionary tale: three literals here, eight across
#   the platform, and one of them in the sibling appliance sat a release
#   behind inside a job's `env:` while every guard stayed green. One literal
#   cannot disagree with itself.
#
#   PROVIDERS. Every Terraform ROOT carries a tracked `.terraform.lock.hcl`.
#   Terraform honours a lock file only at the root it runs in, so one inside a
#   module directory pins nothing while looking as though it does. This
#   repository tracked exactly that file -- `modules/ai/.terraform.lock.hcl`,
#   inert since the day it was committed -- until #97 removed it, and
#   `test_no_module_directory_carries_a_lock_file` refuses its return.
#
# Roots are DISCOVERED, never listed: a directory holding Terraform files that
# no other directory names as a local module `source`. A hardcoded list is how
# a new `environments/<env>/<stack>` arrives unguarded -- `300-validate`
# already carries such a list in its own `for root in ...` loop, which is why
# this guard does not copy it. `.tf.json` counts, because Terraform loads it
# exactly like `.tf` and a `*.tf` glob never sees it.
#
# WHAT THIS SECTION DOES NOT PROVE. Nothing about a live run: no `init`, no
# plan, no apply, no Azure call, and no evidence about which CLI any past run
# used. A lock file records hashes and never names a platform, so platform
# coverage is inferred from the number of `h1:` package hashes -- see
# LOCKED_PLATFORMS. And nothing here can read the sibling appliance, so the
# claim that the two pin the same release is a human's job, as with cosign.
# ---------------------------------------------------------------------------

#: The one place the Terraform CLI version may be written.
SETUP_TERRAFORM_ACTION = PurePosixPath(".github/actions/setup-terraform/action.yml")
#: How a workflow must reach it. A local action, so there is no SHA to pin:
#: it is this commit's own tree, which is what CLAUDE.md's SHA-pin rule is
#: protecting against in the first place. The upstream action it wraps is
#: SHA-pinned inside it, and `test_the_composite_pins_the_upstream_action_by_sha`
#: holds that.
COMPOSITE_USES = "./.github/actions/setup-terraform"
UPSTREAM_SETUP_ACTION = "hashicorp/setup-terraform"
#: Platforms a lock file here must carry packages for. `linux_amd64` is every
#: GitHub-hosted runner this repository uses; `windows_amd64` is the
#: development machine. A lock file missing the runner's platform does not
#: warn -- `terraform init` fails the run outright.
#:
#: LIMIT, stated because it is easy to overread this check: `.terraform.lock.hcl`
#: records hashes, not platform names, so nothing in the file says which
#: platforms were locked. What is checkable is that each provider carries at
#: least as many `h1:` package hashes as there are platforms above. Locking a
#: different pair of platforms would satisfy the count; only CI's own
#: `terraform init` on ubuntu proves the runner's platform is really there.
LOCKED_PLATFORMS = ("linux_amd64", "windows_amd64")
LOCK_FILE_NAME = ".terraform.lock.hcl"
#: A `terraform` that is the command being run, not the word appearing in a
#: path, a message or a URL. Command position only: start of a line, after a
#: separator, inside `$(...)`, or after a keyword that introduces a command.
TERRAFORM_INVOCATION = re.compile(
    r"(?:^|[;&|(]|!\s*|\b(?:if|then|else|elif|do|while|until|time|env|exec|xargs)\s+)"
    r"\s*terraform\b"
)
#: Parsed out of a lock file. Non-greedy to the first closing brace at column
#: zero, which is the form `terraform providers lock` writes.
LOCK_PROVIDER_BLOCK = re.compile(r'provider\s+"([^"]+)"\s*\{(.*?)\r?\n\}', re.DOTALL)
H1_HASH = re.compile(r'"h1:[^"]+"')
REQUIRED_VERSION = re.compile(r'required_version\s*=\s*"([^"]+)"')
#: `source = "hashicorp/azurerm"` inside a `required_providers` block.
REQUIRED_PROVIDER_SOURCE = re.compile(r'source\s*=\s*"([a-z0-9-]+/[a-z0-9-]+)"')

# --- 300-validate's root coverage (issue #109) -----------------------------
#
# The workflow used to enumerate `dev/platform dev/workload prod/platform
# prod/workload` in a shell loop while the discovery above found the roots from
# the tree. Nothing reconciled the two, so the next `environments/<env>/<stack>`
# would have been required to carry a lock file (discovered) and never
# `fmt`-checked or `validate`d (not on the list) -- the weaker treatment,
# silently, with the build green.
#
# The assertions below do not read that intention out of the YAML. They RUN the
# step's own shell body with a `terraform` that records its arguments instead of
# executing, and require the set of directories the step actually reaches to
# EQUAL the discovered set. A textual check would have been satisfied by a
# second hardcoded list that happened to agree today; this is only satisfied by
# the step asking the same question the guard asks.
VALIDATE_WORKFLOW = "300-validate.yml"
VALIDATE_TERRAFORM_JOB = "terraform"
VALIDATE_FMT_STEP = "Terraform fmt check (all roots and modules)"
VALIDATE_ROOTS_STEP = "Terraform validate (every discovered root)"
VALIDATE_TESTS_STEP = "Test client BYO egress policy (mock providers, no cloud)"
#: The one place a shell may ask which roots exist.
ROOT_DISCOVERY_SCRIPT = "scripts/ci/terraform_roots.py"
#: `-chdir=<dir>`, which is how every `terraform` call in these steps names the
#: directory it acts on.
TERRAFORM_CHDIR = re.compile(r"-chdir=(\S+)")
#: Any path under the environments tree written out in a shell body. A step
#: that names one has gone back to keeping its own list.
LITERAL_ENVIRONMENT_PATH = re.compile(r"infra/terraform/environments/\S")


def _stub_directory(directory, record):
    """A PATH entry holding a recording `terraform` and a real `python3`.

    `terraform` is not installed on every host that runs these guards, and
    running the real one would need network and provider downloads. The stub
    records its arguments and exits 0, which is all the coverage measurement
    needs. `python3` is a shim onto this interpreter: the step calls `python3`
    because that is what `ubuntu-latest` provides, and a Windows development
    machine has only `python`.
    """
    directory.mkdir(parents=True, exist_ok=True)
    terraform = directory / "terraform"
    terraform.write_text(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$TERRAFORM_CALL_RECORD\"\nexit 0\n",
        encoding="utf-8",
        newline="\n",
    )
    python3 = directory / "python3"
    python3.write_text(
        '#!/bin/sh\nexec "%s" "$@"\n' % sys.executable.replace("\\", "/"),
        encoding="utf-8",
        newline="\n",
    )
    for path in (terraform, python3):
        path.chmod(0o755)
    record.parent.mkdir(parents=True, exist_ok=True)
    record.write_text("", encoding="utf-8")
    return directory


def terraform_calls_of_step(step):
    r"""Every `terraform` argument list the step's shell body really makes.

    Executes the body, so a root list built by a command, a glob, a variable or
    a here-string is measured the same way a literal one is.

    Returns the completed process, the calls, and the raw record. The raw
    record matters: the stub writes LF, so a carriage return in it came from
    the step's own data, and `terraform -chdir=<dir>\r` fails outright. Python
    `splitlines()` would quietly absorb it and `\S+` would quietly stop before
    it, which is how a Windows-only defect hides from a Linux-only CI.
    """
    body = str(step.get("run", ""))
    with tempfile.TemporaryDirectory() as directory:
        stubs = _stub_directory(Path(directory) / "bin", Path(directory) / "calls")
        record = Path(directory) / "calls"
        completed = subprocess.run(
            [BASH, "-c", body],
            capture_output=True,
            text=True,
            timeout=120,
            cwd=str(ROOT),
            env={
                **os.environ,
                "PATH": str(stubs) + os.pathsep + os.environ.get("PATH", ""),
                "TERRAFORM_CALL_RECORD": str(record),
            },
        )
        with record.open(encoding="utf-8", newline="") as stream:
            raw = stream.read()
        calls = [line for line in raw.split("\n") if line]
    return completed, calls, raw


def chdir_targets(calls):
    """The `-chdir=` directories of `calls`, as posix paths."""
    targets = set()
    for call in calls:
        for match in TERRAFORM_CHDIR.finditer(call):
            targets.add(PurePosixPath(match.group(1).strip('"\'')).as_posix())
    return targets


def discovered_root_names(with_tests=False):
    """What `scripts/ci/terraform_roots.py` would print, computed in process."""
    sys.path.insert(0, str(ROOT / "scripts" / "ci"))
    import terraform_roots  # noqa: PLC0415

    return set(terraform_roots.discovered_roots(with_tests=with_tests))


# Discovery -- which directories hold Terraform source, which of them are
# modules, and which are therefore ROOTS -- lives in `scripts/ci/tf_source.py`
# with every other way this repository reads Terraform. It was written here
# first, and `300-validate.yml` then wrote a second, incompatible answer in a
# shell `for` loop (issue #109): the guard discovered roots while the workflow
# listed four, so a new one was required to carry a lock file and never
# validated. Two lists of the same thing with nothing reconciling them is what
# #97 was about, so there is one: `tf_source.terraform_roots()`, which
# `scripts/ci/terraform_roots.py` also hands to the workflow.
#
# `strip_hcl_comments` went the same way, into `tf_source.strip_comments` --
# the stripper issue #105 already consolidated. No assertion below changed;
# the local copy it replaces was strictly weaker, treating an apostrophe in a
# comment (`# don't`) as the start of a string and swallowing what followed.

def relative_to_root(path):
    return PurePosixPath(path.resolve().relative_to(ROOT).as_posix())


def tracked_paths():
    """Every path git tracks, as posix strings relative to the repository."""
    listing = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-z"],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    ).stdout
    return {name for name in listing.split("\0") if name}


def strip_heredoc_bodies(body):
    """A run body with heredoc contents removed.

    A `cat <<EOF` that prints a run summary mentioning `terraform plan` is
    text, not an invocation, and the summary steps of 350 and 360 do exactly
    that kind of thing.
    """
    kept = []
    terminator = None
    opener = re.compile(r"<<-?\s*[\"']?([A-Za-z_][A-Za-z0-9_]*)[\"']?")
    for line in body.splitlines():
        if terminator is not None:
            if line.strip() == terminator:
                terminator = None
            continue
        kept.append(line)
        match = opener.search(line)
        if match:
            terminator = match.group(1)
    return "\n".join(kept)


def without_quoted_spans(line):
    """`line` with the contents of quoted strings blanked.

    `SUMMARY="... a \\`terraform init\\` error ..."` is a message, and 350 and
    360 both write one. Blanking quoted spans is what tells it apart from
    `terraform init \\` on its own line.
    """
    out = []
    quote = None
    index = 0
    while index < len(line):
        char = line[index]
        if quote:
            if char == "\\" and quote == '"' and index + 1 < len(line):
                index += 2
                continue
            if char == quote:
                quote = None
                out.append(" ")
            index += 1
            continue
        if char in "\"'":
            quote = char
            out.append(" ")
            index += 1
            continue
        out.append(char)
        index += 1
    return "".join(out)


def runs_terraform_cli(step):
    """True when this step executes the `terraform` binary."""
    body = strip_heredoc_bodies(shell_commands(str(step.get("run", ""))))
    return any(
        TERRAFORM_INVOCATION.search(without_quoted_spans(line))
        for line in body.splitlines()
    )


def uses_pinned_setup(step):
    return str(step.get("uses", "")).strip() == COMPOSITE_USES


def version_parts(text):
    numbers = [int(part) for part in re.findall(r"\d+", text)[:3]]
    return tuple(numbers + [0] * (3 - len(numbers)))


def satisfies_constraint(version, constraint):
    """Whether `version` satisfies a Terraform version constraint string.

    Covers the operators this repository's roots and modules actually use, and
    raises on one it does not understand rather than passing it silently.
    """
    current = version_parts(version)
    for clause in constraint.split(","):
        clause = clause.strip()
        match = re.fullmatch(r"(>=|<=|!=|~>|>|<|=)?\s*v?([0-9][0-9.]*)", clause)
        if match is None:
            raise AssertionError(f"unsupported version constraint clause: {clause!r}")
        operator = match.group(1) or "="
        wanted_text = match.group(2)
        wanted = version_parts(wanted_text)
        if operator == "=" and current != wanted:
            return False
        if operator == "!=" and current == wanted:
            return False
        if operator == ">=" and current < wanted:
            return False
        if operator == "<=" and current > wanted:
            return False
        if operator == ">" and current <= wanted:
            return False
        if operator == "<" and current >= wanted:
            return False
        if operator == "~>":
            given = len(wanted_text.split("."))
            if current < wanted:
                return False
            if given >= 3:
                ceiling = (wanted[0], wanted[1] + 1, 0)
            else:
                ceiling = (wanted[0] + 1, 0, 0)
            if current >= ceiling:
                return False
    return True


def lock_file_providers(path):
    """provider source -> (version, number of h1 package hashes)."""
    text = path.read_text(encoding="utf-8")
    providers = {}
    for match in LOCK_PROVIDER_BLOCK.finditer(text):
        body = match.group(2)
        version = re.search(r'version\s*=\s*"([^"]+)"', body)
        providers[match.group(1)] = (
            version.group(1) if version else None,
            len(H1_HASH.findall(body)),
        )
    return providers


def required_provider_sources(directory):
    """The `source` of every provider a directory's `required_providers` names."""
    sources = set()
    for path in tf_source.terraform_source_files_in(directory):
        body = tf_source.strip_comments(tf_source.read(path))
        for block in re.finditer(r"required_providers\s*\{", body):
            depth = 0
            index = block.end() - 1
            while index < len(body):
                if body[index] == "{":
                    depth += 1
                elif body[index] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                index += 1
            sources.update(REQUIRED_PROVIDER_SOURCE.findall(body[block.end() : index]))
    return sources


class TerraformToolchainPinTests(unittest.TestCase):
    """Issue #97. One Terraform CLI version, one lock file per root."""

    def setUp(self):
        self.action = yaml.safe_load(
            (ROOT / SETUP_TERRAFORM_ACTION).read_text(encoding="utf-8")
        )

    def composite_step(self):
        for step in self.action["runs"]["steps"]:
            if UPSTREAM_SETUP_ACTION in str(step.get("uses", "")):
                return step
        raise AssertionError(
            f"{SETUP_TERRAFORM_ACTION} no longer calls {UPSTREAM_SETUP_ACTION}"
        )

    def pinned_version(self):
        # `.get`, not `[...]`: a dropped pin must fail through the assertion
        # below that names the problem, not a KeyError in a helper.
        return str((self.composite_step().get("with") or {}).get("terraform_version", ""))

    # -- the CLI version ---------------------------------------------------

    def test_the_composite_pins_an_exact_terraform_version(self):
        version = self.pinned_version()
        self.assertRegex(
            version,
            r"^\d+\.\d+\.\d+$",
            "the Terraform CLI must be pinned to one exact release; a range or "
            "`latest` is the unpinned toolchain of issue #97 under another name",
        )

    def test_the_composite_pins_the_upstream_action_by_sha(self):
        uses = str(self.composite_step()["uses"])
        self.assertRegex(
            uses,
            r"^hashicorp/setup-terraform@[0-9a-f]{40}(\s|#|$)",
            "CLAUDE.md: every GitHub Action is pinned to a SHA digest",
        )

    def test_the_composite_disables_the_output_wrapper(self):
        # `$(terraform output -raw ...)` in 210 and the drift workflows reads
        # stdout. The wrapper rewrites it, so this is behaviour, not taste.
        self.assertIs(self.composite_step()["with"]["terraform_wrapper"], False)

    def test_nothing_but_the_composite_calls_the_upstream_action(self):
        offenders = sorted(
            name
            for name in tracked_paths()
            if name != str(SETUP_TERRAFORM_ACTION)
            and name.endswith((".yml", ".yaml"))
            and UPSTREAM_SETUP_ACTION in (ROOT / name).read_text(encoding="utf-8")
        )
        self.assertEqual(
            offenders,
            [],
            f"these files call {UPSTREAM_SETUP_ACTION} directly instead of going "
            f"through {COMPOSITE_USES}, so they install whatever `latest` is on "
            f"the day they run: {offenders}",
        )

    def test_no_call_site_passes_the_version_itself(self):
        overrides = []
        for name in all_workflow_names():
            workflow = parsed_workflow(name)
            for job_id, job in (workflow.get("jobs") or {}).items():
                for step in job_steps(job):
                    if uses_pinned_setup(step) and step.get("with"):
                        overrides.append(f"{name}:{job_id}")
        self.assertEqual(
            overrides,
            [],
            "a call site passes `with:` to the composite. The version is "
            "declared once, in the action, and must not be re-stated or "
            "overridden anywhere: that is the drift CLAUDE.md's "
            "'never hardcode a value at a call site' rule exists to stop",
        )

    def test_every_job_that_runs_terraform_installs_the_pinned_cli_first(self):
        missing, late = [], []
        for name in all_workflow_names():
            workflow = parsed_workflow(name)
            for job_id, job in (workflow.get("jobs") or {}).items():
                steps = job_steps(job)
                first_run = next(
                    (i for i, step in enumerate(steps) if runs_terraform_cli(step)),
                    None,
                )
                if first_run is None:
                    continue
                setup = next(
                    (i for i, step in enumerate(steps) if uses_pinned_setup(step)),
                    None,
                )
                if setup is None:
                    missing.append(f"{name}:{job_id}")
                elif setup > first_run:
                    late.append(f"{name}:{job_id}")
        self.assertEqual(
            missing,
            [],
            "these jobs run the terraform binary without going through "
            f"{COMPOSITE_USES}: {missing}",
        )
        self.assertEqual(late, [], f"setup runs after the first terraform call: {late}")

    def test_the_pinned_cli_satisfies_every_declared_required_version(self):
        version = self.pinned_version()
        violations = []
        for directory in sorted(tf_source.terraform_source_directories()):
            for path in tf_source.terraform_source_files_in(directory):
                body = tf_source.strip_comments(tf_source.read(path))
                for constraint in REQUIRED_VERSION.findall(body):
                    if not satisfies_constraint(version, constraint):
                        violations.append(f"{relative_to_root(path)}: {constraint}")
        self.assertEqual(
            violations,
            [],
            f"the pinned CLI {version} does not satisfy: {violations}. Terraform "
            "would refuse to run, in CI and on every developer machine",
        )

    # -- the provider lock files -------------------------------------------

    def test_the_root_inventory_is_discovered_and_not_empty(self):
        roots = [str(relative_to_root(path)) for path in tf_source.terraform_roots()]
        self.assertNotEqual(
            roots,
            [],
            "no Terraform root was discovered: every assertion below would pass "
            "vacuously. The discovery is broken, not the tree",
        )
        outside = [name for name in roots if "/environments/" not in name]
        self.assertEqual(
            outside,
            [],
            "a Terraform directory outside environments/ is reachable as a root, "
            f"meaning nothing calls it as a module: {outside}. Either it is a "
            "real root and needs a lock file and a backend, or its caller was "
            "deleted and it is dead code",
        )

    def test_every_root_has_a_tracked_lock_file(self):
        tracked = tracked_paths()
        missing = [
            str(relative_to_root(root))
            for root in tf_source.terraform_roots()
            if str(relative_to_root(root / LOCK_FILE_NAME)) not in tracked
        ]
        self.assertEqual(
            missing,
            [],
            f"these roots have no tracked {LOCK_FILE_NAME}, so `terraform init` "
            f"re-resolves providers against the registry on every run: {missing}",
        )

    def test_no_module_directory_carries_a_lock_file(self):
        roots = set(tf_source.terraform_roots())
        strays = sorted(
            str(relative_to_root(path))
            for path in TERRAFORM.rglob(LOCK_FILE_NAME)
            if path.parent not in roots
        )
        self.assertEqual(
            strays,
            [],
            "Terraform honours a lock file only at the root it runs in. A lock "
            "file in a module directory pins nothing while looking as though it "
            f"does -- which is worse than having none: {strays}",
        )

    def test_every_lock_file_covers_the_required_platforms(self):
        thin = []
        for root in tf_source.terraform_roots():
            lock = root / LOCK_FILE_NAME
            if not lock.is_file():
                continue
            for source, (_, h1_count) in sorted(lock_file_providers(lock).items()):
                if h1_count < len(LOCKED_PLATFORMS):
                    thin.append(
                        f"{relative_to_root(lock)}: {source} has {h1_count} h1 "
                        f"hashes, fewer than the {len(LOCKED_PLATFORMS)} platforms "
                        "this repository locks"
                    )
        self.assertEqual(
            thin,
            [],
            "regenerate with `terraform providers lock "
            + " ".join(f"-platform={p}" for p in LOCKED_PLATFORMS)
            + f". A lock file missing the runner's platform fails `terraform "
            f"init` outright: {thin}",
        )

    def test_every_required_provider_is_in_its_root_lock_file(self):
        gaps = []
        for root in tf_source.terraform_roots():
            lock = root / LOCK_FILE_NAME
            if not lock.is_file():
                continue
            locked = {
                source.split("/", 1)[1] if source.count("/") == 2 else source
                for source in lock_file_providers(lock)
            }
            for wanted in sorted(required_provider_sources(root)):
                if wanted not in locked:
                    gaps.append(f"{relative_to_root(root)}: {wanted}")
        self.assertEqual(
            gaps,
            [],
            "a provider the root requires is absent from its lock file, so that "
            f"one is still resolved fresh on every run: {gaps}",
        )

    def test_claude_md_names_the_single_source_of_truth(self):
        """The rule and the mechanism must not part company.

        The cosign pin is the precedent: CLAUDE.md described "pinned
        identically here and in the core", which reads as two places, while
        eight files carried the literal. A reader who cannot find where the
        version lives bumps it at a call site, which is the defect this
        section exists to stop.
        """
        contract = (ROOT / "CLAUDE.md").read_text(encoding="utf-8")
        for phrase in (
            str(SETUP_TERRAFORM_ACTION),
            LOCK_FILE_NAME,
            "terraform providers lock",
            *LOCKED_PLATFORMS,
        ):
            self.assertIn(
                phrase,
                contract,
                f"CLAUDE.md no longer names {phrase!r}; the convention is only "
                "as durable as the sentence that tells the next reader about it",
            )

    # -- 300-validate's coverage of those roots (issue #109) ---------------

    def validate_step(self, name):
        return workflow_step(VALIDATE_WORKFLOW, VALIDATE_TERRAFORM_JOB, name)

    def test_300_validate_asks_the_shared_discovery_for_its_roots(self):
        """Not "it has the right list" -- "it does not keep a list".

        The measured assertions below would be satisfied by a second hardcoded
        list that happens to agree with discovery today, which is precisely the
        state issue #109 was filed about.
        """
        for name in (VALIDATE_ROOTS_STEP, VALIDATE_TESTS_STEP):
            with self.subTest(step=name):
                body = shell_commands(str(self.validate_step(name).get("run", "")))
                self.assertIn(
                    ROOT_DISCOVERY_SCRIPT,
                    body,
                    f"{VALIDATE_WORKFLOW}: the {name!r} step must get its roots "
                    f"from {ROOT_DISCOVERY_SCRIPT}, the same discovery this "
                    "guard uses. A list written here is a second source of "
                    "truth and will drift from the tree (issue #109)",
                )
                literals = LITERAL_ENVIRONMENT_PATH.findall(body)
                self.assertEqual(
                    literals,
                    [],
                    f"{VALIDATE_WORKFLOW}: the {name!r} step names a root path "
                    f"itself: {literals}. Discovery already knows which roots "
                    "exist; naming one here is how the next one is missed",
                )

    def test_300_validate_reaches_every_discovered_root(self):
        """Measured: run the step, see which directories terraform is given."""
        require_bash(self)
        completed, calls, raw = terraform_calls_of_step(
            self.validate_step(VALIDATE_ROOTS_STEP)
        )
        self.assertEqual(
            completed.returncode,
            0,
            "the validate step's own shell body failed with a stubbed "
            f"terraform:\n{completed.stdout}\n{completed.stderr}",
        )
        self.assertNotIn(
            "\r",
            raw,
            "a carriage return reached terraform's arguments. `read -r` keeps "
            "it and `-chdir=<dir>\\r` fails with 'The filename, directory name, "
            f"or volume label syntax is incorrect': {raw!r}",
        )
        self.assertEqual(
            chdir_targets(calls),
            discovered_root_names(),
            "the roots 300-validate actually init/validates are not the roots "
            "discovery finds. A root in the tree that this step never reaches "
            "is required to carry a lock file and is never validated -- the "
            "weaker treatment, applied silently (issue #109)",
        )

    def test_300_validate_tests_every_root_that_has_a_test_suite(self):
        require_bash(self)
        completed, calls, _ = terraform_calls_of_step(
            self.validate_step(VALIDATE_TESTS_STEP)
        )
        self.assertEqual(
            completed.returncode,
            0,
            "the terraform test step's own shell body failed with a stubbed "
            f"terraform:\n{completed.stdout}\n{completed.stderr}",
        )
        with_tests = discovered_root_names(with_tests=True)
        self.assertNotEqual(
            with_tests,
            set(),
            "no root carries a *.tftest.hcl suite, so this assertion proves "
            "nothing. Discovery is broken, or the suites were deleted",
        )
        self.assertEqual(
            chdir_targets(calls),
            with_tests,
            "the roots 300-validate runs `terraform test` in are not the roots "
            "that have a test suite. A new root's tests would sit in the tree "
            "and never run (issue #109)",
        )

    def test_300_validate_fmt_checks_the_whole_terraform_tree(self):
        """fmt needs no root list -- but only while it stays recursive."""
        require_bash(self)
        completed, calls, _ = terraform_calls_of_step(self.validate_step(VALIDATE_FMT_STEP))
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertEqual(
            len(calls),
            1,
            f"the fmt step made {len(calls)} terraform calls, not one over the "
            f"whole tree: {calls}",
        )
        arguments = calls[0].split()
        self.assertIn("-recursive", arguments)
        self.assertIn("-check", arguments)
        target = PurePosixPath(arguments[-1].rstrip("/"))
        for root in sorted(discovered_root_names()):
            self.assertTrue(
                PurePosixPath(root).is_relative_to(target),
                f"fmt runs over {target} but {root} is not under it, so that "
                "root is never format-checked",
            )

    def test_the_roots_agree_on_every_provider_they_share(self):
        versions = {}
        for root in tf_source.terraform_roots():
            lock = root / LOCK_FILE_NAME
            if not lock.is_file():
                continue
            for source, (version, _) in lock_file_providers(lock).items():
                versions.setdefault(source, {})[str(relative_to_root(root))] = version
        drifted = {
            source: byroot
            for source, byroot in versions.items()
            if len(set(byroot.values())) > 1
        }
        self.assertEqual(
            drifted,
            {},
            "dev and prod resolve different builds of the same provider, so a "
            f"change proven in dev is not the change prod applies: {drifted}",
        )


# ===========================================================================
# BEGIN: binding the production approval to the plan that is applied
# (board AZURE #126, mirroring AWS #68).
#
# Self-contained section with its own helpers, constants and base class, so a
# merge with work elsewhere in this file touches nothing above this line.
#
# The defect: a GitHub environment gate runs before a job STARTS. 210's single
# `apply` job therefore collected its production approval, and only then
# re-planned the platform, applied it, planned the workload and applied that
# too. The only plan a reviewer had seen was the speculative one from the
# `plan` job -- which is `continue-on-error: true` and fails outright on a
# greenfield subscription, so for the workload there was nothing to see at all.
#
# The fix: `apply_platform` applies the platform, produces the FINAL workload
# plan and publishes its fingerprint as a job output. `apply` is a second job
# on the same protected environment, so it waits for its own approval -- given
# with that fingerprint and a value-free table of addresses and actions in
# front of the reviewer -- then re-plans and refuses to apply anything that
# does not fingerprint to the published value.
#
# The plan file itself never travels: a workload plan holds every TF_VAR_*
# secret in plaintext (DEVOPS-002). That is why the binding is a digest and
# not an artifact.
# ===========================================================================

#: The job that applies the platform, produces the final workload plan and
#: publishes the fingerprint a reviewer approves.
BINDING_PUBLISHING_JOB = "apply_platform"
#: The job whose approval is bound to that fingerprint.
BINDING_APPLYING_JOB = "apply"
#: The step that refuses an unapproved plan.
BINDING_STEP_NAME = "Refuse a workload plan the approval did not cover"
#: Both jobs plan the workload with a step of this name, and the two must be
#: identical: a plan taken with different variables could never fingerprint to
#: the approved value, and a reviewer would be approving a different plan.
BINDING_WORKLOAD_PLAN_STEP = "Terraform plan (workload) — post-platform"
#: The one script that turns a plan into the value an approval is bound to.
BINDING_FINGERPRINT_SCRIPT = "scripts/ci/plan_fingerprint.py"
#: A step that applies a saved plan.
BINDING_TERRAFORM_APPLY = re.compile(r"\bterraform\s+apply\b")
#: The workload root, wherever a step names it.
BINDING_WORKLOAD_DIRECTORY = "/workload"
#: The Azure divergence from the AWS sibling. Both runner-dependent inputs are
#: folded out of the digest, and both jobs must name exactly the same ones.
BINDING_NEUTRALISED = "deploy_runner_ip,github_token"


def _binding_workflow():
    return yaml.safe_load((WORKFLOWS / DEPLOY_WORKFLOW).read_text(encoding="utf-8"))


def _binding_workload_applies(workflow):
    """(job, index, step) for every step that applies the workload root."""
    found = []
    for job_name, job in workflow["jobs"].items():
        for index, step in enumerate(job.get("steps") or []):
            run = step.get("run") or ""
            directory = step.get("working-directory") or ""
            if BINDING_TERRAFORM_APPLY.search(run) and BINDING_WORKLOAD_DIRECTORY in directory:
                found.append((job_name, index, step))
    return found


def _plan_fingerprint_module():
    # Imported here rather than at the top of the file: a module-level import
    # this far down is an E402, and this section is deliberately appended.
    import plan_fingerprint

    return plan_fingerprint


def _plan_document(resources=(), outputs=None, variables=None):
    """A minimal but structurally real `terraform show -json` plan document."""
    return {
        "format_version": "1.2",
        "terraform_version": "1.9.8",
        "planned_values": {"root_module": {}},
        "variables": variables if variables is not None else {"region_short": {"value": "eus2"}},
        "resource_changes": list(resources),
        "output_changes": outputs or {},
    }


def _plan_resource(address, actions, after=None, rtype="azurerm_container_app"):
    return {
        "address": address,
        "mode": "managed",
        "type": rtype,
        "name": address.rsplit(".", 1)[-1],
        "provider_name": "registry.terraform.io/hashicorp/azurerm",
        "change": {
            "actions": list(actions),
            "before": None,
            "after": after if after is not None else {"name": address},
            "after_unknown": {},
            "before_sensitive": False,
            "after_sensitive": {},
        },
    }


class ApprovedPlanBindingStructureTests(unittest.TestCase):
    """The shape that makes the approval mean something (AZURE #126)."""

    PROTECTED = "${{ inputs.environment == 'prod' && 'hub' || inputs.environment }}"

    def test_the_publishing_job_exists_and_waits_on_the_protected_environment(self):
        job = _binding_workflow()["jobs"][BINDING_PUBLISHING_JOB]
        self.assertEqual(
            job["environment"],
            self.PROTECTED,
            "%s applies the platform with the deploy identity; it must run under "
            "the same protected environment as every other job that does"
            % BINDING_PUBLISHING_JOB,
        )

    def test_the_applying_job_waits_on_the_protected_environment_too(self):
        # This is the gate the fix moves the approval to. Without it the second
        # job starts unattended and the published fingerprint is approved by
        # nobody.
        job = _binding_workflow()["jobs"][BINDING_APPLYING_JOB]
        self.assertEqual(job["environment"], self.PROTECTED)

    def test_the_applying_job_needs_the_job_that_published_the_fingerprint(self):
        needs = _binding_workflow()["jobs"][BINDING_APPLYING_JOB]["needs"]
        needs = [needs] if isinstance(needs, str) else list(needs)
        self.assertIn(
            BINDING_PUBLISHING_JOB,
            needs,
            "without this `needs:` the approved fingerprint expression resolves "
            "to the empty string, and an apply bound to nothing is exactly what "
            "AZURE #126 is about: %r" % needs,
        )

    def test_the_publishing_job_publishes_the_fingerprint_it_computed(self):
        job = _binding_workflow()["jobs"][BINDING_PUBLISHING_JOB]
        outputs = job["outputs"]
        self.assertEqual(
            outputs["workload_plan_fingerprint"],
            "${{ steps.workload_plan.outputs.fingerprint }}",
        )
        step = next(s for s in job["steps"] if s.get("id") == "workload_plan")
        self.assertIn(
            BINDING_FINGERPRINT_SCRIPT,
            step["run"],
            "the published fingerprint must come from the real script, not from "
            "anything a step can compute for itself",
        )
        self.assertIn("state_lineage=", step["run"])
        self.assertIn("state_serial=", step["run"])

    def test_no_job_both_publishes_the_fingerprint_and_applies_the_workload(self):
        # The whole point of the split. A job that did both would be approved
        # before it planned, which is the defect.
        workflow = _binding_workflow()
        publishing = {
            name
            for name, job in workflow["jobs"].items()
            if any(
                BINDING_FINGERPRINT_SCRIPT in (step.get("run") or "") and step.get("id")
                for step in (job.get("steps") or [])
            )
            and "workload_plan_fingerprint" in (job.get("outputs") or {})
        }
        applying = {job for job, _index, _step in _binding_workload_applies(workflow)}
        self.assertEqual(
            publishing & applying,
            set(),
            "a job that publishes the approved plan fingerprint and also applies "
            "the workload has collapsed the two-stage gate back into one: its "
            "approval is collected before it plans (AZURE #126)",
        )

    def test_every_workload_apply_is_preceded_by_the_approved_plan_check(self):
        # The guard that fires if someone reintroduces an unbound apply --
        # in this job or in a new one.
        workflow = _binding_workflow()
        applies = _binding_workload_applies(workflow)
        self.assertTrue(applies, "210 no longer applies the workload at all")
        for job_name, index, step in applies:
            with self.subTest(job=job_name, step=step.get("name")):
                earlier = (workflow["jobs"][job_name]["steps"])[:index]
                bound = [
                    s
                    for s in earlier
                    if BINDING_FINGERPRINT_SCRIPT in (s.get("run") or "")
                    and "APPROVED_FINGERPRINT" in (s.get("run") or "")
                ]
                self.assertTrue(
                    bound,
                    "%s applies the workload with no earlier step that compares "
                    "its plan against the fingerprint a human approved. An apply "
                    "that is not bound to the approved plan is AZURE #126 "
                    "reintroduced." % (step.get("name"),),
                )

    def test_the_check_reads_the_publishing_jobs_outputs_and_nothing_else(self):
        step = workflow_step(DEPLOY_WORKFLOW, BINDING_APPLYING_JOB, BINDING_STEP_NAME)
        self.assertEqual(
            step["env"]["APPROVED_FINGERPRINT"],
            "${{ needs.%s.outputs.workload_plan_fingerprint }}" % BINDING_PUBLISHING_JOB,
        )
        self.assertEqual(
            step["env"]["APPROVED_STATE_LINEAGE"],
            "${{ needs.%s.outputs.workload_state_lineage }}" % BINDING_PUBLISHING_JOB,
        )
        self.assertEqual(
            step["env"]["APPROVED_STATE_SERIAL"],
            "${{ needs.%s.outputs.workload_state_serial }}" % BINDING_PUBLISHING_JOB,
        )

    def test_both_jobs_fold_out_exactly_the_same_variables(self):
        # The Azure divergence. `deploy_runner_ip` and `github_token` differ
        # between the two runners by design, so they are excluded from the
        # digest -- but if the two steps named different sets, the two digests
        # would be taken over different material and the comparison would mean
        # nothing while still looking green.
        workflow = _binding_workflow()
        publishing = next(
            s
            for s in workflow["jobs"][BINDING_PUBLISHING_JOB]["steps"]
            if s.get("id") == "workload_plan"
        )
        applying = workflow_step(DEPLOY_WORKFLOW, BINDING_APPLYING_JOB, BINDING_STEP_NAME)
        self.assertEqual(
            publishing["env"]["PLAN_NEUTRALISED_VARIABLES"], BINDING_NEUTRALISED
        )
        self.assertEqual(
            applying["env"]["PLAN_NEUTRALISED_VARIABLES"],
            publishing["env"]["PLAN_NEUTRALISED_VARIABLES"],
            "the publishing job and the applying job hash different material",
        )

    def test_both_jobs_plan_the_workload_with_the_identical_step(self):
        # Two copies of a ninety-line plan invocation is a drift hazard, and
        # drift here is not cosmetic: a variable passed in one job and not the
        # other makes every production deploy fail the fingerprint check, and a
        # variable changed in the applying job alone would mean the reviewer
        # approved a plan of something else. Byte-identical or the build fails.
        workflow = _binding_workflow()
        steps = {}
        for job in (BINDING_PUBLISHING_JOB, BINDING_APPLYING_JOB):
            matches = [
                s
                for s in workflow["jobs"][job]["steps"]
                if s.get("name") == BINDING_WORKLOAD_PLAN_STEP
            ]
            self.assertEqual(
                len(matches), 1, "%s must plan the workload exactly once" % job
            )
            steps[job] = matches[0]
        self.assertEqual(
            steps[BINDING_PUBLISHING_JOB]["run"],
            steps[BINDING_APPLYING_JOB]["run"],
            "the two workload plan bodies have drifted: the plan a reviewer "
            "approves and the plan that is applied would no longer be the same "
            "computation",
        )
        self.assertEqual(
            steps[BINDING_PUBLISHING_JOB]["env"],
            steps[BINDING_APPLYING_JOB]["env"],
            "the two workload plan steps are given different variables",
        )
        self.assertEqual(
            steps[BINDING_PUBLISHING_JOB]["working-directory"],
            steps[BINDING_APPLYING_JOB]["working-directory"],
        )

    def test_the_workload_plan_body_reads_no_clock(self):
        # secret_expiration_date is `now + 90 days` to the second. Computed in
        # the plan body it would differ between the two jobs and the gate could
        # never pass, so it is pinned once by the publishing job and carried to
        # the applying job as an output.
        workflow = _binding_workflow()
        step = next(
            s
            for s in workflow["jobs"][BINDING_PUBLISHING_JOB]["steps"]
            if s.get("name") == BINDING_WORKLOAD_PLAN_STEP
        )
        self.assertNotIn(
            "date -u",
            step["run"],
            "the workload plan body reads a clock again; the two plans can no "
            "longer agree (AZURE #126)",
        )
        self.assertIn("SECRET_EXPIRY", step["run"])
        pin = next(
            s
            for s in workflow["jobs"][BINDING_PUBLISHING_JOB]["steps"]
            if s.get("id") == "secret_expiry"
        )
        self.assertIn("date -u", pin["run"])
        self.assertEqual(
            workflow["jobs"][BINDING_PUBLISHING_JOB]["outputs"]["secret_expiration_date"],
            "${{ steps.secret_expiry.outputs.secret_expiration_date }}",
        )
        adopt = workflow_step(
            DEPLOY_WORKFLOW,
            BINDING_APPLYING_JOB,
            "Adopt the approved secret expiration date",
        )
        self.assertEqual(
            adopt["env"]["APPROVED_SECRET_EXPIRY"],
            "${{ needs.%s.outputs.secret_expiration_date }}" % BINDING_PUBLISHING_JOB,
        )
        self.assertNotIn("date -u", adopt["run"])

    def test_no_plan_file_leaves_the_runner(self):
        # DEVOPS-002. The binding is a digest precisely so that this stays
        # true: a workload plan holds every secret variable in plaintext.
        workflow = _binding_workflow()
        for job_name, job in workflow["jobs"].items():
            for step in job.get("steps") or []:
                uses = step.get("uses") or ""
                if "actions/upload-artifact" not in uses:
                    continue
                path = str((step.get("with") or {}).get("path", ""))
                with self.subTest(job=job_name, path=path):
                    self.assertNotIn("tfplan", path)
                    self.assertNotIn(".tfplan", path)


class _ApprovedPlanShellTestCase(unittest.TestCase):
    """A bash harness for one workflow step, with stub tools ahead on PATH.

    Deliberately local to this section rather than shared with the cases above,
    so that a merge touches nothing outside it.
    """

    def setUp(self):
        require_bash(self)
        directory = tempfile.mkdtemp(prefix="cna-approved-plan-")
        self.addCleanup(shutil.rmtree, directory, True)
        self.bin = Path(directory)

    def stub(self, name, body):
        path = self.bin / name
        path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8", newline="\n")
        path.chmod(0o755)
        return path

    def run_script(self, script, env):
        self.assertNotIn("${{", script, "a template expression would never reach bash")
        environment = dict(os.environ)
        environment["PATH"] = str(self.bin) + os.pathsep + environment.get("PATH", "")
        environment.update(env)
        return subprocess.run(
            [BASH, "-c", script],
            capture_output=True,
            text=True,
            timeout=120,
            cwd=str(self.bin),
            env=environment,
        )


class ApprovedPlanBindingBehaviourTests(_ApprovedPlanShellTestCase):
    """The binding step's real shell, run against stubbed tools.

    Reading the step for the characters `exit 1` proves nothing about whether
    it exits. These run it.
    """

    def setUp(self):
        super().setUp()
        self.plan_path = self.bin / "plan.json"
        self.state_path = self.bin / "state.json"
        self.state_path.write_text(
            json.dumps({"lineage": "abc-123", "serial": 7}),
            encoding="utf-8",
            newline="\n",
        )
        # `terraform show -json tfplan` and `terraform state pull`, and nothing
        # else: an unexpected subcommand is an error, not a silent pass.
        self.stub(
            "terraform",
            'case "$1 $2" in\n'
            '  "show -json") cat "$TF_PLAN_JSON" ;;\n'
            '  "state pull") if [ -s "$TF_STATE_JSON" ]; then cat "$TF_STATE_JSON"; fi ;;\n'
            '  *) echo "unexpected terraform $*" >&2; exit 9 ;;\n'
            "esac\n",
        )
        # The real fingerprint script, under the interpreter running the tests.
        self.stub("python3", 'exec "%s" "$@"\n' % sys.executable.replace("\\", "/"))
        # `jq -r '.lineage // "none"'` over stdin, for a host without jq.
        jq_helper = self.bin / "jq_stub.py"
        jq_helper.write_text(
            "import json, re, sys\n"
            "filter_text = sys.argv[-1]\n"
            "raw = sys.stdin.read()\n"
            "if not raw.strip():\n"
            "    raise SystemExit(0)\n"
            "key = re.search(r'[.](\\w+)', filter_text).group(1)\n"
            "value = json.loads(raw).get(key)\n"
            "if value is None:\n"
            "    fallback = re.search(r'//\\s*\"([^\"]*)\"', filter_text)\n"
            "    value = fallback.group(1) if fallback else ''\n"
            "print(value)\n",
            encoding="utf-8",
            newline="\n",
        )
        self.stub(
            "jq",
            'exec "%s" "%s" "$@"\n'
            % (sys.executable.replace("\\", "/"), str(jq_helper).replace("\\", "/")),
        )
        self.script = workflow_step(
            DEPLOY_WORKFLOW, BINDING_APPLYING_JOB, BINDING_STEP_NAME
        )["run"]

    def write_plan(self, plan):
        self.plan_path.write_text(json.dumps(plan), encoding="utf-8", newline="\n")
        return _plan_fingerprint_module().fingerprint(
            plan, BINDING_NEUTRALISED.split(",")
        )

    def check(self, plan, **overrides):
        env = {
            "TF_PLAN_JSON": str(self.plan_path).replace("\\", "/"),
            "TF_STATE_JSON": str(self.state_path).replace("\\", "/"),
            "GITHUB_WORKSPACE": str(ROOT).replace("\\", "/"),
            "APPROVED_FINGERPRINT": self.write_plan(plan),
            "APPROVED_STATE_LINEAGE": "abc-123",
            "APPROVED_STATE_SERIAL": "7",
            "PLAN_NEUTRALISED_VARIABLES": BINDING_NEUTRALISED,
        }
        env.update(overrides)
        return self.run_script(self.script, env)

    def test_the_approved_plan_is_applied(self):
        plan = _plan_document([_plan_resource("azurerm_container_app.api", ["update"])])
        result = self.check(plan)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("matches the approved plan", result.stdout)

    def test_a_plan_that_changed_after_approval_is_refused(self):
        approved = _plan_document(
            [_plan_resource("azurerm_container_app.api", ["update"])]
        )
        fingerprint = _plan_fingerprint_module().fingerprint(
            approved, BINDING_NEUTRALISED.split(",")
        )
        # The plan on disk now destroys and recreates instead of updating.
        changed = _plan_document(
            [_plan_resource("azurerm_container_app.api", ["delete", "create"])]
        )
        result = self.check(changed, APPROVED_FINGERPRINT=fingerprint)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("changed after it was approved", result.stdout)

    def test_a_value_only_change_is_refused_too(self):
        # The published table shows addresses and actions, so a reviewer could
        # not see this one. The digest covers the values, so the gate does.
        approved = _plan_document(
            [
                _plan_resource(
                    "azurerm_container_app.api", ["update"], after={"replicas": 2}
                )
            ]
        )
        fingerprint = _plan_fingerprint_module().fingerprint(
            approved, BINDING_NEUTRALISED.split(",")
        )
        changed = _plan_document(
            [
                _plan_resource(
                    "azurerm_container_app.api", ["update"], after={"replicas": 40}
                )
            ]
        )
        result = self.check(changed, APPROVED_FINGERPRINT=fingerprint)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("changed after it was approved", result.stdout)

    def test_an_empty_approved_fingerprint_is_refused(self):
        # What a dropped `needs:` or a renamed job output leaves behind.
        plan = _plan_document([_plan_resource("azurerm_container_app.api", ["update"])])
        result = self.check(plan, APPROVED_FINGERPRINT="")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("nothing binds this apply", result.stdout)

    def test_a_drifted_neutralised_variable_list_is_refused(self):
        # The failure mode the structural guard cannot see at runtime: the two
        # steps hashing different material. Here the applying step folds out
        # nothing, so its digest covers variables the approved one did not.
        plan = _plan_document(
            [_plan_resource("azurerm_container_app.api", ["update"])],
            variables={
                "region_short": {"value": "eus2"},
                "deploy_runner_ip": {"value": "203.0.113.10"},
            },
        )
        result = self.check(plan, PLAN_NEUTRALISED_VARIABLES="")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("changed after it was approved", result.stdout)

    def test_a_state_that_moved_after_approval_is_refused(self):
        plan = _plan_document([_plan_resource("azurerm_container_app.api", ["update"])])
        result = self.check(plan, APPROVED_STATE_SERIAL="6")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("state moved after the plan was approved", result.stdout)

    def test_a_replaced_state_lineage_is_refused(self):
        plan = _plan_document([_plan_resource("azurerm_container_app.api", ["update"])])
        result = self.check(plan, APPROVED_STATE_LINEAGE="something-else")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("state moved after the plan was approved", result.stdout)

    def test_a_greenfield_workload_with_no_state_still_agrees(self):
        self.state_path.write_text("", encoding="utf-8", newline="\n")
        plan = _plan_document([_plan_resource("azurerm_container_app.api", ["create"])])
        result = self.check(
            plan, APPROVED_STATE_LINEAGE="none", APPROVED_STATE_SERIAL="none"
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_a_terraform_show_that_fails_does_not_pass_the_gate(self):
        # `set -o pipefail` is the whole of this: without it a failed
        # `terraform show` feeds an empty document to the fingerprint script
        # and the comparison runs on nothing.
        plan = _plan_document([_plan_resource("azurerm_container_app.api", ["update"])])
        result = self.check(
            plan, TF_PLAN_JSON=str(self.bin / "no-such-plan.json").replace("\\", "/")
        )
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("matches the approved plan", result.stdout)


class ApprovedSecretExpiryBehaviourTests(_ApprovedPlanShellTestCase):
    """The step that carries the approved expiry across the gate."""

    STEP = "Adopt the approved secret expiration date"

    def run_step(self, approved):
        github_env = self.bin / "github-env"
        github_env.write_text("", encoding="utf-8", newline="\n")
        script = workflow_step(DEPLOY_WORKFLOW, BINDING_APPLYING_JOB, self.STEP)["run"]
        result = self.run_script(
            script,
            {
                "APPROVED_SECRET_EXPIRY": approved,
                "GITHUB_ENV": str(github_env).replace("\\", "/"),
            },
        )
        return result, github_env.read_text(encoding="utf-8")

    def test_the_approved_expiry_is_carried_over_unchanged(self):
        result, written = self.run_step("2027-03-13T00:00:00Z")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("SECRET_EXPIRY=2027-03-13T00:00:00Z", written)

    def test_an_empty_approved_expiry_is_refused(self):
        result, written = self.run_step("")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("No approved secret expiration date", result.stdout)
        self.assertEqual(written, "")


class PlanFingerprintTests(unittest.TestCase):
    """The digest an approval is bound to (scripts/ci/plan_fingerprint.py)."""

    def fingerprint(self, plan, names=()):
        return _plan_fingerprint_module().fingerprint(plan, names)

    def test_the_same_plan_fingerprints_the_same_way(self):
        plan = _plan_document([_plan_resource("azurerm_container_app.api", ["update"])])
        self.assertEqual(
            self.fingerprint(plan),
            self.fingerprint(
                _plan_document(
                    [_plan_resource("azurerm_container_app.api", ["update"])]
                )
            ),
        )

    def test_the_order_terraform_walked_the_graph_in_does_not_matter(self):
        a = _plan_resource("azurerm_container_app.api", ["update"])
        b = _plan_resource("azurerm_container_app.web", ["update"])
        self.assertEqual(
            self.fingerprint(_plan_document([a, b])),
            self.fingerprint(_plan_document([b, a])),
        )

    def test_a_different_action_changes_the_fingerprint(self):
        self.assertNotEqual(
            self.fingerprint(_plan_document([_plan_resource("x.y", ["update"])])),
            self.fingerprint(
                _plan_document([_plan_resource("x.y", ["delete", "create"])])
            ),
        )

    def test_a_different_value_changes_the_fingerprint(self):
        self.assertNotEqual(
            self.fingerprint(
                _plan_document([_plan_resource("x.y", ["update"], after={"n": 1})])
            ),
            self.fingerprint(
                _plan_document([_plan_resource("x.y", ["update"], after={"n": 2})])
            ),
        )

    def test_a_different_variable_changes_the_fingerprint(self):
        base = _plan_document([_plan_resource("x.y", ["update"])])
        other = _plan_document(
            [_plan_resource("x.y", ["update"])],
            variables={"region_short": {"value": "wus2"}},
        )
        self.assertNotEqual(self.fingerprint(base), self.fingerprint(other))

    def test_an_extra_resource_changes_the_fingerprint(self):
        self.assertNotEqual(
            self.fingerprint(_plan_document([_plan_resource("x.y", ["update"])])),
            self.fingerprint(
                _plan_document(
                    [
                        _plan_resource("x.y", ["update"]),
                        _plan_resource("x.z", ["create"]),
                    ]
                )
            ),
        )

    def test_a_no_op_entry_is_ignored(self):
        # Hashing no-ops would hash the prior state of every unchanged
        # resource, so unrelated drift would break a gate it must not break.
        with_noop = _plan_document(
            [_plan_resource("x.y", ["update"]), _plan_resource("x.idle", ["no-op"])]
        )
        without = _plan_document([_plan_resource("x.y", ["update"])])
        self.assertEqual(self.fingerprint(with_noop), self.fingerprint(without))

    def test_a_resource_that_stops_being_a_no_op_is_not_ignored(self):
        before = _plan_document([_plan_resource("x.idle", ["no-op"])])
        after = _plan_document([_plan_resource("x.idle", ["update"])])
        self.assertNotEqual(self.fingerprint(before), self.fingerprint(after))

    def test_an_output_change_is_part_of_the_fingerprint(self):
        base = _plan_document([_plan_resource("x.y", ["update"])])
        with_output = _plan_document(
            [_plan_resource("x.y", ["update"])],
            outputs={"url": {"actions": ["update"], "before": "a", "after": "b"}},
        )
        self.assertNotEqual(self.fingerprint(base), self.fingerprint(with_output))

    # --- the Azure divergence: runner-dependent variables -------------------

    def _runner_plan(self, ip, token):
        # The shape 210 really produces: the runner IP is a variable AND the
        # CnaRunnerIp tag of the Key Vault and the storage account.
        return _plan_document(
            [
                _plan_resource(
                    "module.storage.azurerm_storage_account.this",
                    ["update"],
                    after={
                        "tags": {"CnaRunnerIp": ip},
                        "network_rules": [{"ip_rules": [ip]}],
                    },
                    rtype="azurerm_storage_account",
                )
            ],
            variables={
                "region_short": {"value": "eus2"},
                "deploy_runner_ip": {"value": ip},
                "github_token": {"value": token},
            },
        )

    def test_two_runners_fingerprint_the_same_plan_alike(self):
        # Without this the gate would fail every production deploy, which is a
        # guard that fires on nothing real and gets switched off.
        names = BINDING_NEUTRALISED.split(",")
        a = self._runner_plan("203.0.113.10", "synthetic-token-value-aaaaaaaaaaaa")
        b = self._runner_plan("198.51.100.77", "synthetic-token-value-bbbbbbbbbbbb")
        self.assertNotEqual(self.fingerprint(a), self.fingerprint(b))
        self.assertEqual(self.fingerprint(a, names), self.fingerprint(b, names))

    def test_folding_out_the_runner_ip_does_not_fold_out_anything_else(self):
        names = BINDING_NEUTRALISED.split(",")
        a = self._runner_plan("203.0.113.10", "synthetic-token-value-aaaaaaaaaaaa")
        b = self._runner_plan("198.51.100.77", "synthetic-token-value-bbbbbbbbbbbb")
        b["resource_changes"][0]["change"]["after"]["tags"]["Environment"] = "prod"
        self.assertNotEqual(self.fingerprint(a, names), self.fingerprint(b, names))

    def test_a_short_value_is_never_substituted_across_the_document(self):
        # A one-character value replaced everywhere would erase unrelated
        # material from the digest and quietly destroy the binding.
        names = ["tiny"]
        a = _plan_document(
            [_plan_resource("x.y", ["update"], after={"name": "a-b-c"})],
            variables={"tiny": {"value": "b"}},
        )
        b = _plan_document(
            [_plan_resource("x.y", ["update"], after={"name": "a-Z-c"})],
            variables={"tiny": {"value": "b"}},
        )
        self.assertNotEqual(self.fingerprint(a, names), self.fingerprint(b, names))

    def test_a_variable_named_for_folding_is_folded_even_when_absent(self):
        names = ["deploy_runner_ip"]
        absent = _plan_document(
            [_plan_resource("x.y", ["update"])],
            variables={"region_short": {"value": "eus2"}},
        )
        present = _plan_document(
            [_plan_resource("x.y", ["update"])],
            variables={
                "region_short": {"value": "eus2"},
                "deploy_runner_ip": {"value": ""},
            },
        )
        self.assertEqual(self.fingerprint(absent, names), self.fingerprint(present, names))

    def test_a_plan_carrying_the_sentinel_itself_is_refused(self):
        # The token is an unescaped string. A planned attribute whose value is
        # literally the token would fingerprint the same as one carrying the
        # real runner IP -- two different plans, one digest, a way past the
        # gate. Live here rather than hypothetical: `deploy_runner_ip` reaches
        # the CnaRunnerIp tag, so the substring path runs on every plan.
        names = BINDING_NEUTRALISED.split(",")
        module = _plan_fingerprint_module()
        plan = self._runner_plan("203.0.113.10", "synthetic-token-value-aaaaaaaaaaaa")
        plan["resource_changes"][0]["change"]["after"]["tags"]["CnaRunnerIp"] = (
            "<neutralised:deploy_runner_ip>"
        )
        with self.assertRaises(module.SentinelCollision):
            self.fingerprint(plan, names)

    def test_the_sentinel_is_caught_in_a_nested_attribute(self):
        # The walk must reach below the top level, in a list inside a mapping,
        # or a crafted plan hides the literal one level down.
        names = BINDING_NEUTRALISED.split(",")
        module = _plan_fingerprint_module()
        plan = self._runner_plan("203.0.113.10", "synthetic-token-value-aaaaaaaaaaaa")
        plan["resource_changes"][0]["change"]["after"]["network_rules"][0][
            "ip_rules"
        ] = ["<neutralised:deploy_runner_ip>"]
        with self.assertRaises(module.SentinelCollision):
            self.fingerprint(plan, names)

    def test_the_sentinel_is_caught_as_a_mapping_key(self):
        names = BINDING_NEUTRALISED.split(",")
        module = _plan_fingerprint_module()
        plan = self._runner_plan("203.0.113.10", "synthetic-token-value-aaaaaaaaaaaa")
        plan["resource_changes"][0]["change"]["after"]["tags"][
            "<neutralised:github_token>"
        ] = "x"
        with self.assertRaises(module.SentinelCollision):
            self.fingerprint(plan, names)

    def test_the_sentinel_refusal_does_not_fire_on_an_ordinary_plan(self):
        # A guard that refuses everything is as broken as one that accepts
        # everything: the two-runner equality must survive it.
        names = BINDING_NEUTRALISED.split(",")
        a = self._runner_plan("203.0.113.10", "synthetic-token-value-aaaaaaaaaaaa")
        b = self._runner_plan("198.51.100.77", "synthetic-token-value-bbbbbbbbbbbb")
        self.assertNotEqual(self.fingerprint(a), self.fingerprint(b))
        self.assertEqual(self.fingerprint(a, names), self.fingerprint(b, names))

    def test_the_order_the_folded_names_are_listed_in_does_not_matter(self):
        plan = self._runner_plan("203.0.113.10", "synthetic-token-value-aaaaaaaaaaaa")
        self.assertEqual(
            self.fingerprint(plan, ["deploy_runner_ip", "github_token"]),
            self.fingerprint(plan, ["github_token", "deploy_runner_ip"]),
        )

    # --- the script as the workflow invokes it ------------------------------

    def run_script(self, text, env=None):
        return subprocess.run(
            [sys.executable, str(ROOT / BINDING_FINGERPRINT_SCRIPT)],
            input=text,
            capture_output=True,
            text=True,
            timeout=60,
            env={**os.environ, **(env or {})},
        )

    def test_stdout_carries_the_fingerprint_and_nothing_else(self):
        plan = _plan_document([_plan_resource("x.y", ["update"])])
        result = self.run_script(json.dumps(plan))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), self.fingerprint(plan))
        self.assertEqual(len(result.stdout.strip().splitlines()), 1)

    def test_the_sentinel_refusal_reaches_the_command_line(self):
        # The publishing step must refuse rather than print a digest, and the
        # binding step must refuse rather than compare one.
        plan = self._runner_plan("203.0.113.10", "synthetic-token-value-aaaaaaaaaaaa")
        plan["resource_changes"][0]["change"]["after"]["tags"]["CnaRunnerIp"] = (
            "<neutralised:deploy_runner_ip>"
        )
        result = self.run_script(
            json.dumps(plan),
            env={"PLAN_NEUTRALISED_VARIABLES": BINDING_NEUTRALISED},
        )
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.stdout.strip(), "")
        self.assertIn("fingerprint alike", result.stderr)
        # A deliberate refusal, not an uncaught SentinelCollision that happens
        # to exit 1 with the same words in its traceback: without these two the
        # test passes even when `main()` stops catching the exception, and the
        # Actions log loses the `::error::` annotation a reviewer reads.
        self.assertTrue(result.stderr.startswith("::error::"), result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_a_document_that_is_not_a_plan_is_refused(self):
        # Each of these would otherwise produce a stable fingerprint of
        # nothing, and two such fingerprints would match each other.
        state_document = {
            "format_version": "1.0",
            "terraform_version": "1.9.8",
            "values": {"root_module": {}},
        }
        for label, text in (
            ("empty object", "{}"),
            ("array", "[]"),
            ("scalar", "null"),
            ("not json", "terraform: command not found"),
            ("empty", ""),
            ("a state document", json.dumps(state_document)),
        ):
            with self.subTest(input=label):
                result = self.run_script(text)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertEqual(result.stdout.strip(), "")

    def test_the_published_summary_carries_no_values(self):
        # DEVOPS-002 in one assertion: the table a reviewer reads must name
        # addresses and actions, never what anything changes to.
        # A canary, not a credential: the point is only that whatever a plan
        # carries as a value is absent from what the job publishes. Spelled so
        # it is not itself a detect-secrets finding.
        canary = "CANARY-THIS-STRING-MUST-NOT-BE-PUBLISHED"
        plan = _plan_document(
            [
                _plan_resource(
                    "module.runtime.azurerm_key_vault_secret.db",
                    ["update"],
                    after={"value": canary},
                    rtype="azurerm_key_vault_secret",
                )
            ],
            variables={"postgres_admin_password": {"value": canary}},
        )
        directory = Path(tempfile.mkdtemp(prefix="cna-plan-fp-"))
        self.addCleanup(shutil.rmtree, directory, True)
        summary = directory / "summary.md"
        summary.write_text("", encoding="utf-8", newline="\n")
        result = self.run_script(
            json.dumps(plan),
            env={"GITHUB_STEP_SUMMARY": str(summary), "PLAN_LABEL": "prod/workload"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        published = summary.read_text(encoding="utf-8")
        self.assertNotIn(canary, published)
        self.assertNotIn(canary, result.stdout)
        self.assertNotIn(canary, result.stderr)
        self.assertIn("module.runtime.azurerm_key_vault_secret.db", published)
        self.assertIn("update", published)
        self.assertIn(self.fingerprint(plan), published)

    def test_the_summary_names_the_variables_it_did_not_cover(self):
        # A reviewer is entitled to know which inputs the digest leaves out.
        plan = self._runner_plan("203.0.113.10", "synthetic-token-value-aaaaaaaaaaaa")
        directory = Path(tempfile.mkdtemp(prefix="cna-plan-fp-"))
        self.addCleanup(shutil.rmtree, directory, True)
        summary = directory / "summary.md"
        summary.write_text("", encoding="utf-8", newline="\n")
        result = self.run_script(
            json.dumps(plan),
            env={
                "GITHUB_STEP_SUMMARY": str(summary),
                "PLAN_LABEL": "prod/workload",
                "PLAN_NEUTRALISED_VARIABLES": BINDING_NEUTRALISED,
            },
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        published = summary.read_text(encoding="utf-8")
        self.assertIn("deploy_runner_ip", published)
        self.assertIn("github_token", published)
        self.assertNotIn("203.0.113.10", published)


# END: binding the production approval to the plan that is applied (AZURE #126)


# ── Terraform state backend: Entra ID cutover (workflow wf-20261217 R3) ──────
#
# Shared Key on the state account may only be disabled after this run has
# proved that Entra ID reaches the container; new Storage Blob Data Contributor
# grants are container-scoped; no automatic version cleanup is configured; and
# every state `terraform init` consults TFSTATE_USE_AZUREAD_AUTH through the one
# resolver script. Offline only: none of this proves Azure behaviour.

BOOTSTRAP_WORKFLOW = "000-bootstrap-backend.yml"
BACKEND_AUTH_SCRIPT = "scripts/ci/tfstate_backend_auth.sh"
ENTRA_PROBE_SCRIPT = "scripts/ci/tfstate_entra_probe.sh"
QUIET_SCRIPT = "scripts/ci/tfstate_consumers_quiet.sh"
#: Workflows whose jobs `terraform init` the azurerm state backend.
STATE_INIT_WORKFLOWS = (
    BOOTSTRAP_WORKFLOW,
    "210-deploy.yml",
    "350-drift-dev.yml",
    "360-drift-prod.yml",
)
STATE_INIT = re.compile(r"\bterraform\s+init\b[^\n]*\\\n(?:[^\n]*\\\n)*[^\n]*")
CONTAINER_SCOPE = "/blobServices/default/containers/"


def _bootstrap_steps():
    workflow = yaml.safe_load((WORKFLOWS / BOOTSTRAP_WORKFLOW).read_text(encoding="utf-8"))
    return workflow["jobs"]["bootstrap"]["steps"]


def _bootstrap_jobs():
    workflow = yaml.safe_load((WORKFLOWS / BOOTSTRAP_WORKFLOW).read_text(encoding="utf-8"))
    return workflow["jobs"]


def _expr(value):
    return str(value or "").replace(" ", "")


def _step_index(steps, predicate, what):
    for index, step in enumerate(steps):
        if predicate(step):
            return index
    raise AssertionError("%s: no step %s" % (BOOTSTRAP_WORKFLOW, what))


class StateBackendCutoverTests(unittest.TestCase):
    """Fail-closed Shared Key cutover and container-scoped state access."""

    def setUp(self):
        self.steps = _bootstrap_steps()
        self.text = (WORKFLOWS / BOOTSTRAP_WORKFLOW).read_text(encoding="utf-8")

    def test_shared_key_is_disabled_only_after_init_and_the_entra_probe(self):
        steps = self.steps
        jobs = _bootstrap_jobs()
        probe = _step_index(steps, lambda s: s.get("id") == "entra_probe", "with id entra_probe")
        init = _step_index(
            steps,
            lambda s: "terraform init" in (s.get("run") or ""),
            "that runs terraform init",
        )
        self.assertLess(init, probe, "the Entra probe must follow the state init")
        self.assertIn(ENTRA_PROBE_SCRIPT, steps[probe]["run"])
        self.assertFalse(
            [s for s in steps if "--allow-shared-key-access false" in (s.get("run") or "")],
            "Shared Key must not be disabled inside the bootstrap job: the peer "
            "environment has not been proven at that point",
        )
        self.assertEqual(
            _expr(jobs["bootstrap"]["outputs"]["entra_proved"]),
            "${{steps.entra_probe.outputs.proved}}",
        )

        # Exactly one job disables Shared Key, and only after both proofs.
        disabling = [
            name for name, job in jobs.items()
            if any("--allow-shared-key-access false" in (s.get("run") or "") for s in job.get("steps") or [])
        ]
        self.assertEqual(disabling, ["cutover"])
        cutover = jobs["cutover"]
        self.assertEqual(sorted(cutover["needs"]), ["bootstrap", "prove_peer_environment"])
        condition = _expr(cutover.get("if"))
        for required in (
            "inputs.disable_shared_key",
            "needs.bootstrap.outputs.entra_proved=='true'",
            "needs.prove_peer_environment.outputs.cleared=='true'",
        ):
            self.assertIn(required, condition)
        for forbidden in ("always()", "failure()", "cancelled()"):
            self.assertNotIn(forbidden, condition)

        csteps = cutover["steps"]
        quiet = _step_index(csteps, lambda s: s.get("id") == "quiet", "with id quiet")
        disable = _step_index(
            csteps,
            lambda s: "--allow-shared-key-access false" in (s.get("run") or ""),
            "that disables Shared Key",
        )
        self.assertLess(quiet, disable, "the in-flight check must precede the change")
        self.assertIn(QUIET_SCRIPT, csteps[quiet]["run"])
        self.assertEqual(_expr(csteps[disable].get("if")), "${{steps.quiet.outputs.quiet=='true'}}")
        run = csteps[disable]["run"]
        for flag in ('"$ENTRA_PROVED" != "true"', '"$PEER_CLEARED" != "true"'):
            self.assertIn(flag, run)
        env = {k: _expr(v) for k, v in cutover["env"].items()}
        self.assertEqual(env["ENTRA_PROVED"], "${{needs.bootstrap.outputs.entra_proved}}")
        self.assertEqual(env["PEER_CLEARED"], "${{needs.prove_peer_environment.outputs.cleared}}")
        # Shared Key is re-verified, and Entra re-proved, after the change.
        after = [
            s for s in csteps[disable + 1 :]
            if "allowSharedKeyAccess" in (s.get("run") or "")
            and ENTRA_PROBE_SCRIPT in (s.get("run") or "")
        ]
        self.assertTrue(after, "nothing re-verifies the account after disabling Shared Key")

    def test_disable_shared_key_is_an_opt_in_boolean_input(self):
        workflow = yaml.safe_load(self.text)
        # PyYAML reads the bare `on:` key as boolean True.
        inputs = (workflow.get("on") or workflow.get(True))["workflow_dispatch"]["inputs"]
        spec = inputs["disable_shared_key"]
        self.assertEqual(spec["type"], "boolean")
        self.assertIs(spec["default"], False)

    def test_disabling_requires_entra_auth_before_anything_changes(self):
        steps = self.steps
        gate = _step_index(
            steps,
            lambda s: "disable_shared_key=true requires" in (s.get("run") or ""),
            "that refuses disable_shared_key without TFSTATE_USE_AZUREAD_AUTH=true",
        )
        first_change = _step_index(
            steps,
            lambda s: re.search(r"\baz (group|storage account) create\b", s.get("run") or ""),
            "that creates a resource",
        )
        self.assertLess(gate, first_change)

    def test_new_blob_data_grants_are_container_scoped(self):
        run = next(
            s["run"] for s in self.steps
            if "Storage Blob Data Contributor" in (s.get("run") or "")
            and "az role assignment create" in (s.get("run") or "")
        )
        self.assertIn(CONTAINER_SCOPE, run)
        self.assertIn('--scope "$CONTAINER_SCOPE"', run)
        self.assertNotIn('--scope "$STORAGE_ID"', run)

        script = (ROOT / "scripts" / "Initialize-CnaGitHubSecrets.ps1").read_text(encoding="utf-8")
        self.assertIn(CONTAINER_SCOPE, script)
        for block in re.findall(
            r'az role assignment create `\n(?:[^\n]*`\n)*[^\n]*', script
        ):
            if "Storage Blob Data Contributor" in block and "$storageId" in block:
                self.fail(
                    "Initialize-CnaGitHubSecrets.ps1 creates a new account-scope "
                    "Storage Blob Data Contributor grant; new grants are container-scoped"
                )

    def test_bootstrap_reads_no_account_key(self):
        self.assertNotIn("keys list", self.text)
        self.assertNotIn("AZURE_STORAGE_KEY", self.text)
        self.assertIn("az storage container-rm create", self.text)
        self.assertIn("state-backend owner to provision the container", self.text)
        script = (ROOT / "scripts" / "Initialize-CnaGitHubSecrets.ps1").read_text(encoding="utf-8")
        self.assertNotIn("az storage account keys list", script)

    def test_missing_container_permission_has_operator_recovery_instructions(self):
        require_bash(self)
        workflow = yaml.safe_load(self.text)
        step = next(
            item for item in workflow["jobs"]["bootstrap"]["steps"]
            if item.get("name") == "Create blob container"
        )
        script = step["run"].replace("${{ secrets.AZURE_SUBSCRIPTION_ID }}", "sub-synthetic")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            az = path / "az"
            az.write_text(
                '#!/usr/bin/env bash\n'
                'case "$*" in\n'
                '  "storage container-rm exists"*) echo false ;;\n'
                '  "storage container-rm create"*) exit 1 ;;\n'
                '  *) exit 99 ;;\nesac\n',
                encoding="utf-8",
            )
            az.chmod(0o755)
            result = subprocess.run(
                [BASH, "-e", "-c", script],
                capture_output=True,
                text=True,
                timeout=10,
                env={
                    **os.environ,
                    "PATH": f"{path}{os.pathsep}{os.environ['PATH']}",
                    "TFSTATE_CONTAINER": "tfstate",
                    "TFSTATE_STORAGE_ACCOUNT": "stsynthetic",
                    "TFSTATE_RG": "rg-synthetic",
                },
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("environment identity intentionally has no containers/write", result.stdout)
        self.assertIn("state-backend owner to provision the container", result.stdout)

    def test_no_automatic_state_version_cleanup(self):
        # Versioning plus soft-delete (#35); nothing that expires or deletes
        # versions automatically.
        self.assertIn("--enable-versioning true", self.text)
        self.assertIn("--enable-delete-retention true", self.text)
        self.assertIn("--enable-container-delete-retention true", self.text)
        for forbidden in (
            "management-policy",
            "daysAfterCreationGreaterThan",
        ):
            self.assertNotIn(forbidden, self.text)

    def test_every_state_init_consults_the_backend_auth_variable(self):
        for name in STATE_INIT_WORKFLOWS:
            workflow = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
            found = 0
            for job_name, job in workflow["jobs"].items():
                job_env = job.get("env") or {}
                for step in job.get("steps") or []:
                    run = step.get("run") or ""
                    inits = [m for m in STATE_INIT.findall(run) if "-backend-config" in m]
                    if not inits:
                        continue
                    found += len(inits)
                    with self.subTest(workflow=name, job=job_name, step=step.get("name")):
                        env = dict(job_env, **(step.get("env") or {}))
                        self.assertEqual(
                            str(env.get("TFSTATE_USE_AZUREAD_AUTH", "")).replace(" ", ""),
                            "${{vars.TFSTATE_USE_AZUREAD_AUTH}}",
                            "bind the variable through env:, never inline in run:",
                        )
                        self.assertIn(BACKEND_AUTH_SCRIPT, run)
                        for init in inits:
                            self.assertIn('"${TFSTATE_BACKEND_AUTH_ARGS[@]}"', init)
                            self.assertNotIn("use_oidc=true", init)
            self.assertTrue(found, "%s: no state terraform init found" % name)


class StateBackendAuthResolverTests(unittest.TestCase):
    """scripts/ci/tfstate_backend_auth.sh fails closed on anything but true/false."""

    def resolve(self, value):
        require_bash(self)
        env = {k: v for k, v in os.environ.items() if k != "TFSTATE_USE_AZUREAD_AUTH"}
        if value is not None:
            env["TFSTATE_USE_AZUREAD_AUTH"] = value
        script = (ROOT / BACKEND_AUTH_SCRIPT).as_posix()
        return subprocess.run(
            [BASH, "-c", '. "$1"; printf "%s|" "$TFSTATE_BACKEND_AUTH_MODE" "${TFSTATE_BACKEND_AUTH_ARGS[@]}"', "_", script],
            capture_output=True, text=True, env=env, timeout=30,
        )

    def test_unset_and_false_keep_the_legacy_shared_key_init(self):
        for value in (None, "", "false"):
            with self.subTest(value=value):
                result = self.resolve(value)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(result.stdout, "shared-key|-backend-config=use_oidc=true|")

    def test_true_adds_entra_id_auth(self):
        result = self.resolve("true")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            result.stdout,
            "entra-id|-backend-config=use_oidc=true|-backend-config=use_azuread_auth=true|",
        )

    def test_anything_else_fails_closed(self):
        for value in ("True", "TRUE", "yes", "1", " true", "false "):
            with self.subTest(value=value):
                result = self.resolve(value)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("::error::", result.stdout)
                self.assertNotIn("use_oidc", result.stdout)



class StateBackendCutoverGuardTests(unittest.TestCase):
    """Review fold-in: effective-grant idempotency, the configured-backend gate,
    and no step in 000 that can run past a failure."""

    def setUp(self):
        self.steps = _bootstrap_steps()

    def test_grant_step_accepts_any_effective_grant_and_fails_loudly(self):
        run = next(
            s["run"] for s in self.steps
            if "Storage Blob Data Contributor" in (s.get("run") or "")
            and "az role assignment create" in (s.get("run") or "")
        )
        listing = run[run.index("az role assignment list"):run.index("az role assignment create")]
        # An account/RG/subscription grant must count, or an identity that
        # cannot assign roles breaks on every run (it did, at HEAD semantics).
        self.assertIn("--include-inherited", listing)
        self.assertIn('--scope "$CONTAINER_SCOPE"', listing)
        create = run[run.index("az role assignment create"):]
        self.assertIn("if ! az role assignment create", run)
        self.assertIn("::error::", create)
        self.assertIn("Initialize-CnaGitHubSecrets.ps1", create)
        self.assertIn("exit 1", create)

    def test_cutover_gate_compares_inputs_with_the_configured_backend(self):
        steps = self.steps
        gate = _step_index(
            steps,
            lambda s: "VAR_TFSTATE_STORAGE_ACCOUNT" in (s.get("env") or {}),
            "that gates disable_shared_key on the TFSTATE_* variables",
        )
        step = steps[gate]
        self.assertIn("inputs.disable_shared_key", str(step.get("if", "")))
        env = {k: str(v).replace(" ", "") for k, v in step["env"].items()}
        for name in ("TFSTATE_RESOURCE_GROUP", "TFSTATE_STORAGE_ACCOUNT", "TFSTATE_CONTAINER"):
            self.assertEqual(env.get("VAR_" + name), "${{vars.%s}}" % name)
        run = step["run"]
        for left, right in (
            ("$TFSTATE_RG", "$VAR_TFSTATE_RESOURCE_GROUP"),
            ("$TFSTATE_STORAGE_ACCOUNT", "$VAR_TFSTATE_STORAGE_ACCOUNT"),
            ("$TFSTATE_CONTAINER", "$VAR_TFSTATE_CONTAINER"),
        ):
            self.assertIn('"%s" != "%s"' % (left, right), run)
        self.assertIn("az storage account show", run)
        login = _step_index(steps, lambda s: str(s.get("uses", "")).startswith("azure/login@"), "that logs in")
        first_change = _step_index(
            steps,
            lambda s: re.search(r"\baz (group|storage account) create\b", s.get("run") or ""),
            "that creates a resource",
        )
        self.assertLess(login, gate)
        self.assertLess(gate, first_change)

    def test_no_step_runs_past_a_failure(self):
        for job_name, job in _bootstrap_jobs().items():
            self.assertNotIn("continue-on-error", job)
            for step in job.get("steps") or []:
                with self.subTest(job=job_name, step=step.get("name")):
                    self.assertNotIn("continue-on-error", step)
                    condition = str(step.get("if", ""))
                    for forbidden in ("always()", "failure()", "cancelled()"):
                        self.assertNotIn(forbidden, condition)


STUB_AZ = """#!/usr/bin/env bash
echo "$*" >> "$STUB_LOG"
sub="$3"
file=""
name=""
while [ $# -gt 0 ]; do
  case "$1" in
    --file) file="$2"; shift ;;
    --name) name="$2"; shift ;;
  esac
  shift
done
counter="$STUB_STORE/.count-$sub"
n=$(( $(cat "$counter" 2>/dev/null || echo 0) + 1 ))
echo "$n" > "$counter"
case "$sub" in
  upload)
    case "$STUB_MODE" in
      upload_partial) cp "$file" "$STUB_STORE/$name"; echo "connection reset mid-upload" >&2; exit 1 ;;
      upload_fails|denied) echo "AuthorizationPermissionMismatch" >&2; exit 1 ;;
    esac
    cp "$file" "$STUB_STORE/$name" ;;
  download)
    if [ "$STUB_MODE" = mismatch ]; then printf 'not-the-probe' > "$file"; else cp "$STUB_STORE/$name" "$file"; fi ;;
  delete)
    if [ "$STUB_MODE" = delete_fails ] || [ "$STUB_MODE" = denied ] || { [ "$STUB_MODE" = delete_fails_once ] && [ "$n" = 1 ]; }; then
      echo "AuthorizationPermissionMismatch on delete" >&2; exit 1
    fi
    if [ ! -e "$STUB_STORE/$name" ]; then echo "BlobNotFound" >&2; exit 1; fi
    rm -f "$STUB_STORE/$name" ;;
  exists)
    if [ "$STUB_MODE" = denied ]; then echo "AuthorizationPermissionMismatch on exists" >&2; exit 1; fi
    if [ -e "$STUB_STORE/$name" ]; then echo true; else echo false; fi ;;
  *) exit 2 ;;
esac
"""


def _run_with_stub(stub_name, stub_body, script, env_extra, timeout=60):
    """Run a repository script with one stub command first on PATH."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        stub_dir = tmp_path / "bin"
        store = tmp_path / "store"
        stub_dir.mkdir()
        store.mkdir()
        stub = stub_dir / stub_name
        stub.write_text(stub_body, encoding="utf-8", newline="\n")
        stub.chmod(0o755)
        log = tmp_path / "stub.log"
        env = dict(
            os.environ,
            RUNNER_TEMP=tmp_path.as_posix(),
            STUB_LOG=log.as_posix(),
            STUB_STORE=store.as_posix(),
        )
        env.update({k: (v(tmp_path) if callable(v) else v) for k, v in env_extra.items()})
        result = subprocess.run(
            [
                BASH,
                "-c",
                'd=$(cygpath -u "$1" 2>/dev/null || printf %s "$1"); PATH="$d:$PATH"; exec bash "$2"',
                "_",
                stub_dir.as_posix(),
                (ROOT / script).as_posix(),
            ],
            capture_output=True, text=True, env=env, timeout=timeout,
        )
        calls = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
        leftover = sorted(p.name for p in store.iterdir() if not p.name.startswith("."))
    return result, calls, leftover


class EntraProbeBehaviourTests(unittest.TestCase):
    """Run scripts/ci/tfstate_entra_probe.sh against a stub `az` on PATH."""

    def probe(self, mode):
        require_bash(self)
        return _run_with_stub(
            "az",
            STUB_AZ,
            ENTRA_PROBE_SCRIPT,
            {
                "TFSTATE_STORAGE_ACCOUNT": "stubaccount",
                "TFSTATE_CONTAINER": "tfstate",
                "PROBE_ATTEMPTS": "2",
                "PROBE_INTERVAL_SECONDS": "1",
                "STUB_MODE": mode,
            },
        )

    @staticmethod
    def verbs(calls):
        return [c.split()[2] for c in calls]

    def test_round_trip_succeeds(self):
        result, calls, leftover = self.probe("ok")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.verbs(calls), ["upload", "download", "delete"])
        self.assertTrue(all("--auth-mode login" in c for c in calls))
        self.assertEqual(leftover, [])

    def test_mismatch_fails_and_cleans_up_each_attempt(self):
        result, calls, leftover = self.probe("mismatch")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("::error::", result.stdout)
        self.assertEqual(
            self.verbs(calls),
            ["upload", "download", "delete"] * 2,
            "a failed attempt after a successful upload must try to delete the probe blob",
        )
        self.assertEqual(leftover, [])

    def test_each_attempt_uses_its_own_blob(self):
        _, calls, _ = self.probe("mismatch")
        uploads = [c for c in calls if c.split()[2] == "upload"]
        names = [re.search(r"--name (\S+)", c).group(1) for c in uploads]
        self.assertEqual(len(set(names)), 2, names)

    def test_partial_upload_is_cleaned_up(self):
        # The upload call failed, but the blob was created: it must not be left.
        result, calls, leftover = self.probe("upload_partial")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(self.verbs(calls), ["upload", "delete"] * 2)
        self.assertEqual(leftover, [])
        self.assertNotIn("::warning::", result.stdout)

    def test_failed_upload_with_nothing_to_remove_is_not_a_cleanup_error(self):
        result, calls, leftover = self.probe("upload_fails")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(self.verbs(calls), ["upload", "delete", "exists"] * 2)
        self.assertEqual(leftover, [])
        self.assertNotIn("::warning::", result.stdout)
        self.assertNotIn("could not be removed", result.stdout)
        self.assertIn("CNA Terraform State Data Operator", result.stdout)
        self.assertNotIn("Storage Blob Data Contributor", result.stdout)

    def test_persistent_cleanup_failure_is_surfaced_and_fails(self):
        result, calls, leftover = self.probe("delete_fails")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(
            self.verbs(calls),
            ["upload", "download", "delete", "exists"] * 2 + ["delete", "exists"] * 2,
        )
        self.assertEqual(len(leftover), 2)
        self.assertIn("::warning::Could not remove probe blob", result.stdout)
        self.assertIn("AuthorizationPermissionMismatch on delete", result.stdout)
        error = [line for line in result.stdout.splitlines() if "could not be removed" in line]
        self.assertTrue(error and error[0].startswith("::error::"), result.stdout)
        for blob in leftover:
            self.assertIn(blob, error[0])

    def test_an_unreadable_existence_check_is_surfaced_not_swallowed(self):
        # No data role at all: upload, delete and exists all return 403.
        result, calls, leftover = self.probe("denied")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(
            self.verbs(calls),
            ["upload", "delete", "exists"] * 2 + ["delete", "exists"] * 2,
        )
        self.assertEqual(leftover, [])
        warnings = [line for line in result.stdout.splitlines() if line.startswith("::warning::")]
        self.assertEqual(len(warnings), 4, result.stdout)
        for line in warnings:
            self.assertIn("AuthorizationPermissionMismatch on delete", line)
            self.assertIn("AuthorizationPermissionMismatch on exists", line)
        self.assertIn("may remain", result.stdout)

    def test_transient_cleanup_failure_is_swept_before_success(self):
        result, calls, leftover = self.probe("delete_fails_once")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            self.verbs(calls),
            ["upload", "download", "delete", "exists", "upload", "download", "delete", "delete"],
        )
        self.assertEqual(leftover, [])
        self.assertIn("::warning::", result.stdout)


class PeerEnvironmentProofTests(unittest.TestCase):
    """Shared Key is account-wide: the other environment is proven too."""

    def setUp(self):
        self.job = _bootstrap_jobs()["prove_peer_environment"]

    def test_runs_under_the_other_environment_after_this_ones_proof(self):
        job = self.job
        self.assertEqual(job["needs"], "bootstrap")
        self.assertEqual(
            _expr(job["environment"]),
            "${{inputs.environment=='prod'&&'dev'||'hub'}}",
        )
        condition = _expr(job["if"])
        self.assertIn("inputs.disable_shared_key", condition)
        self.assertIn("needs.bootstrap.outputs.entra_proved=='true'", condition)
        self.assertEqual(_expr(job["outputs"]["cleared"]), "${{steps.cleared.outputs.cleared}}")

    def test_reads_the_peer_environments_own_variables(self):
        env = {k: _expr(v) for k, v in self.job["env"].items()}
        self.assertEqual(env["PEER_TFSTATE_STORAGE_ACCOUNT"], "${{vars.TFSTATE_STORAGE_ACCOUNT}}")
        self.assertEqual(env["PEER_TFSTATE_CONTAINER"], "${{vars.TFSTATE_CONTAINER}}")
        self.assertEqual(env["TFSTATE_USE_AZUREAD_AUTH"], "${{vars.TFSTATE_USE_AZUREAD_AUTH}}")
        self.assertEqual(env["TARGET_STORAGE_ACCOUNT"], "${{inputs.tfstate_storage_account}}")

    def test_a_sharing_peer_must_be_on_entra_and_pass_the_probe(self):
        steps = self.job["steps"]
        share = steps[_step_index(steps, lambda s: s.get("id") == "share", "with id share")]["run"]
        self.assertIn(BACKEND_AUTH_SCRIPT, share)
        self.assertIn('"$TFSTATE_BACKEND_AUTH_MODE" != "entra-id"', share)
        self.assertIn('"$PEER_TFSTATE_STORAGE_ACCOUNT" != "$TARGET_STORAGE_ACCOUNT"', share)
        probe = _step_index(steps, lambda s: ENTRA_PROBE_SCRIPT in (s.get("run") or ""), "that runs the probe")
        login = _step_index(steps, lambda s: str(s.get("uses", "")).startswith("azure/login@"), "that logs in")
        cleared = _step_index(steps, lambda s: s.get("id") == "cleared", "with id cleared")
        self.assertLess(login, probe)
        self.assertLess(probe, cleared, "cleared must be recorded only after the probe")
        for index in (login, probe):
            self.assertEqual(_expr(steps[index].get("if")), "${{steps.share.outputs.shares=='true'}}")
        self.assertNotIn("if", steps[cleared], "an unconditional final step runs only if every earlier step passed")
        self.assertIn('TFSTATE_CONTAINER="$PEER_TFSTATE_CONTAINER"', steps[probe]["run"])


class BootstrapCutoverSubscriptionIsolationTests(unittest.TestCase):
    DEV = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    PROD = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    GUARD = "Verify dev/prod subscription isolation before Azure login"

    def test_each_job_checks_its_own_environment_before_login(self):
        jobs = _bootstrap_jobs()
        for name, environment, next_step in (
            ("prove_peer_environment", "${{ inputs.environment == 'prod' && 'dev' || 'prod' }}",
             "Decide whether the peer environment shares the state account"),
            ("cutover", "${{ inputs.environment }}", "Refuse proofs from an earlier run attempt"),
        ):
            with self.subTest(job=name):
                steps = jobs[name]["steps"]
                guards = [(i, s) for i, s in enumerate(steps) if s.get("name") == self.GUARD]
                self.assertEqual(len(guards), 1)
                index, guard = guards[0]
                checkout = _step_index(steps, lambda s: str(s.get("uses", "")).startswith("actions/checkout@"), "checkout")
                login = _step_index(steps, lambda s: str(s.get("uses", "")).startswith("azure/login@"), "login")
                following = _step_index(steps, lambda s: s.get("name") == next_step, next_step)
                self.assertNotIn("if", steps[checkout])
                self.assertLess(checkout, index)
                self.assertLess(index, login)
                self.assertEqual(guard["env"], {
                    "ENVIRONMENT": environment,
                    "TARGET_SUBSCRIPTION_ID": "${{ secrets.AZURE_SUBSCRIPTION_ID }}",
                    "CNA_AZURE_SUBSCRIPTION_ID_DEV": "${{ vars.CNA_AZURE_SUBSCRIPTION_ID_DEV }}",
                    "CNA_AZURE_SUBSCRIPTION_ID_PROD": "${{ vars.CNA_AZURE_SUBSCRIPTION_ID_PROD }}",
                })
                self.assertEqual(steps[login]["with"]["subscription-id"], guard["env"]["TARGET_SUBSCRIPTION_ID"])
                self.assertIn("source scripts/ci/assert_distinct_azure_subscriptions.sh", guard["run"])
                self.assertIn(
                    'assert_distinct_azure_subscriptions \\\n'
                    '  "$ENVIRONMENT" "$TARGET_SUBSCRIPTION_ID" \\\n'
                    '  "$CNA_AZURE_SUBSCRIPTION_ID_DEV" "$CNA_AZURE_SUBSCRIPTION_ID_PROD"',
                    guard["run"],
                )
                if name == "prove_peer_environment":
                    self.assertLess(following, index)
                    self.assertEqual(_expr(guard["if"]), "${{steps.share.outputs.shares=='true'}}")
                    self.assertEqual(_expr(guard["if"]), _expr(steps[login]["if"]))
                    cleared = _step_index(steps, lambda s: s.get("id") == "cleared", "cleared")
                    self.assertLess(index, cleared)
                    self.assertNotIn("if", steps[cleared])
                else:
                    self.assertNotIn("if", guard)
                    self.assertLess(index, following)

    def test_peer_share_decision_selects_guard_and_login_only_for_sharing_peer(self):
        require_bash(self)
        steps = _bootstrap_jobs()["prove_peer_environment"]["steps"]
        share = next(s for s in steps if s.get("id") == "share")
        for account, expected in (("", "false"), ("otheraccount", "false"), ("targetaccount", "true")):
            with self.subTest(account=account):
                result = subprocess.run(
                    [BASH, "-e", "-c", share["run"]],
                    cwd=ROOT, capture_output=True, text=True, timeout=10,
                    env={**os.environ, "GITHUB_WORKSPACE": str(ROOT), "GITHUB_OUTPUT": "/dev/stdout",
                         "PEER_ENVIRONMENT": "hub", "TARGET_STORAGE_ACCOUNT": "targetaccount",
                         "PEER_TFSTATE_STORAGE_ACCOUNT": account, "PEER_TFSTATE_CONTAINER": "tfstate",
                         "TFSTATE_USE_AZUREAD_AUTH": "true"},
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(f"shares={expected}", result.stdout)

    def test_guards_fail_closed_for_invalid_registries_and_wrong_targets(self):
        require_bash(self)
        for name in ("prove_peer_environment", "cutover"):
            guard = next(s for s in _bootstrap_jobs()[name]["steps"] if s.get("name") == self.GUARD)
            for environment, target, dev, prod, success in (
                ("dev", self.DEV, self.DEV, self.PROD, True),
                ("prod", self.PROD.upper(), self.DEV, self.PROD, True),
                ("dev", self.PROD, self.DEV, self.PROD, False),
                ("prod", self.DEV, self.DEV, self.PROD, False),
                ("prod", self.PROD, "", self.PROD, False),
                ("dev", self.DEV, self.DEV, self.DEV, False),
                ("dev", self.DEV, self.DEV, self.DEV.upper(), False),
                ("dev", "00000000-0000-0000-0000-000000000000", self.DEV, self.PROD, False),
            ):
                with self.subTest(job=name, environment=environment, target=target, dev=dev, prod=prod):
                    result = subprocess.run(
                        [BASH, "-e", "-c", guard["run"]],
                        cwd=ROOT, capture_output=True, text=True, timeout=10,
                        env={**os.environ, "ENVIRONMENT": environment, "TARGET_SUBSCRIPTION_ID": target,
                             "CNA_AZURE_SUBSCRIPTION_ID_DEV": dev, "CNA_AZURE_SUBSCRIPTION_ID_PROD": prod},
                    )
                    self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)


class StateConsumersQuietTests(unittest.TestCase):
    """The cutover refuses while another state-consuming run is active."""

    def script_list(self):
        text = (ROOT / QUIET_SCRIPT).read_text(encoding="utf-8")
        block = re.search(r"STATE_CONSUMER_WORKFLOWS=\(\n(.*?)\n\)", text, re.S).group(1)
        return sorted(re.findall(r'"\.github/workflows/([^"]+)"', block))

    @staticmethod
    def derived_consumers():
        consumers, callers = set(), {}
        for path in sorted(WORKFLOWS.glob("*.yml")):
            workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
            for job in (workflow.get("jobs") or {}).values():
                uses = str(job.get("uses") or "")
                if uses.startswith("./.github/workflows/"):
                    callers.setdefault(uses.rsplit("/", 1)[-1], set()).add(path.name)
                steps = job.get("steps") or []
                text = "\n".join(
                    [str(s.get("run") or "") for s in steps]
                    + [str(k) for s in steps for k in (s.get("env") or {})]
                    + [str(k) for k in (job.get("env") or {})]
                    + [str(k) for k in (workflow.get("env") or {})]
                )
                if (
                    "tfstate_backend_auth.sh" in text
                    or re.search(
                        r"^\s*(?:if\s+)?!?\s*terraform(?:\s+-chdir=\S+)?\s+init\b(?![^\n]*-backend=false)",
                        text,
                        re.M,
                    )
                    or ("az storage blob" in text and "TFSTATE_STORAGE_ACCOUNT" in text)
                ):
                    consumers.add(path.name)
        pending = list(consumers)
        while pending:
            for caller in callers.get(pending.pop(), ()):
                if caller not in consumers:
                    consumers.add(caller)
                    pending.append(caller)
        return sorted(consumers)

    def test_consumer_list_matches_the_tree(self):
        derived = self.derived_consumers()
        self.assertIn("210-deploy.yml", derived)
        self.assertIn("230-image-update.yml", derived, "a caller of 210 runs under its own path")
        self.assertEqual(self.script_list(), derived)

    def test_cutover_job_has_least_privilege_and_uses_the_check(self):
        cutover = _bootstrap_jobs()["cutover"]
        self.assertEqual(
            cutover["permissions"],
            {"id-token": "write", "contents": "read", "actions": "read"},
        )
        quiet = next(s for s in cutover["steps"] if s.get("id") == "quiet")
        self.assertEqual(_expr(quiet["env"]["GH_TOKEN"]), "${{github.token}}")

    def test_cutover_refuses_proofs_from_an_earlier_run_attempt(self):
        # "Re-run failed jobs" reuses the earlier attempt's job outputs.
        jobs = _bootstrap_jobs()
        for name in ("bootstrap", "prove_peer_environment"):
            self.assertEqual(_expr(jobs[name]["outputs"]["proof_attempt"]), "${{github.run_attempt}}", name)
        cutover = jobs["cutover"]
        env = {k: _expr(v) for k, v in cutover["env"].items()}
        self.assertEqual(env["BOOTSTRAP_PROOF_ATTEMPT"], "${{needs.bootstrap.outputs.proof_attempt}}")
        self.assertEqual(env["PEER_PROOF_ATTEMPT"], "${{needs.prove_peer_environment.outputs.proof_attempt}}")
        steps = cutover["steps"]
        check = _step_index(
            steps,
            lambda s: '"$PEER_PROOF_ATTEMPT" != "$GITHUB_RUN_ATTEMPT"' in (s.get("run") or "")
            and "disable_shared_key" != s.get("id"),
            "that compares the proof attempts",
        )
        login = _step_index(steps, lambda s: str(s.get("uses", "")).startswith("azure/login@"), "that logs in")
        self.assertLess(check, login, "a stale proof must be refused before any Azure call")
        disable = steps[_step_index(steps, lambda s: s.get("id") == "disable_shared_key", "that disables")]["run"]
        self.assertIn('"$BOOTSTRAP_PROOF_ATTEMPT" != "$GITHUB_RUN_ATTEMPT"', disable)
        self.assertIn('"$PEER_PROOF_ATTEMPT" != "$GITHUB_RUN_ATTEMPT"', disable)

    STUB_GH = """#!/usr/bin/env bash
echo "$*" >> "$STUB_LOG"
if [ "${STUB_GH_FAIL:-}" = 1 ]; then echo "HTTP 403: Resource not accessible" >&2; exit 1; fi
status=""
for a in "$@"; do case "$a" in status=*) status="${a#status=}" ;; esac; done
while IFS='|' read -r s id path url; do
  if [ "$s" = "$status" ]; then printf '%s\\t%s\\t%s\\t%s\\n' "$id" "$path" "$s" "$url"; fi
done < "$STUB_RUNS"
exit 0
"""

    def quiet(self, runs, fail=False):
        require_bash(self)

        def runs_file(tmp_path):
            target = tmp_path / "runs.txt"
            target.write_text("".join(line + "\n" for line in runs), encoding="utf-8", newline="\n")
            return target.as_posix()

        return _run_with_stub(
            "gh",
            self.STUB_GH,
            QUIET_SCRIPT,
            {
                "GH_TOKEN": "stub",
                "GITHUB_REPOSITORY": "owner/repo",
                "GITHUB_RUN_ID": "100",
                "STUB_GH_FAIL": "1" if fail else "0",
                "STUB_RUNS": runs_file,
            },
        )

    def test_passes_when_only_this_run_and_non_consumers_are_active(self):
        result, calls, _ = self.quiet([
            "in_progress|100|.github/workflows/000-bootstrap-backend.yml|u100",
            "in_progress|101|.github/workflows/300-validate.yml|u101",
        ])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("No other state-consuming run", result.stdout)
        order = ["requested", "pending", "queued", "waiting", "in_progress"]
        queried = [re.search(r"status=(\w+)", c).group(1) for c in calls]
        self.assertEqual(queried, order * 2, "both sweeps, in lifecycle order")

    def test_refuses_while_another_consumer_is_active(self):
        result, _, _ = self.quiet([
            "waiting|200|.github/workflows/360-drift-prod.yml|u200",
            "queued|201|.github/workflows/210-deploy.yml@refs/heads/main|u201",
        ])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("::error::Refusing to disable Shared Key", result.stdout)
        self.assertIn("u200", result.stdout)
        self.assertIn("u201", result.stdout)

    def test_an_unreadable_run_list_fails_closed(self):
        result, _, _ = self.quiet([], fail=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("No other state-consuming run", result.stdout)


#: AZURE #132 / AWS #171. The approval-gate digest algorithm is duplicated in
#: the AWS appliance, and the two copies are not whole-file identical (each
#: docstring argues from its own inputs), so `sibling_shared_files.py` cannot
#: hold the script. What both copies must agree on is behaviour, so the guard
#: pins behaviour: a corpus of plans and the digest each must produce. The
#: corpus is byte-identical in both repositories and is a manifest row, so
#: an unrecorded edit to either copy fails its offline guard.
FINGERPRINT_VECTORS = Path(__file__).resolve().parent / "plan_fingerprint_vectors.json"
#: The revisions whose two copies were both run over the current corpus and
#: agreed. Provenance for a reviewer, not something this test can re-check
#: offline. The first twenty vectors also agreed at Azure 3441e7e / AWS 56a4f8f.
FINGERPRINT_VECTORS_AGREED_AT = {
    "Work-Cloud_Network_Azure_Appliance": "cb4948d",
    "Work-Cloud_Network_AWS_Appliance": "edf3a05",
}
FINGERPRINT_SENTINEL = "raises:SentinelCollision"

#: (description, source text, replacement). Each is a real way the algorithm
#: could drift, and the corpus must notice every one of them; otherwise it is a
#: corpus that agrees with anything. Each `source text` must occur exactly once
#: in plan_fingerprint.py, so an edit there that moves one fails loudly here.
FINGERPRINT_MUTATIONS = (
    ("substring threshold raised", "\nMIN_NEUTRALISED_LENGTH = 7\n", "\nMIN_NEUTRALISED_LENGTH = 8\n"),
    ("substring threshold lowered", "\nMIN_NEUTRALISED_LENGTH = 7\n", "\nMIN_NEUTRALISED_LENGTH = 6\n"),
    ("token format changed", 'return f"<neutralised:{name}>"', 'return f"<folded:{name}>"'),
    (
        "deposed value no longer hashed",
        "record = {field: entry.get(field) for field in RESOURCE_FIELDS}",
        'record = {field: None if field == "deposed" else entry.get(field)'
        " for field in RESOURCE_FIELDS}",
    ),
    ("import target no longer hashed", '    "importing",\n', ""),
    (
        "no-op resources hashed",
        'if list(change.get("actions") or []) == ["no-op"]:\n            continue',
        "pass",
    ),
    (
        "no-op outputs hashed",
        'if list(change.get("actions") or []) != ["no-op"]',
        "",
    ),
    (
        "replacement order ignored",
        "replacements.sort(key=lambda pair: len(pair[0]), reverse=True)",
        "replacements.sort(key=lambda pair: len(pair[0]))",
    ),
    (
        "mapping keys rewritten",
        "return {key: _substitute(item, replacements) for key, item in node.items()}",
        "return {_substitute(key, replacements): _substitute(item, replacements)"
        " for key, item in node.items()}",
    ),
    (
        "sentinel keys not checked",
        "_contains_token(key, tokens) or _contains_token(item, tokens)",
        "_contains_token(item, tokens)",
    ),
    (
        "sentinel refusal removed",
        "    if _contains_token(change_set, tokens):\n        raise",
        "    if False:\n        raise",
    ),
    ("non-ASCII escaped", "ensure_ascii=False", "ensure_ascii=True"),
    ("variables not hashed", '"variables": plan.get("variables") or {},', '"variables": {},'),
    ("graph order hashed", "resources.sort(key=", "sorted(resources, key="),
    (
        "deposed no longer orders a replace",
        'resources.sort(key=lambda record: (str(record["address"]), str(record["deposed"])))',
        'resources.sort(key=lambda record: str(record["address"]))',
    ),
    (
        "only the first folded name is checked for a sentinel",
        "tokens = [_token(name) for name in names]",
        "tokens = [_token(name) for name in names[:1]]",
    ),
)


def _fingerprint_vectors():
    return json.loads(FINGERPRINT_VECTORS.read_text(encoding="utf-8"))["vectors"]


def _fingerprint_outcome(module, vector, any_error=False):
    try:
        return module.fingerprint(vector["plan"], vector["names"]).replace("-", "")
    except module.SentinelCollision:
        return FINGERPRINT_SENTINEL
    except Exception as error:
        # Only a mutant may crash: a crash is a different outcome, so drift.
        if not any_error:
            raise
        return "raises:%s" % type(error).__name__


class PlanFingerprintVectorTests(unittest.TestCase):
    """The approval-gate digest still computes the agreed values (AZURE #132).

    Proves: this repository's `plan_fingerprint.fingerprint` produces, for
    every plan in `plan_fingerprint_vectors.json`, the digest both appliances'
    copies produced when the corpus was recorded -- and that the corpus is
    sharp enough to notice each drift in `FINGERPRINT_MUTATIONS`.

    Does NOT prove: that the AWS copy still agrees today (nothing offline can
    read it; that copy needs the same file and test), agreement on plans
    outside the corpus, or anything about `main()`, the summary table or the
    docstrings, which differ between the appliances by design.
    """

    def test_every_vector_produces_its_recorded_outcome(self):
        module = _plan_fingerprint_module()
        for vector in _fingerprint_vectors():
            with self.subTest(vector=vector["id"]):
                self.assertEqual(
                    _fingerprint_outcome(module, vector),
                    vector["expect"].replace("-", ""),
                    "the approval-gate digest changed for %r. That is a change "
                    "to an algorithm the AWS appliance duplicates: change both "
                    "copies and both vector files together, never re-record "
                    "one side (AZURE #132)." % vector["id"],
                )

    def test_the_corpus_states_its_equivalences_and_nothing_else_collides(self):
        vectors = {vector["id"]: vector for vector in _fingerprint_vectors()}
        self.assertEqual(len(vectors), len(_fingerprint_vectors()), "duplicate vector id")
        outcomes = {}
        for vector_id, vector in vectors.items():
            # Dash grouping is presentation, not part of a digest.
            expect = vector["expect"].replace("-", "")
            if "same_as" in vector:
                self.assertEqual(expect, vectors[vector["same_as"]]["expect"].replace("-", ""))
            elif expect != FINGERPRINT_SENTINEL:
                self.assertNotIn(expect, outcomes, (vector_id, outcomes))
                outcomes[expect] = vector_id
        self.assertTrue(any(v["expect"] == FINGERPRINT_SENTINEL for v in vectors.values()))
        self.assertTrue(any(v["names"] for v in vectors.values()))

    def test_the_corpus_notices_every_listed_drift(self):
        source = (ROOT / BINDING_FINGERPRINT_SCRIPT).read_text(encoding="utf-8")
        source = source.replace("\r\n", "\n")
        vectors = _fingerprint_vectors()
        with tempfile.TemporaryDirectory() as scratch:
            for index, (label, original, replacement) in enumerate(FINGERPRINT_MUTATIONS):
                with self.subTest(mutation=label):
                    self.assertEqual(source.count(original), 1, original)
                    mutant = Path(scratch) / ("plan_fingerprint_mutant_%d.py" % index)
                    mutant.write_text(source.replace(original, replacement), encoding="utf-8")
                    spec = importlib.util.spec_from_file_location(mutant.stem, mutant)
                    module = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(module)
                    caught = {}
                    for vector in vectors:
                        outcome = _fingerprint_outcome(module, vector, any_error=True)
                        if outcome != vector["expect"].replace("-", ""):
                            caught[vector["id"]] = outcome
                    self.assertTrue(caught, "no vector notices: %s" % label)
                    # A mutant that only crashes proves the crash, not the corpus.
                    self.assertTrue(
                        any(
                            outcome.startswith("sha256:") or outcome == FINGERPRINT_SENTINEL
                            for outcome in caught.values()
                        ),
                        "%s is noticed only by crashing: %s" % (label, caught),
                    )


# ---------------------------------------------------------------------------
# Rollback schema floor (AZURE #127, CORE #166). Core migration 20261213000017
# dropped three Account columns, so every image built before core cf4d389
# fails every sign-in. scripts/ci/check_rollback_schema_floor.py refuses such
# an image; these tests pin that every image-deploying route (210 in both
# modes, 220) still runs it,
# before anything is deployed, with a token that can only read the core.
# The script's own behaviour is tested by test_check_rollback_schema_floor.py.
# ---------------------------------------------------------------------------
SCHEMA_FLOOR_SCRIPT = "scripts/ci/check_rollback_schema_floor.py"


def _step_index(steps, predicate, what):
    for index, step in enumerate(steps):
        if predicate(step):
            return index
    raise AssertionError(f"no step {what}")


class RollbackSchemaFloorWiringTests(unittest.TestCase):
    def load(self, name):
        return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))

    def assert_floor_checked(self, steps, before, condition):
        """The check runs, under `condition`, with a core-scoped read-only token, before step `before`."""
        check = _step_index(steps, lambda s: SCHEMA_FLOOR_SCRIPT in str(s.get("run", "")), "running the floor check")
        self.assertEqual(steps[check].get("if"), condition)
        self.assertNotIn("continue-on-error", steps[check], "a guard that may fail open is not a guard")
        token_ref = str(steps[check].get("env", {}).get("GH_TOKEN", ""))
        match = re.fullmatch(r"\$\{\{\s*steps\.([\w-]+)\.outputs\.token\s*\}\}", token_ref)
        self.assertIsNotNone(match, f"GH_TOKEN must come from an App token step, not {token_ref!r}")
        token = _step_index(steps, lambda s: s.get("id") == match.group(1), f"with id {match.group(1)}")
        self.assertLess(token, check)
        self.assertTrue(str(steps[token].get("uses", "")).startswith(APP_TOKEN_ACTION))
        self.assertEqual(steps[token].get("if"), condition)
        granted = {k: str(v) for k, v in steps[token]["with"].items() if k.startswith("permission-")}
        self.assertEqual(granted, {"permission-contents": "read"})
        self.assertEqual(steps[token]["with"]["owner"], "${{ vars.CORE_OWNER }}")
        self.assertEqual(steps[token]["with"]["repositories"], "${{ vars.CORE_REPO }}")
        self.assertLess(check, before, "the floor check must run before anything is deployed")
        return steps[check]

    def test_210_refuses_an_image_below_a_floor_in_every_mode_before_the_plan(self):
        workflow = self.load(DEPLOY_WORKFLOW)
        steps = workflow["jobs"]["policy-gates"]["steps"]
        resolved = _step_index(
            steps, lambda s: s.get("name") == RollbackDecisionPathTests.POLICY_STEP, "resolving the images"
        )
        # The policy-gates job has no plan; the plan job `needs` it, so a
        # refusal here means no plan runs. Before its own `terraform init` too.
        self.assertEqual(workflow["jobs"]["plan"]["needs"], "policy-gates")
        init = _step_index(steps, lambda s: s.get("name") == "Terraform init", "named Terraform init")
        # No condition at all: a release with a hand-typed pre-floor reference
        # breaks sign-in exactly as a rollback does (review of AZURE #127).
        check = self.assert_floor_checked(steps, init, None)
        self.assertLess(resolved, steps.index(check), "the check must read the settled EFFECTIVE_* references")
        # The script takes bare references and reads each role from the tag
        # (AWS #168 contract, shared bytes); a leading role word would be read
        # as a reference and refuse every deploy.
        for role in ("api", "web", "migrator"):
            self.assertIn(f'"$EFFECTIVE_{role.upper()}_IMAGE"', check["run"])
            self.assertNotRegex(check["run"], rf'\b{role}\s+"\$EFFECTIVE_')
        # Everything the check depends on must run in every mode as well.
        python = _step_index(
            steps, lambda s: str(s.get("uses", "")).startswith("actions/setup-python@"), "setting up Python"
        )
        guard = _step_index(
            steps,
            lambda s: "validate_core_source.sh" in str(s.get("run", "")) and steps.index(s) < steps.index(check),
            "running the core source guard before the check",
        )
        for index in (python, guard):
            self.assertLess(index, steps.index(check))
            self.assertNotIn("deploy_mode", str(steps[index].get("if", "")), steps[index].get("name"))

    def test_220_refuses_an_image_below_a_floor_before_redeploying(self):
        steps = self.load("220-fast-redeploy.yml")["jobs"]["refresh"]["steps"]
        first_update = _step_index(
            steps, lambda s: "az containerapp update" in str(s.get("run", "")), "updating a Container App"
        )
        check = self.assert_floor_checked(steps, first_update, None)
        for role in ("api", "web"):
            self.assertIn(f'ARGS+=("$INPUT_{role.upper()}_IMAGE")', check["run"])


# ---------------------------------------------------------------------------
# Signed build commit (AZURE #193, core #361 / #363, AWS #238). With
# REQUIRE_SIGNED_IMAGE_COMMIT=true every verification writes the signed
# <role>=<40-hex commit> to $RUNNER_TEMP/verified-commits and the schema floor
# check reads it instead of trusting the tag. That only binds anything if the
# floor runs after EVERY verification step on both registry paths, in the
# same job, and the variable and both file paths are wired.
# ---------------------------------------------------------------------------
VERIFIED_COMMITS_PATH = "${{ runner.temp }}/verified-commits"
SIGNED_COMMIT_ROUTES = {
    "210-deploy.yml": (
        "policy-gates",
        ("Verify image signatures and provenance", "Verify the ACR copies, SBOMs, signatures and provenance"),
    ),
    "220-fast-redeploy.yml": (
        "refresh",
        ("Verify image signatures and provenance", "Verify the ACR copies and resolve the pull references"),
    ),
}


class SignedCommitFloorWiringTests(unittest.TestCase):
    FLOOR_STEP = "Refuse an image below a schema floor"

    def test_the_commit_requirement_comes_from_the_repository_variable(self):
        for name in SIGNED_COMMIT_ROUTES:
            with self.subTest(workflow=name):
                document = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
                self.assertEqual(
                    (document.get("env") or {}).get("REQUIRE_SIGNED_IMAGE_COMMIT"),
                    "${{ vars.REQUIRE_SIGNED_IMAGE_COMMIT }}",
                )

    def test_every_verification_step_records_the_signed_commit(self):
        for name, (job, verify_steps) in SIGNED_COMMIT_ROUTES.items():
            for step_name in verify_steps:
                with self.subTest(workflow=name, step=step_name):
                    step = workflow_step(name, job, step_name)
                    self.assertIn("image_registry.sh", step["run"])
                    self.assertEqual(step["env"]["VERIFIED_COMMIT_FILE"], VERIFIED_COMMITS_PATH)

    def test_every_verifying_step_in_the_job_is_covered(self):
        """A new verification step must not slip in without the file."""
        for name, (job, verify_steps) in SIGNED_COMMIT_ROUTES.items():
            with self.subTest(workflow=name):
                steps = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))["jobs"][job]["steps"]
                verifying = {
                    s.get("name") for s in steps
                    if re.search(r'(image_registry\.sh|"\$REGISTRY")"?\s+verify\b|verify_image_signature\.sh', str(s.get("run", "")))
                }
                self.assertEqual(verifying, set(verify_steps))

    def test_the_floor_reads_the_file_after_both_verification_steps(self):
        for name, (job, verify_steps) in SIGNED_COMMIT_ROUTES.items():
            with self.subTest(workflow=name):
                names = job_step_names(name, job)
                floor = names.index(self.FLOOR_STEP)
                for step_name in verify_steps:
                    self.assertLess(names.index(step_name), floor, f"{step_name} must run before the floor check")
                step = workflow_step(name, job, self.FLOOR_STEP)
                self.assertIn(SCHEMA_FLOOR_SCRIPT, step["run"])
                self.assertEqual(step["env"]["SIGNED_COMMITS_FILE"], VERIFIED_COMMITS_PATH)



# ---------------------------------------------------------------------------
# Target subscription is verified, never skipped (AZURE #29, AWS #52). Every
# "Verify target subscription" step used to skip the ID comparison when
# AZURE_SUBSCRIPTION_ID was empty or `none`, so a GitHub environment with the
# secret missing ran against whatever subscription the login landed in. The
# step now refuses that; the name check stays optional by design.
# ---------------------------------------------------------------------------
TARGET_SUBSCRIPTION_STEP = "Verify target subscription"
TARGET_SUBSCRIPTION_ROUTES = {
    "000-bootstrap-backend.yml": 1,
    "210-deploy.yml": 2,
    "330-teardown.yml": 2,
}


class TargetSubscriptionIsMandatoryTests(unittest.TestCase):
    LOGGED_IN = "ABCDABCD-ABCD-4ABC-8ABC-ABCDEFABCDEF"

    def steps(self):
        found = []
        for name in sorted(TARGET_SUBSCRIPTION_ROUTES):
            workflow = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
            for job_id, job in workflow["jobs"].items():
                for step in job.get("steps", []):
                    if step.get("name") == TARGET_SUBSCRIPTION_STEP:
                        found.append((f"{name}:{job_id}", step))
        return found

    def test_every_route_still_verifies_the_subscription(self):
        counts = {}
        for label, step in self.steps():
            counts[label.split(":")[0]] = counts.get(label.split(":")[0], 0) + 1
            self.assertNotIn("continue-on-error", step, label)
            self.assertNotIn("if", step, f"{label}: the check must not be conditional")
        self.assertEqual(counts, TARGET_SUBSCRIPTION_ROUTES)

    def run_step(self, step, expected):
        body = step["run"].replace("${{ secrets.AZURE_SUBSCRIPTION_ID }}", expected)
        self.assertNotIn("${{", body, "the step reads an expression this test does not model")
        stub = (
            'az() { case "$*" in *"--query id"*) echo "$STUB_SUB_ID" ;; '
            '*"--query name"*) echo stub-subscription ;; *) return 2 ;; esac; }\n'
        )
        env = dict(os.environ, STUB_SUB_ID=self.LOGGED_IN.lower(), VAR_TARGET_SUBSCRIPTION_NAME="")
        return subprocess.run(
            [BASH, "-e", "-c", stub + body], capture_output=True, text=True, env=env, timeout=30
        )

    def test_a_missing_or_wrong_subscription_fails_closed(self):
        require_bash(self)
        cases = {
            "": "is not set",
            "none": "is not set",
            "55555555-5555-4555-8555-555555555555": "expects",
        }
        for label, step in self.steps():
            for expected, message in cases.items():
                with self.subTest(route=label, expected=expected):
                    result = self.run_step(step, expected)
                    self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn(message, result.stdout + result.stderr)
            with self.subTest(route=label, expected="match"):
                result = self.run_step(step, self.LOGGED_IN.lower())
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            with self.subTest(route=label, expected="uppercase GUID"):
                result = self.run_step(step, self.LOGGED_IN.upper())
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class ValidatePrereqsSubscriptionRegistryTests(unittest.TestCase):
    DEV = "11111111-1111-4111-8111-111111111111"
    PROD = "22222222-2222-4222-8222-222222222222"

    def test_variable_step_requires_and_validates_both_registry_ids(self):
        workflow_text = (WORKFLOWS / "100-validate-prereqs.yml").read_text(encoding="utf-8")
        workflow = yaml.safe_load(workflow_text)
        variable_step = next(
            step for step in workflow["jobs"]["validate"]["steps"]
            if step.get("name") == "Check required GitHub Variables"
        )
        env = variable_step["env"]
        self.assertEqual(
            env["CNA_AZURE_SUBSCRIPTION_ID_DEV"],
            "${{ vars.CNA_AZURE_SUBSCRIPTION_ID_DEV }}",
        )
        self.assertEqual(
            env["CNA_AZURE_SUBSCRIPTION_ID_PROD"],
            "${{ vars.CNA_AZURE_SUBSCRIPTION_ID_PROD }}",
        )
        self.assertIn('check_var "CNA_AZURE_SUBSCRIPTION_ID_DEV"', variable_step["run"])
        self.assertIn('check_var "CNA_AZURE_SUBSCRIPTION_ID_PROD"', variable_step["run"])
        self.assertIn("check_subscription_uuid", variable_step["run"])
        self.assertIn("must be a nonzero Azure subscription UUID", variable_step["run"])
        self.assertIn("${CNA_AZURE_SUBSCRIPTION_ID_DEV,,}", variable_step["run"])
        self.assertIn("${CNA_AZURE_SUBSCRIPTION_ID_PROD,,}", variable_step["run"])

    def test_registry_helper_accepts_valid_ids_and_rejects_invalid_ids(self):
        require_bash(self)
        workflow_text = (WORKFLOWS / "100-validate-prereqs.yml").read_text(encoding="utf-8")
        run = workflow_text.split("          check_subscription_uuid() {", 1)[1].split("\n          }", 1)[0]
        function = "check_subscription_uuid() {" + run + "\n}\n"
        for value, expected in (
            (self.DEV, 0),
            (self.PROD, 0),
            ("", 0),
            ("none", 1),
            ("not-a-subscription", 1),
            ("00000000-0000-0000-0000-000000000000", 1),
        ):
            with self.subTest(value=value):
                result = subprocess.run(
                    [BASH, "-e", "-c",
                     function + 'FAILED=0; check_subscription_uuid fixture "$VALUE"; exit "$FAILED"'],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    env={**os.environ, "VALUE": value, "GITHUB_STEP_SUMMARY": "/dev/null"},
                )
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)

    def test_registry_and_target_uuid_checks_are_fail_closed(self):
        workflow_text = (WORKFLOWS / "100-validate-prereqs.yml").read_text(encoding="utf-8")
        self.assertIn('"$name" == "AZURE_SUBSCRIPTION_ID"', workflow_text)
        self.assertIn("must be a nonzero Azure subscription UUID.", workflow_text)
        self.assertIn("CNA_AZURE_SUBSCRIPTION_ID_DEV and CNA_AZURE_SUBSCRIPTION_ID_PROD must identify distinct", workflow_text)


class TeardownDestructiveJobSubscriptionIsolationTests(unittest.TestCase):
    JOBS = (
        "delete-resource-group",
        "cleanup-drift",
        "purge-soft-deleted",
        "destroy-backend",
    )
    GUARD_NAME = "Verify dev/prod subscription isolation before Azure login"

    def test_destructive_jobs_guard_their_secret_before_login(self):
        workflow = parsed_workflow("330-teardown.yml")
        for job_name in self.JOBS:
            with self.subTest(job=job_name):
                steps = workflow["jobs"][job_name]["steps"]
                checkouts = [
                    (index, step)
                    for index, step in enumerate(steps)
                    if step.get("uses", "").startswith("actions/checkout@")
                ]
                self.assertEqual(len(checkouts), 1, job_name)
                checkout_index, checkout = checkouts[0]
                self.assertNotIn("if", checkout, job_name)

                guards = [
                    (index, step)
                    for index, step in enumerate(steps)
                    if step.get("name") == self.GUARD_NAME
                ]
                self.assertEqual(len(guards), 1, job_name)
                guard_index, guard = guards[0]
                self.assertNotIn("if", guard, job_name)
                self.assertLess(checkout_index, guard_index, job_name)

                logins = [
                    (index, step)
                    for index, step in enumerate(steps)
                    if step.get("uses", "").startswith("azure/login@")
                ]
                self.assertEqual(len(logins), 1, job_name)
                login_index, login = logins[0]
                self.assertLess(guard_index, login_index, job_name)
                self.assertEqual(
                    guard["env"]["TARGET_SUBSCRIPTION_ID"],
                    "${{ secrets.AZURE_SUBSCRIPTION_ID }}",
                )
                self.assertEqual(
                    login["with"]["subscription-id"],
                    guard["env"]["TARGET_SUBSCRIPTION_ID"],
                )
                self.assertEqual(
                    guard["env"]["CNA_AZURE_SUBSCRIPTION_ID_DEV"],
                    "${{ vars.CNA_AZURE_SUBSCRIPTION_ID_DEV }}",
                )
                self.assertEqual(
                    guard["env"]["CNA_AZURE_SUBSCRIPTION_ID_PROD"],
                    "${{ vars.CNA_AZURE_SUBSCRIPTION_ID_PROD }}",
                )
                self.assertIn("source scripts/ci/assert_distinct_azure_subscriptions.sh", guard["run"])
                self.assertIn(
                    'assert_distinct_azure_subscriptions \\\n'
                    '  "$ENVIRONMENT" "$TARGET_SUBSCRIPTION_ID" \\\n'
                    '  "$CNA_AZURE_SUBSCRIPTION_ID_DEV" "$CNA_AZURE_SUBSCRIPTION_ID_PROD"',
                    guard["run"],
                )
                self.assertNotIn("bash scripts/ci/assert_distinct_azure_subscriptions.sh", guard["run"])
                self.assertNotIn("${{ secrets.AZURE_SUBSCRIPTION_ID }}", guard["run"])



def job_step_names(file_name, job):
    """The step names of one job, in order, parsed from a workflow file."""
    workflow = yaml.safe_load((WORKFLOWS / file_name).read_text(encoding="utf-8"))
    return [step.get("name") for step in workflow["jobs"][job]["steps"]]


class RegistryCatalogV2Tests(_ApprovedPlanShellTestCase):
    """AZURE #134: the core's digest-only registry catalog v2 (core #355).

    With VENDOR_ACR_REPOSITORY set, 210 and 220 pull from the vendor ACR
    repository and verify the copy there; Docker Hub is used only when it is
    unset or by the explicit IMAGE_REGISTRY_FALLBACK=dockerhub. These guard the
    wiring; scripts/ci/test_image_registry.sh covers the script itself. The
    AWS sibling's RegistryCatalogV2Tests (AWS #174/#227) is the mirror.
    """

    ACR = "cnavendor-abc123.azurecr.io/vendor/cna"
    DOCKERHUB_STEPS = ("Validate Docker Hub image pull access", "Verify image signatures and provenance")

    def test_210_picks_one_registry_and_verifies_the_images_in_it(self):
        names = job_step_names("210-deploy.yml", "policy-gates")
        resolve = workflow_step("210-deploy.yml", "policy-gates", "Resolve the image registry (catalog v2)")
        self.assertEqual(resolve["env"]["VENDOR_ACR_REPOSITORY"], "${{ vars.VENDOR_ACR_REPOSITORY }}")
        self.assertEqual(resolve["env"]["IMAGE_REGISTRY_FALLBACK"], "${{ vars.IMAGE_REGISTRY_FALLBACK }}")
        for name in self.DOCKERHUB_STEPS:
            with self.subTest(step=name):
                self.assertLess(names.index(resolve["name"]), names.index(name))
                step = workflow_step("210-deploy.yml", "policy-gates", name)
                self.assertEqual(step["if"], "steps.image_registry.outputs.repository == ''")
        acr = workflow_step("210-deploy.yml", "policy-gates", "Verify the ACR copies, SBOMs, signatures and provenance")
        self.assertEqual(acr["if"], "steps.image_registry.outputs.repository != ''")
        self.assertIn('"$REGISTRY" login "$IMAGE_REPOSITORY"', acr["run"])
        for role in ("api", "web", "migrator"):
            self.assertRegex(acr["run"], rf'"\$REGISTRY" verify {role}\s+"\$EFFECTIVE_{role.upper()}_IMAGE"\s+"\$IMAGE_REPOSITORY"')
        workflow = yaml.safe_load((WORKFLOWS / "210-deploy.yml").read_text(encoding="utf-8"))
        self.assertEqual(
            workflow["jobs"]["policy-gates"]["outputs"]["image_repository"],
            "${{ steps.image_registry.outputs.repository }}",
        )

    def test_210_plans_and_records_the_verified_registry(self):
        steps = (
            ("plan", "${{ needs.policy-gates.outputs.image_repository }}"),
            ("apply_platform", "${{ needs.plan.outputs.image_repository }}"),
            ("apply", "${{ needs.plan.outputs.image_repository }}"),
        )
        workflow = yaml.safe_load((WORKFLOWS / "210-deploy.yml").read_text(encoding="utf-8"))
        for job, source in steps:
            with self.subTest(job=job):
                plans = [s for s in workflow["jobs"][job]["steps"] if "TF_VAR_image_repository" in str(s.get("run", ""))]
                self.assertEqual(len(plans), 1)
                for step in plans:
                    self.assertEqual(step["env"]["IMAGE_REPOSITORY"], source)
                    self.assertEqual(step["env"]["TF_VAR_image_registry_scope_id"], "${{ vars.IMAGE_REGISTRY_SCOPE_ID }}")
                    self.assertIn('export TF_VAR_image_repository="$IMAGE_REPOSITORY"', step["run"])
        manifest = next(
            s for j in workflow["jobs"].values() for s in j.get("steps", []) if s.get("name") == "Create deployment manifest"
        )
        self.assertIn("image_repository: $image_repository", manifest["run"])

    def test_210_jobs_pull_the_verified_acr_copy(self):
        workflow = yaml.safe_load((WORKFLOWS / "210-deploy.yml").read_text(encoding="utf-8"))
        steps = [
            s for s in workflow["jobs"]["apply"]["steps"]
            if s.get("name") in ("Run database migrations", "Verify the AI Foundry path from inside the environment")
        ]
        self.assertEqual(len(steps), 3)
        for step in steps:
            with self.subTest(step=step["name"]):
                self.assertEqual(step["env"]["IMAGE_REPOSITORY"], "${{ needs.plan.outputs.image_repository }}")
                self.assertIn("image_registry.sh effective-ref", step["run"])
                self.assertIn('echo "    - server: \\"${IMAGE_REPOSITORY%%/*}\\""', step["run"])

    def test_drift_plans_use_the_recorded_registry(self):
        for name in ("350-drift-dev.yml", "360-drift-prod.yml"):
            with self.subTest(workflow=name):
                text = (WORKFLOWS / name).read_text(encoding="utf-8")
                self.assertIn("export TF_VAR_image_repository=\"$(catalog_value '.image_repository' \"\")\"", text)
                self.assertIn("TF_VAR_image_registry_scope_id: ${{ vars.IMAGE_REGISTRY_SCOPE_ID }}", text)

    def test_220_resolves_the_registry_and_swaps_the_verified_reference(self):
        file = "220-fast-redeploy.yml"
        names = job_step_names(file, "refresh")
        resolve = "Resolve the image registry (catalog v2)"
        pull = "Verify the ACR copies and resolve the pull references"
        self.assertLess(names.index(resolve), names.index("Verify image signatures and provenance"))
        hub = workflow_step(file, "refresh", "Verify image signatures and provenance")
        self.assertEqual(hub["if"], "steps.image_registry.outputs.repository == ''")
        for before in ("Azure login with OIDC", "Derive Container App names from environment"):
            self.assertLess(names.index(before), names.index(pull))
        for role in ("api", "web"):
            self.assertLess(names.index(pull), names.index(f"Update cna-{role} image"))
            update = workflow_step(file, "refresh", f"Update cna-{role} image")
            self.assertEqual(update["env"][f"{role.upper()}_IMAGE"], f"${{{{ steps.pull_refs.outputs.{role}_image }}}}")

    def pull_refs(self, repository, live_api, *, api="", web=""):
        workspace = self.bin / "ws"
        (workspace / "scripts" / "ci").mkdir(parents=True, exist_ok=True)
        calls = self.bin / "calls.log"
        calls.unlink(missing_ok=True)
        registry = workspace / "scripts" / "ci" / "image_registry.sh"
        registry.write_text(
            "#!/usr/bin/env bash\n"
            f'echo "$*" >> "{calls.as_posix()}"\n'
            'if [ "$1" = effective-ref ]; then\n'
            '  if [ -n "$3" ]; then echo "$3:${2#*/cna:}"; else echo "$2"; fi\n'
            "fi\n",
            encoding="utf-8",
            newline="\n",
        )
        registry.chmod(0o755)
        self.stub(
            "az",
            "printf '[{\"name\":\"cna-api\",\"image\":\"%s\"},{\"name\":\"sidecar\",\"image\":\"x\"}]' "
            f"'{live_api}'\n",
        )
        output = self.bin / "out"
        output.write_text("", encoding="utf-8")
        result = self.run_script(
            workflow_step("220-fast-redeploy.yml", "refresh", "Verify the ACR copies and resolve the pull references")["run"],
            {
                "GITHUB_WORKSPACE": workspace.as_posix(),
                "GITHUB_OUTPUT": output.as_posix(),
                "IMAGE_REPOSITORY": repository,
                "INPUT_API_IMAGE": api,
                "INPUT_WEB_IMAGE": web,
                "API_APP": "cna-dev-weu-ca-api",
                "WEB_APP": "cna-dev-weu-ca-web",
                "RESOURCE_GROUP": "rg-cna-dev-weu",
            },
        )
        log = calls.read_text(encoding="utf-8") if calls.exists() else ""
        return result, output.read_text(encoding="utf-8"), log

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_220_pull_references_follow_the_live_registry(self):
        api = pinned("api", "a")
        tail = api.split("/cna:", 1)[1]
        with self.subTest("docker hub to docker hub"):
            result, out, log = self.pull_refs("", api, api=api)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn(f"api_image={api}", out)
            self.assertNotIn("verify", log)
            self.assertNotIn("login", log)
        with self.subTest("acr to acr is verified"):
            result, out, log = self.pull_refs(self.ACR, f"{self.ACR}:{tail}", api=api)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn(f"api_image={self.ACR}:{tail}", out)
            self.assertIn(f"login {self.ACR}", log)
            self.assertIn(f"verify api {api} {self.ACR}", log)
        with self.subTest("docker hub to acr is refused"):
            result, out, log = self.pull_refs(self.ACR, api, api=api)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("api_image=", out)
            self.assertNotIn("verify", log)
        with self.subTest("acr to docker hub is refused"):
            result, out, _ = self.pull_refs("", f"{self.ACR}:{tail}", api=api)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("api_image=", out)

    def test_registry_fallback_is_a_shared_per_run_input(self):
        """The contract's explicit per-run fallback (AZURE #134, AWS #174): the
        same input on 210 (dispatch and call), 220 and 320, wired into every
        registry resolution next to the standing variable."""
        expected = {"none", "dockerhub"}
        for file in ("210-deploy.yml", "220-fast-redeploy.yml", "320-publish-portal.yml"):
            workflow = yaml.safe_load((WORKFLOWS / file).read_text(encoding="utf-8"))
            spec = workflow[True]["workflow_dispatch"]["inputs"]["registry_fallback"]
            with self.subTest(workflow=file):
                self.assertEqual(spec["type"], "choice")
                self.assertEqual(set(spec["options"]), expected)
                self.assertEqual(spec["default"], "none")
                resolves = [
                    s for j in workflow["jobs"].values() for s in j.get("steps", [])
                    if "image_registry.sh resolve-repository" in str(s.get("run", ""))
                ]
                self.assertEqual(len(resolves), 1)
                self.assertEqual(resolves[0]["env"]["REGISTRY_FALLBACK_INPUT"], "${{ inputs.registry_fallback }}")
                self.assertEqual(resolves[0]["env"]["IMAGE_REGISTRY_FALLBACK"], "${{ vars.IMAGE_REGISTRY_FALLBACK }}")
        workflow = yaml.safe_load((WORKFLOWS / "210-deploy.yml").read_text(encoding="utf-8"))
        self.assertEqual(workflow[True]["workflow_call"]["inputs"]["registry_fallback"]["default"], "none")

    def test_docker_hub_mode_checks_digest_and_sbom_too(self):
        """Docker Hub mode goes through image_registry.sh verify, never straight
        to the signature verifier, so the SBOM is required in both modes."""
        for file, job in (("210-deploy.yml", "policy-gates"), ("220-fast-redeploy.yml", "refresh")):
            with self.subTest(workflow=file):
                step = workflow_step(file, job, "Verify image signatures and provenance")
                self.assertNotIn("verify_image_signature.sh", step["run"])
                self.assertIn("image_registry.sh", step["run"])
                self.assertRegex(step["run"], r'verify (api|web) +"\$[A-Z_]+_IMAGE" +""')

    def test_320_pulls_the_cli_from_the_resolved_registry(self):
        """320 runs the CLI from the vendor ACR (AZURE #134), behind a short
        Azure session that ends before the bundle is extracted (AZURE #167)."""
        file = "320-publish-portal.yml"
        names = job_step_names(file, "publish")
        resolve = workflow_step(file, "publish", "Resolve the image registry (catalog v2)")
        self.assertEqual(resolve["env"]["VENDOR_ACR_REPOSITORY"], "${{ vars.VENDOR_ACR_REPOSITORY }}")
        hub = workflow_step(file, "publish", "Log in to Docker Hub")
        self.assertEqual(hub["if"], "steps.image_registry.outputs.repository == ''")
        acr_login = workflow_step(file, "publish", "Azure login for the vendor ACR pull")
        self.assertEqual(acr_login["if"], "steps.image_registry.outputs.repository != ''")
        end = workflow_step(file, "publish", "End the ACR pull session")
        self.assertEqual(end["if"], "always() && steps.image_registry.outputs.repository != ''")
        self.assertIn("az logout", end["run"])
        self.assertIn("az account show", end["run"])
        order = [
            "Resolve the image registry (catalog v2)",
            "Azure login for the vendor ACR pull",
            "Validate and verify the CLI image",
            "Pull CNA image",
            "End the ACR pull session",
            "Extract the verified bundle",
            "Configure Azure credentials (OIDC)",
            "Run cna publish",
        ]
        self.assertEqual([names.index(n) for n in order], sorted(names.index(n) for n in order))
        for name in ("Pull CNA image", "Extract the verified bundle", "Run cna publish"):
            with self.subTest(step=name):
                self.assertEqual(workflow_step(file, "publish", name)["env"]["CLI_IMAGE"], "${{ steps.cli.outputs.image }}")

    def test_320_ends_the_acr_session_or_stops_before_extraction(self):
        """Every cleanup is attempted and any failure, or a surviving Azure
        session or registry credential, fails the step (AZURE #167)."""
        step = workflow_step("320-publish-portal.yml", "publish", "End the ACR pull session")
        host = self.ACR.split("/", 1)[0]
        calls = self.bin / "cleanup.log"
        self.stub(
            "az",
            f'echo "az $*" >> "{calls.as_posix()}"\n'
            'case "$1 $2" in\n'
            '  "logout --only-show-errors") exit "${AZ_LOGOUT_RC:-0}" ;;\n'
            '  "account clear") exit "${AZ_CLEAR_RC:-0}" ;;\n'
            '  "account show") exit "${AZ_SHOW_RC:-1}" ;;\n'
            "esac\n"
            "exit 9\n",
        )
        self.stub(
            "docker",
            f'echo "docker $*" >> "{calls.as_posix()}"\n'
            '[ "$1" = logout ] || exit 9\n'
            'exit "${DOCKER_LOGOUT_RC:-0}"\n',
        )
        config_dir = self.bin / "docker-config"
        config_dir.mkdir(exist_ok=True)
        cases = (
            ("clean teardown", {}, None, 0),
            ("az logout fails", {"AZ_LOGOUT_RC": "1"}, None, 1),
            ("az account clear fails", {"AZ_CLEAR_RC": "1"}, None, 1),
            ("docker logout fails", {"DOCKER_LOGOUT_RC": "1"}, None, 1),
            ("azure session survives", {"AZ_SHOW_RC": "0"}, None, 1),
            ("registry credential survives", {}, {"auths": {host: {}}}, 1),
            ("other registry credentials are not this one", {}, {"auths": {"ghcr.io": {}}}, 0),
        )
        for label, env, config, expected in cases:
            with self.subTest(case=label):
                calls.unlink(missing_ok=True)
                (config_dir / "config.json").unlink(missing_ok=True)
                if config is not None:
                    (config_dir / "config.json").write_text(json.dumps(config), encoding="utf-8")
                result = self.run_script(
                    step["run"],
                    {"CLI_REPOSITORY": self.ACR, "DOCKER_CONFIG": config_dir.as_posix(), **env},
                )
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                log = calls.read_text(encoding="utf-8")
                for call in ("az logout", "az account clear", f"docker logout {host}", "az account show"):
                    self.assertIn(call, log, "every cleanup is attempted")

    def test_320_verifies_and_pulls_the_cli_from_the_resolved_registry(self):
        workspace = self.bin / "ws320"
        (workspace / "scripts" / "ci").mkdir(parents=True, exist_ok=True)
        calls = self.bin / "registry320.log"
        registry = workspace / "scripts" / "ci" / "image_registry.sh"
        registry.write_text(
            "#!/usr/bin/env bash\n"
            f'echo "$*" >> "{calls.as_posix()}"\n'
            'if [ "$1" = effective-ref ]; then\n'
            '  if [ -n "$3" ]; then echo "$3:${2#*/cna:}"; else echo "$2"; fi\n'
            "fi\n",
            encoding="utf-8",
            newline="\n",
        )
        registry.chmod(0o755)
        step = workflow_step("320-publish-portal.yml", "publish", "Validate and verify the CLI image")
        cli = f"docker.io/{FIXTURE_NAMESPACE}/cna:sha-abcdef1@sha256:" + "1" * 64
        tail = cli.split("/cna:", 1)[1]
        cases = (
            ("docker hub", "", cli),
            ("acr", self.ACR, f"{self.ACR}:{tail}"),
        )
        for label, repository, pulled in cases:
            with self.subTest(case=label):
                calls.unlink(missing_ok=True)
                output = self.bin / "out320"
                output.write_text("", encoding="utf-8")
                result = self.run_script(
                    step["run"],
                    {
                        "GITHUB_WORKSPACE": workspace.as_posix(),
                        "GITHUB_OUTPUT": output.as_posix(),
                        "CLI_IMAGE": cli,
                        "CLI_REPOSITORY": repository,
                        "DOCKERHUB_NAMESPACE": FIXTURE_NAMESPACE,
                        "IMAGE_REPOSITORY": "cna",
                    },
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                log = calls.read_text(encoding="utf-8")
                self.assertIn(f"login {repository}".rstrip(), log)
                self.assertIn(f"verify cli {cli} {repository}".rstrip(), log)
                self.assertIn(f"image={pulled}", output.read_text(encoding="utf-8"))
        with self.subTest(case="floating tag refused before any registry call"):
            calls.unlink(missing_ok=True)
            result = self.run_script(
                step["run"],
                {
                    "GITHUB_WORKSPACE": workspace.as_posix(),
                    "GITHUB_OUTPUT": (self.bin / "out320").as_posix(),
                    "CLI_IMAGE": f"docker.io/{FIXTURE_NAMESPACE}/cna:latest",
                    "CLI_REPOSITORY": self.ACR,
                    "DOCKERHUB_NAMESPACE": FIXTURE_NAMESPACE,
                    "IMAGE_REPOSITORY": "cna",
                },
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(calls.exists())
    def test_210_platform_plans_open_the_firewall_to_the_verified_registry(self):
        """The Container Apps pull through the platform root's firewall."""
        steps = (
            ("plan", "Terraform plan (platform)", "${{ needs.policy-gates.outputs.image_repository }}"),
            ("apply_platform", "Terraform plan (platform) — re-plan for apply", "${{ needs.plan.outputs.image_repository }}"),
        )
        runs = set()
        for job, name, source in steps:
            with self.subTest(job=job):
                step = workflow_step("210-deploy.yml", job, name)
                self.assertEqual(step["env"]["TF_VAR_image_repository"], source)
                self.assertEqual(step["env"]["TF_VAR_image_registry_data_endpoints"], "${{ vars.VENDOR_ACR_DATA_ENDPOINTS }}")
                runs.add(step["run"])
        self.assertEqual(len(runs), 1, "the plan job and the apply re-plan must plan the platform the same way")

    def test_drift_platform_plans_use_the_recorded_registry(self):
        for name, env in (("350-drift-dev.yml", "dev"), ("360-drift-prod.yml", "prod")):
            with self.subTest(workflow=name):
                step = workflow_step(name, "drift-detection", "Terraform drift plan (platform)")
                self.assertEqual(step["env"]["TF_VAR_image_registry_data_endpoints"], "${{ vars.VENDOR_ACR_DATA_ENDPOINTS }}")
                self.assertIn(f'CATALOG="$GITHUB_WORKSPACE/.deployment-catalog/{env}/latest.json"', step["run"])
                self.assertIn("TF_VAR_image_repository=$(jq -r '.image_repository // empty' \"$CATALOG\")", step["run"])
                self.assertIn("export TF_VAR_image_repository", step["run"])
                self.assertLess(step["run"].index("export TF_VAR_image_repository"), step["run"].index("terraform plan"))

    def test_the_registry_is_opened_by_the_platform_not_the_workload(self):
        """Only the platform root's firewall list reaches a rule. (The workload
        root's list of the same name predates #134 and feeds nothing.)"""
        root = Path(__file__).resolve().parents[2] / "infra" / "terraform" / "environments"
        for env in ("dev", "prod"):
            with self.subTest(env=env):
                self.assertNotIn("image_repository", (root / env / "workload" / "locals.tf").read_text(encoding="utf-8"))
                platform = (root / env / "platform" / "locals.tf").read_text(encoding="utf-8")
                self.assertRegex(
                    platform,
                    r"firewall_application_rule_fqdns\s*=\s*distinct\(concat\(local\.firewall_application_rule_base_fqdns, local\.image_registry_fqdns\)\)",
                )

    def test_210_migrates_after_the_workload_apply_on_a_registry_switch(self):
        """Step order: the deferred migration has a post-apply path to land on."""
        names = job_step_names("210-deploy.yml", "apply")
        pre = names.index("Export existing resource IDs for the pre-apply migration")
        apply = names.index("Terraform apply (workload)")
        post = names.index("Export resource IDs for a greenfield migration")
        migrations = [i for i, n in enumerate(names) if n == "Run database migrations"]
        self.assertEqual(len(migrations), 2)
        self.assertTrue(pre < migrations[0] < apply < post < migrations[1])
        export = workflow_step("210-deploy.yml", "apply", "Export existing resource IDs for the pre-apply migration")
        self.assertEqual(export["env"]["IMAGE_REPOSITORY"], "${{ needs.plan.outputs.image_repository }}")
        greenfield = workflow_step("210-deploy.yml", "apply", "Export resource IDs for a greenfield migration")
        self.assertEqual(greenfield["if"], "env.CNA_MIGRATION_DONE != 'true'")

    def pre_apply_export(self, repository, az_body, *, outputs=None):
        calls = self.bin / "az.log"
        calls.unlink(missing_ok=True)
        if outputs is None:
            outputs = {
                "resource_group_name": "rg-cna-dev-weu",
                "container_app_environment_id": "/subscriptions/x/cae",
                "database_server_name": "cna-dev-weu-psql",
                "database_connection_string": "conn",
                "web_name": "cna-dev-weu-ca-web",
            }
        self.stub(
            "terraform",
            'case "$3" in\n'
            + "".join(f"  {name}) echo {value} ;;\n" for name, value in outputs.items())
            + "  *) exit 1 ;;\n"
            "esac\n",
        )
        self.stub("az", f'echo "$*" >> "{calls.as_posix()}"\n' + az_body)
        github_env = self.bin / "github_env"
        github_env.write_text("", encoding="utf-8")
        step = workflow_step("210-deploy.yml", "apply", "Export existing resource IDs for the pre-apply migration")
        result = self.run_script(
            "set -eo pipefail\n" + step["run"],
            {"GITHUB_ENV": github_env.as_posix(), "IMAGE_REPOSITORY": repository},
        )
        log = calls.read_text(encoding="utf-8") if calls.exists() else ""
        return result, github_env.read_text(encoding="utf-8"), log

    @staticmethod
    def live_containers(*containers):
        """An az stub printing the containers array; each item is (name, image)."""
        body = ",".join(f'{{"name":"{name}","image":"{image}"}}' for name, image in containers)
        return f"cat <<'JSON'\n[{body}]\nJSON\n"

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_210_pre_apply_migration_pulls_only_from_the_live_registry(self):
        """AZURE #134: a pre-apply pull from a registry the environment does not
        yet pull from fails before the apply that grants it -- on every rerun."""
        tail = pinned("api", "a").split("/cna:", 1)[1]

        def live(image):
            return self.live_containers(("cna-api", image), ("sidecar", "x"))

        cases = (
            ("docker hub mode", "", live("unused"), True, False),
            ("acr to acr", self.ACR, live(f"{self.ACR}:{tail}"), True, True),
            ("docker hub to acr", self.ACR, live(pinned("api", "a")), False, True),
            ("another acr repository", self.ACR, live(f"{self.ACR}-old:{tail}"), False, True),
        )
        for label, repository, az_body, ready, az_called in cases:
            with self.subTest(case=label):
                result, env, log = self.pre_apply_export(repository, az_body)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertNotIn("::error::", result.stdout)
                self.assertEqual("CNA_MIGRATION_READY=true" in env, ready, result.stdout + env)
                self.assertEqual("MIGRATION_RESOURCE_GROUP_NAME=rg-cna-dev-weu" in env, ready)
                self.assertEqual(bool(log), az_called)
                if az_called:
                    self.assertIn("containerapp show --name cna-dev-weu-ca-api --resource-group rg-cna-dev-weu", log)
                if not ready:
                    self.assertIn("::notice::The live cna-api pulls", result.stdout)
                    self.assertIn("runs after the workload apply", result.stdout)

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_210_pre_apply_migration_fails_closed_on_an_unread_live_image(self):
        """A failed or ambiguous read is not "another registry": deferring on it
        would roll the new images onto the old schema (#164)."""
        tail = pinned("api", "a").split("/cna:", 1)[1]
        current = f"{self.ACR}:{tail}"
        no_web_name = {
            "resource_group_name": "rg-cna-dev-weu",
            "container_app_environment_id": "/subscriptions/x/cae",
            "database_server_name": "cna-dev-weu-psql",
            "database_connection_string": "conn",
        }
        cases = (
            ("az exits non-zero", "echo 'ERROR: (TooManyRequests)' >&2\nexit 1\n", None, "az containerapp show failed", True),
            ("az fails after printing", self.live_containers(("cna-api", current)) + "exit 1\n", None, "az containerapp show failed", True),
            ("no cna-api container", self.live_containers(("sidecar", "x")), None, "exactly one cna-api container", True),
            ("two cna-api containers", self.live_containers(("cna-api", current), ("cna-api", current)), None, "exactly one cna-api container", True),
            ("cna-api without an image", "echo '[{\"name\":\"cna-api\"}]'\n", None, "exactly one cna-api container", True),
            ("az prints null", "echo null\n", None, "exactly one cna-api container", True),
            ("no web_name output", self.live_containers(("cna-api", current)), no_web_name, "no web_name output", False),
        )
        for label, az_body, outputs, cause, az_called in cases:
            with self.subTest(case=label):
                result, env, log = self.pre_apply_export(self.ACR, az_body, outputs=outputs)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("::error::", result.stdout)
                self.assertIn(cause, result.stdout)
                self.assertNotIn("::notice::", result.stdout)
                self.assertNotIn("CNA_MIGRATION_READY", env)
                self.assertEqual(bool(log), az_called)

    def test_210_pre_apply_greenfield_reads_nothing_and_still_defers(self):
        """No database in state is greenfield: decided before any read, even in ACR mode."""
        result, env, log = self.pre_apply_export(self.ACR, "exit 1\n", outputs={})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("(greenfield)", result.stdout)
        self.assertNotIn("CNA_MIGRATION_READY", env)
        self.assertEqual(log, "")
    def test_a_new_acr_pull_grant_waits_for_rbac_propagation_again(self):
        identity = (Path(__file__).resolve().parents[2] / "infra" / "terraform" / "modules" / "identity" / "main.tf").read_text(encoding="utf-8")
        block = identity[identity.index('resource "time_sleep" "wait_for_rbac_propagation"'):]
        block = block[: block.index("\n}\n")]
        self.assertRegex(block, r'triggers\s*=\s*var\.image_registry_scope_id == "" \? null : \{\s*acr_pull_scope = var\.image_registry_scope_id\s*\}')

    def test_terraform_pulls_from_acr_as_the_identity_only_when_set(self):
        compute = Path(__file__).resolve().parents[2] / "infra" / "terraform" / "modules" / "compute"
        main = (compute / "main.tf").read_text(encoding="utf-8")
        self.assertEqual(main.count("server               = local.registry_server"), 3)
        # web and the job pull as the shared identity; cna-api pulls as its own (AZURE #199).
        self.assertEqual(main.count("identity             = local.pull_with_registry_credentials ? null : local.registry_pull_identity"), 2)
        self.assertEqual(main.count("identity             = local.pull_with_registry_credentials ? null : local.api_registry_pull_identity"), 1)
        self.assertNotIn("image  = var.api_image", main)
        self.assertNotIn("= var.web_image", main)
        locals_tf = (compute / "locals.tf").read_text(encoding="utf-8")
        self.assertRegex(locals_tf, r'pull_with_registry_credentials\s*=\s*var\.image_repository == "" && local\.use_registry_credentials')
        self.assertRegex(locals_tf, r'registry_pull_identity\s*=\s*var\.image_repository == "" \? "system" : var\.key_vault_reference_identity_id')
        self.assertRegex(locals_tf, r'api_registry_pull_identity\s*=\s*var\.image_repository == "" \? "system" : local\.api_uai_id')


BYO_EXIT_GUARD_SCRIPT = "scripts/ci/refuse_byo_api_exit.py"
BYO_EXIT_GUARD_STEP = "Refuse leaving byo-api before the BYO credentials are confirmed removed"
BYO_EXIT_RECHECK_STEP = "Refuse leaving byo-api unless the BYO exit is still confirmed"


class ByoExitGuardWiringTests(unittest.TestCase):
    """AZURE #198 (AWS #243): 210 refuses byo-api -> saas before the platform
    apply until CNA_BYO_EXIT_CONFIRMED is `true`; 230 replays the recorded mode."""

    def _assert_guard_step(self, step):
        self.assertEqual(
            step["working-directory"], "infra/terraform/environments/${{ inputs.environment }}/workload"
        )
        self.assertIn("set -euo pipefail", step["run"])
        self.assertIn(
            f'terraform state pull | python3 "$GITHUB_WORKSPACE/{BYO_EXIT_GUARD_SCRIPT}" "${{LIVE_ARGS[@]}}"', step["run"]
        )
        self.assertEqual(
            step["env"],
            {
                "AI_MODE": "${{ inputs.ai_mode }}",
                "CNA_BYO_EXIT_CONFIRMED": "${{ vars.CNA_BYO_EXIT_CONFIRMED }}",
                "CATALOG_FILE": "${{ github.workspace }}/.deployment-catalog/${{ inputs.environment }}/latest.json",
                "STATE_LABEL": "${{ inputs.environment }}/workload",
                "REGION_SHORT": "${{ vars.AZURE_REGION_SHORT }}",
            },
            "the confirmation is a repository or environment variable, never a dispatch input or a secret",
        )
        self.assertNotIn("if", step, "the guard runs in every mode so a malformed value always fails")
        self.assertNotIn("continue-on-error", step, "a refusal must fail the run, not annotate it")

    def test_the_guard_reads_state_and_catalog_before_the_platform_apply(self):
        steps = _binding_workflow()["jobs"][BINDING_PUBLISHING_JOB]["steps"]
        names = [step.get("name") for step in steps]
        self.assertEqual(names.count(BYO_EXIT_GUARD_STEP), 1)
        guard = names.index(BYO_EXIT_GUARD_STEP)
        self.assertGreater(guard, names.index("Terraform init"))
        self.assertEqual(
            guard + 1,
            names.index("Check keyring mode transition before platform apply"),
            "the BYO exit guard runs immediately before the #181 mode-change guard",
        )
        self.assertLess(guard, names.index("Terraform apply (platform)"))
        self._assert_guard_step(steps[guard])

    def test_the_apply_job_rechecks_the_confirmation_before_the_migration_and_workload_apply(self):
        steps = _binding_workflow()["jobs"][BINDING_APPLYING_JOB]["steps"]
        names = [step.get("name") for step in steps]
        self.assertEqual(names.count(BYO_EXIT_RECHECK_STEP), 1)
        recheck = names.index(BYO_EXIT_RECHECK_STEP)
        self.assertGreater(recheck, names.index(BINDING_STEP_NAME))
        self.assertLess(
            recheck,
            names.index("Run database migrations"),
            "a revoked confirmation must stop the release before the pre-apply migration changes the schema",
        )
        self.assertLess(recheck, names.index("Terraform apply (workload)"))
        self._assert_guard_step(steps[recheck])

    def test_both_guards_read_the_live_container_apps_after_login(self):
        """AZURE #201: the live web/api templates and active revisions are a third source."""
        jobs = _binding_workflow()["jobs"]
        runs = []
        for job, step_name in ((BINDING_PUBLISHING_JOB, BYO_EXIT_GUARD_STEP), (BINDING_APPLYING_JOB, BYO_EXIT_RECHECK_STEP)):
            steps = jobs[job]["steps"]
            names = [step.get("name") for step in steps]
            guard = names.index(step_name)
            with self.subTest(job=job):
                self.assertLess(names.index("Azure login with OIDC"), guard)
                self.assertLess(names.index("Ensure az containerapp extension"), guard)
            runs.append(steps[guard]["run"])
        self.assertEqual(runs[0], runs[1], "the two guard steps read the same sources the same way")
        run = runs[0]
        for fragment in (
            'if [ "$AI_MODE" = "saas" ]; then',
            "READ_CMD=(az containerapp show)",
            "READ_CMD=(az containerapp revision list --all)",
            "OUTPUTS=$(terraform output -json 2>/dev/null || true)",
            "RG=$(jq -r '.resource_group_name.value // empty' <<<\"$OUTPUTS\" 2>/dev/null || true)",
            "WEB_APP=$(jq -r '.web_name.value // empty' <<<\"$OUTPUTS\" 2>/dev/null || true)",
            'API_APP="${WEB_APP/-ca-web/-ca-api}"',
            '|| RC=$?',
            'LIVE_ARGS=(--live-dir "$LIVE_DIR" --live-app "$WEB_APP" --live-app "$API_APP")',
        ):
            self.assertIn(fragment, run)
        self.assertNotIn("--query", run, "the script, not a JMESPath filter, decides which revisions count")
        self.assertNotIn("terraform output -raw", run, "an empty state makes `output -raw` print a warning, not nothing")

    @unittest.skipUnless(os.name != "nt" and shutil.which("bash") and shutil.which("jq"), "needs bash and jq")
    def test_live_name_lookup_falls_back_on_an_empty_state(self):
        """AZURE #201 review: an empty state's outputs must leave the names empty so the RG derivation runs."""
        run = _binding_workflow()["jobs"][BINDING_PUBLISHING_JOB]["steps"]
        run = next(step["run"] for step in run if step.get("name") == BYO_EXIT_GUARD_STEP)
        lookup = "\n".join(
            line.strip() for line in run.splitlines() if line.strip().startswith(("OUTPUTS=", "RG=$(", "WEB_APP=$("))
        )
        script = 'terraform() { printf "%s" "$FAKE"; }\n' + lookup + '\nprintf "%s|%s" "$RG" "$WEB_APP"'
        warning = "\n\u2577\n\u2502 Warning: No outputs found\n\u2575\n"
        full = json.dumps({"resource_group_name": {"value": "rg-x"}, "web_name": {"value": "x-ca-web"}})
        for fake, expected in (("{}", "|"), (warning, "|"), ("", "|"), (full, "rg-x|x-ca-web")):
            with self.subTest(fake=fake[:20]):
                result = subprocess.run(
                    ["bash", "-c", script], env={**os.environ, "FAKE": fake}, capture_output=True, text=True, check=True
                )
                self.assertEqual(result.stdout, expected)

    def test_only_210_reads_the_confirmation(self):
        for path in sorted(WORKFLOWS.glob("*.yml")):
            text = path.read_text(encoding="utf-8")
            expected = 2 if path.name == DEPLOY_WORKFLOW else 0
            self.assertEqual(text.count("vars.CNA_BYO_EXIT_CONFIRMED"), expected, path.name)

    def test_230_replays_the_recorded_mode(self):
        update = (WORKFLOWS / "230-image-update.yml").read_text(encoding="utf-8")
        self.assertIn("AI_MODE=$(jq -r '.ai_mode // \"saas\"' \"$CATALOG\")", update)
        self.assertIn("ai_mode: ${{ needs.detect.outputs.dev_ai_mode }}", update)
        for literal in ("ai_mode: saas", "ai_mode: byo-api", "ai_mode: 'saas'", 'ai_mode: "saas"'):
            self.assertNotIn(literal, update, "230 must never pin a mode of its own")

    def test_the_guard_regression_tests_run_in_300_validate(self):
        text = (WORKFLOWS / "300-validate.yml").read_text(encoding="utf-8")
        self.assertIn("python3 scripts/ci/test_refuse_byo_api_exit.py", text)


if __name__ == "__main__":
    unittest.main()
