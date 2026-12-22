"""The gate for AZURE #124: the files shared with the AWS appliance are intact.

Offline. No network, no token, no sibling checkout required -- so it has no
"could not reach the sibling" state to mishandle, which is the failure this
project has now seen repeatedly (the core's skipped-but-green
`370-registry-cleanup` runs; the deleted `gitleaks` job reporting "no leaks"
after scanning zero commits; the peer-encryption read that needed a third
"unreadable" verdict).

What it refuses to let through:

  1. A shared file whose bytes no longer match the digest recorded in
     `sibling_shared_files.py`. This is the real catch: an editor who does not
     know the file is shared gets a red build naming the sibling.
  2. A shared file that has been deleted while still listed.
  3. A file that declares its own byte-identity marker but is absent from the
     manifest -- the manifest cannot shrink past the one file that announces
     itself. One, not fourteen: see BYTE_IDENTITY_MARKER in the manifest for why
     the phrase is not loosened to catch more.
  4. An empty manifest, or a manifest whose rows carry no reason. A guard that
     reads nothing must fail, not pass.
  5. The loss of the paragraph in `sibling_shared_files.py` that says that
     file is itself shared and is the one copy the digests cannot cover.

What it does NOT prove, and no local test can: that the AWS appliance's copies
still match. `sibling_shared_files.py` carries that reasoning and the
`--sibling` command that does the real comparison from a checkout.
"""

from pathlib import Path
import re
import sys
import tempfile
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parent))

import sibling_shared_files as shared  # noqa: E402


#: A recorded digest: 16 groups of 4 hex characters. Grouped for the
#: detect-secrets reason the manifest's docstring gives; the pattern
#: pins the full 64 characters either way, so a shortened digest fails.
GROUPED_SHA256 = re.compile(r"\A[0-9a-f]{4}(?:-[0-9a-f]{4}){15}\Z")

#: Spelled out here rather than imported from the module under test. The first
#: draft read the sentence from a constant in `sibling_shared_files.py` and
#: compared it against that same file's text, so rewriting both copies passed
#: -- a guard checking a file against itself. Asserted against the module
#: DOCSTRING, not its source, so a constant carrying the words cannot satisfy
#: it either.
SELF_SHARED_SENTENCE = "This file is itself shared with the sibling"

ROOT = Path(__file__).resolve().parents[2]

#: How many rows the manifest holds, and the word the documents use for it.
#: Stated as a literal here so that dropping a row fails rather than silently
#: shrinking what is checked.
FOURTEEN = 14
FOURTEEN_IN_WORDS = "fourteen"

#: The documents that state the count. All of them must agree with FOURTEEN, so
#: removing a file from coverage is a four-place edit no reviewer can miss.
COUNT_IS_STATED_IN = (
    "CLAUDE.md",
    "scripts/ci/sibling_shared_files.py",
    ".github/workflows/300-validate.yml",
)


class SharedFileManifestTests(unittest.TestCase):
    def test_the_manifest_is_not_empty(self):
        # A guard over an empty list passes vacuously. Say so out loud.
        self.assertTrue(
            shared.SHARED_WITH_SIBLING,
            "the shared-file manifest is empty, so every other assertion here "
            "is vacuous (AZURE #124)",
        )

    def test_every_row_is_a_digest_and_a_reason(self):
        for relative, row in sorted(shared.SHARED_WITH_SIBLING.items()):
            with self.subTest(path=relative):
                recorded, why = row
                self.assertRegex(recorded, GROUPED_SHA256)
                self.assertTrue(
                    why.strip(),
                    "a manifest row with no reason is an assertion that the file "
                    "is shared, not evidence of it",
                )

    def test_every_shared_file_still_matches_its_recorded_digest(self):
        problems = shared.verify_local_copies()
        self.assertEqual(
            problems,
            [],
            "\n\n"
            + "\n".join(problems)
            + "\n\nThese files are copies. The sibling appliance holds the same "
            "bytes at the same path; see scripts/ci/sibling_shared_files.py.",
        )

    def test_a_file_that_declares_the_marker_cannot_leave_the_manifest(self):
        # The one file that announces its own sharing in the exact phrase is
        # discovered rather than listed, so dropping it from the manifest
        # fails here. The other thirteen have no such signal, and the phrase is
        # deliberately not loosened to catch more -- BYTE_IDENTITY_MARKER in
        # the manifest explains which workflow comments a looser phrase would
        # sweep in, and why those files must NOT be byte-identical.
        marked, scanned = shared.discover_marked_files()
        self.assertGreaterEqual(
            scanned,
            shared.MINIMUM_FILES_SCANNED,
            "the marker search read only %d files, so 'no marker found' would "
            "mean 'searched almost nothing' -- the skipped-but-green shape "
            "(AZURE #124)" % scanned,
        )
        self.assertTrue(
            marked,
            "no file carries the byte-identity marker any more; the line in "
            "resolve_rollback_target.py is the only in-file statement that a "
            "shared file here is shared (AZURE #124)",
        )
        missing = sorted(marked - set(shared.SHARED_WITH_SIBLING))
        self.assertEqual(
            missing,
            [],
            "these files say they are kept byte-identical with the sibling but "
            "are not in SHARED_WITH_SIBLING, so nothing checks them: %r" % missing,
        )

    def test_the_manifest_says_it_is_itself_shared_and_uncheckable(self):
        # The one copy the digests cannot cover. If this paragraph goes, the
        # next editor has nothing telling them this file is shared either --
        # which is the exact defect AWS #159 reports about the resolver.
        self.assertIn(SELF_SHARED_SENTENCE, shared.__doc__ or "")

    def test_the_sibling_comparison_fails_closed_when_it_cannot_read(self):
        # A comparison that cannot reach the sibling must not come back empty.
        # `370-registry-cleanup` is why this is asserted and not assumed.
        self.assertNotEqual(
            shared.compare_with_sibling(
                Path(__file__).resolve().parent / "no-such-sibling-checkout"
            ),
            [],
            "compare_with_sibling() reported no problems for a sibling path "
            "that does not exist, which is a green check over nothing",
        )

    def test_the_manifest_still_holds_the_number_the_documents_state(self):
        # Without this, deleting one four-line row removes a file from
        # coverage for good with every check in this repository green -- a
        # diff that reads as housekeeping. Found by an adversarial review of
        # the AWS change, which executed it. The count is therefore stated
        # in four places and all four must agree, which is the idiom
        # test_workflow_regressions.py already uses for the COSIGN_VERSION pin
        # after a stale count went unnoticed in the sibling.
        #
        # The manifest itself is a fifteenth mirrored file and is not a row:
        # a file cannot record its own digest. FOURTEEN is the number of rows.
        self.assertEqual(
            len(shared.SHARED_WITH_SIBLING),
            FOURTEEN,
            "a row was added to or removed from the shared-file manifest. That "
            "is a change in what is checked for divergence with the sibling, "
            "not housekeeping: say so, update the count in CLAUDE.md, in the "
            "manifest's docstring and in the 300-validate step comment, and "
            "mirror it into the AWS appliance.",
        )
        for relative in COUNT_IS_STATED_IN:
            with self.subTest(document=relative):
                # Lowercased: the workflow comment opens a sentence with it.
                self.assertIn(
                    FOURTEEN_IN_WORDS,
                    (ROOT / relative).read_text(encoding="utf-8").lower(),
                    "%s no longer states how many files are shared with the "
                    "sibling, so a row could leave the manifest with nothing "
                    "contradicting the prose" % relative,
                )

    def test_the_sibling_comparison_refuses_this_repository_as_its_own_sibling(self):
        # `--sibling .`, a tab-completed path landing on this checkout, or the
        # non-worktree clone beside it: comparing a tree with itself matches
        # every row and prints the strongest green the tool has. Found by an
        # adversarial review of the AWS change, which executed it and got
        # "11 shared files match ... byte for byte".
        problems = shared.compare_with_sibling(ROOT)
        self.assertTrue(
            any("THIS repository" in problem for problem in problems),
            "comparing this repository against itself did not refuse: %r" % problems,
        )

    def test_the_sibling_comparison_refuses_a_tree_it_cannot_identify(self):
        # A directory that is not the AWS appliance is not a sibling, and an
        # unidentified tree must not be compared against at all. `scripts/ci`
        # IS a git repository as far as `git -C` is concerned -- it resolves
        # upward to this checkout -- so what this case covers is a readable
        # repository that is the WRONG repository, caught by the remote-name
        # check rather than by the not-a-repository branch.
        problems = shared.compare_with_sibling(Path(__file__).resolve().parent)
        self.assertTrue(problems, "an unidentifiable sibling was accepted")
        self.assertTrue(
            any(shared.SIBLING_REPOSITORY_NAME in problem for problem in problems),
            "a tree that is not the sibling was not refused by the remote-name "
            "check: %r" % problems,
        )
        self.assertFalse(
            any("DIVERGED" in problem for problem in problems),
            "the comparison ran against a tree it could not identify as the "
            "sibling, instead of refusing before reading anything: %r" % problems,
        )

    def test_the_sibling_comparison_refuses_a_directory_that_is_not_a_repository(self):
        # The branch the AWS copy believed `scripts/ci` exercised and which
        # nothing actually reached: a real directory, outside any checkout,
        # that git cannot read as a repository. Found by an adversarial review
        # of this mirror; it is to be mirrored back into the AWS appliance.
        with tempfile.TemporaryDirectory() as outside:
            resolved, commit, problems = shared.identify_sibling(outside)
            self.assertIsNone(commit)
            self.assertTrue(
                any("not a readable git repository" in problem for problem in problems),
                "a directory that is not a git repository was not refused by "
                "the not-a-repository branch: %r" % problems,
            )

    def test_the_sibling_comparison_refuses_a_revision_it_cannot_read(self):
        # The identification steps run in order and each failure is a refusal,
        # never a skip. There is no argument that reaches the row loop without
        # a resolved sibling and a resolved revision.
        resolved, commit, problems = shared.identify_sibling(
            Path(__file__).resolve().parent / "no-such-sibling-checkout"
        )
        self.assertIsNone(commit)
        self.assertTrue(problems)


if __name__ == "__main__":
    unittest.main(verbosity=2)
