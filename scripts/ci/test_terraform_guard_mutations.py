"""Sandbox mutation probe: what a Terraform guard can and cannot see.

Every guard in `scripts/ci/` that reads `.tf` is a textual assertion about a
source tree. A textual assertion is believable only once something has shown it
refusing what it claims to refuse, and -- just as important -- shown WHICH
assertion refused it. This file copies the tree, applies exactly one mutation,
runs every guard, and requires the set of guards that go red to EQUAL the set
the case names. Not "something failed": a mutation caught by the wrong guard,
or by a guard erroring on a tree it could not read, is not evidence.

Why this exists (issue #105, mirroring the AWS appliance's #140 / PR #144). The
same probe on the sibling repository found three classes of mutation that
`terraform fmt -check` accepts, that Terraform loads exactly as written, and
that the guards did not see:

  * OVERRIDE AND JSON FILES. `override.tf` and `<name>_override.tf` MERGE over
    the blocks they name, and `.tf.json` is loaded exactly like `.tf` while
    matching no `*.tf` glob. All thirteen AWS guards were blind to both. A
    guard that names `modules/security/main.tf` cannot see an `override.tf`
    beside it by construction -- no amount of better globbing fixes that --
    so the answer is a repo-wide refusal, `test_terraform_source_integrity.py`,
    and these cases pin it.

  * NEVER-INSTANTIATED BLOCKS. `count = 0` and `for_each = {}` leave a
    protective resource declared and create none of it. Every AWS guard but
    one was blind. The dangerous direction is specifically a guard asserting
    "this protective resource IS declared" being satisfied by a declaration
    that never instantiates; the refusal is repo-wide for the same reason.

  * BLOCK COMMENTS. A `#`-only stripper lets a multi-line `/* */` through, so a
    commented-out copy of a required line satisfies a "must be present"
    assertion while the line two lines below says something else.

THE SET, NOT THE FACT. `expected` maps guard -> a substring of the assertion
that must appear in that guard's output. A case passes only when exactly those
guards go red, each through the named assertion, and every other guard stays
green. That is what makes a result attributable to the mutation.

NON-TERRAFORM GUARDS run on every case too, and must stay green. A mutation
that also reddens the documentation-model guard is not narrow, and the
conclusions drawn from it would not be either.

NON-VACUITY. UNMUTATED requires the untouched copy to pass: a "must not exist"
assertion passes just as happily on a tree it cannot read. REFUSE_UNREADABLE_TREE
is the other end -- strip the Terraform source out and every Terraform guard
must go red. A guard that stays green on an empty tree is asserting nothing.

FMT-CLEAN. Every mutated tree here passes `terraform fmt -check -recursive`,
checked by hand on 2026-12-12 with Terraform 1.17.3 (the pinned CLI). That is
the whole point: these are configurations a reviewer would see as ordinary and
that CI's own `terraform fmt` step would not flag. It is NOT asserted below,
because the guardrails job has no Terraform CLI -- it is a property of the
mutation bodies, and anyone changing one should re-check it.

LINE ENDINGS. Every case runs twice, once with the whole sandbox normalised to
LF and once to CRLF. `.gitattributes` has pinned every checkout to LF since
AZURE #111 -- before it this repository's files were mixed in git and
`core.autocrlf` differed between a Windows checkout and `ubuntu-latest` -- but
that governs a checkout, not the text a guard is handed, so a guard with a
hardcoded ending is still green locally and red in CI.
`scripts/ci/tf_source.py` normalises on read, and these runs are what says
so.

NOT COVERED HERE. `TerraformToolchainPinTests` in
`test_workflow_regressions.py` reads Terraform too, but it asks git which lock
files are tracked, so its sandbox has to be a staged git repository. It has its
own probe, `test_terraform_toolchain_pin_mutations.py`, which already carries
`JSON_ROOT_WITHOUT_A_LOCK` and `BLOCK_COMMENTED_MODULE_SOURCE_HIDES_A_ROOT`.

Standard library only: CI runs this with a bare `python3`.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI = Path("scripts") / "ci"
TERRAFORM = Path("infra") / "terraform"
ENVIRONMENTS = TERRAFORM / "environments"
MODULES = TERRAFORM / "modules"

SECURITY_MAIN = MODULES / "security" / "main.tf"
COMPUTE_MAIN = MODULES / "compute" / "main.tf"
OBSERVABILITY_MAIN = MODULES / "observability" / "main.tf"
DEV_PLATFORM_MAIN = ENVIRONMENTS / "dev" / "platform" / "main.tf"
DEV_WORKLOAD_MAIN = ENVIRONMENTS / "dev" / "workload" / "main.tf"

INTEGRITY = "test_terraform_source_integrity.py"

#: Guards that read Terraform source. Every one runs on every case.
TERRAFORM_GUARDS = (
    "test_alarm_delivery.py",
    "test_container_apps_private_origin.py",
    "test_database_tier_network.py",
    "test_diagnostic_settings_wiring.py",
    "test_frontdoor_managed_rule_sets.py",
    "test_frontdoor_viewer_header_strip.py",
    "test_least_privilege_rbac.py",
    "test_refuse_destructive_plan.py",
    INTEGRITY,
    "test_workload_root_parity.py",
)

#: Guards that read no Terraform. They run on every case and must stay green,
#: which is what makes "this mutation is narrow" a measured claim.
NON_TERRAFORM_GUARDS = (
    # Reads only an in-memory state document and a temporary catalog file; it
    # never reads infra/terraform (AZURE #198).
    "test_refuse_byo_api_exit.py",
    "test_resolve_rollback_target.py",
    "test_validate_documentation_model.py",
)

COPIED_TREES = (TERRAFORM, Path(".github"), Path("scripts"))
COPIED_FILES = (Path("README.md"), Path("CHANGELOG.md"), Path("CLAUDE.md"), Path(".gitignore"))


def read(path):
    return Path(path).read_bytes().decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))


def substitute(path, old, new, count=1):
    """Replace `old` with `new` in `path`, refusing to no-op.

    The sandbox is normalised to LF before any mutation runs and converted
    afterwards, so anchors are plain LF text.
    """
    text = read(path)
    if text.count(old) < count:
        raise AssertionError("anchor not found in %s: %r" % (path, old))
    write(path, text.replace(old, new, count))


def insert_after(path, anchor, addition):
    substitute(path, anchor, anchor + addition)


# --- mutations: files Terraform reads and a *.tf glob does not ---------------


def _override_tf_relaxes_the_waf_mode(sandbox):
    """`override.tf` MERGES over the block it names. The guard reads main.tf,
    Terraform reads both, and the last word is here."""
    write(
        sandbox / MODULES / "security" / "override.tf",
        'resource "azurerm_cdn_frontdoor_firewall_policy" "platform" {\n'
        '  mode = "Detection"\n'
        "}\n",
    )


def _underscore_override_reopens_the_environment(sandbox):
    """`<name>_override.tf` is the same mechanism under a name no refusal that
    matches only the exact string `override.tf` would catch."""
    write(
        sandbox / MODULES / "compute" / "compute_override.tf",
        'resource "azurerm_container_app_environment" "this" {\n'
        "  internal_load_balancer_enabled = false\n"
        '  public_network_access          = "Enabled"\n'
        "}\n",
    )


def _override_tf_json_drops_the_deny_rule(sandbox):
    """JSON syntax and override semantics at once: two independent blind spots."""
    write(
        sandbox / ENVIRONMENTS / "dev" / "platform" / "override.tf.json",
        '{"resource": {"azurerm_network_security_rule":'
        ' {"database_deny_internet_outbound": {"access": "Allow"}}}}\n',
    )


def _tf_json_adds_an_unguarded_environment(sandbox):
    """A whole new module directory in JSON. Terraform loads it; no `*.tf`
    glob in this repository has ever seen a file with this suffix."""
    write(
        sandbox / MODULES / "edge" / "main.tf.json",
        '{"resource": {"azurerm_container_app_environment":'
        ' {"edge": {"name": "edge", "public_network_access": "Enabled"}}}}\n',
    )


# --- mutations: blocks that are declared and never instantiated --------------


def _count_zero_on_the_deny_internet_rule(sandbox):
    """The rule that stops the database subnet reaching the internet, declared
    and never created. Every assertion that looks for the declaration passes."""
    insert_after(
        sandbox / DEV_PLATFORM_MAIN,
        'resource "azurerm_network_security_rule" "database_deny_internet_outbound" {\n',
        "  count                       = 0\n",
    )


def _count_zero_on_the_security_policy(sandbox):
    """"Prevention" is a property of a policy, and a policy enforces nothing
    until it is associated. `count = 0` removes the association."""
    insert_after(
        sandbox / SECURITY_MAIN,
        'resource "azurerm_cdn_frontdoor_security_policy" "platform" {\n',
        "  count                    = 0\n",
    )


def _for_each_empty_on_the_header_strip_rule(sandbox):
    """`for_each = {}` is the same hole spelled differently, and a refusal
    written only against `count` would miss it."""
    insert_after(
        sandbox / SECURITY_MAIN,
        'resource "azurerm_cdn_frontdoor_rule" "strip_viewer_client_ip_headers" {\n',
        "  for_each                  = {}\n",
    )


def _for_each_empty_on_the_diagnostic_setting(sandbox):
    """No diagnostic setting means no logs, and no logs means every alert and
    every forensic answer is silently gone. Spelled with `for_each` because the
    resource already has one -- `count` beside it would not even load, and a
    mutation Terraform rejects proves nothing about a guard."""
    substitute(
        sandbox / OBSERVABILITY_MAIN,
        "  for_each = local.diagnostic_targets\n",
        "  for_each = {}\n",
    )


def _count_zero_on_the_storage_private_endpoint(sandbox):
    insert_after(
        sandbox / SECURITY_MAIN,
        'resource "azurerm_private_endpoint" "storage_blob" {\n',
        "  count               = 0\n",
    )


# --- mutations: block comments ----------------------------------------------


def _block_comment_hides_the_public_access_setting(sandbox):
    """A multi-line `/* */` copy of the safe line, with the real line reopening
    the origin. A `#`-only stripper reads the commented copy as an assignment
    and the guard is satisfied."""
    substitute(
        sandbox / DEV_WORKLOAD_MAIN,
        "  container_apps_internal_only         = true\n"
        '  container_apps_public_network_access = "Disabled"\n',
        # The comment ends the alignment group, so `terraform fmt` wants the
        # line above it unpadded. Written the way fmt would write it: the
        # point of these cases is a tree that really ships.
        "  container_apps_internal_only = true\n"
        "  /*\n"
        '  container_apps_public_network_access = "Disabled"\n'
        "  */\n"
        '  container_apps_public_network_access = "Enabled"\n',
    )


def _single_line_block_comment_hides_the_waf_mode(sandbox):
    """The one-line spelling. On the sibling repository this was caught only by
    accident -- `/*` displaced the attribute off the line start and broke a
    `^\\s*` anchor -- not because anything understood it was a comment."""
    substitute(
        sandbox / SECURITY_MAIN,
        "  mode = var.frontdoor_waf_mode\n",
        '  /* mode = var.frontdoor_waf_mode */ mode = "Detection"\n',
    )


# --- mutations the guards must NOT fire on -----------------------------------


def _unmutated(sandbox):
    return None


def _slash_star_in_a_string_and_in_a_comment_is_not_a_comment(sandbox):
    """Both regression cases that broke an earlier single-regex stripper, added
    where no guard expects them. `["/*"]` must stay code and `# ... /auth/* ...`
    must stay a comment; getting either wrong deletes the rest of the file and
    turns every later assertion vacuous-green, which is worse than a red."""
    insert_after(
        sandbox / MODULES / "security" / "locals.tf",
        "locals {\n",
        '  # The WAF security policy covers the /auth/* and /api/auth/* paths.\n'
        '  guard_probe_patterns = ["/*"]\n',
    )


def _refuse_unreadable_tree(sandbox):
    """Non-vacuity. With the Terraform source gone every Terraform guard must
    go red; one that stays green was asserting nothing in the first place."""
    for path in sorted((sandbox / TERRAFORM).rglob("*.tf")):
        path.unlink()


#: (name, mutate, {guard: substring of the assertion that must name it})
MUTATIONS = (
    ("UNMUTATED", _unmutated, {}),
    (
        "SLASH_STAR_IN_A_STRING_AND_IN_A_COMMENT",
        _slash_star_in_a_string_and_in_a_comment_is_not_a_comment,
        {},
    ),
    (
        "OVERRIDE_TF_RELAXES_THE_WAF_MODE",
        _override_tf_relaxes_the_waf_mode,
        {INTEGRITY: "test_no_override_or_json_terraform_file_exists",
         "test_container_apps_private_origin.py": "test_no_terraform_override_or_json_files_exist"},
    ),
    (
        "UNDERSCORE_OVERRIDE_REOPENS_THE_ENVIRONMENT",
        _underscore_override_reopens_the_environment,
        {INTEGRITY: "test_no_override_or_json_terraform_file_exists",
         "test_container_apps_private_origin.py": "test_no_terraform_override_or_json_files_exist"},
    ),
    (
        "OVERRIDE_TF_JSON_DROPS_THE_DENY_RULE",
        _override_tf_json_drops_the_deny_rule,
        {INTEGRITY: "test_no_override_or_json_terraform_file_exists",
         "test_container_apps_private_origin.py": "test_no_terraform_override_or_json_files_exist"},
    ),
    (
        "TF_JSON_ADDS_AN_UNGUARDED_ENVIRONMENT",
        _tf_json_adds_an_unguarded_environment,
        {INTEGRITY: "test_no_override_or_json_terraform_file_exists",
         "test_container_apps_private_origin.py": "test_no_terraform_override_or_json_files_exist"},
    ),
    (
        "COUNT_ZERO_ON_THE_DENY_INTERNET_RULE",
        _count_zero_on_the_deny_internet_rule,
        {INTEGRITY: "test_no_block_is_declared_and_never_instantiated"},
    ),
    (
        "COUNT_ZERO_ON_THE_SECURITY_POLICY",
        _count_zero_on_the_security_policy,
        {INTEGRITY: "test_no_block_is_declared_and_never_instantiated",
         "test_container_apps_private_origin.py": "test_guarded_resources_are_not_disabled_by_a_meta_argument"},
    ),
    (
        "FOR_EACH_EMPTY_ON_THE_HEADER_STRIP_RULE",
        _for_each_empty_on_the_header_strip_rule,
        {INTEGRITY: "test_no_block_is_declared_and_never_instantiated"},
    ),
    (
        "FOR_EACH_EMPTY_ON_THE_DIAGNOSTIC_SETTING",
        _for_each_empty_on_the_diagnostic_setting,
        {INTEGRITY: "test_no_block_is_declared_and_never_instantiated",
         "test_diagnostic_settings_wiring.py": "test_the_observability_gate_is_the_one_the_resource_depends_on"},
    ),
    (
        "COUNT_ZERO_ON_THE_STORAGE_PRIVATE_ENDPOINT",
        _count_zero_on_the_storage_private_endpoint,
        {INTEGRITY: "test_no_block_is_declared_and_never_instantiated"},
    ),
    (
        "BLOCK_COMMENT_HIDES_THE_PUBLIC_ACCESS_SETTING",
        _block_comment_hides_the_public_access_setting,
        {"test_container_apps_private_origin.py": "test_workload_roots_disable_public_network_access"},
    ),
    (
        "SINGLE_LINE_BLOCK_COMMENT_HIDES_THE_WAF_MODE",
        _single_line_block_comment_hides_the_waf_mode,
        {"test_container_apps_private_origin.py": "test_waf_policy_mode_is_read_from_the_variable"},
    ),
    ("REFUSE_UNREADABLE_TREE", _refuse_unreadable_tree, {}),
)

#: Text files whose line endings the CRLF pass rewrites.
_TEXT_SUFFIXES = (".tf", ".hcl", ".json", ".yml", ".yaml", ".py", ".sh", ".md", ".ps1", ".js")


def build_sandbox(destination):
    destination.mkdir(parents=True)
    for relative in COPIED_TREES:
        shutil.copytree(
            ROOT / relative,
            destination / relative,
            ignore=shutil.ignore_patterns("__pycache__", ".terraform"),
        )
    for relative in COPIED_FILES:
        if (ROOT / relative).exists():
            shutil.copyfile(ROOT / relative, destination / relative)
    # Normalise to LF first, so every anchor in this file is plain LF text and
    # the CRLF pass is a single conversion at the end rather than a guess.
    _convert(destination, "\n")
    return destination


def _convert(sandbox, ending):
    for path in sandbox.rglob("*"):
        if not path.is_file() or path.suffix not in _TEXT_SUFFIXES:
            continue
        text = path.read_bytes().decode("utf-8", "surrogateescape")
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        if ending != "\n":
            text = text.replace("\n", ending)
        path.write_bytes(text.encode("utf-8", "surrogateescape"))


def run_guard(sandbox, guard):
    completed = subprocess.run(
        [sys.executable, str(sandbox / CI / guard)],
        capture_output=True,
        text=True,
        cwd=str(sandbox),
        env={**os.environ, "CNA_TERRAFORM_MUTATION_PROBE": "1"},
    )
    return completed.returncode, completed.stdout + completed.stderr


def probe(sandbox, guards):
    return {guard: run_guard(sandbox, guard) for guard in guards}


class GuardMutationProbeTests(unittest.TestCase):
    maxDiff = None

    def test_every_named_guard_exists(self):
        for guard in TERRAFORM_GUARDS + NON_TERRAFORM_GUARDS:
            self.assertTrue(
                (ROOT / CI / guard).is_file(),
                "%s is named here but not in scripts/ci/; the probe would "
                "silently stop covering it" % guard,
            )

    def test_every_expectation_names_a_guard_that_runs(self):
        for name, _, expected in MUTATIONS:
            for guard in expected:
                self.assertIn(
                    guard,
                    TERRAFORM_GUARDS,
                    "%s expects %s, which this probe does not run" % (name, guard),
                )

    def test_each_mutation_reddens_exactly_the_guards_it_names(self):
        guards = TERRAFORM_GUARDS + NON_TERRAFORM_GUARDS
        for ending, label in (("\n", "LF"), ("\r\n", "CRLF")):
            for name, mutate, expected in MUTATIONS:
                with self.subTest(mutation=name, endings=label):
                    with tempfile.TemporaryDirectory() as directory:
                        sandbox = build_sandbox(Path(directory) / "tree")
                        mutate(sandbox)
                        _convert(sandbox, ending)
                        results = probe(sandbox, guards)
                    if name == "REFUSE_UNREADABLE_TREE":
                        green = sorted(
                            guard
                            for guard in TERRAFORM_GUARDS
                            if results[guard][0] == 0
                        )
                        self.assertEqual(
                            green,
                            [],
                            "with every .tf file removed these guards still "
                            "passed, so they assert nothing about the tree: %s"
                            % green,
                        )
                        continue
                    red = sorted(
                        guard for guard in guards if results[guard][0] != 0
                    )
                    self.assertEqual(
                        red,
                        sorted(expected),
                        "%s (%s) reddened %s; the case names %s. A mutation "
                        "caught by a guard it does not name, or missed by one "
                        "it does, is not evidence.\n%s"
                        % (
                            name,
                            label,
                            red,
                            sorted(expected),
                            "\n".join(
                                "---- %s (exit %d)\n%s"
                                % (guard, results[guard][0], results[guard][1][-4000:])
                                for guard in red + sorted(set(expected) - set(red))
                            ),
                        ),
                    )
                    for guard, assertion in expected.items():
                        self.assertIn(
                            assertion,
                            results[guard][1],
                            "%s (%s) failed %s, but not through %s. A mutation "
                            "caught by the wrong assertion is not evidence that "
                            "%s works.\n%s"
                            % (name, label, guard, assertion, assertion, results[guard][1][-4000:]),
                        )


def _matrix():
    """Developer aid: print the guard x case exit-code grid and exit.

    `GUARD_MUTATION_MATRIX=1 python scripts/ci/test_terraform_guard_mutations.py`.
    This is how the blind spots in issue #105 were measured rather than assumed;
    it is not part of the assertions above.
    """
    guards = [g for g in TERRAFORM_GUARDS + NON_TERRAFORM_GUARDS if (ROOT / CI / g).is_file()]
    print("case".ljust(46) + "".join(g[5:22].ljust(19) for g in guards))
    for name, mutate, _ in MUTATIONS:
        with tempfile.TemporaryDirectory() as directory:
            sandbox = build_sandbox(Path(directory) / "tree")
            mutate(sandbox)
            results = probe(sandbox, guards)
        print(
            name.ljust(46)
            + "".join(
                ("RED" if results[g][0] else "green").ljust(19) for g in guards
            )
        )


if __name__ == "__main__":
    if os.environ.get("GUARD_MUTATION_MATRIX"):
        _matrix()
    else:
        unittest.main()
