"""Negative self-test: every defence in TerraformToolchainPinTests must fail on a
tree where that defence is the only thing broken.

The guard lives in `scripts/ci/test_workflow_regressions.py` (issue #97). It makes
two claims: that the Terraform CLI version is written in exactly one place and
reached from every job that runs Terraform, and that every Terraform ROOT carries
a tracked `.terraform.lock.hcl` while no module directory does. Neither claim is
believable until something shows the guard refusing what it says it refuses.

This repository has twice paid for the alternative. An earlier private-origin
guard was green while an independent review walked past it 29 times, and the
first mutation harness written for it proved only that the guard caught the
mutations it had been written against. The classes that actually defeat a
textual guard are sampled here on purpose:

  * COMMENTS AND STRINGS. A `#` or `/* */` `source = "../x"` makes a ROOT look
    like a module and excuses it from needing a lock file. A `terraform plan`
    inside a quoted summary string or a heredoc is prose, not an invocation --
    350 and 360 both write one, so a guard that reads it as a call would fire
    on correct code and be deleted.
  * FILES THE SWEEP DID NOT ENUMERATE. `.tf.json` is loaded exactly like `.tf`
    and matches no `*.tf` glob. A `.yaml` workflow is a workflow. A composite
    action under `.github/actions/` can call the upstream installer as easily
    as a workflow can -- and this change adds one, so the sweep has to cover
    the directory it just created.
  * PATHS NOT ON A HARDCODED LIST. A new `environments/<env>/<stack>` is the
    way a root arrives unguarded. `300-validate` enumerates four roots in a
    shell loop; the guard discovers them, and NESTED_ENVIRONMENT_ROOT and
    JSON_ROOT are what makes that difference real rather than stylistic.
  * ORDER AND REACHABILITY. Installing the pinned CLI after the first
    `terraform` call installs nothing in time.

UNMUTATED matters as much as any of them. A "must not exist" assertion passes
just as happily on a tree it cannot read as on one that is correct, so a
sandbox missing something the guard reads would turn every case below green
while proving nothing. UNMUTATED requires the untouched copy to PASS, so a
failure elsewhere is attributable to its mutation. SUMMARY_TEXT_IS_NOT_A_CALL
and COMMENTED_MODULE_CALL_IS_STILL_NOT_A_CALLER are the other direction: they
require the guard to stay quiet on trees it must not complain about.

How it works: each case copies the parts of the tree the guard reads into a
temporary directory, mutates exactly one thing, initializes a git repository
there and stages everything -- the guard asks git which lock files are tracked,
so the sandbox has to be able to answer -- then runs the guard as a subprocess.
The guard resolves its own root from `Path(__file__).resolve().parents[2]`, so
a copy at the same relative path scans the copy and nothing reaches the real
repository. Only `TerraformToolchainPinTests` is run: the rest of
`test_workflow_regressions.py` reads files outside this sandbox, and a failure
there would mask the case under test. Each case names the test method it
expects to break, so a mutation that fails the run for an unrelated reason does
not count as caught.

LINE ENDINGS. `.gitattributes` pins every checkout to LF since AZURE #111;
before it this repository's index was genuinely mixed -- `modules/compute/`
held LF files next to CRLF ones -- and a Windows checkout presented all of
them as CRLF. The normalisation stays, because these fixtures are written
here rather than checked out: anchors are matched with `\r?\n` and new text is
written with whatever ending the file already uses. An earlier guard in this
repository hardcoded CRLF and was red on `ubuntu-latest` while green locally.

Standard library only: CI runs this with a bare `python3`.
"""

import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GUARD = Path("scripts") / "ci" / "test_workflow_regressions.py"
GUARD_CLASS = "TerraformToolchainPinTests"

TERRAFORM = Path("infra") / "terraform"
ENVIRONMENTS = TERRAFORM / "environments"
MODULES = TERRAFORM / "modules"
ACTION = Path(".github") / "actions" / "setup-terraform" / "action.yml"
WORKFLOWS = Path(".github") / "workflows"
VALIDATE = WORKFLOWS / "300-validate.yml"
DRIFT_DEV = WORKFLOWS / "350-drift-dev.yml"
TEARDOWN = WORKFLOWS / "330-teardown.yml"
LOCK = ".terraform.lock.hcl"

COMPOSITE_USES = "uses: ./.github/actions/setup-terraform"
#: A real SHA pin, copied from the composite so the upstream-direct cases look
#: exactly like the code this change removed.
UPSTREAM_PIN = (
    "uses: hashicorp/setup-terraform@dfe3c3f87815947d99a8997f908cb6525fc44e9e  # v4.0.1"
)

# Copied into every sandbox: everything the guard reads, and nothing else.
# `.gitignore` comes too, because the sandbox stages files with git and an
# ignore rule is one of the ways a lock file stops being tracked.
COPIED = (TERRAFORM, Path(".github"), Path("scripts"))
COPIED_FILES = (Path(".gitignore"), Path("CLAUDE.md"))


def read(path):
    """Read preserving line endings, so an anchor is matched against the real bytes."""
    return path.read_text(encoding="utf-8", newline="")


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="")


def eol_of(text):
    """The line ending `text` already uses. See the module docstring: the tree is mixed."""
    return "\r\n" if "\r\n" in text else "\n"


def substitute(path, old, new, count=1):
    """Replace `old` with `new` in `path`, newline-agnostically, refusing to no-op."""
    text = read(path)
    pattern = re.compile(r"\r?\n".join(re.escape(part) for part in old.split("\n")))
    end = eol_of(text)
    replacement = end.join(new.split("\n"))
    text, done = pattern.subn(lambda _: replacement, text, count=count)
    if done == 0:
        raise AssertionError("anchor not found in %s: %r" % (path, old))
    write(path, text)


def append_line(path, line):
    text = read(path)
    end = eol_of(text)
    write(path, text.rstrip("\r\n") + end + end.join(line.split("\n")) + end)


def root_dir(sandbox, name):
    return sandbox / ENVIRONMENTS / name


#: The shape `300-validate` must keep (issue #109): ask the shared discovery,
#: read its answers. Spelled out here so a mutation can put the old list back.
ROOTS_ASSIGNMENT = '          roots="$(python3 scripts/ci/terraform_roots.py)"'
DISCOVERED_LOOP = (
    ROOTS_ASSIGNMENT + "\n"
    "          while IFS= read -r dir; do\n"
    '            [ -n "${dir}" ] || continue'
)
HARDCODED_LOOP = (
    "          for root in dev/platform dev/workload prod/platform prod/workload; do\n"
    '            dir="infra/terraform/environments/${root}"'
)
HERE_STRING = '          done <<< "${roots}"'


def add_environment_root(sandbox, name, under="dev"):
    """A new `environments/<under>/<name>` root, complete and correct.

    Copied from `dev/platform` so its `required_providers` and its lock file
    agree with every other root: the #97 assertions must all stay green, or a
    case built on this would be caught by the wrong one. The `tests/` directory
    is deliberately not copied -- a root without a test suite must not change
    what `terraform test` covers.
    """
    source = root_dir(sandbox, "dev/platform")
    destination = sandbox / ENVIRONMENTS / under / name
    destination.mkdir(parents=True)
    for leaf in ("providers.tf", LOCK):
        shutil.copyfile(source / leaf, destination / leaf)
    return destination


def any_lock(sandbox, name=None):
    return root_dir(sandbox, name or "dev/platform") / LOCK


# --- mutations -------------------------------------------------------------


def upstream_action_in_a_workflow(sandbox):
    substitute(sandbox / VALIDATE, COMPOSITE_USES, UPSTREAM_PIN)


def upstream_action_in_a_yaml_workflow(sandbox):
    """`*.yml` is a convention. Terraform's installer runs just as well from `*.yaml`."""
    source = sandbox / VALIDATE
    write(sandbox / WORKFLOWS / "300-extra.yaml", read(source))
    substitute(sandbox / WORKFLOWS / "300-extra.yaml", COMPOSITE_USES, UPSTREAM_PIN)


def upstream_action_in_another_composite(sandbox):
    """A second composite action is the obvious place for this to come back."""
    write(
        sandbox / ".github" / "actions" / "helper" / "action.yml",
        "name: helper\ndescription: x\nruns:\n  using: composite\n  steps:\n"
        "    - %s\n      with:\n        terraform_wrapper: false\n" % UPSTREAM_PIN,
    )


def composite_drops_the_version(sandbox):
    substitute(sandbox / ACTION, "        terraform_version: 1.17.3\n", "")


def composite_pins_a_range(sandbox):
    substitute(
        sandbox / ACTION, "terraform_version: 1.17.3", 'terraform_version: "~> 1.17"'
    )


def composite_pins_latest(sandbox):
    substitute(
        sandbox / ACTION, "terraform_version: 1.17.3", 'terraform_version: "latest"'
    )


def composite_unpins_the_upstream_sha(sandbox):
    substitute(
        sandbox / ACTION,
        "hashicorp/setup-terraform@dfe3c3f87815947d99a8997f908cb6525fc44e9e",
        "hashicorp/setup-terraform@v4",
    )


def composite_enables_the_wrapper(sandbox):
    substitute(sandbox / ACTION, "terraform_wrapper: false", "terraform_wrapper: true")


def call_site_overrides_the_version(sandbox):
    substitute(
        sandbox / VALIDATE,
        COMPOSITE_USES,
        COMPOSITE_USES + "\n        with:\n          terraform_version: 1.9.0",
    )


def setup_step_removed(sandbox):
    substitute(
        sandbox / DRIFT_DEV,
        "      - name: Set up Terraform\n"
        "        # The Terraform CLI version is pinned once, in the composite action.\n"
        "        " + COMPOSITE_USES + "\n",
        "",
    )


def setup_step_runs_too_late(sandbox):
    """Installing the pinned CLI after the first call installs nothing in time."""
    path = sandbox / VALIDATE
    substitute(
        path,
        "      - name: Set up Terraform\n"
        "        # The Terraform CLI version is pinned once, in the composite action.\n"
        "        " + COMPOSITE_USES + "\n",
        "",
    )
    append_line(
        path,
        "      - name: Set up Terraform\n        " + COMPOSITE_USES,
    )


def new_job_runs_terraform_unpinned(sandbox):
    append_line(
        sandbox / TEARDOWN,
        "  stray-plan:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: plan\n"
        "        run: terraform -chdir=infra/terraform/environments/dev/platform plan",
    )


def new_job_runs_terraform_in_a_substitution(sandbox):
    """`$(terraform output -raw ...)` is how 210 reads state. Command position inside `$( )`."""
    append_line(
        sandbox / TEARDOWN,
        "  stray-output:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: read\n"
        "        run: NAME=$(terraform output -raw storage_account_name)",
    )


def new_job_runs_terraform_behind_a_negation(sandbox):
    append_line(
        sandbox / TEARDOWN,
        "  stray-validate:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: check\n"
        "        run: |\n"
        "          if ! terraform validate; then exit 1; fi",
    )


def required_version_excludes_the_pin(sandbox):
    substitute(
        sandbox / ENVIRONMENTS / "dev" / "platform" / "providers.tf",
        'required_version = ">= 1.9.0, < 2.0.0"',
        'required_version = ">= 1.18.0, < 2.0.0"',
    )


def module_required_version_excludes_the_pin(sandbox):
    """A module's `required_version` stops the run just as hard as a root's."""
    substitute(
        sandbox / MODULES / "ai" / "providers.tf",
        'required_version = "~> 1.9"',
        'required_version = "~> 1.16.0"',
    )


def root_loses_its_lock_file(sandbox):
    (sandbox / ENVIRONMENTS / "dev" / "workload" / LOCK).unlink()


def lock_file_is_present_but_untracked(sandbox):
    """On disk and ignored. The file is right there; Terraform still re-resolves
    for anyone who clones, because the clone does not have it."""
    append_line(
        sandbox / ".gitignore",
        "infra/terraform/environments/prod/workload/.terraform.lock.hcl",
    )


def lock_file_returns_to_a_module(sandbox):
    shutil.copyfile(any_lock(sandbox), sandbox / MODULES / "compute" / LOCK)


def lock_file_returns_to_the_ai_module(sandbox):
    """The exact file #97 removed, back where Terraform will never read it."""
    shutil.copyfile(any_lock(sandbox), sandbox / MODULES / "ai" / LOCK)


def lock_file_covers_one_platform(sandbox):
    """`terraform providers lock -platform=linux_amd64` alone: one h1 per provider."""
    path = any_lock(sandbox)
    text = read(path)
    out, seen_in_block = [], False
    for line in text.splitlines(keepends=True):
        if line.strip().startswith("hashes = ["):
            seen_in_block = False
        if '"h1:' in line:
            if seen_in_block:
                continue
            seen_in_block = True
        out.append(line)
    write(path, "".join(out))


def required_provider_is_not_locked(sandbox):
    substitute(
        sandbox / ENVIRONMENTS / "dev" / "platform" / "providers.tf",
        "    time = {",
        '    null = {\n      source  = "hashicorp/null"\n      version = "~> 3.2"\n    }\n    time = {',
    )


def roots_disagree_on_a_provider(sandbox):
    path = any_lock(sandbox, "prod/platform")
    text = read(path)
    match = re.search(r'(provider "registry.terraform.io/hashicorp/azurerm".*?version\s*=\s*)"([^"]+)"', text, re.DOTALL)
    if match is None:
        raise AssertionError("azurerm not found in %s" % path)
    write(path, text[: match.end(1)] + '"4.0.0"' + text[match.end() :])


def nested_environment_root_without_a_lock(sandbox):
    """The shape a hardcoded `for root in dev/platform dev/workload ...` misses."""
    write(
        sandbox / ENVIRONMENTS / "dev" / "extra" / "providers.tf",
        'terraform {\n  required_version = ">= 1.9.0, < 2.0.0"\n  backend "azurerm" {}\n'
        '  required_providers {\n    azurerm = {\n      source  = "hashicorp/azurerm"\n'
        '      version = "~> 4.0"\n    }\n  }\n}\n',
    )


def json_root_without_a_lock(sandbox):
    """`.tf.json` is loaded like `.tf` and matches no `*.tf` glob."""
    write(
        sandbox / ENVIRONMENTS / "prod" / "jsonstack" / "main.tf.json",
        '{"terraform": [{"required_version": ">= 1.9.0, < 2.0.0",'
        ' "required_providers": [{"azurerm": {"source": "hashicorp/azurerm",'
        ' "version": "~> 4.0"}}]}]}\n',
    )


def commented_module_source_hides_a_root(sandbox):
    """`#` a module call at a root and the root looks like a module: lock file excused."""
    root_loses_its_lock_file(sandbox)
    append_line(
        sandbox / MODULES / "compute" / "main.tf",
        '# source = "../../environments/dev/workload"',
    )


def block_commented_module_source_hides_a_root(sandbox):
    """Same escape through `/* */`, which a line-oriented stripper misses."""
    root_loses_its_lock_file(sandbox)
    append_line(
        sandbox / MODULES / "compute" / "main.tf",
        '/* source = "../../environments/dev/workload" */',
    )


def every_root_is_called_as_a_module(sandbox):
    """Discovery returning nothing would make every lock assertion vacuous."""
    for name in ("dev/platform", "dev/workload", "prod/platform", "prod/workload"):
        append_line(
            sandbox / MODULES / "compute" / "main.tf",
            'module "hide_%s" {\n  source = "../../environments/%s"\n}'
            % (name.replace("/", "_"), name),
        )


def a_module_loses_its_only_caller(sandbox):
    """An unreferenced module is not a module. It must surface, not be assumed safe."""
    for name in ("dev", "prod"):
        substitute(
            sandbox / ENVIRONMENTS / name / "workload" / "main.tf",
            '"../../../modules/ai"',
            '"../../../modules/identity"',
        )


def claude_md_stops_naming_the_source_of_truth(sandbox):
    """Rewrite the convention out of CLAUDE.md while every mechanism stays.

    The cosign precedent: the sentence described two places while eight files
    carried the pin. A reader who cannot find where the version lives bumps it
    at a call site, which is the defect this section exists to stop.
    """
    substitute(
        sandbox / Path("CLAUDE.md"),
        ".github/actions/setup-terraform/action.yml",
        "the usual place",
    )


def validate_hardcodes_its_root_list(sandbox):
    """Back to a list in the workflow: a second source of truth (issue #109)."""
    substitute(
        sandbox / VALIDATE,
        DISCOVERED_LOOP,
        HARDCODED_LOOP,
    )
    substitute(sandbox / VALIDATE, HERE_STRING, "          done")


def validate_drops_a_root_from_its_loop(sandbox):
    """Discovery is still called; one of its answers is filtered out.

    The textual assertion cannot see this -- the step still invokes the shared
    discovery and still names no path. Only running the step does.
    """
    substitute(
        sandbox / VALIDATE,
        ROOTS_ASSIGNMENT,
        '          roots="$(python3 scripts/ci/terraform_roots.py | head -n 1)"',
    )


def validate_tests_the_roots_without_suites(sandbox):
    """`terraform test` over every root, not the ones that have tests.

    Since issue #140 every committed root carries a suite, so on the real tree
    "every root" and "every root with a suite" are the same set and the
    substitution alone is an equivalent mutant: nothing could tell it apart. A
    root without a suite (complete and correct otherwise; see
    `add_environment_root`) makes the two sets differ again, so the case still
    measures the assertion rather than the current shape of the tree.
    """
    add_environment_root(sandbox, "nosuite")
    substitute(
        sandbox / VALIDATE,
        'roots="$(python3 scripts/ci/terraform_roots.py --with-tests)"',
        'roots="$(python3 scripts/ci/terraform_roots.py)"',
    )


def validate_fmt_stops_being_recursive(sandbox):
    """Without `-recursive`, fmt reads one directory and passes on the rest."""
    substitute(
        sandbox / VALIDATE,
        "terraform fmt -check -recursive infra/terraform/",
        "terraform fmt -check infra/terraform/",
    )


def new_root_is_locked_but_never_validated(sandbox):
    """The defect issue #109 was filed about, reproduced end to end.

    A new `environments/<env>/<stack>` arrives carrying its lock file, so every
    #97 assertion is satisfied, and the workflow's hardcoded loop has never
    heard of it. Before the fix the build was green and the root was never
    `fmt`-checked or `validate`d.
    """
    add_environment_root(sandbox, "extra")
    validate_hardcodes_its_root_list(sandbox)


# --- mutations the guard must NOT fire on ----------------------------------


def summary_text_is_not_a_call(sandbox):
    """Prose naming terraform, in a quoted string and in a heredoc. 350 and 360
    already write the quoted form; a guard that reads it as an invocation would
    demand a setup step in a job that runs nothing."""
    append_line(
        sandbox / TEARDOWN,
        "  stray-summary:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: say\n"
        "        run: |\n"
        '          SUMMARY="The drift check did not complete (a `terraform init` error)."\n'
        "          cat <<'EOF'\n"
        "          terraform plan was not run by this job\n"
        "          EOF\n"
        '          echo "$SUMMARY"',
    )


def commented_module_call_is_still_not_a_caller(sandbox):
    """The same comment as COMMENTED_MODULE_SOURCE_HIDES_A_ROOT, with the lock file
    left in place. The tree is correct; the guard must stay quiet."""
    append_line(
        sandbox / MODULES / "compute" / "main.tf",
        '# source = "../../environments/dev/workload"',
    )


def a_new_root_needs_no_edit_to_300(sandbox):
    """The acceptance criterion of issue #109, as a case that must stay green.

    A root appears in the tree with its lock file and nothing else changes.
    Discovery finds it, the workflow step reaches it, and the guard is quiet.
    Paired with NEW_ROOT_IS_LOCKED_BUT_NEVER_VALIDATED above, which is the same
    tree with the workflow reverted to its list: red there, green here.
    """
    add_environment_root(sandbox, "covered")


MUTATIONS = (
    ("UNMUTATED", lambda sandbox: None, None),
    ("SUMMARY_TEXT_IS_NOT_A_CALL", summary_text_is_not_a_call, None),
    (
        "COMMENTED_MODULE_CALL_IS_STILL_NOT_A_CALLER",
        commented_module_call_is_still_not_a_caller,
        None,
    ),
    (
        "UPSTREAM_ACTION_IN_A_WORKFLOW",
        upstream_action_in_a_workflow,
        "test_nothing_but_the_composite_calls_the_upstream_action",
    ),
    (
        "UPSTREAM_ACTION_IN_A_YAML_WORKFLOW",
        upstream_action_in_a_yaml_workflow,
        "test_nothing_but_the_composite_calls_the_upstream_action",
    ),
    (
        "UPSTREAM_ACTION_IN_ANOTHER_COMPOSITE",
        upstream_action_in_another_composite,
        "test_nothing_but_the_composite_calls_the_upstream_action",
    ),
    (
        "COMPOSITE_DROPS_THE_VERSION",
        composite_drops_the_version,
        "test_the_composite_pins_an_exact_terraform_version",
    ),
    (
        "COMPOSITE_PINS_A_RANGE",
        composite_pins_a_range,
        "test_the_composite_pins_an_exact_terraform_version",
    ),
    (
        "COMPOSITE_PINS_LATEST",
        composite_pins_latest,
        "test_the_composite_pins_an_exact_terraform_version",
    ),
    (
        "COMPOSITE_UNPINS_THE_UPSTREAM_SHA",
        composite_unpins_the_upstream_sha,
        "test_the_composite_pins_the_upstream_action_by_sha",
    ),
    (
        "COMPOSITE_ENABLES_THE_WRAPPER",
        composite_enables_the_wrapper,
        "test_the_composite_disables_the_output_wrapper",
    ),
    (
        "CALL_SITE_OVERRIDES_THE_VERSION",
        call_site_overrides_the_version,
        "test_no_call_site_passes_the_version_itself",
    ),
    (
        "SETUP_STEP_REMOVED",
        setup_step_removed,
        "test_every_job_that_runs_terraform_installs_the_pinned_cli_first",
    ),
    (
        "SETUP_STEP_RUNS_TOO_LATE",
        setup_step_runs_too_late,
        "test_every_job_that_runs_terraform_installs_the_pinned_cli_first",
    ),
    (
        "NEW_JOB_RUNS_TERRAFORM_UNPINNED",
        new_job_runs_terraform_unpinned,
        "test_every_job_that_runs_terraform_installs_the_pinned_cli_first",
    ),
    (
        "NEW_JOB_RUNS_TERRAFORM_IN_A_SUBSTITUTION",
        new_job_runs_terraform_in_a_substitution,
        "test_every_job_that_runs_terraform_installs_the_pinned_cli_first",
    ),
    (
        "NEW_JOB_RUNS_TERRAFORM_BEHIND_A_NEGATION",
        new_job_runs_terraform_behind_a_negation,
        "test_every_job_that_runs_terraform_installs_the_pinned_cli_first",
    ),
    (
        "REQUIRED_VERSION_EXCLUDES_THE_PIN",
        required_version_excludes_the_pin,
        "test_the_pinned_cli_satisfies_every_declared_required_version",
    ),
    (
        "MODULE_REQUIRED_VERSION_EXCLUDES_THE_PIN",
        module_required_version_excludes_the_pin,
        "test_the_pinned_cli_satisfies_every_declared_required_version",
    ),
    (
        "ROOT_LOSES_ITS_LOCK_FILE",
        root_loses_its_lock_file,
        "test_every_root_has_a_tracked_lock_file",
    ),
    (
        "LOCK_FILE_IS_PRESENT_BUT_UNTRACKED",
        lock_file_is_present_but_untracked,
        "test_every_root_has_a_tracked_lock_file",
    ),
    (
        "NESTED_ENVIRONMENT_ROOT_WITHOUT_A_LOCK",
        nested_environment_root_without_a_lock,
        "test_every_root_has_a_tracked_lock_file",
    ),
    (
        "JSON_ROOT_WITHOUT_A_LOCK",
        json_root_without_a_lock,
        "test_every_root_has_a_tracked_lock_file",
    ),
    (
        "COMMENTED_MODULE_SOURCE_HIDES_A_ROOT",
        commented_module_source_hides_a_root,
        "test_every_root_has_a_tracked_lock_file",
    ),
    (
        "BLOCK_COMMENTED_MODULE_SOURCE_HIDES_A_ROOT",
        block_commented_module_source_hides_a_root,
        "test_every_root_has_a_tracked_lock_file",
    ),
    (
        "LOCK_FILE_RETURNS_TO_A_MODULE",
        lock_file_returns_to_a_module,
        "test_no_module_directory_carries_a_lock_file",
    ),
    (
        "LOCK_FILE_RETURNS_TO_THE_AI_MODULE",
        lock_file_returns_to_the_ai_module,
        "test_no_module_directory_carries_a_lock_file",
    ),
    (
        "LOCK_FILE_COVERS_ONE_PLATFORM",
        lock_file_covers_one_platform,
        "test_every_lock_file_covers_the_required_platforms",
    ),
    (
        "REQUIRED_PROVIDER_IS_NOT_LOCKED",
        required_provider_is_not_locked,
        "test_every_required_provider_is_in_its_root_lock_file",
    ),
    (
        "CLAUDE_MD_STOPS_NAMING_THE_SOURCE_OF_TRUTH",
        claude_md_stops_naming_the_source_of_truth,
        "test_claude_md_names_the_single_source_of_truth",
    ),
    (
        "ROOTS_DISAGREE_ON_A_PROVIDER",
        roots_disagree_on_a_provider,
        "test_the_roots_agree_on_every_provider_they_share",
    ),
    (
        "EVERY_ROOT_IS_CALLED_AS_A_MODULE",
        every_root_is_called_as_a_module,
        "test_the_root_inventory_is_discovered_and_not_empty",
    ),
    (
        "A_MODULE_LOSES_ITS_ONLY_CALLER",
        a_module_loses_its_only_caller,
        "test_the_root_inventory_is_discovered_and_not_empty",
    ),
    ("A_NEW_ROOT_NEEDS_NO_EDIT_TO_300", a_new_root_needs_no_edit_to_300, None),
    (
        "VALIDATE_HARDCODES_ITS_ROOT_LIST",
        validate_hardcodes_its_root_list,
        "test_300_validate_asks_the_shared_discovery_for_its_roots",
    ),
    (
        "NEW_ROOT_IS_LOCKED_BUT_NEVER_VALIDATED",
        new_root_is_locked_but_never_validated,
        "test_300_validate_reaches_every_discovered_root",
    ),
    (
        "VALIDATE_DROPS_A_ROOT_FROM_ITS_LOOP",
        validate_drops_a_root_from_its_loop,
        "test_300_validate_reaches_every_discovered_root",
    ),
    (
        "VALIDATE_TESTS_THE_ROOTS_WITHOUT_SUITES",
        validate_tests_the_roots_without_suites,
        "test_300_validate_tests_every_root_that_has_a_test_suite",
    ),
    (
        "VALIDATE_FMT_STOPS_BEING_RECURSIVE",
        validate_fmt_stops_being_recursive,
        "test_300_validate_fmt_checks_the_whole_terraform_tree",
    ),
)


def build_sandbox(destination):
    destination.mkdir(parents=True)
    for relative in COPIED:
        shutil.copytree(
            ROOT / relative,
            destination / relative,
            ignore=shutil.ignore_patterns("__pycache__", ".terraform"),
        )
    for relative in COPIED_FILES:
        shutil.copyfile(ROOT / relative, destination / relative)
    return destination


def stage(sandbox):
    """Make the sandbox a git repository with everything staged.

    The guard asks `git ls-files` which lock files are tracked. Without this the
    guard would raise instead of asserting, and a raise is not evidence that the
    assertion works.
    """
    for command in (["init", "-q"], ["add", "-A"]):
        subprocess.run(
            ["git", "-C", str(sandbox), *command],
            capture_output=True,
            text=True,
            check=True,
        )


def run_guard(sandbox):
    completed = subprocess.run(
        [sys.executable, str(sandbox / GUARD), GUARD_CLASS],
        capture_output=True,
        text=True,
        cwd=str(sandbox),
    )
    return completed.returncode, completed.stdout + completed.stderr


class GuardRefusesEachMutationTests(unittest.TestCase):
    def test_the_sandbox_contains_everything_the_guard_class_reads(self):
        # Not "the COPIED entries exist" -- that proves nothing. The guard builds
        # its paths from ROOT, so every `ROOT / "<name>"` in its source names
        # something the sandbox must contain. The first draft of this method
        # filtered the found names down to the three it already copied, which
        # made it unfalsifiable; it passed while the guard's CLAUDE.md read
        # errored in every sandbox and turned seven cases into errors rather
        # than evidence. No filter now: anything the guard reaches for has to be
        # listed in COPIED or COPIED_FILES.
        source = (ROOT / GUARD).read_text(encoding="utf-8")
        referenced = set(re.findall(r'ROOT\s*/\s*"([^"]+)"', source))
        # Constants rather than literals at the use site, so spelled out here.
        referenced.update({"infra", ".github", "scripts"})
        covered = {relative.parts[0] for relative in COPIED}
        covered.update(path.name for path in COPIED_FILES)
        missing = sorted(name for name in referenced if name not in covered)
        self.assertEqual(
            missing,
            [],
            "the guard reads these paths, which no COPIED entry provides: %s. "
            "Every case below would run against a tree missing them." % missing,
        )
        for relative in COPIED + COPIED_FILES:
            self.assertTrue((ROOT / relative).exists(), "missing source: %s" % relative)

    def test_each_mutation_is_caught_and_correct_trees_pass(self):
        self.assertGreater(
            len(MUTATIONS), 38, "the mutation set shrank; that is a finding"
        )
        for name, mutate, expected in MUTATIONS:
            with self.subTest(mutation=name):
                with tempfile.TemporaryDirectory() as directory:
                    sandbox = build_sandbox(Path(directory) / "tree")
                    mutate(sandbox)
                    stage(sandbox)
                    code, output = run_guard(sandbox)
                    if expected is None:
                        self.assertEqual(
                            code,
                            0,
                            "%s must leave the guard passing, so that the guard is "
                            "not firing on a correct tree and the other cases are "
                            "attributable to their mutation:\n%s" % (name, output),
                        )
                        continue
                    self.assertNotEqual(
                        code,
                        0,
                        "%s walked straight past the guard: the mutation was "
                        "applied and every assertion still passed.\n%s"
                        % (name, output),
                    )
                    self.assertIn(
                        expected,
                        output,
                        "%s failed the guard, but not through %s. A mutation caught "
                        "by the wrong assertion is not evidence that %s works.\n%s"
                        % (name, expected, expected, output),
                    )


if __name__ == "__main__":
    unittest.main()
