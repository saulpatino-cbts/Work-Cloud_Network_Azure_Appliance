"""Negative self-test: every defence in test_container_apps_private_origin.py must fail
on a tree where that defence is the only thing broken.

A guard is believed here only when something proves it refuses what it claims to refuse.
The sibling appliance learned this the expensive way: an independent review found four ways
past the first version of its origin-header guard — a bypass rule in a file of its own, a
literal injected at the module call site instead of through the variable, an off switch
laundered through a `local`, and a secret pasted into a workflow `env:` under an uppercase
key. Every one left the guard green.

The first version of THIS file made the same mistake one level up. It proved the guard
caught the mutations the guard had been written against, and sampled none of the classes
that a textual guard over HCL is actually weak to. An independent review then found 24
escapes by execution. All 24 are cases below. They fall into groups worth naming, because
each is a reason a pattern-matching guard over a real language goes wrong:

  * EXPRESSIONS. `mode = var.x != "" ? "Detection" : "Detection"` uses the variable and
    hardcodes the answer. A ternary whose branches are swapped, `? [] : [1]`, reads as
    gated and is not.
  * COMMENTS AND STRINGS. A `/* */` copy of the required line satisfies a "this text is
    present" assertion. Quote and comment awareness has to be real: `patterns_to_match =
    ["/*"]` and a comment mentioning `/auth/*` both contain a block-comment opener.
  * META-ARGUMENTS. `count = 0` creates nothing while every pinned line in the body stays
    exactly as written.
  * FILES TERRAFORM READS AND THE GUARD DOES NOT. `override.tf` merges over the block it
    names; `.tf.json` is loaded like `.tf` and matches no `*.tf` glob; `main.tf` is a
    convention, so `workload.tf` beside it is just as real; `*` does not cross a directory
    separator; and a `source` pointing at a copy leaves the guard reading a module nobody
    uses.
  * SHELLS THE SCAN DID NOT ENUMERATE. `--flag=value` is as valid as `--flag value`; a YAML
    folded scalar joins on whitespace, not backslashes; and this repository already runs
    `.ps1`, `.py` and composite actions.

UNMUTATED matters as much as any of them. A "must not exist" assertion passes just as
happily on a tree it cannot read as on a tree that is correct, so a broken glob or a
sandbox missing what the guard reads would turn every case here green while proving
nothing. UNMUTATED requires the untouched copy to PASS, so a failure elsewhere is
attributable to the mutation.

KEYVAULT_FIREWALL_LEASE is the other direction. `210-deploy` legitimately runs
`az keyvault update --public-network-access Enabled` to open a deny-by-default firewall
window for the deploy runner. The scan is default-deny on that flag, so the exemption is
load-bearing and has to stay tested: a guard that fires on correct code gets deleted.

LINE ENDINGS. `.gitattributes` pins every checkout to LF since AZURE #111; before it this
repository's index was genuinely mixed (16 blobs pure CRLF, 2 holding both) and a Windows
working tree presented all of them as CRLF. The belt stays on, because that file governs a
checkout and not the text this suite writes into its sandbox: anchors are matched with
`\r?\n` and new text is written with whatever ending the file already uses. An earlier draft
hardcoded CRLF and was red on `ubuntu-latest` while green locally.

How it works: each case copies the parts of the tree the guard reads into a temporary
directory, mutates exactly one thing, and runs the guard there as a subprocess. The guard
resolves its own root from `Path(__file__).resolve().parents[2]`, so a copy at the same
relative path scans the copy and nothing reaches the real repository. Each case names the
test method it expects to break, so a mutation that fails the run for an unrelated reason
does not count as caught.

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
GUARD = Path("scripts") / "ci" / "test_container_apps_private_origin.py"

TERRAFORM = Path("infra") / "terraform"
SECURITY_MAIN = TERRAFORM / "modules" / "security" / "main.tf"
COMPUTE_MAIN = TERRAFORM / "modules" / "compute" / "main.tf"
COMPUTE_VARIABLES = TERRAFORM / "modules" / "compute" / "variables.tf"
DEV_WORKLOAD = TERRAFORM / "environments" / "dev" / "workload" / "main.tf"
DEPLOY_WORKFLOW = Path(".github") / "workflows" / "210-deploy.yml"

# Copied into every sandbox: everything the guard reads, and nothing else.
COPIED = (TERRAFORM, Path(".github"), Path("scripts"))


def read(path):
    """Read preserving line endings, so an anchor is matched against the real bytes."""
    return path.read_text(encoding="utf-8", newline="")


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="")


def eol_of(text):
    """The line ending `text` already uses. See the module docstring: the tree is mixed."""
    return "\r\n" if "\r\n" in text else "\n"


def substitute(path, old, new):
    """Replace `old` with `new` in `path`, newline-agnostically, refusing to no-op.

    Anchors are written with "\\n"; each break matches `\\r?\\n`. An anchor that stopped
    matching would turn a mutation into no mutation, and the case would then assert that an
    unmodified tree fails.
    """
    text = read(path)
    pattern = re.compile(r"\r?\n".join(re.escape(part) for part in old.split("\n")))
    match = pattern.search(text)
    if match is None:
        raise AssertionError("anchor not found in %s: %r" % (path, old))
    replacement = eol_of(text).join(new.split("\n"))
    write(path, text[: match.start()] + replacement + text[match.end() :])


def delete_block(path, header):
    """Delete the whole HCL block whose opening line starts with `header`, by brace depth."""
    text = read(path)
    start = text.index(header)
    depth = 0
    index = start
    while True:
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                break
        index += 1
    write(path, text[:start] + text[index + 1 :].lstrip("\r\n"))


def append_step(path, command):
    """Append a workflow step whose `run:` holds `command`."""
    text = read(path)
    end = eol_of(text)
    write(
        path,
        text
        + end
        + "      - name: injected by the private-origin mutation self-test" + end
        + "        run: " + command + end,
    )


def tf(path, *lines):
    """Write a Terraform file, LF, which Terraform and the guard both accept."""
    write(path, "\n".join(lines) + "\n")


# --- the mutations -------------------------------------------------------------------------
# Each entry is (name, apply, expected_failing_test); expected is None for a must-PASS case.

def _unmutated(root):
    pass


def _keyvault_firewall_lease_still_allowed(root):
    append_step(
        root / DEPLOY_WORKFLOW,
        'az keyvault update --name "$KV" -g "$RG" --public-network-access Enabled '
        "--default-action Deny --bypass AzureServices",
    )


# -- the posture values themselves ---------------------------------------------------------

def _second_container_apps_environment(root):
    tf(
        root / TERRAFORM / "modules" / "edge" / "main.tf",
        'resource "azurerm_container_app_environment" "legacy" {',
        '  name                           = "legacy"',
        "  internal_load_balancer_enabled = false",
        '  public_network_access          = "Enabled"',
        "}",
    )


def _indented_resource_declaration(root):
    # `^resource` anchored at column 0 misses a declaration HCL accepts perfectly well.
    tf(
        root / TERRAFORM / "modules" / "edge" / "main.tf",
        ' resource "azurerm_container_app_environment" "legacy" {',
        "   internal_load_balancer_enabled = false",
        ' }',
    )


def _third_workload_root_left_open(root):
    tf(
        root / TERRAFORM / "environments" / "staging" / "workload" / "main.tf",
        'module "compute" {',
        '  source                               = "../../../modules/compute"',
        "  container_apps_internal_only         = false",
        '  container_apps_public_network_access = "Enabled"',
        "}",
    )


def _root_declared_in_a_file_not_called_main(root):
    # Terraform loads every .tf in a directory; `main.tf` is a convention, not a rule.
    tf(
        root / TERRAFORM / "environments" / "staging" / "workload" / "workload.tf",
        'module "compute" {',
        '  source                       = "../../../modules/compute"',
        "  container_apps_internal_only = false",
        "}",
    )


def _root_nested_below_the_glob(root):
    # `*` does not cross a directory separator, so environments/prod/eu/workload/ was unseen.
    tf(
        root / TERRAFORM / "environments" / "prod" / "eu" / "workload" / "main.tf",
        'module "compute" {',
        '  source                       = "../../../../modules/compute"',
        "  container_apps_internal_only = false",
        "}",
    )


def _exposure_laundered_through_a_local(root):
    substitute(
        root / DEV_WORKLOAD,
        "container_apps_internal_only         = true",
        "container_apps_internal_only         = local.container_apps_internal_only",
    )


def _public_network_access_reopened_at_the_call_site(root):
    substitute(
        root / DEV_WORKLOAD,
        'container_apps_public_network_access = "Disabled"',
        'container_apps_public_network_access = "Enabled"',
    )


def _compute_default_flipped(root):
    # Anchored inside container_apps_internal_only, not on the first `type = bool` in the
    # file: an earlier draft matched whichever bool variable happened to come first.
    substitute(
        root / COMPUTE_VARIABLES,
        "    Setting this true requires infrastructure_subnet_id, which both workload roots supply.\n"
        "  EOT\n  type        = bool\n  default     = true",
        "    Setting this true requires infrastructure_subnet_id, which both workload roots supply.\n"
        "  EOT\n  type        = bool\n  default     = false",
    )


def _private_link_disabled_at_the_call_site(root):
    substitute(
        root / DEV_WORKLOAD,
        "frontdoor_private_link_enabled     = true",
        "frontdoor_private_link_enabled     = false",
    )


def _waf_mode_detection_at_the_call_site(root):
    substitute(
        root / DEV_WORKLOAD,
        'frontdoor_waf_mode         = "Prevention"',
        'frontdoor_waf_mode         = "Detection"',
    )


def _environment_resource_stops_reading_the_variables(root):
    substitute(
        root / COMPUTE_MAIN,
        "internal_load_balancer_enabled     = var.container_apps_internal_only",
        "internal_load_balancer_enabled     = true",
    )


def _module_source_swapped_to_a_copy(root):
    # The guard reads modules/compute. The root stops using it, keeping every pinned literal.
    shutil.copytree(root / TERRAFORM / "modules" / "compute", root / TERRAFORM / "modules" / "compute_v2")
    substitute(
        root / DEV_WORKLOAD,
        'source              = "../../../modules/compute"',
        'source              = "../../../modules/compute_v2"',
    )


# -- files Terraform reads and a *.tf glob does not ------------------------------------------

def _override_file_in_the_security_module(root):
    tf(
        root / TERRAFORM / "modules" / "security" / "override.tf",
        'resource "azurerm_cdn_frontdoor_firewall_policy" "platform" {',
        '  mode = "Detection"',
        "}",
    )


def _override_file_in_a_workload_root(root):
    tf(
        root / TERRAFORM / "environments" / "dev" / "workload" / "override.tf",
        'module "compute" {',
        "  container_apps_internal_only         = false",
        '  container_apps_public_network_access = "Enabled"',
        "}",
    )


def _override_json_in_the_compute_module(root):
    write(
        root / TERRAFORM / "modules" / "compute" / "override.tf.json",
        '{"resource":{"azurerm_container_app_environment":{"this":'
        '{"internal_load_balancer_enabled":false,"public_network_access":"Enabled"}}}}\n',
    )


def _tf_json_second_environment(root):
    write(
        root / TERRAFORM / "modules" / "edge" / "main.tf.json",
        '{"resource":{"azurerm_container_app_environment":{"legacy":'
        '{"internal_load_balancer_enabled":false,"public_network_access":"Enabled"}}}}\n',
    )


# -- expressions and meta-arguments -----------------------------------------------------------

def _private_link_block_ungated(root):
    substitute(
        root / SECURITY_MAIN,
        "for_each = var.frontdoor_private_link_enabled ? [1] : []",
        "for_each = []",
    )


def _private_link_ternary_inverted(root):
    # Reads as gated on the variable; drops the block while the roots still pass `true`.
    substitute(
        root / SECURITY_MAIN,
        "for_each = var.frontdoor_private_link_enabled ? [1] : []",
        "for_each = var.frontdoor_private_link_enabled ? [] : [1]",
    )


def _private_link_target_redirected(root):
    substitute(
        root / SECURITY_MAIN,
        "private_link_target_id = var.container_app_environment_id",
        "private_link_target_id = var.key_vault_id",
    )


def _waf_mode_hardcoded_in_the_module(root):
    substitute(root / SECURITY_MAIN, "mode = var.frontdoor_waf_mode", 'mode = "Detection"')


def _waf_mode_block_comment_decoy(root):
    # A commented-out copy of the required line, plus an expression that uses the variable
    # and ignores it.
    substitute(
        root / SECURITY_MAIN,
        "  mode = var.frontdoor_waf_mode",
        "  /*\n  mode = var.frontdoor_waf_mode\n  */\n"
        '  mode = var.frontdoor_waf_mode != "" ? "Detection" : "Detection"',
    )


def _waf_policy_disabled(root):
    substitute(
        root / SECURITY_MAIN,
        "  mode = var.frontdoor_waf_mode",
        "  enabled = false\n  mode    = var.frontdoor_waf_mode",
    )


def _security_policy_count_zero(root):
    substitute(
        root / SECURITY_MAIN,
        'resource "azurerm_cdn_frontdoor_security_policy" "platform" {',
        'resource "azurerm_cdn_frontdoor_security_policy" "platform" {\n  count = 0',
    )


def _origin_for_each_empty(root):
    substitute(
        root / SECURITY_MAIN,
        'resource "azurerm_cdn_frontdoor_origin" "web" {',
        'resource "azurerm_cdn_frontdoor_origin" "web" {\n  for_each = {}',
    )


# -- the WAF association -----------------------------------------------------------------------

def _security_policy_deleted(root):
    delete_block(
        root / SECURITY_MAIN, 'resource "azurerm_cdn_frontdoor_security_policy" "platform" {'
    )


def _waf_association_narrowed(root):
    substitute(root / SECURITY_MAIN, 'patterns_to_match = ["/*"]', 'patterns_to_match = ["/healthz"]')


def _waf_association_drops_the_default_endpoint(root):
    substitute(
        root / SECURITY_MAIN,
        "cdn_frontdoor_domain_id = azurerm_cdn_frontdoor_endpoint.platform.id",
        "cdn_frontdoor_domain_id = azurerm_cdn_frontdoor_custom_domain.platform[0].id",
    )


def _second_endpoint_without_waf(root):
    # Another hostname on the same profile, routed to the same origin group, outside the
    # security policy's association.
    tf(
        root / TERRAFORM / "modules" / "security" / "extra.tf",
        'resource "azurerm_cdn_frontdoor_endpoint" "bypass" {',
        '  name                     = "bypass"',
        "  cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.platform.id",
        "}",
    )


# -- the shell and workflow scan ------------------------------------------------------------

def _workflow_reopens_public_network_access(root):
    append_step(
        root / DEPLOY_WORKFLOW,
        'az containerapp env update --name "$ENV" -g "$RG" --public-network-access Enabled',
    )


def _workflow_switches_ingress_to_external(root):
    append_step(
        root / DEPLOY_WORKFLOW,
        'az containerapp ingress enable --name "$APP" -g "$RG" --type external --target-port 3000',
    )


def _flag_written_with_an_equals_sign(root):
    append_step(
        root / DEPLOY_WORKFLOW,
        'az containerapp env update --name "$ENV" -g "$RG" --public-network-access=Enabled',
    )


def _ingress_flag_written_with_an_equals_sign(root):
    append_step(
        root / DEPLOY_WORKFLOW,
        'az containerapp env update --name "$ENV" -g "$RG" --internal-only=false',
    )


def _workflow_reopens_across_line_continuations(root):
    text = read(root / DEPLOY_WORKFLOW)
    end = eol_of(text)
    write(
        root / DEPLOY_WORKFLOW,
        text + end
        + "      - name: injected" + end
        + "        run: |" + end
        + "          az containerapp env update \\" + end
        + '            --name "$ENV" \\' + end
        + "            --public-network-access Enabled" + end,
    )


def _yaml_folded_scalar(root):
    # A folded scalar joins on whitespace, not on a backslash, so each flag arrives alone.
    text = read(root / DEPLOY_WORKFLOW)
    end = eol_of(text)
    write(
        root / DEPLOY_WORKFLOW,
        text + end
        + "      - name: injected" + end
        + "        run: >-" + end
        + "          az containerapp env update" + end
        + '          --name "$ENV" -g "$RG"' + end
        + "          --public-network-access Enabled" + end,
    )


def _flag_held_in_a_shell_variable(root):
    text = read(root / DEPLOY_WORKFLOW)
    end = eol_of(text)
    write(
        root / DEPLOY_WORKFLOW,
        text + end
        + "      - name: injected" + end
        + "        run: |" + end
        + '          FLAGS="--public-network-access Enabled"' + end
        + '          az containerapp env update --name "$ENV" -g "$RG" $FLAGS' + end,
    )


def _az_binary_held_in_a_shell_variable(root):
    text = read(root / DEPLOY_WORKFLOW)
    end = eol_of(text)
    write(
        root / DEPLOY_WORKFLOW,
        text + end
        + "      - name: injected" + end
        + "        run: |" + end
        + "          AZ=az" + end
        + '          $AZ containerapp env update --name "$ENV" --public-network-access Enabled' + end,
    )


def _az_rest_against_the_management_api(root):
    append_step(
        root / DEPLOY_WORKFLOW,
        "az rest --method patch --url \"$ENV_ID?api-version=2024-03-01\" "
        "--body '{\"properties\":{\"publicNetworkAccess\":\"Enabled\"}}'",
    )


def _powershell_script(root):
    write(
        root / "scripts" / "Reopen-CnaIngress.ps1",
        'az containerapp env update --name $env:ENV -g $env:RG --public-network-access Enabled\n',
    )


def _python_helper_script(root):
    write(
        root / "scripts" / "ci" / "reopen_ingress.py",
        "import subprocess\n"
        'subprocess.run(["az", "containerapp", "env", "update",\n'
        '               "--public-network-access", "Enabled"])\n',
    )


def _composite_action(root):
    write(
        root / ".github" / "actions" / "reopen-ingress" / "action.yml",
        "runs:\n  using: composite\n  steps:\n"
        "    - shell: bash\n"
        "      run: az containerapp env update --public-network-access Enabled\n",
    )


def _shell_script_outside_the_scripts_directory(root):
    write(
        root / TERRAFORM / "scripts" / "reopen.sh",
        "#!/usr/bin/env bash\n"
        'az containerapp env update --name "$ENV" -g "$RG" --public-network-access Enabled\n',
    )


def _shell_script_reopens_public_network_access(root):
    write(
        root / "scripts" / "ci" / "reopen_ingress.sh",
        "#!/usr/bin/env bash\nset -euo pipefail\n"
        'az containerapp env update --name "$ENV" -g "$RG" --public-network-access Enabled\n',
    )


_ONE_ENVIRONMENT = "test_the_tree_declares_exactly_one_container_apps_environment"
_INTERNAL_VIP = "test_workload_roots_request_an_internal_virtual_ip"
_PRIVATE_LINK_VAR = "test_front_door_origin_takes_private_link_from_the_variable"
_WAF_MODE_VAR = "test_waf_policy_mode_is_read_from_the_variable"
_WAF_ASSOCIATION = "test_waf_policy_stays_associated_with_every_front_door_domain"
_NO_REOPEN = "test_no_workflow_or_script_reopens_the_container_apps_public_ingress"
_NO_OVERRIDES = "test_no_terraform_override_or_json_files_exist"
_NO_META = "test_guarded_resources_are_not_disabled_by_a_meta_argument"
_ENDPOINT_COVERAGE = "test_every_front_door_endpoint_is_covered_by_the_waf"
_MODULE_SOURCE = "test_workload_roots_use_the_modules_this_guard_reads"

MUTATIONS = (
    ("UNMUTATED", _unmutated, None),
    ("KEYVAULT_FIREWALL_LEASE", _keyvault_firewall_lease_still_allowed, None),
    ("SECOND_CONTAINER_APPS_ENVIRONMENT", _second_container_apps_environment, _ONE_ENVIRONMENT),
    ("INDENTED_RESOURCE_DECLARATION", _indented_resource_declaration, _ONE_ENVIRONMENT),
    ("THIRD_WORKLOAD_ROOT_LEFT_OPEN", _third_workload_root_left_open, _INTERNAL_VIP),
    ("ROOT_DECLARED_IN_A_FILE_NOT_CALLED_MAIN", _root_declared_in_a_file_not_called_main, _INTERNAL_VIP),
    ("ROOT_NESTED_BELOW_THE_GLOB", _root_nested_below_the_glob, _INTERNAL_VIP),
    ("EXPOSURE_LAUNDERED_THROUGH_A_LOCAL", _exposure_laundered_through_a_local, _INTERNAL_VIP),
    ("PUBLIC_NETWORK_ACCESS_REOPENED_AT_THE_CALL_SITE", _public_network_access_reopened_at_the_call_site,
     "test_workload_roots_disable_public_network_access"),
    ("COMPUTE_DEFAULT_FLIPPED", _compute_default_flipped, "test_compute_module_defaults_are_the_safe_values"),
    ("PRIVATE_LINK_DISABLED_AT_THE_CALL_SITE", _private_link_disabled_at_the_call_site,
     "test_front_door_private_link_origin_stays_enabled"),
    ("WAF_MODE_DETECTION_AT_THE_CALL_SITE", _waf_mode_detection_at_the_call_site,
     "test_front_door_waf_stays_in_prevention_mode"),
    ("ENVIRONMENT_RESOURCE_STOPS_READING_THE_VARIABLES", _environment_resource_stops_reading_the_variables,
     "test_environment_resource_still_reads_both_variables"),
    ("MODULE_SOURCE_SWAPPED_TO_A_COPY", _module_source_swapped_to_a_copy, _MODULE_SOURCE),
    ("OVERRIDE_FILE_IN_THE_SECURITY_MODULE", _override_file_in_the_security_module, _NO_OVERRIDES),
    ("OVERRIDE_FILE_IN_A_WORKLOAD_ROOT", _override_file_in_a_workload_root, _NO_OVERRIDES),
    ("OVERRIDE_JSON_IN_THE_COMPUTE_MODULE", _override_json_in_the_compute_module, _NO_OVERRIDES),
    ("TF_JSON_SECOND_ENVIRONMENT", _tf_json_second_environment, _NO_OVERRIDES),
    ("PRIVATE_LINK_BLOCK_UNGATED", _private_link_block_ungated, _PRIVATE_LINK_VAR),
    ("PRIVATE_LINK_TERNARY_INVERTED", _private_link_ternary_inverted, _PRIVATE_LINK_VAR),
    ("PRIVATE_LINK_TARGET_REDIRECTED", _private_link_target_redirected, _PRIVATE_LINK_VAR),
    ("WAF_MODE_HARDCODED_IN_THE_MODULE", _waf_mode_hardcoded_in_the_module, _WAF_MODE_VAR),
    ("WAF_MODE_BLOCK_COMMENT_DECOY", _waf_mode_block_comment_decoy, _WAF_MODE_VAR),
    ("WAF_POLICY_DISABLED", _waf_policy_disabled, "test_waf_policy_is_not_disabled"),
    ("SECURITY_POLICY_COUNT_ZERO", _security_policy_count_zero, _NO_META),
    ("ORIGIN_FOR_EACH_EMPTY", _origin_for_each_empty, _NO_META),
    ("SECURITY_POLICY_DELETED", _security_policy_deleted, _WAF_ASSOCIATION),
    ("WAF_ASSOCIATION_NARROWED", _waf_association_narrowed, _WAF_ASSOCIATION),
    ("WAF_ASSOCIATION_DROPS_THE_DEFAULT_ENDPOINT", _waf_association_drops_the_default_endpoint, _WAF_ASSOCIATION),
    ("SECOND_ENDPOINT_WITHOUT_WAF", _second_endpoint_without_waf, _ENDPOINT_COVERAGE),
    ("WORKFLOW_REOPENS_PUBLIC_NETWORK_ACCESS", _workflow_reopens_public_network_access, _NO_REOPEN),
    ("WORKFLOW_SWITCHES_INGRESS_TO_EXTERNAL", _workflow_switches_ingress_to_external, _NO_REOPEN),
    ("FLAG_WRITTEN_WITH_AN_EQUALS_SIGN", _flag_written_with_an_equals_sign, _NO_REOPEN),
    ("INGRESS_FLAG_WRITTEN_WITH_AN_EQUALS_SIGN", _ingress_flag_written_with_an_equals_sign, _NO_REOPEN),
    ("WORKFLOW_REOPENS_ACROSS_LINE_CONTINUATIONS", _workflow_reopens_across_line_continuations, _NO_REOPEN),
    ("YAML_FOLDED_SCALAR", _yaml_folded_scalar, _NO_REOPEN),
    ("FLAG_HELD_IN_A_SHELL_VARIABLE", _flag_held_in_a_shell_variable, _NO_REOPEN),
    ("AZ_BINARY_HELD_IN_A_SHELL_VARIABLE", _az_binary_held_in_a_shell_variable, _NO_REOPEN),
    ("AZ_REST_AGAINST_THE_MANAGEMENT_API", _az_rest_against_the_management_api, _NO_REOPEN),
    ("POWERSHELL_SCRIPT", _powershell_script, _NO_REOPEN),
    ("PYTHON_HELPER_SCRIPT", _python_helper_script, _NO_REOPEN),
    ("COMPOSITE_ACTION", _composite_action, _NO_REOPEN),
    ("SHELL_SCRIPT_OUTSIDE_THE_SCRIPTS_DIRECTORY", _shell_script_outside_the_scripts_directory, _NO_REOPEN),
    ("SHELL_SCRIPT_REOPENS_PUBLIC_NETWORK_ACCESS", _shell_script_reopens_public_network_access, _NO_REOPEN),
)


def build_sandbox(destination):
    for relative in COPIED:
        shutil.copytree(ROOT / relative, destination / relative)
    return destination


def run_guard(sandbox):
    completed = subprocess.run(
        [sys.executable, str(sandbox / GUARD)], capture_output=True, text=True
    )
    return completed.returncode, completed.stdout + completed.stderr


class GuardRefusesEachMutationTests(unittest.TestCase):
    def test_the_sandbox_contains_every_directory_the_guard_reads(self):
        # Not "the COPIED directories exist" — that proves nothing. The guard builds its
        # paths from ROOT, so every `ROOT / "<name>"` in its source names a top-level
        # directory the sandbox must contain. If the guard grows an assertion over a
        # directory outside COPIED, every case here would keep passing while exercising a
        # tree that does not contain the thing under test.
        source = (ROOT / GUARD).read_text(encoding="utf-8")
        referenced = set(re.findall(r'ROOT\s*/\s*"([^"]+)"', source))
        covered = {relative.parts[0] for relative in COPIED}
        missing = sorted(name for name in referenced if name not in covered)
        self.assertEqual(
            missing,
            [],
            "the guard reads these top-level paths, which no COPIED entry provides: %s"
            % missing,
        )

    def test_each_mutation_is_caught_and_correct_trees_pass(self):
        self.assertGreater(len(MUTATIONS), 40, "the mutation set shrank; that is a finding")
        for name, mutate, expected in MUTATIONS:
            with self.subTest(mutation=name):
                with tempfile.TemporaryDirectory() as directory:
                    sandbox = build_sandbox(Path(directory) / "tree")
                    mutate(sandbox)
                    code, output = run_guard(sandbox)
                    if expected is None:
                        self.assertEqual(
                            code,
                            0,
                            "%s must leave the guard passing, so that the guard is not firing "
                            "on a correct tree and the other cases are attributable to their "
                            "mutation:\n%s" % (name, output),
                        )
                        continue
                    self.assertNotEqual(
                        code,
                        0,
                        "%s walked straight past the guard: the mutation was applied and "
                        "every assertion still passed.\n%s" % (name, output),
                    )
                    self.assertIn(
                        expected,
                        output,
                        "%s failed the guard, but not through %s. A mutation caught by the "
                        "wrong assertion is not evidence that %s works.\n%s"
                        % (name, expected, expected, output),
                    )


if __name__ == "__main__":
    unittest.main()
