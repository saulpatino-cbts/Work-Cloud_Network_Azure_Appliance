"""Negative self-test: every defence in test_container_apps_private_origin.py must fail
on a tree where that defence is the only thing broken.

A guard is believed here only when something proves it refuses the thing it claims to
refuse. The sibling appliance learned this the expensive way: an independent review found
four ways past the first version of its origin-header guard — a bypass rule in a file of
its own, a literal injected at the module call site instead of through the variable, an off
switch laundered through a `local`, and a secret pasted into a workflow `env:` under an
uppercase key. Every one of them left the guard green. All four are mutations it now fails
on, and the same four classes are represented below, translated to how this appliance
closes the same exposure.

Equally important is the first case, UNMUTATED. A "must not exist" assertion passes just as
happily on a tree it cannot read as on a tree that is correct: a broken glob, a renamed
directory or a sandbox that did not copy what the guard reads would turn every case here
green while proving nothing. UNMUTATED requires the untouched copy to PASS, so a failure
anywhere else is attributable to the mutation and not to the harness.

KEYVAULT_FIREWALL_LEASE is the other direction: a guard that fires on correct code gets
switched off. 210-deploy legitimately runs `az keyvault update --public-network-access
Enabled` to open a deny-by-default firewall window for the deploy runner. That line must
stay unflagged, so the case adds another one and requires the guard to keep passing.

How it works: each case copies the parts of the tree the guard reads into a temporary
directory, mutates exactly one thing, and runs the guard there as a subprocess. The guard
resolves its own root from `Path(__file__).resolve().parents[2]`, so a copy placed at the
same relative path scans the copy and nothing reaches back into the real repository. Each
case names the test method it expects to break, so a mutation that fails the run for some
unrelated reason does not count as caught.

Standard library only: CI runs this with a bare `python3`.
"""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GUARD = Path("scripts") / "ci" / "test_container_apps_private_origin.py"

SECURITY_MAIN = Path("infra") / "terraform" / "modules" / "security" / "main.tf"
COMPUTE_MAIN = Path("infra") / "terraform" / "modules" / "compute" / "main.tf"
COMPUTE_VARIABLES = Path("infra") / "terraform" / "modules" / "compute" / "variables.tf"
DEV_WORKLOAD = Path("infra") / "terraform" / "environments" / "dev" / "workload" / "main.tf"
DEPLOY_WORKFLOW = Path(".github") / "workflows" / "210-deploy.yml"

# Copied into every sandbox: everything the guard reads, and nothing else.
COPIED = (
    Path("infra") / "terraform",
    Path(".github") / "workflows",
    Path("scripts"),
)

EOL = "\r\n"


def read(path):
    """Read preserving line endings. This repository's files are CRLF, and reading them
    with universal newlines would silently rewrite every anchor below to LF."""
    return path.read_text(encoding="utf-8", newline="")


def write(path, text):
    path.write_text(text, encoding="utf-8", newline="")


def substitute(path, old, new):
    """Replace `old` with `new` in `path`, refusing to no-op.

    An anchor that stops matching the tree would turn a mutation into no mutation, and the
    case would then be asserting that an unmodified tree fails.
    """
    text = read(path)
    if old not in text:
        raise AssertionError("anchor not found in %s: %r" % (path, old))
    write(path, text.replace(old, new, 1))


def delete_block(path, header):
    """Delete the whole HCL block whose opening line starts with `header`, by brace depth."""
    text = read(path)
    start = text.index(header)
    depth = 0
    index = start
    while True:
        character = text[index]
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                break
        index += 1
    end = index + 1
    while text[end:end + 2] == EOL:
        end += 2
    write(path, text[:start] + text[end:])


def append_workflow_step(path, command):
    """Append a step whose `run:` holds `command`, at the indentation 210-deploy uses."""
    step = (
        EOL
        + "      - name: injected by test_container_apps_private_origin_mutations" + EOL
        + "        run: " + command + EOL
    )
    write(path, read(path) + step)


# --- the mutations -------------------------------------------------------------------------
#
# Each entry is (name, apply, expected_failing_test). `expected_failing_test` is None for a
# case that must still PASS.

def _unmutated(root):
    pass


def _second_container_apps_environment(root):
    # AWS mutation class 1, translated: the bypass gets a file of its own. The compute
    # module keeps its correct, internal environment; a new module declares a second one
    # with an External virtual IP and public access on. Every assertion that reads
    # modules/compute/main.tf stays green, because none of them ever looks here.
    directory = root / "infra" / "terraform" / "modules" / "edge"
    directory.mkdir(parents=True)
    write(
        directory / "main.tf",
        EOL.join(
            [
                'resource "azurerm_container_app_environment" "legacy" {',
                '  name                           = "legacy"',
                "  internal_load_balancer_enabled = false",
                '  public_network_access          = "Enabled"',
                "}",
                "",
            ]
        ),
    )


def _third_workload_root_left_open(root):
    # The guard discovers workload roots by glob rather than from a ("dev", "prod") list.
    # This is what that buys: a new environment added fully exposed is caught, where a
    # listed inventory would have gone stale and silently stopped covering it.
    directory = root / "infra" / "terraform" / "environments" / "staging" / "workload"
    directory.mkdir(parents=True)
    write(
        directory / "main.tf",
        EOL.join(
            [
                'module "compute" {',
                '  source                               = "../../../modules/compute"',
                "  container_apps_internal_only         = false",
                '  container_apps_public_network_access = "Enabled"',
                "}",
                "",
            ]
        ),
    )


def _exposure_laundered_through_a_local(root):
    # AWS mutation classes 2 and 3, translated: the literal leaves the module call site and
    # becomes a reference, so the value that actually reaches the module is decided
    # somewhere the guard does not read. This repository's own house rule ("never hardcode a
    # value at a call site") is what makes an author reach for it, which is exactly why the
    # guard insists on the literal here.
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
    # The safe value must stay the default, so a caller that omits it cannot opt into
    # exposure by saying nothing.
    substitute(
        root / COMPUTE_VARIABLES,
        "  type        = bool" + EOL + "  default     = true",
        "  type        = bool" + EOL + "  default     = false",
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


def _private_link_block_ungated(root):
    # The roots still pass frontdoor_private_link_enabled = true; the module simply stops
    # reading it. The origin then has no private_link block and reaches host_name over the
    # public internet.
    substitute(
        root / SECURITY_MAIN,
        "for_each = var.frontdoor_private_link_enabled ? [1] : []",
        "for_each = []",
    )


def _private_link_target_redirected(root):
    substitute(
        root / SECURITY_MAIN,
        "private_link_target_id = var.container_app_environment_id",
        "private_link_target_id = var.key_vault_id",
    )


def _waf_mode_hardcoded_in_the_module(root):
    # AWS mutation class 2, translated to the enforcement side: both roots keep their
    # literal "Prevention" and the module ignores it.
    substitute(root / SECURITY_MAIN, "mode = var.frontdoor_waf_mode", 'mode = "Detection"')


def _security_policy_deleted(root):
    # "Prevention" survives intact. The policy is simply associated with nothing, so it
    # enforces nothing.
    delete_block(root / SECURITY_MAIN, 'resource "azurerm_cdn_frontdoor_security_policy" "platform" {')


def _waf_association_narrowed(root):
    substitute(root / SECURITY_MAIN, 'patterns_to_match = ["/*"]', 'patterns_to_match = ["/healthz"]')


def _waf_association_drops_the_default_endpoint(root):
    # The route keeps link_to_default_domain = true, so the azurefd.net hostname stays live.
    # Associating the WAF with the custom domain alone leaves that hostname unprotected.
    substitute(
        root / SECURITY_MAIN,
        "cdn_frontdoor_domain_id = azurerm_cdn_frontdoor_endpoint.platform.id",
        "cdn_frontdoor_domain_id = azurerm_cdn_frontdoor_custom_domain.platform[0].id",
    )


def _environment_resource_stops_reading_the_variables(root):
    substitute(
        root / COMPUTE_MAIN,
        "internal_load_balancer_enabled     = var.container_apps_internal_only",
        "internal_load_balancer_enabled     = true",
    )


def _workflow_reopens_public_network_access(root):
    # AWS mutation class 4, translated: the subversion happens in a workflow, where no
    # assertion that reads Terraform can see it. Terraform closes public access; this reopens
    # it on the next deploy.
    append_workflow_step(
        root / DEPLOY_WORKFLOW,
        'az containerapp env update --name "$ENV" -g "$RG" --public-network-access Enabled',
    )


def _workflow_switches_ingress_to_external(root):
    append_workflow_step(
        root / DEPLOY_WORKFLOW,
        'az containerapp ingress enable --name "$APP" -g "$RG" --type external --target-port 3000',
    )


def _workflow_reopens_across_line_continuations(root):
    # Every long `az` call in this repository is written wrapped across backslash
    # continuations, which puts the offending flag on a line of its own. A line-oriented scan
    # would never see the `az containerapp` and the `--public-network-access` together.
    write(
        root / DEPLOY_WORKFLOW,
        read(root / DEPLOY_WORKFLOW)
        + EOL
        + "      - name: injected by test_container_apps_private_origin_mutations" + EOL
        + "        run: |" + EOL
        + '          az containerapp env update \\' + EOL
        + '            --name "$ENV" \\' + EOL
        + '            --resource-group "$RG" \\' + EOL
        + "            --public-network-access Enabled" + EOL,
    )


def _shell_script_reopens_public_network_access(root):
    # Workflows are not the only things that run `az` here: scripts/ci holds shell scripts
    # that workflows call, and approve_frontdoor_private_link.sh already operates on this
    # very environment. A scan limited to .github/workflows would miss this entirely.
    write(
        root / "scripts" / "ci" / "reopen_ingress.sh",
        EOL.join(
            [
                "#!/usr/bin/env bash",
                "set -euo pipefail",
                'az containerapp env update --name "$ENV" -g "$RG" --public-network-access Enabled',
                "",
            ]
        ),
    )


def _keyvault_firewall_lease_still_allowed(root):
    # Must NOT be flagged. A guard that fires on correct code is a guard somebody deletes.
    append_workflow_step(
        root / DEPLOY_WORKFLOW,
        'az keyvault update --name "$KV" -g "$RG" --public-network-access Enabled '
        "--default-action Deny --bypass AzureServices",
    )


MUTATIONS = (
    ("UNMUTATED", _unmutated, None),
    (
        "KEYVAULT_FIREWALL_LEASE",
        _keyvault_firewall_lease_still_allowed,
        None,
    ),
    (
        "SECOND_CONTAINER_APPS_ENVIRONMENT",
        _second_container_apps_environment,
        "test_the_tree_declares_exactly_one_container_apps_environment",
    ),
    (
        "THIRD_WORKLOAD_ROOT_LEFT_OPEN",
        _third_workload_root_left_open,
        "test_workload_roots_request_an_internal_virtual_ip",
    ),
    (
        "EXPOSURE_LAUNDERED_THROUGH_A_LOCAL",
        _exposure_laundered_through_a_local,
        "test_workload_roots_request_an_internal_virtual_ip",
    ),
    (
        "PUBLIC_NETWORK_ACCESS_REOPENED_AT_THE_CALL_SITE",
        _public_network_access_reopened_at_the_call_site,
        "test_workload_roots_disable_public_network_access",
    ),
    (
        "COMPUTE_DEFAULT_FLIPPED",
        _compute_default_flipped,
        "test_compute_module_defaults_are_the_safe_values",
    ),
    (
        "PRIVATE_LINK_DISABLED_AT_THE_CALL_SITE",
        _private_link_disabled_at_the_call_site,
        "test_front_door_private_link_origin_stays_enabled",
    ),
    (
        "WAF_MODE_DETECTION_AT_THE_CALL_SITE",
        _waf_mode_detection_at_the_call_site,
        "test_front_door_waf_stays_in_prevention_mode",
    ),
    (
        "PRIVATE_LINK_BLOCK_UNGATED",
        _private_link_block_ungated,
        "test_front_door_origin_takes_private_link_from_the_variable",
    ),
    (
        "PRIVATE_LINK_TARGET_REDIRECTED",
        _private_link_target_redirected,
        "test_front_door_origin_takes_private_link_from_the_variable",
    ),
    (
        "WAF_MODE_HARDCODED_IN_THE_MODULE",
        _waf_mode_hardcoded_in_the_module,
        "test_waf_policy_mode_is_read_from_the_variable",
    ),
    (
        "SECURITY_POLICY_DELETED",
        _security_policy_deleted,
        "test_waf_policy_stays_associated_with_every_front_door_domain",
    ),
    (
        "WAF_ASSOCIATION_NARROWED",
        _waf_association_narrowed,
        "test_waf_policy_stays_associated_with_every_front_door_domain",
    ),
    (
        "WAF_ASSOCIATION_DROPS_THE_DEFAULT_ENDPOINT",
        _waf_association_drops_the_default_endpoint,
        "test_waf_policy_stays_associated_with_every_front_door_domain",
    ),
    (
        "ENVIRONMENT_RESOURCE_STOPS_READING_THE_VARIABLES",
        _environment_resource_stops_reading_the_variables,
        "test_environment_resource_still_reads_both_variables",
    ),
    (
        "WORKFLOW_REOPENS_PUBLIC_NETWORK_ACCESS",
        _workflow_reopens_public_network_access,
        "test_no_workflow_or_script_reopens_the_container_apps_public_ingress",
    ),
    (
        "WORKFLOW_SWITCHES_INGRESS_TO_EXTERNAL",
        _workflow_switches_ingress_to_external,
        "test_no_workflow_or_script_reopens_the_container_apps_public_ingress",
    ),
    (
        "WORKFLOW_REOPENS_ACROSS_LINE_CONTINUATIONS",
        _workflow_reopens_across_line_continuations,
        "test_no_workflow_or_script_reopens_the_container_apps_public_ingress",
    ),
    (
        "SHELL_SCRIPT_REOPENS_PUBLIC_NETWORK_ACCESS",
        _shell_script_reopens_public_network_access,
        "test_no_workflow_or_script_reopens_the_container_apps_public_ingress",
    ),
)


def build_sandbox(destination):
    for relative in COPIED:
        shutil.copytree(ROOT / relative, destination / relative)
    return destination


def run_guard(sandbox):
    completed = subprocess.run(
        [sys.executable, str(sandbox / GUARD)],
        capture_output=True,
        text=True,
    )
    return completed.returncode, completed.stdout + completed.stderr


class GuardRefusesEachMutationTests(unittest.TestCase):
    def test_every_part_the_guard_reads_is_copied_into_the_sandbox(self):
        # If the guard grows an assertion over a path outside COPIED, every case here keeps
        # passing while testing a tree that does not contain the thing under test.
        for relative in COPIED:
            with self.subTest(path=relative):
                self.assertTrue((ROOT / relative).is_dir(), ROOT / relative)
        self.assertTrue((ROOT / GUARD).is_file(), ROOT / GUARD)

    def test_each_mutation_is_caught_and_correct_trees_pass(self):
        self.assertGreater(len(MUTATIONS), 15, "the mutation set shrank; that is a finding")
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
                            "%s must leave the guard passing, so that the guard is not "
                            "firing on a correct tree and the other cases here are "
                            "attributable to their mutation:\n%s" % (name, output),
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
