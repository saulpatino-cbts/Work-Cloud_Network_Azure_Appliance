"""Offline guard: the Container Apps environment must stay privately reachable only.

The web Container App is an Azure Front Door Private Link origin. The Front Door WAF policy
is attached to the Front Door profile, not to the Container App, so any route that reaches
the container app FQDN without going through Front Door is an unprotected route.

Four settings keep that from happening, and they are not equivalent:

  * `container_apps_internal_only = true` gives the environment an Internal virtual IP, which
    has no internet-facing endpoint at all.
  * `container_apps_public_network_access = "Disabled"` closes public access.
  * `frontdoor_private_link_enabled = true` keeps the only remaining route open — an internal
    environment with no Private Link origin is unreachable, not secure.
  * `frontdoor_waf_mode = "Prevention"` keeps that route *protected*. In "Detection" the WAF
    observes and does not block, so the sole route to the origin runs through an unenforcing
    WAF, and the README's claim that Front Door protects the app stops being true.

Microsoft documents that an External virtual IP supports public network access "Enabled" and
"Disabled" and that "You can change this setting after you create the environment", while an
Internal virtual IP supports only "Disabled" and "You can't change the setting for public
network access to accept traffic from the internet".
https://learn.microsoft.com/azure/container-apps/networking#public-network-access

So with an External virtual IP a single mutable property is the whole control, and flipping it
publishes the web app with no WAF in front of it. With an Internal virtual IP the transition is
not available. This guard pins the safe values in every workload root and in the compute
module's defaults, so that a future edit fails the build instead of silently exposing the
origin.

It also pins the two things the design depends on in the other direction: the web Container
App keeps `external_enabled = true` (that means environment-edge, not internet-facing — an
origin without it answers 404), and no workflow probes the container app's own ingress FQDN,
which an Internal virtual IP makes unreachable from a hosted runner.

Pinning those four settings is necessary and not sufficient. Each of the following
mutations leaves all four literally intact and still reopens the origin or stops it being
protected, so each is a failure here too:

  * a second `azurerm_container_app_environment` anywhere in the tree, carrying its own
    virtual IP and its own public access setting that no assertion above reads;
  * the module dropping `var.frontdoor_private_link_enabled`, so the roots' literal `true`
    decides nothing and the origin falls back to reaching its host name publicly;
  * a literal `mode = "Detection"` written into the WAF policy, so the roots' literal
    `"Prevention"` decides nothing;
  * deleting the `azurerm_cdn_frontdoor_security_policy`, narrowing its `patterns_to_match`,
    or dropping the endpoint domain from its association — "Prevention" is a property of a
    policy, and a policy enforces nothing until it is associated with the domains traffic
    actually arrives on;
  * an `az containerapp` command in a workflow or shell script that re-opens public ingress
    after Terraform has closed it. No assertion that reads Terraform can see this, and this
    repository already runs `az keyvault update --public-network-access Enabled` for the
    deploy runner's firewall lease, so the pattern is established local precedent.

Every one of those was confirmed to pass the first version of this guard before it was
written against them. `test_container_apps_private_origin_mutations.py` injects each into a
copy of the tree and requires this file to fail; a defence claimed here without an entry
there is not believed.

Parsing notes. The assertions are anchored to the enclosing HCL block and heredoc bodies are
discarded before anything is matched. Both matter: a line-oriented scan counts
`container_apps_internal_only = false` written inside a `description` heredoc as a real
assignment, and this repository's house rule ("never hardcode a value at a call site") pushes
authors to move literals out of the module block into `locals`, where an unanchored scan would
still find the safe literal that the module no longer passes.

Standard library only: CI runs this with a bare `python3`.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM = ROOT / "infra" / "terraform"
WORKFLOWS = ROOT / ".github" / "workflows"

COMPUTE_VARIABLES = TERRAFORM / "modules" / "compute" / "variables.tf"
COMPUTE_MAIN = TERRAFORM / "modules" / "compute" / "main.tf"
SECURITY_MAIN = TERRAFORM / "modules" / "security" / "main.tf"
SCRIPTS = ROOT / "scripts"

# `name = value` in HCL, ignoring alignment padding and trailing comments.
_ARGUMENT = r"^\s*{name}\s*=\s*(?P<value>\"[^\"]*\"|true|false)\s*(?:#.*)?$"

# `<<EOT`, `<<-EOT`, `<<~EOT`: everything up to a line holding only the tag is free text.
_HEREDOC = re.compile(r"<<[-~]?(?P<tag>[A-Za-z_][A-Za-z0-9_]*)\s*$")


def workload_mains():
    """Every workload root, discovered rather than listed.

    A hardcoded ("dev", "prod") tuple would let a third environment be added fully exposed
    without the guard noticing.
    """
    return sorted(TERRAFORM.glob("environments/*/workload/main.tf"))


def code_lines(path):
    """`path` with heredoc bodies and whole-line comments removed."""
    lines = []
    tag = None
    for line in path.read_text(encoding="utf-8").splitlines():
        if tag is not None:
            if line.strip() == tag:
                tag = None
            continue
        stripped = line.lstrip()
        if stripped.startswith("#") or stripped.startswith("//"):
            continue
        opening = _HEREDOC.search(line)
        if opening is not None:
            tag = opening.group("tag")
            continue
        lines.append(line)
    return lines


def block_body(lines, header):
    """Body lines of the first block whose opening line matches `header`, by brace depth.

    Braces inside `${...}` interpolations balance, so a plain count is enough for the HCL
    blocks this guard reads.
    """
    opening = re.compile(header)
    for index, line in enumerate(lines):
        if opening.search(line) is None:
            continue
        depth = line.count("{") - line.count("}")
        body = []
        for inner in lines[index + 1:]:
            depth += inner.count("{") - inner.count("}")
            if depth <= 0:
                return body
            body.append(inner)
        raise AssertionError("unterminated block matching %r" % header)
    return None


def module_body(path, module_name):
    """The body of `module "<module_name>"` in `path`."""
    body = block_body(code_lines(path), r"^\s*module\s+\"%s\"\s*\{" % re.escape(module_name))
    if body is None:
        raise AssertionError("module %r is not declared in %s" % (module_name, path))
    return body


def resource_body(path, resource_type, resource_name):
    body = block_body(
        code_lines(path),
        r"^resource\s+\"%s\"\s+\"%s\"\s*\{" % (re.escape(resource_type), re.escape(resource_name)),
    )
    if body is None:
        raise AssertionError(
            "resource %r %r is not declared in %s" % (resource_type, resource_name, path)
        )
    return body


def argument_values(lines, name):
    """Every assignment of `name` among `lines`, as written."""
    pattern = re.compile(_ARGUMENT.format(name=re.escape(name)))
    return [match.group("value") for match in map(pattern.match, lines) if match]


def variable_block(path, name):
    body = block_body(code_lines(path), r"^variable\s+\"%s\"\s*\{" % re.escape(name))
    if body is None:
        raise AssertionError("variable %r is not declared in %s" % (name, path))
    return body


def variable_default(path, name):
    """The `default` of variable `name` in a Terraform variables file, as written."""
    defaults = argument_values(variable_block(path, name), "default")
    if not defaults:
        raise AssertionError("variable %r has no literal default in %s" % (name, path))
    return defaults[0]


def shell_logical_lines(text):
    """`text` with backslash line-continuations joined, so a wrapped command reads as one."""
    joined = []
    buffer = ""
    for line in text.splitlines():
        stripped = line.rstrip()
        if stripped.endswith("\\"):
            buffer += stripped[:-1].rstrip() + " "
            continue
        joined.append((buffer + stripped.strip()) if buffer else line)
        buffer = ""
    if buffer:
        joined.append(buffer)
    return joined


def terraform_files():
    """Every `.tf` file under infra/terraform/, discovered rather than listed."""
    return sorted(TERRAFORM.rglob("*.tf"))


def all_block_bodies(lines, header):
    """Bodies of *every* block whose opening line matches `header`.

    `block_body` stops at the first match, which is the right answer when reading a known
    declaration and the wrong one for "nothing else in the tree does this": a second, laxer
    declaration placed after a compliant one would never be read.
    """
    opening = re.compile(header)
    bodies = []
    for index, line in enumerate(lines):
        if opening.search(line) is None:
            continue
        depth = line.count("{") - line.count("}")
        body = []
        closed = False
        for inner in lines[index + 1:]:
            depth += inner.count("{") - inner.count("}")
            if depth <= 0:
                closed = True
                break
            body.append(inner)
        if not closed:
            raise AssertionError("unterminated block matching %r" % header)
        bodies.append(body)
    return bodies


def resource_declarations(resource_type):
    """`(path, body)` for every `resource "<resource_type>" "..."` anywhere in the tree.

    Discovered, not listed: a hardcoded file list is exactly how a declaration in a new
    module escapes a guard, and this repository has already been bitten by a stale inventory.
    """
    header = r"^resource\s+\"%s\"\s+\"[^\"]+\"\s*\{" % re.escape(resource_type)
    found = []
    for path in terraform_files():
        for body in all_block_bodies(code_lines(path), header):
            found.append((path, body))
    return found


def shell_bearing_files():
    """Every file in the tree that can run an `az` command: workflows and shell scripts."""
    paths = [path for pattern in ("*.yml", "*.yaml") for path in WORKFLOWS.glob(pattern)]
    paths += list(SCRIPTS.rglob("*.sh"))
    return sorted(paths)


# `az containerapp ...` flags that re-open the environment's public ingress. Scoped to
# `az containerapp` on purpose: 210-deploy legitimately runs
# `az keyvault update --public-network-access Enabled` for the deploy runner's deny-by-default
# firewall lease, which is a different resource and a deliberate, time-boxed control.
_REOPEN_INGRESS = (
    re.compile(r"--public-network-access\s+Enabled"),
    re.compile(r"--ingress\s+external"),
    re.compile(r"--internal-only\s+false"),
    re.compile(r"--type\s+external"),
)


# `VAR=$( ... ingress.fqdn ... )` — a shell variable holding the container app's own FQDN.
_FQDN_CAPTURE = re.compile(
    r"(?P<var>[A-Za-z_][A-Za-z0-9_]*)=\$\((?P<command>[^)]*ingress\.fqdn[^)]*)\)"
)


class ContainerAppsPrivateOriginTests(unittest.TestCase):
    def test_workload_roots_are_discovered(self):
        # A renamed or moved root would make every assertion below vacuous, and a root this
        # glob does not reach is a root the guard does not protect.
        roots = workload_mains()
        self.assertTrue(roots, "no environments/*/workload/main.tf under %s" % TERRAFORM)
        for path in roots:
            with self.subTest(root=path):
                self.assertTrue(module_body(path, "compute"), path)
        self.assertTrue(COMPUTE_VARIABLES.is_file(), COMPUTE_VARIABLES)
        self.assertTrue(COMPUTE_MAIN.is_file(), COMPUTE_MAIN)

    def test_workload_roots_request_an_internal_virtual_ip(self):
        for path in workload_mains():
            with self.subTest(root=path):
                self.assertEqual(
                    argument_values(module_body(path, "compute"), "container_apps_internal_only"),
                    ["true"],
                    "%s must pass container_apps_internal_only = true exactly once, as a literal "
                    "in the compute module block: an External virtual IP leaves an internet-facing "
                    "endpoint that a single mutable setting guards, and the Front Door WAF does "
                    "not protect it." % path,
                )

    def test_workload_roots_disable_public_network_access(self):
        for path in workload_mains():
            with self.subTest(root=path):
                self.assertEqual(
                    argument_values(
                        module_body(path, "compute"), "container_apps_public_network_access"
                    ),
                    ['"Disabled"'],
                    "%s must pass container_apps_public_network_access = \"Disabled\" exactly "
                    "once, as a literal in the compute module block: it is the only supported "
                    "value on an Internal virtual IP." % path,
                )

    def test_workload_roots_agree_on_the_exposure_settings(self):
        # Roots differ only in their environment-specific defaults; the exposure posture is
        # not one of those differences.
        for name in ("container_apps_internal_only", "container_apps_public_network_access"):
            with self.subTest(argument=name):
                values = {
                    str(path): argument_values(module_body(path, "compute"), name)
                    for path in workload_mains()
                }
                self.assertEqual(
                    len(set(map(tuple, values.values()))),
                    1,
                    "workload roots disagree on %s: %r" % (name, values),
                )

    def test_compute_module_defaults_are_the_safe_values(self):
        # The safe value is the default, so a new or partially-written caller cannot opt
        # into exposure by omission.
        self.assertEqual(variable_default(COMPUTE_VARIABLES, "container_apps_internal_only"), "true")
        self.assertEqual(
            variable_default(COMPUTE_VARIABLES, "container_apps_public_network_access"),
            '"Disabled"',
        )

    def test_compute_module_refuses_the_unsupported_pairs(self):
        # Defaults protect a caller that omits the values; these validations protect a caller
        # that states them. Azure rejects Internal + "Enabled", and an Internal virtual IP
        # cannot be created without a delegated infrastructure subnet.
        public_access = "\n".join(variable_block(COMPUTE_VARIABLES, "container_apps_public_network_access"))
        self.assertIn(
            'var.container_apps_internal_only && var.container_apps_public_network_access == "Enabled"',
            public_access,
            "container_apps_public_network_access must keep the validation refusing an Internal "
            "virtual IP with public network access \"Enabled\": Azure does not accept that pair.",
        )
        internal_only = "\n".join(variable_block(COMPUTE_VARIABLES, "container_apps_internal_only"))
        self.assertIn(
            "var.infrastructure_subnet_id != null",
            internal_only,
            "container_apps_internal_only must keep the validation requiring "
            "infrastructure_subnet_id when true: internal_load_balancer_enabled can only be set "
            "to true if infrastructure_subnet_id is specified.",
        )

    def test_environment_resource_still_reads_both_variables(self):
        # The assertions above are only meaningful while the resource consumes the inputs.
        lines = block_body(
            code_lines(COMPUTE_MAIN), r"^resource\s+\"azurerm_container_app_environment\""
        )
        self.assertIsNotNone(
            lines, "azurerm_container_app_environment is not declared in %s" % COMPUTE_MAIN
        )
        body = "\n".join(lines)
        self.assertRegex(
            body, r"internal_load_balancer_enabled\s*=\s*var\.container_apps_internal_only"
        )
        self.assertRegex(
            body, r"public_network_access\s*=\s*var\.container_apps_public_network_access"
        )

    def test_web_container_app_keeps_environment_edge_ingress(self):
        # `external_enabled` on a Container App means "exposed on the environment's edge",
        # and on an Internal virtual IP that edge is private. A Front Door Private Link
        # origin pointing at an app without it answers 404, so this must stay true — the
        # safety of the design comes from the environment's virtual IP, not from this flag.
        self.assertEqual(
            argument_values(
                resource_body(COMPUTE_MAIN, "azurerm_container_app", "web"), "external_enabled"
            ),
            ["true"],
            "%s: the web Container App must keep ingress external_enabled = true; it means "
            "environment-edge, not internet-facing, and the Private Link origin returns 404 "
            "without it." % COMPUTE_MAIN,
        )

    def test_front_door_private_link_origin_stays_enabled(self):
        # An internal environment with no Private Link origin is unreachable, not secure.
        for path in workload_mains():
            with self.subTest(root=path):
                self.assertEqual(
                    argument_values(module_body(path, "security"), "frontdoor_private_link_enabled"),
                    ["true"],
                    "%s must keep frontdoor_private_link_enabled = true: with an Internal "
                    "virtual IP it is the only route to the web Container App." % path,
                )

    def test_front_door_waf_stays_in_prevention_mode(self):
        # Front Door being the only route is worth nothing if its WAF only watches. In
        # "Detection" the WAF logs and forwards, so the sole route to the origin would run
        # through an unenforcing WAF.
        for path in workload_mains():
            with self.subTest(root=path):
                self.assertEqual(
                    argument_values(module_body(path, "security"), "frontdoor_waf_mode"),
                    ['"Prevention"'],
                    "%s must keep frontdoor_waf_mode = \"Prevention\": the Front Door WAF is the "
                    "only enforcement point in front of the Private Link origin, and "
                    "\"Detection\" observes without blocking." % path,
                )

    def test_no_workflow_probes_the_container_app_ingress_fqdn(self):
        # An Internal virtual IP makes the container app FQDN unresolvable from a hosted
        # runner, so a workflow that curls it fails every run. Probe the Front Door endpoint
        # instead — 210-deploy and 220-fast-redeploy both do.
        #
        # This is a "must not exist" assertion: on a correct tree nothing matches, so its
        # non-vacuity was proved by running it against the pre-fix 220-fast-redeploy, where
        # it reports the offending curl.
        workflows = sorted(
            path
            for pattern in ("*.yml", "*.yaml")
            for path in WORKFLOWS.glob(pattern)
        )
        self.assertTrue(workflows, "no workflows under %s" % WORKFLOWS)
        offenders = []
        for workflow in workflows:
            lines = shell_logical_lines(workflow.read_text(encoding="utf-8"))
            captured = {
                match.group("var") for line in lines for match in _FQDN_CAPTURE.finditer(line)
            }
            if not captured:
                continue
            for line in lines:
                if "curl" not in line:
                    continue
                for name in sorted(captured):
                    if re.search(r"\$\{?%s\b" % re.escape(name), line):
                        offenders.append("%s: %s" % (workflow.name, line.strip()))
        self.assertEqual(
            offenders,
            [],
            "these workflow steps curl a host taken from the container app's ingress FQDN, "
            "which an Internal virtual IP makes unreachable from a GitHub-hosted runner; probe "
            "the Front Door endpoint instead: %s" % offenders,
        )



class OriginEnforcementChainTests(unittest.TestCase):
    """From "only Front Door reaches the origin" to "Front Door actually enforces".

    The tests above pin four values. These pin the chain that makes those four values mean
    something: one environment, a Private Link block that still reads its variable, a WAF
    mode that still reads its variable, a WAF policy still associated with the live domains,
    and no out-of-band `az` command undoing any of it.
    """

    def test_the_tree_declares_exactly_one_container_apps_environment(self):
        # Every assertion in this file reads one declaration in one known file. A second
        # environment — in a new module, or a second resource in an existing one — brings its
        # own virtual IP and its own public network access setting, and no assertion here
        # would ever look at it. There is one environment by design; a second is a design
        # change to be argued, not a line to be merged quietly.
        declared = resource_declarations("azurerm_container_app_environment")
        self.assertEqual(
            [str(path) for path, _ in declared],
            [str(COMPUTE_MAIN)],
            "azurerm_container_app_environment must be declared exactly once, in %s: the "
            "exposure assertions in this file read that one declaration, so any other "
            "environment in the tree is unguarded exposure." % COMPUTE_MAIN,
        )

    def test_front_door_origin_takes_private_link_from_the_variable(self):
        # Both roots pass frontdoor_private_link_enabled = true and that literal is pinned
        # above. It decides nothing once the module stops reading it: `for_each = []` on the
        # dynamic block drops private_link entirely and the origin falls back to reaching
        # host_name over the public internet, which is the bypass this design exists to stop.
        body = "\n".join(resource_body(SECURITY_MAIN, "azurerm_cdn_frontdoor_origin", "web"))
        self.assertRegex(
            body,
            r"dynamic\s+\"private_link\"",
            "%s: the web origin must keep its dynamic \"private_link\" block." % SECURITY_MAIN,
        )
        self.assertRegex(
            body,
            r"for_each\s*=\s*var\.frontdoor_private_link_enabled\s*\?",
            "%s: the web origin's private_link block must stay gated on "
            "var.frontdoor_private_link_enabled, so the roots' literal `true` is what decides "
            "whether Front Door reaches the origin privately." % SECURITY_MAIN,
        )
        self.assertRegex(
            body,
            r"private_link_target_id\s*=\s*var\.container_app_environment_id",
            "%s: the Private Link target must stay the Container Apps environment. Pointed "
            "anywhere else, the environment has no approved private endpoint connection and "
            "Front Door is reaching some other host." % SECURITY_MAIN,
        )

    def test_waf_policy_mode_is_read_from_the_variable(self):
        # Both roots pass frontdoor_waf_mode = "Prevention" and that literal is pinned above.
        # A literal `mode = "Detection"` written into the module satisfies every one of those
        # assertions while the WAF stops blocking anything.
        lines = resource_body(
            SECURITY_MAIN, "azurerm_cdn_frontdoor_firewall_policy", "platform"
        )
        self.assertEqual(
            argument_values(lines, "mode"),
            [],
            "%s: the WAF policy must not set `mode` to a literal; it must read "
            "var.frontdoor_waf_mode, which is what the workload roots pin to \"Prevention\"."
            % SECURITY_MAIN,
        )
        self.assertRegex(
            "\n".join(lines),
            r"(?m)^\s*mode\s*=\s*var\.frontdoor_waf_mode\s*(?:#.*)?$",
            "%s: the WAF policy's mode must come from var.frontdoor_waf_mode." % SECURITY_MAIN,
        )

    def test_waf_policy_stays_associated_with_every_front_door_domain(self):
        # "Prevention" is a property of a policy, and a policy enforces nothing until a
        # security policy associates it with the domains traffic actually arrives on.
        # Deleting azurerm_cdn_frontdoor_security_policy, narrowing patterns_to_match, or
        # dropping the endpoint domain from the association each leave
        # frontdoor_waf_mode = "Prevention" literally true and the sole route to the origin
        # unenforced. Deletion is caught by resource_body, which refuses to find the block.
        body = "\n".join(
            resource_body(SECURITY_MAIN, "azurerm_cdn_frontdoor_security_policy", "platform")
        )
        self.assertRegex(
            body,
            r"cdn_frontdoor_firewall_policy_id\s*=\s*"
            r"azurerm_cdn_frontdoor_firewall_policy\.platform\.id",
            "%s: the security policy must associate the WAF policy this module declares."
            % SECURITY_MAIN,
        )
        self.assertRegex(
            body,
            r"cdn_frontdoor_domain_id\s*=\s*azurerm_cdn_frontdoor_endpoint\.platform\.id",
            "%s: the WAF must stay associated with the azurefd.net endpoint domain. The route "
            "keeps link_to_default_domain = true, so that hostname is always live; an "
            "association covering only the custom domain leaves it unprotected."
            % SECURITY_MAIN,
        )
        self.assertRegex(
            body,
            r"patterns_to_match\s*=\s*\[\"/\*\"\]",
            "%s: the WAF association must match \"/*\". Narrowing it leaves every "
            "unmatched path reaching the origin through Front Door with no WAF."
            % SECURITY_MAIN,
        )

    def test_no_workflow_or_script_reopens_the_container_apps_public_ingress(self):
        # Every other assertion in this file reads Terraform. None of them can see an `az`
        # command that changes the same settings after Terraform has set them. The risk is
        # not hypothetical: 210-deploy already runs
        # `az keyvault update --public-network-access Enabled` for the deploy runner's
        # firewall lease, so an author reaching for the same shape on the Container Apps
        # environment would be following local precedent.
        #
        # Logical lines, so a command wrapped across backslash continuations — which is how
        # every long `az` call in this repository is written — reads as one.
        #
        # "Must not exist" assertion: nothing matches on a correct tree, so its non-vacuity
        # is established by test_container_apps_private_origin_mutations.py, which injects
        # each form and requires this test to fail.
        files = shell_bearing_files()
        self.assertTrue(files, "no workflows or shell scripts found under %s" % ROOT)
        offenders = []
        for path in files:
            for line in shell_logical_lines(path.read_text(encoding="utf-8")):
                if "az containerapp" not in line:
                    continue
                if any(pattern.search(line) for pattern in _REOPEN_INGRESS):
                    offenders.append("%s: %s" % (path.name, line.strip()))
        self.assertEqual(
            offenders,
            [],
            "these commands re-open the Container Apps environment's public ingress after "
            "Terraform closed it, putting the web app on the internet with the Front Door "
            "WAF — which is attached to the Front Door profile, not to the container app — "
            "in front of nothing: %s" % offenders,
        )


if __name__ == "__main__":
    unittest.main()
