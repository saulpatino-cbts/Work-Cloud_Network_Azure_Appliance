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


if __name__ == "__main__":
    unittest.main()
