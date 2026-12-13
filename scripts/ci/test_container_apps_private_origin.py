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
    """Every workload root DIRECTORY, discovered by what it declares.

    Not `environments/*/workload/main.tf`. Three things make that glob the wrong tool, and
    all three were demonstrated to let a fully exposed root through:

      * `main.tf` is a convention, not a rule — Terraform loads every `.tf` in a directory,
        so `workload.tf` next to it is just as real;
      * `*` does not cross a directory separator, so `environments/prod/eu/workload/` is
        invisible;
      * a hardcoded ("dev", "prod") tuple would go stale the same way.

    A workload root is therefore any `.tf` under `environments/` that declares
    `module "compute"` — which is what makes it a root that can expose the app.

    Returns FILES. `test_workload_root_parity.py` imports this and reads each result, so the
    return type is a contract between the two guards.
    """
    found = []
    for path in sorted(TERRAFORM.glob("environments/**/*.tf")):
        if block_body(code_lines(path), r"^\s*module\s+\"compute\"\s*\{") is not None:
            found.append(path)
    return found


def workload_roots():
    """Every workload root DIRECTORY, deduplicated from `workload_mains()`.

    A root's modules need not all sit in one file, so the exposure assertions read the
    directory rather than the file that happened to declare `module "compute"`.
    """
    return sorted({path.parent for path in workload_mains()})


def root_module_body(root, module_name):
    """The body of `module "<module_name>"` among every `.tf` in the root directory `root`."""
    for path in sorted(root.glob("*.tf")):
        body = block_body(
            code_lines(path), r"^\s*module\s+\"%s\"\s*\{" % re.escape(module_name)
        )
        if body is not None:
            return body
    raise AssertionError("module %r is not declared in %s" % (module_name, root))


def strip_block_comments(line, in_block_comment):
    """Remove `/* ... */` from `line`, honouring double-quoted strings.

    Quote and comment awareness are not decoration. `patterns_to_match = ["/*"]` — the
    argument that makes the WAF cover every path — contains the two characters that open a
    block comment, and so does a prose comment mentioning a path such as "/auth/*". Both
    appear in modules/security/main.tf, and a naive scrubber deletes the rest of the file
    from either one.

    Returns the scrubbed line and whether a block comment is still open.
    """
    out = []
    index = 0
    in_string = False
    length = len(line)
    while index < length:
        character = line[index]
        if in_block_comment:
            if line.startswith("*/", index):
                in_block_comment = False
                index += 2
                continue
            index += 1
            continue
        if in_string:
            out.append(character)
            if character == "\\" and index + 1 < length:
                out.append(line[index + 1])
                index += 2
                continue
            if character == '"':
                in_string = False
            index += 1
            continue
        if character == '"':
            in_string = True
            out.append(character)
            index += 1
            continue
        if character == "#" or line.startswith("//", index):
            # A line comment outside a string ends the line. This must run BEFORE the
            # block-comment test: a prose comment mentioning a URL path such as
            # "/auth/*" contains the two characters that open a block comment, and
            # treating it as one swallows the rest of the file.
            break
        if line.startswith("/*", index):
            in_block_comment = True
            index += 2
            continue
        out.append(character)
        index += 1
    return "".join(out), in_block_comment


def code_lines(path):
    """`path` with heredoc bodies, block comments and whole-line comments removed.

    `/* ... */` matters as much as the other two: a commented-out copy of a required line
    satisfies a "this text must be present" assertion while the line that actually takes
    effect, two lines below, says something else.
    """
    lines = []
    tag = None
    in_block_comment = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if tag is not None:
            if line.strip() == tag:
                tag = None
            continue
        line, in_block_comment = strip_block_comments(line, in_block_comment)
        if not line.strip():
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
        r"^\s*resource\s+\"%s\"\s+\"%s\"\s*\{" % (re.escape(resource_type), re.escape(resource_name)),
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
    body = block_body(code_lines(path), r"^\s*variable\s+\"%s\"\s*\{" % re.escape(name))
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
    # A YAML folded scalar (`run: >-`) joins its lines on whitespace, not on a backslash, so
    # a command written over several lines arrives here already split with each flag on its
    # own line. Re-join a line onto the previous one when it begins with a flag.
    folded = []
    for line in joined:
        if folded and line.lstrip().startswith("-") and not line.lstrip().startswith("- "):
            folded[-1] = folded[-1].rstrip() + " " + line.strip()
            continue
        folded.append(line)
    return folded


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
    header = r"^\s*resource\s+\"%s\"\s+\"[^\"]+\"\s*\{" % re.escape(resource_type)
    found = []
    for path in terraform_files():
        for body in all_block_bodies(code_lines(path), header):
            found.append((path, body))
    return found


# Guards own their own fixtures: a guard that asserts "this command must not appear" has to
# write the command down to test itself. Only scripts/ci/test_* are exempt, and nothing in
# that directory runs during a deploy.
_GUARD_FIXTURES = re.compile(r"^test_.*\.(py|sh)$")


def shell_bearing_files():
    """Every file in the tree that can run an `az` command.

    Not just workflows and `scripts/*.sh`. The repository already calls PowerShell
    (`scripts/Initialize-CnaGitHubSecrets.ps1`) and Python (`scripts/ci/*.py`) from
    workflows, and a composite action under `.github/actions/` runs commands exactly like a
    workflow step does. A scan that covers only two of those five is a scan an author
    steps around without meaning to.
    """
    paths = []
    for pattern in ("*.yml", "*.yaml"):
        paths += list(WORKFLOWS.glob(pattern))
        paths += list((ROOT / ".github" / "actions").rglob(pattern))
    for pattern in ("*.sh", "*.ps1", "*.py"):
        for path in ROOT.rglob(pattern):
            if ".git" in path.parts or ".terraform" in path.parts:
                continue
            if _GUARD_FIXTURES.match(path.name):
                continue
            paths.append(path)
    return sorted(set(paths))


# Re-opening public ingress is matched DEFAULT-DENY rather than by scoping to
# `az containerapp`. Scoping to that literal was demonstrably evadable: `$AZ containerapp`,
# a flag held in a shell variable, or `az rest` against the management API all reach the
# same setting without the literal ever appearing beside the flag.
# `[=\s"',]` rather than `[=\s]`: `az` accepts `--flag=value` as readily as `--flag value`,
# and a Python helper that shells out passes the flag and its value as adjacent list items,
# which puts a quote and a comma between them.
_SEPARATOR = r"[=\s\"',]+"
_PUBLIC_ACCESS_ENABLED = re.compile(r"--public-network-access" + _SEPARATOR + "Enabled")
_INGRESS_EXTERNAL = re.compile(r"--ingress" + _SEPARATOR + "external")
_INTERNAL_ONLY_FALSE = re.compile(r"--internal-only" + _SEPARATOR + "false")
_CONTAINERAPP_TYPE_EXTERNAL = re.compile(r"--type" + _SEPARATOR + "external")
_AZ_REST_PUBLIC_ACCESS = re.compile(r"publicNetworkAccess\"?\s*:\s*\"?Enabled", re.IGNORECASE)

# The one legitimate user of `--public-network-access Enabled` in this repository:
# 210-deploy opens a deny-by-default Key Vault firewall window for the deploy runner, then
# closes it. A different resource and a deliberate, time-boxed control.
_PUBLIC_ACCESS_ALLOWED_ON = re.compile(r"\baz\s+keyvault\b")


def reopen_findings(line):
    """Reasons `line` re-opens the Container Apps environment's public ingress, if any."""
    reasons = []
    if _PUBLIC_ACCESS_ENABLED.search(line) and not _PUBLIC_ACCESS_ALLOWED_ON.search(line):
        reasons.append("--public-network-access Enabled")
    if _INGRESS_EXTERNAL.search(line):
        reasons.append("--ingress external")
    if _INTERNAL_ONLY_FALSE.search(line):
        reasons.append("--internal-only false")
    if "containerapp" in line and _CONTAINERAPP_TYPE_EXTERNAL.search(line):
        reasons.append("--type external")
    if "az rest" in line and _AZ_REST_PUBLIC_ACCESS.search(line):
        reasons.append("az rest publicNetworkAccess=Enabled")
    return reasons


# `VAR=$( ... ingress.fqdn ... )` — a shell variable holding the container app's own FQDN.
_FQDN_CAPTURE = re.compile(
    r"(?P<var>[A-Za-z_][A-Za-z0-9_]*)=\$\((?P<command>[^)]*ingress\.fqdn[^)]*)\)"
)


class ContainerAppsPrivateOriginTests(unittest.TestCase):
    def test_workload_roots_are_discovered(self):
        # A renamed or moved root would make every assertion below vacuous, and a root this
        # glob does not reach is a root the guard does not protect.
        roots = workload_roots()
        self.assertTrue(roots, "no workload root declaring module \"compute\" under %s" % TERRAFORM)
        for path in roots:
            with self.subTest(root=path):
                self.assertTrue(root_module_body(path, "compute"), path)
        self.assertTrue(COMPUTE_VARIABLES.is_file(), COMPUTE_VARIABLES)
        self.assertTrue(COMPUTE_MAIN.is_file(), COMPUTE_MAIN)

    def test_workload_roots_request_an_internal_virtual_ip(self):
        for path in workload_roots():
            with self.subTest(root=path):
                self.assertEqual(
                    argument_values(root_module_body(path, "compute"), "container_apps_internal_only"),
                    ["true"],
                    "%s must pass container_apps_internal_only = true exactly once, as a literal "
                    "in the compute module block: an External virtual IP leaves an internet-facing "
                    "endpoint that a single mutable setting guards, and the Front Door WAF does "
                    "not protect it." % path,
                )

    def test_workload_roots_disable_public_network_access(self):
        for path in workload_roots():
            with self.subTest(root=path):
                self.assertEqual(
                    argument_values(
                        root_module_body(path, "compute"), "container_apps_public_network_access"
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
                    str(path): argument_values(root_module_body(path, "compute"), name)
                    for path in workload_roots()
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
            code_lines(COMPUTE_MAIN), r"^\s*resource\s+\"azurerm_container_app_environment\""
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
        for path in workload_roots():
            with self.subTest(root=path):
                self.assertEqual(
                    argument_values(root_module_body(path, "security"), "frontdoor_private_link_enabled"),
                    ["true"],
                    "%s must keep frontdoor_private_link_enabled = true: with an Internal "
                    "virtual IP it is the only route to the web Container App." % path,
                )

    def test_front_door_waf_stays_in_prevention_mode(self):
        # Front Door being the only route is worth nothing if its WAF only watches. In
        # "Detection" the WAF logs and forwards, so the sole route to the origin would run
        # through an unenforcing WAF.
        for path in workload_roots():
            with self.subTest(root=path):
                self.assertEqual(
                    argument_values(root_module_body(path, "security"), "frontdoor_waf_mode"),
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
            r"for_each\s*=\s*var\.frontdoor_private_link_enabled\s*\?\s*\[1\]\s*:\s*\[\]",
            "%s: the web origin's private_link block must stay gated on exactly "
            "`var.frontdoor_private_link_enabled ? [1] : []`. Pinning only the condition is "
            "not enough: swapping the branches to `? [] : [1]` reads as gated, keeps the "
            "roots' literal `true`, and drops the private_link block — the origin then "
            "reaches host_name over the public internet." % SECURITY_MAIN,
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
        assignments = [
            line for line in lines if re.match(r"^\s*mode\s*=", line)
        ]
        self.assertEqual(
            len(assignments),
            1,
            "%s: the WAF policy must assign `mode` exactly once; %r" % (SECURITY_MAIN, assignments),
        )
        self.assertRegex(
            assignments[0],
            r"^\s*mode\s*=\s*var\.frontdoor_waf_mode\s*$",
            "%s: the WAF policy's mode must be exactly var.frontdoor_waf_mode. An expression "
            "such as `var.frontdoor_waf_mode != \"\" ? \"Detection\" : \"Detection\"` reads as "
            "though it uses the variable and hardcodes Detection." % SECURITY_MAIN,
        )

    def test_waf_policy_is_not_disabled(self):
        # azurerm_cdn_frontdoor_firewall_policy.enabled is Optional and defaults to true
        # (provider docs, website/docs/r/cdn_frontdoor_firewall_policy.html.markdown:
        # "`enabled` - (Optional) Is the Front Door Firewall Policy enabled? Defaults to
        # `true`."). "Prevention" on a disabled policy enforces nothing, and nothing else in
        # this file reads `enabled`.
        lines = resource_body(
            SECURITY_MAIN, "azurerm_cdn_frontdoor_firewall_policy", "platform"
        )
        self.assertNotIn(
            "false",
            argument_values(lines, "enabled"),
            "%s: the WAF policy must not set enabled = false." % SECURITY_MAIN,
        )

    def test_no_terraform_override_or_json_files_exist(self):
        # Terraform loads override files LAST and MERGES them over the matching block, and it
        # loads `.tf.json` exactly like `.tf`. Both are invisible to every path-based and
        # `*.tf`-glob-based assertion in this file, so a four-line override.tf can set
        # mode = "Detection" or public_network_access = "Enabled" with every pinned literal
        # in main.tf untouched. This repository uses neither form, so the cheapest correct
        # guard is to refuse the whole category rather than try to parse it.
        offenders = sorted(
            str(path.relative_to(ROOT))
            for path in TERRAFORM.rglob("*")
            if path.is_file()
            and (
                path.name.endswith(".tf.json")
                or path.name == "override.tf"
                or path.name.endswith("_override.tf")
                or path.name == "override.tf.json"
                or path.name.endswith("_override.tf.json")
            )
        )
        self.assertEqual(
            offenders,
            [],
            "Terraform override and .tf.json files are refused under infra/terraform/: they "
            "are loaded by Terraform but read by none of the assertions here, so they can "
            "silently replace any pinned value: %s" % offenders,
        )

    def test_guarded_resources_are_not_disabled_by_a_meta_argument(self):
        # `count = 0` or `for_each = {}` creates nothing while leaving every pinned line in
        # the body exactly as written — the same end state as deleting the resource, which
        # resource_body does catch, reached by an argument resource_body never reads.
        guarded = (
            (COMPUTE_MAIN, "azurerm_container_app_environment", "this"),
            (SECURITY_MAIN, "azurerm_cdn_frontdoor_origin", "web"),
            (SECURITY_MAIN, "azurerm_cdn_frontdoor_firewall_policy", "platform"),
            (SECURITY_MAIN, "azurerm_cdn_frontdoor_security_policy", "platform"),
            (SECURITY_MAIN, "azurerm_cdn_frontdoor_endpoint", "platform"),
            (SECURITY_MAIN, "azurerm_cdn_frontdoor_route", "web"),
        )
        for path, resource_type, name in guarded:
            with self.subTest(resource="%s.%s" % (resource_type, name)):
                lines = resource_body(path, resource_type, name)
                for meta in ("count", "for_each"):
                    self.assertEqual(
                        [line for line in lines if re.match(r"^\s{2}%s\s*=" % meta, line)],
                        [],
                        "%s: %s.%s must not carry a top-level `%s`; it decides whether the "
                        "resource exists at all, and every assertion here reads the body as "
                        "though it does." % (path, resource_type, name, meta),
                    )

    def test_every_front_door_endpoint_is_covered_by_the_waf(self):
        # The security policy associates the endpoint it names. A SECOND endpoint on the same
        # profile, with a route to the same origin group, serves the app on another hostname
        # with no WAF in front of it — and every assertion about "the" endpoint stays true.
        policy = "\n".join(
            resource_body(SECURITY_MAIN, "azurerm_cdn_frontdoor_security_policy", "platform")
        )
        endpoints = []
        for path in terraform_files():
            for line in code_lines(path):
                match = re.match(
                    r"^\s*resource\s+\"azurerm_cdn_frontdoor_endpoint\"\s+\"([^\"]+)\"", line
                )
                if match:
                    endpoints.append((path, match.group(1)))
        self.assertTrue(endpoints, "no azurerm_cdn_frontdoor_endpoint found in the tree")
        uncovered = [
            "%s: azurerm_cdn_frontdoor_endpoint.%s" % (path, name)
            for path, name in endpoints
            if "azurerm_cdn_frontdoor_endpoint.%s.id" % name not in policy
        ]
        self.assertEqual(
            uncovered,
            [],
            "every Front Door endpoint must appear in the security policy's association, or "
            "it serves the origin with no WAF: %s" % uncovered,
        )

    def test_workload_roots_use_the_modules_this_guard_reads(self):
        # Every assertion about module internals reads two fixed directories. A root that
        # points `source` at a copy keeps all its pinned call-site literals, and the guard
        # goes on reading a module that is no longer used.
        expected = {
            "compute": (TERRAFORM / "modules" / "compute").resolve(),
            "security": (TERRAFORM / "modules" / "security").resolve(),
        }
        for root in workload_roots():
            for module_name, directory in expected.items():
                with self.subTest(root=root, module=module_name):
                    sources = argument_values(
                        root_module_body(root, module_name), "source"
                    )
                    self.assertEqual(
                        len(sources), 1, "%s: module %r must set source once" % (root, module_name)
                    )
                    resolved = (root / sources[0].strip('"')).resolve()
                    self.assertEqual(
                        resolved,
                        directory,
                        "%s: module %r must source %s, which is the module this guard reads; "
                        "it sources %s" % (root, module_name, directory, resolved),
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
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            for line in shell_logical_lines(text):
                reasons = reopen_findings(line)
                if reasons:
                    offenders.append(
                        "%s: %s -> %s"
                        % (path.relative_to(ROOT), line.strip()[:160], ", ".join(reasons))
                    )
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
