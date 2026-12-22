"""Offline guard: workflow 100 only ever checks roles the bootstrap actually grants.

Azure ARCH-04 (issue #47). `100-validate-prereqs` checked for **User Access Administrator**
at subscription scope and warned when it was absent. `Initialize-CnaGitHubSecrets.ps1` grants
that role to no identity — it says so in a comment, and it actively removes any left over
from an older run — so every correctly bootstrapped client got a permanent false warning.
A preflight that cries wolf about a role nobody needs trains an operator to ignore it.

The cause is that the two files were never compared. This guard compares them.

There are two identities per client and they are not interchangeable:

  * The SHARED identity ("CNA Assessment Tool - Main") holds `Contributor` at subscription
    scope, and nothing else. Workflow 100 carries no `environment:` key, so GitHub resolves
    the repository-level `AZURE_CLIENT_ID` secret, which is this identity.
  * The DEPLOY identity ("CNA Assessment Tool - Dev"/"- Prod") holds its roles at the
    workload resource group, with `Role Based Access Control Administrator` in place of
    User Access Administrator. 210's plan and apply carry an `environment:` key and so
    resolve the environment-scoped secret, which is this identity.

Hence five assertions:

  1. Workflow 100 checks at least one role at subscription scope (without this the rest is
     vacuous), and every role it checks there is one the bootstrap grants the shared
     identity at subscription scope.
  2. Every role workflow 100 checks at a workload-resource-group scope is one the bootstrap
     grants the deploy identity at the workload resource-group scope.
  3. Workflow 100 names User Access Administrator in no role check at all, in either scope.
     Assertion 1 already implies it today; this states the regression by name so that
     widening the bootstrap's grants can never quietly re-admit it.
  4. A missing role is fatal, not advisory: the step sets a failure flag and exits on it.
     The original check printed an `::error::` annotation with no `exit 1`, so the step
     passed while reporting a failure.
  5. The role names on both sides are spelled exactly as Azure spells them, taken from the
     built-in roles reference. `az role assignment list --role` matches the display name,
     so a misspelling silently returns nothing and reads as "not assigned".
     https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/privileged
     (checked 2026-12-12)

Parsing. The workflow is read as shell: `az role assignment list` invocations are joined
across backslash continuations and read for their `--role` and `--scope` pair, so a role
name mentioned in a comment or an echoed summary row is not counted as a check. PowerShell
is read with `<# #>` blocks, here-strings and whole-line `#` comments discarded, reusing the
reader in test_least_privilege_rbac.py, so the bootstrap's own prose about User Access
Administrator is not mistaken for a grant.

Standard library only: CI runs this with a bare `python3`.
"""

import re
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_container_apps_private_origin import (  # noqa: E402
    # `ROOT` is not used here. It is bound with `WORKFLOWS` so both paths come
    # from the one guard that defines them, and a change to either fails here at
    # import rather than leaving this guard pointed at a path of its own.
    ROOT,  # noqa: F401
    WORKFLOWS,
    shell_logical_lines,
)
from test_least_privilege_rbac import BOOTSTRAP, powershell_code_lines  # noqa: E402

PREREQS = WORKFLOWS / "100-validate-prereqs.yml"

SHARED_IDENTITY = "CNA Assessment Tool - Main"
UAA = "User Access Administrator"

# Azure built-in role display names this repository relies on, spelled as the built-in roles
# reference spells them. `az role assignment list --role` matches the display name, so a
# misspelling returns nothing and is indistinguishable from "not assigned".
# https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/privileged
# (checked 2026-12-12)
KNOWN_ROLE_NAMES = {
    "Contributor",
    "Owner",
    "Reader",
    "Role Based Access Control Administrator",
    "User Access Administrator",
}

_AZ_ROLE_LIST = "az role assignment list"

# The workflow routes every role lookup through one shell function, so the role, the
# scope and whether the result is fatal are the function's arguments, not az options.
CHECKER = "check_role_assignment"
_CHECKER_CALL = re.compile(r"(?:^|\s)%s\s+(?P<args>.+)$" % re.escape(CHECKER))
_TOKEN = re.compile(r'"([^"]*)"|(\S+)')

# A bare `--assignee` resolves the assignee through Microsoft Graph, which these identities
# have no permission for, so it returns nothing whether or not the role is assigned.
_BARE_ASSIGNEE = re.compile(r"--assignee(?!-object-id)\b")

# `-Roles @("A", "B")` on a New-DeployServicePrincipal call, or a variable holding such an
# array. Both forms appear in the bootstrap.
_ROLES_INLINE = re.compile(r"-Roles\s+@\(\s*(?P<items>[^)]*)\)")
_ROLES_VARIABLE = re.compile(r"-Roles\s+\$(?P<name>[A-Za-z_][A-Za-z0-9_]*)")
_SCOPE_ARGUMENT = re.compile(r"-Scope\s+\$(?P<name>[A-Za-z_][A-Za-z0-9_]*)")
_QUOTED = re.compile(r'"([^"$]+)"')


def workflow_shell_lines(path):
    return shell_logical_lines(path.read_text(encoding="utf-8"))


# `NAME="literal"` — a plain assignment this guard can substitute. Command substitutions and
# `${{ }}` expressions are deliberately not matched: their value is not knowable offline, and
# a guess would be worse than leaving the name in place.
_ASSIGNMENT = re.compile(r'^\s*(?P<name>[A-Z_][A-Z0-9_]*)="(?P<value>[^"\n]*)"\s*$')
_REFERENCE = re.compile(r"\$\{(?P<name>[A-Za-z_][A-Za-z0-9_]*)\}|\$(?P<bare>[A-Za-z_][A-Za-z0-9_]*)")


def literal_assignments(lines):
    assignments = {}
    for line in lines:
        match = _ASSIGNMENT.match(line)
        if match is not None:
            assignments.setdefault(match.group("name"), match.group("value"))
    return assignments


def expand(value, assignments, depth=4):
    """Substitute `$NAME` / `${NAME}` from `assignments`, as far as they resolve.

    A scope is almost always assembled from a shell variable
    (`WORKLOAD_SCOPE="/subscriptions/$SUB_ID/resourceGroups/$WORKLOAD_RG"`), and a guard that
    cannot see through one assignment silently classifies the check as neither
    subscription-scoped nor resource-group-scoped and then skips itself.
    """
    for _ in range(depth):
        def replace(match):
            name = match.group("name") or match.group("bare")
            return assignments.get(name, match.group(0))

        expanded = _REFERENCE.sub(replace, value)
        if expanded == value:
            return value
        value = expanded
    return value


def tokens(text):
    """`text` split into shell words, quotes removed.

    finditer, not findall: findall returns '' for the group that did not participate, so a
    genuinely empty "" argument would be indistinguishable from a bare word and the
    positional indexing below would silently shift.
    """
    words = []
    for match in _TOKEN.finditer(text):
        quoted, bare = match.group(1), match.group(2)
        words.append(quoted if quoted is not None else bare)
    return words


def role_checks(path):
    """Every `check_role_assignment` call in `path`, as (role, expanded scope, fatal)."""
    lines = workflow_shell_lines(path)
    assignments = literal_assignments(lines)
    checks = []
    for line in lines:
        match = _CHECKER_CALL.search(line)
        if match is None:
            continue
        # The function definition line and the comment above it also contain the name;
        # only a call has arguments after it.
        if line.strip().startswith("#") or "()" in line:
            continue
        argv = tokens(match.group("args"))
        if len(argv) < 5:
            checks.append((None, None, None))
            continue
        checks.append((argv[2], expand(argv[3], assignments), argv[4]))
    return checks


def classify(scope):
    """"subscription", "resource-group", or None when the scope cannot be read offline."""
    if scope is None:
        return None
    if re.fullmatch(r"/subscriptions/[^/]+", scope):
        return "subscription"
    if re.fullmatch(r"/subscriptions/[^/]+/resourceGroups/[^/]+", scope):
        return "resource-group"
    return None


def powershell_statements(path):
    """`path` as PowerShell code with backtick line-continuations joined."""
    joined = []
    buffer = ""
    for line in powershell_code_lines(path):
        stripped = line.rstrip()
        if stripped.endswith("`"):
            buffer += stripped[:-1].rstrip() + " "
            continue
        joined.append((buffer + stripped.strip()) if buffer else line)
        buffer = ""
    if buffer:
        joined.append(buffer)
    return joined


def array_variable_items(statements, name):
    """The quoted strings of `$<name> = @( ... )`, for a multi-line array assignment."""
    opening = re.compile(r"^\s*\$%s\s*=\s*@\(" % re.escape(name))
    for index, line in enumerate(statements):
        if opening.match(line) is None:
            continue
        items = []
        depth = line.count("(") - line.count(")")
        items.extend(_QUOTED.findall(line))
        for inner in statements[index + 1:]:
            depth += inner.count("(") - inner.count(")")
            if depth <= 0:
                return items
            items.extend(_QUOTED.findall(inner))
        raise AssertionError("unterminated array assignment $%s in the bootstrap" % name)
    return None


def granted_roles(statements, display_name_fragment, scope_variable):
    """Roles the bootstrap grants, for calls naming `display_name_fragment` at `scope_variable`.

    Returns (roles, call_count) so a caller can tell "granted nothing" from "found no call".
    """
    roles = set()
    calls = 0
    for line in statements:
        if "New-DeployServicePrincipal" not in line:
            continue
        if display_name_fragment not in line:
            continue
        scope = _SCOPE_ARGUMENT.search(line)
        if scope is None or scope.group("name") != scope_variable:
            continue
        calls += 1
        inline = _ROLES_INLINE.search(line)
        if inline is not None:
            roles.update(_QUOTED.findall(inline.group("items")))
            continue
        variable = _ROLES_VARIABLE.search(line)
        if variable is not None:
            items = array_variable_items(statements, variable.group("name"))
            if items is None:
                raise AssertionError(
                    "the bootstrap passes -Roles $%s and this guard cannot find that array; "
                    "declare it as `$%s = @( ... )`."
                    % (variable.group("name"), variable.group("name"))
                )
            roles.update(items)
    return roles, calls


class PrereqRoleCheckTests(unittest.TestCase):
    def test_subscription_name_is_passed_as_data_not_shell_source(self):
        text = PREREQS.read_text(encoding="utf-8")
        self.assertIn(
            "TARGET_SUBSCRIPTION_NAME: ${{ vars.AZURE_TARGET_SUBSCRIPTION_NAME }}",
            text,
        )
        self.assertIn('EXPECTED_SUB_NAME="$TARGET_SUBSCRIPTION_NAME"', text)
        self.assertNotIn(
            'EXPECTED_SUB_NAME="${{ vars.AZURE_TARGET_SUBSCRIPTION_NAME }}"',
            text,
        )

    @classmethod
    def setUpClass(cls):
        assert PREREQS.is_file(), PREREQS
        assert BOOTSTRAP.is_file(), BOOTSTRAP
        cls.checks = role_checks(PREREQS)
        cls.statements = powershell_statements(BOOTSTRAP)

    def test_the_workflow_still_checks_roles(self):
        # Everything below is vacuous if the parse finds nothing — a renamed workflow, a
        # rewritten step, or an `az` invocation this reader no longer recognises.
        self.assertTrue(
            self.checks,
            "no `%s` call found in %s. If the role checks moved, move this guard with them "
            "rather than letting it pass on an empty set." % (CHECKER, PREREQS),
        )
        self.assertTrue(
            all(role for role, _scope, _fatal in self.checks),
            "every %s call in %s must pass <label> <object id> <role> <scope> <fatal> <remediation>, "
            "so this guard can compare it against the bootstrap: %r"
            % (CHECKER, PREREQS, self.checks),
        )
        # A scope this reader cannot classify falls into neither bucket below, and both
        # assertions would then pass while checking nothing — which is how the original
        # defect survived review in the first place.
        unreadable = [check for check in self.checks if classify(check[1]) is None]
        self.assertEqual(
            unreadable,
            [],
            "this guard cannot resolve the scope of these role checks in %s, so it cannot "
            "tell which identity they apply to and would skip them silently: %r. Write the "
            "scope as /subscriptions/<var> or /subscriptions/<var>/resourceGroups/<var>, "
            "assembling it from plain NAME=\"...\" shell assignments." % (PREREQS, unreadable),
        )

    def test_no_lookup_depends_on_microsoft_graph(self):
        # The single most dangerous shape here. `--assignee <app id>` resolves the assignee
        # through Microsoft Graph, and the deploy identities hold no Graph permission at
        # all, so the call returns nothing whether or not the role is assigned. A lookup
        # that cannot tell "not assigned" from "cannot ask" must never fail a build — and
        # these lookups are fatal. Microsoft's documented remedy is --assignee-object-id
        # plus --fill-principal-name false:
        # https://learn.microsoft.com/cli/azure/role/assignment (checked 2026-12-12)
        lines = workflow_shell_lines(PREREQS)
        lookups = [line for line in lines if _AZ_ROLE_LIST in line]
        self.assertTrue(
            lookups,
            "no `%s` call found in %s; this assertion would pass on an empty set."
            % (_AZ_ROLE_LIST, PREREQS),
        )
        for line in lookups:
            with self.subTest(line=line.strip()[:80]):
                self.assertIsNone(
                    _BARE_ASSIGNEE.search(line),
                    "%s resolves a role assignment with bare --assignee. That is a Microsoft "
                    "Graph query, and the identity this workflow runs as has no Graph "
                    "permission, so it returns nothing whether or not the role is assigned. "
                    "Use --assignee-object-id with an object id the bootstrap published: %s"
                    % (PREREQS, line.strip()),
                )
                self.assertIn(
                    "--assignee-object-id",
                    line,
                    "%s: every role lookup must be by object id: %s" % (PREREQS, line.strip()),
                )
                self.assertIn(
                    "--fill-principal-name false",
                    line,
                    "%s: --fill-principal-name defaults to true and queries Graph for the "
                    "principal's name, which this identity cannot do. Pass "
                    "--fill-principal-name false: %s" % (PREREQS, line.strip()),
                )

    def test_role_lookup_pins_scope_subscription_and_surfaces_authorization_errors(self):
        lookups = [
            line for line in workflow_shell_lines(PREREQS) if _AZ_ROLE_LIST in line
        ]
        self.assertEqual(len(lookups), 1, "role checks must use the single audited lookup")
        self.assertIn(
            '--subscription "$subscription_id"',
            lookups[0],
            "A scope in the other subscription must also select that subscription in Azure CLI.",
        )
        self.assertNotIn(
            "2>/dev/null",
            lookups[0],
            "Suppressing Azure CLI stderr hides authorization failures.",
        )
        self.assertNotIn(
            "|| echo",
            lookups[0],
            "A failed Azure CLI request must not be converted into an empty assignment result.",
        )
        text = PREREQS.read_text(encoding="utf-8")
        self.assertIn(
            "if ! found=$(az role assignment list",
            text,
            "A non-zero Azure CLI result must enter an explicit failure branch.",
        )
        self.assertIn(
            '::error::$label: Azure role assignment lookup failed',
            text,
            "A failed listing request must be reported as a query failure, not as a missing role.",
        )
        self.assertRegex(
            text,
            r"Azure role assignment lookup failed[^\n]*\n\s*ACCESS_FAILED=1",
            "A failed role lookup must fail the preflight.",
        )
        start = text.index("          check_role_assignment() {")
        end = text.index("\n          }", start) + len("\n          }")
        function = "\n".join(line[10:] for line in text[start:end].splitlines())
        script = """\
az() {
  printf 'AuthorizationFailed: %s\\n' "$*" >&2
  return 13
}
GITHUB_STEP_SUMMARY=/dev/null
ACCESS_FAILED=0
__FUNCTION__
check_role_assignment "fixture" "11111111-1111-4111-8111-111111111111" \\
  "Contributor" "/subscriptions/22222222-2222-4222-8222-222222222222" \\
  1 "fixture remediation"
test "$ACCESS_FAILED" -eq 1
""".replace("__FUNCTION__", function)
        result = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("AuthorizationFailed", result.stderr)
        self.assertIn("--subscription 22222222-2222-4222-8222-222222222222", result.stderr)
        self.assertIn("Azure role assignment lookup failed", result.stdout)
        self.assertNotIn("Not assigned", result.stdout)

    def test_an_unpublished_object_id_is_unverified_rather_than_a_failure(self):
        # The flip side of the assertion above. A client bootstrapped before the object ids
        # were published has nothing to check against, and that is a fact about the
        # repository's history, not a defect in their install. Reporting it as a failure
        # would be the same false-report defect as the User Access Administrator warning,
        # with the sign flipped.
        body = "\n".join(workflow_shell_lines(PREREQS))
        self.assertRegex(
            body,
            r'"\$object_id"\s*==\s*"none"',
            "%s must treat an unpublished ('none') principal object id as unverified: the "
            "check cannot be performed, which is not the same as the role being absent "
            "(issue #47)." % PREREQS,
        )
        unverified = [
            line
            for line in workflow_shell_lines(PREREQS)
            if "::warning::" in line and "not checked" in line
        ]
        self.assertTrue(
            unverified,
            "%s must warn, not fail, when a principal's object id is not published."
            % PREREQS,
        )

    def test_the_workload_resource_group_name_matches_the_bootstrap(self):
        # The derivation now lives in the workflow and in the bootstrap. They are compared
        # here because nothing else compares them, and a drift turns the resource-group
        # check into a permanent false failure.
        # Taken from the scopes the checks actually use, not from any line that happens to
        # contain the text: a comment mentioning the right name would otherwise satisfy
        # this while the live derivation drifted.
        workflow_prefixes = set()
        for _role, scope, _fatal in self.checks:
            if classify(scope) != "resource-group":
                continue
            match = re.search(r"/resourceGroups/(rg-[a-z0-9]+-)", scope)
            if match is not None:
                workflow_prefixes.add(match.group(1))
        self.assertTrue(
            workflow_prefixes,
            "no %s call in %s checks a resource group whose name starts 'rg-<word>-'; if "
            "the derivation moved, move this assertion with it." % (CHECKER, PREREQS),
        )
        bootstrap_prefixes = {
            match.group(1)
            for line in self.statements
            for match in re.finditer(r'bootstrapWorkloadResourceGroup\s*=\s*"(rg-[a-z0-9]+-)', line)
        }
        self.assertTrue(
            bootstrap_prefixes,
            "%s no longer assigns $bootstrapWorkloadResourceGroup from a literal "
            "'rg-...-' template; this guard cannot compare the two derivations."
            % BOOTSTRAP,
        )
        self.assertTrue(
            bootstrap_prefixes <= workflow_prefixes,
            "the bootstrap names the workload resource group %s and %s derives %s. They "
            "must agree, or the preflight checks a resource group that does not exist and "
            "fails every correctly bootstrapped client."
            % (sorted(bootstrap_prefixes), PREREQS.name, sorted(workflow_prefixes)),
        )

    def test_workload_role_checks_use_each_environments_registered_subscription(self):
        text = PREREQS.read_text(encoding="utf-8")
        for name in ("DEV", "PROD"):
            self.assertIn(
                "CNA_AZURE_SUBSCRIPTION_ID_%s: ${{ vars.CNA_AZURE_SUBSCRIPTION_ID_%s }}"
                % (name, name),
                text,
                "100 must read the repository-registered %s subscription to scope its "
                "cross-subscription role check." % name.lower(),
            )
        self.assertRegex(
            text,
            r'if \[\[ "\$ENV_NAME" == "prod" \]\]; then\s+'
            r'ENV_OBJECT_ID="\$PROD_PRINCIPAL_OBJECT_ID"\s+'
            r'ENV_SUBSCRIPTION_ID="\$CNA_AZURE_SUBSCRIPTION_ID_PROD"\s+'
            r'else\s+ENV_OBJECT_ID="\$DEV_PRINCIPAL_OBJECT_ID"\s+'
            r'ENV_SUBSCRIPTION_ID="\$CNA_AZURE_SUBSCRIPTION_ID_DEV"\s+fi',
            "Each deploy principal must be checked in its own registered subscription.",
        )
        self.assertIn(
            'WORKLOAD_SCOPE="/subscriptions/$ENV_SUBSCRIPTION_ID/resourceGroups/'
            'rg-cna-${ENV_NAME}-${REGION_SHORT}"',
            text,
            "Workload role checks must not inherit the login's current subscription.",
        )

    def test_role_names_are_spelled_as_azure_spells_them(self):
        unknown = sorted(
            {role for role, _, _fatal in self.checks if role and role not in KNOWN_ROLE_NAMES}
        )
        self.assertEqual(
            unknown,
            [],
            "%s checks for role display names this guard does not know: %s. "
            "`az role assignment list --role` matches on the display name, so a "
            "misspelling returns nothing and is reported as 'not assigned'. Add the role to "
            "KNOWN_ROLE_NAMES here with its spelling taken from "
            "learn.microsoft.com/azure/role-based-access-control/built-in-roles."
            % (PREREQS, unknown),
        )

    def test_subscription_scope_checks_match_what_the_shared_identity_is_granted(self):
        checked = sorted(
            {
                role
                for role, scope, _fatal in self.checks
                if role and classify(scope) == "subscription"
            }
        )
        self.assertTrue(
            checked,
            "%s checks no role at subscription scope. The shared identity needs "
            "subscription-scope Contributor for workflow 000; if that check was removed, "
            "this guard has nothing to protect." % PREREQS,
        )
        granted, calls = granted_roles(self.statements, SHARED_IDENTITY, "subscriptionScope")
        self.assertTrue(
            calls,
            "no New-DeployServicePrincipal call for %r at $subscriptionScope found in %s; "
            "this guard cannot compare the two files." % (SHARED_IDENTITY, BOOTSTRAP),
        )
        self.assertTrue(
            granted, "%s grants %r no subscription-scope roles." % (BOOTSTRAP, SHARED_IDENTITY)
        )
        unbacked = sorted(set(checked) - granted)
        self.assertEqual(
            unbacked,
            [],
            "%s checks these roles at subscription scope and %s grants none of them to %r, "
            "the identity that job authenticates as (it carries no `environment:` key, so it "
            "resolves the repository-level AZURE_CLIENT_ID): %s. Every correctly "
            "bootstrapped client will see that check fail or warn forever (Azure ARCH-04, "
            "issue #47). Either stop checking the role, or grant it in the bootstrap."
            % (PREREQS, BOOTSTRAP.name, SHARED_IDENTITY, unbacked),
        )

    def test_resource_group_scope_checks_match_what_the_deploy_identity_is_granted(self):
        checked = sorted(
            {
                role
                for role, scope, _fatal in self.checks
                if role and classify(scope) == "resource-group"
            }
        )
        # Not a skip. 100 must check the deploy identity's workload resource-group roles:
        # that identity, not the shared one, is what runs Terraform, and nothing checked it
        # before this fix (issue #47, problem 4).
        self.assertTrue(
            checked,
            "%s checks no role at a workload resource-group scope. The identity that runs "
            "Terraform holds its roles there, not at the subscription, so a preflight that "
            "only looks at the subscription says nothing about whether 210 can apply "
            "(issue #47)." % PREREQS,
        )
        granted, calls = granted_roles(
            self.statements, "CNA Assessment Tool -", "workloadResourceGroupScope"
        )
        self.assertTrue(
            calls,
            "no New-DeployServicePrincipal call at $workloadResourceGroupScope found in %s."
            % BOOTSTRAP,
        )
        unbacked = sorted(set(checked) - granted)
        self.assertEqual(
            unbacked,
            [],
            "%s checks these roles on the workload resource group and %s grants none of them "
            "to the deploy identity there: %s. The check would fail on every correctly "
            "bootstrapped environment." % (PREREQS, BOOTSTRAP.name, unbacked),
        )

    def test_the_bootstrap_publishes_every_object_id_variable_the_workflow_reads(self):
        # Half a fix is worse than none here: if 100 reads a variable the bootstrap never
        # writes, every check reports "unverified" forever and the preflight is a no-op
        # wearing a green tick.
        read = sorted(
            set(
                re.findall(
                    r"\$\{\{\s*vars\.(AZURE_[A-Z_]*PRINCIPAL_OBJECT_ID)\s*\}\}",
                    PREREQS.read_text(encoding="utf-8"),
                )
            )
        )
        self.assertTrue(
            read,
            "%s reads no principal object-id variable. The role lookups cannot work by "
            "object id without one (issue #47)." % PREREQS,
        )
        bootstrap_text = "\n".join(self.statements)
        # Word-anchored: a substring test would accept AZURE_SHARED_PRINCIPAL_OBJECT_ID_X
        # as evidence that AZURE_SHARED_PRINCIPAL_OBJECT_ID is written.
        missing = [
            name
            for name in read
            if re.search(r"(?<![A-Z0-9_])%s(?![A-Z0-9_])" % re.escape(name), bootstrap_text)
            is None
        ]
        self.assertEqual(
            missing,
            [],
            "%s reads these GitHub variables and %s never writes them, so the checks that "
            "depend on them can only ever report 'unverified': %s"
            % (PREREQS, BOOTSTRAP.name, missing),
        )

    def test_user_access_administrator_is_never_checked_again(self):
        # Azure ARCH-04 by name. The bootstrap documents that the shared identity does not
        # need it and removes it from the deploy identity, so no scope makes this check right.
        offenders = sorted({scope for role, scope, _fatal in self.checks if role == UAA})
        self.assertEqual(
            offenders,
            [],
            "%s checks for %r at %s. The bootstrap grants it to no identity — it says so, and "
            "it removes any left over from an older run — so the check is a permanent false "
            "report on a correctly bootstrapped client (Azure ARCH-04, issue #47). The deploy "
            "identity uses Role Based Access Control Administrator at the workload resource "
            "group instead." % (PREREQS, UAA, offenders),
        )

    def test_a_missing_role_fails_the_step(self):
        # The original Contributor branch printed `::error::` and fell through with no
        # `exit 1`, so the step reported a failure and passed.
        text = PREREQS.read_text(encoding="utf-8")
        # Per annotation, not once per file: the original defect was one branch that
        # annotated and fell through while a neighbouring branch did the right thing, so
        # "ACCESS_FAILED=1 appears somewhere" is exactly the assertion that would miss it.
        raw = text.splitlines()
        unenforced = []
        for index, line in enumerate(raw):
            if "::error::" not in line:
                continue
            if not re.search(r"role assignment|Role Based Access Control|Contributor", line):
                continue
            following = [
                candidate.strip()
                for candidate in raw[index + 1 : index + 5]
                if candidate.strip()
            ]
            if not any("ACCESS_FAILED=1" in candidate for candidate in following):
                unenforced.append("line %d" % (index + 1))
        self.assertEqual(
            unenforced,
            [],
            "%s prints an ::error:: about a role assignment and does not set "
            "ACCESS_FAILED=1 immediately after it, so the step reports a failure and passes "
            "— the exact shape of the original Contributor branch (issue #47, problem 3): %s"
            % (PREREQS, unenforced),
        )
        self.assertRegex(
            text,
            r'if\s*\[\[\s*"\$ACCESS_FAILED"\s*-eq\s*1\s*\|\|',
            "%s must exit non-zero when ACCESS_FAILED is set, together with the provider "
            "check, so an operator sees every problem in one run." % PREREQS,
        )
        # Narrow deliberately: a warning that merely mentions a role is fine (the
        # unpublished-object-id warning has to name what it could not check). What is not
        # fine is warning that a named role IS ABSENT, which is how the UAA defect read.
        lines = workflow_shell_lines(PREREQS)
        warned = [
            line.strip()
            for line in lines
            if "::warning::" in line
            and any(role in line for role in KNOWN_ROLE_NAMES if role != "Reader")
            and re.search(r"not found|not assigned|no .* role assignment|missing", line)
        ]
        self.assertEqual(
            warned,
            [],
            "%s warns rather than fails about a role assignment. A role the bootstrap grants "
            "is required, so its absence is an error; a role it does not grant must not be "
            "checked at all (issue #47): %s" % (PREREQS, warned),
        )


if __name__ == "__main__":
    unittest.main()
