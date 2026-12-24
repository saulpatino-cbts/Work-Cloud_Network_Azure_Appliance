"""Offline guard: nothing in this repository hands out unconstrained role-assignment rights.

Two findings from the permissions review of 2026-12-10 (Azure ARCH-10 and ARCH-09) share a
shape: a grant whose blast radius is decided by what is *absent* from the call, so the
over-broad form is what you get by doing nothing.

  * ARCH-10. The bootstrap assigned the deploy identity **Role Based Access Control
    Administrator** on the appliance resource group with no condition. That role carries
    `Microsoft.Authorization/roleAssignments/write` and `/delete`, so unconditioned it can
    grant any role — Owner included — to any principal in that scope. Terraform only ever
    assigns four roles, so the identity needs only those four.

    Azure's answer is a delegation condition ("constrain roles"), condition version 2.0:
    https://learn.microsoft.com/azure/role-based-access-control/delegate-role-assignments-examples
    (checked 2026-12-12). It takes two clauses, because the attribute source differs between
    the two actions: the create action reads the role id from `@Request`, the delete action
    from `@Resource`. A condition with only the create clause still lets the delegate remove
    any role assignment in scope.

  * ARCH-09. `New-CnaAssessmentServicePrincipal.ps1`, run with no arguments, granted the
    scanner Reader on every enabled subscription in the tenant. Tenant-wide is now the
    explicit opt-in (`-AllSubscriptions`); with no scope the script refuses and says which
    argument to supply.

Hence four assertions:

  1. No `azurerm_role_assignment` in the Terraform grants a role-assignment-capable role
     (Owner, User Access Administrator, Role Based Access Control Administrator) without a
     `condition`. A block whose role is not a literal cannot be judged offline, so it is
     reported, not waved through; state the reason with a comment

         # rbac-condition-exception(<resource name>): <reason>

     in the same file and the guard accepts it, with the reason in the diff.

  2. The bootstrap sends a condition, and a condition version, when it assigns Role Based
     Access Control Administrator, and that condition constrains both actions.

  3. The role ids in that condition are exactly the roles the Terraform in this repository
     assigns. This is the assertion that keeps the fix honest over time: add an
     `azurerm_role_assignment` for a fifth role and the deploy identity cannot create it
     until the bootstrap's allow-list is widened to match, and the build says so here
     rather than at 3am in a failed apply.

  4. The discovery setup script does not default to tenant-wide.

  * Azure #103, same shape again, read from the other end. The scanner is granted the built-in
    **Reader** role, which is exactly `"actions": ["*/read"]` with no NotActions
    (https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/general,
    checked 2026-12-12). Azure's role-definition grammar makes `read` (GET) and `action`
    (POST) distinct verb substrings
    (https://learn.microsoft.com/azure/role-based-access-control/role-definitions#actions-format,
    checked 2026-12-12), so `*/read` can never authorize an `.../action` operation. Three
    gateway BGP lookups the core's Azure discovery performs are `action` operations
    (https://learn.microsoft.com/azure/role-based-access-control/permissions/networking,
    checked 2026-12-12), so under Reader they could never succeed, there was no way to opt in,
    and nothing said what the assessment lost. They are now an opt-in custom role, off by
    default. That makes this a widening the guard has to watch in BOTH directions: the actions
    must stay exactly three, and they must stay unreachable without the switch.

Hence three more assertions, 5 to 7:

  5. The discovery script declares `[switch]$IncludeGatewayBgpDepth` and never defaults it on.

  6. `$script:CnaGatewayBgpDepthActions` holds exactly the three operations and nothing else,
     and no other `/action` operation literal appears anywhere else in the script's code — a
     fourth action added at a call site, or swapped into the table, fails here.

  7. Every grant of that role — the role-definition helper call and the `az role assignment
     create` for it — sits inside a positive `if ($IncludeGatewayBgpDepth)`. The branch is
     checked, not merely the mention: moving a grant into the `else` arm, or negating the
     test, is the regression this assertion exists for.

Parsing notes. HCL is read block-anchored with heredoc bodies and whole-line comments
discarded, sharing the readers in test_container_apps_private_origin.py. PowerShell is read
with `<# ... #>` blocks, here-string bodies and whole-line `#` comments discarded, so the
comment-based help at the top of each script — which still has to *describe* the tenant-wide
option — is never mistaken for code. A `#` inside a line is left alone: it is far more often
inside a string than starting a trailing comment in these two files.

Python dependencies are standard-library only. The bootstrap behavior probes
also require PowerShell Core (`pwsh`), available on the `ubuntu-latest` runner.
"""

import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_container_apps_private_origin import (  # noqa: E402
    ROOT,
    TERRAFORM,
    block_body,
)
# `read` is not called here; it is bound for the reason given in
# test_container_apps_private_origin.py -- the reader's surface is named whole
# so a rename in tf_source.py fails at import. Hence F401 on this line too.
from tf_source import code_lines, read, terraform_files  # noqa: E402,F401

BOOTSTRAP = ROOT / "scripts" / "Initialize-CnaGitHubSecrets.ps1"
DISCOVERY = ROOT / "scripts" / "New-CnaAssessmentServicePrincipal.ps1"

# Roles that carry Microsoft.Authorization/roleAssignments/write. Assigning one of these
# without a condition is a grant of "can grant anything" at that scope.
# https://learn.microsoft.com/azure/role-based-access-control/built-in-roles (checked 2026-12-12)
PRIVILEGED_ROLES = {
    "Owner": "8e3af657-a8ff-443c-a75c-2fe8c4bcb635",
    "User Access Administrator": "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9",
    "Role Based Access Control Administrator": "f58310d9-a9f6-439a-9e8d-f62e7b41a168",
}

# Role name -> role definition id, for every role this repository's Terraform assigns.
# A role assigned by Terraform and missing from this table fails assertion 3 by name: the
# guard will not guess an id, because a wrong id in the condition is a deploy that fails
# with AuthorizationFailed and no clue why.
# https://learn.microsoft.com/azure/role-based-access-control/built-in-roles (checked 2026-12-12)
KNOWN_ROLE_IDS = {
    "Key Vault Secrets Officer": "b86a8fe4-44ce-4948-aee5-eccb2c155cd7",
    "Key Vault Secrets User": "4633458b-17de-408a-b874-0445c86b69e6",
    "Storage Blob Data Contributor": "ba92f5b4-2d11-453d-a403-e96b0029c9fe",
    "Cognitive Services User": "a97b65f3-24c7-4388-baec-2e87135dc908",
}

# Azure #103. The only operations the core's Azure discovery performs that Reader's `*/read`
# cannot authorize, because they are POST `action` operations rather than reads.
# https://learn.microsoft.com/azure/role-based-access-control/permissions/networking
# (checked 2026-12-12)
GATEWAY_BGP_DEPTH_ACTIONS = {
    "Microsoft.Network/virtualNetworkGateways/getBgpPeerStatus/action",
    "Microsoft.Network/virtualNetworkGateways/getLearnedRoutes/action",
    "Microsoft.Network/virtualNetworkGateways/getAdvertisedRoutes/action",
}

# The switch that is the opt-in, and the grants that must sit behind it.
BGP_SWITCH = "$IncludeGatewayBgpDepth"
_BGP_SWITCH_DECLARATION = re.compile(r"\[switch\]\s*\$IncludeGatewayBgpDepth")
_BGP_POSITIVE_GATE = re.compile(r"^\s*if\s*\(\s*\$IncludeGatewayBgpDepth\s*\)\s*\{")
_BGP_GRANT_LINES = (
    re.compile(r"\bConfirm-CnaGatewayBgpDepthRole\s+-Name\b"),
    re.compile(r"\baz\s+role\s+assignment\s+create\b.*\$bgpRoleName"),
)
# Any Azure control-plane `.../action` operation literal, however it is spelled.
_ACTION_OPERATION = re.compile(
    r"\bMicrosoft\.[A-Za-z]+(?:/[A-Za-z0-9]+)+/action\b", re.IGNORECASE
)

README = ROOT / "README.md"

_BGP_TABLE_HEADER = re.compile(r"^\s*\$script:CnaGatewayBgpDepthActions\s*=\s*@\(")


def paren_block_indices(lines, header):
    """Indices of the body lines of the first `@( ... )` list whose opening matches `header`.

    `block_body` in the shared reader counts braces, and a PowerShell array literal is
    parentheses. Returns None when the header is absent; raises when it never closes, because
    an unterminated list would otherwise silently return an empty — and vacuous — body.
    """
    for index, line in enumerate(lines):
        if header.search(line) is None:
            continue
        depth = line.count("(") - line.count(")")
        body = []
        for offset, inner in enumerate(lines[index + 1:], start=index + 1):
            depth += inner.count("(") - inner.count(")")
            if depth <= 0:
                return body
            body.append(offset)
        raise AssertionError("unterminated list matching %r" % header.pattern)
    return None


def then_branch_indices(lines, header):
    """Indices of the lines in the THEN branch of the first block matching `header`.

    Brace depth alone would swallow the `else` arm: `} else {` closes and reopens on one
    line, so the count never returns to zero there. The branch therefore ends at the first
    line that starts with `}` while the depth is still exactly 1 — the same line whether it
    is a bare `}` or a `} else {`. That distinction is the point: a grant moved into the
    `else` arm must fall outside this set.
    """
    for index, line in enumerate(lines):
        if header.match(line) is None:
            continue
        depth = line.count("{") - line.count("}")
        body = []
        for offset, inner in enumerate(lines[index + 1:], start=index + 1):
            if depth == 1 and inner.lstrip().startswith("}"):
                return body
            depth += inner.count("{") - inner.count("}")
            body.append(offset)
        raise AssertionError("unterminated block matching %r" % header.pattern)
    return None

_EXCEPTION = "# rbac-condition-exception(%s):"

_RESOURCE_HEADER = re.compile(
    r'^\s*resource\s+"azurerm_role_assignment"\s+"(?P<name>[^"]+)"\s*\{'
)
_STRING_ARGUMENT = r'^\s*{name}\s*=\s*"(?P<value>[^"]*)"\s*(?:#.*)?$'
_ANY_ARGUMENT = r"^\s*{name}\s*="

_GUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


def role_assignment_blocks(path):
    """Every `resource "azurerm_role_assignment" "<name>"` block in `path`, as (name, body)."""
    lines = code_lines(path)
    blocks = []
    for index, line in enumerate(lines):
        header = _RESOURCE_HEADER.match(line)
        if header is None:
            continue
        body = block_body(lines[index:], _RESOURCE_HEADER.pattern)
        if body is None:
            raise AssertionError(
                "unterminated azurerm_role_assignment %r in %s" % (header.group("name"), path)
            )
        blocks.append((header.group("name"), body))
    return blocks


def string_argument(body, name):
    """The literal string assigned to `name` in `body`, or None when absent or not a literal."""
    pattern = re.compile(_STRING_ARGUMENT.format(name=re.escape(name)))
    for line in body:
        match = pattern.match(line)
        if match is not None:
            return match.group("value")
    return None


def has_argument(body, name):
    pattern = re.compile(_ANY_ARGUMENT.format(name=re.escape(name)))
    return any(pattern.match(line) for line in body)


_PS_HERESTRING_OPEN = re.compile(r"@[\"']\s*$")
_PS_HERESTRING_CLOSE = re.compile(r"^\s*[\"']@")


def powershell_code_lines(path):
    """`path` with `<# #>` blocks, here-string bodies and whole-line `#` comments removed."""
    lines = []
    in_block_comment = False
    in_herestring = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if in_herestring:
            if _PS_HERESTRING_CLOSE.match(line):
                in_herestring = False
            continue
        if in_block_comment:
            if "#>" in line:
                in_block_comment = False
            continue
        if line.lstrip().startswith("<#"):
            if "#>" not in line:
                in_block_comment = True
            continue
        if line.lstrip().startswith("#"):
            continue
        if _PS_HERESTRING_OPEN.search(line):
            in_herestring = True
            lines.append(_PS_HERESTRING_OPEN.sub("", line))
            continue
        lines.append(line)
    if in_block_comment or in_herestring:
        raise AssertionError("unterminated block comment or here-string in %s" % path)
    return lines


class TerraformRoleAssignmentTests(unittest.TestCase):
    def test_role_assignments_are_discovered(self):
        # Every assertion below is vacuous without blocks to read.
        found = {
            str(path): [name for name, _ in role_assignment_blocks(path)]
            for path in terraform_files()
        }
        total = sum(len(names) for names in found.values())
        self.assertGreater(total, 0, "no azurerm_role_assignment blocks found under %s" % TERRAFORM)

    def test_privileged_role_assignments_carry_a_condition(self):
        offenders = []
        unresolved = []
        for path in terraform_files():
            text = path.read_text(encoding="utf-8")
            for name, body in role_assignment_blocks(path):
                role_name = string_argument(body, "role_definition_name")
                role_id = string_argument(body, "role_definition_id")
                excused = (_EXCEPTION % name) in text
                if role_name is None and role_id is None:
                    if not (has_argument(body, "condition") or excused):
                        unresolved.append("%s: %s" % (path, name))
                    continue
                privileged = role_name in PRIVILEGED_ROLES or (
                    role_id is not None
                    and any(
                        known.lower() in role_id.lower() for known in PRIVILEGED_ROLES.values()
                    )
                )
                if privileged and not has_argument(body, "condition") and not excused:
                    offenders.append("%s: %s (%s)" % (path, name, role_name or role_id))
        self.assertEqual(
            offenders,
            [],
            "these azurerm_role_assignment blocks grant a role that can itself create role "
            "assignments, with no condition, so the grantee can assign any role — Owner "
            "included — at that scope (Azure ARCH-10). Add a constrained-roles condition "
            "(learn.microsoft.com/azure/role-based-access-control/delegate-role-assignments-examples) "
            "or state why with a '%s <reason>' comment: %s"
            % (_EXCEPTION % "<resource name>", offenders),
        )
        self.assertEqual(
            unresolved,
            [],
            "these azurerm_role_assignment blocks name their role through an expression, so "
            "this offline guard cannot tell whether it is a role-assignment-capable one. "
            "Write the role as a literal, add a condition, or state why with a "
            "'%s <reason>' comment: %s" % (_EXCEPTION % "<resource name>", unresolved),
        )

    def test_every_assigned_role_is_in_the_guard_table(self):
        # Assertion 3 compares id sets, and an unknown role name would silently shrink the
        # set it compares against. Fail on the name instead.
        unknown = sorted(
            {
                role
                for path in terraform_files()
                for _, body in role_assignment_blocks(path)
                for role in [string_argument(body, "role_definition_name")]
                if role is not None and role not in KNOWN_ROLE_IDS and role not in PRIVILEGED_ROLES
            }
        )
        self.assertEqual(
            unknown,
            [],
            "the Terraform assigns roles this guard has no role definition id for: %s. Add each "
            "to KNOWN_ROLE_IDS here, with the id taken from "
            "learn.microsoft.com/azure/role-based-access-control/built-in-roles, and to "
            "$script:CnaTerraformAssignableRoles in %s — until both know about it, the deploy "
            "identity's condition forbids the assignment and the apply fails." % (unknown, BOOTSTRAP.name),
        )


class BootstrapConditionTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(BOOTSTRAP.is_file(), BOOTSTRAP)
        self.lines = powershell_code_lines(BOOTSTRAP)
        self.text = "\n".join(self.lines)

    def contains(self, needle, message):
        # assertIn and assertRegex print the haystack on failure, and the haystack here is a
        # 2000-line script. Fail with the reason instead.
        self.assertTrue(needle in self.text, message)

    def matches(self, pattern, message):
        self.assertTrue(re.search(pattern, self.text) is not None, message)

    def test_rbac_administrator_is_assigned_with_a_condition(self):
        self.contains(
            "Role Based Access Control Administrator",
            "%s no longer assigns Role Based Access Control Administrator; if that is "
            "deliberate, delete this assertion with the role." % BOOTSTRAP,
        )
        self.contains(
            "Get-ConstrainedRoleAssignmentCondition",
            "%s must build the deploy identity's role-assignment condition through "
            "Get-ConstrainedRoleAssignmentCondition (Azure ARCH-10)." % BOOTSTRAP,
        )
        self.matches(
            r"--condition\b",
            "%s must pass --condition when it creates the constrained assignment." % BOOTSTRAP,
        )
        self.matches(
            r'--condition-version\s+"2\.0"',
            "%s must pass --condition-version \"2.0\": the role-assignment delegation "
            "attributes are version 2.0 attributes." % BOOTSTRAP,
        )

    def test_the_condition_constrains_both_the_create_and_the_delete_action(self):
        # A condition on write alone leaves the identity able to delete any role assignment
        # in scope. The two clauses read different attribute sources, which is why both are
        # needed and why neither can be inferred from the other.
        for action, source in (
            ("Microsoft.Authorization/roleAssignments/write", "@Request"),
            ("Microsoft.Authorization/roleAssignments/delete", "@Resource"),
        ):
            with self.subTest(action=action):
                self.contains(
                    "ActionMatches{'%s'}" % action,
                    "%s: the deploy identity's role-assignment condition must have a clause "
                    "for %s, or that action stays unconstrained (Azure ARCH-10)."
                    % (BOOTSTRAP, action),
                )
                self.contains(
                    "%s[Microsoft.Authorization/roleAssignments:RoleDefinitionId]" % source,
                    "%s: the %s clause reads the role id from %s, and no other source will do."
                    % (BOOTSTRAP, action, source),
                )

    def test_the_allowed_role_ids_are_exactly_what_terraform_assigns(self):
        table = block_body(
            self.lines, r"^\s*\$script:CnaTerraformAssignableRoles\s*=\s*\[ordered\]@\{"
        )
        self.assertIsNotNone(
            table,
            "%s must declare $script:CnaTerraformAssignableRoles as an [ordered] hashtable; "
            "this guard reads that table rather than a literal list at the call site." % BOOTSTRAP,
        )
        declared = {guid.lower() for line in table for guid in _GUID.findall(line)}
        self.assertTrue(declared, "%s: the allow-list table holds no role definition ids." % BOOTSTRAP)

        assigned_names = {
            role
            for path in terraform_files()
            for _, body in role_assignment_blocks(path)
            for role in [string_argument(body, "role_definition_name")]
            if role is not None and role not in PRIVILEGED_ROLES
        }
        expected = {KNOWN_ROLE_IDS[name].lower() for name in assigned_names if name in KNOWN_ROLE_IDS}

        missing = sorted(
            "%s (%s)" % (name, KNOWN_ROLE_IDS[name])
            for name in assigned_names
            if name in KNOWN_ROLE_IDS and KNOWN_ROLE_IDS[name].lower() not in declared
        )
        self.assertEqual(
            missing,
            [],
            "the Terraform assigns these roles and the deploy identity's condition in %s does "
            "not permit them, so the apply will fail with AuthorizationFailed: %s"
            % (BOOTSTRAP.name, missing),
        )
        extra = sorted(declared - expected)
        self.assertEqual(
            extra,
            [],
            "%s permits the deploy identity to assign role definition ids that no Terraform in "
            "this repository assigns: %s. Least privilege means the allow-list shrinks when the "
            "Terraform does." % (BOOTSTRAP.name, extra),
        )


class DiscoveryScopeTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(DISCOVERY.is_file(), DISCOVERY)
        self.lines = powershell_code_lines(DISCOVERY)
        self.text = "\n".join(self.lines)

    def test_the_tenant_wide_switch_exists(self):
        self.assertTrue(
            re.search(r"\[switch\]\s*\$AllSubscriptions", self.text) is not None,
            "%s must declare a [switch]$AllSubscriptions parameter: tenant-wide Reader is an "
            "opt-in, not a default (Azure ARCH-09)." % DISCOVERY,
        )

    def test_no_scope_is_refused_rather_than_widened(self):
        guards = [
            line
            for line in self.lines
            if re.search(r"\$SubscriptionIds\.Count\s*-eq\s*0", line)
            and re.search(r"-not\s+\$AllSubscriptions", line)
        ]
        self.assertTrue(
            guards,
            "%s must refuse to run when neither -SubscriptionIds nor -AllSubscriptions was "
            "given. Expected a guard testing both '$SubscriptionIds.Count -eq 0' and "
            "'-not $AllSubscriptions' on one line (Azure ARCH-09)." % DISCOVERY,
        )
        index = self.lines.index(guards[0])
        following = "\n".join(self.lines[index : index + 20])
        self.assertIn(
            "throw",
            following,
            "%s: the no-scope guard must throw and tell the operator which argument to supply, "
            "not fall through to a wider scope." % DISCOVERY,
        )

    def test_the_tenant_enumeration_sits_behind_that_switch(self):
        # The defect was not the enumeration but what reached it. Anchor to the nearest
        # enclosing `if` rather than trusting that the switch is mentioned somewhere.
        enumerations = [
            index
            for index, line in enumerate(self.lines)
            if "az account list" in line and "state=='Enabled'" in line
        ]
        self.assertTrue(
            enumerations,
            "%s: no tenant subscription enumeration found. If it moved, move this assertion "
            "with it rather than deleting it." % DISCOVERY,
        )
        for index in enumerations:
            with self.subTest(line=index + 1):
                for candidate in range(index - 1, -1, -1):
                    if re.match(r"^\s*(\}\s*else\s*)?if\s*\(", self.lines[candidate]):
                        self.assertIn(
                            "$AllSubscriptions",
                            self.lines[candidate],
                            "%s line %d enumerates every enabled subscription in the tenant, and "
                            "the nearest enclosing condition (line %d) does not test "
                            "$AllSubscriptions. Tenant-wide must be the explicit opt-in (Azure "
                            "ARCH-09): %s"
                            % (DISCOVERY, index + 1, candidate + 1, self.lines[candidate].strip()),
                        )
                        break
                else:
                    self.fail(
                        "%s line %d enumerates every enabled subscription in the tenant and this "
                        "guard found no enclosing `if` to attribute it to, so it cannot establish "
                        "offline that the enumeration is opt-in. Keep the enumeration inside an "
                        "`if ($AllSubscriptions)` block." % (DISCOVERY, index + 1)
                    )


class GatewayBgpDepthOptInTests(unittest.TestCase):
    """Azure #103: the three POST operations Reader cannot authorize stay opt-in and exact."""

    def setUp(self):
        self.assertTrue(DISCOVERY.is_file(), DISCOVERY)
        # `powershell_code_lines` drops `<# #>` blocks, here-string bodies and whole-line
        # comments, so the comment-based help — which has to *describe* the switch and name
        # the three operations — can never satisfy an assertion here. Everything below is
        # read from executable code.
        self.lines = powershell_code_lines(DISCOVERY)
        self.text = "\n".join(self.lines)

    def test_the_opt_in_switch_exists_and_is_off_by_default(self):
        self.assertTrue(
            _BGP_SWITCH_DECLARATION.search(self.text) is not None,
            "%s must declare a [switch]$IncludeGatewayBgpDepth parameter. Azure's Reader role "
            "is exactly '*/read' and cannot authorize an '.../action' operation, so the three "
            "gateway BGP lookups need their own grant — as an opt-in, never as a default "
            "(Azure #103)." % DISCOVERY,
        )
        # A [switch] is $false unless someone assigns it. Catch the one way that changes.
        defaulted_on = [
            line
            for line in self.lines
            if _BGP_SWITCH_DECLARATION.search(line)
            and re.search(r"=\s*\$true", line) is not None
        ]
        self.assertEqual(
            defaulted_on,
            [],
            "%s defaults $IncludeGatewayBgpDepth on. The assessment identity's permissions are "
            "never widened for the operator (Azure #103): %s" % (DISCOVERY, defaulted_on),
        )

    def test_the_granted_actions_are_exactly_the_three(self):
        table = paren_block_indices(self.lines, _BGP_TABLE_HEADER)
        self.assertIsNotNone(
            table,
            "%s must declare $script:CnaGatewayBgpDepthActions as an @( ) list; this guard "
            "reads that table rather than a literal at the call site, and CLAUDE.md forbids "
            "the literal anyway." % DISCOVERY,
        )
        declared = set()
        for index in table:
            declared.update(_ACTION_OPERATION.findall(self.lines[index]))
        self.assertEqual(
            {action.lower() for action in declared},
            {action.lower() for action in GATEWAY_BGP_DEPTH_ACTIONS},
            "%s: the opt-in role must grant exactly the three operations Reader cannot "
            "authorize and nothing else. Expected %s, found %s. A fourth action here is a "
            "silent widening of the client's assessment identity (Azure #103)."
            % (DISCOVERY, sorted(GATEWAY_BGP_DEPTH_ACTIONS), sorted(declared)),
        )

    def test_no_action_operation_is_named_outside_that_table(self):
        # The table is only a chokepoint if nothing routes around it.
        inside = set(paren_block_indices(self.lines, _BGP_TABLE_HEADER) or [])
        strays = [
            "line %d: %s" % (index + 1, line.strip())
            for index, line in enumerate(self.lines)
            if index not in inside and _ACTION_OPERATION.search(line)
        ]
        self.assertEqual(
            strays,
            [],
            "%s names an Azure '.../action' operation outside "
            "$script:CnaGatewayBgpDepthActions. Every action this script can grant belongs in "
            "that one table, so the guard above can see all of them (Azure #103): %s"
            % (DISCOVERY, strays),
        )

    def test_every_grant_sits_behind_a_positive_switch_test(self):
        grants = [
            (index, line)
            for index, line in enumerate(self.lines)
            for pattern in _BGP_GRANT_LINES
            if pattern.search(line)
        ]
        self.assertEqual(
            len(grants),
            len(_BGP_GRANT_LINES),
            "%s: expected one line per gateway-BGP grant form (the role-definition helper call "
            "and the `az role assignment create` for it), found %d. If a grant moved, move "
            "this assertion with it rather than deleting it: %s"
            % (DISCOVERY, len(grants), [line.strip() for _, line in grants]),
        )
        gated = then_branch_indices(self.lines, _BGP_POSITIVE_GATE)
        self.assertIsNotNone(
            gated,
            "%s has no `if ($IncludeGatewayBgpDepth) {` block, so this guard cannot establish "
            "offline that the gateway BGP grants are opt-in. A negated test with the grants in "
            "the `else` arm is not the same thing and is deliberately not accepted (Azure "
            "#103)." % DISCOVERY,
        )
        gated = set(gated)
        escaped = [
            "line %d: %s" % (index + 1, line.strip())
            for index, line in grants
            if index not in gated
        ]
        self.assertEqual(
            escaped,
            [],
            "%s: these lines grant the three gateway BGP actions from outside the THEN branch "
            "of `if ($IncludeGatewayBgpDepth)` — an `else` arm, or no gate at all. The "
            "client's assessment identity is never widened without the switch (Azure #103): %s"
            % (DISCOVERY, escaped),
        )

    def test_the_readme_states_what_is_lost_without_them(self):
        # The client is the one granting the role, and the one reading the deliverable. A
        # capability that is absent by design has to be written down somewhere they look.
        self.assertTrue(README.is_file(), README)
        readme = README.read_text(encoding="utf-8")
        missing = sorted(
            action for action in GATEWAY_BGP_DEPTH_ACTIONS if action not in readme
        )
        self.assertEqual(
            missing,
            [],
            "%s must name each operation the scanner cannot perform under Reader, so the "
            "absence is a documented product boundary and not a silent gap (Azure #103): %s"
            % (README, missing),
        )
        for phrase in ("-IncludeGatewayBgpDepth", "BGP"):
            with self.subTest(phrase=phrase):
                self.assertIn(
                    phrase,
                    readme,
                    "%s must keep %r: the reader needs both what is missing and how to opt in "
                    "(Azure #103)." % (README, phrase),
                )


def run_bootstrap_powershell_functions(function_names, assertions):
    powershell = shutil.which("pwsh")
    if powershell is None:
        raise AssertionError("pwsh is required to exercise bootstrap PowerShell contracts")
    quoted_path = str(BOOTSTRAP).replace("'", "''")
    names = ", ".join("'%s'" % name for name in function_names)
    command = r"""
$ErrorActionPreference = 'Stop'
$source = Get-Content -LiteralPath '%s' -Raw
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) { throw ($parseErrors | Out-String) }
$requestedNames = @(%s)
$functionNodes = $ast.FindAll({ param($candidate) $candidate -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)
foreach ($node in $functionNodes) {
    if ($requestedNames -contains $node.Name) { Invoke-Expression $node.Extent.Text }
}
%s
exit 0
""" % (quoted_path, names, assertions)
    return subprocess.run(
        [powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


class BootstrapSubscriptionRegistryTests(unittest.TestCase):
    def assert_powershell_passes(self, function_names, assertions):
        result = run_bootstrap_powershell_functions(function_names, assertions)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_scoped_subscription_secret_write_uses_the_environment_mapping(self):
        source = BOOTSTRAP.read_text(encoding="utf-8")
        for required in (
            "foreach ($subscriptionSecret in (Get-SubscriptionSecretEnvironments",
            'Set-GitHubSecret -Name "AZURE_SUBSCRIPTION_ID"',
            "-Value $subscriptionSecret.SubscriptionId",
            "-EnvironmentName $subscriptionSecret.EnvironmentName",
        ):
            with self.subTest(required=required):
                self.assertIn(required, source)

    def test_subscription_name_is_scoped_and_repository_fallback_disabled(self):
        source = BOOTSTRAP.read_text(encoding="utf-8")
        self.assertIn('$variableValues["AZURE_TARGET_SUBSCRIPTION_NAME"] = "none"', source)
        name_write = source.index('Set-GitHubVariable -Name "AZURE_TARGET_SUBSCRIPTION_NAME"')
        self.assertIn(
            "Get-SubscriptionSecretEnvironments",
            source[name_write - 200:name_write],
        )
        self.assertIn(
            "-EnvironmentName $subscriptionSecret.EnvironmentName",
            source[name_write:name_write + 300],
        )
        self.assert_powershell_passes(
            ["Set-GitHubVariable", "Get-SubscriptionSecretEnvironments"],
            r"""
$global:Calls = @()
function Invoke-Gh { param([string[]]$Arguments) $global:Calls += ,$Arguments }
foreach ($envName in @('dev', 'prod')) {
    foreach ($target in (Get-SubscriptionSecretEnvironments -EnvironmentName $envName -SubscriptionId '33333333-3333-4333-8333-333333333333')) {
        Set-GitHubVariable -Name 'AZURE_TARGET_SUBSCRIPTION_NAME' -Value $envName -RepoName 'owner/repo' -EnvironmentName $target.EnvironmentName | Out-Null
    }
}
if ($global:Calls.Count -ne 3) { throw 'Unexpected environment variable writes.' }
if (($global:Calls | ForEach-Object { $_[-1] }) -join ',' -ne 'dev,prod,hub') {
    throw 'Environment variable writes did not follow subscription secret scopes.'
}
if (@($global:Calls | Where-Object { $_ -notcontains '--env' }).Count -ne 0) {
    throw 'Environment name was written at repository scope.'
}
Set-GitHubVariable -Name 'EXAMPLE' -Value 'value' -RepoName 'owner/repo' | Out-Null
if ($global:Calls[-1] -contains '--env') { throw 'Repository variable changed scope.' }
""",
        )

    def test_tfstate_backend_is_resolved_per_environment_and_never_adopts_the_peer(self):
        # With dev and prod in separate subscriptions (#29), a repository-wide
        # backend location can serve only one of them: a dev-then-prod install
        # pointed prod at dev's state resource group. Resolve per environment.
        self.assert_powershell_passes(
            ["Get-TfstateVariableNames", "Get-TfstateBackendSource", "Resolve-TfstateBackendValues"],
            r"""
$defaults = [ordered]@{
    TFSTATE_RESOURCE_GROUP  = 'rg-cna-prod-eus2-tfstate'
    TFSTATE_STORAGE_ACCOUNT = 'stcnaprodtfstate'
    TFSTATE_CONTAINER       = 'tfstate'
}
$peerRepo = @{ TFSTATE_RESOURCE_GROUP = 'rg-cna-dev-eus2-tfstate'; TFSTATE_STORAGE_ACCOUNT = 'stcnadevtfstate'; TFSTATE_CONTAINER = 'tfstate' }
$partialRepoRefused = $false
try {
    Resolve-TfstateBackendValues -EnvironmentValues @{} -RepositoryValues @{ TFSTATE_RESOURCE_GROUP = 'rg-custom'; TFSTATE_STORAGE_ACCOUNT = 'stcustom' } -Defaults $defaults -EnvironmentName 'prod' -ExistingBackendChoice 'Separate' | Out-Null
} catch { $partialRepoRefused = $_.Exception.Message -match 'repository has only some TFSTATE_' }
if (-not $partialRepoRefused) { throw 'a partial repository backend was accepted' }
# A pre-#29 dev-then-prod install keeps prod's state in that shared backend:
# neither adopting it nor silently replacing it with an empty one is safe.
$refused = $false
try { Resolve-TfstateBackendValues -EnvironmentValues @{} -RepositoryValues $peerRepo -Defaults $defaults -EnvironmentName 'prod' | Out-Null } catch { $refused = $_.Exception.Message -match '-ExistingTfstateBackend Adopt' }
if (-not $refused) { throw 'an ambiguous repository backend was resolved without an explicit choice' }
$r = Resolve-TfstateBackendValues -EnvironmentValues @{} -RepositoryValues $peerRepo -Defaults $defaults -EnvironmentName 'prod' -ExistingBackendChoice 'Separate'
if ($r.TFSTATE_RESOURCE_GROUP -ne 'rg-cna-prod-eus2-tfstate' -or $r.TFSTATE_STORAGE_ACCOUNT -ne 'stcnaprodtfstate') { throw "Separate did not use this environment's defaults: $($r | Out-String)" }
$r = Resolve-TfstateBackendValues -EnvironmentValues @{} -RepositoryValues $peerRepo -Defaults $defaults -EnvironmentName 'prod' -ExistingBackendChoice 'Adopt'
if ($r.TFSTATE_RESOURCE_GROUP -ne 'rg-cna-dev-eus2-tfstate' -or $r.TFSTATE_STORAGE_ACCOUNT -ne 'stcnadevtfstate') { throw "Adopt did not keep the existing backend: $($r | Out-String)" }

$ownRepo = @{ TFSTATE_RESOURCE_GROUP = 'RG-CNA-PROD-EUS2-TFSTATE'; TFSTATE_STORAGE_ACCOUNT = 'stcnaprodtfstatex1'; TFSTATE_CONTAINER = 'state' }
$r = Resolve-TfstateBackendValues -EnvironmentValues @{} -RepositoryValues $ownRepo -Defaults $defaults
if ($r.TFSTATE_STORAGE_ACCOUNT -ne 'stcnaprodtfstatex1' -or $r.TFSTATE_CONTAINER -ne 'state') { throw "legacy same-environment backend was not kept: $($r | Out-String)" }
$r = Resolve-TfstateBackendValues -EnvironmentValues @{} -RepositoryValues $ownRepo -Defaults $defaults -ExistingBackendChoice 'Separate'
if ($r.TFSTATE_STORAGE_ACCOUNT -ne 'stcnaprodtfstate' -or $r.TFSTATE_CONTAINER -ne 'tfstate') { throw "Separate did not select a new backend for a legacy repository-scoped location: $($r | Out-String)" }

$envValues = @{ TFSTATE_RESOURCE_GROUP = 'rg-custom'; TFSTATE_STORAGE_ACCOUNT = 'stcustom'; TFSTATE_CONTAINER = 'state' }
$r = Resolve-TfstateBackendValues -EnvironmentValues $envValues -RepositoryValues $ownRepo -Defaults $defaults
if ($r.TFSTATE_RESOURCE_GROUP -ne 'rg-custom' -or $r.TFSTATE_STORAGE_ACCOUNT -ne 'stcustom' -or $r.TFSTATE_CONTAINER -ne 'state') { throw "environment values did not win: $($r | Out-String)" }
# Separate must not silently drop an environment's own custom backend: it may
# hold that environment's state (#153 review F1). Name it and stop.
$replaceRefused = $false
try {
    Resolve-TfstateBackendValues -EnvironmentValues $envValues -RepositoryValues $ownRepo -Defaults $defaults -EnvironmentName 'prod' -ExistingBackendChoice 'Separate' | Out-Null
} catch { $replaceRefused = $_.Exception.Message -match 'would replace GitHub environment' -and $_.Exception.Message -match 'rg-custom/stcustom/state' }
if (-not $replaceRefused) { throw 'Separate replaced a custom environment backend without naming it' }
# Even inside the default resource group the account or container may be custom.
foreach ($existingEnv in @(
    @{ TFSTATE_RESOURCE_GROUP = 'rg-cna-prod-eus2-tfstate'; TFSTATE_STORAGE_ACCOUNT = 'stcnaprodtfstatex1'; TFSTATE_CONTAINER = 'state' },
    @{ TFSTATE_STORAGE_ACCOUNT = 'stcustom' }
)) {
    $replaceRefused = $false
    try {
        Resolve-TfstateBackendValues -EnvironmentValues $existingEnv -RepositoryValues @{} -Defaults $defaults -EnvironmentName 'prod' -ExistingBackendChoice 'Separate' | Out-Null
    } catch { $replaceRefused = $_.Exception.Message -match 'would replace GitHub environment' }
    if (-not $replaceRefused) { throw "Separate replaced an existing environment backend: $($existingEnv | Out-String)" }
}
$partialEnvironment = $false
try {
    Resolve-TfstateBackendValues -EnvironmentValues @{ TFSTATE_RESOURCE_GROUP = 'rg-custom'; TFSTATE_STORAGE_ACCOUNT = 'stcustom' } -RepositoryValues @{} -Defaults $defaults -EnvironmentName 'prod' | Out-Null
} catch { $partialEnvironment = $_.Exception.Message -match 'only some TFSTATE_' }
if (-not $partialEnvironment) { throw 'a partial environment backend was accepted without a migration choice' }

$r = Resolve-TfstateBackendValues -EnvironmentValues @{} -RepositoryValues @{} -Defaults $defaults
if (($r.Keys -join ',') -ne 'TFSTATE_RESOURCE_GROUP,TFSTATE_STORAGE_ACCOUNT,TFSTATE_CONTAINER') { throw 'unexpected keys' }
""",
        )

    def test_production_backend_resolves_prod_and_hub_together(self):
        self.assert_powershell_passes(
            ["Get-TfstateVariableNames", "Get-TfstateEnvironmentNames", "Resolve-TfstateEnvironmentValues"],
            r"""
$complete = @{
    TFSTATE_RESOURCE_GROUP = 'rg-production'
    TFSTATE_STORAGE_ACCOUNT = 'stproduction'
    TFSTATE_CONTAINER = 'state'
}
$scopes = [ordered]@{ prod = @{}; hub = $complete }
$resolved = Resolve-TfstateEnvironmentValues -EnvironmentName prod -VariableSets $scopes
if ($resolved.TFSTATE_STORAGE_ACCOUNT -ne 'stproduction') {
    throw 'A backend configured only in hub was not resolved for production.'
}
$scopes.prod = $complete
$resolved = Resolve-TfstateEnvironmentValues -EnvironmentName prod -VariableSets $scopes
if ($resolved.TFSTATE_RESOURCE_GROUP -ne 'rg-production') {
    throw 'Matching prod/hub backend values were not accepted.'
}
$conflict = [ordered]@{
    prod = $complete
    hub = @{
        TFSTATE_RESOURCE_GROUP = 'rg-other'
        TFSTATE_STORAGE_ACCOUNT = 'stproduction'
        TFSTATE_CONTAINER = 'state'
    }
}
$refused = $false
try { Resolve-TfstateEnvironmentValues -EnvironmentName prod -VariableSets $conflict | Out-Null }
catch { $refused = $_.Exception.Message -match 'conflicting TFSTATE_' -and $_.Exception.Message -match 'prod.*hub' }
if (-not $refused) { throw 'Conflicting prod/hub backend values were accepted.' }
$partial = [ordered]@{
    prod = @{ TFSTATE_STORAGE_ACCOUNT = 'stproduction' }
    hub = @{}
}
$refused = $false
try { Resolve-TfstateEnvironmentValues -EnvironmentName prod -VariableSets $partial | Out-Null }
catch { $refused = $_.Exception.Message -match "environment 'prod' has only some TFSTATE_" }
if (-not $refused) { throw 'Partial production backend settings were accepted.' }
$names = @(Get-TfstateEnvironmentNames -EnvironmentName prod)
if (($names -join ',') -ne 'prod,hub') { throw 'Prod does not resolve both production scopes.' }
$devNames = @(Get-TfstateEnvironmentNames -EnvironmentName dev)
if (($devNames -join ',') -ne 'dev') { throw 'Dev unexpectedly resolved production scopes.' }
""",
        )

    def test_backend_resource_group_must_match_downstream_workflow_contract(self):
        self.assert_powershell_passes(
            ["Confirm-TfstateResourceGroupContract"],
            r"""
Confirm-TfstateResourceGroupContract -EnvironmentName prod -RegionShort eus -ResourceGroupName rg-cna-prod-eus-tfstate
$refused = $false
try {
    Confirm-TfstateResourceGroupContract -EnvironmentName prod -RegionShort eus -ResourceGroupName rg-custom
} catch {
    $refused = $_.Exception.Message -match "require 'rg-cna-prod-eus-tfstate'" -and
        $_.Exception.Message -match '-ExistingTfstateBackend Separate' -and
        $_.Exception.Message -match 'terraform init -migrate-state'
}
if (-not $refused) { throw 'A custom backend resource group was accepted without a migration remedy.' }
""",
        )

    def test_bootstrap_region_matches_repository_and_both_production_scopes(self):
        self.assert_powershell_passes(
            ["Confirm-BootstrapRegionShort"],
            r"""
$repository = @{ AZURE_REGION_SHORT = 'eus' }
$environments = [ordered]@{ prod = @{}; hub = @{ AZURE_REGION_SHORT = 'eus' } }
Confirm-BootstrapRegionShort -RegionShort eus -RepositoryValues $repository -EnvironmentVariableSets $environments
Confirm-BootstrapRegionShort -RegionShort weu -RepositoryValues @{} -EnvironmentVariableSets @{}

$refused = $false
try {
    Confirm-BootstrapRegionShort -RegionShort weu -RepositoryValues $repository -EnvironmentVariableSets @{}
} catch {
    $refused = $_.Exception.Message -match "repository's AZURE_REGION_SHORT"
}
if (-not $refused) { throw 'A new backend could conflict with the retained repository region.' }

foreach ($scope in 'prod', 'hub') {
    $mismatch = @{ prod = @{}; hub = @{} }
    $mismatch[$scope]['AZURE_REGION_SHORT'] = 'weu'
    $refused = $false
    try {
        Confirm-BootstrapRegionShort -RegionShort eus -RepositoryValues $repository -EnvironmentVariableSets $mismatch
    } catch {
        $refused = $_.Exception.Message -match "GitHub environment '$scope'"
    }
    if (-not $refused) { throw "A conflicting region override in $scope was accepted." }
}
""",
        )

    def test_production_backend_writes_roll_back_a_partial_sync(self):
        self.assert_powershell_passes(
            ["Get-TfstateVariableNames", "Set-SynchronizedTfstateEnvironmentVariables"],
            r"""
$values = @{
    TFSTATE_RESOURCE_GROUP = 'rg-new'
    TFSTATE_STORAGE_ACCOUNT = 'stnew'
    TFSTATE_CONTAINER = 'state-new'
}
$existing = [ordered]@{
    prod = @{
        TFSTATE_RESOURCE_GROUP = 'rg-old'
        TFSTATE_STORAGE_ACCOUNT = 'stold'
        TFSTATE_CONTAINER = 'state-old'
    }
    hub = @{
        TFSTATE_RESOURCE_GROUP = 'rg-old'
        TFSTATE_STORAGE_ACCOUNT = 'stold'
        TFSTATE_CONTAINER = 'state-old'
    }
}
$global:Writes = @()
$global:FailOnce = $true
$global:FailAtRepository = $false
function Set-GitHubVariable {
    param([string]$Name, [string]$Value, [string]$RepoName, [string]$EnvironmentName)
    if ($global:FailAtRepository -and [string]::IsNullOrWhiteSpace($EnvironmentName)) {
        $global:FailAtRepository = $false
        throw 'simulated repository write failure'
    }
    if ($global:FailOnce -and $EnvironmentName -eq 'hub' -and $Name -eq 'TFSTATE_RESOURCE_GROUP') {
        $global:FailOnce = $false
        throw 'simulated write failure'
    }
    $global:Writes += "$EnvironmentName/$Name=$Value"
    return $true
}
function Remove-GitHubVariable {
    param([string]$Name, [string]$RepoName, [string]$EnvironmentName)
    $global:Writes += "delete:$EnvironmentName/$Name"
    return $true
}
$refused = $false
try {
    Set-SynchronizedTfstateEnvironmentVariables `
        -EnvironmentNames @('prod', 'hub') `
        -Values $values `
        -ExistingVariableSets $existing `
        -RepoName owner/repo | Out-Null
} catch { $refused = $_.Exception.Message -match 'synchronize Terraform backend variables' }
if (-not $refused) { throw 'A failed synchronized write did not stop setup.' }
$rollbacks = @($global:Writes | Select-Object -Skip 3)
if ($rollbacks.Count -ne 3 -or ($rollbacks -join ',') -notmatch 'prod/TFSTATE_CONTAINER=state-old') {
    throw "Completed production writes were not rolled back: $($global:Writes -join ',')"
}
$existingWithoutPrevious = [ordered]@{ prod = @{}; hub = @{} }
$global:Writes = @()
$global:FailOnce = $true
try {
    Set-SynchronizedTfstateEnvironmentVariables `
        -EnvironmentNames @('prod', 'hub') `
        -Values $values `
        -ExistingVariableSets $existingWithoutPrevious `
        -RepoName owner/repo | Out-Null
} catch {}
if (@($global:Writes | Where-Object { $_ -like 'delete:prod/*' }).Count -ne 3) {
    throw "Newly created production variables were not removed during rollback: $($global:Writes -join ',')"
}
$global:Writes = @()
$global:FailOnce = $false
$global:FailAtRepository = $true
try {
    Set-SynchronizedTfstateEnvironmentVariables `
        -EnvironmentNames @('prod', 'hub') `
        -Values $values `
        -ExistingVariableSets $existingWithoutPrevious `
        -ExistingRepositoryValues @{} `
        -RepoName owner/repo | Out-Null
} catch {}
if (@($global:Writes | Where-Object { $_ -like 'delete:prod/*' -or $_ -like 'delete:hub/*' }).Count -ne 6) {
    throw "Environment writes were not rolled back after a repository write failed: $($global:Writes -join ',')"
}
""",
        )

    def test_existing_environment_backend_is_verified_before_it_can_be_reused(self):
        self.assert_powershell_passes(
            ["Confirm-ExistingConfiguredTfstateBackend"],
            r"""
function Write-Ok { param([string]$Message) }
$global:StorageRc = 0
$global:ContainerRc = 0
$global:ContainerResult = 'true'
$global:Calls = @()
function az {
    $global:Calls += ,($args -join ' ')
    if ($args -contains 'show') {
        $global:LASTEXITCODE = $global:StorageRc
        if ($global:StorageRc -eq 0) { return '/subscriptions/sub-id/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/account' }
        return ''
    }
    if ($args -contains 'exists') {
        $global:LASTEXITCODE = $global:ContainerRc
        return $global:ContainerResult
    }
    throw "Unexpected Azure command: $args"
}
Confirm-ExistingConfiguredTfstateBackend -ConfigurationScope "environment 'prod'" -SubscriptionId 'sub-id' `
    -ResourceGroupName rg -StorageAccountName account -ContainerName state
if ($global:Calls.Count -ne 2) { throw 'Both existing backend resources must be verified.' }
if (@($global:Calls | Where-Object { $_ -notmatch '--subscription sub-id' }).Count -ne 0) {
    throw 'Backend verification did not pin the selected subscription.'
}
$global:StorageRc = 1
$refused = $false
try {
    Confirm-ExistingConfiguredTfstateBackend -ConfigurationScope 'repository scope' -SubscriptionId sub-id `
        -ResourceGroupName rg -StorageAccountName account -ContainerName state
} catch { $refused = $_.Exception.Message -match 'could not be found in subscription sub-id' -and $_.Exception.Message -match 'dispatch 000' }
if (-not $refused) { throw 'An unverified storage account was accepted.' }
$global:StorageRc = 0
$global:ContainerResult = 'false'
$refused = $false
try {
    Confirm-ExistingConfiguredTfstateBackend -ConfigurationScope "environment 'prod'" -SubscriptionId sub-id `
        -ResourceGroupName rg -StorageAccountName account -ContainerName state
} catch { $refused = $_.Exception.Message -match 'container configured at environment' }
if (-not $refused) { throw 'An unverified state container was accepted.' }
$global:ContainerResult = 'true'
$global:ContainerRc = 1
$refused = $false
try {
    Confirm-ExistingConfiguredTfstateBackend -ConfigurationScope "environment 'prod'" -SubscriptionId sub-id `
        -ResourceGroupName rg -StorageAccountName account -ContainerName state
} catch { $refused = $_.Exception.Message -match 'container configured at environment' }
if (-not $refused) { throw 'A failed container lookup was accepted.' }
""",
        )

    def test_tfstate_backend_choice_is_settled_before_anything_irreversible(self):
        # The refusal and the Adopt check must fire before the GitHub App, the
        # Entra secret and the role assignments exist, or a refused run leaves
        # orphaned credentials behind (#153 review N1/N2).
        source = BOOTSTRAP.read_text(encoding="utf-8")
        early = source.index("$tfstateBackendSource = Get-TfstateBackendSource `")
        region_contract = source.index("Confirm-BootstrapRegionShort `")
        contract = source.index("Confirm-TfstateResourceGroupContract `", early)
        verify_backend = source.index('if ($tfstateBackendSource -in @("environment", "repository", "adopted"))')
        adopt = source.index("if ($tfstateBackendSource -eq \"adopted\") {")
        app = source.index("$githubApp = New-GitHubAppViaManifest")
        workload_group = source.index('Write-Step "Ensuring workload resource group"')
        region = source.index('Write-Step "Choosing your Azure region"')
        self.assertLess(region, early, "the default backend name needs the region short code")
        self.assertLess(region, region_contract)
        self.assertLess(region_contract, early, "both Adopt and Separate require a compatible region")
        self.assertLess(contract, source.index("Remove-GitHubSecretIfExists -Name $legacyDockerHubSecretName"))
        self.assertLess(early, app)
        self.assertLess(contract, app, "unsupported resource groups must stop before any provisioned resources")
        self.assertLess(verify_backend, app)
        self.assertLess(adopt, app)
        self.assertLess(adopt, workload_group)
        self.assertIn(
            "Confirm-ExistingConfiguredTfstateBackend",
            source[verify_backend:adopt],
            "every existing backend must verify its account and container in the selected subscription",
        )
        self.assertIn("-ExistingTfstateBackend Adopt cannot be verified with -SkipAzureSetup", source)
        verify = source.index("    if ($tfstateBackendSource -in @(\"environment\", \"repository\", \"adopted\")) {")
        self.assertLess(verify, app)
        self.assertIn(
            'if ($tfstateBackendSource -eq "environment") {\n            $selectedEnvironmentVariables\n        } else {\n            $existingVariables\n        }',
            source[verify:verify + 600],
            "an environment backend must be verified from the synchronized environment values",
        )
        self.assertIn(
            "foreach ($tfstateEnvironmentName in (Get-TfstateEnvironmentNames -EnvironmentName $Environment))",
            source,
            "prod must read both prod and hub before resolving or writing either scope",
        )
        self.assertIn(
            "Resolve-TfstateEnvironmentValues `",
            source,
            "environment-scoped backend copies must be reconciled before use",
        )

    def test_tfstate_backend_is_written_to_the_environment_and_repository_copy_kept(self):
        source = BOOTSTRAP.read_text(encoding="utf-8")
        self.assertIn("Resolve-TfstateBackendValues `", source)
        self.assertIn(
            "if ((Get-TfstateVariableNames) -contains $entry.Key)",
            source,
            "repository TFSTATE_* values must be synchronized through the rollback transaction",
        )
        self.assertIn(
            'Write-Host "    [KEEP] $($entry.Key) (repository fallback; the environment copy is written below)"',
            source,
            "an existing repository TFSTATE_* value may name the peer's backend and must not be overwritten",
        )
        self.assertIn(
            "-ExistingBackendChoice $ExistingTfstateBackend",
            source,
            "the operator's Adopt/Separate choice must reach the resolver",
        )
        self.assertIn(
            "    $pages = @($pages)\n    if ($pages.Count -eq 0) {",
            source,
            "Windows PowerShell 5.1 unrolls a one-page listing; .Count needs the re-wrap",
        )
        env_write = source.index("Set-SynchronizedTfstateEnvironmentVariables `")
        self.assertIn(
            "$bootstrapTfstateStorageAccount = if ($tfstateBackendSource -in @(\"adopted\", \"environment\", \"repository\")) {",
            source,
            "an adopted or verified configured account must keep its name; Get-AvailableStorageAccountName would rename it",
        )
        self.assertIn("$environmentSubscriptionTargets = @(Get-SubscriptionSecretEnvironments", source[env_write - 1800:env_write])
        self.assertIn(
            "-EnvironmentNames @($environmentSubscriptionTargets.EnvironmentName)",
            source[env_write:env_write + 400],
        )
        self.assertIn(
            "-ExistingRepositoryValues $existingVariables",
            source[env_write:env_write + 600],
            "repository fallback writes must participate in the synchronization rollback",
        )

    def test_environment_variable_listing_fails_on_command_error(self):
        self.assert_powershell_passes(
            ["Get-GitHubEnvironmentVariableNames"],
            r"""
function gh { $global:LASTEXITCODE = 1 }
try {
    Get-GitHubEnvironmentVariableNames -RepoName 'owner/repo' -EnvironmentName dev | Out-Null
    throw 'Expected the failed variable listing to be rejected.'
} catch {
    if ($_.Exception.Message -notmatch 'Failed to list variables') { throw }
}
""",
        )

    def test_environment_variable_listing_fails_on_empty_response(self):
        self.assert_powershell_passes(
            ["Get-GitHubEnvironmentVariableNames"],
            r"""
function gh { $global:LASTEXITCODE = 0 }
try {
    Get-GitHubEnvironmentVariableNames -RepoName 'owner/repo' -EnvironmentName dev | Out-Null
    throw 'Expected the empty variable listing to be rejected.'
} catch {
    if ($_.Exception.Message -notmatch 'returned an empty response') { throw }
}
""",
        )

    def test_environment_variable_listing_accepts_a_valid_empty_array(self):
        self.assert_powershell_passes(
            ["Get-GitHubEnvironmentVariableNames"],
            r"""
function gh { $global:LASTEXITCODE = 0; return '[]' }
$names = @(Get-GitHubEnvironmentVariableNames -RepoName 'owner/repo' -EnvironmentName dev)
if ($names.Count -ne 0) { throw 'A valid empty variable array should produce no names.' }
""",
        )

    def test_environment_variable_listing_rejects_malformed_json(self):
        self.assert_powershell_passes(
            ["Get-GitHubEnvironmentVariableNames"],
            r"""
function gh { $global:LASTEXITCODE = 0; return 'not-json' }
try {
    Get-GitHubEnvironmentVariableNames -RepoName 'owner/repo' -EnvironmentName dev | Out-Null
    throw 'Expected malformed variable JSON to be rejected.'
} catch {
    if ($_.Exception.Message -notmatch 'returned malformed JSON') { throw }
}
""",
        )

    def test_current_registration_must_match_selected_subscription(self):
        self.assert_powershell_passes(
            ["Test-NonzeroUuid", "Resolve-SubscriptionRegistry"],
            r"""
$global:PromptIndex = 0
$global:Warnings = [System.Collections.Generic.List[string]]::new()
$current = '33333333-3333-4333-8333-333333333333'
function Read-TextValue {
    param([string]$Name, [string]$Prompt, [string]$Default = '', [switch]$Required)
    if ($Name -eq 'CNA_AZURE_SUBSCRIPTION_ID_DEV') {
        $global:PromptIndex++
        if ($global:PromptIndex -eq 1) { return '55555555-5555-4555-8555-555555555555' }
        return $Default
    }
    return $Default
}
function Write-Warn { param([string]$Message) $global:Warnings.Add($Message) }
function Write-Info { param([string]$Message) }
$registry = Resolve-SubscriptionRegistry -EnvironmentName dev -CurrentSubscriptionId $current `
    -ExistingVariables @{ CNA_AZURE_SUBSCRIPTION_ID_PROD = '77777777-7777-4777-8777-777777777777' }
if ($registry['CNA_AZURE_SUBSCRIPTION_ID_DEV'] -ne $current) { throw 'The target registry did not match the selected subscription.' }
if ($global:Warnings.Count -ne 1 -or $global:PromptIndex -ne 2) { throw 'The mismatched target was not rejected before accepting the selected ID.' }
""",
        )

    def test_valid_existing_peer_collision_is_not_prompted_away(self):
        self.assert_powershell_passes(
            ["Test-NonzeroUuid", "Resolve-SubscriptionRegistry"],
            r"""
$global:PromptNames = [System.Collections.Generic.List[string]]::new()
$current = '33333333-3333-4333-8333-333333333333'
function Read-TextValue {
    param([string]$Name, [string]$Prompt, [string]$Default = '', [switch]$Required)
    $global:PromptNames.Add($Name)
    return $Default
}
function Write-Warn { param([string]$Message) }
function Write-Info { param([string]$Message) }
try {
    Resolve-SubscriptionRegistry -EnvironmentName dev -CurrentSubscriptionId $current `
        -ExistingVariables @{ CNA_AZURE_SUBSCRIPTION_ID_PROD = $current } | Out-Null
    throw 'Expected a valid peer collision to fail.'
} catch {
    if ($_.Exception.Message -notmatch 'already registered to the selected dev subscription') { throw }
}
if ($global:PromptNames.Count -ne 1 -or $global:PromptNames[0] -ne 'CNA_AZURE_SUBSCRIPTION_ID_DEV') {
    throw 'The colliding peer registration was offered for replacement.'
}
""",
        )

    def test_invalid_peer_registration_can_be_replaced(self):
        self.assert_powershell_passes(
            ["Test-NonzeroUuid", "Resolve-SubscriptionRegistry"],
            r"""
function Read-TextValue {
    param([string]$Name, [string]$Prompt, [string]$Default = '', [switch]$Required)
    if ($Name -eq 'CNA_AZURE_SUBSCRIPTION_ID_PROD') { return '55555555-5555-4555-8555-555555555555' }
    return $Default
}
function Write-Warn { param([string]$Message) }
function Write-Info { param([string]$Message) }
$current = '33333333-3333-4333-8333-333333333333'
$registry = Resolve-SubscriptionRegistry -EnvironmentName dev -CurrentSubscriptionId $current `
    -ExistingVariables @{ CNA_AZURE_SUBSCRIPTION_ID_PROD = '00000000-0000-0000-0000-000000000000' }
if ($registry['CNA_AZURE_SUBSCRIPTION_ID_DEV'] -ne $current) { throw 'The target registration changed.' }
if ($registry['CNA_AZURE_SUBSCRIPTION_ID_PROD'] -ne '55555555-5555-4555-8555-555555555555') {
    throw 'The invalid peer registration was not replaced.'
}
""",
        )

    def test_environment_listing_collects_later_pages(self):
        self.assert_powershell_passes(
            ["Get-GitHubEnvironments"],
            r"""
$global:LASTEXITCODE = 0
$global:GHArgs = @()
function gh {
    $global:GHArgs = $args
    $global:LASTEXITCODE = 0
    return '[{"environments":[{"name":"dev"}]},{"environments":[{"name":"prod"},{"name":"hub"}]}]'
}
$names = @(Get-GitHubEnvironments -RepoName 'owner/repo')
if (($names -join ',') -ne 'dev,hub,prod') { throw 'An environment from a later page was omitted.' }
if ($global:GHArgs -notcontains '--paginate' -or $global:GHArgs -notcontains '--slurp') {
    throw 'Environment discovery did not request every page.'
}
""",
        )

    def test_subscription_secret_mapping_is_dev_vs_prod_and_hub(self):
        self.assert_powershell_passes(
            ["Get-SubscriptionSecretEnvironments"],
            r"""
$dev = @(Get-SubscriptionSecretEnvironments -EnvironmentName dev -SubscriptionId '33333333-3333-4333-8333-333333333333')
$prod = @(Get-SubscriptionSecretEnvironments -EnvironmentName prod -SubscriptionId '55555555-5555-4555-8555-555555555555')
if ($dev.Count -ne 1 -or $dev[0].EnvironmentName -ne 'dev' -or
    $dev[0].SubscriptionId -ne '33333333-3333-4333-8333-333333333333') { throw 'Dev secret scope is incorrect.' }
if ($prod.Count -ne 2 -or ($prod.EnvironmentName -join ',') -ne 'prod,hub' -or
    @($prod | Where-Object { $_.SubscriptionId -ne '55555555-5555-4555-8555-555555555555' }).Count -ne 0) {
    throw 'Prod/hub secret scope is incorrect.'
}
""",
        )


class BootstrapCustomRoleSubscriptionTests(unittest.TestCase):
    def test_role_names_include_normalized_subscription_and_are_reused_for_assignment(self):
        source = BOOTSTRAP.read_text(encoding="utf-8")
        for variable, prefix in (
            ("cnaCustomRoleName", "CNA Terraform Workload Extras"),
            ("cnaTaRoleName", "CNA Traffic Analytics Enabler"),
        ):
            self.assertIn(
                f'${variable} = "{prefix} $($resolvedSubscriptionId.ToLowerInvariant())"',
                source,
            )
            self.assertIn(f"Confirm-CnaCustomRole -Name ${variable}", source)
        self.assertIn("        $cnaCustomRoleName,", source)
        self.assertIn("-Roles @($cnaTaRoleName) -Scope $subscriptionScope", source)


class BootstrapJsonArrayCompatibilityTests(unittest.TestCase):
    def assert_powershell_passes(self, function_names, assertions):
        result = run_bootstrap_powershell_functions(function_names, assertions)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_strict_array_functions_do_not_use_ps51_incompatible_noenumerate(self):
        source = BOOTSTRAP.read_text(encoding="utf-8")
        self.assertNotIn("ConvertFrom-Json -NoEnumerate", source)

    def test_repository_variable_listing_handles_empty_singleton_and_multiple_arrays(self):
        self.assert_powershell_passes(
            ["Get-ExistingGitHubVariableValues"],
            r"""
$global:LASTEXITCODE = 0
function gh { $global:LASTEXITCODE = 0; return $global:Json }
$global:Json = '[]'
$empty = Get-ExistingGitHubVariableValues -RepoName 'owner/repo'
if ($empty.Count -ne 0) { throw 'Empty repository variable array was not handled.' }
$global:Json = '[{"name":"ONE","value":"single"}]'
$single = Get-ExistingGitHubVariableValues -RepoName 'owner/repo'
if ($single.Count -ne 1 -or $single['ONE'] -ne 'single') { throw 'Singleton repository variable array was not handled.' }
$global:Json = '[{"name":"ONE","value":"one"},{"name":"TWO","value":"two"}]'
$multiple = Get-ExistingGitHubVariableValues -RepoName 'owner/repo'
if ($multiple.Count -ne 2 -or $multiple['ONE'] -ne 'one' -or $multiple['TWO'] -ne 'two') {
    throw 'Multiple repository variable array was not handled.'
}
$global:Json = '[null]'
try {
    Get-ExistingGitHubVariableValues -RepoName 'owner/repo' | Out-Null
    throw 'Null repository variable entry was accepted.'
} catch {
    if ($_.Exception.Message -notmatch 'malformed entry') { throw }
}
""",
        )

    def test_environment_variable_listing_handles_empty_singleton_and_multiple_arrays(self):
        self.assert_powershell_passes(
            ["Get-GitHubEnvironmentVariableNames"],
            r"""
$global:LASTEXITCODE = 0
function gh { $global:LASTEXITCODE = 0; return $global:Json }
$global:Json = '[]'
$empty = @(Get-GitHubEnvironmentVariableNames -RepoName 'owner/repo' -EnvironmentName dev)
if ($empty.Count -ne 0) { throw 'Empty environment variable array was not handled.' }
$global:Json = '[{"name":"ONE"}]'
$single = @(Get-GitHubEnvironmentVariableNames -RepoName 'owner/repo' -EnvironmentName dev)
if ($single.Count -ne 1 -or $single[0] -ne 'ONE') { throw 'Singleton environment variable array was not handled.' }
$global:Json = '[{"name":"ONE"},{"name":"TWO"}]'
$multiple = @(Get-GitHubEnvironmentVariableNames -RepoName 'owner/repo' -EnvironmentName dev)
if ($multiple.Count -ne 2 -or ($multiple -join ',') -ne 'ONE,TWO') { throw 'Multiple environment variable array was not handled.' }
$global:Json = '[null]'
try {
    Get-GitHubEnvironmentVariableNames -RepoName 'owner/repo' -EnvironmentName dev | Out-Null
    throw 'Null environment variable entry was accepted.'
} catch {
    if ($_.Exception.Message -notmatch 'malformed entry') { throw }
}
""",
        )

    def test_environment_listing_handles_singleton_and_multiple_pages_and_rejects_null(self):
        self.assert_powershell_passes(
            ["Get-GitHubEnvironments"],
            r"""
$global:LASTEXITCODE = 0
function gh { $global:LASTEXITCODE = 0; return $global:Json }
$global:Json = '[{"environments":[{"name":"dev"}]}]'
$single = @(Get-GitHubEnvironments -RepoName 'owner/repo')
if ($single.Count -ne 1 -or $single[0] -ne 'dev') { throw 'Singleton environment page was not handled.' }
$global:Json = '[{"environments":[{"name":"dev"}]},{"environments":[{"name":"prod"},{"name":"hub"}]}]'
$multiple = @(Get-GitHubEnvironments -RepoName 'owner/repo')
if ($multiple.Count -ne 3 -or ($multiple -join ',') -ne 'dev,hub,prod') { throw 'Multiple environment pages were not handled.' }
$global:Json = '[null]'
try {
    Get-GitHubEnvironments -RepoName 'owner/repo' | Out-Null
    throw 'Null environment page was accepted.'
} catch {
    if ($_.Exception.Message -notmatch 'malformed page') { throw }
}
""",
        )
class StateAccountRoleTests(unittest.TestCase):
    """Azure #41: the deploy identity's state-account role cannot delete the shared state."""

    # https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/storage#storage-account-contributor
    # (checked 2026-12-21). Copied so the custom role cannot quietly gain an action.
    BUILT_IN_ACTIONS = {
        "Microsoft.Authorization/*/read",
        "Microsoft.Insights/alertRules/*",
        "Microsoft.Insights/diagnosticSettings/*",
        "Microsoft.Network/virtualNetworks/subnets/joinViaServiceEndpoint/action",
        "Microsoft.ResourceHealth/availabilityStatuses/read",
        "Microsoft.Resources/deployments/*",
        "Microsoft.Resources/subscriptions/resourceGroups/read",
        "Microsoft.Storage/storageAccounts/*",
        "Microsoft.Support/*",
    }
    REQUIRED_NOT_ACTIONS = {
        "Microsoft.Storage/storageAccounts/delete",
        "Microsoft.Storage/storageAccounts/blobServices/containers/delete",
    }

    def setUp(self):
        self.lines = powershell_code_lines(BOOTSTRAP)
        self.text = "\n".join(self.lines)

    def table(self, name):
        indices = paren_block_indices(
            self.lines, re.compile(r"^\s*\$script:%s\s*=\s*@\(" % re.escape(name))
        )
        self.assertIsNotNone(indices, "%s must declare $script:%s as an @( ) list" % (BOOTSTRAP, name))
        return {
            value
            for index in indices
            for value in re.findall(r'"([^"]+)"', self.lines[index])
        }

    def test_the_role_keeps_the_built_in_actions_and_excludes_both_deletes(self):
        self.assertEqual(self.table("CnaStateOperatorActions"), self.BUILT_IN_ACTIONS)
        self.assertEqual(
            self.table("CnaStateOperatorNotActions"),
            self.REQUIRED_NOT_ACTIONS,
            "On a legacy shared backend, the steady-state identity must not be able "
            "to delete it or its containers (Azure #41).",
        )

    def test_state_role_reuses_legacy_only_in_its_own_subscription(self):
        result = run_bootstrap_powershell_functions(
            ["Get-CnaStateOperatorRoleName"],
            r"""
$dev = '11111111-1111-4111-8111-111111111111'
$prod = '2AAAAAAA-2222-4222-8222-222222222222'
$legacyName = 'CNA Terraform State Operator'
$script:LookupFails = $false
function az {
    $subscription = $args[8]
    $expected = @('role', 'definition', 'list', '--name', $legacyName, '--scope', "/subscriptions/$subscription",
                  '--subscription', $subscription, '--query', '[0].assignableScopes', '-o', 'tsv')
    if (($args -join '|') -cne ($expected -join '|')) {
        throw 'Expected a scope-bound lookup of the legacy role.'
    }
    $global:LASTEXITCODE = if ($script:LookupFails) { 1 } else { 0 }
    # A visible role can still be unassignable in the selected subscription.
    if (-not $script:LookupFails) { "/subscriptions/$dev" }
}
if ((Get-CnaStateOperatorRoleName -SubscriptionId $dev) -ne $legacyName) {
    throw 'An installed legacy definition was not reused.'
}
$newName = "$legacyName $($prod.ToLowerInvariant())"
if ((Get-CnaStateOperatorRoleName -SubscriptionId $prod) -cne $newName) {
    throw 'Another subscription needs its own normalized role name.'
}
$script:LookupFails = $true
$refused = $false
try { Get-CnaStateOperatorRoleName -SubscriptionId $prod } catch {
    $refused = $_.Exception.Message -match "Failed to look up"
}
if (-not $refused) { throw 'Failed role lookup was treated as absence.' }
""",
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("$stateRoleName = Get-CnaStateOperatorRoleName -SubscriptionId $SubscriptionId", self.text)
        self.assertIn("[?roleDefinitionName=='$stateRoleName'] | length(@)", self.text)

    def test_the_helper_writes_and_enforces_not_actions(self):
        self.assertRegex(self.text, r"NotActions\s*=\s*@\(\$NotActions\)")
        # Guard condition and its throw together: deleting the `if`, or making it
        # unreachable, must fail here rather than leave a message with no trigger.
        self.assertRegex(
            self.text,
            r"if \(\$missing\.Count -gt 0\) \{\s*throw \"[^\"]*exists without required NotActions",
        )
        self.assertRegex(
            self.text,
            r"if \(\$extra\.Count -gt 0\) \{\s*throw \"[^\"]*exists with actions outside its definition",
        )
        self.assertRegex(
            self.text,
            r"if \(\$shape\.data -ne 0 -or \$shape\.notData -ne 0 -or "
            r"\$shape\.scopes -ne \$SubscriptionScope\) \{\s*throw",
        )

    def test_the_legacy_removal_is_confirmed_not_assumed(self):
        self.assertRegex(
            self.text,
            r'if \(\$LASTEXITCODE -ne 0 -or \$legacyCount -ne "0"\) \{\s*'
            r"throw \"Could not confirm that Storage Account Contributor was removed",
            "Remove-CnaRoleAssignmentIfExists returns silently on a list failure; the "
            "state-account call must confirm the delete-capable role is gone (Azure #41).",
        )

    def test_storage_account_contributor_is_never_assigned_only_removed(self):
        assigned = []
        for index, line in enumerate(self.lines):
            if not re.search(r'--role\s+"Storage Account Contributor"', line):
                continue
            # Attribute the flag to the nearest preceding `az role assignment <verb>`.
            for previous in reversed(self.lines[max(0, index - 8):index]):
                verb = re.search(r"az role assignment (\w+)", previous)
                if verb:
                    if verb.group(1) == "create":
                        assigned.append(line.strip())
                    break
        self.assertEqual(
            assigned,
            [],
            "Storage Account Contributor carries storageAccounts/delete; assign "
            "the subscription's state-operator role instead (Azure #41).",
        )
        create = self.text.find("--role $stateRoleName")
        remove = self.text.find(
            'Remove-CnaRoleAssignmentIfExists -AssigneeAppId $EnvClientId '
            '-RoleName "Storage Account Contributor" -Scope $storageId'
        )
        self.assertNotEqual(create, -1, "the narrowed state role is never assigned")
        self.assertNotEqual(remove, -1, "the legacy Storage Account Contributor is never removed")
        self.assertLess(create, remove, "remove the legacy grant only after the replacement exists")
        self.assertRegex(
            self.text,
            r"Confirm-CnaCustomRole -Name \$stateRoleName[\s\S]{0,400}"
            r"-NotActions \$script:CnaStateOperatorNotActions",
        )

    def test_the_readme_documents_the_separate_destroy_grant(self):
        readme = README.read_text(encoding="utf-8")
        for phrase in (
            "CNA Terraform State Operator",
            "destroy_tfstate_backend",
            "Never grant it permanently",
            # The container data role still carries containers/delete; the README must not
            # claim a protection the grants do not deliver.
            "What #41 does not yet remove",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, readme)


if __name__ == "__main__":
    unittest.main()
