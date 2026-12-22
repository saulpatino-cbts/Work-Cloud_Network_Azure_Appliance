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

Standard library only: CI runs this with a bare `python3`.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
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


class StateAccountRoleTests(unittest.TestCase):
    """Azure #41 and #157: no steady-state grant on the shared state backend can purge it."""

    # Pinned so a role cannot quietly gain an action. Sources (checked 2026-12-22):
    # https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/storage
    # https://learn.microsoft.com/azure/storage/blobs/versioning-overview
    SHARED_KEY_ACTIONS = {
        "Microsoft.Authorization/*/read",
        "Microsoft.Resources/subscriptions/resourceGroups/read",
        "Microsoft.Storage/storageAccounts/read",
        "Microsoft.Storage/storageAccounts/write",
        "Microsoft.Storage/storageAccounts/listKeys/action",
        "Microsoft.Storage/storageAccounts/blobServices/read",
        "Microsoft.Storage/storageAccounts/blobServices/containers/read",
    }
    ENTRA_ACTIONS = SHARED_KEY_ACTIONS - {
        "Microsoft.Storage/storageAccounts/write",
        "Microsoft.Storage/storageAccounts/listKeys/action",
    }
    DATA_ACTIONS = {"Microsoft.Storage/storageAccounts/blobServices/containers/read"}
    DATA_DATA_ACTIONS = {
        "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",
        "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write",
        "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete",
    }
    # Each is a way to destroy state, or to make destroying it unrecoverable.
    PURGE_PATHS = (
        re.compile(r"/delete$"),  # any control-plane delete
        re.compile(r"\*$"),  # any wildcard but the read-only Authorization one, checked below
        re.compile(r"blobServices/write$"),  # versioning and soft-delete off
        re.compile(r"managementPolicies"),  # lifecycle rule deleting every version
        re.compile(r"localusers|localUsers"),
        re.compile(r"regeneratekey|regenerateKey"),
        re.compile(r"deleteBlobVersion|permanentDelete|blobs/\*"),
    )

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

    def test_the_state_roles_are_pinned_allow_lists(self):
        self.assertEqual(self.table("CnaStateOperatorActions"), self.SHARED_KEY_ACTIONS)
        self.assertEqual(self.table("CnaStateEntraOperatorActions"), self.ENTRA_ACTIONS)
        self.assertEqual(self.table("CnaStateDataActions"), self.DATA_ACTIONS)
        self.assertEqual(self.table("CnaStateDataDataActions"), self.DATA_DATA_ACTIONS)
        self.assertNotIn("CnaStateOperatorNotActions", self.text, "allow-lists, not exclusions")

    def test_no_state_role_carries_a_purge_path(self):
        # #157 item 5: fails while any grant to the environment identity on the state
        # account or container carries a delete or a way to switch the protection off.
        # blobs/delete is the one delete kept, as a DATA action: with versioning on it
        # turns the current blob into a previous version, and deleting that version
        # needs blobs/deleteBlobVersion/action, which no role here holds.
        for table in (
            "CnaStateOperatorActions",
            "CnaStateEntraOperatorActions",
            "CnaStateDataActions",
        ):
            for action in self.table(table):
                if action == "Microsoft.Authorization/*/read":
                    continue
                for pattern in self.PURGE_PATHS:
                    with self.subTest(table=table, action=action, pattern=pattern.pattern):
                        self.assertIsNone(pattern.search(action))
        for action in self.table("CnaStateDataDataActions"):
            if action.endswith("/blobs/delete"):
                continue
            for pattern in self.PURGE_PATHS:
                with self.subTest(action=action, pattern=pattern.pattern):
                    self.assertIsNone(pattern.search(action))

    def test_the_helper_enforces_exact_definitions(self):
        self.assertRegex(self.text, r"NotActions\s*=\s*@\(\$NotActions\)")
        self.assertRegex(self.text, r"DataActions\s*=\s*@\(\$DataActions\)")
        for message in (
            "exists without required NotActions",
            "exists with actions outside its definition",
            "exists with data actions outside its definition",
            "exists without required actions",
        ):
            with self.subTest(message=message):
                self.assertRegex(self.text, r"\.Count -gt 0\) \{\s*throw \"[^\"]*%s" % re.escape(message))
        self.assertEqual(
            len(re.findall(r"Confirm-CnaCustomRole -Name \$(?:stateRoleName|script:CnaStateDataRoleName)\b[^\n]*\n(?:[^\n]*`\n)*[^\n]*-Exact", self.text)),
            2,
            "both state roles must be checked exactly against their definitions",
        )

    def test_the_environment_identity_gets_only_the_narrowed_roles(self):
        start = self.text.find("if (-not [string]::IsNullOrWhiteSpace($EnvClientId))")
        end = self.text.find("return [pscustomobject]@{", start)
        self.assertNotEqual(start, -1)
        block = self.text[start:end]
        self.assertNotIn("az role assignment create", block)
        granted = re.findall(r"Grant-CnaRoleAssignment -RoleName (\S+)", block)
        self.assertEqual(granted, ["$stateRoleName", "$script:CnaStateDataRoleName"])
        for role in ("Storage Account Contributor", "Storage Blob Data Contributor"):
            self.assertNotRegex(self.text, r'--role\s+"%s"[^\n]*\n(?:[^\n]*`\n)*[^\n]*\$envObjectId' % role)

    def test_the_readme_documents_the_model(self):
        readme = README.read_text(encoding="utf-8")
        for phrase in (
            "CNA Terraform State Operator",
            "CNA Terraform State Operator (Entra ID)",
            "CNA Terraform State Data Operator",
            "deleteBlobVersion",
            "destroy_tfstate_backend",
            "Never grant it permanently",
            "-TfstateSoftDeleteRetentionDays",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, readme)
        self.assertNotIn("What #41 does not yet remove", readme)


# Loads every top-level function and every $script:Cna* table from the bootstrap
# through the PowerShell AST, replaces `az` with a stateful fake, and runs
# Confirm-TfstateBackendResources against one scenario. No Azure call is made.
_HARNESS = r"""
param([string]$Bootstrap, [string]$ScenarioPath, [string]$CallsPath, [string]$StatePath)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Bootstrap, [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) { throw "bootstrap does not parse" }
foreach ($statement in $ast.EndBlock.Statements) {
    $isFunction = $statement -is [System.Management.Automation.Language.FunctionDefinitionAst]
    $isTable = $statement -is [System.Management.Automation.Language.AssignmentStatementAst] -and $statement.Left.Extent.Text -like '$script:Cna*'
    if ($isFunction -or $isTable) { . ([scriptblock]::Create($statement.Extent.Text)) }
}
$script:CnaRoleAssignmentRetrySeconds = 0
$S = Get-Content $ScenarioPath -Raw | ConvertFrom-Json -AsHashtable
$script:nextId = 0
$builtIn = @('Storage Account Contributor', 'Storage Blob Data Contributor', 'Storage Blob Data Owner', 'Contributor', 'Owner', 'Reader')

function Get-Flag($list, $flag) { $i = [array]::IndexOf($list, $flag); if ($i -ge 0) { return $list[$i + 1] } return $null }

function az {
    $a = @($args | ForEach-Object { "$_" })
    $line = $a -join ' '
    Add-Content -Path $CallsPath -Value $line -WhatIf:$false
    $global:LASTEXITCODE = 0
    $query = Get-Flag $a '--query'
    switch -Regex ($line) {
        '^ad sp show' { return "oid-$(Get-Flag $a '--id')" }
        '^group exists' { return 'true' }
        '^storage account show --ids' {
            if ($S['allowSharedKeyFails']) { $global:LASTEXITCODE = 1; return }
            return $S.allowSharedKey
        }
        '^storage account show --name' { return $S.storageId }
        '^storage container-rm exists' { return 'true' }
        '^storage account blob-service-properties show' { return ($S.blob | ConvertTo-Json -Compress) }
        '^storage account blob-service-properties update' {
            $S.blob = @{
                versioning = $true; blobEnabled = $true; containerEnabled = $true
                blobDays = [int](Get-Flag $a '--delete-retention-days')
                containerDays = [int](Get-Flag $a '--container-delete-retention-days')
            }
            return
        }
        '^role definition create' {
            $d = Get-Content (Get-Flag $a '--role-definition') -Raw | ConvertFrom-Json -AsHashtable
            $S.definitions[$d.Name] = @{ actions = @($d.Actions); notActions = @($d.NotActions); dataActions = @($d.DataActions); notDataActions = @($d.NotDataActions); scopes = @($d.AssignableScopes) }
            return
        }
        '^role definition update' {
            $d = Get-Content (Get-Flag $a '--role-definition') -Raw | ConvertFrom-Json -AsHashtable
            $p = @($d.permissions)[0]
            $S.definitions[$d.roleName] = @{ actions = @($p.actions); notActions = @($p.notActions); dataActions = @($p.dataActions); notDataActions = @($p.notDataActions); scopes = @($d.assignableScopes) }
            return
        }
        '^role definition list' {
            $name = Get-Flag $a '--name'
            if (-not $S.definitions.ContainsKey($name)) { return }
            $d = $S.definitions[$name]
            switch -Regex ($query) {
                '^\[0\]$' { return (ConvertTo-Json -Depth 6 -Compress -InputObject @{ roleName = $name; permissions = @(@{ actions = @($d.actions); notActions = @($d.notActions); dataActions = @($d.dataActions); notDataActions = @($d.notDataActions) }); assignableScopes = @($d.scopes) }) }
                'roleName' { return $name }
                'notDataActions' { return (@{ notData = @($d.notDataActions).Count; scopes = (@($d.scopes) -join ',') } | ConvertTo-Json -Compress) }
                'notActions' { return @($d.notActions) }
                'dataActions' { return @($d.dataActions) }
                'actions' { return @($d.actions) }
            }
            return
        }
        '^role assignment create' {
            $role = Get-Flag $a '--role'
            if (@($S['createFails']) -contains $role -or ($builtIn -notcontains $role -and -not $S.definitions.ContainsKey($role))) { $global:LASTEXITCODE = 1; return }
            $script:nextId++
            $S.assignments += , @{ id = "new-$($script:nextId)"; principal = (Get-Flag $a '--assignee-object-id'); role = $role; scope = (Get-Flag $a '--scope') }
            return
        }
        '^role assignment delete' {
            if ($S['deleteNoop']) { return }
            $id = Get-Flag $a '--ids'
            $S.assignments = @($S.assignments | Where-Object { $_.id -ne $id })
            return
        }
        '^role assignment list' {
            if ($S['listFails']) { $global:LASTEXITCODE = 1; return }
            $principal = Get-Flag $a '--assignee-object-id'
            if (-not $principal) { $principal = Get-Flag $a '--assignee' }
            $scope = Get-Flag $a '--scope'
            $inherited = $a -contains '--include-inherited'
            # Real listings include assignments BELOW the scope too; the code must filter.
            $rows = @($S.assignments | Where-Object {
                $_.principal -eq $principal -and (
                    ($inherited -and $scope.StartsWith($_.scope, [StringComparison]::OrdinalIgnoreCase)) -or
                    $_.scope.StartsWith($scope, [StringComparison]::OrdinalIgnoreCase))
            })
            if ($query -match "roleDefinitionName=='([^']+)'") { $want = $Matches[1]; $rows = @($rows | Where-Object { $_.role -eq $want }) }
            if ($query -match 'length\(@\)') { return "$($rows.Count)" }
            if ($query -match '\.scope$') { return @($rows | ForEach-Object { $_.scope }) }
            if ($query -match 'role: roleDefinitionName') { return (ConvertTo-Json -Compress -InputObject @($rows | ForEach-Object { @{ role = $_.role; scope = $_.scope } })) }
            return (ConvertTo-Json -Compress -InputObject @($rows | ForEach-Object { @{ id = $_.id; scope = $_.scope } }))
        }
    }
    Write-Error "unexpected az call: $line"
}

try {
    $null = Confirm-TfstateBackendResources -SubscriptionId 'sub' -Location 'eastus' `
        -ResourceGroupName 'rg-tfstate' -StorageAccountName 'sttfstate' -ContainerName 'tfstate' `
        -ClientId 'ci' -EnvClientId 'env' -SoftDeleteRetentionDays $S.retention -WhatIf:([bool]$S['whatIf'])
    Write-Output 'RESULT=ok'
} catch {
    Write-Output "RESULT=error: $($_.Exception.Message)"
}
$S | ConvertTo-Json -Depth 6 | Set-Content -WhatIf:$false -Path $StatePath
"""

STORAGE_ID = "/subscriptions/sub/resourceGroups/rg-tfstate/providers/Microsoft.Storage/storageAccounts/sttfstate"
CONTAINER_ID = STORAGE_ID + "/blobServices/default/containers/tfstate"


@unittest.skipUnless(
    shutil.which("pwsh") or os.environ.get("CI"),
    "pwsh is not installed (it is on ubuntu-latest, where this must run)",
)
class StateAccountGrantBehaviourTests(unittest.TestCase):
    """Azure #157: the installer's grant order, removals and fail-closed paths, run offline."""

    def run_installer(self, **scenario):
        base = {
            "storageId": STORAGE_ID,
            "allowSharedKey": "",
            "retention": 30,
            "blob": {"versioning": True, "blobEnabled": True, "blobDays": 30,
                     "containerEnabled": True, "containerDays": 30},
            "definitions": {},
            "assignments": [],
            "createFails": [],
        }
        base.update(scenario)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "harness.ps1").write_text(_HARNESS, encoding="utf-8")
            (path / "scenario.json").write_text(json.dumps(base), encoding="utf-8")
            result = subprocess.run(
                [shutil.which("pwsh") or "pwsh", "-NoProfile", "-NonInteractive", "-File",
                 str(path / "harness.ps1"), "-Bootstrap", str(BOOTSTRAP),
                 "-ScenarioPath", str(path / "scenario.json"),
                 "-CallsPath", str(path / "calls"), "-StatePath", str(path / "state.json")],
                capture_output=True, text=True, timeout=120,
            )
            calls = (path / "calls").read_text(encoding="utf-8").splitlines() if (path / "calls").exists() else []
            state = json.loads((path / "state.json").read_text(encoding="utf-8-sig"))
        self.assertIn("RESULT=", result.stdout, result.stderr)
        return result.stdout, calls, state

    @staticmethod
    def held(state, principal="oid-env"):
        return {(a["role"], a["scope"]) for a in state["assignments"] if a["principal"] == principal}

    @staticmethod
    def index(calls, needle):
        return next((i for i, call in enumerate(calls) if needle in call), None)

    LEGACY = [
        {"id": "l1", "principal": "oid-env", "role": "Storage Account Contributor", "scope": STORAGE_ID},
        {"id": "l2", "principal": "oid-env", "role": "Storage Blob Data Contributor", "scope": CONTAINER_ID},
        {"id": "l3", "principal": "oid-env", "role": "Storage Blob Data Contributor", "scope": STORAGE_ID},
    ]

    def test_shared_key_account_swaps_legacy_grants_for_the_narrow_roles(self):
        out, calls, state = self.run_installer(assignments=list(self.LEGACY))
        self.assertIn("RESULT=ok", out)
        self.assertEqual(
            self.held(state),
            {("CNA Terraform State Operator", STORAGE_ID),
             ("CNA Terraform State Data Operator", CONTAINER_ID)},
        )
        first_delete = self.index(calls, "role assignment delete")
        creates = [i for i, call in enumerate(calls) if "role assignment create" in call and "oid-env" in call]
        self.assertEqual(len(creates), 2)
        self.assertLess(max(creates), first_delete, "replacements are assigned before anything is removed")
        defined = state["definitions"]
        self.assertNotIn("Microsoft.Storage/storageAccounts/blobServices/containers/delete",
                         defined["CNA Terraform State Data Operator"]["actions"])
        self.assertNotIn("CNA Terraform State Operator (Entra ID)", defined)

    def test_an_entra_id_account_drops_list_keys_and_account_write(self):
        out, _, state = self.run_installer(
            allowSharedKey="false",
            assignments=[{"id": "s1", "principal": "oid-env", "role": "CNA Terraform State Operator", "scope": STORAGE_ID}],
            definitions={"CNA Terraform State Operator": {
                "actions": sorted(StateAccountRoleTests.SHARED_KEY_ACTIONS), "notActions": [],
                "dataActions": [], "notDataActions": [], "scopes": ["/subscriptions/sub"]}},
        )
        self.assertIn("RESULT=ok", out)
        self.assertEqual(
            self.held(state),
            {("CNA Terraform State Operator (Entra ID)", STORAGE_ID),
             ("CNA Terraform State Data Operator", CONTAINER_ID)},
        )

    SUPERSEDED = {
        "actions": [
            "Microsoft.Authorization/*/read",
            "Microsoft.Insights/alertRules/*",
            "Microsoft.Insights/diagnosticSettings/*",
            "Microsoft.Network/virtualNetworks/subnets/joinViaServiceEndpoint/action",
            "Microsoft.ResourceHealth/availabilityStatuses/read",
            "Microsoft.Resources/deployments/*",
            "Microsoft.Resources/subscriptions/resourceGroups/read",
            "Microsoft.Storage/storageAccounts/*",
            "Microsoft.Support/*",
        ],
        "notActions": [
            "Microsoft.Storage/storageAccounts/delete",
            "Microsoft.Storage/storageAccounts/blobServices/containers/delete",
        ],
        "dataActions": [], "notDataActions": [], "scopes": ["/subscriptions/sub"],
    }

    def test_the_pr_158_definition_is_narrowed_in_place(self):
        # Review F3: an environment bootstrapped by #158 alone upgrades rather
        # than stopping on drift, and its wildcard (blobServices/write,
        # managementPolicies/write) is gone afterwards.
        out, calls, state = self.run_installer(
            assignments=[{"id": "s1", "principal": "oid-env", "role": "CNA Terraform State Operator", "scope": STORAGE_ID}],
            definitions={"CNA Terraform State Operator": dict(self.SUPERSEDED)},
        )
        self.assertIn("RESULT=ok", out)
        self.assertIsNotNone(self.index(calls, "role definition update"))
        narrowed = state["definitions"]["CNA Terraform State Operator"]
        self.assertEqual(sorted(narrowed["actions"]), sorted(StateAccountRoleTests.SHARED_KEY_ACTIONS))
        self.assertEqual(narrowed["notActions"], [])
        env_create = next(i for i, c in enumerate(calls) if "role assignment create" in c and "oid-env" in c)
        self.assertLess(self.index(calls, "role definition update"), env_create)

    def test_a_whatif_preview_of_the_pr_158_upgrade_changes_nothing_and_succeeds(self):
        # Re-review N1: the preview must not claim the narrowing happened, nor
        # read the untouched wildcard as drift.
        out, calls, state = self.run_installer(
            whatIf=True,
            assignments=[{"id": "s1", "principal": "oid-env", "role": "CNA Terraform State Operator", "scope": STORAGE_ID}],
            definitions={"CNA Terraform State Operator": dict(self.SUPERSEDED)},
        )
        self.assertIn("RESULT=ok", out)
        self.assertIn("Would narrow custom role 'CNA Terraform State Operator'", out)
        self.assertNotIn("[OK] Narrowed", out)
        self.assertIsNone(self.index(calls, "role definition update"))
        self.assertIsNone(self.index(calls, "role assignment create"))
        self.assertIsNone(self.index(calls, "role assignment delete"))
        self.assertEqual(state["definitions"]["CNA Terraform State Operator"]["actions"], self.SUPERSEDED["actions"])

    def test_any_other_drift_in_the_state_role_is_still_refused(self):
        drifted = dict(self.SUPERSEDED, actions=self.SUPERSEDED["actions"] + ["Microsoft.Storage/*/write"])
        out, calls, _ = self.run_installer(definitions={"CNA Terraform State Operator": drifted})
        self.assertIn("RESULT=error", out)
        self.assertIsNone(self.index(calls, "role definition update"))
        self.assertFalse([c for c in calls if "role assignment create" in c and "oid-env" in c])
    def test_a_failed_assignment_removes_nothing(self):
        out, calls, state = self.run_installer(
            assignments=list(self.LEGACY), createFails=["CNA Terraform State Data Operator"])
        self.assertIn("RESULT=error", out)
        self.assertIn("no older grant was removed", out)
        self.assertIsNone(self.index(calls, "role assignment delete"))
        self.assertTrue({("Storage Account Contributor", STORAGE_ID),
                         ("Storage Blob Data Contributor", CONTAINER_ID)} <= self.held(state))

    def test_an_unconfirmed_removal_stops_the_run(self):
        out, _, _ = self.run_installer(assignments=list(self.LEGACY), deleteNoop=True)
        self.assertIn("RESULT=error: Could not confirm that Storage Account Contributor was removed", out)

    def test_a_listing_failure_is_never_read_as_nothing_to_remove(self):
        out, calls, _ = self.run_installer(assignments=list(self.LEGACY), listFails=True)
        self.assertIn("RESULT=error", out)
        self.assertIsNone(self.index(calls, "role assignment delete"))

    def test_an_unreadable_shared_key_setting_changes_nothing(self):
        out, calls, state = self.run_installer(assignments=list(self.LEGACY), allowSharedKeyFails=True)
        self.assertIn("RESULT=error: Failed to read allowSharedKeyAccess", out)
        self.assertIsNone(self.index(calls, "role assignment create --role CNA"))
        self.assertIsNone(self.index(calls, "role assignment delete"))

    def test_a_drifted_role_definition_is_refused_not_assigned(self):
        out, calls, _ = self.run_installer(definitions={"CNA Terraform State Operator": {
            "actions": sorted(StateAccountRoleTests.SHARED_KEY_ACTIONS) + ["Microsoft.Storage/storageAccounts/*"],
            "notActions": [], "dataActions": [], "notDataActions": [], "scopes": ["/subscriptions/sub"]}})
        self.assertIn("RESULT=error: Custom role 'CNA Terraform State Operator' exists with actions outside", out)
        self.assertIsNone(self.index(calls, "role assignment create --role CNA"))

    def test_a_broader_delete_capable_grant_is_reported(self):
        rg = "/subscriptions/sub/resourceGroups/rg-tfstate"
        out, _, state = self.run_installer(assignments=[
            {"id": "r1", "principal": "oid-env", "role": "Storage Blob Data Contributor", "scope": rg}])
        self.assertIn("RESULT=ok", out)
        self.assertIn("still holds 'Storage Blob Data Contributor' at '%s'" % rg, out)
        self.assertIn(("Storage Blob Data Contributor", rg), self.held(state))

    def test_what_if_changes_nothing_and_skips_only_the_confirmation(self):
        out, calls, state = self.run_installer(assignments=list(self.LEGACY), whatIf=True)
        self.assertIn("RESULT=ok", out)
        for verb in ("role assignment create", "role assignment delete", "role definition create",
                     "blob-service-properties update"):
            self.assertIsNone(self.index(calls, verb), verb)
        self.assertEqual(len(state["assignments"]), len(self.LEGACY))

    def test_blob_protection_is_set_by_the_operator_and_never_shortened(self):
        for blob, retention, expected in (
            ({"versioning": True, "blobEnabled": True, "blobDays": 90,
              "containerEnabled": True, "containerDays": 90}, 30, None),
            ({"versioning": False, "blobEnabled": False, "blobDays": None,
              "containerEnabled": False, "containerDays": None}, 30, (30, 30)),
            ({"versioning": True, "blobEnabled": True, "blobDays": 10,
              "containerEnabled": True, "containerDays": 60}, 30, (30, 60)),
        ):
            with self.subTest(blob=blob):
                out, calls, state = self.run_installer(blob=blob, retention=retention)
                self.assertIn("RESULT=ok", out)
                update = self.index(calls, "blob-service-properties update")
                if expected is None:
                    self.assertIsNone(update)
                else:
                    self.assertIsNotNone(update)
                    self.assertEqual((state["blob"]["blobDays"], state["blob"]["containerDays"]), expected)
                    self.assertTrue(state["blob"]["versioning"])


if __name__ == "__main__":
    unittest.main()
