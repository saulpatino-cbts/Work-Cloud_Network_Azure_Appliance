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

Parsing notes. HCL is read block-anchored with heredoc bodies and whole-line comments
discarded, sharing the readers in test_container_apps_private_origin.py. PowerShell is read
with `<# ... #>` blocks, here-string bodies and whole-line `#` comments discarded, so the
comment-based help at the top of each script — which still has to *describe* the tenant-wide
option — is never mistaken for code. A `#` inside a line is left alone: it is far more often
inside a string than starting a trailing comment in these two files.

Standard library only: CI runs this with a bare `python3`.
"""

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_container_apps_private_origin import (  # noqa: E402
    ROOT,
    TERRAFORM,
    block_body,
    code_lines,
)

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

_EXCEPTION = "# rbac-condition-exception(%s):"

_RESOURCE_HEADER = re.compile(
    r'^\s*resource\s+"azurerm_role_assignment"\s+"(?P<name>[^"]+)"\s*\{'
)
_STRING_ARGUMENT = r'^\s*{name}\s*=\s*"(?P<value>[^"]*)"\s*(?:#.*)?$'
_ANY_ARGUMENT = r"^\s*{name}\s*="

_GUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


def terraform_files():
    return sorted(TERRAFORM.rglob("*.tf"))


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


if __name__ == "__main__":
    unittest.main()
