"""Offline synthetic-plan regression tests; no Terraform or cloud execution.

It also pins the `removed`-block caveat below, which is not about the guard's
code but about what a reader is entitled to believe when they see the guard
let a `forget` through.

WHAT `removed { lifecycle { destroy = false } }` DOES AND DOES NOT PROTECT
=========================================================================

HashiCorp documents the block as removing "the resource from state without
destroying the actual resource" and says `destroy = false` means "remove the
resource from state without destroying the actual resource"
(https://developer.hashicorp.com/terraform/language/block/removed, read
2026-12-12). The documentation says nothing at all about how the block behaves
under `terraform plan -destroy` or `terraform destroy`; it does not mention
whole-configuration teardown, and it never uses the plan-action word "forget".

Because the documentation is silent, this was reproduced locally on
**Terraform v1.17.2**, against a hand-written state in a throwaway directory
holding one `terraform_data.keeper` resource replaced by

    removed {
      from = terraform_data.keeper
      lifecycle { destroy = false }
    }

| command                      | `resource_changes[].change.actions` |
|------------------------------|-------------------------------------|
| `terraform plan`             | `["forget"]`                        |
| `terraform plan -destroy`    | `["delete"]`                        |

Same address, same configuration, same state. **A `removed` block protects the
DEPLOY path only.** On the teardown path Terraform plans a real `delete`, and
the object is destroyed.

What that means here. `refuse_destructive_plan.py` runs on the saved plans in
`210-deploy` (three call sites: the platform plan and the published workload
plan in `apply_platform`, and the re-planned workload plan in `apply`) and
nowhere else. `330-teardown` runs
NO Terraform at all — it deletes the whole resource group with
`az group delete` (issue #94), which destroys the object whether or not it is
still in state, and is above every Terraform resource-level protection. There
is no teardown plan for this guard to see, in either sense. So:

* `test_protected_type_forget_allowed` below is correct — a `forget` on the
  deploy path must not be refused — but it is NOT evidence that a `removed`
  block keeps a protected resource alive. It says only that the deploy guard
  does not block a state-only removal.
* Any `removed` block added to this repository over a protected resource type
  must say so beside itself, which `removed_block_findings` enforces.

This appliance currently has **no** `removed` block (58 `.tf` files searched,
2026-12-12), so the guard below is preventive. Sibling context: AWS #118 /
Azure #87, where AWS added two `removed` blocks over `aws_cloudwatch_log_group`
and first reproduced the `forget`/`delete` asymmetry.
"""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tf_source import read, terraform_files  # noqa: E402

GUARD = Path(__file__).with_name("refuse_destructive_plan.py")
ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"
PROJECTS = (
    "module.ai[0].azapi_resource.foundry_project",
    "module.ai.azapi_resource.foundry_project",
)

#: The minimum that makes a document a Terraform plan to the guard:
#: `format_version` (a STATE document has it too) and `planned_values`, the
#: plan-only marker that, unlike `resource_changes`, is present even in a plan
#: over no resources at all.
PLAN_FORMAT_VERSION = "1.2"
PLAN_MARKERS = {
    "format_version": PLAN_FORMAT_VERSION,
    "planned_values": {"root_module": {}},
}
#: What `terraform show -json` prints when the plan file argument is missing.
STATE_DOCUMENT = {
    "format_version": "1.0",
    "terraform_version": "1.17.2",
    "values": {"root_module": {}},
}

#: The teardown caveat a `removed` block must carry in a comment beside it.
#: Any ONE of these phrases satisfies the requirement — the point is that the
#: author thought about `330-teardown`, not that they copied a sentence.
REMOVED_BLOCK_CAVEAT_PHRASES = (
    "deploy path only",
    "does not protect a teardown",
    "330-teardown",
    "plan -destroy",
)
REMOVED_BLOCK = re.compile(r"(?m)^[ \t]*removed[ \t]*\{")


def _terraform_sources(directory=TERRAFORM_DIR):
    """Every .tf file in the tree, as {relative path: text}."""
    return {
        str(path.relative_to(ROOT)).replace("\\", "/"): read(path)
        for path in terraform_files(directory)
    }


#: HCL accepts both comment forms, and a caveat is as likely to be written
#: in one as the other.
COMMENT_START = ("#", "//")
#: Braces inside a quoted string must not be counted as block structure.
QUOTED_STRING = re.compile(r'"(?:[^"\\]|\\.)*"')


def _comment_above(lines, start):
    """The unbroken run of comment lines immediately above `lines[start]`.

    Only contiguous comments count. A caveat written above some OTHER block
    further up the file must not excuse this one — the first draft of this
    guard used a fixed line window and did exactly that.
    """
    collected = []
    index = start - 1
    while index >= 0 and lines[index].lstrip().startswith(COMMENT_START):
        collected.append(lines[index])
        index -= 1
    return collected


def _block_body(lines, start):
    """`lines[start]` and the rest of its block.

    Brace depth, counted with quoted strings removed first, and additionally
    bounded at the next line that starts a new top-level block. An earlier
    draft counted raw braces, so a single unbalanced brace inside a value —
    `from = a.b["x{"]` — ran the "body" to the end of the file and let a
    LATER block's caveat excuse this undocumented one.
    """
    collected = []
    depth = 0
    for offset, line in enumerate(lines[start:]):
        if offset and line[:1] not in ("", " ", "\t") and not line.startswith("}"):
            break
        collected.append(line)
        bare = QUOTED_STRING.sub("", line)
        depth += bare.count("{") - bare.count("}")
        if depth <= 0:
            break
    return collected


def removed_block_findings(sources):
    """`removed` blocks that do not state the teardown caveat beside them.

    A `removed` block whose comment is silent about teardown leaves the next
    reader believing `destroy = false` protects the object. It protects it on
    the deploy path and not on the teardown path — see the module docstring
    for the Terraform v1.17.2 reproduction.
    """
    findings = []
    for name, text in sources.items():
        lines = text.splitlines()
        for match in REMOVED_BLOCK.finditer(text):
            start = text[: match.start()].count("\n")
            context = "\n".join(
                _comment_above(lines, start) + _block_body(lines, start)
            ).lower()
            if any(
                phrase.lower() in context for phrase in REMOVED_BLOCK_CAVEAT_PHRASES
            ):
                continue
            findings.append(
                f"{name}: line {start + 1} declares a `removed` block with no "
                "comment beside it stating that the protection covers the "
                "deploy path only. On Terraform v1.17.2 the same address plans "
                "as `forget` under `terraform plan` and as `delete` under "
                "`terraform plan -destroy`; and 330-teardown is worse than "
                "either, deleting the whole resource group with "
                "`az group delete`, which no Terraform protection survives. "
                "Say so beside the block (mention `330-teardown`, "
                '`plan -destroy`, "deploy path only" or "does not protect a '
                'teardown").'
            )
    return findings


class DestructivePlanTests(unittest.TestCase):
    def run_guard(self, address, resource_type, actions, *, types="azurerm_storage_account", addresses=PROJECTS):
        plan = {
            **PLAN_MARKERS,
            "resource_changes": [
                {"address": address, "type": resource_type, "change": {"actions": actions}}
            ],
        }
        return self.run_guard_on(plan, types=types, addresses=addresses)

    def run_guard_on(self, document, *, types="azurerm_storage_account", addresses=PROJECTS):
        return subprocess.run(
            [sys.executable, str(GUARD)],
            input=json.dumps(document),
            text=True,
            capture_output=True,
            timeout=10,
            env={
                **os.environ,
                "PROTECTED_RESOURCE_TYPES": types,
                "PROTECTED_RESOURCE_ADDRESSES": ",".join(addresses),
            },
        )

    def test_project_delete_and_replacement_refused(self):
        for address in PROJECTS:
            for actions in (["delete"], ["delete", "create"], ["create", "delete"]):
                with self.subTest(address=address, actions=actions):
                    result = self.run_guard(address, "azapi_resource", actions)
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn(address, result.stderr)

    def test_project_update_allowed(self):
        self.assertEqual(self.run_guard(PROJECTS[0], "azapi_resource", ["update"]).returncode, 0)

    def test_flow_log_delete_allowed(self):
        result = self.run_guard("module.observability.azapi_resource.flow_log[0]", "azapi_resource", ["delete"])
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_type_protection_preserved(self):
        self.assertEqual(self.run_guard("module.storage.azurerm_storage_account.this", "azurerm_storage_account", ["delete"]).returncode, 1)

    def test_protected_type_forget_allowed(self):
        # A `removed { lifecycle { destroy = false } }` block plans as "forget"
        # ON THE DEPLOY PATH: the object leaves state and survives that apply,
        # so the guard must let it through.
        #
        # This is NOT evidence that the object is safe. Reproduced on Terraform
        # v1.17.2 against a hand-written state, the same address plans as
        # ["forget"] under `terraform plan` and ["delete"] under
        # `terraform plan -destroy`; and 330-teardown does not plan at all —
        # it deletes the resource group (issue #94), taking the object with it
        # whatever state says. The module docstring has the full table; the
        # comment here previously said only "the object leaves state and
        # survives", which read as a promise the block does not make.
        for address, resource_type in (
            ("module.storage.azurerm_storage_account.this", "azurerm_storage_account"),
            (PROJECTS[0], "azapi_resource"),
        ):
            with self.subTest(address=address):
                result = self.run_guard(address, resource_type, ["forget"])
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_retired_worker_destroys_allowed(self):
        # Core R-016: the plan that retires cna-worker destroys its Container App
        # and role assignments; none is a protected type, so the apply proceeds.
        types = "azurerm_log_analytics_workspace,azurerm_postgresql_flexible_server,azurerm_storage_account,azurerm_cognitive_account,azurerm_cognitive_deployment"
        for address, resource_type in (
            ("module.compute.azurerm_container_app.worker", "azurerm_container_app"),
            ("azurerm_role_assignment.worker_storage_blob_data_contributor", "azurerm_role_assignment"),
            ("azurerm_role_assignment.worker_foundry_user[0]", "azurerm_role_assignment"),
        ):
            with self.subTest(address=address):
                result = self.run_guard(address, resource_type, ["delete"], types=types)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_empty_configuration_refused(self):
        self.assertEqual(self.run_guard("anything", "anything", ["delete"], types="", addresses=()).returncode, 1)

    def test_address_only_configuration(self):
        self.assertEqual(self.run_guard(PROJECTS[0], "azapi_resource", ["delete"], types="").returncode, 1)

    def test_quoted_instance_keys_fail_closed(self):
        for address in ('module.data.azapi_resource.this["east,west"]', 'module.data.azapi_resource.this["east"]'):
            with self.subTest(address=address):
                result = self.run_guard(address, "azapi_resource", ["delete"], addresses=(address,))
                self.assertEqual(result.returncode, 1)
                self.assertIn("does not support quoted instance keys", result.stderr)


    def test_a_delete_on_the_same_protected_type_is_still_refused(self):
        """The other half of the `forget`/`delete` asymmetry, pinned.

        `terraform plan -destroy` turns the very address that planned as
        `forget` into a `delete`. If that plan were ever fed to this guard it
        must be refused, so the exemption above can never be mistaken for a
        blanket pass on the same resource.
        """
        for address, resource_type in (
            ("module.storage.azurerm_storage_account.this", "azurerm_storage_account"),
            (PROJECTS[0], "azapi_resource"),
        ):
            with self.subTest(address=address):
                result = self.run_guard(address, resource_type, ["delete"])
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)

    # --- the guard must not pass on something that is not a plan -------------

    def test_a_document_that_is_not_a_plan_is_refused(self):
        for document in (
            {},
            [],
            "a string",
            12,
            None,
            {"resource_changes": []},
            {"format_version": PLAN_FORMAT_VERSION},
        ):
            with self.subTest(document=document):
                result = self.run_guard_on(document)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("not a Terraform plan document", result.stderr)

    def test_a_state_document_is_refused(self):
        """`terraform show -json` WITHOUT a plan file prints the state."""
        result = self.run_guard_on(STATE_DOCUMENT)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("planned_values", result.stderr)

    def test_invalid_plan_marker_types_are_refused(self):
        for field, values in (
            ("format_version", (None, "", 1, [], {})),
            ("planned_values", (None, "", 1, [])),
            ("resource_changes", (None, "", 1, {})),
        ):
            for value in values:
                with self.subTest(field=field, value=value):
                    result = self.run_guard_on({**PLAN_MARKERS, field: value})
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn(field, result.stderr)

    def test_unknown_plan_format_versions_are_refused(self):
        for version in ("not-a-terraform-plan", "1.3", "2.0"):
            with self.subTest(version=version):
                result = self.run_guard_on({**PLAN_MARKERS, "format_version": version})
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("format_version", result.stderr)

    def test_planned_values_requires_a_root_module_object(self):
        documents = [
            {**PLAN_MARKERS, "planned_values": {}},
            *(
                {
                    **PLAN_MARKERS,
                    "planned_values": {"root_module": root_module},
                }
                for root_module in (None, [], "", 1)
            ),
        ]
        for document in documents:
            with self.subTest(document=document):
                result = self.run_guard_on(document)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("planned_values.root_module", result.stderr)

    def test_malformed_resource_changes_are_refused(self):
        valid = {"address": "resource.example", "type": "resource", "change": {"actions": ["no-op"]}}
        for change in (
            None, {}, {**valid, "address": None}, {**valid, "type": ""},
            {**valid, "change": None}, {**valid, "change": {}},
            {**valid, "change": {"actions": None}},
            {**valid, "change": {"actions": []}},
            {**valid, "change": {"actions": [None]}},
        ):
            with self.subTest(change=change):
                result = self.run_guard_on({**PLAN_MARKERS, "resource_changes": [change]})
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("resource_changes", result.stderr)

    def test_a_real_plan_with_no_resource_changes_is_accepted(self):
        """A plan over no resources has no `resource_changes` and must still pass."""
        result = self.run_guard_on(dict(PLAN_MARKERS))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class RemovedBlockCaveatTests(unittest.TestCase):
    """Every `removed` block must say what its protection does not cover."""

    GOOD = """
# Removed from management; the object survives this apply. NOTE: this covers
# the deploy path only — 330-teardown runs `terraform plan -destroy`, where
# the same address plans as `delete`.
removed {
  from = azurerm_storage_account.old
  lifecycle {
    destroy = false
  }
}
"""
    BAD = """
# The object leaves state and survives.
removed {
  from = azurerm_storage_account.old
  lifecycle {
    destroy = false
  }
}
"""

    def test_the_repository_has_no_undocumented_removed_block(self):
        findings = removed_block_findings(_terraform_sources())
        self.assertEqual([], findings, "\n".join(["AZURE #87:", *findings]))

    def test_the_tree_was_actually_scanned(self):
        """Without this the assertion above passes on an empty glob."""
        sources = _terraform_sources()
        self.assertGreater(len(sources), 40, sorted(sources))

    def test_a_removed_block_with_the_caveat_is_accepted(self):
        self.assertEqual([], removed_block_findings({"a.tf": self.GOOD}))

    def test_a_removed_block_without_the_caveat_is_a_finding(self):
        findings = removed_block_findings({"a.tf": self.BAD})
        self.assertEqual(1, len(findings), findings)
        self.assertIn("deploy path only", findings[0])

    def test_each_accepted_phrase_satisfies_the_guard_on_its_own(self):
        for phrase in REMOVED_BLOCK_CAVEAT_PHRASES:
            with self.subTest(phrase=phrase):
                text = f"# see {phrase}\nremoved {{\n  from = a.b\n}}\n"
                self.assertEqual([], removed_block_findings({"a.tf": text}))

    def test_a_caveat_separated_by_a_blank_line_does_not_count(self):
        """Only the contiguous comment directly above the block counts."""
        text = "# 330-teardown\n\nremoved {\n  from = a.b\n}\n"
        self.assertEqual(1, len(removed_block_findings({"a.tf": text})))

    def test_a_caveat_inside_the_block_body_counts(self):
        text = (
            "removed {\n  from = a.b\n  # deploy path only\n"
            "  lifecycle {\n    destroy = false\n  }\n}\n"
        )
        self.assertEqual([], removed_block_findings({"a.tf": text}))

    def test_every_removed_block_in_a_file_is_judged(self):
        """A caveat on one block must not excuse an undocumented neighbour."""
        findings = removed_block_findings({"a.tf": self.GOOD + self.BAD})
        self.assertEqual(1, len(findings), findings)

    def test_two_undocumented_blocks_give_two_findings(self):
        self.assertEqual(2, len(removed_block_findings({"a.tf": self.BAD * 2})))

    def test_a_double_slash_caveat_counts(self):
        """HCL takes `//` as well as `#`, and a caveat may use either."""
        text = "// deploy path only\nremoved {\n  from = a.b\n}\n"
        self.assertEqual([], removed_block_findings({"a.tf": text}))

    def test_an_unbalanced_brace_in_a_string_does_not_swallow_a_later_caveat(self):
        """The brace count ignores quoted strings, and the body is bounded.

        Counting raw braces let `from = a.b["x{"]` run the first block's
        "body" to end of file, so the SECOND block's caveat excused the
        first, undocumented one.
        """
        text = (
            'removed {\n  from = a.b["x{"]\n}\n\n'
            "# deploy path only\nremoved {\n  from = a.b\n}\n"
        )
        findings = removed_block_findings({"a.tf": text})
        self.assertEqual(1, len(findings), findings)
        self.assertIn("line 1", findings[0])

    def test_the_word_removed_inside_a_string_is_not_a_block(self):
        text = 'description = "removed {"\n'
        self.assertEqual([], removed_block_findings({"a.tf": text}))


if __name__ == "__main__":
    unittest.main(verbosity=2)
