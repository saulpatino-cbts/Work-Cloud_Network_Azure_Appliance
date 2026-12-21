"""Offline guard: the workload roots must wire diagnostics, and must not quietly diverge.

Two defects found in an architecture review on 2026-12-10 (Azure ARCH-02 and ARCH-01) share a
shape: a module argument that governs whether anything is created at all was simply absent from
a root, so the module default won and the omission read exactly like a deliberate choice.

  * ARCH-02. Both workload roots passed `diagnostic_targets` to the observability module and
    never passed `manage_diagnostic_settings`. The module keeps that flag false by default and
    drops every target when it is false, so no diagnostic setting was created for Front Door,
    the Container Apps environment, the web and api apps, Key Vault, storage, PostgreSQL or
    Foundry, whatever the deploy inputs said. Passing targets without the flag is always a
    mistake: the targets are dead code.

  * ARCH-01. The dev workload root set `chat_deployment_enabled = true`; the prod root never
    set it, and the module default is false, so prod got no chat model deployment and `saas`
    mode had no model to call.

Hence two assertions.

The first is general and has no false positives, because the condition it rejects (targets
passed, flag absent) cannot be correct in any environment.

The second is deliberately narrow. "dev and prod must agree" is not true in general — the roots
differ on size, retention, names, and much else by design — so this guard compares only the
flags named in PARITY_FLAGS: arguments that decide whether a resource exists at all, where a
difference between environments is a deployment that works in dev and is missing in prod. A
divergence is still allowed, but it has to be stated: write a comment

    # parity-exception(<flag>): <reason>

in the root that deviates. The guard then accepts the difference and the reason is in the diff
for a reviewer. Adding a flag to PARITY_FLAGS is the only way to widen this check, which
keeps it honest about the ground it covers.

Parsing is shared with test_container_apps_private_origin.py: assignments are anchored to the
enclosing module block and heredoc bodies are discarded, so a value written inside a
`description` string is not mistaken for a real argument.

Standard library only: CI runs this with a bare `python3`.
"""

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

# Same tree, same HCL dialect, same parsing problems; duplicating the readers would mean two
# parsers to keep correct. A rename there fails here loudly at import, which is the point.
from test_container_apps_private_origin import (  # noqa: E402
    argument_values,
    block_body,
    # Not called here, bound for the loud-failure reason in the comment above.
    module_body,  # noqa: F401
    workload_mains,
)
# Same again for `read`, which this guard does not call.
from tf_source import code_lines, read, terraform_files  # noqa: E402,F401

# Module arguments whose absence or divergence means a resource is not created at all.
# flag -> module block it belongs to. Keep this list short and specific; see the module
# docstring for why a general dev/prod equality rule is not what this guard asserts.
PARITY_FLAGS = {
    "chat_deployment_enabled": "ai",
}

_PARITY_EXCEPTION = "# parity-exception(%s):"


def module_body_or_none(path, module_name):
    """The body of `module "<module_name>"` in `path`, or None when it is not declared."""
    return block_body(code_lines(path), r"^\s*module\s+\"%s\"\s*\{" % re.escape(module_name))


def declared_value(path, module_name, argument):
    """The value `path` passes for `argument`, "<module not called>", or "<absent>"."""
    body = module_body_or_none(path, module_name)
    if body is None:
        return "<module not called>"
    values = argument_values(body, argument)
    if not values:
        return "<absent>"
    if len(values) > 1:
        raise AssertionError(
            "%s assigns %s more than once in module %r: %r" % (path, argument, module_name, values)
        )
    return values[0]


class WorkloadRootParityTests(unittest.TestCase):
    def test_workload_roots_are_discovered(self):
        # Every assertion below is vacuous without roots to read, and a root the glob misses
        # is a root the guard does not protect.
        roots = workload_mains()
        self.assertTrue(roots, "no environments/*/workload/main.tf found")
        self.assertGreaterEqual(
            len(roots), 2, "parity needs at least two workload roots to compare: %r" % roots
        )

    def test_observability_targets_are_never_passed_without_the_manage_flag(self):
        # modules/observability drops var.diagnostic_targets entirely when
        # manage_diagnostic_settings is false, and false is its default. A root that passes
        # targets and omits the flag therefore creates no diagnostic settings at all, and
        # reads as if it does.
        for path in workload_mains():
            with self.subTest(root=path):
                body = module_body_or_none(path, "observability")
                if body is None:
                    continue
                text = "\n".join(body)
                if not re.search(r"^\s*diagnostic_targets\s*=", text, re.MULTILINE):
                    continue
                self.assertRegex(
                    text,
                    r"(?m)^\s*manage_diagnostic_settings\s*=",
                    "%s passes diagnostic_targets to the observability module without "
                    "manage_diagnostic_settings. The module default is false and false drops "
                    "every target, so those diagnostic settings are never created (Azure "
                    "ARCH-02). Pass manage_diagnostic_settings = var.manage_diagnostic_settings, "
                    "as the platform roots do." % path,
                )

    def test_resource_creating_flags_agree_across_workload_roots(self):
        for flag, module_name in sorted(PARITY_FLAGS.items()):
            with self.subTest(flag=flag):
                values = {}
                excused = {}
                for path in workload_mains():
                    values[str(path)] = declared_value(path, module_name, flag)
                    excused[str(path)] = _PARITY_EXCEPTION % flag in path.read_text(
                        encoding="utf-8"
                    )
                if len(set(values.values())) == 1:
                    continue
                # One stated reason is enough. There is no canonical root to call the
                # deviation, so requiring the comment in every root would mean writing the
                # same sentence twice; requiring it in exactly one keeps the reason in the
                # diff, which is what a reviewer needs.
                self.assertTrue(
                    any(excused.values()),
                    "the workload roots disagree on %s in module %r (%r). That flag decides "
                    "whether the resource is created at all, so a difference means a "
                    "deployment that exists in one environment and is missing in another "
                    "(Azure ARCH-01). Either pass the same value in every root, or state why "
                    "they differ with a comment '%s <reason>' in the root that deviates."
                    % (flag, module_name, values, _PARITY_EXCEPTION % flag),
                )

    def test_the_foundry_account_name_is_never_pinned_to_live_state(self):
        """AZURE #28 (T-106): the dev `-aif2` workaround must not come back as code.

        The dev Foundry account was renamed `-aif` -> `-aif2` while the old
        account sat soft-deleted. An existing installation's name, historical
        suffix included, is the FOUNDRY_ACCOUNT_NAME repository variable; the
        code only derives the greenfield default. A literal `-aif<digit>` in
        Terraform would pin every client to one environment's live state.
        """
        for main in workload_mains():
            locals_tf = main.parent / "locals.tf"
            self.assertIn(
                '"${local.name_prefix}-aif"',
                "\n".join(code_lines(locals_tf)),
                "%s must derive the default Foundry account name as <prefix>-aif" % locals_tf,
            )
        pinned = [
            str(path)
            for path in terraform_files()
            if re.search(r"-aif\d", "\n".join(code_lines(path)))
        ]
        self.assertEqual(pinned, [], "a Foundry account name suffix is pinned in code: %s" % pinned)

    def test_scripts_and_workflows_model_dev_foundry_as_aif(self):
        """AZURE #28: dev's account name is reverted to `<prefix>-aif` outside Terraform too.

        The CI fixtures and workflows once modelled dev as `cna-dev-eus2-aif2`, so a
        test passed only against the workaround name. Nothing outside this guard may
        carry a `-aif<digit>` suffix again.
        """
        root = Path(__file__).resolve().parents[2]
        this = Path(__file__).resolve()
        pinned = [
            str(path.relative_to(root))
            for base in (root / "scripts", root / ".github")
            for path in sorted(base.rglob("*"))
            if path.is_file()
            and path.suffix in {".sh", ".py", ".yml", ".yaml", ".json"}
            and path.resolve() != this
            and re.search(r"-aif\d", path.read_text(encoding="utf-8", errors="replace"))
        ]
        self.assertEqual(pinned, [], "a Foundry account name suffix is pinned in: %s" % pinned)


    def test_byo_ai_providers_reach_the_images_in_configured_order(self):
        """AZURE #29 / AWS #52: CNA_BYO_AI_PROVIDERS is never sorted.

        The core reads the array order as the tie-break between providers, and
        the AWS appliance preserves it. A `sort()` here, or a `set(string)`
        variable (which Terraform orders for you), silently reorders the
        client's preference.
        """
        for main in workload_mains():
            root = main.parent
            with self.subTest(root=str(root)):
                self.assertRegex(
                    "\n".join(code_lines(root / "locals.tf")),
                    r"\bCNA_BYO_AI_PROVIDERS\s*=\s*jsonencode\(\s*var\.byo_ai_providers\s*\)",
                    "%s must pass jsonencode(var.byo_ai_providers) unchanged" % root,
                )
                sorted_uses = [
                    str(path)
                    for path in sorted(root.glob("*.tf"))
                    if re.search(r"\bsort\s*\([^)]*byo_ai_providers", "\n".join(code_lines(path)))
                ]
                self.assertEqual(sorted_uses, [], "byo_ai_providers is sorted in: %s" % sorted_uses)
                body = block_body(
                    code_lines(root / "variables.tf"), r'^\s*variable\s+"byo_ai_providers"\s*\{'
                )
                self.assertIsNotNone(body, "%s declares no byo_ai_providers variable" % root)
                self.assertRegex(
                    "\n".join(body),
                    r"(?m)^\s*type\s*=\s*list\(string\)\s*$",
                    "%s: byo_ai_providers must stay list(string); a set loses the order" % root,
                )


if __name__ == "__main__":
    unittest.main()
