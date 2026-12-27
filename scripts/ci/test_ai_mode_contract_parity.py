"""Offline guard: web and api carry one AI mode contract.

AZURE #32, core #305. The BYO data-egress acknowledgement is bound to
`CNA_AI_MODE` and `CNA_BYO_AI_PROVIDERS`. If web and api disagree, each tier
withdraws the other's acknowledgement on every startup and BYO stays blocked.
Both values come from `local.ai_mode_env_vars`; this guard pins that, in each
workload root's `module "compute"`, both `api_env_vars` and `web_env_vars`:

* merge `local.ai_mode_env_vars`;
* merge nothing else except the maps the workload `terraform test` proves
  cannot redefine its keys (`run "ai_mode_contract_is_identical_on_web_and_api"`);
* write none of the contract's keys as a literal.

Standard library only; no Terraform, no cloud.
"""

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tf_source import code_mask, read  # noqa: E402
from test_frontdoor_viewer_header_strip import iter_blocks  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
WORKLOAD_ROOTS = [ROOT / "infra" / "terraform" / "environments" / env / "workload" for env in ("dev", "prod")]

CONTRACT_KEYS = ("CNA_AI_MODE", "CNA_BYO_AI_PROVIDERS", "CNA_AI_ENGINE_DEFAULT", "CNA_APPLIANCE_CLOUD")
ALLOWED_LOCALS = {
    "ai_mode_env_vars",
    "azure_ai_env_vars",
    "image_update_env_vars",
    "credential_keyring_env_vars",
    "byo_keyring_env_vars",
    "ai_saas",
}


def merge_argument(body, name):
    """The text inside `name = merge( ... )`, or None."""
    mask = code_mask(body)
    for match in re.finditer(r"\b" + name + r"\s*=\s*merge\(", body):
        if not mask[match.start()]:
            continue
        depth, i = 1, match.end()
        while depth and i < len(body):
            if mask[i]:
                depth += body[i] == "("
                depth -= body[i] == ")"
            i += 1
        return body[match.end() : i - 1] if depth == 0 else None
    return None


def top_level_items(argument):
    """The merge arguments, split at depth-0 commas, whitespace-collapsed."""
    items, depth, current = [], 0, []
    for c in argument:
        if c in "({[":
            depth += 1
        elif c in ")}]":
            depth -= 1
        if c == "," and depth == 0:
            items.append("".join(current))
            current = []
        else:
            current.append(c)
    items.append("".join(current))
    return [" ".join(item.split()) for item in items if item.strip()]


MERGEABLE_ITEM = re.compile(r"local\.\w+|local\.ai_saas \? \{\} : local\.\w+")


def merge_findings(label, name, argument):
    """What is wrong with one `<name> = merge(argument)`."""
    prefix = f"{label}: {name}"
    found = []
    if not re.search(r"\blocal\.ai_mode_env_vars\b", argument):
        found.append(f"{prefix} does not merge local.ai_mode_env_vars")
    items = top_level_items(argument)
    found += [
        f"{prefix} merges `{item}`, which could redefine the contract"
        for item in items
        if not item.startswith("{") and not MERGEABLE_ITEM.fullmatch(item)
    ]
    merged = " ".join(item for item in items if not item.startswith("{"))
    found += [
        f"{prefix} merges local.{other}, which no test proves leaves the AI mode contract alone"
        for other in sorted(set(re.findall(r"\blocal\.(\w+)", merged)) - ALLOWED_LOCALS)
    ]
    found += [
        f"{prefix} sets {key} directly; it must come only from local.ai_mode_env_vars"
        for key in CONTRACT_KEYS
        if re.search(r"\b" + key + r"\s*=", argument)
    ]
    return found


def findings(label, text):
    computes = [body for header, body in iter_blocks(text) if header == 'module "compute"']
    if len(computes) != 1:
        return [f'{label}: found {len(computes)} module "compute" blocks, expected exactly 1']
    found = []
    for name in ("api_env_vars", "web_env_vars"):
        argument = merge_argument(computes[0], name)
        if argument is None:
            found.append(f"{label}: {name} is not a literal merge(...)")
        else:
            found += merge_findings(label, name, argument)
    return found


class TreeTests(unittest.TestCase):
    def test_workload_roots_share_one_ai_mode_contract(self):
        for root in WORKLOAD_ROOTS:
            with self.subTest(root=root.name):
                path = root / "main.tf"
                self.assertEqual(findings(str(path.relative_to(ROOT)), read(path)), [])


GOOD = """
module "compute" {
  api_env_vars = merge(
    { AZURE_CLIENT_ID = module.identity.managed_identity_client_id },
    local.azure_ai_env_vars,
    local.ai_mode_env_vars,
    local.ai_saas ? {} : local.credential_keyring_env_vars,
  )
  web_env_vars = merge(
    { NEXTAUTH_URL = var.nextauth_url },
    local.azure_ai_env_vars,
    local.ai_mode_env_vars,
    local.image_update_env_vars,
    local.credential_keyring_env_vars,
  )
}
"""


class GuardTests(unittest.TestCase):
    def assert_caught(self, text, fragment):
        result = findings("synthetic.tf", text)
        self.assertTrue(any(fragment in item for item in result), result)

    def test_fixture_passes(self):
        self.assertEqual(findings("synthetic.tf", GOOD), [])

    def test_api_without_contract(self):
        bad = GOOD.replace("    local.ai_mode_env_vars,\n    local.ai_saas", "    local.ai_saas", 1)
        self.assert_caught(bad, "api_env_vars does not merge local.ai_mode_env_vars")

    def test_unproven_local_merged_after(self):
        bad = GOOD.replace("    local.image_update_env_vars,\n", "    local.image_update_env_vars,\n    local.web_extra,\n")
        self.assert_caught(bad, "merges local.web_extra")

    def test_literal_contract_key(self):
        bad = GOOD.replace("{ NEXTAUTH_URL = var.nextauth_url }", '{ NEXTAUTH_URL = var.nextauth_url, CNA_AI_MODE = "saas" }')
        self.assert_caught(bad, "web_env_vars sets CNA_AI_MODE directly")

    def test_whole_variable_map(self):
        bad = GOOD.replace("    local.credential_keyring_env_vars,\n  )\n}", "    local.credential_keyring_env_vars,\n    var.extra_env,\n  )\n}")
        self.assert_caught(bad, "merges `var.extra_env`")

    def test_no_compute_module_is_not_a_pass(self):
        self.assert_caught("", 'expected exactly 1')


if __name__ == "__main__":
    unittest.main()
