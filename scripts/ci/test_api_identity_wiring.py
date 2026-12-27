"""Offline guard: cna-api runs as its own identity, granted per secret (AZURE #199).

The api used to share the web and job identity, which holds Key Vault Secrets
User on the whole vault and so could read the cloud credential keyring. It now
has a dedicated user-assigned identity whose only Key Vault grants are one per
secret it references, never the vault and never the cloud keyring.

Behaviour is proven by `tests/api_identity.tftest.hcl` in each workload root.
This is a text tripwire for the wiring; it is not proof of what Azure does.

Standard library only: CI runs this with a bare `python3`.
"""

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

# Reuse the keyring guard's readers so both guards parse the tree the same way.
from test_container_apps_private_origin import (  # noqa: E402
    block_body,
    workload_roots,
)
from test_credential_keyring_wiring import (  # noqa: E402
    ROOT,
    RUNTIME,
    compute_code,
    module_block,
    root_code,
    squash,
)


class ApiIdentityTests(unittest.TestCase):
    """AZURE #199: cna-api runs as its own identity, granted per secret.

    Behaviour is proven by `tests/api_identity.tftest.hcl` in each workload
    root; this pins the wiring so a refactor cannot quietly hand the api the
    shared, vault-wide identity again or grant it the cloud keyring.
    """

    CLOUD_KEYRING = ("credential-encryption-key", "credential-encryption-keys-previous")

    def runtime_text(self):
        return squash(root_code(RUNTIME))

    def test_runtime_grant_map_never_names_the_cloud_keyring(self):
        text = self.runtime_text()
        self.assertIn("api_key_vault_secret_names = merge(", text)
        grant_map = text.split("api_key_vault_secret_names = merge(", 1)[1].split("resource ", 1)[0]
        for name in self.CLOUD_KEYRING:
            self.assertNotIn('"%s"' % name, grant_map, "cna-api must never be granted %s" % name)
        self.assertNotIn("credential_encryption_key", grant_map)

    def test_api_grants_are_per_secret_and_never_the_vault(self):
        body = block_body(
            root_code(RUNTIME),
            r'^\s*resource\s+"azurerm_role_assignment"\s+"api_key_vault_secrets_user"\s*\{',
        )
        self.assertIsNotNone(body, "the per-secret api grant is missing")
        text = squash(body)
        self.assertIn("for_each = var.api_key_vault_secret_refs", text)
        self.assertIn('scope = "${var.key_vault_id}/secrets/${', text)
        self.assertIn('role_definition_name = "Key Vault Secrets User"', text)
        self.assertIn("principal_id = azurerm_user_assigned_identity.api.principal_id", text)
        runtime = self.runtime_text()
        for match in re.finditer(r"scope = ([^ ]+)", runtime):
            self.assertNotEqual(
                match.group(1), "var.key_vault_id", "no runtime grant may be scoped to the whole vault"
            )

    def test_runtime_refuses_a_cloud_keyring_reference(self):
        body = block_body(root_code(RUNTIME), r'^\s*variable\s+"api_key_vault_secret_refs"\s*\{')
        self.assertIsNotNone(body)
        text = squash(body)
        for name in self.CLOUD_KEYRING:
            self.assertIn('"%s"' % name, text, "the variable must refuse %s" % name)

    def test_api_waits_for_its_grants(self):
        runtime = self.runtime_text()
        self.assertIn('resource "time_sleep" "api_identity_rbac_propagation"', runtime)
        for output in ("api_identity_id", "api_identity_client_id"):
            body = block_body(root_code(RUNTIME), r'^\s*output\s+"%s"\s*\{' % output)
            self.assertIsNotNone(body, output)
            self.assertIn("depends_on = [time_sleep.api_identity_rbac_propagation]", squash(body))

    def test_the_wait_restarts_when_any_grant_is_replaced(self):
        body = block_body(
            root_code(RUNTIME), r'^\s*resource\s+"time_sleep"\s+"api_identity_rbac_propagation"\s*\{'
        )
        self.assertIsNotNone(body)
        text = squash(body)
        self.assertIn("principal_id = azurerm_user_assigned_identity.api.principal_id", text)
        for grant in (
            "azurerm_role_assignment.api_key_vault_secrets_user :",
            "azurerm_role_assignment.api_storage_blob_data_contributor.id",
            "azurerm_role_assignment.api_foundry_user[*].id",
            "azurerm_role_assignment.api_acr_pull[*].id",
        ):
            self.assertIn(grant, text, "the sleep must be triggered by %s" % grant)

    def test_the_foundry_probe_runs_as_the_api_identity(self):
        deploy = (ROOT / ".github" / "workflows" / "210-deploy.yml").read_text(encoding="utf-8")
        step = deploy[deploy.index("- name: Verify the AI Foundry path from inside the environment"):]
        step = step[: step.index("\n      - name: ")]
        self.assertIn("IDENTITY_ID=$(terraform output -raw api_identity_id)", step)
        self.assertIn("CLIENT_ID=$(terraform output -raw api_identity_client_id)", step)
        self.assertNotIn("managed_identity_id", step)
        self.assertNotIn("managed_identity_client_id", step)
        for root in workload_roots():
            with self.subTest(root=str(root)):
                text = squash(root_code(root))
                self.assertIn('output "api_identity_id" {', text)
                self.assertIn("value = module.runtime.api_identity_client_id", text)

    def test_compute_api_uses_only_its_own_identity(self):
        api = squash(
            block_body(compute_code(), r'^\s*resource\s+"azurerm_container_app"\s+"api"\s*\{')
        )
        self.assertIn("identity_ids = local.api_uai_ids", api)
        self.assertIn("identity = local.api_uai_id", api)
        self.assertIn("local.api_registry_pull_identity", api)
        self.assertNotIn("var.key_vault_reference_identity_id", api)
        self.assertNotIn("local.uai_ids", api)
        web = squash(
            block_body(compute_code(), r'^\s*resource\s+"azurerm_container_app"\s+"web"\s*\{')
        )
        self.assertIn("identity_ids = local.uai_ids", web)
        self.assertIn("identity = var.key_vault_reference_identity_id", web)

    def test_roots_wire_the_api_identity(self):
        for root in workload_roots():
            with self.subTest(root=str(root)):
                text = squash(root_code(root))
                compute = squash(module_block(root_code(root), "compute"))
                runtime = squash(module_block(root_code(root), "runtime"))
                self.assertIn("api_identity_id = module.runtime.api_identity_id", compute)
                self.assertIn("AZURE_CLIENT_ID = module.runtime.api_identity_client_id", compute)
                self.assertIn("api_key_vault_secret_refs = local.api_kv_secret_names", runtime)
                self.assertIn(
                    "api_kv_secret_names = setsubtract(keys(local.container_app_kv_secrets), "
                    "local.api_excluded_kv_secret_names)",
                    text,
                    "the api's grants must be exactly the references it attaches",
                )


if __name__ == "__main__":
    unittest.main()
