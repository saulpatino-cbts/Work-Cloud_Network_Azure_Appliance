"""Offline guard: the credential keyring reaches every container that decrypts (issue #140).

CORE #165 made `CREDENTIAL_ENCRYPTION_KEY` rotatable by adding an optional
`CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS`: retired, decrypt-only keys. The two
variables are one keyring. A container that gets the current key without the
retired ones cannot read anything written before the switch, and a container
running a different keyring from its peer writes ciphertext the peer cannot
read. So this guard pins four facts:

  * Each workload root maps the whole keyring (both names, through one local)
    to the web app always and to the api app exactly when it gets the current
    key today: every mode except `saas`.
  * The retired keys travel GitHub secret -> `TF_VAR_*` env -> Key Vault ->
    Container Apps secret. Every workflow step that binds
    `TF_VAR_credential_encryption_key` binds the retired keys beside it, from
    the one GitHub secret, and the secret never appears in a `run:` script,
    a `with:` input, a `-var` or a dispatch input.
  * Both keyring secrets are pinned to a Key Vault secret VERSION, and a plain
    env var naming those versions is set on web and api, so one apply rolls
    both apps to the new keyring together.
  * The re-encrypt jobs run the web image with the web app's environment and
    secrets, are manual-trigger only, and only the apply job passes `--apply`.
  * Terraform owns the current key's Key Vault value and expiry (no
    `ignore_changes`) and guards every change with preconditions, a
    fingerprint and a postcondition, so key changes go only through the GitHub
    secrets. A key change carries the run's pinned `secret_expiration_date`,
    no clock is read in Terraform, and 210 runs
    `refuse_credential_keyring_plan.py` after each workload refusal step
    (its behaviour is tested by `test_refuse_credential_keyring_plan.py`).
  * In `saas` the api app carries neither the retired-keys env var nor the
    retired-keys Container App secret.
The behaviour behind these lines (variable validation, the empty-list case,
the runtime precondition, the job template) is exercised by
`tests/credential_keyring.tftest.hcl` in each workload root, which
`300-validate` runs with `terraform test`. This guard is the cheap, always-on
tripwire for the wiring; it is not proof of what Azure does.

Standard library only: CI runs this with a bare `python3`.
"""

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

# Same tree, same HCL dialect: reuse the shared readers instead of a second
# parser. A rename there fails here loudly at import, which is the point.
from test_container_apps_private_origin import (  # noqa: E402
    block_body,
    workload_roots,
)
from tf_source import code_lines, read, terraform_files  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
COMPUTE = ROOT / "infra" / "terraform" / "modules" / "compute"
RUNTIME = ROOT / "infra" / "terraform" / "modules" / "runtime"

CURRENT_BINDING = "TF_VAR_credential_encryption_key:"
PREVIOUS_BINDING = (
    "TF_VAR_credential_encryption_keys_previous: "
    "${{ secrets.CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS }}"
)
PREVIOUS_GITHUB_NAME = "CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS"


def root_code(root):
    """Every code line of every Terraform file directly in `root`."""
    return [line for path in terraform_files() if Path(path).parent == Path(root) for line in code_lines(path)]


def squash(lines):
    """`lines` as one string with runs of whitespace collapsed."""
    return re.sub(r"\s+", " ", " ".join(lines))


def module_block(lines, name):
    body = block_body(lines, r"^\s*module\s+\"%s\"\s*\{" % re.escape(name))
    if body is None:
        raise AssertionError("module %r is not declared" % name)
    return body


def compute_code():
    return root_code(COMPUTE)


class WorkloadRootTests(unittest.TestCase):
    def test_roots_are_discovered(self):
        self.assertGreaterEqual(len(workload_roots()), 2, "expected dev and prod workload roots")

    def test_keyring_local_carries_both_names(self):
        for root in workload_roots():
            with self.subTest(root=str(root)):
                text = squash(root_code(root))
                self.assertIn(
                    'CREDENTIAL_ENCRYPTION_KEY = "credential-encryption-key"', text
                )
                self.assertRegex(
                    text,
                    r"local\.credential_keys_previous_configured && !local\.credential_keys_previous_detached \? \{ "
                    r'CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS = "credential-encryption-keys-previous" \} : \{\}',
                    "the retired keys must be injected exactly when configured",
                )
                self.assertIn(
                    'credential_keys_previous_configured = nonsensitive(var.credential_encryption_keys_previous != "")',
                    text,
                )
                self.assertIn(
                    "credential_keys_previous_detached = local.credential_keys_previous_configured && "
                    "var.credential_keyring_previous_detached",
                    text,
                )
                self.assertIsNotNone(
                    block_body(
                        root_code(root),
                        r'^\s*variable\s+"credential_keyring_previous_detached"\s*\{',
                    ),
                    "the staged previous-key detachment switch must exist in both roots",
                )

    def test_web_gets_both_keyrings_and_api_only_the_byo_ring(self):
        # CORE #346 / AZURE #188: cna-api has no cloud-key fallback, so it never
        # maps the cloud keyring; web maps the cloud ring always and both tiers
        # map the independent BYO ring (empty in saas).
        for root in workload_roots():
            with self.subTest(root=str(root)):
                compute = squash(module_block(root_code(root), "compute"))
                self.assertRegex(
                    compute,
                    r"web_secret_env_vars = merge\([^)]*local\.credential_keyring_secret_env_vars, "
                    r"local\.byo_keyring_secret_env_vars,",
                    "web must always receive the credential keyring, and the BYO ring beside it",
                )
                self.assertRegex(
                    compute,
                    r"web_env_vars = merge\([^)]*local\.credential_keyring_env_vars,",
                )
                self.assertRegex(compute, r"web_env_vars = merge\([^)]*local\.byo_keyring_env_vars,")
                self.assertRegex(
                    compute,
                    r"api_secret_env_vars = merge\([^)]*local\.byo_keyring_secret_env_vars, \)",
                    "api must receive the BYO keyring",
                )
                self.assertRegex(compute, r"api_env_vars = merge\([^)]*local\.byo_keyring_env_vars, \)")
                for name in ("api_secret_env_vars", "api_env_vars"):
                    argument = compute.split(name + " = merge(", 1)[1].split(")", 1)[0]
                    self.assertNotIn(
                        "credential_keyring", argument, "api must never map the cloud keyring"
                    )

    def test_byo_ring_is_byo_api_only(self):
        for root in workload_roots():
            with self.subTest(root=str(root)):
                text = squash(root_code(root))
                self.assertIn("byo_keyring_secret_env_vars = local.ai_saas ? {} : merge(", text)
                self.assertIn("byo_keyring_env_vars = local.ai_saas ? {} : {", text)
                self.assertIn("byo_keyring_kv_secrets = local.ai_saas ? {} : merge(", text)
                self.assertIn(
                    'byo_keys_previous_configured = !local.ai_saas && '
                    'nonsensitive(var.byo_key_encryption_keys_previous != "")',
                    text,
                )
                runtime = squash(module_block(root_code(root), "runtime"))
                self.assertIn("byo_keyring_enabled = !local.ai_saas", runtime)

    def test_no_container_maps_half_a_keyring(self):
        for root in workload_roots():
            with self.subTest(root=str(root)):
                compute = squash(module_block(root_code(root), "compute"))
                self.assertNotIn(
                    "CREDENTIAL_ENCRYPTION_KEY",
                    compute,
                    "map the keyring through local.credential_keyring_secret_env_vars, "
                    "never one key name directly",
                )

    def test_keyring_is_pinned_to_versions(self):
        for root in workload_roots():
            with self.subTest(root=str(root)):
                text = squash(root_code(root))
                self.assertIn("local.credential_keyring_kv_secrets", text)
                self.assertIn("module.runtime.credential_encryption_key_secret_id", text)
                self.assertIn("module.runtime.credential_encryption_keys_previous_secret_id", text)
                self.assertIn("CNA_CREDENTIAL_KEYRING_VERSION =", text)
                self.assertNotIn(
                    "module.runtime.credential_encryption_key_versionless_id",
                    text,
                    "a versionless keyring reference lets web and api pick up a new key at different times",
                )

    def test_runtime_receives_the_retired_keys(self):
        for root in workload_roots():
            with self.subTest(root=str(root)):
                runtime = squash(module_block(root_code(root), "runtime"))
                self.assertIn(
                    "credential_encryption_keys_previous = var.credential_encryption_keys_previous",
                    runtime,
                )

    def test_variable_is_sensitive_optional_and_validated(self):
        for root in workload_roots():
            with self.subTest(root=str(root)):
                body = block_body(
                    root_code(root), r'^\s*variable\s+"credential_encryption_keys_previous"\s*\{'
                )
                self.assertIsNotNone(body, "variable credential_encryption_keys_previous missing")
                text = squash(body)
                self.assertIn("sensitive = true", text)
                self.assertIn('default = ""', text)
                self.assertGreaterEqual(text.count("validation {"), 3)
                self.assertIn("var.credential_encryption_key", text)


    def test_saas_api_gets_no_retired_keys_secret(self):
        for root in workload_roots():
            with self.subTest(root=str(root)):
                text = squash(root_code(root))
                self.assertIn(
                    "api_excluded_kv_secret_names = keys(local.credential_keyring_kv_secrets)",
                    text,
                    "since AZURE #199 cna-api never references a cloud keyring secret, in any mode: "
                    "its own identity holds no grant on them",
                )
                compute = squash(module_block(root_code(root), "compute"))
                self.assertIn(
                    "api_excluded_kv_secret_names = local.api_excluded_kv_secret_names", compute
                )
        api = block_body(
            compute_code(), r'^\s*resource\s+"azurerm_container_app"\s+"api"\s*\{'
        )
        self.assertIsNotNone(api)
        self.assertIn(
            "for_each = local.api_kv_secrets_list",
            squash(api),
            "the api app must attach only the filtered Key Vault secrets",
        )
        self.assertIn(
            "if !contains(var.api_excluded_kv_secret_names, s.name)", squash(compute_code())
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

class RuntimeModuleTests(unittest.TestCase):
    def test_secret_exists_only_when_configured(self):
        lines = root_code(RUNTIME)
        body = block_body(
            lines,
            r'^\s*resource\s+"azurerm_key_vault_secret"\s+"credential_encryption_keys_previous"\s*\{',
        )
        self.assertIsNotNone(body)
        text = squash(body)
        self.assertIn(
            'count = nonsensitive(var.credential_encryption_keys_previous != "") ? 1 : 0', text
        )
        self.assertIn("precondition {", text)


    def test_current_key_value_is_managed_and_guarded(self):
        lines = root_code(RUNTIME)
        body = block_body(
            lines,
            r'^\s*resource\s+"azurerm_key_vault_secret"\s+"credential_encryption_key"\s*\{',
        )
        self.assertIsNotNone(body)
        text = squash(body)
        self.assertNotIn(
            "ignore_changes",
            text,
            "Terraform must own the current key's value (or the vault drifts from the GitHub secret) "
            "and its expiry (or a key change inherits a stale one)",
        )
        self.assertIn("expiration_date = local.credential_key_expiry", text)
        self.assertGreaterEqual(text.count("precondition {"), 2)
        self.assertIn(
            "contains(local.credential_keys_previous, local.credential_key_live)", text
        )
        self.assertIn("terraform_data.credential_encryption_key_fingerprint.output", text)
        self.assertIn("postcondition {", text)
        self.assertIn("nonsensitive(self.value == var.credential_encryption_key)", text)
        whole = squash(lines)
        self.assertIn('resource "terraform_data" "credential_encryption_key_fingerprint"', whole)
        self.assertIn('data "azurerm_key_vault_secret" "credential_encryption_key_live"', whole)

    def test_key_change_carries_the_pinned_expiry(self):
        lines = root_code(RUNTIME)
        whole = squash(lines)
        self.assertIn('data "azapi_resource_list" "credential_key_expiry"', whole)
        # Current key: pinned when it changes or does not exist yet ("exists
        # without an expiry" is not "absent"), otherwise the live expiry.
        self.assertRegex(
            whole,
            r"credential_key_expiry = \( local\.credential_key_changing \|\| !local\.credential_key_exists "
            r"\? var\.secret_expiration_date : local\.credential_key_live_expiry_current \)",
        )
        # Previous keys: pinned whenever the list's value changes, kept while it
        # does not. The record is replaced on every change of the list's
        # fingerprint and otherwise keeps the date it was written with.
        self.assertIn(
            "credential_keys_previous_expiry = terraform_data.credential_keys_previous_expiry.output", whole
        )
        record = squash(
            block_body(lines, r'^\s*resource\s+"terraform_data"\s+"credential_keys_previous_expiry"\s*\{')
        )
        self.assertIn("input = var.secret_expiration_date", record)
        self.assertIn("triggers_replace = sha256(var.credential_encryption_keys_previous)", record)
        self.assertIn("ignore_changes = [input]", record)
        body = block_body(
            lines,
            r'^\s*resource\s+"azurerm_key_vault_secret"\s+"credential_encryption_keys_previous"\s*\{',
        )
        text = squash(body)
        self.assertNotIn("ignore_changes", text)
        self.assertIn("expiration_date = local.credential_keys_previous_expiry", text)

    def test_no_clock_is_read_in_terraform(self):
        # The plan binding (AZURE #126) needs a plan body that does not depend
        # on when it was made; expiries come from the pinned
        # secret_expiration_date 210 passes in.
        for path in terraform_files():
            with self.subTest(path=str(path)):
                text = "\n".join(code_lines(path))
                self.assertNotRegex(text, r"\b(plantimestamp|timestamp)\s*\(")

class ReencryptJobTests(unittest.TestCase):
    def job(self):
        body = block_body(
            compute_code(),
            r'^\s*resource\s+"azurerm_container_app_job"\s+"credential_reencrypt"\s*\{',
        )
        self.assertIsNotNone(body, "the re-encrypt jobs are missing from the compute module")
        return squash(body)

    def test_job_runs_the_web_image_with_the_web_environment(self):
        text = self.job()
        # Catalog v2 (AZURE #134): the job pulls the web image from the selected
        # registry -- the same tag and digest as var.web_image, and exactly the
        # reference the web app pulls.
        self.assertIn("image = local.pull_web_image", text)
        code = squash(compute_code())
        self.assertRegex(
            code,
            r"pull_web_image = var\.image_repository == \"\" \? var\.web_image : "
            r"\"\$\{var\.image_repository\}\$\{regex\(local\._canonical_image_tail, var\.web_image\)\[0\]\}\"",
        )
        web = block_body(compute_code(), r'^\s*resource\s+"azurerm_container_app"\s+"web"\s*\{')
        self.assertIsNotNone(web, "the web app is missing from the compute module")
        self.assertIn("image = local.pull_web_image", squash(web))
        self.assertIn("for_each = local.web_plain_env_vars", text)
        self.assertIn("for_each = local.web_secret_env_vars", text)
        self.assertIn("for_each = local.kv_secrets_list", text)
        self.assertIn("identity = var.key_vault_reference_identity_id", text)
        self.assertIn("command = var.credential_reencrypt_command", text)
        self.assertIn("args = each.value.args", text)

    def test_job_is_manual_only(self):
        text = self.job()
        self.assertIn("manual_trigger_config {", text)
        self.assertNotIn("schedule_trigger_config", text)
        self.assertNotIn("event_trigger_config", text)
        self.assertIn("replica_retry_limit = 0", text)

    def test_only_the_apply_job_passes_apply(self):
        text = squash(compute_code())
        self.assertRegex(text, r'dry_run = \{ name = "[^"]+-reenc-dry" args = \[\] \}')
        self.assertRegex(text, r'apply = \{ name = "[^"]+-reenc-apply" args = \["--apply"\] \}')
        self.assertIn('"credential-tools/scripts/reencrypt-credentials.mjs"', text)


class WorkflowTests(unittest.TestCase):
    def workflows(self):
        paths = sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml"))
        self.assertTrue(paths)
        return paths

    def test_every_current_key_binding_has_the_retired_keys_beside_it(self):
        bound = 0
        detached_bound = 0
        for path in self.workflows():
            lines = read(path).splitlines()
            for index, line in enumerate(lines):
                if line.strip().startswith(CURRENT_BINDING):
                    bound += 1
                    with self.subTest(workflow=path.name, line=index + 1):
                        following = lines[index + 1].strip() if index + 1 < len(lines) else ""
                        self.assertEqual(following, PREVIOUS_BINDING)
                        indent = len(line) - len(line.lstrip())
                        self.assertEqual(
                            len(lines[index + 1]) - len(lines[index + 1].lstrip()), indent
                        )
                if line.strip().startswith("TF_VAR_credential_keyring_previous_detached:"):
                    detached_bound += 1
                    with self.subTest(workflow=path.name, line=index + 1):
                        self.assertEqual(
                            line.strip(),
                            "TF_VAR_credential_keyring_previous_detached: "
                            "${{ vars.CNA_CREDENTIAL_KEYRING_PREVIOUS_DETACHED || 'false' }}",
                        )
        self.assertGreaterEqual(bound, 5, "expected 210 x3, 350 and 360 to bind the current key")
        self.assertGreaterEqual(detached_bound, 6, "deploy preflight and deploy/drift plans must share the detach switch")

    def test_keyring_plan_check_follows_every_workload_refusal(self):
        lines = read(WORKFLOWS / "210-deploy.yml").splitlines()
        refusal = 'python3 "$GITHUB_WORKSPACE/scripts/ci/refuse_destructive_plan.py"'
        check = 'run: terraform show -json tfplan | python3 "$GITHUB_WORKSPACE/scripts/ci/refuse_credential_keyring_plan.py"'
        binding = (
            "CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION: "
            "${{ vars.CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION }}"
        )
        staged_binding = (
            "CNA_CREDENTIAL_KEYRING_STAGE_CONFIRMED_VERSION: "
            "${{ vars.CNA_CREDENTIAL_KEYRING_STAGE_CONFIRMED_VERSION }}"
        )
        drained_binding = (
            "CNA_CREDENTIAL_KEYRING_PREVIOUS_DRAINED_VERSION: "
            "${{ vars.CNA_CREDENTIAL_KEYRING_PREVIOUS_DRAINED_VERSION }}"
        )
        workload_refusals = [
            i for i, line in enumerate(lines)
            if refusal in line and "/workload" in "\n".join(lines[max(0, i - 6):i])
        ]
        self.assertEqual(len(workload_refusals), 2, "expected the apply_platform and apply workload refusals")
        for index in workload_refusals:
            with self.subTest(line=index + 1):
                # The next step, before anything else runs, is the keyring check.
                following = lines[index + 1:]
                step = next(i for i, line in enumerate(following) if line.strip().startswith("- name:"))
                block = []
                for line in following[step + 1:]:
                    if line.strip().startswith("- name:"):
                        break
                    block.append(line.strip())
                self.assertIn(check, block)
                self.assertIn(staged_binding, block)
                self.assertIn(binding, block)
                self.assertIn(drained_binding, block)
                self.assertNotIn("continue-on-error: true", block)
                self.assertFalse(any(line.startswith("if:") for line in block))
        self.assertEqual(sum(check in line for line in lines), 2)

    def test_byo_check_keyrings_step_is_gated_offline_and_argv_free(self):
        text = read(WORKFLOWS / "210-deploy.yml")
        job = text.split("\n  apply:", 1)[1]
        name = "- name: Check the cloud and BYO keyrings are valid and disjoint"
        self.assertEqual(text.count(name), 1)
        refusal = 'run: terraform show -json tfplan | python3 "$GITHUB_WORKSPACE/scripts/ci/refuse_credential_keyring_plan.py"'
        migrate = "- name: Resolve migrator image from deployment manifest"
        self.assertLess(job.index(refusal), job.index(name))
        self.assertLess(job.index(name), job.index(migrate))
        block = job.split(name, 1)[1].split("- name:", 1)[0]
        self.assertIn("if: steps.byo_gates.outputs.run == 'true'", block)
        self.assertNotIn("continue-on-error", block)
        self.assertIn("--network none", block)
        self.assertIn("credential-tools/scripts/reencrypt-credentials.mjs --check-keyrings", block)
        for var in (
            "CREDENTIAL_ENCRYPTION_KEY",
            "CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS",
            "CNA_BYO_KEY_ENCRYPTION_KEY",
            "CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS",
        ):
            self.assertIn(f"-e {var} ", block, f"{var} must be inherited by name, never given a value on argv")
            self.assertNotRegex(block, r"-e " + var + r"=")

    def test_byo_gates_run_in_every_mode_from_the_plan_before_the_check(self):
        # AZURE #188, mirror of AWS #239: the gate decision is not byo-api only.
        text = read(WORKFLOWS / "210-deploy.yml")
        job = text.split("\n  apply:", 1)[1]
        decide = "- name: Decide whether the BYO keyring gates run"
        check = "- name: Check the cloud and BYO keyrings are valid and disjoint"
        refusal = 'run: terraform show -json tfplan | python3 "$GITHUB_WORKSPACE/scripts/ci/refuse_credential_keyring_plan.py"'
        self.assertEqual(text.count(decide), 1)
        self.assertLess(job.index(refusal), job.index(decide))
        self.assertLess(job.index(decide), job.index(check))
        block = job.split(decide, 1)[1].split("- name:", 1)[0]
        self.assertIn("id: byo_gates", block)
        self.assertNotIn("if:", block, "the decision itself must run in every AI mode")
        self.assertNotIn("continue-on-error", block)
        self.assertIn("AI_MODE: ${{ inputs.ai_mode }}", block)
        self.assertIn("BYO_KEY_PRESENT: ${{ secrets.CNA_BYO_KEY_ENCRYPTION_KEY != '' }}", block)
        self.assertIn('terraform show -json tfplan | python3 "$GITHUB_WORKSPACE/scripts/ci/byo_keyring_gates.py" decide', block)

    def test_byo_readiness_runs_byo_only_before_the_apply_rolls_web(self):
        text = read(WORKFLOWS / "210-deploy.yml")
        job = text.split("\n  apply:", 1)[1].split("\n  verify:", 1)[0]
        name = "name: Check every BYO row opens with the BYO keyring alone"
        self.assertEqual(text.count(name), 1)
        self.assertIn("- &check-byo-readiness\n        " + name, job)
        migrate = job.index("- &run-database-migrations")
        ready = job.index("- &check-byo-readiness")
        apply = job.index("- name: Terraform apply (workload)")
        self.assertLess(migrate, ready)
        self.assertLess(ready, apply, "web must wait for the readiness gate")
        post = job.split("- *run-database-migrations", 1)[1]
        self.assertTrue(post.lstrip().startswith("- *check-byo-readiness"))
        block = job[ready:apply]
        self.assertIn(
            "if: steps.byo_gates.outputs.run == 'true' && env.CNA_MIGRATION_DONE == 'true' "
            "&& env.CNA_BYO_READINESS_DONE != 'true'",
            block,
        )
        self.assertNotIn("continue-on-error", block)
        self.assertIn('echo "      - credential-tools/scripts/reencrypt-credentials.mjs"', block)
        self.assertIn('echo "      - --byo"', block)
        self.assertIn('if [ "$STATUS" != "Succeeded" ]; then', block)
        self.assertIn("--yaml \"$READY_YAML\"", block)
        self.assertIn('echo "        secretRef: byo-key-encryption-key"', block)
        # BYO only: the dry run proves the BYO ring alone opens every row.
        self.assertNotIn("CREDENTIAL_ENCRYPTION_KEY", block)
        self.assertNotIn("credential-encryption-key", block)

    def test_cutover_pending_skips_only_the_readiness_gate_loudly(self):
        text = read(WORKFLOWS / "210-deploy.yml")
        job = text.split("\n  apply:", 1)[1].split("\n  verify:", 1)[0]
        self.assertEqual(text.count("CNA_BYO_CUTOVER_PENDING }}"), 1)
        ready = job[job.index("- &check-byo-readiness"):job.index("- name: Terraform apply (workload)")]
        self.assertIn("BYO_CUTOVER_PENDING: ${{ vars.CNA_BYO_CUTOVER_PENDING }}", ready)
        skip = ready.split("set -euo pipefail\n", 1)[1].split("fi\n", 1)[0]
        self.assertIn('if [ "${BYO_CUTOVER_PENDING:-}" = "true" ]; then', skip)
        self.assertIn('echo "::warning::CNA_BYO_CUTOVER_PENDING=true', skip)
        self.assertIn("exit 0", skip)
        self.assertNotIn("terraform output", skip, "the skip must run before the database is read")
        check = job.split("- name: Check the cloud and BYO keyrings are valid and disjoint", 1)[1].split("- name:", 1)[0]
        self.assertNotIn("CUTOVER_PENDING", check, "--check-keyrings stays mandatory during a cutover")

    def test_byo_keyring_scope_job_refuses_shared_copies_before_policy_gates(self):
        # Every other 210 job runs under an environment, where a missing
        # environment secret silently falls back to a repository copy. Only a
        # job WITHOUT `environment:` sees just the shared scopes.
        text = read(WORKFLOWS / "210-deploy.yml")
        job = text.split("\n  byo-keyring-scope:\n", 1)[1].split("\n  policy-gates:\n", 1)
        block, gates = job[0], job[1].split("\n    steps:", 1)[0]
        self.assertNotIn("environment:", block)
        self.assertIn("permissions: {}", block)
        self.assertIn("needs: byo-keyring-scope", gates)
        self.assertIn("if: inputs.ai_mode == 'byo-api'", block)
        self.assertNotIn("continue-on-error", block)
        self.assertIn("exit 1", block)
        for var in ("CNA_BYO_KEY_ENCRYPTION_KEY", "CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS"):
            self.assertIn("${{ secrets.%s != '' }}" % var, block, f"only the presence of {var} may reach the step")
            self.assertNotIn("${{ secrets.%s }}" % var, block)

    def test_mode_preflight_precedes_platform_apply(self):
        text = read(WORKFLOWS / "210-deploy.yml")
        job = text.split("\n  apply_platform:", 1)[1].split("\n  apply:", 1)[0]
        preflight = "- name: Check keyring mode transition before platform apply"
        init = "- name: Terraform init"
        apply = "- name: Terraform apply (platform)"
        self.assertLess(job.index(init), job.index(preflight))
        self.assertLess(job.index(preflight), job.index(apply))
        block = job.split(preflight, 1)[1].split("- name:", 1)[0]
        self.assertIn("working-directory: infra/terraform/environments/${{ inputs.environment }}/workload", block)
        self.assertIn("CREDENTIAL_ENCRYPTION_KEY: ${{ secrets.CNA_CREDENTIAL_ENCRYPTION_KEY }}", block)
        self.assertIn("TF_VAR_credential_keyring_previous_detached:", block)
        self.assertIn(
            'run: terraform show -json | python3 "$GITHUB_WORKSPACE/scripts/ci/refuse_credential_keyring_plan.py" '
            '--platform-ai-mode "$AI_MODE"', block,
        )
        self.assertNotIn("continue-on-error:", block)
        self.assertNotIn("if:", block)

    def test_retired_keys_only_ever_appear_as_env_values(self):
        allowed = re.compile(
            # CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS: the 210 `--check-keyrings` step (AZURE #188).
            r"^\s*(TF_VAR_credential_encryption_keys_previous|CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS|%s): "
            r"\$\{\{ secrets\.%s \}\}\s*$" % (PREVIOUS_GITHUB_NAME, PREVIOUS_GITHUB_NAME)
        )
        for path in self.workflows():
            for number, line in enumerate(read(path).splitlines(), start=1):
                if PREVIOUS_GITHUB_NAME in line or "credential_encryption_keys_previous" in line:
                    if line.lstrip().startswith("#"):
                        continue
                    with self.subTest(workflow=path.name, line=number):
                        self.assertRegex(
                            line,
                            allowed,
                            "the retired keys may only be bound as a step env value",
                        )


if __name__ == "__main__":
    unittest.main()
