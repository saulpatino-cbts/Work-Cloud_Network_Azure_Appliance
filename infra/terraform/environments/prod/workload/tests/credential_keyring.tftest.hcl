# Credential keyring (issue #140, CORE #165). Offline: every provider is mocked,
# nothing here reaches Azure or GitHub, and a mocked plan says nothing about
# what Azure will accept. What it does prove: the variable rules that make the
# app fail closed are enforced before anything is written, the retired keys go
# exactly where the current key goes (cna-web and its jobs; never cna-api,
# which since Core #346 reads only the independent BYO keyring in byo-api), and
# the re-encryption jobs carry the web app's environment.
mock_provider "azurerm" {
  # Provider schema validation still runs against mocked values, so every ID a
  # resource argument parses must be well formed.
  mock_data "azurerm_virtual_network" {
    defaults = {
      id = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Network/virtualNetworks/vnet"
    }
  }
  mock_data "azurerm_log_analytics_workspace" {
    defaults = {
      id = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.OperationalInsights/workspaces/law"
    }
  }
  mock_data "azurerm_subnet" {
    defaults = {
      id               = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Network/virtualNetworks/vnet/subnets/snet"
      address_prefixes = ["10.0.0.0/24"]
    }
  }
  mock_data "azurerm_client_config" {
    defaults = {
      tenant_id       = "11111111-1111-4111-8111-111111111111"
      subscription_id = "22222222-2222-4222-8222-222222222222"
      client_id       = "33333333-3333-4333-8333-333333333333"
      object_id       = "44444444-4444-4444-8444-444444444444"
    }
  }
}
# Modules this test has nothing to say about. Their resources take IDs that
# only exist after an apply, which a mocked plan cannot produce.
override_module {
  target = module.observability
}
override_module {
  target = module.security
  outputs = {
    postgres_private_dns_zone_id = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Network/privateDnsZones/privatelink.postgres.database.azure.com"
    frontdoor_profile_id         = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Cdn/profiles/afd"
  }
}
override_module {
  target = module.database
  outputs = {
    connection_string = "synthetic-test-only"
    server_id         = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.DBforPostgreSQL/flexibleServers/psql"
    server_name       = "psql"
    server_fqdn       = "psql.postgres.database.azure.com"
    server_port       = 5432
  }
}
mock_provider "azapi" {}
mock_provider "github" {}
mock_provider "random" {}
mock_provider "time" {}

# Synthetic keys: base64 of 32 ASCII digits, so each decodes to exactly 32
# bytes and none is key material. fixture_current is current; fixture_retired_a/b are retired.
variables {
  fixture_value               = "Pg1-synthetic-test-only-synthetic-test-only"
  fixture_expiration          = "2030-01-01T00:00:00Z"
  fixture_expiration_past     = "2000-01-01T00:00:00Z"
  fixture_expiration_later    = "2031-01-01T00:00:00Z"
  api_image                   = "docker.io/upstream/cna:api-sha-0000000@sha256:0000000000000000000000000000000000000000000000000000000000000000"
  web_image                   = "docker.io/upstream/cna:web-sha-0000000@sha256:0000000000000000000000000000000000000000000000000000000000000000"
  tenant_id                   = "11111111-1111-4111-8111-111111111111"
  region_short                = "weu"
  postgres_admin_password     = var.fixture_value
  entra_client_id             = "55555555-5555-4555-8555-555555555555"
  entra_client_secret         = var.fixture_value
  container_registry_password = var.fixture_value
  nextauth_secret             = var.fixture_value
  nextauth_url                = "https://assessment.client.test"
  github_owner                = "client"
  github_repository           = "appliance"
  github_token                = var.fixture_value
  secret_expiration_date      = var.fixture_expiration
  fixture_current             = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
  fixture_retired_a           = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDE="
  fixture_retired_b           = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDI="
  credential_encryption_key   = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
  # The independent BYO keyring (AZURE #188): byo-api requires it, and it must
  # share no key with the cloud ring above. fixture_byo_retired is a retired one.
  fixture_byo_current    = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDM="
  fixture_byo_retired    = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDQ="
  byo_key_encryption_key = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDM="
  # module.runtime's dedicated cna-api identity (AZURE #199), for the runs
  # that exercise the module directly; the root derives these itself.
  location                  = "westeurope"
  api_identity_name         = "cna-dev-weu-id-api"
  api_key_vault_secret_refs = ["database-url", "api-token"]
  # byo-api: the mode in which cna-api holds the BYO keyring (and only it).
  ai_mode           = "byo-api"
  enable_byo_api    = true
  byo_ai_providers  = ["openai"]
  ai_engine_default = "openai"
}

run "no_previous_keys_leaves_the_variable_unset" {
  command = plan
  assert {
    condition     = join(",", keys(local.credential_keyring_secret_env_vars)) == "CREDENTIAL_ENCRYPTION_KEY"
    error_message = "With no retired keys, only CREDENTIAL_ENCRYPTION_KEY may be injected; the app must see CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS unset."
  }
  assert {
    condition     = join(",", keys(local.credential_keyring_kv_secrets)) == "credential-encryption-key"
    error_message = "With no retired keys there is no Key Vault secret to reference."
  }
  assert {
    condition     = module.runtime.credential_encryption_keys_previous_secret_id == null
    error_message = "With no retired keys module.runtime must create no Key Vault secret."
  }
}

run "previous_keys_travel_with_the_current_key" {
  command = plan
  variables {
    credential_encryption_keys_previous = "${var.fixture_retired_a},${var.fixture_retired_b}"
  }
  assert {
    condition     = local.credential_keyring_secret_env_vars == { CREDENTIAL_ENCRYPTION_KEY = "credential-encryption-key", CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS = "credential-encryption-keys-previous" }
    error_message = "Retired keys must be injected beside the current key, by Container App secret name."
  }
  assert {
    condition     = join(",", sort(keys(local.credential_keyring_kv_secrets))) == "credential-encryption-key,credential-encryption-keys-previous"
    error_message = "Both keyring secrets must be Key Vault references."
  }
}

run "malformed_previous_key_is_rejected" {
  command = plan
  variables {
    credential_encryption_keys_previous = "not-a-key"
  }
  expect_failures = [var.credential_encryption_keys_previous]
}

run "noncanonical_previous_key_is_rejected" {
  command = plan
  variables {
    credential_encryption_keys_previous = "${substr(var.fixture_retired_a, 0, 42)}F="
  }
  expect_failures = [var.credential_encryption_keys_previous]
}

run "short_previous_key_is_rejected" {
  command = plan
  variables {
    credential_encryption_keys_previous = "MDAwMDAwMDAwMDAwMDAwMA=="
  }
  expect_failures = [var.credential_encryption_keys_previous]
}

run "empty_previous_key_entry_is_rejected" {
  command = plan
  variables {
    credential_encryption_keys_previous = "${var.fixture_retired_a},"
  }
  expect_failures = [var.credential_encryption_keys_previous]
}

run "spaced_previous_keys_are_rejected" {
  command = plan
  variables {
    credential_encryption_keys_previous = "${var.fixture_retired_a}, ${var.fixture_retired_b}"
  }
  expect_failures = [var.credential_encryption_keys_previous]
}

run "duplicate_previous_key_is_rejected" {
  command = plan
  variables {
    credential_encryption_keys_previous = "${var.fixture_retired_a},${var.fixture_retired_a}"
  }
  expect_failures = [var.credential_encryption_keys_previous]
}

run "current_key_in_previous_keys_is_rejected" {
  command = plan
  variables {
    credential_encryption_keys_previous = "${var.fixture_retired_a},${var.fixture_current}"
  }
  expect_failures = [var.credential_encryption_keys_previous]
}

# The workload variable refuses a list holding the current key; module.runtime
# repeats that at the module boundary.
run "runtime_refuses_previous_keys_holding_the_vault_current_key" {
  command = plan
  override_data {
    target = data.azurerm_key_vault_secret.credential_encryption_key_live
    values = {
      value           = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
      expiration_date = "2030-01-01T00:00:00Z"
    }
  }
  module {
    source = "../../../modules/runtime"
  }
  variables {
    resource_group_name                 = "rg-cna-dev-weu"
    storage_account_id                  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
    key_vault_id                        = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
    managed_identity_principal_id       = "44444444-4444-4444-8444-444444444444"
    database_url                        = var.fixture_value
    nextauth_secret                     = var.fixture_value
    entra_client_secret                 = var.fixture_value
    api_token                           = var.fixture_value
    credential_encryption_keys_previous = "${var.fixture_retired_a},${var.fixture_current}"
  }
  expect_failures = [azurerm_key_vault_secret.credential_encryption_keys_previous]
}

run "runtime_creates_the_previous_keys_secret_only_when_configured" {
  command = plan
  override_data {
    target = data.azurerm_key_vault_secret.credential_encryption_key_live
    values = {
      value           = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
      expiration_date = "2030-01-01T00:00:00Z"
    }
  }
  module {
    source = "../../../modules/runtime"
  }
  variables {
    resource_group_name                 = "rg-cna-dev-weu"
    storage_account_id                  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
    key_vault_id                        = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
    managed_identity_principal_id       = "44444444-4444-4444-8444-444444444444"
    database_url                        = var.fixture_value
    nextauth_secret                     = var.fixture_value
    entra_client_secret                 = var.fixture_value
    api_token                           = var.fixture_value
    credential_encryption_keys_previous = var.fixture_retired_a
  }
  assert {
    condition     = length(azurerm_key_vault_secret.credential_encryption_keys_previous) == 1 && azurerm_key_vault_secret.credential_encryption_keys_previous[0].name == "cna-credential-encryption-keys-previous"
    error_message = "A configured retired-key list must be stored in Key Vault."
  }
}

run "reencrypt_jobs_run_the_web_image_with_the_web_environment" {
  command = plan
  module {
    source = "../../../modules/compute"
  }
  variables {
    resource_group_name             = "rg-cna-dev-weu"
    location                        = "westeurope"
    name_prefix                     = "assessment-dev-eastus"
    container_registry_server       = "docker.io"
    container_registry_username     = "upstream"
    log_analytics_workspace_id      = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.OperationalInsights/workspaces/law"
    infrastructure_subnet_id        = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Network/virtualNetworks/vnet/subnets/cae"
    key_vault_reference_identity_id = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai"
    container_app_environment_workload_profiles = [{
      name                  = "Consumption"
      workload_profile_type = "Consumption"
    }]
    web_env_vars        = { CNA_CREDENTIAL_KEYRING_VERSION = "a+b" }
    web_secret_env_vars = { CREDENTIAL_ENCRYPTION_KEY = "credential-encryption-key", CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS = "credential-encryption-keys-previous" }
    container_app_kv_secrets = {
      "credential-encryption-key"           = "https://clienttestvault.vault.azure.net/secrets/cna-credential-encryption-key/0"
      "credential-encryption-keys-previous" = "https://clienttestvault.vault.azure.net/secrets/cna-credential-encryption-keys-previous/1"
    }
  }
  assert {
    condition     = azurerm_container_app_job.credential_reencrypt["dry_run"].name == "assessment-85fa7ea8-reenc-dry" && azurerm_container_app_job.credential_reencrypt["apply"].name == "assessment-85fa7ea8-reenc-apply" && azurerm_container_app.web.name == "assessment-dev-eastus-ca-web"
    error_message = "A long prefix must get distinct bounded job names without renaming the web app."
  }
  assert {
    condition     = length(azurerm_container_app_job.credential_reencrypt["dry_run"].template[0].container[0].args) == 0 && join(" ", azurerm_container_app_job.credential_reencrypt["apply"].template[0].container[0].args) == "--apply"
    error_message = "The dry-run job must pass no arguments; only the apply job passes --apply."
  }
  assert {
    condition = alltrue([
      for job in azurerm_container_app_job.credential_reencrypt :
      job.template[0].container[0].image == azurerm_container_app.web.template[0].container[0].image
      && join(" ", job.template[0].container[0].command) == "node credential-tools/scripts/reencrypt-credentials.mjs"
      && join(",", sort([for e in job.template[0].container[0].env : e.name])) == join(",", sort([for e in azurerm_container_app.web.template[0].container[0].env : e.name]))
      && nonsensitive(join(",", sort([for s in job.secret : s.name])) == join(",", sort([for s in azurerm_container_app.web.secret : s.name])))
      && length(job.manual_trigger_config) == 1 && job.replica_retry_limit == 0
    ])
    error_message = "Each re-encryption job must be manual, never retried, and run the web image with exactly the web app's environment and secrets."
  }
}

# ── Current-key guards (module.runtime) ──────────────────────────────────────
# The current key is managed from the GitHub secret, so these runs prove
# Terraform will not overwrite a key data may be encrypted under. Overrides
# stand in for the vault's live value: fixture_retired_a's literal is
# ...MDE=, fixture_retired_b's ...MDI=.

# First deploy, no previous keys: nothing is read from the vault, and the
# fingerprint of the key being written is recorded.
run "runtime_first_apply_reads_no_live_key" {
  command = plan
  module {
    source = "../../../modules/runtime"
  }
  variables {
    resource_group_name           = "rg-cna-dev-weu"
    storage_account_id            = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
    key_vault_id                  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
    managed_identity_principal_id = "44444444-4444-4444-8444-444444444444"
    database_url                  = var.fixture_value
    nextauth_secret               = var.fixture_value
    entra_client_secret           = var.fixture_value
    api_token                     = var.fixture_value
  }
  assert {
    condition     = length(data.azurerm_key_vault_secret.credential_encryption_key_live) == 0
    error_message = "Without previous keys the live key must not be read (count must be known on a first deploy)."
  }
  assert {
    condition     = nonsensitive(terraform_data.credential_encryption_key_fingerprint.input == sha256(var.credential_encryption_key))
    error_message = "The fingerprint must record the key being applied."
  }
}

# Rotation step 2: the vault still holds the old key, which is now retired.
run "runtime_rotation_keeps_the_outgoing_key_as_retired" {
  command = plan
  override_data {
    target = data.azurerm_key_vault_secret.credential_encryption_key_live
    values = {
      value           = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDE="
      expiration_date = "2030-01-01T00:00:00Z"
    }
  }
  module {
    source = "../../../modules/runtime"
  }
  variables {
    resource_group_name                 = "rg-cna-dev-weu"
    storage_account_id                  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
    key_vault_id                        = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
    managed_identity_principal_id       = "44444444-4444-4444-8444-444444444444"
    database_url                        = var.fixture_value
    nextauth_secret                     = var.fixture_value
    entra_client_secret                 = var.fixture_value
    api_token                           = var.fixture_value
    credential_encryption_keys_previous = var.fixture_retired_a
  }
  assert {
    condition     = nonsensitive(azurerm_key_vault_secret.credential_encryption_key.value == var.credential_encryption_key)
    error_message = "With the outgoing key retired, the GitHub copy becomes the vault's current key."
  }
}

# The vault's live key is neither the GitHub copy nor a retired key: a GitHub
# secret out of sync with the vault, or a rotation that dropped the old key.
run "runtime_refuses_overwriting_an_unretained_live_key" {
  command = plan
  override_data {
    target = data.azurerm_key_vault_secret.credential_encryption_key_live
    values = {
      value           = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDI="
      expiration_date = "2030-01-01T00:00:00Z"
    }
  }
  module {
    source = "../../../modules/runtime"
  }
  variables {
    resource_group_name                 = "rg-cna-dev-weu"
    storage_account_id                  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
    key_vault_id                        = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
    managed_identity_principal_id       = "44444444-4444-4444-8444-444444444444"
    database_url                        = var.fixture_value
    nextauth_secret                     = var.fixture_value
    entra_client_secret                 = var.fixture_value
    api_token                           = var.fixture_value
    credential_encryption_keys_previous = var.fixture_retired_a
  }
  expect_failures = [azurerm_key_vault_secret.credential_encryption_key]
}

# Expiry (F2). A key change writes new versions of both secrets with the run's
# pinned secret_expiration_date, even when the live version has long expired,
# so an environment of any age can rotate through GitHub secrets and 210 alone.
# The current key's live expiry comes from the ARM listing, in Unix seconds:
# 946684800 is 2000-01-01T00:00:00Z and 1900000000 is 2030-03-17T17:46:40Z.
# Applied (mocked) in its own state, because the previous-keys expiry is only
# known once terraform_data.credential_keys_previous_expiry has been created.
run "runtime_key_change_writes_a_fresh_expiry" {
  command   = apply
  state_key = "runtime_key_change"
  override_data {
    target = data.azurerm_key_vault_secret.credential_encryption_key_live
    values = {
      value           = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDE="
      expiration_date = "2000-01-01T00:00:00Z"
    }
  }
  override_data {
    target = data.azapi_resource_list.credential_key_expiry
    values = {
      output = {
        current        = 946684800
        current_exists = true
      }
    }
  }
  module {
    source = "../../../modules/runtime"
  }
  variables {
    resource_group_name                 = "rg-cna-dev-weu"
    storage_account_id                  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
    key_vault_id                        = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
    managed_identity_principal_id       = "44444444-4444-4444-8444-444444444444"
    database_url                        = var.fixture_value
    nextauth_secret                     = var.fixture_value
    entra_client_secret                 = var.fixture_value
    api_token                           = var.fixture_value
    credential_encryption_keys_previous = var.fixture_retired_a
  }
  assert {
    condition     = azurerm_key_vault_secret.credential_encryption_key.expiration_date == var.secret_expiration_date
    error_message = "A key change must write the current key with the run's pinned expiry, not the live one."
  }
  assert {
    condition     = azurerm_key_vault_secret.credential_encryption_keys_previous[0].expiration_date == var.secret_expiration_date
    error_message = "A key change rewrites the previous-keys list, so it must carry the run's pinned expiry too."
  }
}

# No key change: the current key keeps its live expiry, so no metadata-only
# update (which the vault policy denies) is planned.
run "runtime_unchanged_key_keeps_the_live_expiry" {
  command = plan
  override_data {
    target = data.azurerm_key_vault_secret.credential_encryption_key_live
    values = {
      value           = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
      expiration_date = "2030-03-17T17:46:40Z"
    }
  }
  override_data {
    target = data.azapi_resource_list.credential_key_expiry
    values = {
      output = {
        current        = 1900000000
        current_exists = true
      }
    }
  }
  module {
    source = "../../../modules/runtime"
  }
  variables {
    resource_group_name                 = "rg-cna-dev-weu"
    storage_account_id                  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
    key_vault_id                        = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
    managed_identity_principal_id       = "44444444-4444-4444-8444-444444444444"
    database_url                        = var.fixture_value
    nextauth_secret                     = var.fixture_value
    entra_client_secret                 = var.fixture_value
    api_token                           = var.fixture_value
    credential_encryption_keys_previous = var.fixture_retired_a
  }
  assert {
    condition     = azurerm_key_vault_secret.credential_encryption_key.expiration_date == "2030-03-17T17:46:40Z"
    error_message = "An unchanged current key must keep the live expiry, in the provider's RFC 3339 form."
  }
}

# Without previous keys nothing reads the live value, but the listing still
# supplies the live expiry, so a long-lived environment plans no expiry change.
run "runtime_no_previous_keys_keeps_the_live_expiry" {
  command = plan
  override_data {
    target = data.azapi_resource_list.credential_key_expiry
    values = {
      output = {
        current        = 1900000000
        current_exists = true
      }
    }
  }
  module {
    source = "../../../modules/runtime"
  }
  variables {
    resource_group_name           = "rg-cna-dev-weu"
    storage_account_id            = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
    key_vault_id                  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
    managed_identity_principal_id = "44444444-4444-4444-8444-444444444444"
    database_url                  = var.fixture_value
    nextauth_secret               = var.fixture_value
    entra_client_secret           = var.fixture_value
    api_token                     = var.fixture_value
  }
  assert {
    condition     = azurerm_key_vault_secret.credential_encryption_key.expiration_date == "2030-03-17T17:46:40Z"
    error_message = "The current key must keep the live expiry when previous keys are not configured."
  }
}

# A current key that exists without an expiry (written before the vault
# policy) keeps having none while unchanged: "exists, no expiry" is not
# "absent", which would plan a metadata-only update the policy denies.
run "runtime_current_key_without_expiry_is_not_treated_as_absent" {
  command = plan
  override_data {
    target = data.azapi_resource_list.credential_key_expiry
    values = {
      output = {
        current        = null
        current_exists = true
      }
    }
  }
  module {
    source = "../../../modules/runtime"
  }
  variables {
    resource_group_name           = "rg-cna-dev-weu"
    storage_account_id            = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
    key_vault_id                  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
    managed_identity_principal_id = "44444444-4444-4444-8444-444444444444"
    database_url                  = var.fixture_value
    nextauth_secret               = var.fixture_value
    entra_client_secret           = var.fixture_value
    api_token                     = var.fixture_value
  }
  assert {
    condition     = azurerm_key_vault_secret.credential_encryption_key.expiration_date == null
    error_message = "An existing current key without an expiry must not be given one while its value is unchanged."
  }
}

# Expiry of the previous-keys list when only the list changes (L1). The list
# was written long ago and its expiry (2000-01-01) has passed; the current key
# is unchanged throughout. Dropping or adding a retired key writes a new version,
# which must carry the run's pinned secret_expiration_date, not the stale one;
# an unchanged list keeps the date it was written with (no metadata-only update).
run "runtime_previous_keys_written_long_ago" {
  command   = apply
  state_key = "runtime_previous_keys_expiry"
  override_data {
    target = data.azurerm_key_vault_secret.credential_encryption_key_live
    values = {
      value           = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
      expiration_date = "2000-01-01T00:00:00Z"
    }
  }
  override_data {
    target = data.azapi_resource_list.credential_key_expiry
    values = {
      output = {
        current        = 946684800
        current_exists = true
      }
    }
  }
  module {
    source = "../../../modules/runtime"
  }
  variables {
    resource_group_name                 = "rg-cna-dev-weu"
    storage_account_id                  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
    key_vault_id                        = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
    managed_identity_principal_id       = "44444444-4444-4444-8444-444444444444"
    database_url                        = var.fixture_value
    nextauth_secret                     = var.fixture_value
    entra_client_secret                 = var.fixture_value
    api_token                           = var.fixture_value
    credential_encryption_keys_previous = "${var.fixture_retired_a},${var.fixture_retired_b}"
    secret_expiration_date              = var.fixture_expiration_past
  }
  assert {
    condition     = azurerm_key_vault_secret.credential_encryption_keys_previous[0].expiration_date == "2000-01-01T00:00:00Z"
    error_message = "A new previous-keys list carries the run's pinned expiry."
  }
}

run "runtime_unchanged_previous_keys_keep_their_expiry" {
  command   = plan
  state_key = "runtime_previous_keys_expiry"
  override_data {
    target = data.azurerm_key_vault_secret.credential_encryption_key_live
    values = {
      value           = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
      expiration_date = "2000-01-01T00:00:00Z"
    }
  }
  override_data {
    target = data.azapi_resource_list.credential_key_expiry
    values = {
      output = {
        current        = 946684800
        current_exists = true
      }
    }
  }
  module {
    source = "../../../modules/runtime"
  }
  variables {
    resource_group_name                 = "rg-cna-dev-weu"
    storage_account_id                  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
    key_vault_id                        = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
    managed_identity_principal_id       = "44444444-4444-4444-8444-444444444444"
    database_url                        = var.fixture_value
    nextauth_secret                     = var.fixture_value
    entra_client_secret                 = var.fixture_value
    api_token                           = var.fixture_value
    credential_encryption_keys_previous = "${var.fixture_retired_a},${var.fixture_retired_b}"
    secret_expiration_date              = var.fixture_expiration
  }
  assert {
    condition     = azurerm_key_vault_secret.credential_encryption_keys_previous[0].expiration_date == "2000-01-01T00:00:00Z"
    error_message = "An unchanged previous-keys list must keep the expiry it was written with, or the plan is a metadata-only update the vault policy denies."
  }
}

run "runtime_dropping_a_retired_key_writes_a_fresh_expiry" {
  command   = apply
  state_key = "runtime_previous_keys_expiry"
  override_data {
    target = data.azurerm_key_vault_secret.credential_encryption_key_live
    values = {
      value           = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
      expiration_date = "2000-01-01T00:00:00Z"
    }
  }
  override_data {
    target = data.azapi_resource_list.credential_key_expiry
    values = {
      output = {
        current        = 946684800
        current_exists = true
      }
    }
  }
  module {
    source = "../../../modules/runtime"
  }
  variables {
    resource_group_name                 = "rg-cna-dev-weu"
    storage_account_id                  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
    key_vault_id                        = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
    managed_identity_principal_id       = "44444444-4444-4444-8444-444444444444"
    database_url                        = var.fixture_value
    nextauth_secret                     = var.fixture_value
    entra_client_secret                 = var.fixture_value
    api_token                           = var.fixture_value
    credential_encryption_keys_previous = var.fixture_retired_a
    secret_expiration_date              = var.fixture_expiration
  }
  assert {
    condition     = azurerm_key_vault_secret.credential_encryption_keys_previous[0].expiration_date == var.secret_expiration_date
    error_message = "Dropping one of several retired keys writes a new version, which must carry the run's pinned expiry, not the past live one."
  }
  assert {
    condition     = azurerm_key_vault_secret.credential_encryption_key.expiration_date == "2000-01-01T00:00:00Z"
    error_message = "The current key is unchanged, so it must keep its live expiry."
  }
}

run "runtime_adding_a_retired_key_writes_a_fresh_expiry" {
  command   = apply
  state_key = "runtime_previous_keys_expiry"
  override_data {
    target = data.azurerm_key_vault_secret.credential_encryption_key_live
    values = {
      value           = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
      expiration_date = "2000-01-01T00:00:00Z"
    }
  }
  override_data {
    target = data.azapi_resource_list.credential_key_expiry
    values = {
      output = {
        current        = 946684800
        current_exists = true
      }
    }
  }
  module {
    source = "../../../modules/runtime"
  }
  variables {
    resource_group_name                 = "rg-cna-dev-weu"
    storage_account_id                  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
    key_vault_id                        = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
    managed_identity_principal_id       = "44444444-4444-4444-8444-444444444444"
    database_url                        = var.fixture_value
    nextauth_secret                     = var.fixture_value
    entra_client_secret                 = var.fixture_value
    api_token                           = var.fixture_value
    credential_encryption_keys_previous = "${var.fixture_retired_a},${var.fixture_retired_b}"
    secret_expiration_date              = var.fixture_expiration_later
  }
  assert {
    condition     = azurerm_key_vault_secret.credential_encryption_keys_previous[0].expiration_date == var.secret_expiration_date
    error_message = "Adding a retired key writes a new version, which must carry the run's pinned expiry."
  }
}

# Steady state: apply once, then change only CNA_CREDENTIAL_ENCRYPTION_KEY.
run "runtime_steady_state_apply" {
  command   = apply
  state_key = "runtime_steady_state"
  module {
    source = "../../../modules/runtime"
  }
  variables {
    resource_group_name           = "rg-cna-dev-weu"
    storage_account_id            = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
    key_vault_id                  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
    managed_identity_principal_id = "44444444-4444-4444-8444-444444444444"
    database_url                  = var.fixture_value
    nextauth_secret               = var.fixture_value
    entra_client_secret           = var.fixture_value
    api_token                     = var.fixture_value
  }
}

run "runtime_steady_state_keeps_an_unchanged_key" {
  command   = plan
  state_key = "runtime_steady_state"
  module {
    source = "../../../modules/runtime"
  }
  variables {
    resource_group_name           = "rg-cna-dev-weu"
    storage_account_id            = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
    key_vault_id                  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
    managed_identity_principal_id = "44444444-4444-4444-8444-444444444444"
    database_url                  = var.fixture_value
    nextauth_secret               = var.fixture_value
    entra_client_secret           = var.fixture_value
    api_token                     = var.fixture_value
  }
  assert {
    condition     = nonsensitive(azurerm_key_vault_secret.credential_encryption_key.value == var.credential_encryption_key)
    error_message = "An unchanged key must plan cleanly."
  }
}

run "runtime_refuses_changing_the_current_key_alone" {
  command   = plan
  state_key = "runtime_steady_state"
  module {
    source = "../../../modules/runtime"
  }
  variables {
    resource_group_name           = "rg-cna-dev-weu"
    storage_account_id            = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
    key_vault_id                  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
    managed_identity_principal_id = "44444444-4444-4444-8444-444444444444"
    database_url                  = var.fixture_value
    nextauth_secret               = var.fixture_value
    entra_client_secret           = var.fixture_value
    api_token                     = var.fixture_value
    credential_encryption_key     = var.fixture_retired_b
  }
  expect_failures = [azurerm_key_vault_secret.credential_encryption_key]
}

# Step 2 against the applied state: the vault's key version must move to the
# GitHub copy. Fails if ignore_changes on value ever returns.
run "runtime_rotation_from_steady_state_writes_the_new_key" {
  command   = plan
  state_key = "runtime_steady_state"
  override_data {
    target = data.azurerm_key_vault_secret.credential_encryption_key_live
    values = {
      value           = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
      expiration_date = "2030-01-01T00:00:00Z"
    }
  }
  module {
    source = "../../../modules/runtime"
  }
  variables {
    resource_group_name                 = "rg-cna-dev-weu"
    storage_account_id                  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
    key_vault_id                        = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
    managed_identity_principal_id       = "44444444-4444-4444-8444-444444444444"
    database_url                        = var.fixture_value
    nextauth_secret                     = var.fixture_value
    entra_client_secret                 = var.fixture_value
    api_token                           = var.fixture_value
    credential_encryption_key           = var.fixture_retired_b
    credential_encryption_keys_previous = var.fixture_current
  }
  assert {
    condition     = nonsensitive(azurerm_key_vault_secret.credential_encryption_key.value == var.credential_encryption_key)
    error_message = "A rotation must write the GitHub copy into the vault's current key."
  }
}

# ── Where the keyring lands, per AI mode (module.compute outputs) ─────────────
run "saas_with_no_previous_keys_can_plan" {
  command = plan
  variables {
    ai_mode                    = "saas"
    byo_ai_providers           = []
    ai_engine_default          = "azure-openai"
    foundry_location           = "swedencentral"
    foundry_allow_cross_region = true
    foundry_chat_model_name    = "gpt-4o-mini"
    foundry_chat_model_version = "2024-07-18"
  }
  assert {
    condition     = !contains(module.compute.api_secret_names, "credential-encryption-keys-previous") && !contains(module.compute.web_secret_names, "credential-encryption-keys-previous")
    error_message = "SaaS with an empty previous-key list must plan without attaching a previous-keys secret to either app."
  }
}

run "saas_api_carries_no_keyring" {
  command = plan
  variables {
    ai_mode                             = "saas"
    byo_ai_providers                    = []
    ai_engine_default                   = "azure-openai"
    foundry_location                    = "swedencentral"
    foundry_allow_cross_region          = true
    foundry_chat_model_name             = "gpt-4o-mini"
    foundry_chat_model_version          = "2024-07-18"
    credential_encryption_keys_previous = var.fixture_retired_a
  }
  assert {
    condition     = !contains(module.compute.api_env_names, "CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS") && !contains(module.compute.api_env_names, "CREDENTIAL_ENCRYPTION_KEY") && !contains(module.compute.api_env_names, "CNA_CREDENTIAL_KEYRING_VERSION")
    error_message = "In saas, cna-api gets no keyring environment variable."
  }
  assert {
    condition     = !contains(module.compute.api_secret_names, "credential-encryption-keys-previous")
    error_message = "In saas, cna-api must not carry the retired keys' Key Vault reference."
  }
  assert {
    condition     = contains(module.compute.web_env_names, "CREDENTIAL_ENCRYPTION_KEY") && contains(module.compute.web_env_names, "CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS") && contains(module.compute.web_env_names, "CNA_CREDENTIAL_KEYRING_VERSION")
    error_message = "cna-web always gets the whole keyring and the keyring version."
  }
  assert {
    condition     = contains(module.compute.web_secret_names, "credential-encryption-key") && contains(module.compute.web_secret_names, "credential-encryption-keys-previous")
    error_message = "cna-web always carries both keyring secrets."
  }
}

# CORE #346 / AZURE #188: in byo-api cna-api reads the BYO keyring only. It
# carries no cloud keyring env var and no cloud keyring Key Vault reference.
run "byo_api_api_carries_only_the_byo_keyring" {
  command = plan
  # An existing vault (a first byo-api deploy must leave the retired BYO list
  # unset) that already holds the current BYO key: the live BYO read finds it
  # unchanged.
  override_module {
    target = module.identity
    outputs = {
      managed_identity_id           = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-cna"
      managed_identity_client_id    = "55555555-5555-4555-8555-555555555555"
      managed_identity_principal_id = "44444444-4444-4444-8444-444444444444"
      key_vault_id                  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
      key_vault_name                = "clienttestvault"
      key_vault_uri                 = "https://clienttestvault.vault.azure.net/"
    }
  }
  override_data {
    target = module.runtime.data.azapi_resource_list.credential_key_expiry
    values = {
      output = {
        current            = 946684800
        current_exists     = true
        byo_current_exists = true
      }
    }
  }
  override_data {
    target = module.runtime.data.azurerm_key_vault_secret.credential_encryption_key_live
    values = {
      value           = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
      expiration_date = "2030-01-01T00:00:00Z"
    }
  }
  override_data {
    target = module.runtime.data.azurerm_key_vault_secret.byo_key_encryption_key_live
    values = {
      value           = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDM="
      expiration_date = "2030-01-01T00:00:00Z"
    }
  }
  variables {
    credential_encryption_keys_previous = var.fixture_retired_a
    byo_key_encryption_keys_previous    = var.fixture_byo_retired
  }
  assert {
    condition     = !contains(module.compute.api_env_names, "CREDENTIAL_ENCRYPTION_KEY") && !contains(module.compute.api_env_names, "CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS") && !contains(module.compute.api_env_names, "CNA_CREDENTIAL_KEYRING_VERSION")
    error_message = "In byo-api, cna-api must get no cloud keyring environment variable (Core #346 removed its cloud-key fallback)."
  }
  assert {
    condition     = !contains(module.compute.api_secret_names, "credential-encryption-key") && !contains(module.compute.api_secret_names, "credential-encryption-keys-previous")
    error_message = "Since AZURE #199 cna-api carries no cloud keyring Key Vault reference: its own identity is never granted those secrets."
  }
  assert {
    condition     = contains(module.compute.api_env_names, "CNA_BYO_KEY_ENCRYPTION_KEY") && contains(module.compute.api_env_names, "CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS") && contains(module.compute.api_env_names, "CNA_BYO_KEYRING_VERSION") && contains(module.compute.api_secret_names, "byo-key-encryption-key") && contains(module.compute.api_secret_names, "byo-key-encryption-keys-previous")
    error_message = "In byo-api, cna-api gets the whole BYO keyring and its version."
  }
  assert {
    condition     = contains(module.compute.web_env_names, "CNA_BYO_KEY_ENCRYPTION_KEY") && contains(module.compute.web_env_names, "CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS") && contains(module.compute.web_env_names, "CNA_BYO_KEYRING_VERSION") && contains(module.compute.web_secret_names, "byo-key-encryption-key") && contains(module.compute.web_secret_names, "byo-key-encryption-keys-previous")
    error_message = "In byo-api, cna-web gets the whole BYO keyring and its version."
  }
  assert {
    condition     = contains(module.compute.web_env_names, "CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS") && contains(module.compute.web_env_names, "CNA_CREDENTIAL_KEYRING_VERSION") && contains(module.compute.web_secret_names, "credential-encryption-keys-previous")
    error_message = "cna-web always gets the whole cloud keyring and the keyring version."
  }
  assert {
    condition     = !contains(module.compute.web_env_names, "CNA_CREDENTIAL_KEYRING_DETACHED_ROLLOUT_ID") && !contains(module.compute.api_env_names, "CNA_CREDENTIAL_KEYRING_DETACHED_ROLLOUT_ID")
    error_message = "Attached consumers must not carry a detached rollout ID."
  }
}

run "byo_api_without_retired_byo_keys_leaves_the_variable_unset" {
  command = plan
  assert {
    condition     = join(",", keys(local.byo_keyring_secret_env_vars)) == "CNA_BYO_KEY_ENCRYPTION_KEY" && local.byo_keyring_secret_env_vars["CNA_BYO_KEY_ENCRYPTION_KEY"] == "byo-key-encryption-key" && join(",", keys(local.byo_keyring_kv_secrets)) == "byo-key-encryption-key"
    error_message = "With no retired BYO keys only CNA_BYO_KEY_ENCRYPTION_KEY may be injected."
  }
  assert {
    condition     = module.runtime.byo_key_encryption_keys_previous_secret_id == null
    error_message = "With no retired BYO keys module.runtime must create no retired BYO secret."
  }
}

run "saas_has_no_byo_keyring" {
  command = plan
  variables {
    ai_mode                          = "saas"
    byo_ai_providers                 = []
    ai_engine_default                = "azure-openai"
    foundry_location                 = "swedencentral"
    foundry_allow_cross_region       = true
    foundry_chat_model_name          = "gpt-4o-mini"
    foundry_chat_model_version       = "2024-07-18"
    byo_key_encryption_keys_previous = var.fixture_byo_retired
  }
  assert {
    condition     = length(local.byo_keyring_secret_env_vars) == 0 && length(local.byo_keyring_env_vars) == 0 && length(local.byo_keyring_kv_secrets) == 0
    error_message = "In saas the BYO keyring must add nothing, so a saas plan is unchanged."
  }
  assert {
    condition     = module.runtime.byo_key_encryption_key_secret_id == null && module.runtime.byo_key_encryption_keys_previous_secret_id == null
    error_message = "In saas module.runtime must create no BYO Key Vault secret."
  }
  assert {
    condition     = length([for n in concat(module.compute.api_env_names, module.compute.web_env_names) : n if startswith(n, "CNA_BYO_KEY")]) == 0
    error_message = "In saas neither app may get a BYO keyring environment variable."
  }
  assert {
    condition     = !contains(module.compute.api_secret_names, "credential-encryption-key") && !contains(module.compute.api_secret_names, "credential-encryption-keys-previous")
    error_message = "Since AZURE #199 cna-api carries no cloud keyring Key Vault reference in saas either; it never read one."
  }
}

# AZURE #188 review: the second apply dropped the cloud keyring references.
# Since AZURE #199 they are never on cna-api; the switch changes nothing.
run "byo_api_retired_cloud_secrets_leave_api" {
  command = plan
  variables {
    credential_encryption_keys_previous = var.fixture_retired_a
    api_cloud_keyring_secrets_retired   = true
  }
  assert {
    condition     = !contains(module.compute.api_secret_names, "credential-encryption-key") && !contains(module.compute.api_secret_names, "credential-encryption-keys-previous")
    error_message = "cna-api must carry no cloud keyring Key Vault reference, with or without api_cloud_keyring_secrets_retired."
  }
  assert {
    condition     = contains(module.compute.web_secret_names, "credential-encryption-key") && contains(module.compute.web_secret_names, "credential-encryption-keys-previous")
    error_message = "Retiring cna-api's cloud references must not touch cna-web."
  }
}

# api_cloud_keyring_secrets_retired has no effect since AZURE #199.
run "saas_ignores_api_cloud_keyring_secrets_retired" {
  command = plan
  variables {
    ai_mode                           = "saas"
    byo_ai_providers                  = []
    ai_engine_default                 = "azure-openai"
    foundry_location                  = "swedencentral"
    foundry_allow_cross_region        = true
    foundry_chat_model_name           = "gpt-4o-mini"
    foundry_chat_model_version        = "2024-07-18"
    api_cloud_keyring_secrets_retired = true
  }
  assert {
    condition     = !contains(module.compute.api_secret_names, "credential-encryption-key") && contains(module.compute.web_secret_names, "credential-encryption-key")
    error_message = "In saas cna-api carries no cloud keyring reference and cna-web keeps its own, whatever api_cloud_keyring_secrets_retired says."
  }
}

# AZURE #188 review: invalid BYO values never fail a saas plan.
run "saas_does_not_validate_byo_values" {
  command = plan
  variables {
    ai_mode                          = "saas"
    byo_ai_providers                 = []
    ai_engine_default                = "azure-openai"
    foundry_location                 = "swedencentral"
    foundry_allow_cross_region       = true
    foundry_chat_model_name          = "gpt-4o-mini"
    foundry_chat_model_version       = "2024-07-18"
    byo_key_encryption_key           = var.fixture_current
    byo_key_encryption_keys_previous = "not-a-key,not-a-key"
  }
  assert {
    condition     = length(local.byo_keyring_kv_secrets) == 0
    error_message = "In saas the BYO values are ignored."
  }
}

# Detach before delete (AZURE #188 review): the env var goes, the secret stays.
run "byo_previous_detach_keeps_the_secret" {
  command = plan
  override_module {
    target = module.identity
    outputs = {
      managed_identity_id           = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-cna"
      managed_identity_client_id    = "55555555-5555-4555-8555-555555555555"
      managed_identity_principal_id = "44444444-4444-4444-8444-444444444444"
      key_vault_id                  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
      key_vault_name                = "clienttestvault"
      key_vault_uri                 = "https://clienttestvault.vault.azure.net/"
    }
  }
  override_data {
    target = module.runtime.data.azapi_resource_list.credential_key_expiry
    values = {
      output = {
        current            = 946684800
        current_exists     = true
        byo_current_exists = true
      }
    }
  }
  override_data {
    target = module.runtime.data.azurerm_key_vault_secret.byo_key_encryption_key_live
    values = {
      value           = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDM="
      expiration_date = "2030-01-01T00:00:00Z"
    }
  }
  variables {
    byo_key_encryption_keys_previous = var.fixture_byo_retired
    byo_keyring_previous_detached    = true
  }
  assert {
    condition     = !contains(module.compute.web_env_names, "CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS") && !contains(module.compute.api_env_names, "CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS")
    error_message = "A detached retired BYO list must leave both templates."
  }
  assert {
    condition     = contains(module.compute.web_secret_names, "byo-key-encryption-keys-previous") && contains(module.compute.api_secret_names, "byo-key-encryption-keys-previous")
    error_message = "A detached retired BYO list keeps its Key Vault and app secrets until a later apply clears it."
  }
}

run "byo_api_requires_the_byo_key" {
  command = plan
  variables {
    byo_key_encryption_key = ""
  }
  expect_failures = [var.byo_key_encryption_key]
}

run "byo_key_equal_to_the_cloud_key_is_rejected" {
  command = plan
  variables {
    byo_key_encryption_key = var.fixture_current
  }
  expect_failures = [var.byo_key_encryption_key]
}

run "byo_key_equal_to_a_retired_cloud_key_is_rejected" {
  command = plan
  variables {
    credential_encryption_keys_previous = var.fixture_retired_a
    byo_key_encryption_key              = var.fixture_retired_a
  }
  expect_failures = [var.byo_key_encryption_key]
}

run "retired_byo_key_shared_with_the_cloud_ring_is_rejected" {
  command = plan
  variables {
    byo_key_encryption_keys_previous = var.fixture_current
  }
  expect_failures = [var.byo_key_encryption_keys_previous]
}

run "current_byo_key_in_retired_byo_keys_is_rejected" {
  command = plan
  variables {
    byo_key_encryption_keys_previous = var.fixture_byo_current
  }
  expect_failures = [var.byo_key_encryption_keys_previous]
}

run "malformed_byo_key_is_rejected" {
  command = plan
  variables {
    byo_key_encryption_key = "not-a-key"
  }
  expect_failures = [var.byo_key_encryption_key]
}

# module.runtime repeats the disjointness rule at the module boundary.
run "runtime_refuses_overlapping_keyrings" {
  command = plan
  module {
    source = "../../../modules/runtime"
  }
  variables {
    resource_group_name           = "rg-cna-dev-weu"
    storage_account_id            = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
    key_vault_id                  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
    managed_identity_principal_id = "44444444-4444-4444-8444-444444444444"
    database_url                  = var.fixture_value
    nextauth_secret               = var.fixture_value
    entra_client_secret           = var.fixture_value
    api_token                     = var.fixture_value
    byo_keyring_enabled           = true
    byo_key_encryption_key        = var.fixture_current
  }
  expect_failures = [azurerm_key_vault_secret.byo_key_encryption_key]
}

run "runtime_byo_rotation_keeps_the_outgoing_key_as_retired" {
  command = plan
  override_data {
    target = data.azapi_resource_list.credential_key_expiry
    values = {
      output = {
        current            = 946684800
        current_exists     = true
        byo_current_exists = true
      }
    }
  }
  override_data {
    target = data.azurerm_key_vault_secret.credential_encryption_key_live
    values = {
      value           = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
      expiration_date = "2030-01-01T00:00:00Z"
    }
  }
  override_data {
    target = data.azurerm_key_vault_secret.byo_key_encryption_key_live
    values = {
      value           = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDQ="
      expiration_date = "2030-01-01T00:00:00Z"
    }
  }
  module {
    source = "../../../modules/runtime"
  }
  variables {
    resource_group_name              = "rg-cna-dev-weu"
    storage_account_id               = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
    key_vault_id                     = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
    managed_identity_principal_id    = "44444444-4444-4444-8444-444444444444"
    database_url                     = var.fixture_value
    nextauth_secret                  = var.fixture_value
    entra_client_secret              = var.fixture_value
    api_token                        = var.fixture_value
    byo_key_encryption_key           = var.fixture_byo_current
    byo_keyring_enabled              = true
    byo_key_encryption_keys_previous = var.fixture_byo_retired
  }
  assert {
    condition     = length(azurerm_key_vault_secret.byo_key_encryption_key) == 1 && azurerm_key_vault_secret.byo_key_encryption_keys_previous[0].name == "cna-byo-key-encryption-keys-previous"
    error_message = "A BYO rotation that keeps the outgoing key as retired must plan both BYO secrets."
  }
}

run "runtime_byo_refuses_dropping_an_unretained_live_key" {
  command = plan
  override_data {
    target = data.azapi_resource_list.credential_key_expiry
    values = {
      output = {
        current            = 946684800
        current_exists     = true
        byo_current_exists = true
      }
    }
  }
  override_data {
    target = data.azurerm_key_vault_secret.byo_key_encryption_key_live
    values = {
      value           = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDU="
      expiration_date = "2030-01-01T00:00:00Z"
    }
  }
  module {
    source = "../../../modules/runtime"
  }
  variables {
    resource_group_name              = "rg-cna-dev-weu"
    storage_account_id               = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
    key_vault_id                     = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
    managed_identity_principal_id    = "44444444-4444-4444-8444-444444444444"
    database_url                     = var.fixture_value
    nextauth_secret                  = var.fixture_value
    entra_client_secret              = var.fixture_value
    api_token                        = var.fixture_value
    byo_key_encryption_key           = var.fixture_byo_current
    byo_keyring_enabled              = true
    byo_key_encryption_keys_previous = var.fixture_byo_retired
  }
  expect_failures = [azurerm_key_vault_secret.byo_key_encryption_key]
}

# AZURE #188 review: entering byo-api on an existing vault with retired BYO
# keys already set must not read cna-byo-key-encryption-key before this apply
# creates it. The live read's count is plan-known; the listing saying the
# secret is absent fails its precondition with the runbook message instead.
run "runtime_byo_live_read_refused_while_the_secret_is_absent" {
  command = plan
  override_data {
    target = data.azapi_resource_list.credential_key_expiry
    values = {
      output = {
        current            = 946684800
        current_exists     = true
        byo_current_exists = false
      }
    }
  }
  override_data {
    target = data.azurerm_key_vault_secret.byo_key_encryption_key_live
    values = {
      value           = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDU="
      expiration_date = "2030-01-01T00:00:00Z"
    }
  }
  module {
    source = "../../../modules/runtime"
  }
  variables {
    resource_group_name              = "rg-cna-dev-weu"
    storage_account_id               = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
    key_vault_id                     = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
    managed_identity_principal_id    = "44444444-4444-4444-8444-444444444444"
    database_url                     = var.fixture_value
    nextauth_secret                  = var.fixture_value
    entra_client_secret              = var.fixture_value
    api_token                        = var.fixture_value
    byo_keyring_enabled              = true
    byo_key_encryption_keys_previous = var.fixture_byo_retired
  }
  expect_failures = [data.azurerm_key_vault_secret.byo_key_encryption_key_live]
}

run "detached_previous_key_is_retained_without_app_references" {
  command = plan
  variables {
    credential_encryption_keys_previous  = var.fixture_retired_a
    credential_keyring_previous_detached = true
  }
  assert {
    condition     = !contains(module.compute.web_env_names, "CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS")
    error_message = "The staged detach must remove the previous-key reference from the web template."
  }
  assert {
    condition     = contains(module.compute.web_secret_names, "credential-encryption-keys-previous")
    error_message = "The staged detach must retain the previous-key Key Vault secret."
  }
  assert {
    condition     = !contains(module.compute.api_env_names, "CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS") && !contains(module.compute.api_env_names, "CREDENTIAL_ENCRYPTION_KEY")
    error_message = "In byo-api mode cna-api is not a cloud keyring consumer (Core #346): no cloud keyring env var."
  }
  assert {
    condition     = contains(module.compute.web_env_names, "CNA_CREDENTIAL_KEYRING_DETACHED_ROLLOUT_ID") && !contains(module.compute.api_env_names, "CNA_CREDENTIAL_KEYRING_DETACHED_ROLLOUT_ID")
    error_message = "Only cna-web, the one cloud keyring consumer, identifies the detached rollout."
  }
}

run "saas_api_is_not_a_detached_keyring_consumer" {
  command = plan
  variables {
    ai_mode                              = "saas"
    byo_ai_providers                     = []
    ai_engine_default                    = "azure-openai"
    foundry_location                     = "swedencentral"
    foundry_allow_cross_region           = true
    foundry_chat_model_name              = "gpt-4o-mini"
    foundry_chat_model_version           = "2024-07-18"
    credential_encryption_keys_previous  = var.fixture_retired_a
    credential_keyring_previous_detached = true
  }
  assert {
    condition     = contains(module.compute.web_env_names, "CNA_CREDENTIAL_KEYRING_DETACHED_ROLLOUT_ID") && !contains(module.compute.api_env_names, "CNA_CREDENTIAL_KEYRING_DETACHED_ROLLOUT_ID")
    error_message = "Only the web app receives the detached rollout ID in SaaS mode."
  }
}

run "deleting_the_previous_secret_keeps_the_rollout_in_consumer_templates" {
  command = plan
  variables {
    credential_keyring_previous_detached = true
  }
  assert {
    condition     = contains(module.compute.web_env_names, "CNA_CREDENTIAL_KEYRING_DETACHED_ROLLOUT_ID") && !contains(module.compute.api_env_names, "CNA_CREDENTIAL_KEYRING_DETACHED_ROLLOUT_ID")
    error_message = "The rollout ID must stay in the web template after the previous secret is cleared; cna-api, which reads only the BYO keyring, never carries it."
  }
  assert {
    condition     = !contains(module.compute.web_secret_names, "credential-encryption-keys-previous") && !contains(module.compute.api_secret_names, "credential-encryption-keys-previous")
    error_message = "The retained rollout marker must not keep the previous secret configured."
  }
}

# AZURE #32 / core #305: web and api must carry the same AI mode contract, or
# each tier withdraws the other's BYO data-egress acknowledgement on startup.
run "ai_mode_contract_is_identical_on_web_and_api" {
  command = plan
  assert {
    condition = length(setintersection(
      keys(local.ai_mode_env_vars),
      setunion(keys(local.azure_ai_env_vars), keys(local.image_update_env_vars), keys(local.credential_keyring_env_vars), keys(local.byo_keyring_env_vars)),
    )) == 0 && contains(keys(local.ai_mode_env_vars), "CNA_BYO_AI_PROVIDERS")
    error_message = "No map merged beside local.ai_mode_env_vars may redefine CNA_AI_MODE, CNA_BYO_AI_PROVIDERS or the rest of the mode contract; web and api must see it unchanged (scripts/ci/test_ai_mode_contract_parity.py pins the merges)."
  }
}

# AZURE #160 / CORE #318: the BYO consent epoch. Order alone must not change it,
# and it must reach both tiers through the one mode-contract map.
run "ai_config_epoch_triggers_are_normalised" {
  command = plan
  variables {
    byo_ai_providers = ["openai", "anthropic"]
  }
  assert {
    condition     = jsonencode(terraform_data.ai_config_epoch.triggers_replace) == jsonencode({ mode = "byo-api", providers = ["anthropic", "openai"] })
    error_message = "The epoch triggers must be the mode and the sorted provider set, so reordering providers keeps the epoch."
  }
  assert {
    condition     = contains(keys(local.ai_mode_env_vars), "CNA_AI_CONFIG_EPOCH")
    error_message = "CNA_AI_CONFIG_EPOCH must travel in local.ai_mode_env_vars, which web and api both merge."
  }
}

run "ai_config_epoch_triggers_ignore_providers_in_saas" {
  command = plan
  variables {
    ai_mode                    = "saas"
    byo_ai_providers           = []
    ai_engine_default          = "azure-openai"
    foundry_location           = "swedencentral"
    foundry_allow_cross_region = true
    foundry_chat_model_name    = "gpt-4o-mini"
    foundry_chat_model_version = "2024-07-18"
  }
  assert {
    condition     = jsonencode(terraform_data.ai_config_epoch.triggers_replace) == jsonencode({ mode = "saas", providers = [] })
    error_message = "In saas the epoch must depend on the mode only."
  }
}
