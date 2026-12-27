# Dedicated cna-api identity (AZURE #199). Offline: every provider is mocked,
# nothing here reaches Azure, and a mocked plan says nothing about how fast
# Azure propagates a role assignment. What it does prove: cna-api runs as, pulls
# as and resolves every Key Vault reference with its own identity; that
# identity's only Key Vault grants are one per secret cna-api references, never
# the vault and never a cloud credential keyring secret; and cna-web keeps the
# shared identity.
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


variables {
  fixture_value               = "Pg1-synthetic-test-only-synthetic-test-only"
  fixture_vault_id            = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/clienttestvault"
  fixture_shared_identity_id  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-cna"
  fixture_shared_client_id    = "55555555-5555-4555-8555-555555555555"
  fixture_api_identity_id     = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.ManagedIdentity/userAssignedIdentities/cna-dev-weu-id-api"
  fixture_api_client_id       = "77777777-7777-4777-8777-777777777777"
  fixture_api_principal_id    = "88888888-8888-4888-8888-888888888888"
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
  fixture_expiration          = "2030-01-01T00:00:00Z"
  secret_expiration_date      = var.fixture_expiration
  # Synthetic keys: base64 of 32 ASCII digits, none is key material.
  fixture_current                     = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
  credential_encryption_key           = var.fixture_current
  credential_encryption_keys_previous = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDE="
  byo_key_encryption_key              = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDM="
  ai_mode                             = "byo-api"
  enable_byo_api                      = true
  byo_ai_providers                    = ["openai"]
  ai_engine_default                   = "openai"
}

# Known identity and vault IDs, so the plan can compare them.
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
# An existing vault that already holds the current keys, so the live reads
# find them unchanged.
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
override_resource {
  target          = module.runtime.azurerm_user_assigned_identity.api
  override_during = plan
  values = {
    id           = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.ManagedIdentity/userAssignedIdentities/cna-dev-weu-id-api"
    client_id    = "77777777-7777-4777-8777-777777777777"
    principal_id = "88888888-8888-4888-8888-888888888888"
  }
}

override_resource {
  target          = module.storage.azurerm_storage_account.this
  override_during = plan
  values = {
    id = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
  }
}
run "api_runs_as_its_own_identity" {
  command = plan
  assert {
    condition     = module.compute.api_user_assigned_identity_ids == toset([var.fixture_api_identity_id]) && !contains(module.compute.api_user_assigned_identity_ids, var.fixture_shared_identity_id)
    error_message = "cna-api must attach its own user-assigned identity, and not the shared one."
  }
  assert {
    condition     = length(module.compute.api_key_vault_secret_identities) > 0 && alltrue([for identity in values(module.compute.api_key_vault_secret_identities) : identity == var.fixture_api_identity_id])
    error_message = "cna-api must resolve every Key Vault reference with its own identity."
  }
  assert {
    condition     = module.compute.api_azure_client_id == var.fixture_api_client_id
    error_message = "cna-api's AZURE_CLIENT_ID must pin DefaultAzureCredential to its own identity."
  }
  assert {
    condition     = output.api_identity_id == var.fixture_api_identity_id && output.api_identity_client_id == var.fixture_api_client_id
    error_message = "The root must export cna-api's own identity, which 210's Foundry probe runs as."
  }
}

run "web_keeps_the_shared_identity" {
  command = plan
  assert {
    condition     = module.compute.web_user_assigned_identity_ids == toset([var.fixture_shared_identity_id])
    error_message = "cna-web must keep the shared user-assigned identity."
  }
  assert {
    condition     = length(module.compute.web_key_vault_secret_identities) > 0 && alltrue([for identity in values(module.compute.web_key_vault_secret_identities) : identity == var.fixture_shared_identity_id])
    error_message = "cna-web must keep resolving its Key Vault references with the shared identity."
  }
  assert {
    condition     = module.compute.web_azure_client_id == var.fixture_shared_client_id
    error_message = "cna-web's AZURE_CLIENT_ID must stay the shared identity."
  }
}

run "api_holds_one_grant_per_referenced_secret" {
  command = plan
  assert {
    condition     = sort(keys(module.runtime.api_key_vault_secret_scopes)) == sort(keys(module.compute.api_key_vault_secret_identities))
    error_message = "The api identity must hold exactly one per-secret grant for each Key Vault secret cna-api references, and no other."
  }
  assert {
    condition     = alltrue([for scope in values(module.runtime.api_key_vault_secret_scopes) : startswith(scope, "${var.fixture_vault_id}/secrets/cna-")])
    error_message = "Every api Key Vault grant must be scoped to one secret in the workload vault."
  }
}

run "api_identity_cannot_read_the_vault_or_the_cloud_keyring" {
  command = plan
  assert {
    condition     = length(module.runtime.api_identity_role_assignment_scopes) > 0 && !contains(module.runtime.api_identity_role_assignment_scopes, var.fixture_vault_id)
    error_message = "No role assignment for the api identity may be scoped to the Key Vault."
  }
  assert {
    condition = alltrue([
      for scope in module.runtime.api_identity_role_assignment_scopes :
      !endswith(scope, "/secrets/cna-credential-encryption-key") && !endswith(scope, "/secrets/cna-credential-encryption-keys-previous")
    ])
    error_message = "No role assignment for the api identity may be scoped to a cloud credential keyring secret."
  }
  assert {
    condition     = !contains(module.compute.api_secret_names, "credential-encryption-key") && !contains(module.compute.api_secret_names, "credential-encryption-keys-previous")
    error_message = "cna-api must not reference a cloud credential keyring secret it holds no grant on."
  }
}

run "saas_api_identity_is_scoped_the_same_way" {
  command = plan
  override_resource {
    target          = module.ai[0].azurerm_cognitive_account.foundry
    override_during = plan
    values = {
      id = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu-ai/providers/Microsoft.CognitiveServices/accounts/foundry"
    }
  }
  variables {
    ai_mode                    = "saas"
    enable_byo_api             = false
    byo_ai_providers           = []
    ai_engine_default          = "azure-openai"
    foundry_location           = "swedencentral"
    foundry_allow_cross_region = true
    foundry_chat_model_name    = "gpt-4o-mini"
    foundry_chat_model_version = "2024-07-18"
  }
  assert {
    condition     = module.compute.api_user_assigned_identity_ids == toset([var.fixture_api_identity_id]) && module.compute.web_user_assigned_identity_ids == toset([var.fixture_shared_identity_id])
    error_message = "In saas too cna-api runs as its own identity and cna-web as the shared one."
  }
  assert {
    condition     = sort(keys(module.runtime.api_key_vault_secret_scopes)) == sort(keys(module.compute.api_key_vault_secret_identities))
    error_message = "In saas the api identity holds exactly one grant per referenced secret."
  }
  assert {
    condition = alltrue([
      for scope in module.runtime.api_identity_role_assignment_scopes :
      scope != var.fixture_vault_id && !endswith(scope, "/secrets/cna-credential-encryption-key") && !endswith(scope, "/secrets/cna-credential-encryption-keys-previous")
    ])
    error_message = "In saas no api identity grant may be the vault or a cloud credential keyring secret."
  }
  assert {
    condition     = contains(module.runtime.api_identity_role_assignment_scopes, "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu-ai/providers/Microsoft.CognitiveServices/accounts/foundry")
    error_message = "In saas the api identity needs Cognitive Services User on the Foundry account, which its AZURE_CLIENT_ID now selects."
  }
}

# The module boundary refuses a cloud keyring reference outright.
run "runtime_refuses_a_cloud_keyring_reference_for_the_api" {
  command = plan
  # The vault already holds the current key.
  override_data {
    target = data.azurerm_key_vault_secret.credential_encryption_key_live
    values = {
      value           = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
      expiration_date = "2030-01-01T00:00:00Z"
    }
  }
  variables {
    api_key_vault_secret_refs     = ["database-url", "credential-encryption-key"]
    resource_group_name           = "rg-cna-dev-weu"
    location                      = "westeurope"
    api_identity_name             = "cna-dev-weu-id-api"
    storage_account_id            = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/clientteststorage"
    key_vault_id                  = var.fixture_vault_id
    managed_identity_principal_id = "44444444-4444-4444-8444-444444444444"
    database_url                  = var.fixture_value
    nextauth_secret               = var.fixture_value
    entra_client_secret           = var.fixture_value
    api_token                     = var.fixture_value
  }
  module {
    source = "../../../modules/runtime"
  }
  expect_failures = [var.api_key_vault_secret_refs]
}
