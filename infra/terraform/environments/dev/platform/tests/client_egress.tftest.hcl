mock_provider "azurerm" {
  mock_data "azurerm_network_watcher" {
    defaults = {
      id = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/NetworkWatcherRG/providers/Microsoft.Network/networkWatchers/NetworkWatcher_westeurope"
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
mock_provider "azapi" {}
mock_provider "time" {}

variables {
  tenant_id          = "11111111-1111-4111-8111-111111111111"
  location           = "westeurope"
  region_short       = "weu"
  fixture_value      = "synthetic-test-only"
  fixture_expiration = "2030-01-01T00:00:00Z"
  fixture_hash       = "pbkdf2$sha256$210000$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
  fixture_name       = "cna-local-admin-password"
}

run "malformed_tenant_uuid_rejected" {
  command = plan
  variables {
    tenant_id = "------------------------------------"
  }
  expect_failures = [var.tenant_id]
}

run "zero_tenant_uuid_rejected" {
  command = plan
  variables {
    tenant_id = "00000000-0000-0000-0000-000000000000"
  }
  expect_failures = [var.tenant_id]
}

run "saas_closes_public_byo_egress" {
  command = plan
  variables {
    ai_mode          = "saas"
    byo_ai_providers = ["anthropic", "openai"]
  }
  assert {
    condition     = length(local.byo_ai_provider_fqdns) == 0
    error_message = "saas must not open public BYO provider endpoints."
  }
  assert {
    condition     = azurerm_firewall.egress.sku_tier == "Standard" && azurerm_firewall_policy.egress.sku == "Standard"
    error_message = "A fresh platform should default both egress resources to Standard."
  }
}

run "explicit_premium_matches_policy" {
  command = plan
  variables {
    firewall_sku_tier = "Premium"
  }
  assert {
    condition     = azurerm_firewall.egress.sku_tier == "Premium" && azurerm_firewall_policy.egress.sku == "Premium"
    error_message = "An existing Premium install should be able to retain both tiers."
  }
}

run "invalid_firewall_tier_rejected" {
  command = plan
  variables {
    firewall_sku_tier = "Basic"
  }
  expect_failures = [var.firewall_sku_tier]
}

run "openai_only_uses_exact_host_and_https" {
  command = plan
  variables {
    ai_mode          = "byo-api"
    enable_byo_api   = true
    byo_ai_providers = ["openai"]
  }
  assert {
    condition     = join(",", local.byo_ai_provider_fqdns) == "api.openai.com,learn.microsoft.com"
    error_message = "Selecting OpenAI must not also allow Anthropic or a wildcard."
  }
  assert {
    condition = length([
      for collection in azurerm_firewall_policy_rule_collection_group.egress.application_rule_collection :
      collection if collection.name == "allow-approved-byo-ai"
      ]) == 1 && alltrue([
      for collection in azurerm_firewall_policy_rule_collection_group.egress.application_rule_collection :
      alltrue([for rule in collection.rule : alltrue([for protocol in rule.protocols : protocol.type == "Https" && protocol.port == 443])])
      if collection.name == "allow-approved-byo-ai"
    ])
    error_message = "Approved BYO egress must have a dedicated HTTPS-only collection."
  }
  assert {
    condition     = !contains(local.firewall_application_rule_fqdns, "api.openai.com")
    error_message = "BYO must never inherit the baseline HTTP rule."
  }
}

run "both_approved_providers" {
  command = plan
  variables {
    ai_mode          = "byo-api"
    enable_byo_api   = true
    byo_ai_providers = ["openai", "anthropic"]
  }
  assert {
    condition     = join(",", local.byo_ai_provider_fqdns) == "api.anthropic.com,api.openai.com,learn.microsoft.com"
    error_message = "Both approved providers must map to exact deterministic FQDNs."
  }
}

run "byo_without_approval_is_rejected" {
  command = plan
  variables {
    ai_mode          = "byo-api"
    enable_byo_api   = true
    byo_ai_providers = []
  }
  expect_failures = [var.byo_ai_providers]
}

run "placeholder_tenant_is_rejected" {
  command = plan
  variables {
    tenant_id = "00000000-0000-0000-0000-000000000000"
  }
  expect_failures = [var.tenant_id]
}

run "break_glass_hash_is_optional" {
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
    credential_encryption_key     = var.fixture_value
    api_token                     = var.fixture_value
    secret_expiration_date        = var.fixture_expiration
    api_identity_name             = "cna-dev-weu-id-api"
    api_key_vault_secret_refs     = ["database-url", "api-token"]
  }
  assert {
    condition     = length(azurerm_key_vault_secret.local_admin_password) == 0 && output.local_admin_password_secret_name == null
    error_message = "An unset hash must provision no break-glass secret."
  }
}

run "sensitive_break_glass_hash_can_be_configured" {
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
    credential_encryption_key     = var.fixture_value
    api_token                     = var.fixture_value
    secret_expiration_date        = var.fixture_expiration
    local_admin_password          = var.fixture_hash
    api_identity_name             = "cna-dev-weu-id-api"
    api_key_vault_secret_refs     = ["database-url", "api-token", "local-admin-password"]
  }
  assert {
    condition     = length(azurerm_key_vault_secret.local_admin_password) == 1 && output.local_admin_password_secret_name == var.fixture_name
    error_message = "A configured sensitive hash must plan without leaking its value or producing a sensitive count."
  }
}

run "runtime_reads_while_deployer_writes_secrets" {
  command = plan
  module {
    source = "../../../modules/identity"
  }
  variables {
    resource_group_name = "rg-cna-dev-weu"
    location            = "westeurope"
    name_prefix         = "cna-dev-weu"
    tenant_id           = "11111111-1111-4111-8111-111111111111"
    bootstrap_ip_rules  = ["192.0.2.10"]
  }
  assert {
    condition     = azurerm_role_assignment.managed_identity_key_vault_secrets_user.role_definition_name == "Key Vault Secrets User" && azurerm_role_assignment.terraform_key_vault_officer.principal_id == "44444444-4444-4444-8444-444444444444"
    error_message = "Runtime must use the read-only secret role; the deploy principal owns secret writing."
  }
  assert {
    condition     = azurerm_key_vault.this.network_acls[0].default_action == "Deny" && contains(azurerm_key_vault.this.network_acls[0].ip_rules, "192.0.2.10")
    error_message = "New vaults need the tracked bootstrap runner rule while retaining default-deny."
  }
}

# AZURE #116 / core #183: the diagram editor is a static bundle inside the web
# image, served at /drawio, so the appliance needs no egress to the public
# draw.io / diagrams.net service -- including from a private subnet with no
# NAT path. Nothing here ever allowed it; this keeps it that way, with the
# widest egress this root can produce (both BYO providers approved).
run "no_public_drawio_egress" {
  command = plan
  variables {
    ai_mode          = "byo-api"
    enable_byo_api   = true
    byo_ai_providers = ["anthropic", "openai"]
  }
  assert {
    condition = length(flatten([
      for collection in azurerm_firewall_policy_rule_collection_group.egress.application_rule_collection : [
        for rule in collection.rule : rule.destination_fqdns
      ]
    ])) > 0
    error_message = "The egress firewall must declare application rules, or this check reads nothing."
  }
  assert {
    condition = length([
      for fqdn in flatten([
        [
          for collection in azurerm_firewall_policy_rule_collection_group.egress.application_rule_collection : [
            for rule in collection.rule : rule.destination_fqdns == null ? [] : rule.destination_fqdns
          ]
        ],
        [
          for collection in azurerm_firewall_policy_rule_collection_group.egress.network_rule_collection : [
            for rule in collection.rule : rule.destination_fqdns == null ? [] : rule.destination_fqdns
          ]
        ],
      ]) : fqdn if length(regexall("diagrams\\.net|draw\\.io|jgraph|^\\*(\\.[a-z]+)?$", lower(fqdn))) > 0
    ]) == 0
    error_message = "The draw.io editor is self-hosted in the web image (core #183); no application or network rule may name diagrams.net, draw.io or jgraph, or allow a bare or top-level-domain wildcard that would reach them."
  }
}

run "byo_without_the_r021_flag_is_rejected" {
  command = plan
  variables {
    ai_mode          = "byo-api"
    byo_ai_providers = ["openai"]
  }
  expect_failures = [var.enable_byo_api]
}

# Catalog v2 (AZURE #134). The Container Apps egress is routed through this
# root's firewall, so an ACR pull is denied unless the login server -- and the
# data endpoint the layers come from -- are in the baseline application rule.
# Offline: a mocked plan proves what the rule names, not that the vendor
# registry answers.
run "docker_hub_mode_opens_no_registry" {
  command = plan
  variables {
    image_registry_data_endpoints = "cnavendor.westeurope.data.azurecr.io"
  }
  assert {
    condition     = tolist(local.firewall_application_rule_fqdns) == tolist(local.firewall_application_rule_base_fqdns)
    error_message = "With no image_repository the baseline rule must be exactly what it was; data endpoints alone open nothing."
  }
  assert {
    condition = length([
      for fqdn in flatten([
        for collection in azurerm_firewall_policy_rule_collection_group.egress.application_rule_collection : [
          for rule in collection.rule : rule.destination_fqdns
        ]
      ]) : fqdn if endswith(fqdn, ".azurecr.io")
    ]) == 0
    error_message = "Docker Hub mode must not open any ACR host."
  }
}

run "acr_mode_opens_the_login_server_and_its_data_endpoints" {
  command = plan
  variables {
    image_repository              = "cnavendor-abc123.azurecr.io/vendor/cna"
    image_registry_data_endpoints = "cnavendor-abc123.westeurope.data.azurecr.io, cnavendor-abc123.northeurope.data.azurecr.io"
  }
  assert {
    condition = alltrue([
      for fqdn in ["cnavendor-abc123.azurecr.io", "cnavendor-abc123.westeurope.data.azurecr.io", "cnavendor-abc123.northeurope.data.azurecr.io", "registry-1.docker.io"] :
      contains(flatten([
        for collection in azurerm_firewall_policy_rule_collection_group.egress.application_rule_collection : [
          for rule in collection.rule : rule.destination_fqdns
        ] if collection.name == "allow-web-outbound-baseline"
      ]), fqdn)
    ])
    error_message = "The Container Apps egress rule must allow the ACR login server and every named data endpoint, and keep Docker Hub."
  }
  assert {
    condition     = !contains(local.firewall_application_rule_fqdns, "*.blob.core.windows.net") && !contains(local.firewall_application_rule_fqdns, "*.azurecr.io")
    error_message = "ACR egress must name the registry's own hosts, never a storage or registry wildcard."
  }
}

run "acr_without_data_endpoints_opens_only_the_login_server" {
  command = plan
  variables {
    image_repository = "cnavendor.azurecr.io/cna"
  }
  assert {
    condition     = tolist(local.firewall_application_rule_fqdns) == tolist(concat(local.firewall_application_rule_base_fqdns, ["cnavendor.azurecr.io"]))
    error_message = "With no data endpoints only the login server may be added."
  }
}

run "an_ecr_repository_is_refused_by_the_platform" {
  command = plan
  variables {
    image_repository = "123456789012.dkr.ecr.eu-west-1.amazonaws.com/cna"
  }
  expect_failures = [var.image_repository]
}

run "a_data_endpoint_of_another_registry_is_refused" {
  command = plan
  variables {
    image_repository              = "cnavendor.azurecr.io/cna"
    image_registry_data_endpoints = "someoneelse.westeurope.data.azurecr.io"
  }
  expect_failures = [var.image_registry_data_endpoints]
}

run "a_storage_wildcard_is_not_a_data_endpoint" {
  command = plan
  variables {
    image_repository              = "cnavendor.azurecr.io/cna"
    image_registry_data_endpoints = "*.blob.core.windows.net"
  }
  expect_failures = [var.image_registry_data_endpoints]
}
