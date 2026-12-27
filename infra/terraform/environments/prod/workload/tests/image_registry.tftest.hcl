# Image registry, catalog v2 (AZURE #134, core #355). The prod root's copy of
# the dev root's test, so a prod-only regression cannot hide behind it. Offline: every provider
# is mocked, nothing here reaches Azure or a registry, and a mocked plan says
# nothing about whether the vendor ACR will actually serve the pull. What it
# does prove: with no ACR configured the apps pull from Docker Hub exactly as
# before; with one configured they pull the same tag and digest from it as the
# shared user-assigned identity, never with the Docker Hub token; a reference
# that is not an ACR repository is refused; and AcrPull is granted only when
# the owner supplies a scope.
mock_provider "azurerm" {
  mock_data "azurerm_client_config" {
    defaults = {
      tenant_id       = "11111111-1111-4111-8111-111111111111"
      subscription_id = "22222222-2222-4222-8222-222222222222"
      client_id       = "33333333-3333-4333-8333-333333333333"
      object_id       = "44444444-4444-4444-8444-444444444444"
    }
  }
  mock_resource "azurerm_key_vault" {
    defaults = {
      id = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-prod-weu/providers/Microsoft.KeyVault/vaults/kv"
    }
  }
  mock_resource "azurerm_user_assigned_identity" {
    defaults = {
      id           = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-prod-weu/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai"
      principal_id = "66666666-6666-4666-8666-666666666666"
    }
  }
}
mock_provider "time" {}

variables {
  # Synthetic, not a credential (same convention as credential_keyring).
  fixture_value                   = "Pg1-synthetic-test-only-synthetic-test-only"
  api_image                       = "docker.io/upstream/cna:api-sha-0000000@sha256:0000000000000000000000000000000000000000000000000000000000000000"
  web_image                       = "docker.io/upstream/cna:web-sha-0000000@sha256:1111111111111111111111111111111111111111111111111111111111111111"
  resource_group_name             = "rg-cna-prod-weu"
  location                        = "westeurope"
  name_prefix                     = "cna-prod-weu"
  tenant_id                       = "11111111-1111-4111-8111-111111111111"
  container_registry_server       = "docker.io"
  container_registry_username     = "upstream"
  container_registry_password     = var.fixture_value
  log_analytics_workspace_id      = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-prod-weu/providers/Microsoft.OperationalInsights/workspaces/law"
  infrastructure_subnet_id        = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-prod-weu/providers/Microsoft.Network/virtualNetworks/vnet/subnets/cae"
  key_vault_reference_identity_id = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-prod-weu/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai"
  container_app_environment_workload_profiles = [{
    name                  = "Consumption"
    workload_profile_type = "Consumption"
  }]
}

run "docker_hub_mode_is_unchanged" {
  command = plan
  module {
    source = "../../../modules/compute"
  }
  assert {
    condition     = azurerm_container_app.api.template[0].container[0].image == var.api_image && azurerm_container_app.web.template[0].container[0].image == var.web_image
    error_message = "With no image_repository the apps must run the canonical docker.io references."
  }
  assert {
    condition = alltrue([
      for r in concat([azurerm_container_app.api.registry[0], azurerm_container_app.web.registry[0]], [for j in azurerm_container_app_job.credential_reencrypt : j.registry[0]]) :
      r.server == "docker.io" && r.username == "upstream" && r.password_secret_name != null && r.identity == null
    ])
    error_message = "With no image_repository every pull must stay on Docker Hub with the registry token."
  }
}

run "acr_mode_pulls_the_same_digest_as_the_identity" {
  command = plan
  module {
    source = "../../../modules/compute"
  }
  variables {
    image_repository = "cnavendor-abc123.azurecr.io/cna"
  }
  assert {
    condition     = azurerm_container_app.api.template[0].container[0].image == "cnavendor-abc123.azurecr.io/cna:api-sha-0000000@sha256:0000000000000000000000000000000000000000000000000000000000000000"
    error_message = "The api app must pull the catalog tag and digest from the vendor ACR."
  }
  assert {
    condition = alltrue([
      for j in azurerm_container_app_job.credential_reencrypt :
      j.template[0].container[0].image == "cnavendor-abc123.azurecr.io/cna:web-sha-0000000@sha256:1111111111111111111111111111111111111111111111111111111111111111"
    ]) && azurerm_container_app.web.template[0].container[0].image == "cnavendor-abc123.azurecr.io/cna:web-sha-0000000@sha256:1111111111111111111111111111111111111111111111111111111111111111"
    error_message = "The web app and the re-encryption jobs must pull the web tag and digest from the vendor ACR."
  }
  assert {
    condition = alltrue([
      for r in concat([azurerm_container_app.api.registry[0], azurerm_container_app.web.registry[0]], [for j in azurerm_container_app_job.credential_reencrypt : j.registry[0]]) :
      r.server == "cnavendor-abc123.azurecr.io" && r.username == null && r.password_secret_name == null && r.identity == var.key_vault_reference_identity_id
    ])
    error_message = "An ACR pull must authenticate as the user-assigned identity, never with the Docker Hub token."
  }
  assert {
    condition     = nonsensitive(contains([for s in azurerm_container_app.web.secret : s.name], "container-registry-password"))
    error_message = "The Docker Hub token must stay a web secret for the image-update check."
  }
}

# AZURE #199: with the dedicated api identity wired in, cna-api pulls, and
# resolves its Key Vault references, as that identity; cna-web and the jobs
# keep the shared one.
run "acr_mode_api_pulls_as_its_own_identity" {
  command = plan
  module {
    source = "../../../modules/compute"
  }
  variables {
    image_repository = "cnavendor-abc123.azurecr.io/cna"
    api_identity_id  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-prod-weu/providers/Microsoft.ManagedIdentity/userAssignedIdentities/cna-prod-weu-id-api"
  }
  assert {
    condition     = azurerm_container_app.api.registry[0].identity == var.api_identity_id && azurerm_container_app.api.identity[0].identity_ids == toset([var.api_identity_id])
    error_message = "cna-api must pull its image as its own identity, the only user-assigned identity it carries."
  }
  assert {
    condition     = nonsensitive(alltrue([for s in azurerm_container_app.api.secret : s.identity == var.api_identity_id if s.identity != null]))
    error_message = "cna-api must resolve every Key Vault reference with its own identity."
  }
  assert {
    condition = alltrue([
      for r in concat([azurerm_container_app.web.registry[0]], [for j in azurerm_container_app_job.credential_reencrypt : j.registry[0]]) :
      r.identity == var.key_vault_reference_identity_id
    ]) && azurerm_container_app.web.identity[0].identity_ids == toset([var.key_vault_reference_identity_id])
    error_message = "cna-web and the re-encryption jobs must keep the shared identity."
  }
}

run "api_identity_must_not_be_the_shared_identity" {
  command = plan
  module {
    source = "../../../modules/compute"
  }
  variables {
    api_identity_id = var.key_vault_reference_identity_id
  }
  expect_failures = [var.api_identity_id]
}
run "an_ecr_repository_is_refused" {
  command = plan
  module {
    source = "../../../modules/compute"
  }
  variables {
    image_repository = "123456789012.dkr.ecr.eu-west-1.amazonaws.com/cna"
  }
  expect_failures = [var.image_repository]
}

run "acr_mode_needs_the_pull_identity" {
  command = plan
  module {
    source = "../../../modules/compute"
  }
  variables {
    image_repository                = "cnavendor.azurecr.io/cna"
    key_vault_reference_identity_id = null
  }
  expect_failures = [var.image_repository]
}

run "no_scope_grants_nothing" {
  command = plan
  module {
    source = "../../../modules/identity"
  }
  assert {
    condition     = length(azurerm_role_assignment.managed_identity_acr_pull) == 0
    error_message = "With no image_registry_scope_id the AcrPull grant is the owner's; Terraform must not create one."
  }
  assert {
    condition     = time_sleep.wait_for_rbac_propagation.triggers == null
    error_message = "With no scope the RBAC propagation wait must carry no trigger, so a Docker Hub environment plans no change to it."
  }
}

run "a_scope_grants_acr_pull_to_the_identity" {
  # Applied against the mocks so the principal ID is known; nothing leaves
  # this machine.
  command = apply
  module {
    source = "../../../modules/identity"
  }
  variables {
    image_registry_scope_id = "/subscriptions/77777777-7777-4777-8777-777777777777/resourceGroups/rg-vendor/providers/Microsoft.ContainerRegistry/registries/cnavendor"
  }
  assert {
    condition = (
      length(azurerm_role_assignment.managed_identity_acr_pull) == 1
      && azurerm_role_assignment.managed_identity_acr_pull[0].role_definition_name == "AcrPull"
      && azurerm_role_assignment.managed_identity_acr_pull[0].scope == var.image_registry_scope_id
      && azurerm_role_assignment.managed_identity_acr_pull[0].principal_id == "66666666-6666-4666-8666-666666666666"
    )
    error_message = "A supplied scope must grant exactly AcrPull on it to the shared user-assigned identity."
  }
  assert {
    condition     = time_sleep.wait_for_rbac_propagation.triggers["acr_pull_scope"] == var.image_registry_scope_id
    error_message = "The RBAC propagation wait must be keyed on the AcrPull scope, so a grant added to an existing environment is waited for again."
  }
}

run "a_non_acr_scope_is_refused" {
  command = plan
  module {
    source = "../../../modules/identity"
  }
  variables {
    image_registry_scope_id = "/subscriptions/77777777-7777-4777-8777-777777777777/resourceGroups/rg-vendor"
  }
  expect_failures = [var.image_registry_scope_id]
}
