# ── Dedicated cna-api identity (AZURE #199) ──────────────────────────────────
# cna-api used to share the user-assigned identity of cna-web and the
# re-encryption jobs, which holds Key Vault Secrets User on the whole vault. So
# the api could read the cloud credential keyring even after Core #346 removed
# every reference to it (README, "BYO provider keyring", residual risk). The api
# now runs as this identity, and the only Key Vault grants it holds are one
# Key Vault Secrets User assignment per secret its Container App references.
# The cloud credential keyring secrets are deliberately absent from the map
# below, so no input can grant them to this identity.
#
# Created here, beside the secrets, because each grant is scoped to one of them.
# module.compute depends on module.runtime, and its api_identity_* outputs wait
# for the RBAC propagation sleep below, so the api revision that first uses this
# identity starts only after its grants exist.
resource "azurerm_user_assigned_identity" "api" {
  name                = var.api_identity_name
  resource_group_name = var.resource_group_name
  location            = var.location
  tags                = var.tags
}

locals {
  # Container App secret name -> Key Vault secret name, for every secret cna-api
  # may reference. Built from the secrets' own names, which are known at plan,
  # so the role-assignment scopes never depend on a version that a value change
  # makes unknown (that would replace the assignment). Referencing the resources
  # also orders each grant after the secret it is scoped to.
  # credential-encryption-key and credential-encryption-keys-previous are never
  # entries: cna-api must not be able to read the cloud credential keyring.
  api_key_vault_secret_names = merge(
    {
      "database-url"        = azurerm_key_vault_secret.database_url.name
      "nextauth-secret"     = azurerm_key_vault_secret.nextauth_secret.name
      "entra-client-secret" = azurerm_key_vault_secret.entra_client_secret.name
      "api-token"           = azurerm_key_vault_secret.api_token.name
    },
    { for secret in azurerm_key_vault_secret.byo_key_encryption_key : "byo-key-encryption-key" => secret.name },
    { for secret in azurerm_key_vault_secret.byo_key_encryption_keys_previous : "byo-key-encryption-keys-previous" => secret.name },
    { for entry in azurerm_key_vault_secret.local_admin_password[*] : "local-admin-password" => entry.name },
  )
}

# One assignment per secret, scoped to that secret alone; never the vault.
resource "azurerm_role_assignment" "api_key_vault_secrets_user" {
  for_each             = var.api_key_vault_secret_refs
  scope                = "${var.key_vault_id}/secrets/${lookup(local.api_key_vault_secret_names, each.key, "")}"
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.api.principal_id
  principal_type       = "ServicePrincipal"

  lifecycle {
    # Fails closed: a reference this module does not know -- a cloud credential
    # keyring secret above all -- is refused rather than granted.
    precondition {
      condition     = contains(keys(local.api_key_vault_secret_names), each.key)
      error_message = "cna-api references the Container App secret '${each.key}', which has no per-secret grant for the api identity. The cloud credential keyring is never granted to cna-api (AZURE #199); any other new secret needs an entry in local.api_key_vault_secret_names in modules/runtime/api_identity.tf."
    }
  }
}

# AZURE_CLIENT_ID pins DefaultAzureCredential in cna-api to this identity, so
# it needs the data-plane roles the shared identity held for the api: blob
# storage, and Foundry in saas. Same scopes as the shared identity's grants in
# the workload root.
resource "azurerm_role_assignment" "api_storage_blob_data_contributor" {
  scope                = var.storage_account_id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = azurerm_user_assigned_identity.api.principal_id
  principal_type       = "ServicePrincipal"
}

resource "azurerm_role_assignment" "api_foundry_user" {
  count                = var.foundry_grant_enabled ? 1 : 0
  scope                = var.foundry_account_id
  role_definition_name = "Cognitive Services User"
  principal_id         = azurerm_user_assigned_identity.api.principal_id
  principal_type       = "ServicePrincipal"

  lifecycle {
    precondition {
      condition     = var.foundry_account_id != null && var.foundry_account_id != ""
      error_message = "foundry_grant_enabled requires foundry_account_id."
    }
  }
}

# With a catalog v2 ACR configured (AZURE #134) cna-api pulls as this identity.
# Granted only when the owner supplies the scope, exactly like the shared
# identity's AcrPull in modules/identity; otherwise it is an owner action.
resource "azurerm_role_assignment" "api_acr_pull" {
  count                = var.image_registry_scope_id == "" ? 0 : 1
  scope                = var.image_registry_scope_id
  role_definition_name = "AcrPull"
  principal_id         = azurerm_user_assigned_identity.api.principal_id
  principal_type       = "ServicePrincipal"
}

# Azure RBAC is eventually consistent: a Container App revision that resolves
# its Key Vault references or pulls its image before the new assignments
# propagate fails to start. Same pattern as modules/identity. The triggers are
# the principal and every assignment ID, so the sleep is replaced, and waits
# again, whenever any grant is created or replaced: a new secret, an ACR scope,
# a recreated identity or a new Foundry account.
resource "time_sleep" "api_identity_rbac_propagation" {
  depends_on = [
    azurerm_role_assignment.api_key_vault_secrets_user,
    azurerm_role_assignment.api_storage_blob_data_contributor,
    azurerm_role_assignment.api_foundry_user,
    azurerm_role_assignment.api_acr_pull,
  ]

  triggers = {
    principal_id = azurerm_user_assigned_identity.api.principal_id
    role_assignments = join(",", sort(concat(
      [for assignment in azurerm_role_assignment.api_key_vault_secrets_user : assignment.id],
      [azurerm_role_assignment.api_storage_blob_data_contributor.id],
      azurerm_role_assignment.api_foundry_user[*].id,
      azurerm_role_assignment.api_acr_pull[*].id,
    )))
  }

  create_duration = "60s"
}
