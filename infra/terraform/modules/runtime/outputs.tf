output "storage_role_assignment_id" {
  value = [for r in azurerm_role_assignment.storage_blob_data_contributor : r.id]
}

output "database_url_secret_name" {
  description = "Key Vault secret name for the PostgreSQL connection string"
  value       = azurerm_key_vault_secret.database_url.name
}

output "nextauth_secret_name" {
  description = "Key Vault secret name for the NextAuth signing secret"
  value       = azurerm_key_vault_secret.nextauth_secret.name
}

output "entra_client_secret_name" {
  description = "Key Vault secret name for the Entra ID client secret"
  value       = azurerm_key_vault_secret.entra_client_secret.name
}

output "api_token_secret_name" {
  description = "Key Vault secret name for the cna-api bearer token"
  value       = azurerm_key_vault_secret.api_token.name
}

# Versioned IDs (<vault>/secrets/<name>/<version>), not versionless: the
# Container Apps pin the credential keyring to exactly these versions so web and
# api change keyrings together, in the apply that changes them (issue #140).
# Derive each version marker from the same URI the containers use, not the
# managed secret's potentially stale planned version.
output "credential_encryption_key_secret_id" {
  description = "Versioned Key Vault secret ID of the current credential encryption key"
  value       = data.azurerm_key_vault_secret.credential_encryption_key_written.id
}

output "credential_encryption_key_secret_version" {
  description = "Key Vault version of the current credential encryption key (an identifier, not the value)"
  value       = basename(data.azurerm_key_vault_secret.credential_encryption_key_written.id)
}

output "credential_encryption_keys_previous_secret_id" {
  description = "Versioned Key Vault secret ID of the retired credential keys, or null when none are configured"
  value       = one(data.azurerm_key_vault_secret.credential_encryption_keys_previous_written[*].id)
}

output "credential_encryption_keys_previous_secret_version" {
  description = "Key Vault version of the retired credential keys (an identifier, not the value), or null when none are configured"
  value       = one([for secret in data.azurerm_key_vault_secret.credential_encryption_keys_previous_written : basename(secret.id)])
}

# BYO keyring (AZURE #188): versioned IDs, pinned exactly like the credential
# keyring above; null when the BYO keyring is not enabled (saas).
output "byo_key_encryption_key_secret_id" {
  description = "Versioned Key Vault secret ID of the current BYO provider key, or null when the BYO keyring is not enabled"
  value       = one(data.azurerm_key_vault_secret.byo_key_encryption_key_written[*].id)
}

output "byo_key_encryption_key_secret_version" {
  description = "Key Vault version of the current BYO provider key (an identifier, not the value), or null when not enabled"
  value       = one([for secret in data.azurerm_key_vault_secret.byo_key_encryption_key_written : basename(secret.id)])
}

output "byo_key_encryption_keys_previous_secret_id" {
  description = "Versioned Key Vault secret ID of the retired BYO provider keys, or null when none are configured"
  value       = one(data.azurerm_key_vault_secret.byo_key_encryption_keys_previous_written[*].id)
}

output "byo_key_encryption_keys_previous_secret_version" {
  description = "Key Vault version of the retired BYO provider keys (an identifier, not the value), or null when none are configured"
  value       = one([for secret in data.azurerm_key_vault_secret.byo_key_encryption_keys_previous_written : basename(secret.id)])
}

output "local_admin_password_secret_name" {
  description = "Key Vault secret name for the break-glass local admin password hash, or null if not configured for this environment"
  value       = one(azurerm_key_vault_secret.local_admin_password[*].name)
}

# cna-api identity (AZURE #199). Each waits for the RBAC propagation sleep, so
# nothing that consumes them -- the api Container App above all -- is created
# or updated before the identity's grants exist.
output "api_identity_id" {
  description = "Resource ID of the user-assigned identity cna-api runs as"
  value       = azurerm_user_assigned_identity.api.id
  depends_on  = [time_sleep.api_identity_rbac_propagation]
}

output "api_identity_client_id" {
  description = "Client ID of the cna-api identity (the api's AZURE_CLIENT_ID)"
  value       = azurerm_user_assigned_identity.api.client_id
  depends_on  = [time_sleep.api_identity_rbac_propagation]
}

output "api_identity_principal_id" {
  description = "Principal (object) ID of the cna-api identity"
  value       = azurerm_user_assigned_identity.api.principal_id
  depends_on  = [time_sleep.api_identity_rbac_propagation]
}

output "api_key_vault_secret_scopes" {
  description = "Container App secret name -> the single Key Vault secret scope the api identity holds Key Vault Secrets User on"
  value       = { for name, assignment in azurerm_role_assignment.api_key_vault_secrets_user : name => assignment.scope }
}

output "api_identity_role_assignment_scopes" {
  description = "Every scope the cna-api identity holds a role on, from this module (the only place it is granted anything), so tests can prove none is the vault or a cloud keyring secret"
  value = concat(
    [for assignment in azurerm_role_assignment.api_key_vault_secrets_user : assignment.scope],
    [azurerm_role_assignment.api_storage_blob_data_contributor.scope],
    [for assignment in azurerm_role_assignment.api_foundry_user : assignment.scope],
    [for assignment in azurerm_role_assignment.api_acr_pull : assignment.scope],
  )
}
