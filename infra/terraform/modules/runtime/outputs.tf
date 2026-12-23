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

output "local_admin_password_secret_name" {
  description = "Key Vault secret name for the break-glass local admin password hash, or null if not configured for this environment"
  value       = one(azurerm_key_vault_secret.local_admin_password[*].name)
}
