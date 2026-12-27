output "container_app_environment_id" {
  value = azurerm_container_app_environment.this.id
}

output "api_id" {
  value = azurerm_container_app.api.id
}

output "api_name" {
  value = azurerm_container_app.api.name
}

output "api_fqdn" {
  value = azurerm_container_app.api.latest_revision_fqdn
}

output "web_id" {
  description = "CNA Web (Next.js) Container App resource ID"
  value       = azurerm_container_app.web.id
}

output "web_name" {
  description = "CNA Web (Next.js) Container App name"
  value       = azurerm_container_app.web.name
}

output "web_fqdn" {
  description = "CNA Web (Next.js) Container App stable ingress FQDN — used as Azure Front Door origin. Uses the revision-agnostic ingress FQDN so the AFD origin remains valid across revision updates."
  value       = azurerm_container_app.web.ingress[0].fqdn
}

# Log Analytics workspace outputs removed — the workspace now lives in the
# platform landing zone. Consume platform's outputs instead.

output "web_principal_id" {
  description = "System-assigned managed identity principal ID of the CNA Web Container App — used for RBAC assignments (e.g. Storage Blob Data Contributor)."
  value       = azurerm_container_app.web.identity[0].principal_id
}

output "api_principal_id" {
  description = "System-assigned managed identity principal ID of the CNA API Container App — used for RBAC assignments (e.g. Cognitive Services User, Storage Blob Data Contributor)."
  value       = azurerm_container_app.api.identity[0].principal_id
}

output "credential_reencrypt_dry_run_job_name" {
  description = "Container Apps job that dry-runs credential re-encryption (issue #140)"
  value       = azurerm_container_app_job.credential_reencrypt["dry_run"].name
}

output "credential_reencrypt_apply_job_name" {
  description = "Container Apps job that applies credential re-encryption (issue #140)"
  value       = azurerm_container_app_job.credential_reencrypt["apply"].name
}

# Names only, never values: what each app and job is configured with, so the
# workload-root tests can assert where the credential keyring lands (issue #140).
output "api_env_names" {
  description = "Environment variable names set on cna-api (plain and secret-backed)."
  value       = sort(nonsensitive([for e in azurerm_container_app.api.template[0].container[0].env : e.name]))
}

output "api_secret_names" {
  description = "Container App secret names attached to cna-api."
  value       = sort(nonsensitive([for s in azurerm_container_app.api.secret : s.name]))
}

output "web_env_names" {
  description = "Environment variable names set on cna-web (plain and secret-backed)."
  value       = sort(nonsensitive([for e in azurerm_container_app.web.template[0].container[0].env : e.name]))
}

output "web_secret_names" {
  description = "Container App secret names attached to cna-web."
  value       = sort(nonsensitive([for s in azurerm_container_app.web.secret : s.name]))
}

# Identities only, never values (AZURE #199): which user-assigned identity each
# app runs as, resolves its Key Vault references with and pulls as, so the
# workload-root tests can assert cna-api's are its own and cna-web's shared.
output "api_user_assigned_identity_ids" {
  description = "User-assigned identity resource IDs attached to cna-api."
  value       = azurerm_container_app.api.identity[0].identity_ids
}

output "web_user_assigned_identity_ids" {
  description = "User-assigned identity resource IDs attached to cna-web."
  value       = azurerm_container_app.web.identity[0].identity_ids
}

output "api_key_vault_secret_identities" {
  description = "cna-api Key Vault reference secret name -> the identity it is resolved with (only Key Vault references carry one)."
  value       = nonsensitive({ for s in azurerm_container_app.api.secret : s.name => s.identity if s.identity != null })
}

output "web_key_vault_secret_identities" {
  description = "cna-web Key Vault reference secret name -> the identity it is resolved with (only Key Vault references carry one)."
  value       = nonsensitive({ for s in azurerm_container_app.web.secret : s.name => s.identity if s.identity != null })
}

output "api_registry_identity" {
  description = "Identity cna-api pulls its image as: a user-assigned identity ID, \"system\", or null with registry credentials."
  value       = azurerm_container_app.api.registry[0].identity
}

output "web_registry_identity" {
  description = "Identity cna-web pulls its image as: a user-assigned identity ID, \"system\", or null with registry credentials."
  value       = azurerm_container_app.web.registry[0].identity
}

output "api_azure_client_id" {
  description = "The AZURE_CLIENT_ID cna-api's DefaultAzureCredential is pinned to (an identifier, not a secret)."
  value       = one(nonsensitive([for e in azurerm_container_app.api.template[0].container[0].env : e.value if e.name == "AZURE_CLIENT_ID"]))
}

output "web_azure_client_id" {
  description = "The AZURE_CLIENT_ID cna-web's DefaultAzureCredential is pinned to (an identifier, not a secret)."
  value       = one(nonsensitive([for e in azurerm_container_app.web.template[0].container[0].env : e.value if e.name == "AZURE_CLIENT_ID"]))
}
