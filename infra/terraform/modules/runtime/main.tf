# RBAC: managed identity needs Storage Blob Data Contributor to read/write engagements/ container.
resource "azurerm_role_assignment" "storage_blob_data_contributor" {
  for_each             = toset(var.storage_container_ids)
  scope                = each.value
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = var.managed_identity_principal_id
}

# NOTE: Key Vault Secrets User is assigned to the runtime identity by the
# identity module; Secrets Officer belongs only to the deploy principal.
# Do NOT add a Key Vault
# role assignment here — that would be a duplicate assignment on the same
# principal + scope, which Azure silently ignores but Terraform tracks as a
# separate resource, causing state drift.

# Sensitive platform secrets stored in Key Vault for the sync-env workflow to pull.
# These are the secrets that live ONLY in KV (not in security module):
#  - database-url            → full PostgreSQL connection string for Prisma
#  - nextauth-secret         → cryptographically random string for JWT signing
#  - entra-client-secret     → Entra ID OAuth2 client secret for NextAuth

resource "azurerm_key_vault_secret" "database_url" {
  name            = "cna-database-url"
  value           = var.database_url
  key_vault_id    = var.key_vault_id
  content_type    = "PostgreSQL connection string"
  expiration_date = var.secret_expiration_date

  lifecycle {
    # value: derived from module.database's connection string, which is stable
    # across applies unless the database module itself changes — ignoring it
    # avoids an unrelated apply (e.g. touching the database module) silently
    # rewriting this secret's value and expiration_date clock.
    # expiration_date: policy evaluates (expiry - version_created_date).
    # A metadata-only expiry update (no value change) fails policy because the
    # version's creation date is old. expiry is set correctly when value changes
    # (new KV version resets the creation date). Leave it alone between value changes.
    ignore_changes = [value, expiration_date]
  }
}

resource "azurerm_key_vault_secret" "nextauth_secret" {
  name            = "cna-nextauth-secret"
  value           = var.nextauth_secret
  key_vault_id    = var.key_vault_id
  content_type    = "Auth.js signing secret"
  expiration_date = var.secret_expiration_date

  lifecycle {
    # value: manually rotated in KV — don't overwrite with tfvar on every apply.
    # expiration_date: policy evaluates (expiry - original_created) not (expiry - now);
    # updating expiry on an existing version fails policy even with a short window.
    # Rotation resets the created date; expiry is managed at that point.
    ignore_changes = [value, expiration_date]
  }
}

resource "azurerm_key_vault_secret" "entra_client_secret" {
  name            = "cna-entra-client-secret"
  value           = var.entra_client_secret
  key_vault_id    = var.key_vault_id
  content_type    = "Entra ID OAuth client secret"
  expiration_date = var.secret_expiration_date

  lifecycle {
    ignore_changes = [value, expiration_date]
  }
}

resource "azurerm_key_vault_secret" "credential_encryption_key" {
  name            = "cna-credential-encryption-key"
  value           = var.credential_encryption_key
  key_vault_id    = var.key_vault_id
  content_type    = "AES-256 key for encrypting stored credentials"
  expiration_date = var.secret_expiration_date

  lifecycle {
    ignore_changes = [value, expiration_date]
  }
}

# Retired, decrypt-only credential keys (issue #140, CORE #165). The app reads
# CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS as a comma-separated list of base64 32-byte
# keys; unset means "no previous keys". Key Vault cannot hold an empty value, so
# the secret exists only while the list is non-empty, exactly like the
# break-glass hash above, and the workload root injects the variable only then.
#
# Unlike the current key, `value` is NOT ignored: this list is what a rotation
# changes, and the GitHub secret CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS is its
# source, so a 210 deploy must carry an edit through. Each change is a new Key
# Vault version, and the workload root pins the Container Apps to that version
# (not the versionless URI) so web and api switch keyrings in one apply rather
# than on Key Vault's independent 30-minute refresh.
#
# expiration_date stays ignored for the reason the other secrets give: a
# metadata-only expiry update fails the vault policy. A new version therefore
# keeps the expiry the secret was created with, exactly as every other runtime
# secret here does; the vault-policy rotation the README describes for them
# applies to this one too.
resource "azurerm_key_vault_secret" "credential_encryption_keys_previous" {
  count           = nonsensitive(var.credential_encryption_keys_previous != "") ? 1 : 0
  name            = "cna-credential-encryption-keys-previous"
  value           = var.credential_encryption_keys_previous
  key_vault_id    = var.key_vault_id
  content_type    = "Comma-separated retired AES-256 credential keys (decrypt-only)"
  expiration_date = var.secret_expiration_date

  lifecycle {
    ignore_changes = [expiration_date]

    # The workload variable already refuses a list holding the GitHub copy of
    # the current key. The current key's Key Vault value ignores Terraform
    # (`ignore_changes = [value]` above), so the copy that matters at runtime is
    # the one in the vault — which is what this reads after refresh. A list
    # holding the LIVE current key would make the app fail closed on a
    # duplicate, so refuse it before anything is written.
    precondition {
      condition     = !contains(split(",", var.credential_encryption_keys_previous), azurerm_key_vault_secret.credential_encryption_key.value)
      error_message = "CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS contains the key currently stored in Key Vault as cna-credential-encryption-key. A previous-keys list must hold only retired keys; see the README credential-key rotation runbook."
    }
  }
}

# Bearer token cna-web sends to the internal cna-api on every request. Both
# containers read it from this same secret as CNA_API_TOKEN, so the values match
# without either being passed on a command line or a workflow input. The value
# is a random_password generated in the workload root.
resource "azurerm_key_vault_secret" "api_token" {
  name            = "cna-api-token"
  value           = var.api_token
  key_vault_id    = var.key_vault_id
  content_type    = "Bearer token for cna-api HTTP authentication"
  expiration_date = var.secret_expiration_date

  lifecycle {
    # value: rotate by changing the random_password keepers (or deleting the
    # secret) — an unrelated apply must not rewrite it and force a token change.
    # expiration_date: metadata-only expiry updates fail the KV policy; expiry is
    # set correctly whenever the value (and thus the version) changes.
    ignore_changes = [value, expiration_date]
  }
}

# Break-glass local admin: only created when the bootstrap script has
# generated and pushed the hash (var.local_admin_password != null). Existing
# environments that haven't bootstrapped this secret yet keep deploying
# unchanged — this resource simply doesn't exist for them.
resource "azurerm_key_vault_secret" "local_admin_password" {
  count           = nonsensitive(var.local_admin_password != null) ? 1 : 0
  name            = "cna-local-admin-password"
  value           = var.local_admin_password
  key_vault_id    = var.key_vault_id
  content_type    = "PBKDF2 hash of the break-glass local admin password"
  expiration_date = var.secret_expiration_date

  lifecycle {
    # value: rotated manually (delete the GitHub secret + re-run the
    # bootstrap script) — never overwritten by an unrelated apply.
    ignore_changes = [value, expiration_date]
  }
}
