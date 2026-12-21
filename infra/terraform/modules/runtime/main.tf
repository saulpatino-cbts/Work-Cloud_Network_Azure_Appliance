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

# ── Current credential key (issue #140) ───────────────────────────────────────
# The GitHub secret CNA_CREDENTIAL_ENCRYPTION_KEY is the ONLY source of the
# current key: `value` is managed, so a rotation is a GitHub secret edit plus a
# 210 deploy, never an out-of-band Key Vault write. Until #140 this resource
# ignored `value`, which made the GitHub secret inert after creation and left
# nothing to check that it matched the vault.
#
# Managing `value` means Terraform would overwrite whatever key the vault holds,
# and data encrypted under an overwritten key is unreadable unless that key is
# kept as a retired one. Two guards stop that before anything is written:
#
#  * Rotation guard (previous keys configured). The key that is current in the
#    vault right now is read before this apply and must be either the GitHub
#    copy or one of the retired keys. Read only while previous keys are
#    configured: `count` must be known at plan, and on a first deploy the vault
#    does not exist yet, so the read cannot depend on whether the secret exists.
#    A first deploy therefore must leave CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS
#    unset (there is nothing to rotate); with it set, the read is deferred to the
#    apply and fails if it runs before the secret is created.
#  * Steady-state guard (no change to the previous-keys list). Terraform keeps a
#    SHA-256 fingerprint of the key it last applied (terraform_data below, kept
#    in state, shown in plans as a sensitive value). While the previous-keys
#    list is unchanged, the current key may not change unless the vault's live
#    key is kept as a retired key, which the rotation guard checks. This catches
#    the likeliest mistake: editing CNA_CREDENTIAL_ENCRYPTION_KEY alone.
#
# Two cases need the plan rather than the configuration, and 210 refuses them
# with scripts/ci/refuse_credential_keyring_plan.py before every workload apply:
# the first deploy of #140 on an existing environment with previous keys unset
# (no fingerprint exists yet, and the live key is not read), and a single deploy
# that both empties the previous-keys list and changes the current key. The plan
# holds the refreshed vault value, so the script refuses any change of this
# secret's value that does not keep the outgoing key as a retired one. A local
# apply outside 210 does not run it; Key Vault keeps every overwritten version.
#
# Expiry. A metadata-only expiry update fails the vault policy, so the expiry in
# configuration must equal the live one whenever the value is unchanged, and a
# key change (which writes a new version) carries a fresh expiry: the
# secret_expiration_date 210 pins for the run. The live expiry comes from the
# ARM listing below, which holds metadata only (never a value), works whether or
# not the secret exists yet, and is read on every plan. No clock is read here.
data "azapi_resource_list" "credential_key_expiry" {
  type      = "Microsoft.KeyVault/vaults/secrets@2023-07-01"
  parent_id = var.key_vault_id
  # Unix-seconds expiry of each credential secret's latest version, or null
  # when the secret does not exist (first deploy, or keyring not yet created).
  response_export_values = {
    current  = "value[?name=='cna-credential-encryption-key'].properties.attributes.exp | [0]"
    previous = "value[?name=='cna-credential-encryption-keys-previous'].properties.attributes.exp | [0]"
  }
}

data "azurerm_key_vault_secret" "credential_encryption_key_live" {
  count        = local.credential_keys_previous_configured ? 1 : 0
  name         = "cna-credential-encryption-key"
  key_vault_id = var.key_vault_id
}

locals {
  credential_keys_previous_configured = nonsensitive(var.credential_encryption_keys_previous != "")
  credential_keys_previous            = local.credential_keys_previous_configured ? split(",", var.credential_encryption_keys_previous) : []
  # The vault's live current key; "" when not read (no previous keys configured).
  credential_key_live = try(data.azurerm_key_vault_secret.credential_encryption_key_live[0].value, "")
  # True when this apply would write a different current key than the vault holds.
  credential_key_changing = nonsensitive(local.credential_key_live != "" && local.credential_key_live != var.credential_encryption_key)

  # Live expiries as RFC 3339 UTC, the format the azurerm provider records, or
  # null when the secret does not exist yet.
  credential_key_exp_current          = try(data.azapi_resource_list.credential_key_expiry.output.current, null)
  credential_key_exp_previous         = try(data.azapi_resource_list.credential_key_expiry.output.previous, null)
  credential_key_live_expiry_current  = local.credential_key_exp_current == null ? null : timeadd("1970-01-01T00:00:00Z", "${local.credential_key_exp_current}s")
  credential_key_live_expiry_previous = local.credential_key_exp_previous == null ? null : timeadd("1970-01-01T00:00:00Z", "${local.credential_key_exp_previous}s")

  # A key change writes new versions of both secrets (the outgoing key joins
  # the previous-keys list), each with the run's pinned expiry. Otherwise each
  # keeps its live expiry, so no metadata-only update is planned; a secret that
  # does not exist yet is created with the pinned expiry.
  credential_key_expiry           = local.credential_key_changing || local.credential_key_live_expiry_current == null ? var.secret_expiration_date : local.credential_key_live_expiry_current
  credential_keys_previous_expiry = local.credential_key_changing || local.credential_key_live_expiry_previous == null ? var.secret_expiration_date : local.credential_key_live_expiry_previous
}

# Fingerprint of the current key as of the last apply. `input` is ignored after
# creation, so while the previous-keys list is unchanged `output` is the
# fingerprint Terraform last recorded, known at plan. Any edit of the
# previous-keys list (every rotation step) re-records it, because the rotation
# guard is in force for those deploys.
resource "terraform_data" "credential_encryption_key_fingerprint" {
  input            = sha256(var.credential_encryption_key)
  triggers_replace = sha256(var.credential_encryption_keys_previous)

  lifecycle {
    ignore_changes = [input]
  }
}

resource "azurerm_key_vault_secret" "credential_encryption_key" {
  name            = "cna-credential-encryption-key"
  value           = var.credential_encryption_key
  key_vault_id    = var.key_vault_id
  content_type    = "AES-256 key for encrypting stored credentials"
  expiration_date = local.credential_key_expiry

  lifecycle {
    # Rotation guard: the vault's live current key is the GitHub copy or is
    # kept as a retired key. Vacuous when previous keys are not configured.
    precondition {
      condition     = !local.credential_key_changing || nonsensitive(contains(local.credential_keys_previous, local.credential_key_live))
      error_message = "The current credential key in Key Vault (cna-credential-encryption-key) differs from CNA_CREDENTIAL_ENCRYPTION_KEY and is not listed in CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS. Applying would make data encrypted under it unreadable. Either the GitHub secret is out of sync with the vault, or a rotation skipped keeping the old key; see the README credential-key rotation runbook."
    }

    # Steady-state guard: with the previous-keys list unchanged, the current
    # key may only change when the rotation guard has vouched for it.
    precondition {
      condition     = nonsensitive(terraform_data.credential_encryption_key_fingerprint.output == sha256(var.credential_encryption_key)) || local.credential_key_changing
      error_message = "CNA_CREDENTIAL_ENCRYPTION_KEY changed without keeping the outgoing key in CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS. Changing the current key alone makes stored credentials unreadable; follow the README credential-key rotation runbook."
    }

    # After the apply the vault's current key IS var.credential_encryption_key.
    # True by construction while `value` is managed; it fails the plan if
    # `value` is ever ignored again while the vault and the GitHub secret
    # differ, which is the silent drift #140 removes.
    postcondition {
      condition     = nonsensitive(self.value == var.credential_encryption_key)
      error_message = "cna-credential-encryption-key in Key Vault does not hold CNA_CREDENTIAL_ENCRYPTION_KEY after this apply. The current key must be managed by Terraform from the GitHub secret; do not ignore its value."
    }
  }
}

# Retired, decrypt-only credential keys (issue #140, CORE #165). The app reads
# CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS as a comma-separated list of base64 32-byte
# keys; unset means "no previous keys". Key Vault cannot hold an empty value, so
# the secret exists only while the list is non-empty, exactly like the
# break-glass hash above, and the workload root injects the variable only then.
#
# Like the current key, `value` is managed: this list is what a rotation
# changes, and the GitHub secret CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS is its
# source, so a 210 deploy must carry an edit through. Each change is a new Key
# Vault version, and the workload root pins the Container Apps to that version
# (not the versionless URI) so web and api switch keyrings in one apply rather
# than on Key Vault's independent 30-minute refresh.
#
# Expiry follows the current key's rule above: the live expiry while the
# current key is unchanged (an edit that only drops a retired key keeps it), and
# the run's pinned secret_expiration_date when the secret is created or a key
# change rewrites it.
resource "azurerm_key_vault_secret" "credential_encryption_keys_previous" {
  count           = nonsensitive(var.credential_encryption_keys_previous != "") ? 1 : 0
  name            = "cna-credential-encryption-keys-previous"
  value           = var.credential_encryption_keys_previous
  key_vault_id    = var.key_vault_id
  content_type    = "Comma-separated retired AES-256 credential keys (decrypt-only)"
  expiration_date = local.credential_keys_previous_expiry

  lifecycle {
    # The workload variable already refuses a list holding the current key;
    # this repeats it at the module boundary against the value the vault will
    # hold after this apply. A list holding the current key would make the app
    # fail closed on a duplicate, so refuse it before anything is written.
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
