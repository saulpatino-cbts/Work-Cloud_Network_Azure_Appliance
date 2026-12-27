# ── Independent BYO provider keyring (CORE #346, AZURE #188) ─────────────────
# BYO AI provider API keys are encrypted under their own keyring, never under
# the cloud credential keyring, so cna-api (which reads BYO keys and nothing
# else) can run without the key that protects stored cloud credentials. Both
# tiers read it as CNA_BYO_KEY_ENCRYPTION_KEY (current, encrypts) and the
# optional CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS (retired, decrypt-only).
#
# Nothing here exists unless byo_keyring_enabled (byo-api), so a saas plan is
# unchanged. Leaving byo-api deletes these secrets: re-entering it needs the
# same GitHub secrets, or the BYO keys stored before are unreadable (README).
#
# The guards mirror the cloud current key in main.tf: the GitHub secret is the
# only source, the vault's live key is read while retired keys are configured
# and must be kept as one when it changes, and a fingerprint refuses a change
# of the current key alone. The two rings must be disjoint; the app refuses
# overlapping rings, so this fails the plan before anything is written.
#
# Expiry: no clock is read. Each secret records the run's pinned
# secret_expiration_date whenever its value changes (a new Key Vault version)
# and keeps it while the value is unchanged, because a metadata-only expiry
# update fails the vault policy. Both secrets are written only by this
# configuration (README runbook), so the recorded date is the live one.
locals {
  byo_keys_previous_configured = var.byo_keyring_enabled && nonsensitive(var.byo_key_encryption_keys_previous != "")
  byo_keys_previous            = local.byo_keys_previous_configured ? split(",", var.byo_key_encryption_keys_previous) : []
  # Whether the BYO current key exists in the vault, per the metadata listing.
  byo_key_exists = try(data.azapi_resource_list.credential_key_expiry.output.byo_current_exists, false) == true
  # The vault's live BYO key; "" when not read (no retired BYO keys configured,
  # or the secret does not exist yet).
  byo_key_live     = try(data.azurerm_key_vault_secret.byo_key_encryption_key_live[0].value, "")
  byo_key_changing = nonsensitive(local.byo_key_live != "" && local.byo_key_live != var.byo_key_encryption_key)
  # Every key of the cloud ring, current and retired.
  cloud_keyring = concat([var.credential_encryption_key], local.credential_keys_previous)
}

# Read while retired BYO keys are configured, exactly like the cloud key's live
# read in main.tf. The count uses plan-known inputs only: the ARM listing can
# be unknown at plan time (a vault created or changed in the same apply), and
# an unknown count fails the plan, so it cannot select the instance.
# Existence is checked separately by the precondition: entering or re-entering
# byo-api with CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS set while the vault holds
# no BYO key fails closed with a runbook message instead of reading a secret
# this apply has yet to create; that first byo-api apply leaves the retired BYO
# list unset (README runbook).
data "azurerm_key_vault_secret" "byo_key_encryption_key_live" {
  count        = local.byo_keys_previous_configured ? 1 : 0
  name         = "cna-byo-key-encryption-key"
  key_vault_id = var.key_vault_id

  lifecycle {
    precondition {
      condition     = local.byo_key_exists
      error_message = "CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS is set but Key Vault holds no cna-byo-key-encryption-key yet. Run the first byo-api deploy with the retired BYO list unset, then set it again; see the README BYO keyring runbook."
    }
  }
}

resource "terraform_data" "byo_key_fingerprint" {
  count            = var.byo_keyring_enabled ? 1 : 0
  input            = sha256(var.byo_key_encryption_key)
  triggers_replace = sha256(var.byo_key_encryption_keys_previous)

  lifecycle {
    ignore_changes = [input]
  }
}

resource "terraform_data" "byo_key_expiry" {
  count            = var.byo_keyring_enabled ? 1 : 0
  input            = var.secret_expiration_date
  triggers_replace = sha256(var.byo_key_encryption_key)

  lifecycle {
    ignore_changes = [input]
  }
}

resource "terraform_data" "byo_keys_previous_expiry" {
  count            = local.byo_keys_previous_configured ? 1 : 0
  input            = var.secret_expiration_date
  triggers_replace = sha256(var.byo_key_encryption_keys_previous)

  lifecycle {
    ignore_changes = [input]
  }
}

resource "azurerm_key_vault_secret" "byo_key_encryption_key" {
  count           = var.byo_keyring_enabled ? 1 : 0
  name            = "cna-byo-key-encryption-key"
  value           = var.byo_key_encryption_key
  key_vault_id    = var.key_vault_id
  content_type    = "AES-256 key for encrypting BYO AI provider keys"
  expiration_date = terraform_data.byo_key_expiry[0].output

  lifecycle {
    precondition {
      condition     = nonsensitive(var.byo_key_encryption_key != "")
      error_message = "ai_mode is byo-api but CNA_BYO_KEY_ENCRYPTION_KEY is empty. Provision the independent BYO keyring first; see the README BYO keyring runbook."
    }

    precondition {
      condition     = nonsensitive(!contains(local.cloud_keyring, var.byo_key_encryption_key) && length(setintersection(toset(local.byo_keys_previous), toset(local.cloud_keyring))) == 0)
      error_message = "The BYO keyring (CNA_BYO_KEY_ENCRYPTION_KEY / CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS) shares a key with the cloud credential keyring. The two rings must be disjoint; see the README BYO keyring runbook."
    }

    # Rotation guard: the vault's live BYO key is the GitHub copy or is kept
    # as a retired BYO key. Vacuous when no retired BYO keys are configured.
    precondition {
      condition     = !local.byo_key_changing || nonsensitive(contains(local.byo_keys_previous, local.byo_key_live))
      error_message = "The BYO key in Key Vault (cna-byo-key-encryption-key) differs from CNA_BYO_KEY_ENCRYPTION_KEY and is not listed in CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS. Applying would make stored BYO provider keys unreadable; see the README BYO keyring runbook."
    }

    # Steady-state guard: with the retired list unchanged, the current BYO key
    # may only change when the rotation guard has vouched for it.
    precondition {
      condition     = nonsensitive(terraform_data.byo_key_fingerprint[0].output == sha256(var.byo_key_encryption_key)) || local.byo_key_changing
      error_message = "CNA_BYO_KEY_ENCRYPTION_KEY changed without keeping the outgoing key in CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS. Changing the current BYO key alone makes stored BYO provider keys unreadable; follow the README BYO keyring runbook."
    }

    postcondition {
      condition     = nonsensitive(self.value == var.byo_key_encryption_key)
      error_message = "cna-byo-key-encryption-key in Key Vault does not hold CNA_BYO_KEY_ENCRYPTION_KEY after this apply. The BYO key must be managed by Terraform from the GitHub secret; do not ignore its value."
    }
  }
}

resource "azurerm_key_vault_secret" "byo_key_encryption_keys_previous" {
  count           = local.byo_keys_previous_configured ? 1 : 0
  name            = "cna-byo-key-encryption-keys-previous"
  value           = var.byo_key_encryption_keys_previous
  key_vault_id    = var.key_vault_id
  content_type    = "Comma-separated retired AES-256 BYO provider keys (decrypt-only)"
  expiration_date = terraform_data.byo_keys_previous_expiry[0].output

  lifecycle {
    precondition {
      condition     = !contains(local.byo_keys_previous, azurerm_key_vault_secret.byo_key_encryption_key[0].value)
      error_message = "CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS contains the key currently stored in Key Vault as cna-byo-key-encryption-key. The retired list must hold only retired keys; see the README BYO keyring runbook."
    }
  }
}

# Latest versions after the write (see keyring_versions.tf for why).
data "azurerm_key_vault_secret" "byo_key_encryption_key_written" {
  count        = length(azurerm_key_vault_secret.byo_key_encryption_key)
  name         = azurerm_key_vault_secret.byo_key_encryption_key[count.index].name
  key_vault_id = var.key_vault_id

  depends_on = [azurerm_key_vault_secret.byo_key_encryption_key]
}

data "azurerm_key_vault_secret" "byo_key_encryption_keys_previous_written" {
  count        = length(azurerm_key_vault_secret.byo_key_encryption_keys_previous)
  name         = azurerm_key_vault_secret.byo_key_encryption_keys_previous[count.index].name
  key_vault_id = var.key_vault_id

  depends_on = [azurerm_key_vault_secret.byo_key_encryption_keys_previous]
}
