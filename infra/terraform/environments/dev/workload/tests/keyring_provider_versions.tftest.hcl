# Exercise the shared runtime module with the locked AzureRM schema. Model its
# stale managed .version independently of the read that supplies the real URI.
mock_provider "azurerm" {
  mock_resource "azurerm_key_vault_secret" {
    defaults = {
      version        = "stale"
      versionless_id = "https://fixture.vault.azure.net/secrets/stale"
    }
  }
}

mock_provider "azapi" {
  override_during = plan

  mock_data "azapi_resource_list" {
    defaults = {
      output = { current_exists = true, current = 1893456000 }
    }
  }
}

variables {
  resource_group_name                 = "rg-cna-dev-weu"
  storage_account_id                  = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.Storage/storageAccounts/fixture"
  key_vault_id                        = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-cna-dev-weu/providers/Microsoft.KeyVault/vaults/fixture"
  managed_identity_principal_id       = "44444444-4444-4444-8444-444444444444"
  fixture_value                       = "synthetic-test-only"
  database_url                        = var.fixture_value
  nextauth_secret                     = var.fixture_value
  entra_client_secret                 = var.fixture_value
  api_token                           = var.fixture_value
  fixture_expiration                  = "2030-01-01T00:00:00Z"
  secret_expiration_date              = var.fixture_expiration
  credential_encryption_key           = base64encode("11111111111111111111111111111111")
  credential_encryption_keys_previous = base64encode("22222222222222222222222222222222")
  fixture_current_old                 = "current-old"
  fixture_current_new                 = "current-new"
  fixture_previous_old                = "previous-old"
  fixture_previous_new                = "previous-new"
  fixture_current_uri                 = "https://fixture.vault.azure.net/secrets/cna-credential-encryption-key"
  fixture_previous_uri                = "https://fixture.vault.azure.net/secrets/cna-credential-encryption-keys-previous"
  location                            = "westeurope"
  api_identity_name                   = "cna-dev-weu-id-api"
  api_key_vault_secret_refs           = ["database-url", "api-token"]
}

override_data {
  target          = data.azurerm_key_vault_secret.credential_encryption_key_live
  override_during = plan
  values          = { value = base64encode("11111111111111111111111111111111") }
}

override_data {
  target          = data.azurerm_key_vault_secret.credential_encryption_key_written
  override_during = plan
  values          = { id = "https://fixture.vault.azure.net/secrets/cna-credential-encryption-key/current-new" }
}

override_data {
  target          = data.azurerm_key_vault_secret.credential_encryption_keys_previous_written[0]
  override_during = plan
  values          = { id = "https://fixture.vault.azure.net/secrets/cna-credential-encryption-keys-previous/previous-new" }
}

run "first_deploy" {
  module {
    source = "../../../modules/runtime"
  }
  variables {
    credential_encryption_key           = base64encode("00000000000000000000000000000000")
    credential_encryption_keys_previous = ""
  }
  override_data {
    target = data.azapi_resource_list.credential_key_expiry
    values = { output = { current_exists = false, current = null } }
  }
  override_data {
    target          = data.azurerm_key_vault_secret.credential_encryption_key_written
    override_during = plan
    values          = { id = "https://fixture.vault.azure.net/secrets/cna-credential-encryption-key/current-old" }
  }
  assert {
    condition     = output.credential_encryption_key_secret_version == var.fixture_current_old && output.credential_encryption_keys_previous_secret_id == null && output.credential_encryption_keys_previous_secret_version == null
    error_message = "A first deploy must read its new current version and must not read an absent previous secret."
  }
}

run "rotate_and_preserve_outgoing_key" {
  module {
    source = "../../../modules/runtime"
  }
  variables {
    credential_encryption_keys_previous = join(",", [base64encode("00000000000000000000000000000000"), base64encode("22222222222222222222222222222222")])
  }
  override_data {
    target          = data.azurerm_key_vault_secret.credential_encryption_key_live
    override_during = plan
    values          = { value = base64encode("00000000000000000000000000000000") }
  }
  override_data {
    target          = data.azurerm_key_vault_secret.credential_encryption_keys_previous_written[0]
    override_during = plan
    values          = { id = "https://fixture.vault.azure.net/secrets/cna-credential-encryption-keys-previous/previous-old" }
  }
  assert {
    condition     = output.credential_encryption_key_secret_id == join("/", [var.fixture_current_uri, var.fixture_current_new]) && output.credential_encryption_key_secret_version == var.fixture_current_new
    error_message = "After writing a new current key, its URI and version marker must follow the post-write read, not the stale managed version."
  }
  assert {
    condition     = output.credential_encryption_keys_previous_secret_id == join("/", [var.fixture_previous_uri, var.fixture_previous_old]) && output.credential_encryption_keys_previous_secret_version == var.fixture_previous_old
    error_message = "Initial retired keys must use the version returned after the list is created."
  }
}

run "previous_write_leaves_current_version_known" {
  command = plan
  module {
    source = "../../../modules/runtime"
  }
  assert {
    condition     = output.credential_encryption_key_secret_version == var.fixture_current_new
    error_message = "A write of only the previous secret must not defer the unchanged current-key version."
  }
}

run "update_only_previous_list" {
  module {
    source = "../../../modules/runtime"
  }
  assert {
    condition     = output.credential_encryption_keys_previous_secret_id == join("/", [var.fixture_previous_uri, var.fixture_previous_new]) && output.credential_encryption_keys_previous_secret_version == var.fixture_previous_new
    error_message = "Dropping a retired key must update both previous-list outputs even when the managed version is stale."
  }
  assert {
    condition     = output.credential_encryption_key_secret_id == run.rotate_and_preserve_outgoing_key.credential_encryption_key_secret_id && output.credential_encryption_key_secret_version == run.rotate_and_preserve_outgoing_key.credential_encryption_key_secret_version
    error_message = "An unchanged current key must retain its URI and version marker."
  }
}

run "unchanged_keyring_is_known_at_plan" {
  command = plan
  module {
    source = "../../../modules/runtime"
  }
  assert {
    condition     = output.credential_encryption_key_secret_version == var.fixture_current_new && output.credential_encryption_keys_previous_secret_version == var.fixture_previous_new
    error_message = "A no-op must not defer either version read to apply."
  }
}

run "current_write_leaves_previous_version_known" {
  command = plan
  module {
    source = "../../../modules/runtime"
  }
  # Model a current-only managed change without violating the rotation guard.
  override_data {
    target = data.azapi_resource_list.credential_key_expiry
    values = { output = { current_exists = true, current = 1893455999 } }
  }
  assert {
    condition     = output.credential_encryption_keys_previous_secret_version == var.fixture_previous_new
    error_message = "A write of only the current secret must not defer the unchanged previous-list version."
  }
}

run "remove_previous_list" {
  command = plan
  module {
    source = "../../../modules/runtime"
  }
  variables {
    credential_encryption_keys_previous = ""
  }
  assert {
    condition     = length(data.azurerm_key_vault_secret.credential_encryption_keys_previous_written) == 0 && output.credential_encryption_keys_previous_secret_id == null && output.credential_encryption_keys_previous_secret_version == null && output.credential_encryption_key_secret_version == var.fixture_current_new
    error_message = "A scheduled previous-list deletion must not defer the current version or leave a previous-list read or output."
  }
}
