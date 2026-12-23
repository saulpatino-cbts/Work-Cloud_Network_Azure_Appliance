# AzureRM 4.81 can plan the old version even when a value update writes a new
# one. Read the latest version after the corresponding write, separately from
# the pre-write live-key read used by the rotation guard.
data "azurerm_key_vault_secret" "credential_encryption_key_written" {
  name         = azurerm_key_vault_secret.credential_encryption_key.name
  key_vault_id = var.key_vault_id

  depends_on = [azurerm_key_vault_secret.credential_encryption_key]
}

data "azurerm_key_vault_secret" "credential_encryption_keys_previous_written" {
  count        = length(azurerm_key_vault_secret.credential_encryption_keys_previous)
  name         = azurerm_key_vault_secret.credential_encryption_keys_previous[count.index].name
  key_vault_id = var.key_vault_id

  depends_on = [azurerm_key_vault_secret.credential_encryption_keys_previous]
}
