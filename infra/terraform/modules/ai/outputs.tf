output "foundry_resource_group_name" {
  value = var.resource_group_name
}

output "foundry_account_id" {
  value = azurerm_cognitive_account.foundry.id
}

output "foundry_account_name" {
  value = azurerm_cognitive_account.foundry.name
}

output "foundry_endpoint" {
  value = azurerm_cognitive_account.foundry.endpoint
}

output "foundry_project_id" {
  value = azapi_resource.foundry_project.id
}

output "foundry_project_name" {
  value = var.foundry_project_name
}

output "chat_deployment_name" {
  description = "Name of the chat model deployment; null when chat_deployment_enabled is false."
  value       = var.chat_deployment_enabled ? one(azurerm_cognitive_deployment.chat[*].name) : null
}

output "residency" {
  description = "Terraform-managed Foundry location and processing SKU, not a claim about unmanaged deployments."
  value = {
    workload_region         = var.location
    foundry_region          = azurerm_cognitive_account.foundry.location
    chat_deployment_sku     = one(azurerm_cognitive_deployment.chat[*].sku[0].name)
    chat_model_name         = one(azurerm_cognitive_deployment.chat[*].model[0].name)
    chat_model_version      = one(azurerm_cognitive_deployment.chat[*].model[0].version)
    chat_version_upgrade    = one(azurerm_cognitive_deployment.chat[*].version_upgrade_option)
    cross_region_authorized = var.foundry_allow_cross_region
  }
}
