variable "resource_group_name" {
  description = "Workload resource group name for observability resources."
  type        = string
}

variable "location" {
  description = "Azure region of the workload resource group."
  type        = string
}

variable "name_prefix" {
  description = "Normalized name prefix for AI resources."
  type        = string
}

variable "environment" {
  description = "Deployment environment."
  type        = string
}

variable "tags" {
  description = "Tags applied to AI resources."
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "foundry_location" {
  description = "Explicit client-approved Azure region for Microsoft Foundry resources."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z0-9]+$", var.foundry_location))
    error_message = "Select an explicit Foundry region using its canonical Azure region identifier."
  }
}

variable "foundry_allow_cross_region" {
  description = "Acknowledge a Foundry account outside the workload region after reviewing client residency requirements."
  type        = bool
  default     = false
  nullable    = false
}

variable "foundry_account_name" {
  description = "Microsoft Foundry AI Services account name."
  type        = string
}

variable "foundry_project_name" {
  description = "Microsoft Foundry project name."
  type        = string
}

variable "chat_deployment_enabled" {
  description = "Create the chat model deployment on the Foundry account. Off by default so existing consumers opt in explicitly (AVM TFNFR34)."
  type        = bool
  default     = false
  nullable    = false
}

variable "chat_deployment_name" {
  description = "Deployment (alias) name the app references via AZURE_OPENAI_DEPLOYMENT."
  type        = string
  default     = "gpt-chat-latest"
}

variable "chat_model_name" {
  description = "Client-approved OpenAI model for the selected region and SKU. Required with chat_model_version for Standard; broader SKUs can retain the legacy pin."
  type        = string
  default     = null
}

variable "chat_model_version" {
  description = "Pinned model version. Supply together with chat_model_name."
  type        = string
  default     = null
}

variable "chat_deployment_sku_name" {
  description = "Standard restricts inference to the Foundry geography; explicitly select DataZoneStandard or GlobalStandard only after client approval."
  type        = string
  default     = "Standard"
  nullable    = false

  validation {
    condition     = contains(["Standard", "DataZoneStandard", "GlobalStandard"], var.chat_deployment_sku_name)
    error_message = "Select Standard, DataZoneStandard, or GlobalStandard."
  }

  validation {
    condition = !var.chat_deployment_enabled || (
      (var.chat_model_name == null && var.chat_model_version == null && var.chat_deployment_sku_name != "Standard") ||
      (can(regex("^gpt-(4(o(-mini)?|\\.[0-9]+(-mini|-nano)?)|5(\\.[0-9]+)?(-chat|-mini|-nano|-sol)?|6(\\.[0-9]+)?-sol)$", var.chat_model_name)) && can(regex("^[a-zA-Z0-9][a-zA-Z0-9.-]*$", var.chat_model_version)))
    )
    error_message = "Standard requires a supported GPT chat model and version in the Foundry region. For other SKUs, supply both or neither."
  }
}

variable "chat_deployment_capacity" {
  description = "Deployment capacity in 1K-TPM units (100 = 100K tokens/min). Sized for the sectioned Comprehensive Assessment generator (concurrent section calls) plus chat/analysis traffic."
  type        = number
  default     = 100
}
