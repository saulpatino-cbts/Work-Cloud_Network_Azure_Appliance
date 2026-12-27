variable "tenant_id" {
  description = "Azure tenant ID"
  type        = string
  validation {
    condition     = can(regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", var.tenant_id)) && var.tenant_id != "00000000-0000-0000-0000-000000000000"
    error_message = "Supply the client tenant UUID, not a placeholder."
  }
}

variable "location" {
  description = "Azure region for the CNA Platform deployment, e.g. eastus or westeurope. You must set this; there is no default so no region is ever assumed for you. See the Azure regions list: https://learn.microsoft.com/azure/reliability/regions-list"
  type        = string

  validation {
    condition     = length(trimspace(var.location)) > 0
    error_message = "Set location to your chosen Azure region (for example eastus). It has no default on purpose."
  }
}

variable "region_short" {
  description = "Short code for your region, used inside resource names so they stay readable and unique, e.g. eus for eastus or weu for westeurope. You choose it; there is no default."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9]{2,8}$", var.region_short))
    error_message = "Set region_short to a short lowercase code (2-8 letters/digits), for example eus for East US."
  }
}

variable "environment" {
  description = "Deployment environment"
  type        = string
  default     = "prod"
}

variable "project_name" {
  description = "Project name prefix"
  type        = string
  default     = "cna"
}

variable "vnet_address_space" {
  description = "Address space for the platform virtual network."
  type        = list(string)
  default     = ["10.50.0.0/16"]
  nullable    = false
}

variable "subnet_container_apps_infra_prefixes" {
  description = "Address prefixes for the Container Apps infrastructure subnet."
  type        = list(string)
  default     = ["10.50.0.0/23"]
  nullable    = false
}

variable "subnet_private_endpoints_prefixes" {
  description = "Address prefixes for the private endpoints subnet."
  type        = list(string)
  default     = ["10.50.2.0/24"]
  nullable    = false
}

variable "subnet_database_prefixes" {
  description = "Address prefixes for the database (PostgreSQL delegated) subnet."
  type        = list(string)
  default     = ["10.50.3.0/24"]
  nullable    = false
}

variable "subnet_firewall_prefixes" {
  description = "Address prefixes for the Azure Firewall subnet."
  type        = list(string)
  default     = ["10.50.4.0/26"]
  nullable    = false
}

variable "firewall_sku_tier" {
  description = "Azure Firewall and policy tier. Standard for fresh installs; explicitly keep Premium for existing Premium installs until a reviewed migration."
  type        = string
  default     = "Standard"
  nullable    = false

  validation {
    condition     = contains(["Standard", "Premium"], var.firewall_sku_tier)
    error_message = "Select Standard or explicitly opt into Premium."
  }
}

variable "ai_mode" {
  description = "AI provisioning mode of the workload this platform hosts (saas | byo-api). Must match the workload root's ai_mode: byo-api opens firewall egress to the bring-your-own AI providers, which saas does not need (Azure OpenAI is reached over a private endpoint)."
  type        = string
  default     = "saas"
  nullable    = false

  validation {
    condition     = contains(["saas", "byo-api"], var.ai_mode)
    error_message = "ai_mode must be \"saas\" or \"byo-api\"."
  }
}

variable "enable_byo_api" {
  description = "R-021 deploy gate (AZURE #32, core #179). byo-api sends customer data to public AI providers, so it deploys only when this is true; default false makes ai_mode = \"byo-api\" fail validation. scripts/ci/validate_client_config.sh sets it from the CNA_ENABLE_BYO_API Actions variable (deploy) or from the recorded catalog mode (drift)."
  type        = bool
  default     = false
  nullable    = false

  validation {
    condition     = var.enable_byo_api || var.ai_mode != "byo-api"
    error_message = "ai_mode = \"byo-api\" requires enable_byo_api = true (Actions variable CNA_ENABLE_BYO_API=true), set only after the owner approves BYO for this appliance (AZURE #32)."
  }
}

variable "manage_diagnostic_settings" {
  description = "Whether Terraform manages per-resource diagnostic settings. Defaults FALSE: on an Azure Landing Zone the DeployIfNotExists policy ('setByPolicy-*') already owns diagnostics, and managing our own races the policy's remediation (azurerm 'already exists / needs import'). The only way to turn it on is to export TF_VAR_manage_diagnostic_settings=true on this root's plan and apply steps in 210-deploy. The ALZ_DIAGNOSTICS_MANAGE repository variable does NOT reach this input: 210's ALZ detection is advisory only, because it runs as the deploy identity, which cannot read the management-group-scoped policy assignment and so false-negatives. Turn it on only on a non-governed subscription, or to dual-ship to a different workspace and accept the create-race."
  type        = bool
  default     = false
}

variable "byo_ai_providers" {
  description = "Explicit client-approved BYO egress providers. No keys. Empty keeps both public AI endpoints closed."
  type        = set(string)
  default     = []
  nullable    = false
  validation {
    condition     = alltrue([for provider in var.byo_ai_providers : contains(["anthropic", "openai"], provider)]) && (var.ai_mode != "byo-api" || length(var.byo_ai_providers) > 0)
    error_message = "byo-api requires one or more explicitly approved providers: anthropic and/or openai."
  }
}

variable "image_repository" {
  description = "The core's catalog v2 vendor ACR repository (<registry>[-<hash>].azurecr.io/<name>) the workload pulls its images from, or \"\" for Docker Hub (AZURE #134). The Container Apps egress goes through this root's firewall, so its login server is added to the baseline application rule. Must match the workload root's image_repository: 210 passes both from the registry policy-gates verified in, and 350/360 from the release record."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.image_repository == "" || can(regex("^[a-z0-9]{5,50}(-[a-z0-9]{1,16})?\\.azurecr\\.io/[a-z0-9._/-]+$", var.image_repository))
    error_message = "image_repository must be \"\" (Docker Hub) or an ACR repository reference: <registry>[-<hash>].azurecr.io/<name>."
  }
}

variable "image_registry_data_endpoints" {
  description = "Comma-separated dedicated data endpoints of the vendor ACR (<registry>.<region>.data.azurecr.io, one per region the registry is replicated to that this environment pulls from), or \"\" (AZURE #134). Image layers are served from the data endpoint, not the login server, so a pull through the firewall needs them; they are an owner input because the region and replication are the vendor's. Opened only while image_repository is set. A registry without dedicated data endpoints serves layers from *.blob.core.windows.net, which this root deliberately never opens. Set by 210 and the drift plans from the VENDOR_ACR_DATA_ENDPOINTS repository variable."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition = alltrue([
      for endpoint in split(",", var.image_registry_data_endpoints) :
      trimspace(endpoint) == "" || can(regex("^[a-z0-9]{5,50}(-[a-z0-9]{1,16})?\\.[a-z0-9]+\\.data\\.azurecr\\.io$", trimspace(endpoint)))
    ])
    error_message = "image_registry_data_endpoints must be \"\" or a comma-separated list of ACR dedicated data endpoints: <registry>.<region>.data.azurecr.io."
  }

  validation {
    condition = var.image_repository == "" || alltrue([
      for endpoint in split(",", var.image_registry_data_endpoints) :
      trimspace(endpoint) == "" || startswith(trimspace(endpoint), "${split("-", split(".", var.image_repository)[0])[0]}.") || startswith(trimspace(endpoint), "${split("-", split(".", var.image_repository)[0])[0]}-")
    ])
    error_message = "Every image_registry_data_endpoints entry must belong to the registry image_repository names (<registry>.<region>.data.azurecr.io)."
  }
}
