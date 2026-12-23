variable "resource_group_name" {
  description = "Resource group name containing the Key Vault"
  type        = string
}

variable "private_endpoint_settle_duration" {
  description = "Stabilization delay before creating private endpoints, allowing their target resources (Cognitive Services/Foundry account, storage, Key Vault) to reach a terminal provisioning state. Prevents 'RequestConflict: provisioning state is not terminal' on private endpoint creation."
  type        = string
  default     = "45s"
}

variable "location" {
  description = "Azure location"
  type        = string
}

variable "name_prefix" {
  description = "Normalized name prefix for security resources"
  type        = string
}

variable "frontdoor_waf_mode" {
  description = "Azure Front Door WAF policy mode. Signed off as 'Prevention' per GitHub issue #111 — the /auth/* exclusion set (QueryStringArgNames for OAuth callback params, RequestHeaderNames for the Auth.js Next-Action header) is the approved mitigation for the Default Rule Set false positives on the sign-in path. The rule set type and version themselves are pinned, with their Microsoft Learn citations, in locals.tf."
  type        = string
  default     = "Prevention"

  validation {
    condition     = contains(["Detection", "Prevention"], var.frontdoor_waf_mode)
    error_message = "frontdoor_waf_mode must be Detection or Prevention."
  }
}

variable "key_vault_id" {
  description = "Key Vault resource ID"
  type        = string
}

variable "key_vault_name" {
  description = "Key Vault name"
  type        = string
}

variable "api_container_app_id" {
  description = "API Container App resource ID"
  type        = string
}

variable "api_container_app_fqdn" {
  description = "API Container App FQDN (internal, kept for reference)"
  type        = string
}

variable "web_container_app_fqdn" {
  description = "Web (Next.js) Container App FQDN — used as Azure Front Door origin host"
  type        = string
}

variable "web_container_app_id" {
  description = "Web (Next.js) Container App resource ID"
  type        = string
}

variable "container_app_environment_id" {
  description = "Container Apps managed environment resource ID used for Front Door Private Link"
  type        = string
}

variable "frontdoor_custom_domain_host_name" {
  description = "Optional custom domain hostname for Azure Front Door"
  type        = string
  default     = ""
}

variable "frontdoor_custom_domain_dns_zone_id" {
  description = "Optional resource ID of the customer's public Azure DNS zone that holds frontdoor_custom_domain_host_name (#156, mirroring AWS route53_zone_id). When set, the appliance writes the Front Door `_dnsauth` ownership-validation TXT record in that zone. The customer still owns the CNAME that routes traffic to Front Door; Front Door can issue its managed certificate after DNS validation and domain routing are complete. Null (the default) leaves the custom domain exactly as before: no DNS record or zone lookup. The zone must be in the deployment subscription and workload resource group, where the environment identity has Network Contributor. If the TXT record set already exists, import it to module.security.azurerm_dns_txt_record.frontdoor_validation[0] before apply, declare every non-Front-Door value in frontdoor_custom_domain_dns_txt_additional_values, and set frontdoor_custom_domain_dns_txt_ttl to its current TTL."
  type        = string
  default     = null

  validation {
    condition = var.frontdoor_custom_domain_dns_zone_id == null ? true : can(regex(
      "(?i)^/subscriptions/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/resourceGroups/[^/]+/providers/Microsoft\\.Network/dnszones/[^/]+$",
      var.frontdoor_custom_domain_dns_zone_id
    ))
    error_message = "frontdoor_custom_domain_dns_zone_id must be a public Azure DNS zone resource ID: /subscriptions/<subscription-guid>/resourceGroups/<rg>/providers/Microsoft.Network/dnszones/<zone>."
  }

  validation {
    condition     = var.frontdoor_custom_domain_dns_zone_id == null || var.frontdoor_custom_domain_host_name != ""
    error_message = "frontdoor_custom_domain_dns_zone_id can only be set when frontdoor_custom_domain_host_name is also configured."
  }

  validation {
    condition     = var.frontdoor_custom_domain_dns_zone_id == null || var.frontdoor_certificate_type == "ManagedCertificate"
    error_message = "frontdoor_custom_domain_dns_zone_id is for Front Door managed-certificate validation; leave it unset when using a customer-managed certificate."
  }
}

variable "frontdoor_custom_domain_dns_txt_additional_values" {
  description = "Additional TXT strings in the same Front Door `_dnsauth` record set that must be preserved. When adopting an existing record set, declare every non-Front-Door value here before applying; Terraform owns the entire TXT set after import."
  type        = set(string)
  default     = []

  validation {
    condition     = alltrue([for value in var.frontdoor_custom_domain_dns_txt_additional_values : trimspace(value) != ""])
    error_message = "frontdoor_custom_domain_dns_txt_additional_values cannot contain empty or whitespace-only values."
  }
}

variable "frontdoor_custom_domain_dns_txt_ttl" {
  description = "TTL in seconds for the Front Door `_dnsauth` TXT record set. Set this to the existing TTL when importing an existing record set."
  type        = number
  default     = 3600

  validation {
    condition     = var.frontdoor_custom_domain_dns_txt_ttl > 0 && floor(var.frontdoor_custom_domain_dns_txt_ttl) == var.frontdoor_custom_domain_dns_txt_ttl
    error_message = "frontdoor_custom_domain_dns_txt_ttl must be a positive whole number of seconds."
  }
}

variable "frontdoor_certificate_type" {
  description = "Certificate type for Front Door custom domain TLS"
  type        = string
  default     = "ManagedCertificate"
}

variable "frontdoor_minimum_tls_version" {
  description = "Minimum TLS version for Front Door custom domain TLS"
  type        = string
  default     = "TLS12"
}

variable "frontdoor_secret_versionless_id" {
  description = "Optional Key Vault certificate secret versionless ID for customer-managed Front Door TLS"
  type        = string
  default     = null
}

variable "frontdoor_private_link_enabled" {
  description = "Whether Azure Front Door should connect to the Container Apps origin over Private Link."
  type        = bool
  default     = false
}

variable "frontdoor_private_link_target_type" {
  description = "Target subresource used for the Front Door Private Link origin."
  type        = string
  default     = "managedEnvironments"
}

variable "frontdoor_private_link_request_message" {
  description = "Request message used when Azure Front Door creates the private endpoint connection."
  type        = string
  default     = "Azure Front Door Private Link request for CNA web origin"
}

variable "virtual_network_id" {
  description = "Virtual network ID used for private DNS links"
  type        = string
}

variable "private_endpoint_subnet_id" {
  description = "Subnet ID used for private endpoints"
  type        = string
}

variable "storage_account_id" {
  description = "Storage account resource ID for private endpoint"
  type        = string
}

variable "storage_account_name" {
  description = "Storage account name for private DNS wiring"
  type        = string
}

variable "foundry_account_id" {
  description = "Azure AI Foundry account resource ID for private endpoint wiring. Null skips the Foundry private endpoint (ai_mode = byo-api provisions no Foundry account)."
  type        = string
  default     = null
}

variable "secret_expiration_date" {
  description = "RFC3339 expiration timestamp applied to Terraform-managed Key Vault secrets"
  type        = string
  default     = "2027-12-31T23:59:59Z"
}
variable "frontdoor_certificate_pfx_path" {
  description = "File path to the PFX certificate for Front Door"
  type        = string
  default     = null
}

variable "frontdoor_certificate_pfx_password" {
  description = "Password for the PFX certificate"
  type        = string
  sensitive   = true
  default     = null
}
