variable "api_image" {
  description = "Container image for CNA API, pinned reference docker.io/<namespace>/cna:api-sha-<7>@sha256:<digest>"
  type        = string
}

variable "web_image" {
  description = "Container image for CNA Web (Next.js 15), pinned reference docker.io/<namespace>/cna:web-sha-<7>@sha256:<digest>"
  type        = string
}

variable "resource_group_name" {
  description = "Resource group name for compute resources"
  type        = string
}

variable "location" {
  description = "Azure location"
  type        = string
}

variable "name_prefix" {
  description = "Normalized name prefix for compute resources"
  type        = string
}

variable "tags" {
  description = "Tags applied to compute resources"
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "container_registry_server" {
  description = "Container registry server used by Container Apps"
  type        = string
  default     = "docker.io"
}

variable "container_registry_username" {
  description = "Username for private container registry pulls. Required for Docker Hub private repositories."
  type        = string
  default     = ""
}

variable "container_registry_password" {
  description = "Token or password for private container registry pulls. Required for Docker Hub private repositories."
  type        = string
  sensitive   = true
  default     = ""
}

variable "container_app_min_replicas" {
  description = "Minimum replicas for Container Apps"
  type        = number
  default     = 1
}

variable "container_app_max_replicas" {
  description = "Maximum replicas for Container Apps"
  type        = number
  default     = 3
}

variable "container_app_revision_mode" {
  description = "Revision mode for Container Apps"
  type        = string
  default     = "Single"
}

variable "log_analytics_workspace_id" {
  description = "Resource ID of the Log Analytics workspace (created in the platform landing zone) that the Container App Environment and app diagnostics send to."
  type        = string
}

# FinOps: scale-to-zero for idle environments
variable "enable_scale_to_zero" {
  description = "Override min_replicas to 0 for all Container Apps. Major cost saving for dev (no charge when idle). Not recommended for prod — adds cold-start latency."
  type        = bool
  default     = false
}

variable "api_target_port" {
  description = "Ingress target port for API container app"
  type        = number
  default     = 8080
}

variable "web_target_port" {
  description = "Ingress target port for web container app (Next.js)"
  type        = number
  default     = 3000
}

variable "container_apps_peer_to_peer_encryption_enabled" {
  description = <<-EOT
    Whether the Container Apps environment encrypts traffic between apps inside it
    (peer-to-peer TLS encryption). Keep this true.

    Microsoft documents that this is OFF by default and that, without it, "traffic between
    container apps in the same environment uses HTTP" — plaintext on the environment's
    subnet. cna-web calls cna-api over that hop and presents CNA_API_TOKEN as a bearer
    token on every request, so the hop carries a credential.
    https://learn.microsoft.com/azure/container-apps/ingress-environment-configuration#peer-to-peer-encryption-in-the-azure-container-apps-environment

    With it on, Azure Container Apps encrypts every leg with a private certificate it
    manages itself: "Calls made from app A to app B using app B's app name are sent
    directly to app B and are TLS encrypted." That is exactly the call cna-web makes, so
    CNA_API_INTERNAL_URL stays spelled `http://<app-name>` — the scheme the application
    speaks to its local proxy, not what travels on the wire. Microsoft's own guidance is
    that the application "usually doesn't need to care whether the traffic is encrypted".
    https://learn.microsoft.com/azure/spring-apps/migration/migrate-to-azure-container-apps-custom-domain#inter-application-traffic

    Changing the URL to `https://` instead of enabling this would NOT be equivalent and is
    deliberately not done. A call to an app's FQDN is routed through the edge ingress proxy,
    which terminates TLS; the proxy-to-app leg is still plaintext unless this setting is on.
    Microsoft also warns that internal HTTPS needs the caller to handle certificate
    verification itself, "because the domain name might not match the certificate's Common
    Name (CN) or Subject Alternative Name (SAN)".

    Cost: none documented. The documented cost is performance — enabling it "may increase
    response latency and reduce maximum throughput in high-load scenarios".

    In azurerm this single argument sets both ARM properties the feature uses,
    `peerAuthentication.mtls.enabled` and `peerTrafficConfiguration.encryption.enabled`.
    The guard scripts/ci/test_container_apps_peer_encryption.py fails the build if this
    drifts while the internal URL is still plaintext-spelled.

    WRITE-ONLY FROM TERRAFORM'S POINT OF VIEW (AZURE #114). The provider's Read function
    refreshes only `peerAuthentication.mtls.enabled`; it never reads
    `peerTrafficConfiguration.encryption.enabled` back. If peer-to-peer encryption is
    turned off out of band, state still says true and `terraform plan` reports NO DRIFT.
    A clean plan is therefore not evidence that the hop is encrypted. The only live check
    is the post-deploy step in 210-deploy.yml, whose verdict the verify job's evaluator
    requires before it will call a release healthy. See the note in providers.tf for when
    an azurerm bump makes that workaround unnecessary.
  EOT
  type        = bool
  default     = true
  nullable    = false
}

variable "api_env_vars" {
  description = "Plain environment variables for the API container app"
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "web_env_vars" {
  description = "Plain environment variables for the web container app"
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "api_secret_env_vars" {
  description = "Secret-backed env vars for the API Container App. Map key is env var name, value is secret name."
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "web_secret_env_vars" {
  description = "Secret-backed env vars for the web Container App. Map key is env var name, value is secret name."
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "container_app_secrets" {
  description = "Secrets injected into all Container Apps. Map key is secret name, value is secret value."
  type        = map(string)
  default     = {}
  nullable    = false
  sensitive   = true

  validation {
    # Secret names are unique per Container App across all sources (registry
    # password, plain secrets, KV references). A collision fails at the
    # Container Apps API during apply, not at `terraform plan` — catching it
    # here surfaces the error immediately instead of mid-apply.
    condition     = length(setintersection(nonsensitive(keys(var.container_app_secrets)), keys(var.container_app_kv_secrets))) == 0
    error_message = "container_app_secrets and container_app_kv_secrets must not share secret names — each Container App secret name must be unique across all sources."
  }
}

variable "container_apps_internal_only" {
  description = <<-EOT
    Whether the Container Apps environment uses an internal load balancer (Internal virtual IP).
    Keep this true: an Internal virtual IP has no internet-facing endpoint at all, so the only
    route to the web Container App is the Azure Front Door Private Link origin, behind the WAF.

    With an External virtual IP the environment does have an internet-facing endpoint, and only
    the mutable `container_apps_public_network_access` setting keeps traffic off it — flipping
    that one property to "Enabled" (in Terraform, in the portal, or by a policy remediation)
    would publish the web Container App with no WAF in front of it. Microsoft documents that an
    Internal virtual IP permits only public network access "Disabled" and that the setting
    cannot be changed to accept traffic from the internet, which turns the control from a
    setting into a property of the resource.
    https://learn.microsoft.com/azure/container-apps/networking#public-network-access

    DESTRUCTIVE: `internal_load_balancer_enabled` forces replacement of
    azurerm_container_app_environment. Changing this value recreates the environment and every
    Container App inside it, not an in-place update. Requires a maintenance window once an
    environment has actually been deployed.

    Setting this true requires infrastructure_subnet_id, which both workload roots supply.
  EOT
  type        = bool
  default     = true

  validation {
    # azurerm documents internal_load_balancer_enabled as settable to true only when
    # infrastructure_subnet_id is specified, and infrastructure_subnet_id defaults to null.
    # Without this the module's own default pair (true + null) could not be applied, and a
    # caller that supplied no subnet would only find out from the Azure API during apply.
    condition     = !var.container_apps_internal_only || var.infrastructure_subnet_id != null
    error_message = "container_apps_internal_only = true requires infrastructure_subnet_id: an Internal virtual IP has to be placed in a delegated infrastructure subnet."
  }
}

variable "container_apps_public_network_access" {
  description = <<-EOT
    Public network access mode for the Container Apps environment. Azure Front Door reaches the
    web Container App over Private Link, so this is "Disabled".

    "Disabled" is the only value Azure supports alongside the Internal virtual IP that
    container_apps_internal_only defaults to, so the default here must match: an Internal
    virtual IP with "Enabled" is not a configuration Azure accepts.
    https://learn.microsoft.com/azure/container-apps/networking#public-network-access
  EOT
  type        = string
  default     = "Disabled"

  validation {
    condition     = contains(["Enabled", "Disabled"], var.container_apps_public_network_access)
    error_message = "container_apps_public_network_access must be Enabled or Disabled."
  }

  validation {
    # An Internal virtual IP supports only public network access "Disabled"; Azure rejects
    # the Internal + "Enabled" pair. Refusing it here turns an apply-time API error into a
    # plan-time one, and stops a caller from requesting an unsupported exposure posture.
    # https://learn.microsoft.com/azure/container-apps/networking#public-network-access
    condition     = !(var.container_apps_internal_only && var.container_apps_public_network_access == "Enabled")
    error_message = "container_apps_public_network_access must be \"Disabled\" when container_apps_internal_only is true: an Internal virtual IP cannot accept traffic from the internet."
  }
}

variable "container_app_environment_workload_profiles" {
  description = "Optional workload profiles for the Container Apps environment. Required for features such as Azure Front Door Private Link origins."
  type = list(object({
    name                  = string
    workload_profile_type = string
    minimum_count         = optional(number)
    maximum_count         = optional(number)
  }))
  default  = []
  nullable = false
}

variable "web_ingress_ip_security_restrictions" {
  description = "Optional IP-based ingress restrictions for the public web Container App. Use this to constrain direct-origin access when the selected edge pattern cannot yet use private origins."
  type = list(object({
    name             = string
    action           = string
    ip_address_range = string
    description      = optional(string)
  }))
  default  = []
  nullable = false
}

variable "infrastructure_subnet_id" {
  description = "Subnet ID delegated to the Container Apps managed environment infrastructure"
  type        = string
  default     = null
}

variable "container_app_environment_infrastructure_resource_group_name" {
  description = "Deterministic name for the Azure-managed infrastructure resource group that backs the Container Apps environment."
  type        = string
  default     = null
}

variable "key_vault_reference_identity_id" {
  description = "Resource ID of the user-assigned managed identity used to read Key Vault secret references. Required when container_app_kv_secrets is non-empty."
  type        = string
  default     = null
}

variable "api_identity_id" {
  description = "Resource ID of the dedicated user-assigned identity cna-api runs as (AZURE #199): its only user-assigned identity, the identity its Key Vault references resolve with, and its ACR pull identity. null keeps cna-api on key_vault_reference_identity_id, as before #199. Web and the re-encryption jobs always use key_vault_reference_identity_id."
  type        = string
  default     = null

  validation {
    condition     = var.api_identity_id == null || can(regex("(?i)^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\\.ManagedIdentity/userAssignedIdentities/[^/]+$", var.api_identity_id))
    error_message = "api_identity_id must be null or a user-assigned managed identity resource ID."
  }

  # The point of a dedicated identity is that it is not the shared one.
  validation {
    condition     = var.api_identity_id == null || var.api_identity_id != var.key_vault_reference_identity_id
    error_message = "api_identity_id must differ from key_vault_reference_identity_id: cna-api must not run as the identity that can read the whole vault."
  }
}
variable "container_app_kv_secrets" {
  description = "Key Vault secret references for Container Apps. Map key is secret name; value is a versionless KV secret URI (e.g. https://vault.vault.azure.net/secrets/mysecret). Azure auto-refreshes these within 30 min when the secret version changes."
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "api_excluded_kv_secret_names" {
  description = "Names from container_app_kv_secrets that cna-api must NOT attach (web and the re-encrypt jobs still attach every entry). Used to keep the retired credential keys off api in saas mode (issue #140)."
  type        = set(string)
  default     = []
  nullable    = false

  validation {
    condition     = length(setsubtract(var.api_excluded_kv_secret_names, keys(var.container_app_kv_secrets))) == 0
    error_message = "api_excluded_kv_secret_names may only name entries of container_app_kv_secrets."
  }
}

# ─── credential re-encryption jobs (issue #140) ─────────────────────────────
variable "credential_reencrypt_command" {
  description = "Command the credential re-encryption jobs run in the web image, relative to the image's working directory. The dry-run job adds no arguments; the apply job adds --apply. Published by the core repository (CORE #165)."
  type        = list(string)
  default     = ["node", "credential-tools/scripts/reencrypt-credentials.mjs"]
  nullable    = false

  validation {
    condition     = length(var.credential_reencrypt_command) > 0
    error_message = "credential_reencrypt_command must name a program to run."
  }
}

variable "credential_reencrypt_replica_timeout_seconds" {
  description = "Maximum run time of one credential re-encryption execution, in seconds. Re-encryption walks every stored credential, so this is generous; the job is never retried automatically."
  type        = number
  default     = 1800
  nullable    = false

  validation {
    condition     = var.credential_reencrypt_replica_timeout_seconds >= 60 && var.credential_reencrypt_replica_timeout_seconds <= 86400
    error_message = "credential_reencrypt_replica_timeout_seconds must be between 60 and 86400."
  }
}

variable "image_repository" {
  description = "The core's catalog v2 vendor ACR repository (<registry>[-<hash>].azurecr.io/<name>) the images are pulled from by digest, or \"\" for Docker Hub (AZURE #134). Set by 210 from VENDOR_ACR_REPOSITORY, or from the release record on a rollback."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.image_repository == "" || can(regex("^[a-z0-9]{5,50}(-[a-z0-9]{1,16})?\\.azurecr\\.io/[a-z0-9._/-]+$", var.image_repository))
    error_message = "image_repository must be \"\" (Docker Hub) or an ACR repository reference: <registry>[-<hash>].azurecr.io/<name>."
  }

  # The ACR pull authenticates as a user-assigned identity (web and the jobs as
  # the shared one, cna-api as its own when api_identity_id is set); without
  # the shared one web would have no identity to pull as.
  validation {
    condition     = var.image_repository == "" || var.key_vault_reference_identity_id != null
    error_message = "image_repository needs key_vault_reference_identity_id: the ACR pull authenticates as that user-assigned identity."
  }
}
