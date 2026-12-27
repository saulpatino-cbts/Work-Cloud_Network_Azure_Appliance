# Image references are resolved by the deploy workflow from the build manifest
# and passed with -var. No default: a placeholder would plan cleanly and fail
# at pull time, which is exactly the failure the "no default for human-supplied
# values" convention exists to prevent.
variable "api_image" {
  description = "Container image for CNA API, pinned reference docker.io/<namespace>/cna:api-sha-<7>@sha256:<digest>"
  type        = string
}

variable "web_image" {
  description = "Container image for CNA web, pinned reference docker.io/<namespace>/cna:web-sha-<7>@sha256:<digest>"
  type        = string
}

variable "tenant_id" {
  description = "Azure tenant ID"
  type        = string
  validation {
    condition     = can(regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", var.tenant_id)) && var.tenant_id != "00000000-0000-0000-0000-000000000000"
    error_message = "Supply the client tenant UUID, not a placeholder."
  }
}

# NOTE: var.location is intentionally NOT declared in the workload root. The
# workload's resource names derive from project_name + environment + region_short
# (see locals.tf); the region itself is a platform-root concern. Declaring it here
# as a required variable only forced every workload plan to pass an otherwise
# unused value. The platform root owns var.location.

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

# ─── PostgreSQL ────────────────────────────────────────────────────────────────
variable "postgres_admin_username" {
  description = "PostgreSQL administrator username"
  type        = string
  default     = "cnaadmin"
}

variable "postgres_admin_password" {
  description = "PostgreSQL administrator password — set from GitHub Secret CNA_POSTGRES_ADMIN_PASSWORD"
  type        = string
  sensitive   = true
  # Issue #147: the same rules as scripts/ci/runtime_secret_rules.sh, which
  # follow Azure PostgreSQL flexible server's own (8-128 characters, three of
  # four character classes), plus the shared placeholder vocabulary.
  validation {
    condition     = can(regex("^[!-~]+$", var.postgres_admin_password)) && length(var.postgres_admin_password) >= 8 && length(var.postgres_admin_password) <= 128 && length([for class in ["[A-Z]", "[a-z]", "[0-9]", "[^A-Za-z0-9]"] : class if can(regex(class, var.postgres_admin_password))]) >= 3 && !can(regex("^(none|null|todo|your-secret)$|placeholder|change[-_]?me|replace[-_]me", lower(var.postgres_admin_password)))
    error_message = "postgres_admin_password must be 8-128 printable ASCII characters (no spaces or line breaks) from at least three of upper case, lower case, digits and symbols, and not a placeholder."
  }
}

# ─── Entra ID (Azure AD) ───────────────────────────────────────────────────────
variable "entra_client_id" {
  description = "Entra ID (Azure AD) application client ID for NextAuth Entra provider"
  type        = string
  validation {
    condition     = can(regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", var.entra_client_id)) && var.entra_client_id != "00000000-0000-0000-0000-000000000000"
    error_message = "Supply the client-owned Entra application UUID."
  }
}

variable "entra_client_secret" {
  description = "Entra ID OAuth2 client secret — set from GitHub Secret CNA_ENTRA_CLIENT_SECRET"
  type        = string
  sensitive   = true
}

# ─── Container Registry ───────────────────────────────────────────────────────
variable "container_registry_username" {
  description = "Username for private container registry image pulls."
  type        = string
  default     = ""
}

variable "container_registry_password" {
  description = "Token or password for private container registry image pulls. Set from GitHub Secret DOCKERHUB_TOKEN for Docker Hub."
  type        = string
  sensitive   = true
}

# ─── NextAuth ─────────────────────────────────────────────────────────────────
variable "nextauth_secret" {
  description = "NextAuth.js JWT signing secret — generate with: openssl rand -base64 32"
  type        = string
  sensitive   = true
  # Issue #147: same rules as scripts/ci/runtime_secret_rules.sh.
  validation {
    condition     = can(regex("^[!-~]+$", var.nextauth_secret)) && length(var.nextauth_secret) >= 32 && !can(regex("^(none|null|todo|your-secret)$|placeholder|change[-_]?me|replace[-_]me", lower(var.nextauth_secret)))
    error_message = "nextauth_secret must be at least 32 printable ASCII characters (no spaces or line breaks) and not a placeholder."
  }
}

variable "nextauth_url" {
  description = "Canonical URL of the cna-web deployment (used by NextAuth for callbacks)"
  type        = string
  validation {
    condition     = can(regex("^https://[a-zA-Z0-9][a-zA-Z0-9.-]*$", var.nextauth_url)) && !can(regex("(?i)(example\\.(com|invalid)|placeholder|localhost)", var.nextauth_url))
    error_message = "Set nextauth_url to the client HTTPS origin, with no trailing slash/path or placeholder."
  }
}

variable "web_ingress_ip_security_restrictions" {
  description = "Optional web ingress IP restrictions for direct-origin hardening."
  type = list(object({
    name             = string
    action           = string
    ip_address_range = string
    description      = optional(string)
  }))
  default  = []
  nullable = false
}

# ─── Credential encryption ────────────────────────────────────────────────────
variable "credential_encryption_key" {
  description = "Base64-encoded 32-byte AES-256 key for encrypting SP client secrets at rest. Generate with: openssl rand -base64 32"
  type        = string
  sensitive   = true
  # Issue #147: standard Base64 of exactly 32 bytes is 43 characters plus one
  # '=' pad; same rules as scripts/ci/runtime_secret_rules.sh.
  validation {
    condition     = can(regex("^[!-~]+$", var.credential_encryption_key)) && can(regex("^[A-Za-z0-9+/]{43}=$", var.credential_encryption_key)) && !can(regex("^(none|null|todo|your-secret)$|placeholder|change[-_]?me|replace[-_]me", lower(var.credential_encryption_key)))
    error_message = "credential_encryption_key must be standard Base64 of exactly 32 bytes, with no trailing newline, and not a placeholder."
  }
}

# Retired, decrypt-only keys kept while stored credentials are re-encrypted under
# the current key (issue #140, CORE #165). Source: the optional GitHub secret
# CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS via TF_VAR_credential_encryption_keys_previous
# only. Empty (the GitHub default for an unset secret) means none, and then the
# apps see the variable unset. The app fails closed on a malformed or duplicate
# entry, so the same rules are enforced here, before anything is written.
variable "credential_encryption_keys_previous" {
  description = "Comma-separated base64 32-byte AES-256 keys the app may decrypt with but never encrypts with. Empty for none. See the README credential-key rotation runbook."
  type        = string
  sensitive   = true
  default     = ""
  nullable    = false

  # Each entry is exactly 44 base64 characters ending in one '=' (32 bytes), with
  # no spaces and no empty entries. A regex because base64decode() requires the
  # decoded bytes to be UTF-8, which a random key is not.
  validation {
    condition     = var.credential_encryption_keys_previous == "" || alltrue([for k in split(",", var.credential_encryption_keys_previous) : can(regex("^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$", k))])
    error_message = "credential_encryption_keys_previous must be empty or a comma-separated list of canonical base64 keys that each decode to 32 bytes (openssl rand -base64 32), with no spaces or empty entries."
  }

  validation {
    condition     = length(distinct(split(",", var.credential_encryption_keys_previous))) == length(split(",", var.credential_encryption_keys_previous))
    error_message = "credential_encryption_keys_previous lists the same key more than once."
  }

  validation {
    condition     = !contains(split(",", var.credential_encryption_keys_previous), var.credential_encryption_key)
    error_message = "credential_encryption_keys_previous contains the current credential_encryption_key. It must hold only retired keys."
  }
}

variable "credential_keyring_previous_detached" {
  description = "Whether to detach CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS from app and job templates while retaining its Key Vault secret for a separate retirement apply."
  type        = bool
  default     = false
  nullable    = false
}

# Formerly the second step of removing cna-api's cloud keyring access in
# byo-api (AZURE #188). Since AZURE #199 cna-api runs as its own identity and
# never carries a cloud keyring Key Vault reference, in any mode, so this has
# no effect. Kept, and still passed by the deploy and drift workflows as
# CNA_API_CLOUD_KEYRING_SECRETS_RETIRED, so an environment that set it plans
# unchanged; remove it together with those workflow lines.
variable "api_cloud_keyring_secrets_retired" {
  description = "No effect since AZURE #199: cna-api never carries the cloud credential keyring Key Vault references. Formerly the second apply of the README BYO keyring runbook."
  type        = bool
  default     = false
  nullable    = false
}

# Detach CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS before its secret is deleted
# (AZURE #188), mirroring credential_keyring_previous_detached: true removes
# the env var from web and api while the Key Vault secret and the app secret
# stay, so a following apply may clear the retired BYO list. Ignored in saas.
variable "byo_keyring_previous_detached" {
  description = "Detach CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS from web and api while retaining its Key Vault and app secrets, ahead of a separate apply that clears the retired BYO list. Ignored in saas."
  type        = bool
  default     = false
  nullable    = false
}

# Independent BYO provider keyring (CORE #346, AZURE #188). Source: the GitHub
# environment secrets CNA_BYO_KEY_ENCRYPTION_KEY and the optional
# CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS, via TF_VAR_* only. Used only in byo-api,
# where web and api both receive it; in saas it is ignored and nothing is
# created. Must share no key with the cloud credential keyring.
variable "byo_key_encryption_key" {
  description = "Base64 32-byte AES-256 key that encrypts BYO AI provider API keys (openssl rand -base64 32). Required in byo-api; ignored, and not validated, in saas. See the README BYO keyring runbook."
  type        = string
  sensitive   = true
  default     = ""
  nullable    = false

  validation {
    condition     = var.ai_mode != "byo-api" || var.byo_key_encryption_key == "" || can(regex("^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$", var.byo_key_encryption_key))
    error_message = "byo_key_encryption_key must be empty or canonical standard Base64 of exactly 32 bytes, with no trailing newline."
  }

  validation {
    condition     = var.ai_mode != "byo-api" || var.byo_key_encryption_key != ""
    error_message = "ai_mode = \"byo-api\" requires byo_key_encryption_key (GitHub secret CNA_BYO_KEY_ENCRYPTION_KEY), independent of the cloud credential keyring."
  }

  validation {
    condition     = var.ai_mode != "byo-api" || var.byo_key_encryption_key == "" || !contains(concat([var.credential_encryption_key], split(",", var.credential_encryption_keys_previous)), var.byo_key_encryption_key)
    error_message = "byo_key_encryption_key must not be a key of the cloud credential keyring; the two keyrings must be disjoint."
  }
}

variable "byo_key_encryption_keys_previous" {
  description = "Comma-separated retired base64 32-byte BYO keys the app may decrypt with but never encrypts with. Empty for none. Ignored, and not validated, in saas."
  type        = string
  sensitive   = true
  default     = ""
  nullable    = false

  validation {
    condition     = var.ai_mode != "byo-api" || var.byo_key_encryption_keys_previous == "" || alltrue([for k in split(",", var.byo_key_encryption_keys_previous) : can(regex("^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$", k))])
    error_message = "byo_key_encryption_keys_previous must be empty or a comma-separated list of canonical base64 keys that each decode to 32 bytes, with no spaces or empty entries."
  }

  validation {
    condition     = var.ai_mode != "byo-api" || length(distinct(split(",", var.byo_key_encryption_keys_previous))) == length(split(",", var.byo_key_encryption_keys_previous))
    error_message = "byo_key_encryption_keys_previous lists the same key more than once."
  }

  validation {
    condition     = var.ai_mode != "byo-api" || var.byo_key_encryption_keys_previous == "" || !contains(split(",", var.byo_key_encryption_keys_previous), var.byo_key_encryption_key)
    error_message = "byo_key_encryption_keys_previous contains the current byo_key_encryption_key. It must hold only retired keys."
  }

  validation {
    condition     = var.ai_mode != "byo-api" || var.byo_key_encryption_keys_previous == "" || length(setintersection(toset(split(",", var.byo_key_encryption_keys_previous)), toset(concat([var.credential_encryption_key], split(",", var.credential_encryption_keys_previous))))) == 0
    error_message = "byo_key_encryption_keys_previous shares a key with the cloud credential keyring; the two keyrings must be disjoint."
  }
}

# ─── Break-glass local admin ──────────────────────────────────────────────────
variable "local_admin_password" {
  description = "PBKDF2 hash (never the plaintext) of the break-glass local admin password, generated by scripts/Initialize-CnaGitHubSecrets.ps1. Optional: leave unset to disable the feature for this environment."
  type        = string
  sensitive   = true
  default     = null
}

# ─── AI Engine + MCP configuration ────────────────────────────────────────────
variable "ai_mode" {
  description = "AI provisioning mode, selected in the deploy workflow's Run-workflow dialog. saas = provision the Foundry/AIServices account, project, chat deployment, private endpoint and RBAC, and inject AZURE_OPENAI_*; byo-api = provision NO cloud AI resources — admins enter Anthropic/OpenAI API keys on /admin/ai-engine (stored AES-256-GCM encrypted in Postgres) and the firewall opens egress to those providers. Flipping a live environment between modes is destructive for the AI resources."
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
  description = "Client-approved BYO providers, shared by API/web runtime policy and platform egress. Passed to the images in the given order (Core uses it as the tie-break), never sorted. Required in byo-api; ignored in saas."
  type        = list(string)
  default     = []
  nullable    = false
  validation {
    condition     = length(distinct(var.byo_ai_providers)) == length(var.byo_ai_providers)
    error_message = "byo_ai_providers must not repeat a provider."
  }
  validation {
    condition = var.ai_mode != "byo-api" || (
      length(var.byo_ai_providers) > 0 &&
      alltrue([for provider in var.byo_ai_providers : contains(["anthropic", "openai"], provider)]) &&
      contains(var.byo_ai_providers, var.ai_engine_default)
    )
    error_message = "byo-api requires a nonempty anthropic/openai allowlist containing ai_engine_default."
  }
}

variable "ai_engine_default" {
  description = "Default global GenAI engine when no ai.activeEngine database setting exists. Must match ai_mode: saas on Azure => azure-openai; byo-api => anthropic or openai (only consulted as the tie-break when both BYO keys are present)."
  type        = string
  default     = "azure-openai"

  validation {
    condition     = contains(["azure-openai", "bedrock", "anthropic", "openai"], var.ai_engine_default)
    error_message = "ai_engine_default must be one of azure-openai, bedrock, anthropic, openai."
  }

  validation {
    condition = (
      var.ai_mode == "saas"
      ? var.ai_engine_default == "azure-openai"
      : contains(["anthropic", "openai"], var.ai_engine_default)
    )
    error_message = "ai_engine_default is incompatible with ai_mode: saas on Azure requires azure-openai; byo-api requires anthropic or openai."
  }
}

variable "foundry_allow_cross_region" {
  description = "Explicit client approval for a Foundry account in a different region from the workload."
  type        = bool
  default     = false
}

variable "foundry_chat_deployment_sku" {
  description = "Geography-restricted Standard by default. DataZoneStandard and GlobalStandard explicitly opt into broader inferencing."
  type        = string
  default     = "Standard"
}

variable "foundry_chat_model_name" {
  description = "Client-approved model that supports the selected SKU and region. Required for Standard."
  type        = string
  default     = null
}

variable "foundry_chat_model_version" {
  description = "Pinned version of the selected model. Required when supplying the model name."
  type        = string
  default     = null
}

variable "foundry_location" {
  description = "Client-approved region with model capacity. Required in saas; unused in byo-api."
  type        = string
  default     = ""
  validation {
    condition     = var.ai_mode != "saas" || can(regex("^[a-z0-9]+$", var.foundry_location))
    error_message = "saas requires an explicitly selected Foundry region."
  }
}

variable "foundry_account_name" {
  description = "Existing account name to preserve during upgrades; empty derives from this client's environment prefix."
  type        = string
  default     = ""
}

variable "foundry_project_name" {
  description = "Existing project name to preserve during upgrades; empty derives from this client's account name."
  type        = string
  default     = ""
}

variable "foundry_project_endpoint" {
  description = "Azure AI Foundry project endpoint for the recommendation agent (portal-managed). Empty disables the agent transport; RecommendationEngine then uses the direct MCP clients + offline library."
  type        = string
  default     = ""
}

variable "foundry_recommendation_agent_name" {
  # NAME, not id. The core moved to azure-ai-projects 2.x (core #228,
  # this appliance's #106): the 2.x client addresses a Foundry agent by
  # name and has no lookup that accepts an `asst_...` id. A value that is
  # still an id is rejected by the client, and recommendation enrichment
  # degrades silently to MCP and then the offline library.
  description = "Name of the portal-configured Foundry recommendation agent (MCP tools + instructions), as shown in the Microsoft Foundry portal. Not an `asst_...` id: azure-ai-projects 2.x addresses an agent by name. Empty disables the agent transport."
  type        = string
  default     = ""
}

# ─── Azure OpenAI (default engine) ────────────────────────────────────────────
# Auth is AAD/managed-identity only. Prod needs its own model deployment — dev's
# gpt-chat-latest deployment is not shared — and since Azure ARCH-01 the workload
# root declares it (module "ai", chat_deployment_enabled = true) using this name.
# A deployment created in the portal under this name must be imported, or the plan
# will try to create it a second time; model quota in the prod region is not
# checked by Terraform and a shortfall surfaces only at apply.
variable "azure_openai_endpoint" {
  description = "Azure OpenAI base endpoint host for the web app (no /openai/v1 suffix; the SDK appends it)."
  type        = string
  default     = ""
}

variable "azure_openai_deployment" {
  description = "Azure OpenAI deployment name (must exist on the prod Foundry account)."
  type        = string
  default     = "gpt-chat-latest"
}

variable "azure_openai_api_version" {
  description = "Azure OpenAI API version."
  type        = string
  default     = "2024-12-01-preview"
}

variable "azure_mcp_endpoint" {
  description = "Azure MCP server endpoint surfaced in cna-web."
  type        = string
  default     = ""
}

variable "azure_mcp_transport" {
  description = "Azure MCP server transport."
  type        = string
  default     = "streamable-http"
}

variable "aws_mcp_endpoint" {
  description = "AWS MCP server endpoint surfaced in cna-web."
  type        = string
  default     = ""
}

variable "aws_mcp_transport" {
  description = "AWS MCP server transport."
  type        = string
  default     = "streamable-http"
}

variable "drawio_mcp_url" {
  description = "draw.io MCP endpoint surfaced in cna-web."
  type        = string
  default     = ""
}

variable "secret_expiration_date" {
  description = "RFC3339 expiry for Terraform-managed KV secrets. Must satisfy Enforce-GR-KeyVault (max 90 days from now). Computed dynamically in CI via 'date -u -d +90days'. No default: a stale hardcoded fallback silently becomes policy-violating once it ages past the 90-day window, so every apply (CI or manual) must pass a freshly computed value."
  type        = string
}
# NOTE: the Terraform state backend (resource group, storage account, container)
# is supplied to `terraform init` as -backend-config by the deploy and drift
# workflows, NOT as Terraform input variables. Declaring tfstate_* here as
# required workload variables only forced every workload plan to pass values the
# configuration never reads. They are intentionally not declared in this root.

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

# ─── GitHub ───────────────────────────────────────────────────────────────────
variable "github_owner" {
  description = "GitHub organization or user owning the repository"
  type        = string
}

variable "github_repository" {
  description = "GitHub repository name (without owner)"
  type        = string
}

variable "github_token" {
  description = "GitHub PAT with permissions to manage repository variables"
  type        = string
  sensitive   = true
}

# ─── Deploy runner ────────────────────────────────────────────────────────────
variable "deploy_runner_ip" {
  description = "Public IP of the runner executing this apply (TF_VAR_deploy_runner_ip, set by 210-deploy). Used only when the storage account is created, to allow-list the runner on its deny-by-default firewall for the static-website provisioning in the same apply; afterwards the workflows manage the transient rule and Terraform ignores it."
  type        = string
  default     = ""
  nullable    = false
}

variable "alarm_notification_email" {
  description = "Address added to the Azure Monitor alert action group. Empty (the default) creates the action group and points every alert at it, but adds no receiver: a customer deployment that supplies no address still raises alerts, it just does not deliver them. Supplied through the CNA_ALARM_NOTIFICATION_EMAIL repository variable, the same name the AWS appliance uses. Must be a role or distribution address, never a person's: the value reaches CI logs and the Terraform plan."
  type        = string
  default     = ""
  nullable    = false
}

variable "azure_dns_zone_id" {
  description = "Optional resource ID of the customer's public Azure DNS zone for the custom Front Door host (#156, mirroring AWS route53_zone_id). Set it through the CNA_AZURE_DNS_ZONE_ID Actions variable; when set, Terraform writes only Front Door's `_dnsauth` validation TXT record there. Null leaves DNS untouched."
  type        = string
  default     = null

  validation {
    condition     = var.azure_dns_zone_id == null || try(trimspace(var.azure_dns_zone_id) != "", false)
    error_message = "azure_dns_zone_id must be null or a non-empty Azure DNS zone resource ID."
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
}

variable "image_registry_scope_id" {
  description = "Resource ID of the vendor ACR (or a narrower scope within it) on which Terraform grants the Container Apps identity AcrPull, or \"\" to leave that grant to the owner (AZURE #134). Set by 210 and the drift plans from the IMAGE_REGISTRY_SCOPE_ID repository variable."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.image_registry_scope_id == "" || can(regex("(?i)^/subscriptions/[0-9a-f-]{36}/resourceGroups/[^/]+/providers/Microsoft\\.ContainerRegistry/registries/[A-Za-z0-9]{5,50}(/.+)?$", var.image_registry_scope_id))
    error_message = "image_registry_scope_id must be \"\" or an ACR resource ID: /subscriptions/<id>/resourceGroups/<rg>/providers/Microsoft.ContainerRegistry/registries/<name>[/...]."
  }
}
