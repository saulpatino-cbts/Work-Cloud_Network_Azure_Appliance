locals {
  name_prefix = "${var.project_name}-${var.environment}-${var.region_short}"
  tags = {
    Environment = title(var.environment)
    CostCenter  = "CNA"
    Owner       = "cna-platform"
    Project     = var.project_name
    ManagedBy   = "terraform"
  }

  # Log Analytics retention (days). 30 is the PerGB2018 SKU floor.
  # Reduced from 90 in the FinOps pass; 30-day retention reviewed and approved.
  log_analytics_retention_in_days = 30

  # Bring-your-own AI providers are public SaaS endpoints reached through the
  # firewall; saas mode reaches Azure OpenAI over a private endpoint instead,
  # so these are opened only when the workload runs byo-api.
  # The R-021 flag (var.enable_byo_api) must also be on. Core #305: BYO chat
  # also makes fixed, non-customer-data Microsoft Learn queries for citations,
  # so learn.microsoft.com is opened beside the approved providers (AZURE #32).
  byo_ai_provider_hosts = { anthropic = "api.anthropic.com", openai = "api.openai.com" }
  byo_ai_learn_fqdn     = "learn.microsoft.com"
  byo_ai_provider_fqdns = var.ai_mode == "byo-api" && var.enable_byo_api ? sort(concat(
    [for provider in tolist(var.byo_ai_providers) : local.byo_ai_provider_hosts[provider]],
    [local.byo_ai_learn_fqdn],
  )) : []

  # Catalog v2 (AZURE #134): the Container Apps pull from the vendor ACR
  # through this firewall (0.0.0.0/0 is routed to it), so its login server and
  # the dedicated data endpoints the owner names are opened while the workload
  # pulls from ACR. Nothing is added in Docker Hub mode, so the rule is then
  # byte-identical to what it was.
  image_registry_login_server = var.image_repository == "" ? "" : split("/", var.image_repository)[0]
  image_registry_fqdns = var.image_repository == "" ? [] : concat(
    [local.image_registry_login_server],
    [for endpoint in split(",", var.image_registry_data_endpoints) : trimspace(endpoint) if trimspace(endpoint) != ""],
  )

  firewall_application_rule_fqdns = distinct(concat(local.firewall_application_rule_base_fqdns, local.image_registry_fqdns))

  firewall_application_rule_base_fqdns = [
    "index.docker.io",
    "registry-1.docker.io",
    "auth.docker.io",
    "production.cloudfront.docker.com",
    "pkg-containers.githubusercontent.com",
    "login.microsoftonline.com",
    # Regional Entra ID (ESTS-R) endpoints: the Container Apps managed-identity
    # sidecar fetches tokens from <region>.login.microsoft.com, NOT the classic
    # login.microsoftonline.com. Without this, every managed-identity token
    # request in the environment fails with an opaque 500 ("An unexpected error
    # occured while fetching the AAD Token") — which breaks Key Vault references,
    # Storage, and all AI calls. Diagnosed 2026-07-02 in dev from AZFW deny logs.
    "*.login.microsoft.com",
    "login.microsoft.com",
    # Container Apps managed-environment required FQDN (node package updates).
    "packages.aks.azure.com",
    # Microsoft Container Registry — ACA infrastructure images.
    "mcr.microsoft.com",
    "*.data.mcr.microsoft.com",
    "management.azure.com",
  ]
}
