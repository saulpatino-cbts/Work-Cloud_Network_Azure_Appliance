locals {
  name_prefix = "${var.project_name}-${var.environment}-${var.region_short}"
  tags = {
    Environment = title(var.environment)
    CostCenter  = "CNA"
    Owner       = "cna-platform"
    Project     = var.project_name
    ManagedBy   = "terraform"
  }

  # Registry pull credential — the Container Apps pull with it and the web tier
  # reuses the same secret (read-only) for its image-update check. Mirrors the
  # compute module's own condition.
  use_registry_credentials = nonsensitive(var.container_registry_username != "" && var.container_registry_password != "")

  # Image-update check contract (apps/cna-web/lib/image-update.ts): the web
  # tier compares its baked build SHA with the newest published build under the
  # image's floating tag and links to this repository's 230/210 workflows.
  image_update_env_vars = {
    CNA_WEB_IMAGE               = var.web_image
    CNA_IMAGE_REGISTRY_USERNAME = var.container_registry_username
    CNA_APPLIANCE_REPO          = "${var.github_owner}/${var.github_repository}"
  }

  # ── Credential keyring (issue #140) ─────────────────────────────────────────
  # The current key and the retired, decrypt-only keys travel together: every
  # container that gets CREDENTIAL_ENCRYPTION_KEY gets
  # CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS too (web always, api in byo-api), and
  # the retired list only while it is non-empty, so with none configured the
  # app sees it unset. Key Vault cannot hold an empty secret, which is why
  # module.runtime creates it only then.
  credential_keys_previous_configured = nonsensitive(var.credential_encryption_keys_previous != "")
  credential_keys_previous_detached   = local.credential_keys_previous_configured && var.credential_keyring_previous_detached
  credential_keyring_secret_env_vars = merge(
    { CREDENTIAL_ENCRYPTION_KEY = "credential-encryption-key" },
    local.credential_keys_previous_configured && !local.credential_keys_previous_detached ? { CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS = "credential-encryption-keys-previous" } : {},
  )
  # Container App secrets are app-level configuration: changing which Key Vault
  # version one points at does not start a revision. This plain, non-secret
  # value names the two pinned versions, so a keyring change is a template
  # change and web and api restart onto the new keyring in the same apply.
  credential_keyring_version = "${module.runtime.credential_encryption_key_secret_version}+${coalesce(module.runtime.credential_encryption_keys_previous_secret_version, "none")}"
  credential_keyring_env_vars = merge(
    { CNA_CREDENTIAL_KEYRING_VERSION = local.credential_keyring_version },
    var.credential_keyring_previous_detached ? { CNA_CREDENTIAL_KEYRING_DETACHED_ROLLOUT_ID = terraform_data.credential_keyring_detached_rollout[0].id } : {},
  )
  # Versioned, not versionless (see module.runtime outputs): with versionless
  # references Container Apps refresh each secret on its own schedule, so a
  # rotation's swap of current and previous could be seen half-done.
  credential_keyring_kv_secrets = merge(
    { "credential-encryption-key" = module.runtime.credential_encryption_key_secret_id },
    local.credential_keys_previous_configured ? { "credential-encryption-keys-previous" = module.runtime.credential_encryption_keys_previous_secret_id } : {},
  )
  # Container App secrets are attached per app, not just mapped to env vars: in
  # saas mode cna-api gets no keyring env var, so it must not carry the retired
  # keys' Key Vault reference either. The current key's reference stays on api
  # in every mode, as it did before #140 (unused there in saas).
  api_excluded_kv_secret_names = local.ai_saas && local.credential_keys_previous_configured ? ["credential-encryption-keys-previous"] : []

  # ── AI mode ─────────────────────────────────────────────────────────────────
  ai_saas               = var.ai_mode == "saas"
  foundry_account_name  = var.foundry_account_name != "" ? var.foundry_account_name : "${local.name_prefix}-aif"
  foundry_project_name  = var.foundry_project_name != "" ? var.foundry_project_name : "${local.foundry_account_name}-proj"
  azure_openai_endpoint = var.azure_openai_endpoint != "" ? var.azure_openai_endpoint : "https://${local.foundry_account_name}.services.ai.azure.com"

  # null when module.ai is not instantiated (byo-api). one() on the module splat
  # is the zero-or-one accessor; it never indexes into an empty list.
  foundry_account_id = one(module.ai[*].foundry_account_id)

  # Mode-independent runtime contract, injected into both apps. The app
  # resolves its engine family from these (apps/cna-web/lib/ai-engine-rules.ts,
  # cna/ai_engine/chat_agent.py).
  ai_mode_env_vars = merge({
    CNA_AI_MODE           = var.ai_mode
    CNA_AI_CONFIG_EPOCH   = terraform_data.ai_config_epoch.id
    CNA_APPLIANCE_CLOUD   = "azure"
    CNA_AI_ENGINE_DEFAULT = var.ai_engine_default
    }, local.ai_saas ? {} : {
    CNA_BYO_AI_PROVIDERS = jsonencode(var.byo_ai_providers)
  })

  # saas-only env. Empty in byo-api so AZURE_OPENAI_* / FOUNDRY_* are absent and
  # the Azure OpenAI engine reports unconfigured on both tiers.
  azure_ai_env_vars = local.ai_saas ? {
    FOUNDRY_PROJECT_ENDPOINT          = var.foundry_project_endpoint
    FOUNDRY_RECOMMENDATION_AGENT_NAME = var.foundry_recommendation_agent_name
    AZURE_OPENAI_ENDPOINT             = local.azure_openai_endpoint
    AZURE_OPENAI_DEPLOYMENT           = var.azure_openai_deployment
    AZURE_OPENAI_API_VERSION          = var.azure_openai_api_version
  } : {}

  optional_outbound_urls = compact([
    trimspace(var.azure_mcp_endpoint) != "" && lower(trimspace(var.azure_mcp_endpoint)) != "none" && startswith(lower(trimspace(var.azure_mcp_endpoint)), "http") ? trimspace(var.azure_mcp_endpoint) : null,
    trimspace(var.aws_mcp_endpoint) != "" && lower(trimspace(var.aws_mcp_endpoint)) != "none" && startswith(lower(trimspace(var.aws_mcp_endpoint)), "http") ? trimspace(var.aws_mcp_endpoint) : null,
    trimspace(var.drawio_mcp_url) != "" && lower(trimspace(var.drawio_mcp_url)) != "none" && startswith(lower(trimspace(var.drawio_mcp_url)), "http") ? trimspace(var.drawio_mcp_url) : null,
  ])

  optional_outbound_fqdns = [
    for url in local.optional_outbound_urls : split("/", replace(replace(url, "https://", ""), "http://", ""))[0]
  ]

  # Host the web app calls for Azure OpenAI (the AIServices account's
  # services.ai.azure.com endpoint). Allowed through the egress firewall.
  azure_openai_endpoint_host = split(
    "/",
    replace(
      replace(local.azure_openai_endpoint, "https://", ""),
      "http://",
      ""
    )
  )[0]

  key_vault_host = split("/", trimprefix(module.identity.key_vault_uri, "https://"))[0]

  firewall_application_rule_fqdns = sort(distinct(concat(
    [
      split("/", var.api_image)[0],
      split("/", var.web_image)[0],
      "index.docker.io",
      "registry-1.docker.io",
      "auth.docker.io",
      "production.cloudfront.docker.com",
      "pkg-containers.githubusercontent.com",
      "${module.storage.storage_account_name}.blob.core.windows.net",
      local.key_vault_host,
      local.azure_openai_endpoint_host,
      "login.microsoftonline.com",
      "management.azure.com",
    ],
    local.optional_outbound_fqdns,
    # The vendor ACR login server, when catalog v2 pulls from it (AZURE #134).
    # Its data endpoint is region- and registry-specific: an owner action.
    var.image_repository == "" ? [] : [split("/", var.image_repository)[0]],
  )))
}

# CNA_AI_CONFIG_EPOCH (AZURE #160, CORE #318 / Core PR #332). The BYO data-egress
# acknowledgement is bound to this value, so it must change on every AI
# configuration change, including a revert (A -> A+B -> A), and stay put when
# only the provider order or the image changes. The id is a fresh UUID each time
# the triggers change; it lives in state, so a revert never reuses an old one.
# 210 also replaces it on every rollback. It reaches web and api through
# local.ai_mode_env_vars, so the two tiers always carry the same value.
resource "terraform_data" "ai_config_epoch" {
  triggers_replace = {
    mode = var.ai_mode
    # toset(): the set, not its order. The env var itself is never sorted
    # (the Core reads its order as the tie-break).
    providers = var.ai_mode == "saas" ? toset([]) : toset(var.byo_ai_providers)
  }
}
