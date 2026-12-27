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
  # CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS too (cna-web and its re-encryption jobs
  # only; cna-api reads only the BYO keyring below, Core #346), and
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
  # Container App secrets are attached per app, not just mapped to env vars:
  # cna-api never gets a cloud keyring env var (Core #346 removed its cloud-key
  # fallback), and since AZURE #199 it never gets a cloud keyring Key Vault
  # reference either, in any mode: it runs as its own identity, which is
  # granted only the secrets it references, so it cannot read these. The
  # running api revision references neither secret from any env var (saas never
  # did; byo-api stopped with the #192 release), so dropping them deletes
  # nothing a template still uses. api_cloud_keyring_secrets_retired, the
  # second step of the #192 byo-api runbook, no longer changes anything.
  api_excluded_kv_secret_names = keys(local.credential_keyring_kv_secrets)

  # ── Independent BYO provider keyring (CORE #346, AZURE #188) ────────────────
  # byo-api only; every map is empty in saas, so a saas plan is unchanged.
  # cna-web and cna-api both get it. cna-api gets ONLY this ring: since Core
  # #346 it has no cloud-key fallback, so it carries no cloud keyring env var
  # and no cloud Key Vault reference (api_excluded_kv_secret_names above). Its
  # user-assigned identity is its own (AZURE #199) and holds Key Vault Secrets
  # User only on the secrets it references, so it cannot read the cloud ring.
  byo_keys_previous_configured = !local.ai_saas && nonsensitive(var.byo_key_encryption_keys_previous != "")
  byo_keyring_secret_env_vars = local.ai_saas ? {} : merge(
    { CNA_BYO_KEY_ENCRYPTION_KEY = "byo-key-encryption-key" },
    # Detached (byo_keyring_previous_detached): the env var goes while the
    # secret stays, so the apply that later deletes the secret removes nothing
    # a running template references (README BYO keyring runbook).
    local.byo_keys_previous_configured && !var.byo_keyring_previous_detached ? { CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS = "byo-key-encryption-keys-previous" } : {},
  )
  # Same purpose as credential_keyring_version: a BYO keyring change is a
  # template change, so both tiers restart onto it in the same apply.
  byo_keyring_env_vars = local.ai_saas ? {} : {
    CNA_BYO_KEYRING_VERSION = "${module.runtime.byo_key_encryption_key_secret_version}+${coalesce(module.runtime.byo_key_encryption_keys_previous_secret_version, "none")}"
  }
  byo_keyring_kv_secrets = local.ai_saas ? {} : merge(
    { "byo-key-encryption-key" = module.runtime.byo_key_encryption_key_secret_id },
    local.byo_keys_previous_configured ? { "byo-key-encryption-keys-previous" = module.runtime.byo_key_encryption_keys_previous_secret_id } : {},
  )

  # ── Key Vault secret references (every Container App) ───────────────────────
  # The keyrings above are pinned to versions; everything else is a versionless
  # URI, which Azure refreshes within 30 minutes of a new secret version.
  # cna-web and the re-encryption jobs attach all of them; cna-api attaches all
  # but api_excluded_kv_secret_names.
  container_app_kv_secrets = merge(
    {
      "database-url"        = "${module.identity.key_vault_uri}secrets/cna-database-url"
      "nextauth-secret"     = "${module.identity.key_vault_uri}secrets/cna-nextauth-secret"
      "entra-client-secret" = "${module.identity.key_vault_uri}secrets/cna-entra-client-secret"
      "api-token"           = "${module.identity.key_vault_uri}secrets/cna-api-token"
    },
    local.credential_keyring_kv_secrets,
    local.byo_keyring_kv_secrets,
    nonsensitive(var.local_admin_password != null) ? { "local-admin-password" = "${module.identity.key_vault_uri}secrets/cna-local-admin-password" } : {}
  )
  # Exactly the references cna-api attaches. module.runtime grants its
  # identity Key Vault Secrets User on each of these secrets and on nothing
  # else in the vault (AZURE #199).
  api_kv_secret_names = setsubtract(keys(local.container_app_kv_secrets), local.api_excluded_kv_secret_names)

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
