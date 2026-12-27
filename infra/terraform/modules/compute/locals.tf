locals {
  container_apps_env_name = "${var.name_prefix}-cae"

  # Identity type for all Container Apps. When a user-assigned identity is provided
  # (for Key Vault secret references), we combine it with the system-assigned identity
  # so that existing RBAC assignments on the system identity continue to work.
  identity_type = var.key_vault_reference_identity_id != null ? "SystemAssigned, UserAssigned" : "SystemAssigned"
  uai_ids       = var.key_vault_reference_identity_id != null ? [var.key_vault_reference_identity_id] : []

  # cna-api runs as its own user-assigned identity when one is supplied (AZURE
  # #199) and then carries only that one: every identity attached to an app can
  # be used by code in it, so attaching the shared identity as well would undo
  # the separation. The system-assigned identity stays, so its existing grants
  # (and the app's principal ID) are unchanged.
  api_uai_id        = var.api_identity_id != null ? var.api_identity_id : var.key_vault_reference_identity_id
  api_identity_type = local.api_uai_id != null ? "SystemAssigned, UserAssigned" : "SystemAssigned"
  api_uai_ids       = local.api_uai_id != null ? [local.api_uai_id] : []

  # KV reference secrets flattened to a list for use in dynamic blocks.
  kv_secrets_list = [
    for name, uri in var.container_app_kv_secrets : { name = name, uri = uri }
  ]
  # cna-api attaches every reference except the names the caller excludes for it
  # (issue #140: no credential keyring on api in saas mode). Web and the jobs
  # attach the full list.
  api_kv_secrets_list = [
    for s in local.kv_secrets_list : s if !contains(var.api_excluded_kv_secret_names, s.name)
  ]
  container_apps_infra_resource_group_name = coalesce(
    var.container_app_environment_infrastructure_resource_group_name,
    "rg-${var.name_prefix}-cae-managed"
  )
  api_app_name = "${var.name_prefix}-ca-api"
  web_app_name = "${var.name_prefix}-ca-web"

  # Private non-ACR registries such as Docker Hub use username + token auth.
  # If credentials are omitted, the registry block falls back to managed identity for ACR.
  use_registry_credentials = nonsensitive(var.container_registry_username != "" && var.container_registry_password != "")

  # AZURE #134, catalog v2: the image variables keep the canonical docker.io
  # reference the core publishes; when the vendor ACR repository is configured
  # the apps and jobs pull the same tag and digest from it (the digest is the
  # image's identity in both registries, and 210 compared it before this plan).
  # A reference that is not canonical fails the plan here rather than being
  # pulled from somewhere else. With an ACR set the pull authenticates as the
  # shared user-assigned identity (it is attached before the app exists, so
  # AcrPull can be granted ahead of the first pull); the Docker Hub token stays
  # a Container App secret only for the web tier's image-update check.
  _canonical_image_tail          = "^docker\\.io/[a-z0-9][a-z0-9_-]*/cna(:[A-Za-z0-9_.-]+@sha256:[0-9a-f]{64})$"
  pull_api_image                 = var.image_repository == "" ? var.api_image : "${var.image_repository}${regex(local._canonical_image_tail, var.api_image)[0]}"
  pull_web_image                 = var.image_repository == "" ? var.web_image : "${var.image_repository}${regex(local._canonical_image_tail, var.web_image)[0]}"
  registry_server                = var.image_repository == "" ? var.container_registry_server : split("/", var.image_repository)[0]
  pull_with_registry_credentials = var.image_repository == "" && local.use_registry_credentials
  registry_pull_identity         = var.image_repository == "" ? "system" : var.key_vault_reference_identity_id
  api_registry_pull_identity     = var.image_repository == "" ? "system" : local.api_uai_id

  api_plain_env_vars = [
    for name, value in var.api_env_vars : {
      name  = name
      value = value
    }
  ]

  web_plain_env_vars = [
    for name, value in var.web_env_vars : {
      name  = name
      value = value
    }
  ]

  api_secret_env_vars = [
    for name, secret_name in var.api_secret_env_vars : {
      name        = name
      secret_name = secret_name
    }
  ]

  web_secret_env_vars = [
    for name, secret_name in var.web_secret_env_vars : {
      name        = name
      secret_name = secret_name
    }
  ]

  # Re-encryption jobs (issue #140): one per mode, so the mode is fixed by
  # which job is started. Leave room for the 12-character apply suffix
  # without renaming the apps or collapsing prefixes that share a stem.
  credential_reencrypt_prefix = length(var.name_prefix) <= 20 ? var.name_prefix : "${trim(substr(var.name_prefix, 0, 11), "-")}-${substr(sha256(var.name_prefix), 0, 8)}"
  credential_reencrypt_jobs = {
    dry_run = {
      name = "${local.credential_reencrypt_prefix}-reenc-dry"
      args = []
    }
    apply = {
      name = "${local.credential_reencrypt_prefix}-reenc-apply"
      args = ["--apply"]
    }
  }
}
