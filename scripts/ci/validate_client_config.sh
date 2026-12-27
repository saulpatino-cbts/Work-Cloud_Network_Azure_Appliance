#!/usr/bin/env bash
set -euo pipefail

# Validates configuration only. Never contacts Azure or prints supplied values.
MODE="${1:?Usage: validate_client_config.sh bootstrap|deploy|refresh|teardown|drift}"
fail() { echo "::error::Client configuration: $1" >&2; exit 1; }
required() {
  local name="$1" value="${!1:-}" lower secret="${2:-false}"
  lower="${value,,}"
  [[ -n "${value//[[:space:]]/}" ]] || fail "$name is required."
  case "$lower" in
    none|null|changeme|change-me|todo|*placeholder*|*replace_me*|*replace-me*|*example.com*|*example.invalid*)
      fail "$name contains an unfilled placeholder."
      ;;
  esac
  if [[ "$secret" != true && ( "$value" == *'<'* || "$value" == *'>'* ) ]]; then
    fail "$name contains an unfilled placeholder."
  fi
}
# Core ↔ appliance contract item 5. The core signs every published digest under
# its own build workflow's OIDC identity. Only the workflow file and the branch
# are fixed by the contract; the owner and repository are client configuration
# (CORE_OWNER / CORE_REPO) and are resolved at runtime, never baked in here.
CORE_SIGNING_WORKFLOW_FILE=200-build-images.yml
CORE_SIGNING_REF=refs/heads/main
# The owner/repository patterns and the expected-identity string used to be
# written out here as well. They are not any more: this file held a fourth
# copy of a rule that three other places also carried, and copies drift --
# which is exactly how the sibling appliance ended up with two guards on the
# same value that disagreed (AWS ARCH-17, mirrored here as issue #77).
# scripts/ci/validate_core_source.sh is now the only place that decides
# anything about CORE_OWNER, CORE_REPO or IMAGE_SIGNING_IDENTITY, and
# scripts/ci/test_workflow_regressions.py fails the build if a fifth copy
# appears anywhere in a workflow or a shell script.
CORE_SOURCE_GUARD="$(dirname "${BASH_SOURCE[0]}")/validate_core_source.sh"
uuid() {
  required "$1"
  [[ "${!1}" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ &&
     "${!1}" != 00000000-0000-0000-0000-000000000000 ]] || fail "$1 must be a nonzero UUID."
}

case "$MODE" in bootstrap|deploy|refresh|teardown|drift) ;; *) fail "Unknown validation mode." ;; esac
[[ "${ENVIRONMENT:-}" == dev || "${ENVIRONMENT:-}" == prod ]] || fail "ENVIRONMENT must be dev or prod."
required DEFAULT_BRANCH
if [[ "$ENVIRONMENT" == prod ]]; then
  [[ "${GITHUB_REF:-}" == "refs/heads/${DEFAULT_BRANCH}" ]] || fail "Production operations require the repository default branch."
fi
for name in ARM_CLIENT_ID ARM_TENANT_ID ARM_SUBSCRIPTION_ID; do uuid "$name"; done
# Dev and prod must never share a subscription (AZURE #29, AWS R-016).
source "$(dirname "${BASH_SOURCE[0]}")/assert_distinct_azure_subscriptions.sh"
assert_distinct_azure_subscriptions "$ENVIRONMENT" "$ARM_SUBSCRIPTION_ID" \
  "${CNA_AZURE_SUBSCRIPTION_ID_DEV:-}" "${CNA_AZURE_SUBSCRIPTION_ID_PROD:-}" || exit 1

for name in TFSTATE_RESOURCE_GROUP TFSTATE_STORAGE_ACCOUNT TFSTATE_CONTAINER AZURE_REGION_SHORT; do required "$name"; done
[[ "$AZURE_REGION_SHORT" =~ ^[a-z0-9]{2,8}$ ]] || fail "AZURE_REGION_SHORT must contain 2-8 lowercase letters/digits."
# All roots currently derive the workload RG from this exact convention.
[[ "$TFSTATE_RESOURCE_GROUP" == "rg-cna-${ENVIRONMENT}-${AZURE_REGION_SHORT}-tfstate" ]] || fail "TFSTATE_RESOURCE_GROUP must match the selected environment and region."
[[ "$TFSTATE_STORAGE_ACCOUNT" =~ ^[a-z0-9]{3,24}$ && "$TFSTATE_STORAGE_ACCOUNT" != stcnatfstate0001 ]] || fail "TFSTATE_STORAGE_ACCOUNT must be a client-owned name (3-24 lowercase letters/digits), not the old example."
[[ "$TFSTATE_CONTAINER" =~ ^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$ &&
   "$TFSTATE_CONTAINER" != *--* ]] || fail "TFSTATE_CONTAINER must be a valid blob container name."

if [[ "$MODE" == bootstrap || "$MODE" == deploy || "$MODE" == drift ]]; then
  required AZURE_LOCATION
  [[ "$AZURE_LOCATION" =~ ^[a-z0-9]+$ ]] || fail "AZURE_LOCATION must be an Azure region identifier."
fi
if [[ "$MODE" == refresh || "$MODE" == deploy ]]; then
  required DOCKERHUB_NAMESPACE
  [[ "$DOCKERHUB_NAMESPACE" =~ ^[a-z0-9][a-z0-9_-]*$ ]] || fail "DOCKERHUB_NAMESPACE has an invalid shape."
  required DOCKERHUB_TOKEN true
  required IMAGE_SIGNING_IDENTITY
  # T-117: the identity must be the exact core build-workflow ref that
  # 230 · Image Update derives, not merely something of that shape on some
  # branch. The rule is not restated here -- the shared guard decides it.
  #
  # 210, 220, 350 and 360 call this script without CORE_OWNER / CORE_REPO, so
  # when the coordinates are absent they are recovered from the supplied
  # identity and handed to the guard, which re-renders the identity from them
  # and compares. Only a value this appliance could also have built from a
  # valid pair survives -- the same property the inline version had, decided
  # in one place instead of two.
  if [[ -n "${CORE_OWNER:-}" || -n "${CORE_REPO:-}" ]]; then
    required CORE_OWNER
    required CORE_REPO
    guard_owner="$CORE_OWNER"
    guard_repo="$CORE_REPO"
  else
    signing_rest="${IMAGE_SIGNING_IDENTITY#https://github.com/}"
    signing_pair="${signing_rest%%/.github/*}"
    guard_owner="${signing_pair%%/*}"
    guard_repo="${signing_pair#*/}"
  fi
  CORE_OWNER="$guard_owner" CORE_REPO="$guard_repo" \
    IMAGE_SIGNING_IDENTITY="$IMAGE_SIGNING_IDENTITY" \
    bash "$CORE_SOURCE_GUARD" ||
    fail "IMAGE_SIGNING_IDENTITY must be the upstream core's ${CORE_SIGNING_WORKFLOW_FILE} workflow on ${CORE_SIGNING_REF} for the CORE_OWNER/CORE_REPO upstream producer, and nothing else."
fi
validate_foundry_residency() {
  required FOUNDRY_LOCATION
  [[ "$FOUNDRY_LOCATION" =~ ^[a-z0-9]+$ ]] || fail "FOUNDRY_LOCATION must be a client-approved Azure region."
  [[ "$FOUNDRY_LOCATION" == "$AZURE_LOCATION" || "$foundry_allow_cross_region" == true ]] ||
    fail "FOUNDRY_LOCATION must match AZURE_LOCATION unless FOUNDRY_ALLOW_CROSS_REGION=true is explicitly approved."
  if [[ "$foundry_chat_deployment_sku" == Standard ]]; then
    required FOUNDRY_CHAT_MODEL_NAME
    required FOUNDRY_CHAT_MODEL_VERSION
  fi
}

if [[ "$MODE" == deploy || "$MODE" == drift ]]; then
  firewall_sku_tier="${AZURE_FIREWALL_SKU_TIER:-Standard}"
  foundry_allow_cross_region="${FOUNDRY_ALLOW_CROSS_REGION:-false}"
  foundry_chat_deployment_sku="${FOUNDRY_CHAT_DEPLOYMENT_SKU:-Standard}"
  case "$firewall_sku_tier" in Standard|Premium) ;; *) fail "AZURE_FIREWALL_SKU_TIER must be Standard or Premium." ;; esac
  case "$foundry_allow_cross_region" in true|false) ;; *) fail "FOUNDRY_ALLOW_CROSS_REGION must be true or false." ;; esac
  case "$foundry_chat_deployment_sku" in
    Standard|DataZoneStandard|GlobalStandard) ;;
    *) fail "FOUNDRY_CHAT_DEPLOYMENT_SKU must be Standard, DataZoneStandard or GlobalStandard." ;;
  esac
  # R-021 deploy gate (AZURE #32, core #179): byo-api deploys only when the
  # owner has set CNA_ENABLE_BYO_API=true. Unset means false; anything else fails.
  enable_byo_api="${CNA_ENABLE_BYO_API:-false}"
  case "$enable_byo_api" in true|false) ;; *) fail "CNA_ENABLE_BYO_API must be true or false." ;; esac
  if [[ -n "${FOUNDRY_CHAT_MODEL_NAME:-}${FOUNDRY_CHAT_MODEL_VERSION:-}" ]]; then
    required FOUNDRY_CHAT_MODEL_NAME
    required FOUNDRY_CHAT_MODEL_VERSION
    [[ "$FOUNDRY_CHAT_MODEL_NAME" =~ ^gpt-(4(o(-mini)?|\.[0-9]+(-mini|-nano)?)|5(\.[0-9]+)?(-chat|-mini|-nano|-sol)?|6(\.[0-9]+)?-sol)$ &&
       "$FOUNDRY_CHAT_MODEL_VERSION" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]] ||
      fail "Specify a supported GPT chat model and pinned version for the selected Foundry region and deployment SKU."
  fi
  printf '%s' "${CNA_BYO_AI_PROVIDERS:-[]}" | jq -se '
    length == 1 and (.[0] | type == "array" and length == (unique | length)
    and all(.[]; . == "anthropic" or . == "openai"))
  ' > /dev/null || fail "CNA_BYO_AI_PROVIDERS must be one JSON array of unique anthropic/openai providers."
  for name in FOUNDRY_LOCATION FOUNDRY_ACCOUNT_NAME FOUNDRY_PROJECT_NAME; do
    if [[ -n "${!name:-}" ]]; then
      required "$name"
      [[ "${!name}" =~ ^[a-zA-Z0-9][a-zA-Z0-9-]*$ ]] || fail "$name must be a resource name without whitespace."
    fi
  done
  catalog="${GITHUB_WORKSPACE:-.}/.deployment-catalog/${ENVIRONMENT}/latest.json"
  drift_ai_mode=saas
  if [[ -f "$catalog" ]]; then
    recorded_ai_mode="$(jq -ser '
      if length != 1 or (.[0] | type) != "object" then error("expected one catalog record")
      elif .[0].ai_mode == null then "saas"
      elif (.[0].ai_mode == "saas" or .[0].ai_mode == "byo-api") then .[0].ai_mode
      else error("invalid catalog ai_mode") end
    ' "$catalog")" || fail "Invalid deployment catalog record; refusing to infer its AI mode."
    if [[ "$recorded_ai_mode" == saas ]]; then
      required FOUNDRY_ACCOUNT_NAME
      required FOUNDRY_PROJECT_NAME
      if [[ "$MODE" == drift ]]; then validate_foundry_residency; fi
    fi
    drift_ai_mode="$recorded_ai_mode"
  fi
fi
# Optional (#156, the Azure form of AWS CNA_ROUTE53_ZONE_ID): the customer's
# public Azure DNS zone that Terraform writes Front Door's `_dnsauth` TXT
# record into. Unset leaves DNS untouched. The Terraform module checks the
# rest (custom host in the zone, managed certificate) at plan time.
if [[ ( "$MODE" == deploy || "$MODE" == drift ) && -n "${CNA_AZURE_DNS_ZONE_ID:-}" ]]; then
  [[ "${CNA_AZURE_DNS_ZONE_ID,,}" =~ ^/subscriptions/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/resourcegroups/[^/]+/providers/microsoft\.network/dnszones/[^/]+$ ]] ||
    fail "CNA_AZURE_DNS_ZONE_ID must be a public Azure DNS zone resource ID (/subscriptions/<guid>/resourceGroups/<rg>/providers/Microsoft.Network/dnszones/<zone>)."
  [[ -z "${ARM_SUBSCRIPTION_ID:-}" || "${BASH_REMATCH[1]}" == "${ARM_SUBSCRIPTION_ID,,}" ]] ||
    fail "CNA_AZURE_DNS_ZONE_ID must be in the deployment subscription."
  if [[ "$MODE" == deploy && "${CNA_NEXTAUTH_URL:-}" == *.azurefd.net ]]; then
    fail "CNA_AZURE_DNS_ZONE_ID needs a custom CNA_NEXTAUTH_URL host; the default *.azurefd.net host has no customer zone."
  fi
fi
if [[ "$MODE" == deploy ]]; then
  uuid CNA_ENTRA_CLIENT_ID
  required CNA_NEXTAUTH_URL
  [[ "$CNA_NEXTAUTH_URL" =~ ^https://([a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$ &&
     "$CNA_NEXTAUTH_URL" != *localhost* ]] || fail "CNA_NEXTAUTH_URL must be a client HTTPS origin without a path, query or credentials."
  required GH_APP_ID
  for name in CNA_POSTGRES_ADMIN_PASSWORD CNA_ENTRA_CLIENT_SECRET CNA_NEXTAUTH_SECRET CNA_CREDENTIAL_ENCRYPTION_KEY GH_APP_PRIVATE_KEY; do required "$name" true; done
  # Issue #147 (AWS #183): placeholder, length and shape rules, shared with 100.
  # shellcheck source=scripts/ci/runtime_secret_rules.sh
  source "$(dirname "${BASH_SOURCE[0]}")/runtime_secret_rules.sh"
  for name in CNA_POSTGRES_ADMIN_PASSWORD CNA_NEXTAUTH_SECRET CNA_CREDENTIAL_ENCRYPTION_KEY; do
    problem="$(runtime_secret_problem "$name" "$name")"
    [[ -z "$problem" ]] || fail "$name $problem."
  done
  key_bytes="$(printf '%s' "$CNA_CREDENTIAL_ENCRYPTION_KEY" | base64 -d 2>/dev/null | wc -c)" || fail "CNA_CREDENTIAL_ENCRYPTION_KEY must be base64."
  [[ "$key_bytes" -eq 32 ]] || fail "CNA_CREDENTIAL_ENCRYPTION_KEY must decode to 32 bytes."
  # Optional retired, decrypt-only keys (issue #140). Unset or empty means none.
  # Same rules the Terraform variable and the app enforce, checked here first so
  # a bad value fails before any plan: comma-separated, no spaces or empty
  # entries, each canonical base64 of 32 bytes, no duplicates, never the
  # current key. Nothing here prints a value.
  if [[ -n "${CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS:-}" ]]; then
    [[ "$CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS" != *[[:space:]]* ]] || fail "CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS must not contain spaces or line breaks."
    IFS=, read -r -a previous_keys <<< "$CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS"
    [[ "$CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS" != *, ]] || fail "CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS must not contain an empty entry."
    declare -A seen_previous=()
    for previous_key in "${previous_keys[@]}"; do
      [[ "$previous_key" =~ ^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$ ]] || fail "CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS must be comma-separated canonical base64 keys that each decode to 32 bytes, with no spaces or empty entries."
      [[ -z "${seen_previous[$previous_key]:-}" ]] || fail "CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS lists the same key more than once."
      [[ "$previous_key" != "$CNA_CREDENTIAL_ENCRYPTION_KEY" ]] || fail "CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS contains the current CNA_CREDENTIAL_ENCRYPTION_KEY; it must hold only retired keys."
      seen_previous[$previous_key]=1
    done
  fi
  if [[ -n "${LOCAL_ADMIN_PASSWORD:-}" ]]; then
    [[ "$LOCAL_ADMIN_PASSWORD" =~ ^pbkdf2\$sha256\$210000\$[A-Za-z0-9+/]{22}==\$[A-Za-z0-9+/]{43}=$ ]] || fail "LOCAL_ADMIN_PASSWORD must be the supported PBKDF2 hash, never plaintext."
  fi
  case "${AI_MODE:-}" in
    saas)
      validate_foundry_residency
      ;;
    byo-api)
      [[ "$enable_byo_api" == true ]] ||
        fail "ai_mode byo-api requires CNA_ENABLE_BYO_API=true, set only after the owner approves BYO for this appliance (AZURE #32, core #179)."
      printf '%s' "${CNA_BYO_AI_PROVIDERS:-[]}" | jq -e '
        type == "array" and length > 0 and length == (unique | length)
        and all(.[]; . == "anthropic" or . == "openai")
      ' > /dev/null || fail "CNA_BYO_AI_PROVIDERS must be a nonempty JSON array of approved anthropic/openai providers."
      printf '%s' "$CNA_BYO_AI_PROVIDERS" | jq -e --arg engine "${CNA_AI_ENGINE_DEFAULT:-}" 'index($engine) != null' > /dev/null ||
        fail "CNA_AI_ENGINE_DEFAULT must name one of the approved BYO providers."
      # CORE #346 / AZURE #188: BYO provider keys are sealed under their own
      # keyring, delivered to web and api; it shares no key with the cloud
      # credential keyring. Same rules as the byo_key_encryption_key* variables
      # in both workload roots. Nothing here prints a value.
      byo_key_regex='^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$'
      [[ -n "${CNA_BYO_KEY_ENCRYPTION_KEY:-}" ]] ||
        fail "ai_mode byo-api requires the GitHub environment secret CNA_BYO_KEY_ENCRYPTION_KEY (openssl rand -base64 32), independent of CNA_CREDENTIAL_ENCRYPTION_KEY (CORE #346)."
      [[ "$CNA_BYO_KEY_ENCRYPTION_KEY" =~ $byo_key_regex ]] ||
        fail "CNA_BYO_KEY_ENCRYPTION_KEY must be canonical standard Base64 of exactly 32 bytes, with no trailing newline."
      declare -A cloud_ring=(["$CNA_CREDENTIAL_ENCRYPTION_KEY"]=1)
      if [[ -n "${CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS:-}" ]]; then
        for previous_key in "${previous_keys[@]}"; do cloud_ring[$previous_key]=1; done
      fi
      [[ -z "${cloud_ring[$CNA_BYO_KEY_ENCRYPTION_KEY]:-}" ]] ||
        fail "CNA_BYO_KEY_ENCRYPTION_KEY must not be a key of the cloud credential keyring; the two keyrings must be disjoint."
      if [[ -n "${CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS:-}" ]]; then
        [[ "$CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS" != *[[:space:]]* && "$CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS" != *, ]] ||
          fail "CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS must not contain spaces, line breaks or an empty entry."
        IFS=, read -r -a byo_previous_keys <<< "$CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS"
        declare -A seen_byo_previous=()
        for previous_key in "${byo_previous_keys[@]}"; do
          [[ "$previous_key" =~ $byo_key_regex ]] || fail "CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS must be comma-separated canonical base64 keys that each decode to 32 bytes, with no spaces or empty entries."
          [[ -z "${seen_byo_previous[$previous_key]:-}" ]] || fail "CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS lists the same key more than once."
          [[ "$previous_key" != "$CNA_BYO_KEY_ENCRYPTION_KEY" ]] || fail "CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS contains the current CNA_BYO_KEY_ENCRYPTION_KEY; it must hold only retired keys."
          [[ -z "${cloud_ring[$previous_key]:-}" ]] || fail "CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS shares a key with the cloud credential keyring; the two keyrings must be disjoint."
          seen_byo_previous[$previous_key]=1
        done
      fi
      ;;
    *) fail "AI_MODE must be saas or byo-api." ;;
  esac
fi
if [[ "${2:-}" == --export ]]; then
  [[ ( "$MODE" == deploy || "$MODE" == drift ) && -n "${GITHUB_ENV:-}" ]] || fail "--export is only supported for deploy/drift on a workflow runner."
  # Resolve environment-scoped values at step runtime, not workflow expansion.
  # Never persist runtime secret values in GITHUB_ENV.
  for name in ARM_CLIENT_ID ARM_TENANT_ID ARM_SUBSCRIPTION_ID DOCKERHUB_NAMESPACE IMAGE_SIGNING_IDENTITY TFSTATE_RESOURCE_GROUP TFSTATE_STORAGE_ACCOUNT TFSTATE_CONTAINER AZURE_REGION_SHORT; do
    if [[ -n "${!name:-}" ]]; then printf '%s=%s\n' "$name" "${!name}" >> "$GITHUB_ENV"; fi
  done
  printf 'TF_VAR_tenant_id=%s\nTF_VAR_location=%s\nTF_VAR_region_short=%s\n' "$ARM_TENANT_ID" "$AZURE_LOCATION" "$AZURE_REGION_SHORT" >> "$GITHUB_ENV"
  printf 'TF_VAR_foundry_location=%s\nTF_VAR_foundry_account_name=%s\nTF_VAR_foundry_project_name=%s\n' "${FOUNDRY_LOCATION:-}" "${FOUNDRY_ACCOUNT_NAME:-}" "${FOUNDRY_PROJECT_NAME:-}" >> "$GITHUB_ENV"
  printf 'TF_VAR_firewall_sku_tier=%s\nTF_VAR_foundry_allow_cross_region=%s\nTF_VAR_foundry_chat_deployment_sku=%s\n' "$firewall_sku_tier" "$foundry_allow_cross_region" "$foundry_chat_deployment_sku" >> "$GITHUB_ENV"
  if [[ -n "${CNA_AZURE_DNS_ZONE_ID:-}" ]]; then printf 'TF_VAR_azure_dns_zone_id=%s\n' "$CNA_AZURE_DNS_ZONE_ID" >> "$GITHUB_ENV"; fi
  if [[ "$MODE" == drift ]]; then printf 'AI_MODE=%s\n' "$drift_ai_mode" >> "$GITHUB_ENV"; fi
  for setting in FOUNDRY_CHAT_MODEL_NAME FOUNDRY_CHAT_MODEL_VERSION; do
    if [[ -n "${!setting:-}" ]]; then printf 'TF_VAR_%s=%s\n' "${setting,,}" "${!setting}" >> "$GITHUB_ENV"; fi
  done
  printf 'TF_VAR_byo_ai_providers=%s\n' "$(printf '%s' "${CNA_BYO_AI_PROVIDERS:-[]}" | jq -c .)" >> "$GITHUB_ENV"
  # Drift plans model what is deployed: a recorded byo-api release already
  # passed the deploy gate, so drift does not re-ask the owner's flag.
  if [[ "$MODE" == drift ]]; then
    if [[ "$drift_ai_mode" == byo-api ]]; then enable_byo_api=true; else enable_byo_api=false; fi
  fi
  printf 'TF_VAR_enable_byo_api=%s\n' "$enable_byo_api" >> "$GITHUB_ENV"
fi
echo "Client configuration validated (${MODE}); no cloud operations performed."
