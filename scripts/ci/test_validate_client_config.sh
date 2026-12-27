#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
GUARD="${SCRIPT_DIR}/validate_client_config.sh"
export ENVIRONMENT=dev DEFAULT_BRANCH=trunk GITHUB_REF=refs/heads/trunk
export ARM_CLIENT_ID=11111111-1111-4111-8111-111111111111
export ARM_TENANT_ID=22222222-2222-4222-8222-222222222222
export ARM_SUBSCRIPTION_ID=33333333-3333-4333-8333-333333333333
export CNA_AZURE_SUBSCRIPTION_ID_DEV=33333333-3333-4333-8333-333333333333
export CNA_AZURE_SUBSCRIPTION_ID_PROD=55555555-5555-4555-8555-555555555555
export TFSTATE_RESOURCE_GROUP=rg-cna-dev-weu-tfstate TFSTATE_STORAGE_ACCOUNT=clientstate1234 TFSTATE_CONTAINER=tfstate
export AZURE_REGION_SHORT=weu AZURE_LOCATION=westeurope
export DOCKERHUB_NAMESPACE=upstream DOCKERHUB_TOKEN=synthetic-test-only
export IMAGE_SIGNING_IDENTITY=https://github.com/upstream/core/.github/workflows/200-build-images.yml@refs/heads/main
export CNA_ENTRA_CLIENT_ID=44444444-4444-4444-8444-444444444444
export CNA_NEXTAUTH_URL=https://assessment.client.test
# Issue #147: the password meets Azure PostgreSQL's three-of-four classes and the
# Auth.js secret is at least 32 characters; both still carry the leak marker below.
export CNA_POSTGRES_ADMIN_PASSWORD=Pg1-synthetic-test-only CNA_ENTRA_CLIENT_SECRET=synthetic-test-only
export CNA_NEXTAUTH_SECRET=synthetic-test-only-synthetic-test-only
export CNA_CREDENTIAL_ENCRYPTION_KEY
CNA_CREDENTIAL_ENCRYPTION_KEY="$(printf '%032d' 0 | base64 | tr -d '\r\n')"
# CORE #346: the independent BYO keyring byo-api requires; saas ignores it.
export CNA_BYO_KEY_ENCRYPTION_KEY
CNA_BYO_KEY_ENCRYPTION_KEY="$(printf '%032d' 7 | base64 | tr -d '\r\n')"
export GH_APP_ID=123 GH_APP_PRIVATE_KEY=synthetic-test-only AI_MODE=saas FOUNDRY_LOCATION=westeurope
export FOUNDRY_CHAT_MODEL_NAME=gpt-5.1 FOUNDRY_CHAT_MODEL_VERSION=2025-11-13
unset AZURE_FIREWALL_SKU_TIER FOUNDRY_ALLOW_CROSS_REGION FOUNDRY_CHAT_DEPLOYMENT_SKU
unset LOCAL_ADMIN_PASSWORD
ENV_FILE="$(mktemp)"
CATALOG_DIR="$(mktemp -d)"
EMPTY_WORKSPACE="$(mktemp -d)"
trap 'rm -f -- "$ENV_FILE"; rm -rf -- "$CATALOG_DIR" "$EMPTY_WORKSPACE"' EXIT
export GITHUB_WORKSPACE="$EMPTY_WORKSPACE"

expect_failure() {
  local name="$1"
  shift
  if "$@" > /dev/null 2>&1; then
    echo "FAIL: ${name} was accepted" >&2
    exit 1
  fi
}
for mode in bootstrap deploy refresh teardown drift; do bash "$GUARD" "$mode"; done
punctuation_fixture='synthetic<test>only'
env CNA_ENTRA_CLIENT_SECRET="$punctuation_fixture" DOCKERHUB_TOKEN="$punctuation_fixture" bash "$GUARD" deploy
expect_failure "placeholder tenant" env ARM_TENANT_ID=00000000-0000-0000-0000-000000000000 bash "$GUARD" deploy
expect_failure "placeholder secret" env CNA_ENTRA_CLIENT_SECRET=PLACEHOLDER bash "$GUARD" deploy
expect_failure "non-secret angle brackets" env DOCKERHUB_NAMESPACE='upstream<test>' bash "$GUARD" deploy
expect_failure "placeholder domain" env CNA_NEXTAUTH_URL=https://cna.example.com bash "$GUARD" deploy
expect_failure "cross-environment backend" env TFSTATE_RESOURCE_GROUP=rg-cna-prod-weu-tfstate bash "$GUARD" deploy
expect_failure "plaintext break glass" env LOCAL_ADMIN_PASSWORD=not-a-hash bash "$GUARD" deploy
expect_failure "bad encryption key" env CNA_CREDENTIAL_ENCRYPTION_KEY=invalid bash "$GUARD" deploy
# Optional retired keys (issue #140): blank is none; every entry is a distinct
# 32-byte base64 key that is not the current one.
previous_key_a="$(printf '%032d' 1 | base64 | tr -d '\r\n')"
previous_key_b="$(printf '%032d' 2 | base64 | tr -d '\r\n')"
env CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS= bash "$GUARD" deploy
env CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS="$previous_key_a" bash "$GUARD" deploy
env CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS="$previous_key_a,$previous_key_b" bash "$GUARD" deploy
expect_failure "malformed previous key" env CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS=invalid bash "$GUARD" deploy
expect_failure "noncanonical previous key" env CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS="${previous_key_a:0:42}F=" bash "$GUARD" deploy
expect_failure "short previous key" env CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS="$(printf '%016d' 1 | base64 | tr -d '\r\n')" bash "$GUARD" deploy
expect_failure "duplicate previous key" env CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS="$previous_key_a,$previous_key_a" bash "$GUARD" deploy
expect_failure "previous keys hold the current key" env CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS="$previous_key_a,$CNA_CREDENTIAL_ENCRYPTION_KEY" bash "$GUARD" deploy
expect_failure "empty previous key entry" env CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS="$previous_key_a,,$previous_key_b" bash "$GUARD" deploy
expect_failure "trailing previous key separator" env CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS="$previous_key_a," bash "$GUARD" deploy
expect_failure "spaced previous keys" env CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS="$previous_key_a, $previous_key_b" bash "$GUARD" deploy
expect_failure "multi-line previous keys" env CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS="$previous_key_a
$previous_key_b" bash "$GUARD" deploy
# Issue #147 (AWS #183): runtime-secret placeholders, floors and shapes.
# Values sit in neutral names first so detect-secrets' keyword scan does not
# take the synthetic fixtures for real credentials.
short_db='Pg1-abc' two_class_db='synthetic-test-only' marker_db='Change_Me-2024' short_auth='synthetic-test-only'
marker_auth='replace-me-with-openssl-rand-base64-32' named_auth='your-secret'
expect_failure "short database password" env CNA_POSTGRES_ADMIN_PASSWORD="$short_db" bash "$GUARD" deploy
expect_failure "over-long database password" env CNA_POSTGRES_ADMIN_PASSWORD="Pg1-$(printf 'a%.0s' {1..125})" bash "$GUARD" deploy
expect_failure "two-class database password" env CNA_POSTGRES_ADMIN_PASSWORD="$two_class_db" bash "$GUARD" deploy
expect_failure "placeholder database password" env CNA_POSTGRES_ADMIN_PASSWORD="$marker_db" bash "$GUARD" deploy
expect_failure "short Auth.js secret" env CNA_NEXTAUTH_SECRET="$short_auth" bash "$GUARD" deploy
expect_failure "placeholder Auth.js secret" env CNA_NEXTAUTH_SECRET="$marker_auth" bash "$GUARD" deploy
expect_failure "named placeholder Auth.js secret" env CNA_NEXTAUTH_SECRET="$named_auth" bash "$GUARD" deploy
expect_failure "unpadded encryption key" env CNA_CREDENTIAL_ENCRYPTION_KEY="$(printf '%032d' 0 | base64 | tr -d '\r\n=')" bash "$GUARD" deploy
expect_failure "URL-safe encryption key" env CNA_CREDENTIAL_ENCRYPTION_KEY="$(printf '%043d' 0 | tr 0 _)=" bash "$GUARD" deploy
expect_failure "24-byte encryption key" env CNA_CREDENTIAL_ENCRYPTION_KEY="$(printf '%024d' 0 | base64 | tr -d '\r\n')" bash "$GUARD" deploy
expect_failure "placeholder encryption key" env CNA_CREDENTIAL_ENCRYPTION_KEY="PLACEHOLDER$(printf '%032d' 0)=" bash "$GUARD" deploy
# Printable ASCII only, so bash's byte count equals Terraform's character count.
# A key saved with base64's trailing newline decodes to 32 bytes and used to pass.
newline_key="$(printf '%032d' 0 | base64 | tr -d '\r\n')"$'\n'
expect_failure "encryption key with a trailing newline" env CNA_CREDENTIAL_ENCRYPTION_KEY="$newline_key" bash "$GUARD" deploy
message="$(env CNA_CREDENTIAL_ENCRYPTION_KEY="$newline_key" bash "$GUARD" deploy 2>&1 || true)"
[[ "$message" == *"CNA_CREDENTIAL_ENCRYPTION_KEY must be printable ASCII"*"trailing newline"* ]] || { echo "FAIL: trailing-newline key not named as such: $message" >&2; exit 1; }
spaced_db="Pg1$(printf ' ')abcdef"
expect_failure "non-ASCII Auth.js secret" env CNA_NEXTAUTH_SECRET="$(printf '\303\251%.0s' {1..17})" bash "$GUARD" deploy
expect_failure "database password with a space" env CNA_POSTGRES_ADMIN_PASSWORD="$spaced_db" bash "$GUARD" deploy
env CNA_POSTGRES_ADMIN_PASSWORD="Pg1-$(printf 'a%.0s' {1..124})" bash "$GUARD" deploy > /dev/null
message="$(env CNA_POSTGRES_ADMIN_PASSWORD="$short_db" bash "$GUARD" deploy 2>&1 || true)"
if [[ "$message" != *"CNA_POSTGRES_ADMIN_PASSWORD must be 8-128 characters"* || "$message" == *"$short_db"* ]]; then
  echo "FAIL: the runtime-secret rejection must name the rule and never echo the value" >&2
  exit 1
fi
expect_failure "invalid blob container" env TFSTATE_CONTAINER=a bash "$GUARD" deploy
expect_failure "single-label domain" env CNA_NEXTAUTH_URL=https://internal bash "$GUARD" deploy
expect_failure "signing identity on another branch" env IMAGE_SIGNING_IDENTITY=https://github.com/upstream/core/.github/workflows/200-build-images.yml@refs/heads/dev bash "$GUARD" refresh
expect_failure "signing identity from another workflow" env IMAGE_SIGNING_IDENTITY=https://github.com/upstream/core/.github/workflows/999-build-images.yml@refs/heads/main bash "$GUARD" refresh
expect_failure "signing identity disagrees with the core coordinates" env CORE_OWNER=upstream CORE_REPO=other-core bash "$GUARD" refresh
env CORE_OWNER=upstream CORE_REPO=core bash "$GUARD" refresh
expect_failure "unknown environment" env ENVIRONMENT=../prod bash "$GUARD" teardown
expect_failure "missing Foundry region" env FOUNDRY_LOCATION= bash "$GUARD" deploy
expect_failure "implicit cross-region" env FOUNDRY_LOCATION=swedencentral bash "$GUARD" deploy
expect_failure "invalid residency approval" env FOUNDRY_ALLOW_CROSS_REGION=yes bash "$GUARD" deploy
expect_failure "unsupported model deployment SKU" env FOUNDRY_CHAT_DEPLOYMENT_SKU=ProvisionedManaged bash "$GUARD" deploy
expect_failure "missing explicit Standard model" env FOUNDRY_CHAT_MODEL_NAME= FOUNDRY_CHAT_MODEL_VERSION= bash "$GUARD" deploy
expect_failure "embedding model selected for chat" env FOUNDRY_CHAT_MODEL_NAME=text-embedding-3-small FOUNDRY_CHAT_MODEL_VERSION=1 bash "$GUARD" deploy
expect_failure "half-pinned model" env FOUNDRY_CHAT_DEPLOYMENT_SKU=GlobalStandard FOUNDRY_CHAT_MODEL_VERSION= bash "$GUARD" deploy
expect_failure "invalid firewall tier" env AZURE_FIREWALL_SKU_TIER=Basic bash "$GUARD" deploy
env FOUNDRY_LOCATION=swedencentral FOUNDRY_ALLOW_CROSS_REGION=true bash "$GUARD" deploy
expect_failure "prod feature branch" env ENVIRONMENT=prod TFSTATE_RESOURCE_GROUP=rg-cna-prod-weu-tfstate GITHUB_REF=refs/heads/feature bash "$GUARD" refresh
env ENVIRONMENT=prod TFSTATE_RESOURCE_GROUP=rg-cna-prod-weu-tfstate ARM_SUBSCRIPTION_ID=55555555-5555-4555-8555-555555555555 bash "$GUARD" teardown
expect_failure "prod run in the dev subscription" env ENVIRONMENT=prod TFSTATE_RESOURCE_GROUP=rg-cna-prod-weu-tfstate bash "$GUARD" teardown
expect_failure "dev and prod share a subscription" env CNA_AZURE_SUBSCRIPTION_ID_PROD=33333333-3333-4333-8333-333333333333 bash "$GUARD" deploy
expect_failure "unregistered prod subscription" env -u CNA_AZURE_SUBSCRIPTION_ID_PROD bash "$GUARD" refresh
expect_failure "empty BYO approval" env AI_MODE=byo-api CNA_ENABLE_BYO_API=true CNA_AI_ENGINE_DEFAULT=openai CNA_BYO_AI_PROVIDERS='[]' bash "$GUARD" deploy
expect_failure "missing BYO approval" env -u CNA_BYO_AI_PROVIDERS AI_MODE=byo-api CNA_ENABLE_BYO_API=true CNA_AI_ENGINE_DEFAULT=openai bash "$GUARD" deploy
expect_failure "placeholder BYO approval" env AI_MODE=byo-api CNA_ENABLE_BYO_API=true CNA_AI_ENGINE_DEFAULT=openai CNA_BYO_AI_PROVIDERS='<CLIENT_APPROVED_PROVIDERS>' bash "$GUARD" deploy
expect_failure "wildcard BYO approval" env AI_MODE=byo-api CNA_ENABLE_BYO_API=true CNA_AI_ENGINE_DEFAULT=openai CNA_BYO_AI_PROVIDERS='["*"]' bash "$GUARD" deploy
expect_failure "unapproved engine" env AI_MODE=byo-api CNA_ENABLE_BYO_API=true CNA_AI_ENGINE_DEFAULT=anthropic CNA_BYO_AI_PROVIDERS='["openai"]' bash "$GUARD" deploy
expect_failure "duplicate BYO approval" env AI_MODE=byo-api CNA_ENABLE_BYO_API=true CNA_AI_ENGINE_DEFAULT=openai CNA_BYO_AI_PROVIDERS='["openai","openai"]' bash "$GUARD" deploy
env AI_MODE=byo-api CNA_ENABLE_BYO_API=true CNA_AI_ENGINE_DEFAULT=openai CNA_BYO_AI_PROVIDERS='["openai"]' bash "$GUARD" deploy
mkdir -p "$CATALOG_DIR/.deployment-catalog/dev"
printf '{"ai_mode":"saas"}' > "$CATALOG_DIR/.deployment-catalog/dev/latest.json"
expect_failure "existing Foundry names required" env GITHUB_WORKSPACE="$CATALOG_DIR" FOUNDRY_ACCOUNT_NAME= FOUNDRY_PROJECT_NAME= bash "$GUARD" deploy
expect_failure "implicit cross-region drift" env GITHUB_WORKSPACE="$CATALOG_DIR" FOUNDRY_ACCOUNT_NAME=client-existing-account \
    FOUNDRY_PROJECT_NAME=client-existing-project FOUNDRY_LOCATION=swedencentral bash "$GUARD" drift
printf '{"api_image":"docker.io/example/cna:api-sha-0123456","web_image":"docker.io/example/cna:web-sha-0123456"}' > "$CATALOG_DIR/.deployment-catalog/dev/latest.json"
expect_failure "legacy SaaS drift without a chat model" env GITHUB_WORKSPACE="$CATALOG_DIR" FOUNDRY_ACCOUNT_NAME=client-existing-account \
    FOUNDRY_PROJECT_NAME=client-existing-project FOUNDRY_CHAT_MODEL_NAME= FOUNDRY_CHAT_MODEL_VERSION= bash "$GUARD" drift
env GITHUB_WORKSPACE="$CATALOG_DIR" FOUNDRY_ACCOUNT_NAME=client-existing-account \
    FOUNDRY_PROJECT_NAME=client-existing-project GITHUB_ENV="$ENV_FILE" bash "$GUARD" drift --export
grep -Fxq 'AI_MODE=saas' "$ENV_FILE"
printf '{"ai_mode":"unknown"}' > "$CATALOG_DIR/.deployment-catalog/dev/latest.json"
expect_failure "invalid recorded drift mode" env GITHUB_WORKSPACE="$CATALOG_DIR" bash "$GUARD" drift
printf '{"ai_mode":"saas"}' > "$CATALOG_DIR/.deployment-catalog/dev/latest.json"
env GITHUB_WORKSPACE="$CATALOG_DIR" FOUNDRY_ACCOUNT_NAME=cna-dev-eus2-aif FOUNDRY_PROJECT_NAME=client-existing-project bash "$GUARD" deploy
: > "$ENV_FILE"
GITHUB_ENV="$ENV_FILE" bash "$GUARD" deploy --export
grep -Fxq 'TF_VAR_location=westeurope' "$ENV_FILE"
grep -Fxq 'TF_VAR_region_short=weu' "$ENV_FILE"
grep -Fxq 'TF_VAR_firewall_sku_tier=Standard' "$ENV_FILE"
grep -Fxq 'TF_VAR_foundry_allow_cross_region=false' "$ENV_FILE"
grep -Fxq 'TF_VAR_foundry_chat_deployment_sku=Standard' "$ENV_FILE"
grep -Fxq 'TF_VAR_foundry_chat_model_version=2025-11-13' "$ENV_FILE"
env AZURE_FIREWALL_SKU_TIER=Premium FOUNDRY_CHAT_DEPLOYMENT_SKU=GlobalStandard FOUNDRY_LOCATION=eastus2 \
    FOUNDRY_ALLOW_CROSS_REGION=true FOUNDRY_CHAT_MODEL_NAME= FOUNDRY_CHAT_MODEL_VERSION= \
    GITHUB_ENV="$ENV_FILE" bash "$GUARD" drift --export
grep -Fxq 'TF_VAR_firewall_sku_tier=Premium' "$ENV_FILE"
grep -Fxq 'TF_VAR_foundry_allow_cross_region=true' "$ENV_FILE"
grep -Fxq 'TF_VAR_foundry_chat_deployment_sku=GlobalStandard' "$ENV_FILE"
env FOUNDRY_CHAT_DEPLOYMENT_SKU=GlobalStandard FOUNDRY_CHAT_MODEL_NAME=gpt-6.1-sol \
    FOUNDRY_CHAT_MODEL_VERSION=2026-09-29 bash "$GUARD" deploy
env FOUNDRY_CHAT_DEPLOYMENT_SKU=GlobalStandard FOUNDRY_CHAT_MODEL_NAME=gpt-6.1-sol \
    FOUNDRY_CHAT_MODEL_VERSION=2026-09-29 GITHUB_ENV="$ENV_FILE" bash "$GUARD" drift --export
grep -Fxq 'TF_VAR_foundry_chat_model_name=gpt-6.1-sol' "$ENV_FILE"
grep -Fxq 'TF_VAR_foundry_chat_model_version=2026-09-29' "$ENV_FILE"
env FOUNDRY_CHAT_DEPLOYMENT_SKU=GlobalStandard FOUNDRY_CHAT_MODEL_NAME=gpt-5.6-sol \
    FOUNDRY_CHAT_MODEL_VERSION=2026-07-09 bash "$GUARD" deploy
expect_failure "multiline model in BYO" env AI_MODE=byo-api CNA_ENABLE_BYO_API=true CNA_AI_ENGINE_DEFAULT=openai CNA_BYO_AI_PROVIDERS='["openai"]' \
    FOUNDRY_CHAT_MODEL_NAME=$'test\nTF_VAR_unrelated=true' bash "$GUARD" deploy
env AI_MODE=byo-api CNA_ENABLE_BYO_API=true CNA_AI_ENGINE_DEFAULT=openai CNA_BYO_AI_PROVIDERS='["openai"]' \
    FOUNDRY_LOCATION= FOUNDRY_CHAT_MODEL_NAME= FOUNDRY_CHAT_MODEL_VERSION= bash "$GUARD" deploy
AI_MODE=byo-api CNA_ENABLE_BYO_API=true CNA_AI_ENGINE_DEFAULT=openai CNA_BYO_AI_PROVIDERS='["openai"]' GITHUB_ENV="$ENV_FILE" bash "$GUARD" deploy --export
grep -Fxq 'TF_VAR_byo_ai_providers=["openai"]' "$ENV_FILE"
grep -Fxq 'TF_VAR_enable_byo_api=true' "$ENV_FILE"
# CORE #346 / AZURE #188: byo-api needs its own BYO keyring, disjoint from the
# cloud credential keyring; saas never asks for it.
byo=(AI_MODE=byo-api CNA_ENABLE_BYO_API=true CNA_AI_ENGINE_DEFAULT=openai CNA_BYO_AI_PROVIDERS='["openai"]')
byo_previous_key="$(printf '%032d' 8 | base64 | tr -d '\r\n')"
env -u CNA_BYO_KEY_ENCRYPTION_KEY bash "$GUARD" deploy
env "${byo[@]}" CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS="$byo_previous_key" bash "$GUARD" deploy
expect_failure "BYO without its keyring" env -u CNA_BYO_KEY_ENCRYPTION_KEY "${byo[@]}" bash "$GUARD" deploy
expect_failure "BYO with an empty keyring" env "${byo[@]}" CNA_BYO_KEY_ENCRYPTION_KEY= bash "$GUARD" deploy
expect_failure "malformed BYO key" env "${byo[@]}" CNA_BYO_KEY_ENCRYPTION_KEY=invalid bash "$GUARD" deploy
expect_failure "BYO key with a trailing newline" env "${byo[@]}" CNA_BYO_KEY_ENCRYPTION_KEY="$CNA_BYO_KEY_ENCRYPTION_KEY"$'\n' bash "$GUARD" deploy
expect_failure "BYO key equals the cloud key" env "${byo[@]}" CNA_BYO_KEY_ENCRYPTION_KEY="$CNA_CREDENTIAL_ENCRYPTION_KEY" bash "$GUARD" deploy
expect_failure "BYO key is a retired cloud key" env "${byo[@]}" CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS="$previous_key_a" CNA_BYO_KEY_ENCRYPTION_KEY="$previous_key_a" bash "$GUARD" deploy
expect_failure "BYO previous key is the cloud key" env "${byo[@]}" CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS="$CNA_CREDENTIAL_ENCRYPTION_KEY" bash "$GUARD" deploy
expect_failure "BYO previous key is a retired cloud key" env "${byo[@]}" CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS="$previous_key_a" CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS="$previous_key_a" bash "$GUARD" deploy
expect_failure "BYO previous keys hold the current BYO key" env "${byo[@]}" CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS="$CNA_BYO_KEY_ENCRYPTION_KEY" bash "$GUARD" deploy
expect_failure "duplicate BYO previous key" env "${byo[@]}" CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS="$byo_previous_key,$byo_previous_key" bash "$GUARD" deploy
expect_failure "malformed BYO previous key" env "${byo[@]}" CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS=invalid bash "$GUARD" deploy
expect_failure "trailing BYO previous separator" env "${byo[@]}" CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS="$byo_previous_key," bash "$GUARD" deploy
message="$(env "${byo[@]}" CNA_BYO_KEY_ENCRYPTION_KEY="$CNA_CREDENTIAL_ENCRYPTION_KEY" bash "$GUARD" deploy 2>&1 || true)"
if [[ "$message" != *"disjoint"* || "$message" == *"$CNA_CREDENTIAL_ENCRYPTION_KEY"* ]]; then
  echo "FAIL: the BYO keyring rejection must name the rule and never echo a key" >&2
  exit 1
fi
# R-021 deploy gate (AZURE #32, core #179): byo-api needs the owner's explicit flag.
expect_failure "BYO without the R-021 flag" env AI_MODE=byo-api CNA_AI_ENGINE_DEFAULT=openai CNA_BYO_AI_PROVIDERS='["openai"]' bash "$GUARD" deploy
expect_failure "BYO with the R-021 flag off" env AI_MODE=byo-api CNA_ENABLE_BYO_API=false CNA_AI_ENGINE_DEFAULT=openai CNA_BYO_AI_PROVIDERS='["openai"]' bash "$GUARD" deploy
for lookalike in True TRUE yes 1 ' true'; do
  expect_failure "look-alike R-021 flag '$lookalike'" env CNA_ENABLE_BYO_API="$lookalike" bash "$GUARD" deploy
done
: > "$ENV_FILE"
GITHUB_ENV="$ENV_FILE" bash "$GUARD" deploy --export
grep -Fxq 'TF_VAR_enable_byo_api=false' "$ENV_FILE"
printf '{"ai_mode":"byo-api"}' > "$CATALOG_DIR/.deployment-catalog/dev/latest.json"
: > "$ENV_FILE"
env GITHUB_WORKSPACE="$CATALOG_DIR" GITHUB_ENV="$ENV_FILE" bash "$GUARD" drift --export
grep -Fxq 'TF_VAR_enable_byo_api=true' "$ENV_FILE"
grep -Fxq 'AI_MODE=byo-api' "$ENV_FILE"
CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS="$previous_key_a" GITHUB_ENV="$ENV_FILE" bash "$GUARD" deploy --export
if grep -Fq "$previous_key_a" "$ENV_FILE"; then
  echo "FAIL: a retired credential key was persisted in the Terraform environment export" >&2
  exit 1
fi
if grep -Fq 'synthetic-test-only' "$ENV_FILE"; then
  echo "FAIL: a runtime secret was persisted in the Terraform environment export" >&2
  exit 1
fi
# #156: optional Azure DNS zone for Front Door `_dnsauth` validation.
zone=/subscriptions/33333333-3333-4333-8333-333333333333/resourceGroups/rg-dns/providers/Microsoft.Network/dnszones/client.test
for mode in deploy drift; do env CNA_AZURE_DNS_ZONE_ID="$zone" bash "$GUARD" "$mode" > /dev/null; done
expect_failure "dns zone that is not a zone id" env CNA_AZURE_DNS_ZONE_ID=client.test bash "$GUARD" deploy
expect_failure "private dns zone id" env CNA_AZURE_DNS_ZONE_ID="${zone/dnszones/privateDnsZones}" bash "$GUARD" deploy
expect_failure "dns zone in another subscription" env CNA_AZURE_DNS_ZONE_ID="${zone/33333333-3333-4333-8333-333333333333/55555555-5555-4555-8555-555555555555}" bash "$GUARD" drift
expect_failure "dns zone with the default Front Door host" env CNA_AZURE_DNS_ZONE_ID="$zone" CNA_NEXTAUTH_URL=https://cna-dev.z01.azurefd.net bash "$GUARD" deploy
: > "$ENV_FILE"
CNA_AZURE_DNS_ZONE_ID="$zone" GITHUB_ENV="$ENV_FILE" bash "$GUARD" deploy --export > /dev/null
grep -Fxq "TF_VAR_azure_dns_zone_id=$zone" "$ENV_FILE"
: > "$ENV_FILE"
GITHUB_ENV="$ENV_FILE" bash "$GUARD" deploy --export > /dev/null
if grep -q '^TF_VAR_azure_dns_zone_id=' "$ENV_FILE"; then
  echo "FAIL: an unset CNA_AZURE_DNS_ZONE_ID was exported" >&2
  exit 1
fi
echo "Client configuration regression tests passed."
