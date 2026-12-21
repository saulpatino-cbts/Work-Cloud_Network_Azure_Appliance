#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
GUARD="${SCRIPT_DIR}/validate_client_config.sh"
export ENVIRONMENT=dev DEFAULT_BRANCH=trunk GITHUB_REF=refs/heads/trunk
export ARM_CLIENT_ID=11111111-1111-4111-8111-111111111111
export ARM_TENANT_ID=22222222-2222-4222-8222-222222222222
export ARM_SUBSCRIPTION_ID=33333333-3333-4333-8333-333333333333
export TFSTATE_RESOURCE_GROUP=rg-cna-dev-weu-tfstate TFSTATE_STORAGE_ACCOUNT=clientstate1234 TFSTATE_CONTAINER=tfstate
export AZURE_REGION_SHORT=weu AZURE_LOCATION=westeurope
export DOCKERHUB_NAMESPACE=upstream DOCKERHUB_TOKEN=synthetic-test-only
export IMAGE_SIGNING_IDENTITY=https://github.com/upstream/core/.github/workflows/200-build-images.yml@refs/heads/main
export CNA_ENTRA_CLIENT_ID=44444444-4444-4444-8444-444444444444
export CNA_NEXTAUTH_URL=https://assessment.client.test
export CNA_POSTGRES_ADMIN_PASSWORD=synthetic-test-only CNA_ENTRA_CLIENT_SECRET=synthetic-test-only CNA_NEXTAUTH_SECRET=synthetic-test-only
export CNA_CREDENTIAL_ENCRYPTION_KEY
CNA_CREDENTIAL_ENCRYPTION_KEY="$(printf '%032d' 0 | base64 | tr -d '\r\n')"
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
env ENVIRONMENT=prod TFSTATE_RESOURCE_GROUP=rg-cna-prod-weu-tfstate bash "$GUARD" teardown
expect_failure "empty BYO approval" env AI_MODE=byo-api CNA_AI_ENGINE_DEFAULT=openai CNA_BYO_AI_PROVIDERS='[]' bash "$GUARD" deploy
expect_failure "missing BYO approval" env -u CNA_BYO_AI_PROVIDERS AI_MODE=byo-api CNA_AI_ENGINE_DEFAULT=openai bash "$GUARD" deploy
expect_failure "placeholder BYO approval" env AI_MODE=byo-api CNA_AI_ENGINE_DEFAULT=openai CNA_BYO_AI_PROVIDERS='<CLIENT_APPROVED_PROVIDERS>' bash "$GUARD" deploy
expect_failure "wildcard BYO approval" env AI_MODE=byo-api CNA_AI_ENGINE_DEFAULT=openai CNA_BYO_AI_PROVIDERS='["*"]' bash "$GUARD" deploy
expect_failure "unapproved engine" env AI_MODE=byo-api CNA_AI_ENGINE_DEFAULT=anthropic CNA_BYO_AI_PROVIDERS='["openai"]' bash "$GUARD" deploy
expect_failure "duplicate BYO approval" env AI_MODE=byo-api CNA_AI_ENGINE_DEFAULT=openai CNA_BYO_AI_PROVIDERS='["openai","openai"]' bash "$GUARD" deploy
env AI_MODE=byo-api CNA_AI_ENGINE_DEFAULT=openai CNA_BYO_AI_PROVIDERS='["openai"]' bash "$GUARD" deploy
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
env GITHUB_WORKSPACE="$CATALOG_DIR" FOUNDRY_ACCOUNT_NAME=cna-dev-eus2-aif2 FOUNDRY_PROJECT_NAME=client-existing-project bash "$GUARD" deploy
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
expect_failure "multiline model in BYO" env AI_MODE=byo-api CNA_AI_ENGINE_DEFAULT=openai CNA_BYO_AI_PROVIDERS='["openai"]' \
    FOUNDRY_CHAT_MODEL_NAME=$'test\nTF_VAR_unrelated=true' bash "$GUARD" deploy
env AI_MODE=byo-api CNA_AI_ENGINE_DEFAULT=openai CNA_BYO_AI_PROVIDERS='["openai"]' \
    FOUNDRY_LOCATION= FOUNDRY_CHAT_MODEL_NAME= FOUNDRY_CHAT_MODEL_VERSION= bash "$GUARD" deploy
AI_MODE=byo-api CNA_AI_ENGINE_DEFAULT=openai CNA_BYO_AI_PROVIDERS='["openai"]' GITHUB_ENV="$ENV_FILE" bash "$GUARD" deploy --export
grep -Fxq 'TF_VAR_byo_ai_providers=["openai"]' "$ENV_FILE"
if grep -Fq 'synthetic-test-only' "$ENV_FILE"; then
  echo "FAIL: a runtime secret was persisted in the Terraform environment export" >&2
  exit 1
fi
echo "Client configuration regression tests passed."
