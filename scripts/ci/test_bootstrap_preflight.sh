#!/usr/bin/env bash
# Offline test for scripts/ci/bootstrap_preflight.sh (issue #147). `gh` and `az`
# are mocks on PATH; anything outside the read-only forms the preflight may use
# fails the mock with exit 99.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PREFLIGHT="$ROOT/scripts/ci/bootstrap_preflight.sh"
TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
export MOCK_DIR="$TMP" PATH="$TMP:$PATH"
REPO=client-owner/appliance
APP_ID=55555555-5555-4555-8555-555555555555

cat > "$TMP/gh" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
echo "gh $*" >> "$MOCK_DIR/calls"
scope_file() { # secret|variable, then the remaining args
  local kind="$1" env=repo
  shift
  while [[ $# -gt 0 ]]; do
    [[ "$1" == --env ]] && env="$2"
    shift
  done
  if [[ -e "$MOCK_DIR/deny.$kind.$env" ]]; then echo "HTTP 403: Resource not accessible by integration" >&2; exit 1; fi
  cat "$MOCK_DIR/$kind.$env" 2>/dev/null || true
}
case "$*" in
  "auth status") exit "${MOCK_GH_AUTH_RC:-0}" ;;
  "secret list -R client-owner/appliance"*" --json name --jq .[].name") scope_file secret "$@" ;;
  "variable list -R client-owner/appliance"*" --json name --jq .[].name") scope_file variable "$@" ;;
  "api repos/client-owner/appliance/environments --jq .environments[].name") cat "$MOCK_DIR/environments" ;;
  "api repos/client-owner/appliance/environments/hub --jq "*) cat "$MOCK_DIR/hub_reviewers" ;;
  *) echo "Unexpected mocked command: gh $*" >&2; exit 99 ;;
esac
MOCK
cat > "$TMP/az" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
echo "az $*" >> "$MOCK_DIR/calls"
case "$*" in
  "account show --only-show-errors --output none") exit "${MOCK_AZ_LOGIN_RC:-0}" ;;
  "ad app federated-credential list --id 55555555-5555-4555-8555-555555555555 --only-show-errors --query "*" --output tsv")
    case "${MOCK_AZ_FED:-ok}" in
      denied) echo "ERROR: Insufficient privileges to complete the operation." >&2; exit 1 ;;
      missing) echo "ERROR: Resource '55555555-5555-4555-8555-555555555555' does not exist or one of its queried reference-property objects are not present. Request_ResourceNotFound" >&2; exit 1 ;;
      *) cat "$MOCK_DIR/subjects" ;;
    esac
    ;;
  *) echo "Unexpected mocked command: az $*" >&2; exit 99 ;;
esac
MOCK
chmod +x "$TMP/gh" "$TMP/az"

fail() { echo "FAIL: $*" >&2; exit 1; }
EXPECTED_CREDENTIAL_NAMES="AZURE_CLIENT_ID AZURE_TENANT_ID AZURE_SUBSCRIPTION_ID CNA_POSTGRES_ADMIN_PASSWORD CNA_ENTRA_CLIENT_SECRET CNA_NEXTAUTH_SECRET CNA_CREDENTIAL_ENCRYPTION_KEY DOCKERHUB_TOKEN GH_APP_ID GH_APP_PRIVATE_KEY"
# The variables 100 checks, read straight from the workflow so this list is not a second copy.
REQUIRED_VARIABLES="$(sed -nE 's/^[[:space:]]*check_var "([A-Z0-9_]+)".*/\1/p' "$ROOT/.github/workflows/100-validate-prereqs.yml" | sort -u | tr '\n' ' ')"
[[ "$(wc -w <<< "$REQUIRED_VARIABLES")" -ge 5 ]] || fail "could not read 100's variable list"

complete() {
  : > "$TMP/calls"
  rm -f "$TMP"/deny.*
  printf '%s\n' $EXPECTED_CREDENTIAL_NAMES FRONTDOOR_CERTIFICATE_PFX_PASSWORD > "$TMP/secret.repo"
  printf '%s\n' $REQUIRED_VARIABLES AZURE_LOCATION FOUNDRY_LOCATION FOUNDRY_CHAT_MODEL_NAME FOUNDRY_CHAT_MODEL_VERSION > "$TMP/variable.repo"
  printf 'AZURE_CLIENT_ID\n' > "$TMP/secret.dev"
  printf 'AZURE_CLIENT_ID\n' > "$TMP/secret.hub"
  printf 'CNA_NEXTAUTH_URL\n' > "$TMP/variable.dev"
  printf 'CNA_NEXTAUTH_URL\n' > "$TMP/variable.hub"
  printf 'dev\nprod\nhub\n' > "$TMP/environments"
  printf 'true\n' > "$TMP/hub_reviewers"
  printf 'repo:%s:environment:dev\nrepo:%s:environment:hub\n' "$REPO" "$REPO" > "$TMP/subjects"
}
run() { # expected-exit, then args; output in $TMP/out
  local expected="$1" rc=0
  shift
  bash "$PREFLIGHT" "$@" > "$TMP/out" 2>&1 || rc=$?
  [[ "$rc" -eq "$expected" ]] || { cat "$TMP/out" >&2; fail "expected exit $expected, got $rc for: $*"; }
  if grep -q 'Unexpected mocked command' "$TMP/out"; then cat "$TMP/out" >&2; fail "a non-allow-listed command reached a mock"; fi
}
has() { grep -Fq -- "$1" "$TMP/out" || { cat "$TMP/out" >&2; fail "output lacks: $1"; }; }
lacks() { if grep -Fq -- "$1" "$TMP/out"; then cat "$TMP/out" >&2; fail "output unexpectedly has: $1"; fi; }

# A complete configuration passes for both environments, with and without az.
complete
run 0 "$REPO" dev
has "no gaps found"
has "--client-id not given"
grep -q '^az ' "$TMP/calls" && fail "az ran without --client-id"
complete
run 0 "$REPO" prod --client-id "$APP_ID"
has "no gaps found"

# An empty repository lists EVERY gap, not the first one.
complete
: > "$TMP/secret.repo"; : > "$TMP/variable.repo"; : > "$TMP/secret.dev"; : > "$TMP/variable.dev"
printf 'dev\n' > "$TMP/environments"
run 1 "$REPO" dev
for name in $EXPECTED_CREDENTIAL_NAMES; do has "secret ${name} is not set at repository scope"; has "secret ${name} is not visible to environment 'dev'"; done
for name in $REQUIRED_VARIABLES AZURE_LOCATION CNA_NEXTAUTH_URL FOUNDRY_LOCATION FOUNDRY_CHAT_MODEL_NAME FOUNDRY_CHAT_MODEL_VERSION; do has "variable ${name} is not visible to environment 'dev'"; done
has "210 with ai_mode=saas for dev needs it"
for name in $REQUIRED_VARIABLES; do has "variable ${name} is not set at repository scope"; done
has "secret AZURE_CLIENT_ID is not set on environment 'dev'"
lacks "secret FRONTDOOR_CERTIFICATE_PFX_PASSWORD is not set at repository scope"
has "optional secret FRONTDOOR_CERTIFICATE_PFX_PASSWORD is not set"

# ai_mode selects the AI variables: saas (the default) needs FOUNDRY_LOCATION,
# byo-api needs the BYO provider list and default engine instead.
complete
grep -v '^FOUNDRY_LOCATION$' "$TMP/variable.repo" > "$TMP/variable.trim"; mv "$TMP/variable.trim" "$TMP/variable.repo"
run 1 "$REPO" dev
has "variable FOUNDRY_LOCATION is not visible to environment 'dev'"
run 1 "$REPO" dev --ai-mode byo-api
lacks "FOUNDRY_LOCATION"
has "variable CNA_BYO_AI_PROVIDERS is not visible to environment 'dev' (210 with ai_mode=byo-api"
has "variable CNA_AI_ENGINE_DEFAULT is not visible to environment 'dev'"
printf 'CNA_NEXTAUTH_URL\nCNA_BYO_AI_PROVIDERS\nCNA_AI_ENGINE_DEFAULT\n' > "$TMP/variable.dev"
# CORE #346 / AZURE #188: byo-api also needs the environment-scoped BYO key;
# a repository-scoped copy does not count, and saas never asks for it.
run 1 "$REPO" dev --ai-mode byo-api
has "secret CNA_BYO_KEY_ENCRYPTION_KEY is not set on environment 'dev' (210 with ai_mode=byo-api"
printf 'CNA_BYO_KEY_ENCRYPTION_KEY\n' >> "$TMP/secret.repo"
run 1 "$REPO" dev --ai-mode byo-api
has "secret CNA_BYO_KEY_ENCRYPTION_KEY is not set on environment 'dev'"
printf 'CNA_BYO_KEY_ENCRYPTION_KEY\n' >> "$TMP/secret.dev"
# ...and a repository copy beside it is still refused: environments fall back to it.
run 1 "$REPO" dev --ai-mode byo-api
has "secret CNA_BYO_KEY_ENCRYPTION_KEY is set at repository scope"
grep -v '^CNA_BYO_KEY_ENCRYPTION_KEY$' "$TMP/secret.repo" > "$TMP/secret.trim"; mv "$TMP/secret.trim" "$TMP/secret.repo"
printf 'CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS\n' >> "$TMP/secret.repo"
run 1 "$REPO" dev --ai-mode byo-api
has "secret CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS is set at repository scope"
grep -v '^CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS$' "$TMP/secret.repo" > "$TMP/secret.trim"; mv "$TMP/secret.trim" "$TMP/secret.repo"
run 0 "$REPO" dev --ai-mode byo-api
complete
run 0 "$REPO" dev
lacks "secret CNA_BYO_KEY_ENCRYPTION_KEY is not set on environment"
# Every prod job of 210 runs under `hub`: the BYO key there suffices, and a
# copy only on the ungated `prod` environment does not count.
complete
printf 'CNA_BYO_AI_PROVIDERS\nCNA_AI_ENGINE_DEFAULT\n' >> "$TMP/variable.hub"
printf 'CNA_BYO_KEY_ENCRYPTION_KEY\n' > "$TMP/secret.prod"
run 1 "$REPO" prod --ai-mode byo-api
has "secret CNA_BYO_KEY_ENCRYPTION_KEY is not set on environment 'hub' (210 with ai_mode=byo-api"
rm -f "$TMP/secret.prod"
printf 'CNA_BYO_KEY_ENCRYPTION_KEY\n' >> "$TMP/secret.hub"
run 0 "$REPO" prod --ai-mode byo-api
lacks "is not set on environment 'prod'"

# With no configured SKU, SaaS defaults to Standard and needs both model names.
# A configured SKU is not read by this names-only check; report that limitation.
complete
grep -v '^FOUNDRY_CHAT_MODEL_' "$TMP/variable.repo" > "$TMP/variable.trim"
mv "$TMP/variable.trim" "$TMP/variable.repo"
run 1 "$REPO" dev
has "variable FOUNDRY_CHAT_MODEL_NAME is not visible to environment 'dev'"
has "variable FOUNDRY_CHAT_MODEL_VERSION is not visible to environment 'dev'"
printf 'FOUNDRY_CHAT_DEPLOYMENT_SKU\n' >> "$TMP/variable.dev"
run 0 "$REPO" dev
has "Standard (including a blank SKU) requires FOUNDRY_CHAT_MODEL_NAME and FOUNDRY_CHAT_MODEL_VERSION"
printf 'FOUNDRY_CHAT_MODEL_NAME\n' >> "$TMP/variable.dev"
run 1 "$REPO" dev
has "variable FOUNDRY_CHAT_MODEL_VERSION is not visible to environment 'dev'"
printf 'FOUNDRY_CHAT_MODEL_VERSION\n' >> "$TMP/variable.repo"
run 0 "$REPO" dev

# Prod: hub and prod must exist and hub must have required reviewers.
complete
printf 'dev\n' > "$TMP/environments"
run 1 "$REPO" prod
has "GitHub environment 'prod' does not exist"
has "GitHub environment 'hub' does not exist"
complete
printf 'false\n' > "$TMP/hub_reviewers"
run 1 "$REPO" prod
has "'hub' has no required reviewers"

# Only the repository-level identity: the environment would fall back to it.
complete
: > "$TMP/secret.hub"
run 1 "$REPO" prod
has "secret AZURE_CLIENT_ID is not set on environment 'hub'"

# An unreadable scope is a gap, never an empty list that happens to pass.
complete
touch "$TMP/deny.secret.repo"
run 1 "$REPO" dev
has "cannot list repository secrets: access denied"

# gh not logged in.
complete
MOCK_GH_AUTH_RC=1 run 1 "$REPO" dev
has "gh is not logged in"

# OIDC federation: missing, access denied, app absent, az logged out -- each distinct.
complete
printf 'repo:%s:environment:dev\n' "$REPO" > "$TMP/subjects"
run 1 "$REPO" prod --client-id "$APP_ID"
has "has no GitHub OIDC federated credential for subject 'repo:${REPO}:environment:hub'"
complete
MOCK_AZ_FED=denied run 1 "$REPO" dev --client-id "$APP_ID"
has "access denied reading the federated credentials"
lacks "has no GitHub OIDC federated credential"
complete
MOCK_AZ_FED=missing run 1 "$REPO" dev --client-id "$APP_ID"
has "does not exist in the signed-in tenant"
complete
MOCK_AZ_LOGIN_RC=1 run 1 "$REPO" dev --client-id "$APP_ID"
has "az is not logged in"
grep -q 'federated-credential' "$TMP/calls" && fail "listed federated credentials while logged out"

# Usage errors exit 2 before any call.
complete
run 2 "$REPO" staging
run 2 "not a repo" dev
run 2 "$REPO" dev --client-id not-a-uuid
run 2 "$REPO" dev --client-id ""
run 2 "$REPO" dev --ai-mode both
run 2 "$REPO" dev --unknown-flag
[[ ! -s "$TMP/calls" ]] || fail "a usage error still called gh/az"

# Every call the preflight made is one of the read-only forms.
complete
run 0 "$REPO" prod --client-id "$APP_ID"
while read -r call; do
  case "$call" in
    "gh auth status"|"gh secret list "*|"gh variable list "*|"gh api repos/"*|"az account show "*|"az ad app federated-credential list "*) ;;
    *) fail "non-read-only call: $call" ;;
  esac
done < "$TMP/calls"

# A copy of the tree with its own 100 and catalog: the brace form "${V}" is
# parsed, a call line the parser cannot read is a gap rather than skipped, and
# a catalog recording saas requires the Foundry account and project names.
FAKE="$TMP/fake-root"
mkdir -p "$FAKE/scripts/ci" "$FAKE/.github/workflows" "$FAKE/.deployment-catalog/dev"
cp "$PREFLIGHT" "$FAKE/scripts/ci/bootstrap_preflight.sh"
cp "$ROOT/.github/workflows/100-validate-prereqs.yml" "$FAKE/.github/workflows/100-validate-prereqs.yml"
cat >> "$FAKE/.github/workflows/100-validate-prereqs.yml" <<'LINES'
          check_secret "BRACE_FORM_SECRET" "${V_BRACE_FORM_SECRET}"
          check_var "BRACE_FORM_VAR" "${BRACE_FORM_VAR}" "true"
          check_secret "$DYNAMIC_NAME" "$V_DYNAMIC"
LINES
printf '{"ai_mode":"saas"}\n' > "$FAKE/.deployment-catalog/dev/latest.json"
complete
run_fake() { local expected="$1" rc=0; shift; bash "$FAKE/scripts/ci/bootstrap_preflight.sh" "$@" > "$TMP/out" 2>&1 || rc=$?; [[ "$rc" -eq "$expected" ]] || { cat "$TMP/out" >&2; fail "fake tree: expected exit $expected, got $rc"; }; }
run_fake 1 "$REPO" dev
has "secret BRACE_FORM_SECRET is not set at repository scope"
has "variable BRACE_FORM_VAR is not set at repository scope"
has 'cannot parse this line of .github/workflows/100-validate-prereqs.yml, so its requirement was not checked: check_secret "$DYNAMIC_NAME" "$V_DYNAMIC"'
if command -v jq > /dev/null 2>&1; then
  has "variable FOUNDRY_ACCOUNT_NAME is not visible to environment 'dev' (this clone's catalog records dev as saas"
  has "variable FOUNDRY_PROJECT_NAME is not visible to environment 'dev'"
  printf '{"api_image":"docker.io/example/cna:api-sha-0123456"}\n' > "$FAKE/.deployment-catalog/dev/latest.json"
  run_fake 1 "$REPO" dev
  has "variable FOUNDRY_ACCOUNT_NAME is not visible to environment 'dev'"
  has "variable FOUNDRY_PROJECT_NAME is not visible to environment 'dev'"
  run_fake 1 "$REPO" dev --ai-mode byo-api
  has "records dev as ai_mode=saas, not byo-api"
  printf '{"ai_mode":"unknown"}\n' > "$FAKE/.deployment-catalog/dev/latest.json"
  run_fake 1 "$REPO" dev
  has "cannot read the recorded AI mode"
  lacks "variable FOUNDRY_ACCOUNT_NAME is not visible"
else
  has "install jq and verify the catalog record is valid"
fi

# The version gate: bash 4.4 or later, and older shells are refused.
# shellcheck source=scripts/ci/bootstrap_preflight.sh
source "$PREFLIGHT"
for version in "3 2" "4 0" "4 3"; do
  # shellcheck disable=SC2086
  bash_too_old $version || fail "bash $version was not refused"
done
for version in "4 4" "5 0" "5 2"; do
  # shellcheck disable=SC2086
  if bash_too_old $version; then fail "bash $version was refused"; fi
done

# The allow-list wrappers refuse writes before reaching the CLI.
: > "$TMP/calls"
set +e
for refused in \
  "ro_gh secret set CNA_NEXTAUTH_SECRET" \
  "ro_gh variable delete SOME_VARIABLE" \
  "ro_gh api repos/$REPO/environments/hub -X PUT" \
  "ro_gh api repos/$REPO/environments/hub --method=DELETE" \
  "ro_gh api repos/$REPO/actions/variables -f name=X" \
  "ro_gh api repos/$REPO/actions/variables --input body.json" \
  "ro_gh api repos/$REPO/actions/variables -fname=X" \
  "ro_gh api repos/$REPO/actions/variables -Fx=@file" \
  "ro_gh api repos/$REPO/actions/variables -XPOST" \
  "ro_gh api repos/$REPO/actions/variables --method=POST" \
  "ro_gh api repos/$REPO/actions/variables --field=name=X" \
  "ro_gh api repos/$REPO/actions/variables --raw-field=name=X" \
  "ro_gh api repos/$REPO/actions/variables --input=body.json" \
  "ro_gh api repos/$REPO/environments --paginate" \
  "ro_gh api repos/$REPO/environments --jq .x -fname=X" \
  "ro_gh secret list -R $REPO -Fx=@file" \
  "ro_gh api graphql" \
  "ro_gh repo delete $REPO" \
  "ro_az ad app federated-credential create" \
  "ro_az ad app delete" \
  "ro_az role assignment create" \
  "ro_az account set"; do
  # shellcheck disable=SC2086
  $refused > /dev/null 2>&1
  rc=$?
  [[ "$rc" -eq 97 ]] || fail "allow-list accepted: $refused (exit $rc)"
done
set -e
[[ ! -s "$TMP/calls" ]] || fail "a refused call reached the CLI: $(cat "$TMP/calls")"

echo "Bootstrap preflight tests passed."
