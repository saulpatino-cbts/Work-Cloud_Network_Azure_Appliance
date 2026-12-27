#!/usr/bin/env bash
# Read-only, fail-closed preflight for a fresh clone of this appliance (issue
# #147, mirroring Test-CnaAwsClonePreflight.ps1 from AWS #183). Before anyone runs
# 000 · Bootstrap Backend, 100 · Validate Prerequisites or 210 · Deploy, it
# lists EVERY missing input at once instead of letting each workflow stop at
# the first one.
#
#   bash scripts/ci/bootstrap_preflight.sh <owner/repo> <dev|prod> [--client-id <AZURE_CLIENT_ID>] [--ai-mode <saas|byo-api>]
#
# * Reads only NAMES of GitHub secrets and variables, never a value.
# * The required names are read from 100-validate-prereqs.yml itself (its
#   check_secret / check_var calls), so the two lists cannot drift; 210's two
#   environment-scoped extras are named below with the reason. A check_secret
#   or check_var line it cannot parse is a gap, never silently skipped.
# * --ai-mode (default saas, 210's default) selects the AI variables 210 needs:
#   FOUNDRY_LOCATION and the default Standard model pair for saas,
#   CNA_BYO_AI_PROVIDERS and CNA_AI_ENGINE_DEFAULT for byo-api. Existing or
#   legacy SaaS catalog records also require the Foundry account and project names.
# * --client-id (the deploy identity's application id, which is not a secret)
#   adds a read-only `az` check that the GitHub OIDC federated credential the
#   environment's jobs log in with exists, and tells "missing" apart from
#   "access denied". Without it no `az` command runs.
# * Every gh / az invocation goes through ro_gh / ro_az, which refuse anything
#   outside an explicit read-only allow-list.
# * Exit 0: no gaps. Exit 1: every gap listed. Exit 2: usage error or a bash
#   older than 4.4 (empty arrays under `set -u` and mapfile need it).

# Written in bash 3 syntax on purpose: it must run, and refuse, on the bash 3.2
# that macOS ships.
bash_too_old() {
  local major="${1:-0}" minor="${2:-0}"
  [ "$major" -lt 4 ] || { [ "$major" -eq 4 ] && [ "$minor" -lt 4 ]; }
}
if bash_too_old "${BASH_VERSINFO[0]:-0}" "${BASH_VERSINFO[1]:-0}"; then
  echo "bootstrap_preflight: requires bash 4.4 or later (this is ${BASH_VERSION:-not bash}); on macOS install a current bash, e.g. 'brew install bash'." >&2
  return 2 2>/dev/null || exit 2
fi

set -euo pipefail

PREFLIGHT_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
PREREQS_WORKFLOW="${PREFLIGHT_ROOT}/.github/workflows/100-validate-prereqs.yml"
# validate_client_config.sh deploy requires these two, and 210 resolves both
# from its environment (they are written per environment), so 100 cannot see them.
DEPLOY_ONLY_VARIABLES=(AZURE_LOCATION CNA_NEXTAUTH_URL)
OIDC_ISSUER="https://token.actions.githubusercontent.com"

GAPS=()
gap() { GAPS+=("$1"); }

# Only `auth status`, `secret list`, `variable list` and `api repos/<path>
# [--jq <expr>]` are allowed. `gh api` is held to that exact shape, so no
# argument can turn it into a write; and on every call any argument starting
# with -f, -F, -X, --method, --input, --field or --raw-field is refused,
# including attached forms such as -fname=X, -Fx=@file and -XPOST.
ro_gh() {
  local arg
  for arg in "$@"; do
    case "$arg" in
      -f*|-F*|-X*|--method*|--input*|--field*|--raw-field*)
        echo "bootstrap_preflight: refused non-read-only gh call: gh ${1:-} ${2:-} ..." >&2
        return 97
        ;;
    esac
  done
  case "${1:-} ${2:-}" in
    "auth status"|"secret list"|"variable list") ;;
    "api repos/"*)
      if [[ ! "$2" =~ ^repos/[A-Za-z0-9._/-]+$ ]] || ! { [[ $# -eq 2 ]] || [[ $# -eq 4 && "$3" == --jq ]]; }; then
        echo "bootstrap_preflight: refused gh api call outside the read-only shape 'api repos/<path> [--jq <expr>]'" >&2
        return 97
      fi
      ;;
    *)
      echo "bootstrap_preflight: refused gh call outside the read-only allow-list: gh ${1:-} ${2:-} ..." >&2
      return 97
      ;;
  esac
  gh "$@"
}

ro_az() {
  case "${1:-} ${2:-} ${3:-} ${4:-}" in
    "account show "*|"ad app federated-credential list") ;;
    *)
      echo "bootstrap_preflight: refused az call outside the read-only allow-list: az ${1:-} ${2:-} ..." >&2
      return 97
      ;;
  esac
  az "$@"
}

# Prints "secret required NAME", "secret optional NAME" or "variable required
# NAME" for every check_secret / check_var call in 100, accepting "$V" and
# "${V}" for the value. Any other call line prints "unparsed <line>", which the
# caller turns into a gap: a requirement is never dropped because its line
# was written differently.
derive_prerequisites() {
  local line ref='"\$(\{[A-Za-z0-9_]+\}|[A-Za-z0-9_]+)"'
  local secret_re="^[[:space:]]*check_secret[[:space:]]+\"([A-Z0-9_]+)\"[[:space:]]+${ref}([[:space:]]+\"[^\"]+\")?[[:space:]]*$"
  local var_re="^[[:space:]]*check_var[[:space:]]+\"([A-Z0-9_]+)\"[[:space:]]+${ref}([[:space:]]+\"(true|false)\")?[[:space:]]*$"
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*check_(secret|var)[[:space:]] ]] || continue
    if [[ "$line" =~ $secret_re ]]; then
      if [[ -n "${BASH_REMATCH[3]}" ]]; then
        echo "secret optional ${BASH_REMATCH[1]}"
      else
        echo "secret required ${BASH_REMATCH[1]}"
      fi
    elif [[ "$line" =~ $var_re ]]; then
      echo "variable required ${BASH_REMATCH[1]}"
    else
      echo "unparsed - ${line#"${line%%[![:space:]]*}"}"
    fi
  done < "$PREREQS_WORKFLOW" | sort -u
}

# No record means first deploy. An unreadable record must not look like one.
recorded_ai_mode() {
  local catalog="${PREFLIGHT_ROOT}/.deployment-catalog/$1/latest.json"
  [[ -f "$catalog" ]] || return 0
  if ! command -v jq > /dev/null 2>&1; then
    return 1
  fi
  jq -ser '
    if length != 1 or (.[0] | type) != "object" then error("expected one catalog record")
    elif .[0].ai_mode == null then "saas"
    elif (.[0].ai_mode == "saas" or .[0].ai_mode == "byo-api") then .[0].ai_mode
    else error("invalid catalog ai_mode") end
  ' "$catalog" 2>/dev/null
}

contains() {
  local wanted="$1" item
  shift
  for item in "$@"; do [[ "$item" == "$wanted" ]] && return 0; done
  return 1
}

# Reads a list of names into the array named by $1; records a gap and returns 1
# when the listing itself fails, so an unreadable scope is never mistaken for an empty one.
list_names() {
  local target="$1" label="$2" output
  shift 2
  if ! output="$(ro_gh "$@" --json name --jq '.[].name' 2>&1)"; then
    if [[ "$output" == *"HTTP 403"* || "$output" == *"Resource not accessible"* ]]; then
      gap "cannot list ${label}: access denied for this gh login (needs read access to repository secrets/variables)"
    else
      gap "cannot list ${label}: gh call failed"
    fi
    return 1
  fi
  mapfile -t "$target" < <(printf '%s\n' "$output" | sed '/^[[:space:]]*$/d')
}

check_github() {
  local repo="$1" deploy_env="$2" environment="$3" ai_mode="$4" output name kind need recorded
  local -a repo_secrets=() repo_variables=() env_secrets=() env_variables=() environments=()
  local -a required_secrets=() optional_secrets=() required_variables=() ai_variables=()

  if ! ro_gh auth status > /dev/null 2>&1; then
    gap "gh is not logged in (run: gh auth login); no GitHub prerequisite could be checked"
    return 0
  fi

  while read -r kind need name; do
    case "$kind $need" in
      "secret required") required_secrets+=("$name") ;;
      "secret optional") optional_secrets+=("$name") ;;
      "variable required") required_variables+=("$name") ;;
      "unparsed -") gap "cannot parse this line of ${PREREQS_WORKFLOW#"$PREFLIGHT_ROOT"/}, so its requirement was not checked: ${name}" ;;
      *) gap "unexpected prerequisite record '${kind} ${need} ${name}'" ;;
    esac
  done < <(derive_prerequisites)
  if (( ${#required_secrets[@]} < 5 || ${#required_variables[@]} < 5 )); then
    gap "could not derive the required secret/variable names from ${PREREQS_WORKFLOW#"$PREFLIGHT_ROOT"/}; refusing to guess"
    return 0
  fi

  if output="$(ro_gh api "repos/${repo}/environments" --jq '.environments[].name' 2>&1)"; then
    mapfile -t environments < <(printf '%s\n' "$output" | sed '/^[[:space:]]*$/d')
  elif [[ "$output" == *"HTTP 404"* ]]; then
    gap "repository ${repo} not found, or this gh login cannot see it"
    return 0
  else
    gap "cannot list GitHub environments of ${repo}: access denied or gh call failed"
  fi
  for name in "$environment" "$deploy_env"; do
    contains "$name" "${environments[@]}" || gap "GitHub environment '${name}' does not exist (README: Client installation, step 2)"
  done
  if [[ "$deploy_env" == hub ]] && contains hub "${environments[@]}"; then
    if output="$(ro_gh api "repos/${repo}/environments/hub" --jq '[.protection_rules[]?.type] | index("required_reviewers") != null' 2>&1)"; then
      [[ "$output" == true ]] || gap "GitHub environment 'hub' has no required reviewers; production would not be human-gated"
    else
      gap "cannot read the protection rules of GitHub environment 'hub': access denied or gh call failed"
    fi
  fi

  list_names repo_secrets "repository secrets" secret list -R "$repo" || true
  list_names repo_variables "repository variables" variable list -R "$repo" || true
  if contains "$deploy_env" "${environments[@]}"; then
    list_names env_secrets "secrets of environment '${deploy_env}'" secret list -R "$repo" --env "$deploy_env" || true
    list_names env_variables "variables of environment '${deploy_env}'" variable list -R "$repo" --env "$deploy_env" || true
  fi

  # 100 runs with no `environment:`, so it sees repository-scoped names only.
  for name in "${required_secrets[@]}"; do
    contains "$name" "${repo_secrets[@]}" || gap "secret ${name} is not set at repository scope (100 · Validate Prerequisites requires it)"
  done
  for name in "${required_variables[@]}"; do
    contains "$name" "${repo_variables[@]}" || gap "variable ${name} is not set at repository scope (100 · Validate Prerequisites requires it)"
  done
  # 000 and 210 run under the deploy environment and see its names first.
  for name in "${required_secrets[@]}"; do
    contains "$name" "${env_secrets[@]}" "${repo_secrets[@]}" ||
      gap "secret ${name} is not visible to environment '${deploy_env}' (000/210 for ${environment} need it)"
  done
  for name in "${required_variables[@]}" "${DEPLOY_ONLY_VARIABLES[@]}"; do
    contains "$name" "${env_variables[@]}" "${repo_variables[@]}" ||
      gap "variable ${name} is not visible to environment '${deploy_env}' (210 for ${environment} needs it)"
  done
  # validate_client_config.sh deploy: the AI variables follow the ai_mode chosen
  # in 210's dialog, and a catalog that records saas needs the Foundry names.
  case "$ai_mode" in
    saas) ai_variables=(FOUNDRY_LOCATION) ;;
    byo-api) ai_variables=(CNA_BYO_AI_PROVIDERS CNA_AI_ENGINE_DEFAULT) ;;
  esac
  if contains FOUNDRY_CHAT_MODEL_NAME "${env_variables[@]}" "${repo_variables[@]}" ||
     contains FOUNDRY_CHAT_MODEL_VERSION "${env_variables[@]}" "${repo_variables[@]}"; then
    ai_variables+=(FOUNDRY_CHAT_MODEL_NAME FOUNDRY_CHAT_MODEL_VERSION)
  elif [[ "$ai_mode" == saas ]]; then
    if contains FOUNDRY_CHAT_DEPLOYMENT_SKU "${env_variables[@]}" "${repo_variables[@]}"; then
      echo "note: FOUNDRY_CHAT_DEPLOYMENT_SKU value not read; Standard (including a blank SKU) requires FOUNDRY_CHAT_MODEL_NAME and FOUNDRY_CHAT_MODEL_VERSION"
    else
      ai_variables+=(FOUNDRY_CHAT_MODEL_NAME FOUNDRY_CHAT_MODEL_VERSION)
    fi
  fi
  for name in "${ai_variables[@]}"; do
    contains "$name" "${env_variables[@]}" "${repo_variables[@]}" ||
      gap "variable ${name} is not visible to environment '${deploy_env}' (210 with ai_mode=${ai_mode} for ${environment} needs it)"
  done
  # CORE #346 / AZURE #188: byo-api deploys refuse to run without the BYO
  # keyring, which is environment-scoped (never shared between dev and prod).
  # Every 210 job for prod runs under `hub`, so that is the only place it is read.
  if [[ "$ai_mode" == byo-api ]]; then
    contains CNA_BYO_KEY_ENCRYPTION_KEY "${env_secrets[@]}" ||
      gap "secret CNA_BYO_KEY_ENCRYPTION_KEY is not set on environment '${deploy_env}' (210 with ai_mode=byo-api for ${environment} needs it)"
    # A repository copy is what an environment without its own falls back to,
    # so 210's byo-keyring-scope job refuses while one exists.
    for name in CNA_BYO_KEY_ENCRYPTION_KEY CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS; do
      if contains "$name" "${repo_secrets[@]}"; then
        gap "secret ${name} is set at repository scope; the BYO keyring must be environment-scoped only (210 with ai_mode=byo-api refuses; scripts/Initialize-CnaGitHubSecrets.ps1 deletes it once '${deploy_env}' holds its own copy)"
      fi
    done
  fi
  if ! recorded="$(recorded_ai_mode "$environment")"; then
    gap "cannot read the recorded AI mode in .deployment-catalog/${environment}/latest.json (install jq and verify the catalog record is valid)"
  fi
  if [[ "$recorded" == saas ]]; then
    for name in FOUNDRY_ACCOUNT_NAME FOUNDRY_PROJECT_NAME; do
      contains "$name" "${env_variables[@]}" "${repo_variables[@]}" ||
        gap "variable ${name} is not visible to environment '${deploy_env}' (this clone's catalog records ${environment} as saas, so 210 and 230 need it)"
    done
  fi
  if [[ -n "$recorded" && "$recorded" != "$ai_mode" ]]; then
    echo "note: this clone's catalog records ${environment} as ai_mode=${recorded}, not ${ai_mode}; flipping a live environment needs a board issue and a human decision first"
  fi
  # A repository-level AZURE_CLIENT_ID is the shared identity; deploy jobs must
  # log in as the environment's own (README: Client installation, step 3).
  contains AZURE_CLIENT_ID "${env_secrets[@]}" ||
    gap "secret AZURE_CLIENT_ID is not set on environment '${deploy_env}'; ${environment} deploy jobs would fall back to the repository identity"
  for name in "${optional_secrets[@]}"; do
    contains "$name" "${env_secrets[@]}" "${repo_secrets[@]}" ||
      echo "note: optional secret ${name} is not set (100 reports it as optional)"
  done
}

check_azure() {
  local repo="$1" deploy_env="$2" client_id="$3" output subject
  subject="repo:${repo}:environment:${deploy_env}"
  if ! ro_az account show --only-show-errors --output none > /dev/null 2>&1; then
    gap "az is not logged in (run: az login); the OIDC federated credential '${subject}' could not be checked"
    return 0
  fi
  if ! output="$(ro_az ad app federated-credential list --id "$client_id" --only-show-errors \
      --query "[?issuer=='${OIDC_ISSUER}'].subject" --output tsv 2>&1)"; then
    if [[ "$output" == *"Authorization_RequestDenied"* || "$output" == *"Insufficient privileges"* || "$output" == *"Forbidden"* ]]; then
      gap "access denied reading the federated credentials of application ${client_id}; ask an Entra administrator to confirm '${subject}' exists (cannot verify, not proven missing)"
    elif [[ "$output" == *"Request_ResourceNotFound"* || "$output" == *"does not exist"* || "$output" == *"not found"* ]]; then
      gap "application ${client_id} does not exist in the signed-in tenant; the deploy identity is missing"
    else
      gap "cannot list the federated credentials of application ${client_id}: az call failed"
    fi
    return 0
  fi
  local line found=false
  while IFS= read -r line; do
    [[ "${line%$'\r'}" == "$subject" ]] && found=true
  done <<< "$output"
  [[ "$found" == true ]] ||
    gap "application ${client_id} has no GitHub OIDC federated credential for subject '${subject}' (issuer ${OIDC_ISSUER}); 210 would fail at azure/login"
}

main() {
  local usage="Usage: $0 <owner/repo> <dev|prod> [--client-id <app-id>] [--ai-mode <saas|byo-api>]"
  local repo="${1:-}" environment="${2:-}" client_id="" ai_mode=saas deploy_env
  if [[ $# -lt 2 ]]; then
    echo "$usage" >&2
    return 2
  fi
  shift 2
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --client-id) [[ $# -ge 2 && -n "$2" ]] || { echo "$usage" >&2; return 2; }; client_id="$2"; shift 2 ;;
      --ai-mode) [[ $# -ge 2 ]] || { echo "$usage" >&2; return 2; }; ai_mode="$2"; shift 2 ;;
      *) echo "$usage" >&2; return 2 ;;
    esac
  done
  case "$ai_mode" in
    saas|byo-api) ;;
    *) echo "bootstrap_preflight: --ai-mode must be saas or byo-api." >&2; return 2 ;;
  esac
  [[ "$repo" =~ ^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$ ]] || { echo "bootstrap_preflight: <owner/repo> is malformed." >&2; return 2; }
  case "$environment" in
    dev) deploy_env=dev ;;
    prod) deploy_env=hub ;;
    *) echo "bootstrap_preflight: environment must be dev or prod." >&2; return 2 ;;
  esac
  if [[ -n "$client_id" && ! "$client_id" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; then
    echo "bootstrap_preflight: --client-id must be an application (client) id UUID." >&2
    return 2
  fi

  check_github "$repo" "$deploy_env" "$environment" "$ai_mode"
  if [[ -n "$client_id" ]]; then
    check_azure "$repo" "$deploy_env" "$client_id"
  else
    echo "note: --client-id not given; the Azure OIDC federated credential was not checked (no az command ran)"
  fi

  if (( ${#GAPS[@]} > 0 )); then
    echo "Bootstrap preflight for ${repo} (${environment}): ${#GAPS[@]} gap(s):" >&2
    local item
    for item in "${GAPS[@]}"; do echo "  - ${item}" >&2; done
    return 1
  fi
  echo "Bootstrap preflight for ${repo} (${environment}): no gaps found (read-only; names only, values not checked)."
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
