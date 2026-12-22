# shellcheck shell=bash
# Sourced, never executed: `. "$GITHUB_WORKSPACE/scripts/ci/tfstate_backend_auth.sh"`.
#
# Resolves how `terraform init` authenticates to the azurerm state backend's
# blob data plane, from the TFSTATE_USE_AZUREAD_AUTH GitHub Variable (bound to
# the step through `env:`, never interpolated into the script).
#
#   unset / ""  -> legacy behaviour, unchanged: `use_oidc=true` only. The
#                  backend reads the account key (listKeys) and uses Shared Key
#                  against the data plane.
#   "false"     -> the same legacy behaviour, stated explicitly.
#   "true"      -> also `use_azuread_auth=true`: the backend uses the OIDC
#                  identity's Entra ID token against the data plane, which needs
#                  CNA Terraform State Data Operator on the state container and works
#                  with Shared Key disabled on the account.
#
# Anything else ("True", "yes", "1", a typo) fails the step: a value nobody can
# read unambiguously must not silently pick an authentication mode.
#
# Sets, for the caller:
#   TFSTATE_BACKEND_AUTH_ARGS  bash array, spliced into `terraform init` as
#                              "${TFSTATE_BACKEND_AUTH_ARGS[@]}"
#   TFSTATE_BACKEND_AUTH_MODE  "entra-id" or "shared-key", for logs/summaries

case "${TFSTATE_USE_AZUREAD_AUTH:-}" in
  true)
    TFSTATE_BACKEND_AUTH_ARGS=(-backend-config="use_oidc=true" -backend-config="use_azuread_auth=true")
    TFSTATE_BACKEND_AUTH_MODE="entra-id"
    ;;
  "" | false)
    TFSTATE_BACKEND_AUTH_ARGS=(-backend-config="use_oidc=true")
    TFSTATE_BACKEND_AUTH_MODE="shared-key"
    ;;
  *)
    echo "::error::TFSTATE_USE_AZUREAD_AUTH must be 'true', 'false' or unset; got an unrecognised value. Refusing to guess the state backend authentication mode."
    exit 1
    ;;
esac
# Both are read by the caller after sourcing; shellcheck cannot see that.
export TFSTATE_BACKEND_AUTH_MODE
