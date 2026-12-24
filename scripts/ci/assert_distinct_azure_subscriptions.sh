#!/usr/bin/env bash
set -euo pipefail

# Dev and prod must live in different Azure subscriptions (AZURE #29, the
# Azure counterpart of the AWS appliance's assert_distinct_aws_accounts.sh,
# AWS R-016 / AWS #52).
#
# AZURE_SUBSCRIPTION_ID is a secret scoped to one GitHub environment (dev, or
# hub for prod), so no job can read the other environment's value. Both are
# therefore registered as repository variables, CNA_AZURE_SUBSCRIPTION_ID_DEV
# and CNA_AZURE_SUBSCRIPTION_ID_PROD, which every job can read. This refuses to
# continue unless both are registered, they differ, and the job's own target
# subscription is the one registered for its environment. The registrations
# are configuration, not proof from Azure: the "Verify target subscription"
# steps compare the login against AZURE_SUBSCRIPTION_ID after sign-in.
#
# Source this file and call the function, or run it with the same arguments.
assert_distinct_azure_subscriptions() {
  local environment="${1:-}"
  local target="${2:-}"
  local dev="${3:-}"
  local prod="${4:-}"
  local uuid='^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
  local zero=00000000-0000-0000-0000-000000000000

  if [[ "$environment" != "dev" && "$environment" != "prod" ]]; then
    echo "::error::environment must be dev or prod." >&2
    return 1
  fi
  local value
  for value in "$target" "$dev" "$prod"; do
    if [[ ! "$value" =~ $uuid || "$value" == "$zero" ]]; then
      echo "::error::AZURE_SUBSCRIPTION_ID, CNA_AZURE_SUBSCRIPTION_ID_DEV and CNA_AZURE_SUBSCRIPTION_ID_PROD must all be configured as nonzero subscription UUIDs." >&2
      return 1
    fi
  done
  target="${target,,}"
  dev="${dev,,}"
  prod="${prod,,}"
  if [[ "$dev" == "$prod" ]]; then
    echo "::error::Dev and prod must use distinct Azure subscriptions; refusing deployment or teardown." >&2
    return 1
  fi

  local registered="$dev"
  [[ "$environment" == "prod" ]] && registered="$prod"
  if [[ "$target" != "$registered" ]]; then
    echo "::error::AZURE_SUBSCRIPTION_ID does not match the registered $environment subscription." >&2
    return 1
  fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  assert_distinct_azure_subscriptions "$@"
fi
