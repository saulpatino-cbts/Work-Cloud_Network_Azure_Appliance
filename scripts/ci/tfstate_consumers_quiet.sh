#!/usr/bin/env bash
# Refuse the Shared Key cutover while any OTHER run that can touch the Terraform
# state account is queued, waiting for approval, or running.
#
# Why: Shared Key is an account-wide setting, and dev and prod normally keep
# their state in the same account, but every workflow serialises only on its
# own environment (`azure-environment-<env>`). A run that already initialised
# state with the account key would fail mid-apply the moment Shared Key is
# disabled. Joining the other environment's concurrency group instead is not
# safe: GitHub cancels an already-pending run in a group when another queues,
# so it would silently drop a waiting deploy. This check refuses instead of
# waiting; dispatch a new 000 run once those runs have finished.
#
# Runs queued behind this run's own concurrency group (for example a scheduled
# drift check while 000 waits for approval) show as `pending` and are counted
# too, although they cannot have initialised state yet: the API does not say
# which group a run waits on. The cutover then refuses; retry when it is quiet.
#
# A run that STARTS after this check resolves TFSTATE_USE_AZUREAD_AUTH=true in
# its environment (000 proved that for both environments before reaching
# here), so it initialises state through Entra ID and is not affected.
#
# STATE_CONSUMER_WORKFLOWS must list every workflow whose run can initialise or
# write state, including one that calls a state-consuming reusable workflow
# (a called workflow's run carries the CALLER's path).
# test_workflow_regressions.py (StateConsumersQuietTests) derives that set from
# the tree and fails when this list drifts from it.
#
# Required environment: GH_TOKEN (a token with `actions: read`),
# GITHUB_REPOSITORY, GITHUB_RUN_ID. Any API failure fails the step: an
# unreadable run list is never read as "nothing in flight".
set -euo pipefail

STATE_CONSUMER_WORKFLOWS=(
  ".github/workflows/000-bootstrap-backend.yml"
  ".github/workflows/210-deploy.yml"
  ".github/workflows/230-image-update.yml"
  ".github/workflows/330-teardown.yml"
  ".github/workflows/350-drift-dev.yml"
  ".github/workflows/360-drift-prod.yml"
)
# Every status GitHub reports for a run that has not completed, in lifecycle
# order, so a run that only moves forward while the queries run is caught by a
# later query. A run can also move back (in_progress -> waiting when a later
# job waits for approval), so the whole sweep runs twice and both must be clear.
# This narrows that window to the gap between API calls; it does not close it.
ACTIVE_STATUSES=(requested pending queued waiting in_progress)
SWEEPS=2

for name in GH_TOKEN GITHUB_REPOSITORY GITHUB_RUN_ID; do
  if [ -z "${!name:-}" ]; then
    echo "::error::tfstate_consumers_quiet.sh: $name is not set."
    exit 1
  fi
done

is_consumer() {
  local path="${1%%@*}" wf
  for wf in "${STATE_CONSUMER_WORKFLOWS[@]}"; do
    if [ "$path" = "$wf" ]; then
      return 0
    fi
  done
  return 1
}

busy=()
for sweep in $(seq 1 "$SWEEPS"); do
  for status in "${ACTIVE_STATUSES[@]}"; do
    # Assigned on its own line so `set -e` stops on an API failure.
    runs=$(gh api --paginate -X GET "repos/${GITHUB_REPOSITORY}/actions/runs" \
      -f status="$status" -f per_page=100 \
      --jq '.workflow_runs[] | "\(.id)\t\(.path)\t\(.status)\t\(.html_url)"')
    while IFS=$'\t' read -r id path run_status url; do
      [ -n "$id" ] || continue
      [ "$id" = "$GITHUB_RUN_ID" ] && continue
      if is_consumer "$path"; then
        busy+=("$path ($run_status): $url")
      fi
    done <<< "$runs"
  done
done

if [ "${#busy[@]}" -gt 0 ]; then
  echo "::error::Refusing to disable Shared Key: other runs that use the Terraform state account have not completed. Shared Key has NOT been changed. Once they finish, dispatch a new 000 run with disable_shared_key (or use 'Re-run all jobs'); 'Re-run failed jobs' is refused because it would reuse this attempt's proofs."
  printf '  %s\n' "${busy[@]}" | sort -u
  exit 1
fi
echo "No other state-consuming run is queued, waiting or in progress."
