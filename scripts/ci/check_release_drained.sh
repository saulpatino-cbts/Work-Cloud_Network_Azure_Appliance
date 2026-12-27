#!/usr/bin/env bash
# Release boundary for CORE #341 (Core PR #356): the migrator's break-glass
# revocation reconciler must not run while an older release can still act on
# the database. Before `210 · Deploy` runs its migrator this gate requires:
#
#   (a) web: in every cna-web Container App in the workload resource group,
#       no revision other than an active one running the app's live cna-web
#       image has traffic or replicas. A superseded revision still draining,
#       or a revision whose replica count or traffic is not reported as a
#       number, blocks.
#   (b) migrator: no execution of any `job-migrate-*` Container Apps job is
#       in a non-terminal state. The gate runs before this run creates its own
#       job, so every such execution belongs to an older run -- or an earlier
#       attempt of this one -- and all of them block.
#
# A greenfield resource group with no cna-web app and no migrator job passes.
# Every `az` or `jq` failure fails the gate: nothing here is skipped on an
# unread answer. The check is polled so a revision or job that is finishing
# normally is waited for; what is still not drained after the last attempt
# fails the step with ::error:: lines naming it.
#
# Usage: check_release_drained.sh <resource-group> [web-app-name]
# Env:   DRAIN_ATTEMPTS (default 30), DRAIN_SLEEP_SECONDS (default 10)
set -euo pipefail

RG="${1:-}"
WEB_APP_NAME="${2:-}"
ATTEMPTS="${DRAIN_ATTEMPTS:-30}"
SLEEP_SECONDS="${DRAIN_SLEEP_SECONDS:-10}"
WEB_CONTAINER="cna-web"
MIGRATOR_JOB_PREFIX="job-migrate-"

if [[ -z "$RG" ]]; then
  echo "::error::check_release_drained.sh: no resource group given, so the release boundary cannot be checked (CORE #341)."
  exit 1
fi
if ! [[ "$ATTEMPTS" =~ ^[1-9][0-9]*$ && "$SLEEP_SECONDS" =~ ^[0-9]+$ ]]; then
  echo "::error::DRAIN_ATTEMPTS must be a positive integer and DRAIN_SLEEP_SECONDS a non-negative integer."
  exit 1
fi

BLOCKERS=()

# True only for exactly one JSON document that is an array. An empty or
# whitespace-only answer from a successful `az` would otherwise reach jq as
# no input at all, which jq accepts without evaluating a filter.
is_one_array() {
  jq -se 'length == 1 and (.[0] | type) == "array"' > /dev/null 2>&1 <<< "$1"
}

# One pass. Returns 0 when drained, 1 when something blocks (listed in
# BLOCKERS), 2 when a read failed.
check_once() {
  BLOCKERS=()
  local apps webs app containers live revisions bad jobs job executions running

  if ! apps=$(az containerapp list --resource-group "$RG" --output json); then
    echo "::error::az containerapp list failed for ${RG}; the live cna-web revisions cannot be read (CORE #341)."
    return 2
  fi
  if ! is_one_array "$apps" || ! webs=$(jq -r --arg want "$WEB_APP_NAME" \
    'if type != "array" then error("not an array") else . end
     | [.[].name | select(endswith("-ca-web") or . == $want)] | unique | .[]' <<< "$apps"); then
    echo "::error::The container app list for ${RG} is not the JSON array az returns (CORE #341)."
    return 2
  fi

  for app in $webs; do
    if ! containers=$(az containerapp show --name "$app" --resource-group "$RG" \
      --query properties.template.containers --output json); then
      echo "::error::az containerapp show failed for ${app}; its live cna-web image cannot be read (CORE #341)."
      return 2
    fi
    if ! is_one_array "$containers"; then
      echo "::error::The container list of ${app} is not the JSON array az returns (CORE #341)."
      return 2
    fi
    if ! live=$(jq -er --arg c "$WEB_CONTAINER" \
      'map(select(.name == $c)) | if length == 1 and (.[0].image | type) == "string" and .[0].image != "" then .[0].image else error("not exactly one \($c) image") end' \
      <<< "$containers"); then
      echo "::error::${app} does not have exactly one ${WEB_CONTAINER} container with an image; its live release is ambiguous (CORE #341)."
      return 2
    fi
    if ! revisions=$(az containerapp revision list --name "$app" --resource-group "$RG" --all --output json); then
      echo "::error::az containerapp revision list failed for ${app}; older web revisions cannot be ruled out (CORE #341)."
      return 2
    fi
    if ! is_one_array "$revisions" || ! bad=$(jq -r --arg c "$WEB_CONTAINER" --arg live "$live" '
        if type != "array" then error("not an array") else . end
        | map(
            . as $r
            | ([$r.properties.template.containers[]? | select(.name == $c) | .image]) as $images
            | select(
                (($r.properties.active == true) and ($images == [$live])) | not
              )
            | select(
                (($r.properties.trafficWeight | type) != "number" or $r.properties.trafficWeight > 0)
                or (($r.properties.replicas | type) != "number" or $r.properties.replicas > 0)
              )
            | "\($r.name // "<unnamed>") (active=\($r.properties.active), traffic=\($r.properties.trafficWeight), replicas=\($r.properties.replicas), image=\($images | join(",")))"
          )
        | .[]' <<< "$revisions"); then
      echo "::error::The revision list for ${app} is not the JSON array az returns (CORE #341)."
      return 2
    fi
    while IFS= read -r line; do
      [[ -n "$line" ]] && BLOCKERS+=("web ${app}: revision ${line} is not drained; only an active revision running the live image ${live} may have traffic or replicas")
    done <<< "$bad"
  done

  if ! jobs=$(az containerapp job list --resource-group "$RG" --output json); then
    echo "::error::az containerapp job list failed for ${RG}; older migrator jobs cannot be ruled out (CORE #341)."
    return 2
  fi
  if ! is_one_array "$jobs" || ! jobs=$(jq -r --arg p "$MIGRATOR_JOB_PREFIX" 'if type != "array" then error("not an array") else . end | [.[].name | select(startswith($p))] | .[]' <<< "$jobs"); then
    echo "::error::The job list for ${RG} is not the JSON array az returns (CORE #341)."
    return 2
  fi
  for job in $jobs; do
    if ! executions=$(az containerapp job execution list --name "$job" --resource-group "$RG" --output json); then
      echo "::error::az containerapp job execution list failed for ${job}; it may still be running (CORE #341)."
      return 2
    fi
    if ! is_one_array "$executions" || ! running=$(jq -r '
        if type != "array" then error("not an array") else . end
        | map(select((.properties.status // "") | IN("Succeeded", "Failed", "Stopped") | not))
        | .[] | "\(.name // "<unnamed>") (status=\(.properties.status // "unknown"))"' <<< "$executions"); then
      echo "::error::The execution list for ${job} is not the JSON array az returns (CORE #341)."
      return 2
    fi
    while IFS= read -r line; do
      [[ -n "$line" ]] && BLOCKERS+=("migrator ${job}: execution ${line} has not finished")
    done <<< "$running"
  done

  [[ ${#BLOCKERS[@]} -eq 0 ]]
}

for ((attempt = 1; attempt <= ATTEMPTS; attempt++)); do
  rc=0
  check_once || rc=$?
  if [[ $rc -eq 0 ]]; then
    echo "Release boundary holds in ${RG}: no older cna-web revision serves and no migrator job is running (CORE #341)."
    exit 0
  fi
  if [[ $rc -eq 2 ]]; then
    exit 1
  fi
  echo "[${attempt}/${ATTEMPTS}] Waiting for older releases to drain:"
  printf '  %s\n' "${BLOCKERS[@]}"
  if [[ $attempt -lt $ATTEMPTS ]]; then
    sleep "$SLEEP_SECONDS"
  fi
done

for blocker in "${BLOCKERS[@]}"; do
  echo "::error::${blocker}."
done
echo "::error::Older releases are not drained in ${RG}; the migrator (CORE #341 break-glass revocation reconciler) is not run while one can still act on the database. Deactivate the listed revisions or stop the listed executions, then rerun."
exit 1
