#!/usr/bin/env bash
# Release boundary for CORE #341 (Core PR #356): the migrator's break-glass
# revocation reconciler must not run while an older release can still act on
# the database. Before `210 · Deploy` runs its migrator this gate requires:
#
#   (a) web: in every cna-web Container App in the workload resource group,
#       the live cna-web image is the single image of the revisions that
#       carry traffic (the latest ready revision's image when none does) --
#       never the desired template, which after a failed rollout names an
#       image that serves nothing. Every revision running another image must
#       be explicitly inactive with zero traffic and zero replicas: an active
#       one could still be reached through a revision label and scale back up.
#       An inactive revision of the live image must also have zero traffic and
#       replicas. More than one serving image, or any revision -- serving or
#       not -- without exactly one non-empty cna-web image, a boolean active
#       flag and numeric traffic and replica counts, blocks.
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
  local apps webs app shown ready live serving revisions bad jobs job executions running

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
    if ! shown=$(az containerapp show --name "$app" --resource-group "$RG" --output json); then
      echo "::error::az containerapp show failed for ${app}; its latest ready revision cannot be read (CORE #341)."
      return 2
    fi
    if ! jq -se 'length == 1 and (.[0] | type) == "object"' > /dev/null 2>&1 <<< "$shown" \
      || ! ready=$(jq -r '.properties.latestReadyRevisionName // "" | strings' <<< "$shown"); then
      echo "::error::The container app ${app} is not the JSON object az returns (CORE #341)."
      return 2
    fi
    if ! revisions=$(az containerapp revision list --name "$app" --resource-group "$RG" --all --output json); then
      echo "::error::az containerapp revision list failed for ${app}; older web revisions cannot be ruled out (CORE #341)."
      return 2
    fi
    # The live image is what serves: the single image of the revisions with
    # traffic, else the latest ready revision's. Empty when that is ambiguous,
    # including when any revision's traffic weight is not reported.
    if ! is_one_array "$revisions" || ! live=$(jq -r --arg c "$WEB_CONTAINER" --arg ready "$ready" '
        def image: [.properties.template.containers[]? | select(.name == $c) | .image]
          | if length == 1 and (.[0] | type) == "string" and .[0] != "" then .[0] else "" end;
        if type != "array" then error("not an array") else . end
        | if any(.[]; (.properties.trafficWeight | type) != "number") then ""
          else
            (map(select(.properties.trafficWeight > 0) | image)) as $serving
            | (if ($serving | length) > 0 then $serving else map(select(.name == $ready) | image) end | unique)
            | if length == 1 and .[0] != "" then .[0] else "" end
          end' <<< "$revisions"); then
      echo "::error::The revision list for ${app} is not the JSON array az returns (CORE #341)."
      return 2
    fi
    if [[ -z "$live" ]]; then
      serving=$(jq -r 'map(select((.properties.trafficWeight | type) != "number" or .properties.trafficWeight > 0) | (.name // "<unnamed>")) | join(", ")' <<< "$revisions")
      BLOCKERS+=("web ${app}: no single live ${WEB_CONTAINER} image; revisions with traffic: ${serving:-none}, latest ready: ${ready:-none}. Do not deactivate these: route all traffic to the intended release first")
      continue
    fi
    if ! bad=$(jq -r --arg c "$WEB_CONTAINER" --arg live "$live" '
        map(
          . as $r
          | ([$r.properties.template.containers[]? | select(.name == $c) | .image]) as $images
          | ((($images | length) != 1 or ($images[0] | type) != "string" or $images[0] == "")
              or (($r.properties.trafficWeight | type) != "number")
              or (($r.properties.replicas | type) != "number")
              or (($r.properties.active | type) != "boolean")) as $malformed
          | select(
              $malformed
              or (($images != [$live]) and ($r.properties.active != false))
              or (
                ((($r.properties.active == true) and ($images == [$live])) | not)
                and ($r.properties.trafficWeight > 0 or $r.properties.replicas > 0)
              )
            )
          | "\(if $malformed then "M" else "S" end)|\($r.name // "<unnamed>") (active=\($r.properties.active), traffic=\($r.properties.trafficWeight), replicas=\($r.properties.replicas), image=\($images | join(",")))"
        )
        | .[]' <<< "$revisions"); then
      echo "::error::The revision list for ${app} could not be evaluated (CORE #341)."
      return 2
    fi
    while IFS= read -r line; do
      case "$line" in
        M\|*) BLOCKERS+=("web ${app}: revision ${line#M|} reports unknown or malformed state, so whether it serves cannot be decided. Do not deactivate it on this basis: it may be the serving revision; correct or re-read its state first") ;;
        S\|*) BLOCKERS+=("web ${app}: revision ${line#S|} is superseded and not drained; only an active revision running the live (serving) image ${live} may be active or have traffic or replicas") ;;
      esac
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
echo "::error::Older releases are not drained in ${RG}; the migrator (CORE #341 break-glass revocation reconciler) is not run while one can still act on the database. Where no single live image was found, first move all traffic to the intended release; where a revision reports unknown or malformed state, establish its real state and never deactivate it on that basis alone; then deactivate only revisions named as superseded and not drained, which are never an active revision of the live image, or stop the listed executions, and rerun."
exit 1
