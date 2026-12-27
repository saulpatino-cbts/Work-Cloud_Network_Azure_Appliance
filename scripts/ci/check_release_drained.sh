#!/usr/bin/env bash
# Release boundary for CORE #341 (Core PR #356): the migrator's break-glass
# revocation reconciler must not run while an older release can still act on
# the database. Before `210 · Deploy` runs its migrator this gate requires,
# in the order and with the bounded wait of the AWS appliance's
# run_ecs_migrator.sh (AWS #235):
#
#   (a) migrator: no execution of any `job-migrate-*` Container Apps job is
#       in a non-terminal state. The gate runs before this run creates its own
#       job, so every such execution belongs to an older run -- or an earlier
#       attempt of this one -- and all of them block. An older execution is
#       never stopped here: stop it yourself.
#   (b) web: every cna-web Container App is fully drained (every revision
#       inactive with zero traffic and replicas, as a drain-first cutover
#       leaves it) or holds exactly one active revision,
#       and it is `Provisioned` (the single completed revision). In every cna-web Container App in the workload resource group,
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
#
# A greenfield resource group with no cna-web app and no migrator job passes.
# Every `az` or `jq` failure fails the gate at once: nothing here is skipped
# on an unread answer. Otherwise it probes, then polls every
# MIGRATION_DRAIN_POLL_SECONDS until MIGRATION_DRAIN_TIMEOUT_SECONDS have
# passed, never sleeping past that deadline. A probe only counts as clean if
# it finished by the deadline, so a slow `az` answer cannot carry a pass past
# it -- not even the first probe's. Only a timeout of 0 is a single probe that
# counts however long it takes (as in the AWS appliance, AWS #241). What is still not drained then fails the step with
# ::error:: lines naming it.
#
# Usage: check_release_drained.sh <resource-group> [web-app-name]
# Env:   MIGRATION_DRAIN_TIMEOUT_SECONDS (required, whole seconds 0-1800, so the
#        wait fits 210's 60-minute apply job), MIGRATION_DRAIN_POLL_SECONDS
#        (default 15)
set -euo pipefail

RG="${1:-}"
WEB_APP_NAME="${2:-}"
MIGRATION_DRAIN_TIMEOUT_SECONDS="${MIGRATION_DRAIN_TIMEOUT_SECONDS:-600}"
MIGRATION_DRAIN_POLL_SECONDS="${MIGRATION_DRAIN_POLL_SECONDS:-15}"
WEB_CONTAINER="cna-web"
MIGRATOR_JOB_PREFIX="job-migrate-"

if [[ -z "$RG" ]]; then
  echo "::error::check_release_drained.sh: no resource group given, so the release boundary cannot be checked (CORE #341)."
  exit 1
fi
# At most four significant digits, checked on the string before any bash
# arithmetic: a longer decimal would wrap around 2^64 into a small value.
if [[ ! "$MIGRATION_DRAIN_TIMEOUT_SECONDS" =~ ^0*[0-9]{1,4}$ || ! "$MIGRATION_DRAIN_POLL_SECONDS" =~ ^0*[0-9]{1,4}$ ]] ||
   (( 10#$MIGRATION_DRAIN_TIMEOUT_SECONDS > 1800 )); then
  echo "::error::MIGRATION_DRAIN_TIMEOUT_SECONDS must be whole seconds from 0 to 1800 and MIGRATION_DRAIN_POLL_SECONDS whole seconds from 0 to 9999."
  exit 1
fi
MIGRATION_DRAIN_TIMEOUT_SECONDS=$((10#$MIGRATION_DRAIN_TIMEOUT_SECONDS))
MIGRATION_DRAIN_POLL_SECONDS=$((10#$MIGRATION_DRAIN_POLL_SECONDS))

BLOCKERS=()

# True only for exactly one JSON document that is an array. An empty or
# whitespace-only answer from a successful `az` would otherwise reach jq as
# no input at all, which jq accepts without evaluating a filter. Every entry
# must carry a non-empty string name: a nameless app or job would otherwise
# drop out of discovery and its revisions or executions go unchecked.
is_one_array() {
  jq -se 'length == 1 and (.[0] | type) == "array"' > /dev/null 2>&1 <<< "$1"
}
all_named() {
  jq -e 'all(.[]; (.name | type) == "string" and .name != "")' > /dev/null 2>&1 <<< "$1"
}

# Each check appends what still blocks to BLOCKERS and returns 0 when
# nothing blocks, 1 when something does, 2 when a read failed.
check_prior_migrators() {
  local jobs job executions running
  if ! jobs=$(az containerapp job list --resource-group "$RG" --output json); then
    echo "::error::az containerapp job list failed for ${RG}; older migrator jobs cannot be ruled out (CORE #341)."
    return 2
  fi
  if ! is_one_array "$jobs" || ! all_named "$jobs" || ! jobs=$(jq -r --arg p "$MIGRATOR_JOB_PREFIX" 'if type != "array" then error("not an array") else . end | [.[].name | select(startswith($p))] | .[]' <<< "$jobs"); then
    echo "::error::The job list for ${RG} is not the JSON array of named jobs az returns (CORE #341)."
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

  return 0
}

check_web_drained() {
  local apps webs app shown ready live serving revisions bad single failed
  if ! apps=$(az containerapp list --resource-group "$RG" --output json); then
    echo "::error::az containerapp list failed for ${RG}; the live cna-web revisions cannot be read (CORE #341)."
    return 2
  fi
  if ! is_one_array "$apps" || ! all_named "$apps" || ! webs=$(jq -r --arg want "$WEB_APP_NAME" \
    'if type != "array" then error("not an array") else . end
     | [.[].name | select(endswith("-ca-web") or . == $want)] | unique | .[]' <<< "$apps"); then
    echo "::error::The container app list for ${RG} is not the JSON array of named apps az returns (CORE #341)."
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
    if ! is_one_array "$revisions"; then
      echo "::error::The revision list for ${app} is not the JSON array az returns (CORE #341)."
      return 2
    fi
    # Fully drained: every revision explicitly inactive with zero traffic and
    # zero replicas, so nothing of this app can serve or be reached by a
    # label. This is the state a drain-first cutover (AZURE #191) leaves, and
    # it must not need an active revision that only the apply can create. An
    # empty list, or a revision without exactly one non-empty cna-web image,
    # is not proof of a drain and falls through to the full checks.
    if jq -e --arg c "$WEB_CONTAINER" 'length > 0 and all(.[];
        .properties.active == false
        and .properties.trafficWeight == 0 and .properties.replicas == 0
        and ([.properties.template.containers[]? | select(.name == $c) | .image]
             | length == 1 and (.[0] | type) == "string" and .[0] != ""))' > /dev/null 2>&1 <<< "$revisions"; then
      echo "web ${app}: fully drained (no active revision, no traffic, no replicas)."
      continue
    fi
    # The live image is what serves: the single image of the revisions with
    # traffic, else the latest ready revision's. Empty when that is ambiguous,
    # including when any revision's traffic weight is not reported.
    if ! live=$(jq -r --arg c "$WEB_CONTAINER" --arg ready "$ready" '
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
    # The single completed revision: exactly one active revision, and it is
    # Provisioned. Two active revisions -- even of one image -- or one still
    # provisioning mean a rollout is not finished.
    if ! single=$(jq -r '
        [.[] | select(.properties.active == true)]
        | if length == 1 and .[0].properties.provisioningState == "Provisioned" then ""
          else "\(length) active revision(s): " + (map("\(.name // "<unnamed>") provisioningState=\(.properties.provisioningState // "unknown")") | join("; "))
          end' <<< "$revisions"); then
      echo "::error::The revision list for ${app} could not be evaluated (CORE #341)."
      return 2
    fi
    # A rollout that failed can leave an extra active revision in `Failed`
    # with no traffic and no replicas. While another active revision remains,
    # that one is confirmed non-serving and is named as safe to deactivate.
    failed=""
    if [[ -n "$single" ]] && ! failed=$(jq -r '
        [.[] | select(.properties.active == true)] as $active
        | [$active[] | select(.properties.provisioningState == "Failed"
            and .properties.trafficWeight == 0 and .properties.replicas == 0)] as $f
        | if ($f | length) > 0 and ($f | length) < ($active | length)
          then $f | map(.name // "<unnamed>") | join(", ") else "" end' <<< "$revisions"); then
      echo "::error::The revision list for ${app} could not be evaluated (CORE #341)."
      return 2
    fi
    if [[ -n "$single" && -n "$failed" ]]; then
      BLOCKERS+=("web ${app}: not on a single completed revision; ${single}. Confirmed non-serving failed revision(s) ${failed} (active, Failed, no traffic, no replicas) may be deactivated; otherwise let the rollout finish, or deactivate a revision only once it is named as superseded and not drained")
    elif [[ -n "$single" ]]; then
      BLOCKERS+=("web ${app}: not on a single completed revision; ${single}. Let the rollout finish, or deactivate a revision only once it is named as superseded and not drained or as confirmed non-serving failed")
    fi
  done

  return 0
}

# One pass, migrators first (as on AWS). Returns 0 when drained, 1 when
# something blocks (listed in BLOCKERS), 2 when a read failed.
check_release_drained() {
  BLOCKERS=()
  check_prior_migrators || return 2
  check_web_drained || return 2
  [[ ${#BLOCKERS[@]} -eq 0 ]]
}

# Timed in microseconds: bash's SECONDS is too coarse.
now_us() { local t="${EPOCHREALTIME:?bash 5 or later is required}"; echo "$((10#${t//[!0-9]/}))"; }

wait_for_release_drained() {
  local start deadline rc remaining first=1
  start=$(now_us)
  deadline=$((start + MIGRATION_DRAIN_TIMEOUT_SECONDS * 1000000))
  while :; do
    rc=0
    check_release_drained || rc=$?
    remaining=$((deadline - $(now_us)))
    case "$rc" in
      0)
        if (( (first && MIGRATION_DRAIN_TIMEOUT_SECONDS == 0) || remaining >= 0 )); then return 0; fi
        echo "Older releases were confirmed drained only after the ${MIGRATION_DRAIN_TIMEOUT_SECONDS}s deadline." ;;
      2) exit 1 ;;
      *)
        echo "Waiting for older releases to drain:"
        printf '  %s\n' "${BLOCKERS[@]}" ;;
    esac
    first=0
    if (( remaining <= 0 )); then return 1; fi
    if (( MIGRATION_DRAIN_POLL_SECONDS * 1000000 < remaining )); then
      sleep "$MIGRATION_DRAIN_POLL_SECONDS"
    else
      sleep "$((remaining / 1000000)).$(printf '%06d' $((remaining % 1000000)))"
    fi
  done
}

if wait_for_release_drained; then
  echo "Release boundary holds in ${RG}: no older migrator is running and every cna-web app is on a single completed revision with no older revision serving (CORE #341)."
  exit 0
fi

for blocker in "${BLOCKERS[@]}"; do
  echo "::error::${blocker}."
done
echo "::error::Older releases are not drained in ${RG} after ${MIGRATION_DRAIN_TIMEOUT_SECONDS}s; the migrator (CORE #341 break-glass revocation reconciler) is not run while one can still act on the database. Where no single live image was found, first move all traffic to the intended release; where a revision reports unknown or malformed state, establish its real state and never deactivate it on that basis alone; then deactivate only revisions named as superseded and not drained (never an active revision of the live image) or as confirmed non-serving failed (active, Failed, no traffic, no replicas, beside another active revision), or stop the listed executions; then run a fresh 210 (220 does not help: it neither runs this gate nor the migrator), or raise MIGRATION_DRAIN_TIMEOUT_SECONDS if the release was only slow to settle."
exit 1
