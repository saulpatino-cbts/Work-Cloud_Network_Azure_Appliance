#!/usr/bin/env bash
set -euo pipefail

fail() { printf '::error::%s\n' "$1" >&2; exit 1; }

mode="${1:-}"
inventory="${2:-}"
case "$mode" in preview|purge) ;; *) fail "Expected preview or purge."; esac
[[ -n "$inventory" ]] || fail "Inventory path is required."
[[ "${PURGE_SUBSCRIPTION_ID:-}" =~ ^[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}$ ]] ||
  fail "Cannot identify the target subscription."
[[ "${RG:-}" =~ ^[A-Za-z0-9_.()-]+$ && "${ENVIRONMENT:-}" =~ ^(dev|prod)$ ]] ||
  fail "Cannot identify the workload resource group or environment."

sha256() { sha256sum | cut -d' ' -f1; }
if [[ "$mode" == purge ]]; then
  [[ "${APPROVED_PURGE_DIGEST:-}" =~ ^[a-f0-9]{64}$ ]] ||
    fail "The exact SHA-256 from the preview artifact is required."
  [[ -f "$inventory" ]] || fail "The preview artifact is missing its inventory."
  [[ "$(sha256 < "$inventory")" == "$APPROVED_PURGE_DIGEST" ]] ||
    fail "The operator-supplied digest does not match the preview artifact."
fi

raw="$(az cognitiveservices account list-deleted --subscription "$PURGE_SUBSCRIPTION_ID" --only-show-errors -o json)" ||
  fail "Unable to list soft-deleted Cognitive Services accounts."

# List APIs have returned both original account IDs and deleted account IDs.
# Parse either form instead of substring-matching the resource group.
rows="$(jq -er --arg sub "${PURGE_SUBSCRIPTION_ID,,}" --arg rg "${RG,,}" '
  if type != "array" then error("expected a deleted-account list") else . end
  | map(
      . as $account
      | (.id | ascii_downcase) as $id
      | ($id | split("/")) as $p
      | if $p[0:3] != ["", "subscriptions", $sub] then error("unexpected subscription")
        elif ($p | length) == 9 and $p[3] == "resourcegroups" and
             $p[5:8] == ["providers", "microsoft.cognitiveservices", "accounts"]
          then {group: $p[4], name: $p[8]}
        elif ($p | length) == 11 and
             $p[3:6] == ["providers", "microsoft.cognitiveservices", "locations"] and
             $p[7] == "resourcegroups" and $p[9] == "deletedaccounts"
          then {group: $p[8], name: $p[10], location: $p[6]}
        else error("unexpected deleted-account ID")
        end
      | select(.group == $rg)
      | . as $target
      | ($account.location | ascii_downcase) as $location
      | ($account.properties.deletionDate // "") as $deleted
      | if ($target.name | test("^[a-z0-9][a-z0-9_.-]{1,63}$")) and
           ($target.name == ($account.name | ascii_downcase)) and
           ($location | test("^[a-z0-9]+$")) and
           ($location == ($target.location // $location)) and
           ($deleted | test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$"))
        then [$id, $target.name, $location, $deleted]
        else error("missing or inconsistent deleted-account metadata")
        end
    )
  | if (map(.[1:3]) | unique | length) != length then error("duplicate purge target") else . end
  | sort_by(.[0]) | map(@tsv) | join("\n")
' <<< "$raw" 2>/dev/null)" || fail "Cannot establish exact deleted-account IDs and deletion dates; refusing purge."

manifest() {
  printf 'environment\t%s\nresource_group\t%s\nscope_sha256\t%s\n' \
    "$ENVIRONMENT" "$RG" "$(printf '%s\n' "${GITHUB_REPOSITORY:-}" "$ENVIRONMENT" "${PURGE_SUBSCRIPTION_ID,,}" "${RG,,}" | sha256)"
  printf 'account_id_sha256\tname\tregion\tdeletion_date\n'
  while IFS=$'\t' read -r id name location deleted; do
    [[ -n "$id" ]] || continue
    printf '%s\t%s\t%s\t%s\n' "$(printf '%s' "$id" | sha256)" "$name" "$location" "$deleted"
  done <<< "$rows"
}

if [[ "$mode" == preview ]]; then
  manifest > "$inventory"
  {
    echo "### Permanent AI purge preview (read-only)"
    printf 'Review the `ai-purge-inventory` artifact from this run. To authorize only that inventory, enter run ID `%s` and SHA-256 `%s` in a separate `purge-only` dispatch.\n' \
      "$GITHUB_RUN_ID" "$(sha256 < "$inventory")"
  } >> "$GITHUB_STEP_SUMMARY"
  exit 0
fi

[[ "$(manifest | sha256)" == "$APPROVED_PURGE_DIGEST" ]] ||
  fail "Current tombstones no longer match the reviewed inventory; run a new preview and confirm its digest."

while IFS=$'\t' read -r id name location deleted; do
  [[ -n "$id" ]] || continue
  echo "Purging reviewed soft-deleted account: $name ($location)"
  az cognitiveservices account purge --subscription "$PURGE_SUBSCRIPTION_ID" \
    --location "$location" --resource-group "$RG" --name "$name" --only-show-errors
done <<< "$rows"
