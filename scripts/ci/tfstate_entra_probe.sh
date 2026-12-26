#!/usr/bin/env bash
# Prove that the identity `az` is logged in as can read and write the Terraform
# state container through Entra ID (`--auth-mode login`), WITHOUT the account
# key. 000-bootstrap-backend runs this before it disables Shared Key on the
# state account (once as its own identity, once as the peer environment's
# identity), and again after, so Shared Key is never disabled for an identity
# that could not then reach its state.
#
# Round trip: upload a small probe blob from a temp file, download it, compare
# the bytes, delete it. Every step is data-plane and Entra-authenticated;
# nothing reads or uses an account key. Retries cover RBAC propagation (a fresh
# role assignment can take minutes to apply), and the run fails if the round
# trip never completes.
#
# Cleanup is part of the proof, not best effort:
#   - Every attempt uses its own blob name, so a retry never overwrites or
#     collides with an earlier attempt's blob.
#   - Any failed step, INCLUDING a failed upload (a partial upload can still
#     create the blob), is followed by a delete of that attempt's blob.
#   - A delete that fails is checked with `az storage blob exists`: "false"
#     means there was nothing to remove. Anything else (the blob is still there,
#     or existence cannot be read) is reported with a ::warning:: carrying the
#     az error, and the blob is remembered.
#   - Before exiting, every remembered blob gets one more delete. If any is
#     still not removable, the script prints ::error:: naming each blob and
#     exits non-zero, even if a later attempt's round trip succeeded: an
#     identity that cannot clean up after itself has not proven what the
#     cutover relies on.
#
# Required environment (bound by the workflow, never hardcoded here):
#   TFSTATE_STORAGE_ACCOUNT  state storage account name
#   TFSTATE_CONTAINER        state container name
#   PROBE_ATTEMPTS           positive integer, bounded retry count
#   PROBE_INTERVAL_SECONDS   positive integer, wait between attempts
#
# With blob versioning enabled on the account, every probe upload that is later
# deleted leaves a non-current version behind (no CNA state role
# can delete versions), so each run leaves one or more. Their names start
# with `cna-entra-probe-`, they hold random bytes and no state, and they are
# retained like every other version until the operator decides a retention
# period (see README).
set -euo pipefail

for name in TFSTATE_STORAGE_ACCOUNT TFSTATE_CONTAINER PROBE_ATTEMPTS PROBE_INTERVAL_SECONDS; do
  if [ -z "${!name:-}" ]; then
    echo "::error::tfstate_entra_probe.sh: $name is not set."
    exit 1
  fi
done
for name in PROBE_ATTEMPTS PROBE_INTERVAL_SECONDS; do
  if ! printf '%s' "${!name}" | grep -Eq '^[1-9][0-9]*$'; then
    echo "::error::tfstate_entra_probe.sh: $name must be a positive integer."
    exit 1
  fi
done

WORK_DIR=$(mktemp -d "${RUNNER_TEMP:-/tmp}/cna-entra-probe.XXXXXX")
trap 'rm -rf "$WORK_DIR"' EXIT
UPLOAD="$WORK_DIR/upload.bin"
DOWNLOAD="$WORK_DIR/download.bin"
head -c 32 /dev/urandom > "$UPLOAD"
PROBE_PREFIX="cna-entra-probe-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-0}-$(date +%s)-$RANDOM"
# Probe blobs this run could not remove; swept once more before exit.
LEFTOVER=()

delete_probe() {
  az storage blob delete \
    --auth-mode login \
    --account-name "$TFSTATE_STORAGE_ACCOUNT" \
    --container-name "$TFSTATE_CONTAINER" \
    --name "$1" \
    --only-show-errors \
    --output none
}

probe_exists() {
  az storage blob exists \
    --auth-mode login \
    --account-name "$TFSTATE_STORAGE_ACCOUNT" \
    --container-name "$TFSTATE_CONTAINER" \
    --name "$1" \
    --query exists \
    --output tsv
}

# Remove one probe blob. Returns 0 when it is gone (deleted, or confirmed never
# created), 1 when it may still exist; both az errors are surfaced, never
# swallowed.
remove_probe() {
  local blob="$1" err exists
  if err=$(delete_probe "$blob" 2>&1); then
    return 0
  fi
  if exists=$(probe_exists "$blob" 2>"$WORK_DIR/exists.err"); then
    if [ "$exists" = "false" ]; then
      return 0
    fi
  else
    exists="unknown: $(cat "$WORK_DIR/exists.err")"
  fi
  echo "::warning::Could not remove probe blob $blob from ${TFSTATE_STORAGE_ACCOUNT}/${TFSTATE_CONTAINER}; it may remain. delete: ${err:-no error output}; exists: ${exists:-no output}"
  return 1
}

# After a failed step: remove this attempt's blob, remembering it if that fails.
cleanup_attempt() {
  if ! remove_probe "$1"; then
    LEFTOVER+=("$1")
  fi
}

round_trip() {
  local blob="$1"
  rm -f "$DOWNLOAD"
  if ! az storage blob upload \
    --auth-mode login \
    --account-name "$TFSTATE_STORAGE_ACCOUNT" \
    --container-name "$TFSTATE_CONTAINER" \
    --name "$blob" \
    --file "$UPLOAD" \
    --overwrite true \
    --only-show-errors \
    --output none; then
    echo "Probe upload failed."
    cleanup_attempt "$blob"
    return 1
  fi
  if ! az storage blob download \
    --auth-mode login \
    --account-name "$TFSTATE_STORAGE_ACCOUNT" \
    --container-name "$TFSTATE_CONTAINER" \
    --name "$blob" \
    --file "$DOWNLOAD" \
    --only-show-errors \
    --output none; then
    echo "Probe download failed."
    cleanup_attempt "$blob"
    return 1
  fi
  if ! cmp -s "$UPLOAD" "$DOWNLOAD"; then
    echo "Probe blob read back different bytes."
    cleanup_attempt "$blob"
    return 1
  fi
  if ! remove_probe "$blob"; then
    echo "Probe delete failed."
    LEFTOVER+=("$blob")
    return 1
  fi
}

# One more delete for every blob this run could not remove. Fails the run if
# any is still there.
sweep_leftovers() {
  local blob remaining=()
  for blob in ${LEFTOVER[@]+"${LEFTOVER[@]}"}; do
    if ! remove_probe "$blob"; then
      remaining+=("$blob")
    fi
  done
  if [ "${#remaining[@]}" -gt 0 ]; then
    echo "::error::Probe blob(s) could not be removed or confirmed absent in ${TFSTATE_STORAGE_ACCOUNT}/${TFSTATE_CONTAINER} and may remain: ${remaining[*]}. The warnings above carry the az errors. They hold random bytes and no state; delete any that exist as an identity holding blob delete on the container (CNA Terraform State Data Operator). The Entra ID proof is NOT accepted while they may remain."
    return 1
  fi
}

proved=0
for attempt in $(seq 1 "$PROBE_ATTEMPTS"); do
  if round_trip "${PROBE_PREFIX}-${attempt}"; then
    proved=1
    break
  fi
  if [ "$attempt" -lt "$PROBE_ATTEMPTS" ]; then
    echo "Entra ID probe failed on attempt $attempt of $PROBE_ATTEMPTS; waiting ${PROBE_INTERVAL_SECONDS}s for RBAC propagation..."
    sleep "$PROBE_INTERVAL_SECONDS"
  fi
done

sweep_ok=1
sweep_leftovers || sweep_ok=0

if [ "$proved" = "1" ] && [ "$sweep_ok" = "1" ]; then
  echo "Entra ID data-plane round trip on ${TFSTATE_STORAGE_ACCOUNT}/${TFSTATE_CONTAINER} succeeded (attempt $attempt)."
  exit 0
fi
if [ "$proved" != "1" ]; then
  echo "::error::The logged-in identity could not complete an Entra ID (--auth-mode login) upload/download/delete round trip on ${TFSTATE_STORAGE_ACCOUNT}/${TFSTATE_CONTAINER} after $PROBE_ATTEMPTS attempts. It needs the state data role CNA Terraform State Data Operator on the state container; run scripts/Initialize-CnaGitHubSecrets.ps1 for this environment."
fi
exit 1
