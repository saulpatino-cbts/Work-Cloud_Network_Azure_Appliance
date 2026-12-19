#!/usr/bin/env bash
# Prove that the identity `az` is logged in as can read and write the Terraform
# state container through Entra ID (`--auth-mode login`), WITHOUT the account
# key. 000-bootstrap-backend runs this before it disables Shared Key on the
# state account, and again after, so Shared Key is never disabled for an
# identity that could not then reach its own state.
#
# Round trip: upload a small, uniquely named probe blob from a temp file,
# download it, compare the bytes, delete it. Every step is data-plane and
# Entra-authenticated; nothing reads or uses an account key. Retries cover
# RBAC propagation (a fresh role assignment can take minutes to apply), and
# the run fails if the round trip never completes. If the upload succeeded
# but a later step failed, a best-effort delete of the probe blob is attempted
# (its own failure ignored) before retrying or exiting, so a failed attempt
# does not leave a current probe blob behind.
#
# Required environment (bound by the workflow, never hardcoded here):
#   TFSTATE_STORAGE_ACCOUNT  state storage account name
#   TFSTATE_CONTAINER        state container name
#   PROBE_ATTEMPTS           positive integer, bounded retry count
#   PROBE_INTERVAL_SECONDS   positive integer, wait between attempts
#
# With blob versioning enabled on the account, every probe upload that is later
# deleted (or overwritten by a retry) leaves non-current versions behind
# (Storage Blob Data Contributor cannot delete versions), so each run leaves
# one or more. Their names start with `cna-entra-probe-`, they hold random
# bytes and no state, and they are retained like every other version until
# the operator decides a retention period (see README).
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
PROBE_BLOB="cna-entra-probe-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-0}-$(date +%s)-$RANDOM"

delete_probe() {
  az storage blob delete \
    --auth-mode login \
    --account-name "$TFSTATE_STORAGE_ACCOUNT" \
    --container-name "$TFSTATE_CONTAINER" \
    --name "$PROBE_BLOB" \
    --only-show-errors \
    --output none
}

# Best effort only: the attempt has already failed, and a failure to clean up
# must neither mask that nor stop the retry loop.
cleanup_probe() {
  echo "Attempting best-effort removal of probe blob $PROBE_BLOB after a failed step."
  delete_probe >/dev/null 2>&1 || true
}

round_trip() {
  rm -f "$DOWNLOAD"
  az storage blob upload \
    --auth-mode login \
    --account-name "$TFSTATE_STORAGE_ACCOUNT" \
    --container-name "$TFSTATE_CONTAINER" \
    --name "$PROBE_BLOB" \
    --file "$UPLOAD" \
    --overwrite true \
    --only-show-errors \
    --output none || return 1
  if ! az storage blob download \
    --auth-mode login \
    --account-name "$TFSTATE_STORAGE_ACCOUNT" \
    --container-name "$TFSTATE_CONTAINER" \
    --name "$PROBE_BLOB" \
    --file "$DOWNLOAD" \
    --only-show-errors \
    --output none; then
    cleanup_probe
    return 1
  fi
  if ! cmp -s "$UPLOAD" "$DOWNLOAD"; then
    echo "Probe blob read back different bytes."
    cleanup_probe
    return 1
  fi
  delete_probe || return 1
}

for attempt in $(seq 1 "$PROBE_ATTEMPTS"); do
  if round_trip; then
    echo "Entra ID data-plane round trip on ${TFSTATE_STORAGE_ACCOUNT}/${TFSTATE_CONTAINER} succeeded (attempt $attempt)."
    exit 0
  fi
  if [ "$attempt" -lt "$PROBE_ATTEMPTS" ]; then
    echo "Entra ID probe failed on attempt $attempt of $PROBE_ATTEMPTS; waiting ${PROBE_INTERVAL_SECONDS}s for RBAC propagation..."
    sleep "$PROBE_INTERVAL_SECONDS"
  fi
done

echo "::error::The logged-in identity could not complete an Entra ID (--auth-mode login) upload/download/delete round trip on ${TFSTATE_STORAGE_ACCOUNT}/${TFSTATE_CONTAINER} after $PROBE_ATTEMPTS attempts. It needs Storage Blob Data Contributor on the state container."
exit 1
