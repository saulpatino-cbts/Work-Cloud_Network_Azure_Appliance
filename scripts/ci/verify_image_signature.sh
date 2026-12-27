#!/usr/bin/env bash
# Verify that an image this appliance is about to deploy was built and signed by
# the core's 200-build-images workflow (core TODO.md T-703). Shared across both
# appliances — keep byte-identical. Called by 210 (every image, before the plan)
# and 220 (every image named) after `docker login`, so cosign can read the
# signatures from the private Docker Hub repository:
# References must be digest-pinned; tag-only verification is not permitted.
#
#   scripts/ci/verify_image_signature.sh <role> <reference>
#
# <role> is one of cli, api, web, migrator, and it is checked against the
# reference's tag -- see the role binding below for what that does and does
# not prove.
#
# Environment:
#   IMAGE_SIGNING_IDENTITY  (required) the exact Sigstore certificate identity of
#                           the signer — the core workflow's OIDC subject,
#                           https://github.com/<owner>/<core>/.github/workflows/200-build-images.yml@refs/heads/main
#   SIGSTORE_OIDC_ISSUER    (required) https://token.actions.githubusercontent.com
#   REQUIRE_SIGNED_IMAGE_ROLE (optional) `true` or `false`; empty means `false`.
#                           When `true`, the signature must also carry the
#                           cosign annotation role=<role> (core #207), so the
#                           role is proven by the signed payload and not only
#                           by the tag. Any other value is refused rather than
#                           read as off. See "Signed role" below before
#                           setting it.
#   REQUIRE_SIGNED_IMAGE_COMMIT (optional) parsed exactly like
#                           REQUIRE_SIGNED_IMAGE_ROLE. When `true`, the
#                           signature must also carry the cosign annotation
#                           commit=<40-hex core commit> (core #361), and that
#                           commit must begin with the short commit the tag
#                           names. See "Signed commit" below.
#   VERIFIED_COMMIT_FILE    (optional) a path. When it is set and the commit is
#                           required, one line `<role>=<40-hex commit>` is
#                           appended after a successful verification, for
#                           check_rollback_schema_floor.py (SIGNED_COMMITS_FILE).
#
# Three checks, each fatal:
#   1. cosign verify             — a keyless signature on the digest whose
#                                  certificate carries exactly that identity and
#                                  issuer, recorded in the transparency log.
#   2. cosign verify-attestation — a SLSA v0.2 provenance attestation under the
#                                  same identity; direct statements and DSSE
#                                  envelopes are normalized and checked equally.
#   3. the statement's subject is the digest being deployed and its
#                                  predicate.builder.id names a workflow run of
#                                  the core repository the identity belongs to.
# The trusted identity comes from the repository variable only — never from the
# core's manifest, the dispatch payload or a workflow input.
set -euo pipefail

ROLE="${1:-}"
REF="${2:-}"
if [ -z "$ROLE" ] || [ -z "$REF" ]; then
  echo "::error::usage: verify_image_signature.sh <role> <reference>" >&2
  exit 1
fi
IDENTITY="${IMAGE_SIGNING_IDENTITY:-}"
ISSUER="${SIGSTORE_OIDC_ISSUER:-}"
IDENTITY_PATTERN='^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml@refs/heads/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$'
if [ -z "$IDENTITY" ]; then
  echo "::error::IMAGE_SIGNING_IDENTITY variable is required: the core 200-build-images workflow identity, https://github.com/<owner>/<core>/.github/workflows/200-build-images.yml@refs/heads/main (README.md → Configuration)." >&2
  exit 1
fi
if ! [[ "$IDENTITY" =~ $IDENTITY_PATTERN ]] || [[ "$IDENTITY" == *"/../"* || "$IDENTITY" == *"/.." || "$IDENTITY" == *"/./"* ]]; then
  echo "::error::IMAGE_SIGNING_IDENTITY '${IDENTITY}' is not a GitHub Actions workflow identity (https://github.com/<owner>/<repo>/.github/workflows/<file>.yml@refs/heads/<branch>)." >&2
  exit 1
fi
if [ -z "$ISSUER" ]; then
  echo "::error::SIGSTORE_OIDC_ISSUER is not set." >&2
  exit 1
fi
# https://github.com/<owner>/<core>: the identity up to /.github/.
CORE_REPO_URL="${IDENTITY%%/.github/*}"
EXPECTED_BUILDER_PREFIX="${CORE_REPO_URL}/actions/runs/"

if [[ "$REF" =~ @sha256:([0-9a-f]{64})$ ]]; then
  EXPECTED_DIGEST="${BASH_REMATCH[1]}"
elif [[ "$REF" == *@* ]]; then
  echo "::error::${ROLE} image reference '${REF}' has a malformed digest suffix (expected @sha256:<64 lowercase hex>)." >&2
  exit 1
else
  echo "::error::${ROLE} image reference '${REF}' is not digest-pinned; supply a reference ending in @sha256:<64 lowercase hex>." >&2
  exit 1
fi
# Bind the role to the reference.
#
# The core pushes every image by digest into one repository
# (`push-by-digest=true` with no `tags:` in 200-build-images), so the role
# appears nowhere in the material that is signed: the provenance subject is
# the same `docker.io/<ns>/cna` plus a digest for all four roles. A web
# digest therefore passes every check above when handed in under role `cli`.
# The signature, the attestation and the builder are all genuine -- they are
# simply for a different image than the caller believes. Until this point the
# role argument was used only in log lines.
#
# The tag is what this appliance can check. The core applies it after the
# push, the callers already require it (CLAUDE.md contract item 1:
# `cna:{api,web,migrator}-sha-<7>`, and the CLI image `cna:sha-<7>` with no
# role prefix), and 210 and 220 already refuse a reference whose tag does not
# match that shape. Checking it here turns a role/reference transposition in a
# caller into a failure instead of a wrong but perfectly verified deploy.
#
# This is a consistency check on the reference, not cryptographic proof of the
# role: a tag is metadata the registry holds, not something the core signed.
# Proving the role needs the core to name it in the material it signs.
case "$ROLE" in
  cli)               EXPECTED_TAG_PREFIX="sha-" ;;
  api|web|migrator)  EXPECTED_TAG_PREFIX="${ROLE}-sha-" ;;
  *)
    echo "::error::unknown role '${ROLE}': expected one of cli, api, web, migrator." >&2
    exit 1
    ;;
esac
REF_WITHOUT_DIGEST="${REF%@*}"
# Only the last path segment may carry the tag, so a registry port
# (host:5000/ns/cna) is not mistaken for one.
REF_LAST_SEGMENT="${REF_WITHOUT_DIGEST##*/}"
if [[ "$REF_LAST_SEGMENT" != *:* ]]; then
  echo "::error::${ROLE} image reference '${REF}' carries no tag, so the role cannot be checked against it; supply the combined form <image>:<tag>@sha256:<digest>." >&2
  exit 1
fi
REF_TAG="${REF_LAST_SEGMENT##*:}"
if [ "${REF_TAG#"$EXPECTED_TAG_PREFIX"}" = "$REF_TAG" ]; then
  echo "::error::role '${ROLE}' does not match reference '${REF}': tag '${REF_TAG}' does not begin with '${EXPECTED_TAG_PREFIX}'. A reference for another role verifies correctly and deploys the wrong image." >&2
  exit 1
fi

# Signed role (core #207, AZURE #86 / AWS #125).
#
# Since core #207 the core signs every digest with `cosign sign -a
# role=<role>`, which puts the role in the simple-signing payload's
# `optional` section -- material the core signed, unlike the tag. With
# REQUIRE_SIGNED_IMAGE_ROLE=true, `cosign verify -a role=<role>` makes cosign
# itself refuse a signature whose payload does not carry exactly that pair.
#
# It is opt-in, and must stay off until the oldest digest this appliance can
# still roll back to carries the annotation: every digest published before
# core #207 has none, so turning it on makes those digests undeployable,
# rollback included. The tag check above stays unconditional -- it catches a
# caller-side transposition before cosign runs, and it is the only role check
# while this is off.
#
# Only `cosign verify` receives `-a`. `cosign attest` has no `-a` flag, so the
# provenance attestation does not and cannot carry the role, and passing it to
# `verify-attestation` would fail every image.
#
# cosign must be at least v3.0.3 ("Fix signing/verifying annotations for new
# bundle"); COSIGN_VERSION in 210, 220 and 320 is the pin.
case "${REQUIRE_SIGNED_IMAGE_ROLE:-}" in
  true)     ROLE_ANNOTATION_ARGS=(-a "role=${ROLE}") ;;
  ""|false) ROLE_ANNOTATION_ARGS=() ;;
  *)
    echo "::error::REQUIRE_SIGNED_IMAGE_ROLE is '${REQUIRE_SIGNED_IMAGE_ROLE}': expected 'true', 'false' or unset. Refusing rather than guessing whether the signed role is required." >&2
    exit 1
    ;;
esac

# Signed commit (core #361, AWS #238 / AZURE #193).
#
# The tag names the core commit an image was built from, but the tag is
# registry metadata. From core #363 on the core also signs `-a commit=<40-hex>`,
# the commit the `*-sha-<7>` tag and the catalog `commit` name. With
# REQUIRE_SIGNED_IMAGE_COMMIT=true the signed commit is read from the verified
# payload, must begin with the tag's short commit, and is verified a second
# time with `-a commit=<sha>` so that cosign itself refuses a payload that does
# not carry exactly that pair. The verified commit is what the rollback schema
# floor then orders, instead of the tag. Digests published before core #361
# carry no commit annotation, so turning this on makes them undeployable,
# rollback included.
case "${REQUIRE_SIGNED_IMAGE_COMMIT:-}" in
  true)     REQUIRE_COMMIT=1 ;;
  ""|false) REQUIRE_COMMIT=0 ;;
  *)
    echo "::error::REQUIRE_SIGNED_IMAGE_COMMIT is '${REQUIRE_SIGNED_IMAGE_COMMIT}': expected 'true', 'false' or unset. Refusing rather than guessing whether the signed commit is required." >&2
    exit 1
    ;;
esac
TAG_COMMIT="${REF_TAG#"$EXPECTED_TAG_PREFIX"}"
if [ "$REQUIRE_COMMIT" = 1 ] && ! [[ "$TAG_COMMIT" =~ ^[0-9a-f]{7,40}$ ]]; then
  echo "::error::${ROLE}: tag '${REF_TAG}' of ${REF} does not name a core commit (${EXPECTED_TAG_PREFIX}<7-40 hex>), so the signed commit cannot be checked against it." >&2
  exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# cosign 3 accepts exactly one proof of signing time per verification: an
# RFC 3161 signed timestamp from Sigstore's TSA (`--use-signed-timestamps`,
# required once the signing config points at Rekor v2) or Rekor v1's
# integrated timestamp (the default). Both time sources come from the same
# TUF-distributed trusted root, so either is an equally valid policy; the core
# signs with the signing config of the day, so try the TSA form first and fall
# back to the integrated timestamp. Identity, issuer and transparency-log
# inclusion are enforced identically on both paths.
cosign_verify_with_either_timestamp() {
  local out="$1"; shift
  if cosign "$@" --use-signed-timestamps > "$out" 2> "$WORK/stderr.tsa"; then
    echo "  (verified with a signed timestamp)"
    return 0
  fi
  if cosign "$@" > "$out" 2> "$WORK/stderr.tlog"; then
    echo "  (verified with the transparency-log integrated timestamp)"
    return 0
  fi
  echo "::error::${ROLE}: cosign ${1} failed for ${REF} with both timestamp policies." >&2
  echo "--- --use-signed-timestamps:" >&2; cat "$WORK/stderr.tsa" >&2
  echo "--- integrated timestamp:" >&2; cat "$WORK/stderr.tlog" >&2
  return 1
}

echo "${ROLE}: verifying signature on ${REF}"
if [ "${#ROLE_ANNOTATION_ARGS[@]}" -gt 0 ]; then
  echo "  (the signature must carry the annotation role=${ROLE})"
fi
if ! cosign_verify_with_either_timestamp "$WORK/signatures.json" verify \
  ${ROLE_ANNOTATION_ARGS[@]+"${ROLE_ANNOTATION_ARGS[@]}"} \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" \
  --output json "$REF"; then
  # Both timestamp policies failed, so the message above blames neither in
  # particular. When the role was required, tell the two causes apart by
  # verifying once more without it: otherwise a missing annotation reads as a
  # timestamp or Rekor problem and the operator goes looking in the wrong place.
  # Only a re-run that SUCCEEDS is evidence of a cause; anything else is
  # reported without claiming one, because the failure may be transient (Rekor,
  # TUF, registry) rather than a missing signature.
  if [ "${#ROLE_ANNOTATION_ARGS[@]}" -gt 0 ] && cosign_verify_with_either_timestamp "$WORK/unannotated.json" verify \
       --certificate-identity "$IDENTITY" \
       --certificate-oidc-issuer "$ISSUER" \
       --output json "$REF" > /dev/null 2>&1; then
    echo "::error::${ROLE}: ${REF} is signed by ${IDENTITY}, but not as role '${ROLE}': it verified without the role requirement and not with it, so the signature carries no role annotation or names another role. First check that the reference names the intended role and digest: a digest signed as another role is exactly what this check exists to refuse. One possible cause is a legacy digest published before core #207, which carries no role annotation at all." >&2
  else
    echo "::error::${ROLE}: no signature from the expected identity ${IDENTITY} could be verified on ${REF}; the cosign output above gives the cause (an unsigned or foreign image, or a Rekor, TUF or registry failure)." >&2
  fi
  exit 1
fi
if ! SIGNATURE_COUNT="$(jq -er 'if type == "array" then length else error("expected an array") end' "$WORK/signatures.json")"; then
  echo "::error::${ROLE}: cosign returned malformed signature JSON for ${REF}." >&2
  exit 1
fi
if [ "$SIGNATURE_COUNT" -lt 1 ]; then
  echo "::error::${ROLE}: cosign reported no signature for ${REF}." >&2
  exit 1
fi
if ! jq -e --arg d "sha256:${EXPECTED_DIGEST}" \
     'all(.[]; .critical.image["docker-manifest-digest"] == $d)' "$WORK/signatures.json" > /dev/null; then
  echo "::error::${ROLE}: the verified signature is on a different digest than ${REF}." >&2
  exit 1
fi

SIGNED_COMMIT=""
if [ "$REQUIRE_COMMIT" = 1 ]; then
  # Both key casings: cosign's simple-signing payload writes `optional`, and
  # some versions have emitted `Optional`.
  if ! SIGNED_COMMITS="$(jq -r '[.[] | (.optional // .Optional // {}) | .commit // empty] | unique | .[]' "$WORK/signatures.json")"; then
    echo "::error::${ROLE}: cosign returned malformed signature JSON for ${REF}." >&2
    exit 1
  fi
  if [ -z "$SIGNED_COMMITS" ]; then
    echo "::error::${ROLE}: ${REF} is signed by ${IDENTITY} but its signature names no core commit: the digest was published before core #361, which first signed commit=<sha>. Deploy an image published after it." >&2
    exit 1
  fi
  if [ "$(printf '%s\n' "$SIGNED_COMMITS" | wc -l)" -ne 1 ]; then
    echo "::error::${ROLE}: the signatures on ${REF} name more than one core commit ($(printf '%s' "$SIGNED_COMMITS" | tr '\n' ' ')), so the commit it was built from is ambiguous." >&2
    exit 1
  fi
  if ! [[ "$SIGNED_COMMITS" =~ ^[0-9a-f]{40}$ ]]; then
    echo "::error::${ROLE}: the commit annotation on ${REF} is not a 40-character lowercase hex core commit." >&2
    exit 1
  fi
  if [[ "$SIGNED_COMMITS" != "$TAG_COMMIT"* ]]; then
    echo "::error::${ROLE}: tag names ${TAG_COMMIT} but the digest was signed as built from ${SIGNED_COMMITS}. The reference is mislabelled; get the reference from the core's manifest or the release catalog." >&2
    exit 1
  fi
  SIGNED_COMMIT="$SIGNED_COMMITS"
  # Verify the pair itself, so the refusal does not rest on how this script
  # reads the JSON: cosign fails closed unless a payload carries exactly it.
  echo "${ROLE}: verifying the signature carries the annotation commit=${SIGNED_COMMIT}"
  if ! cosign_verify_with_either_timestamp "$WORK/commit-signatures.json" verify \
    ${ROLE_ANNOTATION_ARGS[@]+"${ROLE_ANNOTATION_ARGS[@]}"} \
    -a "commit=${SIGNED_COMMIT}" \
    --certificate-identity "$IDENTITY" \
    --certificate-oidc-issuer "$ISSUER" \
    --output json "$REF"; then
    echo "::error::${ROLE}: ${REF} did not verify with the annotation commit=${SIGNED_COMMIT}." >&2
    exit 1
  fi
fi

echo "${ROLE}: verifying SLSA provenance attestation"
cosign_verify_with_either_timestamp "$WORK/attestations.jsonl" verify-attestation \
  --type slsaprovenance02 \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" \
  "$REF"
# cosign can emit one DSSE envelope or direct in-toto statements per line, and
# some versions emit a JSON array. Normalize both shapes before policy checks.
if ! jq -ec '
  if type == "array" then .[]
  elif type == "object" then .
  else error("expected an object or array of objects")
  end
' "$WORK/attestations.jsonl" > "$WORK/attestation_records.jsonl"; then
  echo "::error::${ROLE}: cosign returned malformed attestation JSON for ${REF}." >&2
  exit 1
fi
if [ ! -s "$WORK/attestation_records.jsonl" ]; then
  echo "::error::${ROLE}: cosign returned no attestations for ${REF}." >&2
  exit 1
fi

: > "$WORK/statements.jsonl"
while IFS= read -r record; do
  if printf '%s\n' "$record" | jq -e 'type == "object" and has("payload")' > /dev/null; then
    if ! payload="$(printf '%s\n' "$record" | jq -er '
      if (.payload | type == "string" and length > 0)
         and ((.payloadType // "application/vnd.in-toto+json") == "application/vnd.in-toto+json")
      then .payload
      else error("invalid DSSE payload or payloadType")
      end
    ')"; then
      echo "::error::${ROLE}: cosign returned an invalid DSSE envelope for ${REF}." >&2
      exit 1
    fi
    if ! printf '%s' "$payload" | base64 -d > "$WORK/statement.json"; then
      echo "::error::${ROLE}: cosign returned an invalid base64 DSSE payload for ${REF}." >&2
      exit 1
    fi
    if ! jq -e '
      type == "object"
      and .predicateType == "https://slsa.dev/provenance/v0.2"
      and (.subject | type == "array")
      and (.predicate | type == "object")
    ' "$WORK/statement.json" > /dev/null; then
      echo "::error::${ROLE}: DSSE payload is not an in-toto SLSA v0.2 statement for ${REF}." >&2
      exit 1
    fi
    jq -c . "$WORK/statement.json" >> "$WORK/statements.jsonl"
  elif printf '%s\n' "$record" | jq -e '
    type == "object"
    and .predicateType == "https://slsa.dev/provenance/v0.2"
    and (.subject | type == "array")
    and (.predicate | type == "object")
  ' > /dev/null; then
    printf '%s\n' "$record" >> "$WORK/statements.jsonl"
  else
    echo "::error::${ROLE}: cosign returned an unsupported attestation shape for ${REF}." >&2
    exit 1
  fi
done < "$WORK/attestation_records.jsonl"

if ! VERDICT="$(jq -s -r --arg d "$EXPECTED_DIGEST" --arg p "$EXPECTED_BUILDER_PREFIX" '
  map(select(.predicateType == "https://slsa.dev/provenance/v0.2"))
  | map({subjects: [.subject[]?.digest.sha256? // empty], builder: (.predicate.builder.id // "")})
  | map(select((.subjects | index($d) != null) and (.builder | startswith($p))))
  | if length > 0 then "ok " + .[0].builder else "none" end
' "$WORK/statements.jsonl")"; then
  echo "::error::${ROLE}: cosign returned malformed SLSA provenance for ${REF}." >&2
  exit 1
fi
if [ "$VERDICT" = "none" ]; then
  echo "::error::${ROLE}: no SLSA v0.2 provenance on ${REF} has subject sha256:${EXPECTED_DIGEST} and a builder under ${EXPECTED_BUILDER_PREFIX}." >&2
  exit 1
fi
echo "${ROLE}: signature and provenance verified — identity ${IDENTITY}, builder ${VERDICT#ok }"
if [ -n "$SIGNED_COMMIT" ]; then
  echo "${ROLE}: signed core commit ${SIGNED_COMMIT}"
  if [ -n "${VERIFIED_COMMIT_FILE:-}" ]; then
    printf '%s=%s\n' "$ROLE" "$SIGNED_COMMIT" >> "$VERIFIED_COMMIT_FILE"
  fi
fi
