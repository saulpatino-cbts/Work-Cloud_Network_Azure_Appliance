#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VERIFIER="${SCRIPT_DIR}/verify_image_signature.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

for command in base64 grep jq; do
  if ! command -v "$command" > /dev/null; then
    echo "Missing required test command: ${command}" >&2
    exit 1
  fi
done

mkdir "$WORK/bin"
cat > "$WORK/bin/cosign" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail

printf '%s\n' invoked >> "${MOCK_COSIGN_MARKER:?}"
COMMAND="$1"
shift
ARGS=("$@")
if [[ -n "${MOCK_COSIGN_ARGS_LOG:-}" ]]; then
  printf '%s %s\n' "$COMMAND" "${ARGS[*]}" >> "$MOCK_COSIGN_ARGS_LOG"
fi

has_option() {
  local i
  for ((i = 0; i < ${#ARGS[@]} - 1; i++)); do
    if [[ "${ARGS[i]}" == "$1" && "${ARGS[i + 1]}" == "$2" ]]; then
      return 0
    fi
  done
  return 1
}

has_option --certificate-identity "${IMAGE_SIGNING_IDENTITY:?}" || exit 10
has_option --certificate-oidc-issuer "${SIGSTORE_OIDC_ISSUER:?}" || exit 11

if [[ "${MOCK_FAIL_SIGNED_TIMESTAMP:-0}" == "1" ]]; then
  for argument in "${ARGS[@]}"; do
    if [[ "$argument" == "--use-signed-timestamps" ]]; then
      echo "mock TSA verification failure" >&2
      exit 1
    fi
  done
fi

case "$COMMAND" in
  verify)
    # What a real `cosign verify -a role=<r>` does: refuse unless the signed
    # payload carries exactly that pair (cosign v3.1.6 reports "missing or
    # incorrect annotation").
    for ((i = 0; i < ${#ARGS[@]} - 1; i++)); do
      if [[ "${ARGS[i]}" == "-a" && "${ARGS[i + 1]}" != "role=${MOCK_SIGNED_ROLE:-}" ]]; then
        echo "Error: missing or incorrect annotation" >&2
        exit 1
      fi
    done
    if [[ "${MOCK_NO_SIGNATURE:-0}" == "1" ]]; then
      echo "Error: no signatures found" >&2
      exit 1
    fi
    printf '%s\n' "${MOCK_SIGNATURES_JSON:?}"
    ;;
  verify-attestation)
    has_option --type slsaprovenance02 || exit 12
    for argument in "${ARGS[@]}"; do
      [[ "$argument" == "-a" ]] && exit 14
    done
    printf '%s\n' "${MOCK_ATTESTATIONS_JSON:?}"
    ;;
  *)
    exit 13
    ;;
esac
MOCK
chmod +x "$WORK/bin/cosign"

export PATH="${WORK}/bin:${PATH}"
# The caller's environment must not leak into the cases below.
unset REQUIRE_SIGNED_IMAGE_ROLE MOCK_SIGNED_ROLE MOCK_NO_SIGNATURE MOCK_COSIGN_ARGS_LOG
export IMAGE_SIGNING_IDENTITY="https://github.com/acme/Work-Cloud_Network_Core/.github/workflows/200-build-images.yml@refs/heads/main"
export SIGSTORE_OIDC_ISSUER="https://token.actions.githubusercontent.com"
export MOCK_COSIGN_MARKER="${WORK}/cosign-invoked"

DIGEST="0000000000000000000000000000000000000000000000000000000000000000"
OTHER_DIGEST="1111111111111111111111111111111111111111111111111111111111111111"
BUILDER="https://github.com/acme/Work-Cloud_Network_Core/actions/runs/123456789"
OTHER_BUILDER="https://github.com/attacker/other/actions/runs/123456789"
PINNED_REF="docker.io/acme/cna:api-sha-1234567@sha256:${DIGEST}"
TAG_ONLY_REF="docker.io/acme/cna:api-sha-1234567"

make_statement() {
  jq -cn --arg digest "$1" --arg builder "$2" '{
    predicateType: "https://slsa.dev/provenance/v0.2",
    subject: [{name: "cna-api", digest: {sha256: $digest}}],
    predicate: {builder: {id: $builder}}
  }'
}

make_envelope() {
  local statement="$1"
  local payload
  payload="$(printf '%s' "$statement" | base64 | tr -d '\r\n')"
  jq -cn --arg payload "$payload" '{
    payloadType: "application/vnd.in-toto+json",
    payload: $payload,
    signatures: [{sig: "mock-signature"}]
  }'
}

expect_failure() {
  local description="$1"
  local expected="$2"
  shift 2
  if "$VERIFIER" "$@" > "$WORK/stdout" 2> "$WORK/stderr"; then
    echo "FAIL: ${description} unexpectedly succeeded" >&2
    exit 1
  fi
  if ! grep -Fq -- "$expected" "$WORK/stderr"; then
    echo "FAIL: ${description} did not report '${expected}'" >&2
    cat "$WORK/stderr" >&2
    exit 1
  fi
}

export MOCK_SIGNATURES_JSON
MOCK_SIGNATURES_JSON="$(jq -cn --arg digest "sha256:${DIGEST}" '[{critical:{image:{"docker-manifest-digest":$digest}}}]')"
export MOCK_SIGNATURES_JSON
export MOCK_ATTESTATIONS_JSON
MOCK_ATTESTATIONS_JSON="$(make_envelope "$(make_statement "$DIGEST" "$BUILDER")")"
export MOCK_ATTESTATIONS_JSON

rm -f "$MOCK_COSIGN_MARKER"
expect_failure "tag-only reference" "not digest-pinned" api "$TAG_ONLY_REF"
if [[ -e "$MOCK_COSIGN_MARKER" ]]; then
  echo "FAIL: cosign was invoked for a tag-only reference" >&2
  exit 1
fi

expect_failure "malformed digest reference" "malformed digest suffix" api "${PINNED_REF%?}z"

MOCK_SIGNATURES_JSON="not-json"
export MOCK_SIGNATURES_JSON
expect_failure "malformed signature JSON" "malformed signature JSON" api "$PINNED_REF"

MOCK_SIGNATURES_JSON="$(jq -cn --arg digest "sha256:${OTHER_DIGEST}" '[{critical:{image:{"docker-manifest-digest":$digest}}}]')"
export MOCK_SIGNATURES_JSON
expect_failure "signature digest mismatch" "different digest" api "$PINNED_REF"

MOCK_SIGNATURES_JSON="$(jq -cn --arg digest "sha256:${DIGEST}" '[{critical:{image:{"docker-manifest-digest":$digest}}}]')"
MOCK_ATTESTATIONS_JSON="not-json"
export MOCK_SIGNATURES_JSON MOCK_ATTESTATIONS_JSON
expect_failure "malformed attestation JSON" "malformed attestation JSON" api "$PINNED_REF"

MOCK_ATTESTATIONS_JSON="$(make_envelope "$(make_statement "$OTHER_DIGEST" "$BUILDER")")"
export MOCK_ATTESTATIONS_JSON
expect_failure "attestation subject mismatch" "no SLSA v0.2 provenance" api "$PINNED_REF"

MOCK_ATTESTATIONS_JSON='{"payload":"***","payloadType":"application/vnd.in-toto+json"}'
export MOCK_ATTESTATIONS_JSON
expect_failure "invalid DSSE base64 payload" "invalid base64 DSSE payload" api "$PINNED_REF"

MOCK_ATTESTATIONS_JSON='{"unsupported":"shape"}'
export MOCK_ATTESTATIONS_JSON
expect_failure "unsupported attestation shape" "unsupported attestation shape" api "$PINNED_REF"

MOCK_ATTESTATIONS_JSON="$(make_envelope "$(make_statement "$DIGEST" "$OTHER_BUILDER")")"
export MOCK_ATTESTATIONS_JSON
expect_failure "attestation builder mismatch" "no SLSA v0.2 provenance" api "$PINNED_REF"

MOCK_ATTESTATIONS_JSON="$(make_envelope "$(make_statement "$DIGEST" "$BUILDER")")"
MOCK_ATTESTATIONS_JSON="$(jq -cn --argjson envelope "$MOCK_ATTESTATIONS_JSON" '[$envelope]')"
MOCK_FAIL_SIGNED_TIMESTAMP=1
export MOCK_ATTESTATIONS_JSON MOCK_FAIL_SIGNED_TIMESTAMP
if ! "$VERIFIER" api "$PINNED_REF" > "$WORK/stdout" 2> "$WORK/stderr"; then
  echo "FAIL: valid DSSE envelope was rejected" >&2
  cat "$WORK/stderr" >&2
  exit 1
fi
grep -Fq "verified with the transparency-log integrated timestamp" "$WORK/stdout"
grep -Fq "signature and provenance verified" "$WORK/stdout"

MOCK_ATTESTATIONS_JSON="$(make_statement "$DIGEST" "$BUILDER")"
MOCK_FAIL_SIGNED_TIMESTAMP=0
export MOCK_ATTESTATIONS_JSON MOCK_FAIL_SIGNED_TIMESTAMP
if ! "$VERIFIER" api "$PINNED_REF" > "$WORK/stdout" 2> "$WORK/stderr"; then
  echo "FAIL: valid direct statement was rejected" >&2
  cat "$WORK/stderr" >&2
  exit 1
fi
grep -Fq "signature and provenance verified" "$WORK/stdout"

# --- the role is bound to the reference (AWS ARCH-23 / AZURE ARCH-16) -------
# Before this, the role argument reached only log strings: a web digest passed
# under role cli verified perfectly, because the core signs by digest and the
# role is in no signed field.

WEB_REF="docker.io/acme/cna:web-sha-1234567@sha256:${DIGEST}"
CLI_REF="docker.io/acme/cna:sha-1234567@sha256:${DIGEST}"
PORTED_REF="registry.example.com:5000/acme/cna:api-sha-1234567@sha256:${DIGEST}"
UNTAGGED_REF="docker.io/acme/cna@sha256:${DIGEST}"
PORTED_UNTAGGED_REF="registry.example.com:5000/acme/cna@sha256:${DIGEST}"

MOCK_SIGNATURES_JSON="$(jq -cn --arg digest "sha256:${DIGEST}" '[{critical:{image:{"docker-manifest-digest":$digest}}}]')"
MOCK_ATTESTATIONS_JSON="$(make_envelope "$(make_statement "$DIGEST" "$BUILDER")")"
MOCK_FAIL_SIGNED_TIMESTAMP=0
export MOCK_SIGNATURES_JSON MOCK_ATTESTATIONS_JSON MOCK_FAIL_SIGNED_TIMESTAMP

# The defect itself: everything cryptographic about this reference is valid.
rm -f "$MOCK_COSIGN_MARKER"
expect_failure "web reference under role cli" "does not begin with 'sha-'" cli "$WEB_REF"
if [[ -e "$MOCK_COSIGN_MARKER" ]]; then
  echo "FAIL: cosign ran before the role was checked" >&2
  exit 1
fi

expect_failure "api reference under role web" "does not begin with 'web-sha-'" web "$PINNED_REF"
expect_failure "cli reference under role api" "does not begin with 'api-sha-'" api "$CLI_REF"
expect_failure "unknown role" "unknown role 'portal'" portal "$PINNED_REF"
expect_failure "reference with no tag" "carries no tag" api "$UNTAGGED_REF"
# Without splitting the last path segment off first, the registry port reads
# as the tag and this is rejected for the wrong reason.
expect_failure "untagged reference on a registry with a port" "carries no tag" api "$PORTED_UNTAGGED_REF"

# The CLI image is `cna:sha-<7>`, with no role prefix (CLAUDE.md contract
# item 1). A rule of `<role>-sha-` for every role would reject the real thing.
if ! "$VERIFIER" cli "$CLI_REF" > "$WORK/stdout" 2> "$WORK/stderr"; then
  echo "FAIL: the real CLI reference shape was rejected" >&2
  cat "$WORK/stderr" >&2
  exit 1
fi
grep -Fq "signature and provenance verified" "$WORK/stdout"

if ! "$VERIFIER" web "$WEB_REF" > "$WORK/stdout" 2> "$WORK/stderr"; then
  echo "FAIL: a matching web reference was rejected" >&2
  cat "$WORK/stderr" >&2
  exit 1
fi

# A registry port is not a tag.
if ! "$VERIFIER" api "$PORTED_REF" > "$WORK/stdout" 2> "$WORK/stderr"; then
  echo "FAIL: a reference with a registry port was rejected" >&2
  cat "$WORK/stderr" >&2
  exit 1
fi

# --- the signed role annotation (core #207, AZURE #86 / AWS #125) -----------
# Opt-in: REQUIRE_SIGNED_IMAGE_ROLE=true adds `-a role=<role>` to cosign
# verify only; off (unset or false) the invocation is exactly as before.
export MOCK_COSIGN_ARGS_LOG="${WORK}/cosign-args"

expect_role_annotation() {
  local description="$1" expected="$2"
  if [[ "$expected" == "present" ]]; then
    grep -Eq '^verify -a role=api ' "$MOCK_COSIGN_ARGS_LOG" || {
      echo "FAIL: ${description}: cosign verify did not receive -a role=api" >&2; cat "$MOCK_COSIGN_ARGS_LOG" >&2; exit 1; }
  else
    if grep -Eq '^verify( | .* )-a( |$)' "$MOCK_COSIGN_ARGS_LOG"; then
      echo "FAIL: ${description}: cosign verify received -a while the role is not required" >&2; exit 1
    fi
  fi
  if grep -Eq '^verify-attestation( | .* )-a( |$)' "$MOCK_COSIGN_ARGS_LOG"; then
    echo "FAIL: ${description}: verify-attestation received -a (cosign attest cannot sign one)" >&2; exit 1
  fi
}

for setting in unset false; do
  rm -f "$MOCK_COSIGN_ARGS_LOG"
  if [[ "$setting" == "unset" ]]; then
    env -u REQUIRE_SIGNED_IMAGE_ROLE "$VERIFIER" api "$PINNED_REF" > "$WORK/stdout" 2> "$WORK/stderr" || {
      echo "FAIL: verification with the role requirement ${setting} was rejected" >&2; cat "$WORK/stderr" >&2; exit 1; }
  else
    REQUIRE_SIGNED_IMAGE_ROLE=false "$VERIFIER" api "$PINNED_REF" > "$WORK/stdout" 2> "$WORK/stderr" || {
      echo "FAIL: verification with the role requirement ${setting} was rejected" >&2; cat "$WORK/stderr" >&2; exit 1; }
  fi
  expect_role_annotation "role requirement ${setting}" absent
done

# Required, and the payload names the role: passes, annotation on verify only.
rm -f "$MOCK_COSIGN_ARGS_LOG"
if ! REQUIRE_SIGNED_IMAGE_ROLE=true MOCK_SIGNED_ROLE=api "$VERIFIER" api "$PINNED_REF" > "$WORK/stdout" 2> "$WORK/stderr"; then
  echo "FAIL: a digest signed as role api was rejected with the role required" >&2
  cat "$WORK/stderr" >&2
  exit 1
fi
grep -Fq "signature and provenance verified" "$WORK/stdout"
expect_role_annotation "role required" present

# Both timestamp policies carry the requirement: with the signed-timestamp
# path failing, the fallback verify must still have received `-a role=api`.
rm -f "$MOCK_COSIGN_ARGS_LOG"
if ! MOCK_FAIL_SIGNED_TIMESTAMP=1 REQUIRE_SIGNED_IMAGE_ROLE=true MOCK_SIGNED_ROLE=api "$VERIFIER" api "$PINNED_REF" > "$WORK/stdout" 2> "$WORK/stderr"; then
  echo "FAIL: the role requirement was not met on the fallback timestamp path" >&2
  cat "$WORK/stderr" >&2
  exit 1
fi
if [[ "$(grep -Ec '^verify -a role=api ' "$MOCK_COSIGN_ARGS_LOG")" -ne 2 ]]; then
  echo "FAIL: both timestamp policies must verify with -a role=api" >&2
  cat "$MOCK_COSIGN_ARGS_LOG" >&2
  exit 1
fi

# Required, and the digest predates core #207 (no annotation) or names another
# role: the failure names the role, not the timestamp.
export REQUIRE_SIGNED_IMAGE_ROLE=true
MOCK_SIGNED_ROLE="" expect_failure "pre-#207 digest with the role required" "but not as role 'api'" api "$PINNED_REF"
MOCK_SIGNED_ROLE=web expect_failure "digest signed as another role" "but not as role 'api'" api "$PINNED_REF"
# No signature from the identity at all is reported as exactly that.
MOCK_SIGNED_ROLE=api MOCK_NO_SIGNATURE=1 expect_failure "unsigned digest with the role required" "no signature from the expected identity" api "$PINNED_REF"
if grep -Fq "but not as role" "$WORK/stderr"; then
  echo "FAIL: an unsigned digest was blamed on the role annotation" >&2
  exit 1
fi
unset REQUIRE_SIGNED_IMAGE_ROLE

# A value that is neither true nor false is refused before cosign runs, not
# read as off.
rm -f "$MOCK_COSIGN_MARKER"
REQUIRE_SIGNED_IMAGE_ROLE=True expect_failure "mistyped role requirement" "REQUIRE_SIGNED_IMAGE_ROLE is 'True'" api "$PINNED_REF"
if [[ -e "$MOCK_COSIGN_MARKER" ]]; then
  echo "FAIL: cosign ran with an unreadable REQUIRE_SIGNED_IMAGE_ROLE" >&2
  exit 1
fi
unset MOCK_COSIGN_ARGS_LOG

echo "Image-signature verifier regression tests passed."
